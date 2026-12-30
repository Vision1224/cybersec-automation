"""Command-line interface for the offline defensive security toolkit."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from typing import Any, Dict, List, Optional, Sequence

from cybersec_automation import __version__
from cybersec_automation.dedupe import DedupeConfig, deduplicate
from cybersec_automation.detect import detect
from cybersec_automation.incidents import CorrelationConfig
from cybersec_automation.models import SecurityEvent, Severity
from cybersec_automation.normalize import (
    NormalizationError,
    NormalizeOptions,
    adapter_names,
    normalize_records,
)
from cybersec_automation.pipeline import PipelineConfig, run_pipeline
from cybersec_automation.redact import RedactionPolicy, Redactor
from cybersec_automation.report import render
from cybersec_automation.rules import RuleError, RuleSet
from cybersec_automation.severity import SeverityProfile, apply_severity
from cybersec_automation.synth import SCENARIOS, generate_events
from cybersec_automation.util import (
    InputError,
    display_path,
    load_records,
    printable,
    run_timestamp,
    write_json,
    write_jsonl,
    write_text,
)

DEFAULT_FORMATS = "json,markdown,html"
MAX_EVENTS = 1_000_000
REPORT_FORMAT_SUFFIXES = {"json": "json", "markdown": "md", "md": "md", "html": "html"}


class CliError(Exception):
    pass


def _say(message: str, **kwargs: Any) -> None:
    """``print`` for one line that may carry a file name or other untrusted text."""

    print(printable(message), **kwargs)


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        super().error(printable(message))


def _load_json(path: str) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except OSError as exc:
        raise CliError(
            "cannot read {!r}: {}".format(path, exc.strerror or exc)
        ) from exc
    except json.JSONDecodeError as exc:
        raise CliError(
            "invalid JSON in {!r}: {} at line {} column {}".format(
                path, exc.msg, exc.lineno, exc.colno
            )
        ) from exc


def _load_records(path: str) -> List[Dict[str, Any]]:
    records = load_records(path)
    # Printed even with --quiet: an empty export must not read as a clean log.
    # Exit status is unchanged, since a quiet period can be empty too.
    # With stderr closed, print would fall back to stdout and spoil "-o -".
    if not records and sys.stderr is not None:
        # Redact the name alone, so a secret-like name cannot swallow the message.
        name, _ = Redactor().redact_text(display_path(path))
        label = "standard input" if path == "-" else repr(name)
        _say(f"warning: no records in {label}; nothing was analyzed", file=sys.stderr)
    return records


def _load_canonical_events(path: str) -> List[SecurityEvent]:
    records = _load_records(path)
    events: List[SecurityEvent] = []
    for index, record in enumerate(records):
        try:
            events.append(SecurityEvent.from_dict(record))
        except ValueError as exc:
            raise CliError(f"{path}: record {index}: {exc}") from exc
    return events


def _write_event_list(path: str, events: Sequence[SecurityEvent], fmt: str) -> None:
    payload = [event.to_dict() for event in events]
    if fmt == "json":
        write_json(path, payload)
    else:
        write_jsonl(path, payload)


def _redaction_policy(args: argparse.Namespace) -> RedactionPolicy:
    if getattr(args, "redaction_config", None):
        policy = RedactionPolicy.from_file(args.redaction_config)
    else:
        policy = RedactionPolicy.default()
    if getattr(args, "mode", None):
        policy.mode = args.mode
    if getattr(args, "salt", None):
        policy.salt = args.salt
    if getattr(args, "redact_ips", False):
        policy.redact_ips = True
        policy.__post_init__()
    return policy


def _require_synthetic(events: Sequence[SecurityEvent], label: str) -> None:
    for index, event in enumerate(events):
        if not event.synthetic:
            raise CliError(
                f"{label}: event {index} is not marked synthetic; "
                "this toolkit processes synthetic events only"
            )


def _load_rules(path: Optional[str]) -> RuleSet:
    return RuleSet.from_file(path) if path else RuleSet.bundled()


def _load_profile(path: Optional[str]) -> SeverityProfile:
    return SeverityProfile.from_file(path) if path else SeverityProfile.default()


def _dedupe_config(args: argparse.Namespace) -> DedupeConfig:
    key_fields = None
    if getattr(args, "key_fields", None):
        key_fields = [item.strip() for item in args.key_fields.split(",") if item.strip()]
    config = DedupeConfig(
        window_seconds=args.dedupe_window,
        mode=args.dedupe_mode,
    )
    if key_fields:
        config.key_fields = key_fields
    return config


def _positive_int(value: Any, name: str, maximum: Optional[int] = None) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise CliError(f"{name} must be an integer, got {value!r}") from exc
    if number < 1:
        raise CliError(f"{name} must be a positive integer, got {number}")
    if maximum is not None and number > maximum:
        raise CliError(f"{name} must be at most {maximum}, got {number}")
    return number


def _report_formats(raw: str) -> List[str]:
    formats: List[str] = []
    for item in raw.split(","):
        name = item.strip().lower()
        if not name or name in formats:
            continue
        if name not in REPORT_FORMAT_SUFFIXES:
            raise CliError(
                "unsupported report format {!r}; choose from json, markdown, html".format(name)
            )
        formats.append(name)
    if not formats:
        raise CliError("at least one report format is required (json, markdown, html)")
    return formats


def _keep_input(args: argparse.Namespace, *outputs: Optional[str]) -> None:
    """Refuse, before anything is written, to replace a file being read."""

    # realpath first: "new/../x" does not exist until "new" has been created.
    resolved = [os.path.realpath(path) for path in outputs if path and path != "-"]
    targets = [os.stat(path) for path in resolved if os.path.exists(path)]
    if not targets:
        return
    for name in ("input", "rules", "profile", "redaction_config"):
        source = getattr(args, name, None)
        if not source:
            continue
        try:
            if source == "-":
                found = os.fstat(sys.stdin.fileno())
            else:
                found = os.stat(os.path.expanduser(source))
        except (OSError, ValueError):
            continue
        # A terminal or pipe is not a file that can be overwritten.
        if stat.S_ISREG(found.st_mode) and any(os.path.samestat(found, t) for t in targets):
            label = "standard input" if source == "-" else repr(source)
            raise CliError(f"refusing to overwrite input {label}; choose another output")


# --------------------------------------------------------------------- commands
def cmd_generate(args: argparse.Namespace) -> int:
    count = _positive_int(args.count, "--count", MAX_EVENTS)
    if not 0.0 <= args.duplicates <= 1.0:
        raise CliError(
            f"--duplicates must be between 0.0 and 1.0, got {args.duplicates}"
        )
    records = generate_events(
        scenario=args.scenario,
        count=count,
        seed=args.seed,
        duplicate_ratio=args.duplicates,
    )
    if args.format == "json":
        write_json(args.out, records)
    else:
        write_jsonl(args.out, records)
    _say(
        f"generated {len(records)} synthetic {args.scenario} events "
        f"(seed={args.seed}, duplicates={args.duplicates}) -> {args.out}",
        file=sys.stderr,
    )
    return 0


def cmd_normalize(args: argparse.Namespace) -> int:
    _keep_input(args, args.out)
    records = _load_records(args.input)
    redactor = Redactor(_redaction_policy(args))
    options = NormalizeOptions(
        source=None if args.source == "auto" else args.source,
        keep_raw=args.keep_raw,
        require_synthetic=True,
        default_synthetic=False,
        redactor=redactor,
        strict=True,
    )
    events, stats = normalize_records(records, options)
    _write_event_list(args.out, events, args.format)
    if not args.quiet:
        _say(
            f"normalized {stats.normalized}/{stats.records} records "
            f"({', '.join(f'{k}={v}' for k, v in sorted(stats.by_source_type.items()))}) "
            f"-> {args.out}",
            file=sys.stderr,
        )
        if stats.redactions:
            _say(
                "redactions: "
                + ", ".join(f"{key}={value}" for key, value in sorted(stats.redactions.items())),
                file=sys.stderr,
            )
    return 0


def cmd_dedupe(args: argparse.Namespace) -> int:
    _keep_input(args, args.out, args.stats_out)
    events = _load_canonical_events(args.input)
    _require_synthetic(events, args.input)
    redactor = Redactor(_redaction_policy(args))
    events = [redactor.redact_event(event)[0] for event in events]
    result = deduplicate(events, _dedupe_config(args))
    unique = result.unique_events
    _write_event_list(args.out, unique, args.format)
    if args.stats_out:
        write_json(args.stats_out, redactor.redact_value(result.stats))
    if not args.quiet:
        _say(
            f"dedupe: {result.stats['unique_events']} unique, "
            f"{result.stats['duplicate_events']} duplicates "
            f"({result.stats['duplicate_ratio']:.1%}) -> {args.out}",
            file=sys.stderr,
        )
    return 0


def cmd_classify(args: argparse.Namespace) -> int:
    _keep_input(args, args.out)
    events = _load_canonical_events(args.input)
    _require_synthetic(events, args.input)
    redactor = Redactor(_redaction_policy(args))
    profile = _load_profile(args.profile)
    events = [redactor.redact_event(event)[0] for event in events]
    classified = apply_severity(events, profile)
    _write_event_list(args.out, classified, args.format)
    if not args.quiet:
        counts: Dict[str, int] = {}
        for event in classified:
            counts[event.severity] = counts.get(event.severity, 0) + 1
        _say(
            "classified "
            + ", ".join(f"{name}={counts.get(name, 0)}" for name in ("critical", "high", "medium", "low", "info"))
            + f" -> {args.out}",
            file=sys.stderr,
        )
    return 0


def cmd_detect(args: argparse.Namespace) -> int:
    _keep_input(args, args.out)
    if args.max_evidence < 0:
        raise CliError(f"--max-evidence must not be negative, got {args.max_evidence}")
    events = _load_canonical_events(args.input)
    _require_synthetic(events, args.input)
    redactor = Redactor(_redaction_policy(args))
    events = [redactor.redact_event(event)[0] for event in events]
    rules = _load_rules(args.rules)
    result = detect(
        events,
        rules,
        max_evidence=args.max_evidence,
        min_severity=args.min_severity,
    )
    if args.format == "jsonl":
        payload = redactor.redact_value([finding.to_dict() for finding in result.findings])
        write_jsonl(args.out, payload)
    else:
        write_json(args.out, redactor.redact_value(result.as_dict()))
    if not args.quiet:
        _say(
            f"detect: {len(result.findings)} findings from "
            f"{result.stats['rules_evaluated']} rules -> {args.out}",
            file=sys.stderr,
        )
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    _keep_input(args, args.out)
    report = _load_json(args.input)
    report = Redactor(_redaction_policy(args)).redact_value(report)
    write_text(args.out, render(report, args.format))
    if not args.quiet:
        _say(f"rendered {args.format} report -> {args.out}", file=sys.stderr)
    return 0


def cmd_rules_validate(args: argparse.Namespace) -> int:
    rules = _load_rules(args.rules)
    by_kind = rules.by_kind()
    _say(
        f"OK: {len(rules.rules)} rules validated ("
        + ", ".join(f"{key}={value}" for key, value in sorted(by_kind.items()))
        + ")"
    )
    return 0


def cmd_rules_list(args: argparse.Namespace) -> int:
    rules = _load_rules(args.rules)
    rows = [("ID", "KIND", "SEVERITY", "ENABLED", "NAME")]
    for rule in rules.rules:
        rows.append(
            (
                rule.id,
                rule.kind,
                rule.severity,
                "yes" if rule.enabled else "no",
                rule.name,
            )
        )
    widths = [max(len(str(row[index])) for row in rows) for index in range(len(rows[0]))]
    for row in rows:
        _say("  ".join(str(value).ljust(widths[index]) for index, value in enumerate(row)))
    return 0


def cmd_adapters(_: argparse.Namespace) -> int:
    from cybersec_automation.normalize import ADAPTERS

    _say("source adapters (auto-detected unless --source is given):")
    for adapter in ADAPTERS:
        _say(f"  {adapter.name:<12} signatures: {', '.join(adapter.signatures)}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    formats = _report_formats(args.formats)
    if args.max_evidence < 0:
        raise CliError(f"--max-evidence must not be negative, got {args.max_evidence}")
    names = ["events.normalized.jsonl", "events.unique.jsonl", "findings.json",
             "incidents.json", "run-summary.json"]
    names += [f"report.{REPORT_FORMAT_SUFFIXES[fmt]}" for fmt in formats]
    _keep_input(args, *(os.path.join(args.out_dir, name) for name in names))
    records = _load_records(args.input)
    rules = _load_rules(args.rules)
    profile = _load_profile(args.profile)
    redactor = Redactor(_redaction_policy(args))
    config = PipelineConfig(
        rules=rules,
        severity_profile=profile,
        dedupe_config=_dedupe_config(args),
        correlation_config=CorrelationConfig(window_seconds=args.correlation_window),
        redaction_policy=redactor.policy,
        source=None if args.source == "auto" else args.source,
        keep_raw=args.keep_raw,
        min_severity=args.min_severity,
        max_evidence=args.max_evidence,
    )
    result = run_pipeline(
        records,
        config,
        input_label=display_path(args.input),
        generated_at=run_timestamp(),
    )

    out_dir = args.out_dir
    try:
        os.makedirs(out_dir, exist_ok=True)
    except OSError as exc:
        raise CliError(
            "cannot create output directory {!r}: {}".format(
                out_dir, exc.strerror or exc
            )
        ) from exc
    if not os.path.isdir(out_dir):
        raise CliError(f"output path {out_dir!r} exists and is not a directory")
    artifacts: Dict[str, str] = {}
    events_path = os.path.join(out_dir, "events.normalized.jsonl")
    write_jsonl(events_path, [event.to_dict() for event in result.events])
    artifacts["events"] = events_path
    unique_path = os.path.join(out_dir, "events.unique.jsonl")
    write_jsonl(unique_path, [event.to_dict() for event in result.unique_events])
    artifacts["unique_events"] = unique_path
    findings_path = os.path.join(out_dir, "findings.json")
    write_json(
        findings_path,
        redactor.redact_value(
            {
                "stats": result.detection_result.stats,
                "findings": [finding.to_dict() for finding in result.findings],
            }
        ),
    )
    artifacts["findings"] = findings_path
    incidents_path = os.path.join(out_dir, "incidents.json")
    write_json(
        incidents_path,
        redactor.redact_value(
            {
                "count": len(result.incidents),
                "incidents": [incident.to_dict() for incident in result.incidents],
            }
        ),
    )
    artifacts["incidents"] = incidents_path

    serialized_report = redactor.redact_value(result.report)
    for fmt in formats:
        suffix = REPORT_FORMAT_SUFFIXES[fmt]
        path = os.path.join(out_dir, f"report.{suffix}")
        write_text(path, render(serialized_report, fmt))
        artifacts[f"report_{suffix}"] = path

    summary_path = os.path.join(out_dir, "run-summary.json")
    write_json(
        summary_path,
        redactor.redact_value(
            {
                "tool": result.report["tool"],
                "generated_at": result.report["generated_at"],
                "input": display_path(args.input),
                # Artifact paths are relative to the output directory so the
                # summary stays reproducible and does not disclose the
                # absolute location of the run.
                "artifacts": {
                    name: os.path.basename(path) for name, path in artifacts.items()
                },
                **result.stats,
            }
        ),
    )
    artifacts["summary"] = summary_path

    if not args.quiet:
        _print_run_summary(result, artifacts)
    exit_code = 0
    if args.fail_on and args.fail_on != "none":
        threshold = Severity.parse(args.fail_on)
        worst = Severity.highest(finding.severity for finding in result.findings)
        if result.findings and worst.rank >= threshold.rank:
            _say(
                f"fail-on={args.fail_on}: worst finding severity is {worst.value}",
                file=sys.stderr,
            )
            exit_code = 2
    return exit_code


def _print_run_summary(result: Any, artifacts: Dict[str, str]) -> None:
    report = result.report
    dataset = report["dataset"]
    summary = report["summary"]
    _say(f"cybersec-automation {__version__} - offline defensive run")
    _say(f"input: {dataset['input']} ({dataset['events_total']} records)")
    source_types = ", ".join(
        f"{key}={value}" for key, value in sorted(dataset["source_types"].items())
    )
    _say(f"normalized: {dataset['events_unique']} unique events ({source_types})")
    _say(
        f"duplicates suppressed: {dataset['duplicates_suppressed']} "
        f"({report['dedupe']['duplicate_ratio']:.1%})"
    )
    severities = ", ".join(
        f"{name}={summary['findings_by_severity'].get(name, 0)}"
        for name in ("critical", "high", "medium", "low", "info")
    )
    _say(f"findings: {summary['findings_total']} ({severities})")
    _say(f"incidents: {summary['incidents_total']}")
    redaction = report["redaction"]
    if redaction.get("total"):
        detail = ", ".join(
            f"{key}={value}" for key, value in sorted((redaction.get("counts") or {}).items())
        )
        _say(f"redactions: {redaction['total']} ({detail})")
    _say("artifacts:")
    for name in sorted(artifacts):
        _say(f"  {name}: {display_path(artifacts[name])}")


# ----------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="cybersec",
        description=(
            "Offline defensive security toolkit: normalize synthetic security events, "
            "suppress duplicates, score severity, run configurable detection rules and "
            "produce incident reports. No network access, no credentials, no offensive actions."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    generate = subparsers.add_parser("generate", help="generate synthetic security events")
    generate.add_argument("--scenario", choices=SCENARIOS, default="mixed")
    generate.add_argument("--count", type=int, default=80)
    generate.add_argument("--seed", type=int, default=7)
    generate.add_argument(
        "--duplicates", type=float, default=0.08, help="fraction of duplicate records to inject"
    )
    generate.add_argument("-o", "--out", default="-", help="output path or '-' for stdout")
    generate.add_argument("--format", choices=("jsonl", "json"), default="jsonl")
    generate.set_defaults(func=cmd_generate)

    normalize = subparsers.add_parser("normalize", help="normalize raw events to the canonical schema")
    _add_input_output(normalize)
    normalize.add_argument(
        "--source", choices=("auto",) + adapter_names(), default="auto", help="force a source adapter"
    )
    normalize.add_argument("--keep-raw", action="store_true", help="retain the original record")
    _add_redaction_options(normalize)
    normalize.add_argument("--quiet", action="store_true")
    normalize.set_defaults(func=cmd_normalize)

    dedupe = subparsers.add_parser("dedupe", help="suppress duplicate canonical events")
    _add_input_output(dedupe)
    dedupe.add_argument("--dedupe-window", type=int, default=300)
    dedupe.add_argument("--dedupe-mode", choices=("window", "exact"), default="window")
    dedupe.add_argument("--key-fields", default="", help="comma-separated fingerprint fields")
    dedupe.add_argument("--stats-out", default=None, help="write dedupe statistics as JSON")
    _add_redaction_options(dedupe)
    dedupe.add_argument("--quiet", action="store_true")
    dedupe.set_defaults(func=cmd_dedupe)

    classify = subparsers.add_parser("classify", help="classify event severity")
    _add_input_output(classify)
    classify.add_argument("--profile", default=None, help="severity profile JSON")
    _add_redaction_options(classify)
    classify.add_argument("--quiet", action="store_true")
    classify.set_defaults(func=cmd_classify)

    detect_cmd = subparsers.add_parser("detect", help="run detection rules")
    detect_cmd.add_argument("-i", "--input", default="-", help="input path or '-' for stdin")
    detect_cmd.add_argument("-o", "--out", default="-", help="output path or '-' for stdout")
    detect_cmd.add_argument("--rules", default=None, help="rules file (default: bundled rules)")
    detect_cmd.add_argument("--min-severity", default=None, help="drop findings below this severity")
    detect_cmd.add_argument("--max-evidence", type=int, default=5)
    detect_cmd.add_argument("--format", choices=("json", "jsonl"), default="json")
    _add_redaction_options(detect_cmd)
    detect_cmd.add_argument("--quiet", action="store_true")
    detect_cmd.set_defaults(func=cmd_detect)

    report_cmd = subparsers.add_parser("report", help="re-render a saved JSON report")
    report_cmd.add_argument("-i", "--input", required=True)
    report_cmd.add_argument("-o", "--out", default="-")
    report_cmd.add_argument("--format", choices=("json", "markdown", "md", "html"), default="markdown")
    _add_redaction_options(report_cmd)
    report_cmd.add_argument("--quiet", action="store_true")
    report_cmd.set_defaults(func=cmd_report)

    run = subparsers.add_parser("run", help="run the full pipeline and write report artifacts")
    run.add_argument("-i", "--input", required=True, help="raw events file (JSON/JSONL)")
    run.add_argument("-o", "--out-dir", default="out")
    run.add_argument("--rules", default=None)
    run.add_argument("--profile", default=None)
    run.add_argument(
        "--source", choices=("auto",) + adapter_names(), default="auto"
    )
    run.add_argument("--formats", default=DEFAULT_FORMATS)
    run.add_argument("--dedupe-window", type=int, default=300)
    run.add_argument("--dedupe-mode", choices=("window", "exact"), default="window")
    run.add_argument("--key-fields", default="")
    run.add_argument("--correlation-window", type=int, default=3600)
    run.add_argument("--min-severity", default=None)
    run.add_argument("--max-evidence", type=int, default=5)
    run.add_argument("--fail-on", choices=("none", "low", "medium", "high", "critical"), default="none")
    run.add_argument("--keep-raw", action="store_true")
    _add_redaction_options(run)
    run.add_argument("--quiet", action="store_true")
    run.set_defaults(func=cmd_run)

    rules = subparsers.add_parser("rules", help="inspect and validate detection rules")
    rules_sub = rules.add_subparsers(dest="rules_command", required=True)
    validate = rules_sub.add_parser("validate", help="validate a rules file")
    validate.add_argument("--rules", default=None)
    validate.set_defaults(func=cmd_rules_validate)
    list_cmd = rules_sub.add_parser("list", help="list rules")
    list_cmd.add_argument("--rules", default=None)
    list_cmd.set_defaults(func=cmd_rules_list)

    adapters = subparsers.add_parser("adapters", help="list supported source adapters")
    adapters.set_defaults(func=cmd_adapters)
    return parser


def _add_input_output(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-i", "--input", default="-", help="input path or '-' for stdin")
    parser.add_argument("-o", "--out", default="-", help="output path or '-' for stdout")
    parser.add_argument("--format", choices=("jsonl", "json"), default="jsonl")


def _add_redaction_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--redaction-config", default=None, help="redaction policy JSON")
    parser.add_argument("--mode", choices=("mask", "hash", "partial"), default=None)
    parser.add_argument("--salt", default=None, help="salt for hash-mode redaction")
    parser.add_argument("--redact-ips", action="store_true", help="also redact IP addresses")


def main(argv: Optional[Sequence[str]] = None) -> int:
    # A file name that is not valid text is printed as an escape, not a crash.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except BrokenPipeError:  # downstream consumer closed the pipe
        try:
            sys.stdout.close()
        except OSError:
            pass
        return 0
    except (CliError, InputError, NormalizationError, RuleError, ValueError, OSError) as exc:
        message, _ = Redactor().redact_text(str(exc))
        _say(f"error: {message}", file=sys.stderr)
        return 1
    except RecursionError:
        _say("error: input is nested too deeply to read", file=sys.stderr)
        return 1
    except KeyboardInterrupt:  # pragma: no cover
        _say("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
