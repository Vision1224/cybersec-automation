"""Cross-check the CLI surface documented in README.md against the parser.

README.md is read at test time, so a command, subcommand or flag that the
README advertises but the parser rejects fails here, and a parser change that
leaves the README behind fails too. The behaviour tests below exercise the
same commands and flags end to end with synthetic data only.
"""

from __future__ import annotations

import argparse
import contextlib
import gzip
import io
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Sequence, Set, Union

import pytest
from cybersec_automation import __version__
from cybersec_automation.cli import build_parser
from cybersec_automation.normalize import ADAPTERS

from conftest import REPO_ROOT

README_PATH = REPO_ROOT / "README.md"

# The ways README examples launch the CLI: the console script, the module entry
# point, and the path used by the wheel-verification snippet.
LAUNCHERS = (
    ("cybersec",),
    ("python3", "-m", "cybersec_automation"),
    ("/tmp/cybersec-verify/bin/cybersec",),
)

# Flags that appear in README prose but belong to another tool or to a
# credential sample, not to this CLI.
OTHER_TOOL_FLAGS = frozenset(
    {
        "--check",  # examples/demo.sh
        "--wheel",  # python3 -m build
        "--from-literal",  # kubectl secret sample
        "--http-password",  # redaction sample
        "--password",  # redaction sample
        "--password-stdin",  # docker login sample
        "--token",  # redaction sample
    }
)

# The artifacts README says a run writes into the output directory.
DOCUMENTED_ARTIFACTS = frozenset(
    {
        "events.normalized.jsonl",
        "events.unique.jsonl",
        "findings.json",
        "incidents.json",
        "report.html",
        "report.json",
        "report.md",
        "run-summary.json",
    }
)

SYNTHETIC_AUTH_RECORD = {
    "synthetic": True,
    "vendor": "synthetic-idp",
    "product": "sso",
    "ts": "2026-12-20T09:00:00Z",
    "user": "carol",
    "result": "success",
    "service": "sso",
    "method": "password",
    "src": "10.10.9.12",
    "host": "srv-db01.example.com",
    "message": "login succeeded",
}


# --------------------------------------------------------------------- README
def _readme() -> str:
    return README_PATH.read_text(encoding="utf-8")


def _fenced_blocks(text: str) -> List[str]:
    blocks: List[str] = []
    current: Optional[List[str]] = None
    for line in text.splitlines():
        if line.startswith("```"):
            if current is None:
                current = []
            else:
                blocks.append("\n".join(current))
                current = None
        elif current is not None:
            current.append(line)
    assert current is None, "README.md has an unbalanced code fence"
    return blocks


def _logical_lines(block: str) -> Iterator[str]:
    """Join backslash continuations and drop blank lines and comments."""
    buffer = ""
    for raw in block.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            buffer = (buffer + " " + line[:-1].strip()).strip()
            continue
        yield (buffer + " " + line).strip() if buffer else line
        buffer = ""
    if buffer:
        yield buffer


def _cli_reference_block(text: str) -> str:
    section = text.split("## CLI reference", 1)[1].split("\n## ", 1)[0]
    return _fenced_blocks(section)[0]


def _cli_reference_rows(text: str) -> Dict[str, str]:
    rows: Dict[str, str] = {}
    for line in _cli_reference_block(text).splitlines():
        match = re.fullmatch(r"cybersec\s+([a-z][a-z0-9-]*)\s{2,}(\S.*)", line)
        assert match, f"unexpected line in the CLI reference block: {line!r}"
        rows[match.group(1)] = match.group(2).strip()
    return rows


def _documented_invocations(text: str) -> List[List[str]]:
    reference = _cli_reference_block(text)
    invocations: List[List[str]] = []
    for block in _fenced_blocks(text):
        if block == reference:
            continue
        for line in _logical_lines(block):
            tokens = shlex.split(line)
            for launcher in LAUNCHERS:
                if tuple(tokens[: len(launcher)]) == launcher:
                    invocations.append(tokens[len(launcher) :])
                    break
    return invocations


def _documented_flags(text: str) -> Set[str]:
    flags: Set[str] = set()
    for span in re.findall(r"`([^`\n]+)`", text):
        flags.update(re.findall(r"(?<![\w-])--[a-z][a-z0-9-]*", span))
    for argv in _documented_invocations(text):
        flags.update(token for token in argv if token.startswith("--"))
    return flags - OTHER_TOOL_FLAGS


# -------------------------------------------------------------------- parser
def _parse(argv: Sequence[str]) -> Union[argparse.Namespace, SystemExit]:
    parser = build_parser()
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        try:
            return parser.parse_args(list(argv))
        except SystemExit as exc:
            return exc


def _subparsers(parser: argparse.ArgumentParser) -> Dict[str, argparse.ArgumentParser]:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    return {}


def _command_parsers(
    parser: argparse.ArgumentParser, argv: Sequence[str]
) -> List[argparse.ArgumentParser]:
    """Parsers along the subcommand path of a documented invocation."""
    chain = [parser]
    current = parser
    for token in argv:
        if token.startswith("-"):
            break
        subcommands = _subparsers(current)
        if token not in subcommands:
            break
        current = subcommands[token]
        chain.append(current)
    return chain


def _option_strings(parsers: Sequence[argparse.ArgumentParser]) -> Set[str]:
    return {
        option
        for parser in parsers
        for action in parser._actions
        for option in action.option_strings
    }


def _command_option_strings(command: str) -> Set[str]:
    parser = build_parser()
    tokens = command.split()
    chain = _command_parsers(parser, tokens)
    assert len(chain) == len(tokens) + 1, f"unknown documented command: {command}"
    return _option_strings(chain)


# ----------------------------------------------------------------------- CLI
def _cli(
    *args: str, input_text: str = "", cwd: Path = REPO_ROOT
) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-m", "cybersec_automation", *args],
        input=input_text,
        text=True,
        capture_output=True,
        cwd=str(cwd),
        env=env,
        check=False,
    )


@pytest.fixture(scope="module")
def dataset(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("readme-commands")
    events = root / "events.jsonl"
    generated = _cli(
        "generate", "--scenario", "mixed", "--count", "40", "--seed", "7", "-o", str(events)
    )
    assert generated.returncode == 0, generated.stderr
    normalized = root / "normalized.jsonl"
    result = _cli("normalize", "-i", str(events), "-o", str(normalized), "--quiet")
    assert result.returncode == 0, result.stderr
    return root


def _write_jsonl(path: Path, records: Sequence[dict]) -> Path:
    path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
    return path


# ------------------------------------------------------- documented commands
def test_cli_reference_lists_exactly_the_parser_commands():
    rows = _cli_reference_rows(_readme())
    assert len(rows) >= 8, rows
    assert set(rows) == set(_subparsers(build_parser()))
    for command in rows:
        help_result = _parse([command, "--help"])
        assert isinstance(help_result, SystemExit), command
        assert help_result.code == 0, command


def test_cli_reference_documents_every_rules_subcommand():
    documented = set(re.findall(r"[a-z]+", _cli_reference_rows(_readme())["rules"]))
    assert documented & {"validate", "list"} == {"validate", "list"}
    rules_parser = _subparsers(build_parser())["rules"]
    assert set(_subparsers(rules_parser)) == {"validate", "list"}


def test_documented_invocations_parse_with_the_real_parser():
    invocations = _documented_invocations(_readme())
    assert len(invocations) >= 10, invocations
    used = {argv[0] for argv in invocations if not argv[0].startswith("-")}
    assert {"generate", "normalize", "dedupe", "classify", "detect", "report", "run"} <= used
    assert "rules" in used
    for argv in invocations:
        result = _parse(argv)
        if "--version" in argv:
            assert isinstance(result, SystemExit), argv
            assert result.code == 0, argv
        else:
            assert isinstance(result, argparse.Namespace), argv


def test_documented_flags_are_exact_option_strings():
    parser = build_parser()
    checked = 0
    for argv in _documented_invocations(_readme()):
        options = _option_strings(_command_parsers(parser, argv))
        for token in argv:
            if token.startswith("-") and len(token) > 1:
                assert token in options, f"{token!r} is not accepted in {' '.join(argv)!r}"
                checked += 1
    assert checked >= 20, checked


def test_invocation_check_rejects_unknown_commands_and_flags():
    unknown_command = _parse(["frobnicate"])
    assert isinstance(unknown_command, SystemExit)
    assert unknown_command.code == 2
    unknown_flag = _parse(["run", "-i", "events.jsonl", "--not-a-real-flag"])
    assert isinstance(unknown_flag, SystemExit)
    assert unknown_flag.code == 2


def test_exact_flag_check_is_stricter_than_argparse_abbreviations():
    abbreviated = _parse(["run", "-i", "events.jsonl", "--form", "json"])
    assert isinstance(abbreviated, argparse.Namespace)
    assert "--form" not in _command_option_strings("run")


def test_every_documented_flag_exists_in_the_parser():
    flags = _documented_flags(_readme())
    assert len(flags) >= 12, flags
    parser = build_parser()
    known = _option_strings([parser] + list(_subparsers(parser).values()))
    missing = sorted(flag for flag in flags if flag not in known)
    assert not missing


# Flags README ties to a command or to a documented workflow, and the commands
# that must accept them.
DOCUMENTED_FLAG_COMMANDS = {
    "--scenario": ("generate",),
    "--count": ("generate",),
    "--seed": ("generate",),
    "--stats-out": ("dedupe",),
    "--profile": ("classify", "run"),
    "--rules": ("detect", "run", "rules validate"),
    "--fail-on": ("run",),
    "--source": ("normalize", "run"),
    "--keep-raw": ("normalize", "run"),
    "--redact-ips": ("normalize", "run"),
    "--mode": ("normalize", "run"),
    "--salt": ("normalize", "run"),
    "--format": ("report",),
    "--quiet": ("run",),
}


@pytest.mark.parametrize(
    ("flag", "command"),
    [
        (flag, command)
        for flag, commands in DOCUMENTED_FLAG_COMMANDS.items()
        for command in commands
    ],
)
def test_documented_flag_is_accepted_by_its_documented_command(flag: str, command: str):
    assert flag in _command_option_strings(command)


# ------------------------------------------------------- documented behaviour
def test_version_flag_prints_the_package_version():
    result = _cli("--version")
    assert result.returncode == 0
    assert result.stdout.strip() == f"cybersec {__version__}"


def test_dash_reads_stdin_and_writes_stdout(dataset: Path):
    first = (dataset / "events.jsonl").read_text(encoding="utf-8").splitlines()[0]
    result = _cli("normalize", "-i", "-", "-o", "-", "--quiet", input_text=first + "\n")
    assert result.returncode == 0, result.stderr
    record = json.loads(result.stdout)
    assert record["synthetic"] is True
    assert record["source_type"]


def test_gzip_input_is_supported(dataset: Path, tmp_path: Path):
    compressed = tmp_path / "events.jsonl.gz"
    with open(dataset / "events.jsonl", "rb") as source, gzip.open(compressed, "wb") as target:
        target.write(source.read())
    out_dir = tmp_path / "gz-run"
    result = _cli("run", "-i", str(compressed), "-o", str(out_dir), "--quiet")
    assert result.returncode == 0, result.stderr
    assert (out_dir / "report.json").exists()


def test_exit_codes_match_the_readme(dataset: Path, tmp_path: Path):
    success = _cli(
        "normalize", "-i", str(dataset / "events.jsonl"), "-o", str(tmp_path / "ok.jsonl"), "--quiet"
    )
    assert success.returncode == 0, success.stderr

    broken = tmp_path / "broken.jsonl"
    broken.write_text("{not json\n", encoding="utf-8")
    invalid_input = _cli("normalize", "-i", str(broken), "-o", str(tmp_path / "bad.jsonl"))
    assert invalid_input.returncode == 1

    gated = _cli(
        "run",
        "-i",
        str(dataset / "events.jsonl"),
        "-o",
        str(tmp_path / "gated"),
        "--fail-on",
        "low",
        "--quiet",
    )
    assert gated.returncode == 2


def test_runtime_errors_print_one_error_line(tmp_path: Path):
    broken = tmp_path / "broken.jsonl"
    broken.write_text("{not json\n", encoding="utf-8")
    result = _cli("normalize", "-i", str(broken), "-o", str(tmp_path / "out.jsonl"))
    assert result.returncode == 1
    lines = result.stderr.strip().splitlines()
    assert len(lines) == 1
    assert lines[0].startswith("error:")
    assert "Traceback" not in result.stderr


def test_rejected_command_line_exits_two_with_a_usage_line(dataset: Path, tmp_path: Path):
    result = _cli(
        "run",
        "-i",
        str(dataset / "events.jsonl"),
        "-o",
        str(tmp_path / "never"),
        "--fail-on",
        "bogus",
    )
    assert result.returncode == 2
    assert result.stderr.startswith("usage:")
    assert "error:" in result.stderr
    assert "Traceback" not in result.stderr


def test_failed_validation_writes_no_artifacts(dataset: Path, tmp_path: Path):
    out_dir = tmp_path / "never"
    result = _cli(
        "run",
        "-i",
        str(dataset / "events.jsonl"),
        "-o",
        str(out_dir),
        "--formats",
        "bogus",
    )
    assert result.returncode == 1
    assert not out_dir.exists()


def test_run_writes_every_documented_artifact(dataset: Path, tmp_path: Path):
    out_dir = tmp_path / "full-run"
    result = _cli("run", "-i", str(dataset / "events.jsonl"), "-o", str(out_dir), "--quiet")
    assert result.returncode == 0, result.stderr
    assert set(os.listdir(out_dir)) == DOCUMENTED_ARTIFACTS


def test_formats_flag_selects_the_rendered_reports(dataset: Path, tmp_path: Path):
    out_dir = tmp_path / "json-only"
    result = _cli(
        "run",
        "-i",
        str(dataset / "events.jsonl"),
        "-o",
        str(out_dir),
        "--formats",
        "json",
        "--quiet",
    )
    assert result.returncode == 0, result.stderr
    written = set(os.listdir(out_dir))
    assert "report.json" in written
    assert "report.md" not in written
    assert "report.html" not in written


def test_quiet_silences_the_run_summary(dataset: Path, tmp_path: Path):
    result = _cli(
        "run", "-i", str(dataset / "events.jsonl"), "-o", str(tmp_path / "quiet"), "--quiet"
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""


def test_generate_flags_are_deterministic(tmp_path: Path):
    first = tmp_path / "first.jsonl"
    second = tmp_path / "second.jsonl"
    other_seed = tmp_path / "other-seed.jsonl"
    base = ("generate", "--scenario", "mixed", "--count", "24", "--seed")
    assert _cli(*base, "3", "-o", str(first)).returncode == 0
    assert _cli(*base, "3", "-o", str(second)).returncode == 0
    assert _cli(*base, "4", "-o", str(other_seed)).returncode == 0
    assert first.read_bytes() == second.read_bytes()
    assert first.read_bytes() != other_seed.read_bytes()
    assert len(first.read_text(encoding="utf-8").splitlines()) >= 24


def test_source_flag_forces_an_adapter(tmp_path: Path):
    record = {
        "synthetic": True,
        "@timestamp": "2026-12-20T09:00:00Z",
        "event": {"category": "process"},
        "process": {"name": "cmd.exe", "command_line": "cmd.exe /c whoami"},
        "host": {"name": "win-01"},
        "message": "process started",
    }
    raw = _write_jsonl(tmp_path / "edr.jsonl", [record])
    forced = _cli("normalize", "-i", str(raw), "-o", "-", "--source", "edr", "--quiet")
    assert forced.returncode == 0, forced.stderr
    assert json.loads(forced.stdout)["source_type"] == "edr"

    generic = _cli("normalize", "-i", str(raw), "-o", "-", "--source", "generic", "--quiet")
    assert generic.returncode == 0, generic.stderr
    assert json.loads(generic.stdout)["source_type"] == "generic"


def test_keep_raw_flag_retains_the_original_record(tmp_path: Path):
    raw = _write_jsonl(tmp_path / "auth.jsonl", [SYNTHETIC_AUTH_RECORD])
    plain = _cli("normalize", "-i", str(raw), "-o", "-", "--quiet")
    assert plain.returncode == 0, plain.stderr
    assert "raw" not in json.loads(plain.stdout)

    kept = _cli("normalize", "-i", str(raw), "-o", "-", "--keep-raw", "--quiet")
    assert kept.returncode == 0, kept.stderr
    assert json.loads(kept.stdout)["raw"] == SYNTHETIC_AUTH_RECORD


def test_dedupe_stats_out_writes_json(dataset: Path, tmp_path: Path):
    stats = tmp_path / "dedupe.json"
    result = _cli(
        "dedupe",
        "-i",
        str(dataset / "normalized.jsonl"),
        "-o",
        str(tmp_path / "unique.jsonl"),
        "--stats-out",
        str(stats),
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(stats.read_text(encoding="utf-8"))
    assert {"unique_events", "duplicate_events"} <= set(payload)


def test_classify_profile_flag_is_honoured(dataset: Path, tmp_path: Path):
    default = _cli("classify", "-i", str(dataset / "normalized.jsonl"), "-o", "-", "--quiet")
    assert default.returncode == 0, default.stderr
    default_severities = {json.loads(line)["severity"] for line in default.stdout.splitlines()}
    assert len(default_severities) > 1

    profile = tmp_path / "profile.json"
    profile.write_text(
        json.dumps({"thresholds": {"critical": 1, "high": 1, "medium": 1, "low": 1}}),
        encoding="utf-8",
    )
    tuned = _cli(
        "classify",
        "-i",
        str(dataset / "normalized.jsonl"),
        "-o",
        "-",
        "--profile",
        str(profile),
        "--quiet",
    )
    assert tuned.returncode == 0, tuned.stderr
    tuned_severities = {json.loads(line)["severity"] for line in tuned.stdout.splitlines()}
    assert tuned_severities == {"critical"}


def test_detect_rules_flag_and_output_formats(dataset: Path, tmp_path: Path):
    rules = str(REPO_ROOT / "config" / "rules.json")
    findings_path = tmp_path / "findings.json"
    result = _cli(
        "detect",
        "-i",
        str(dataset / "normalized.jsonl"),
        "--rules",
        rules,
        "-o",
        str(findings_path),
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(findings_path.read_text(encoding="utf-8"))
    assert payload["findings"]
    assert "rule_id" in payload["findings"][0]

    as_jsonl = _cli(
        "detect",
        "-i",
        str(dataset / "normalized.jsonl"),
        "--rules",
        rules,
        "--format",
        "jsonl",
        "-o",
        "-",
        "--quiet",
    )
    assert as_jsonl.returncode == 0, as_jsonl.stderr
    for line in as_jsonl.stdout.splitlines():
        assert "rule_id" in json.loads(line)


def test_report_rerenders_a_saved_json_report(dataset: Path, tmp_path: Path):
    run_dir = tmp_path / "run"
    assert (
        _cli("run", "-i", str(dataset / "events.jsonl"), "-o", str(run_dir), "--quiet").returncode
        == 0
    )
    html_path = tmp_path / "report.html"
    html = _cli(
        "report",
        "-i",
        str(run_dir / "report.json"),
        "-o",
        str(html_path),
        "--format",
        "html",
    )
    assert html.returncode == 0, html.stderr
    rendered = html_path.read_text(encoding="utf-8")
    assert rendered.lstrip().startswith("<!DOCTYPE html>")
    assert "<html" in rendered

    markdown = _cli("report", "-i", str(run_dir / "report.json"), "-o", "-", "--quiet")
    assert markdown.returncode == 0, markdown.stderr
    assert markdown.stdout.startswith("# ")


def test_rules_validate_and_list_output():
    rules = str(REPO_ROOT / "config" / "rules.json")
    validated = _cli("rules", "validate", "--rules", rules)
    assert validated.returncode == 0, validated.stderr
    assert validated.stdout.startswith("OK: ")
    assert "rules validated" in validated.stdout

    listed = _cli("rules", "list", "--rules", rules)
    assert listed.returncode == 0, listed.stderr
    header = listed.stdout.splitlines()[0]
    for column in ("ID", "KIND", "SEVERITY", "ENABLED", "NAME"):
        assert column in header


def test_adapters_lists_every_source_adapter():
    result = _cli("adapters")
    assert result.returncode == 0, result.stderr
    for adapter in ADAPTERS:
        assert adapter.name in result.stdout


def test_non_synthetic_input_is_rejected_everywhere(dataset: Path, tmp_path: Path):
    record = dict(SYNTHETIC_AUTH_RECORD)
    del record["synthetic"]
    raw = _write_jsonl(tmp_path / "non-synthetic.jsonl", [record])

    for argv in (
        ("normalize", "-i", str(raw), "-o", str(tmp_path / "normalized.jsonl")),
        ("run", "-i", str(raw), "-o", str(tmp_path / "run")),
    ):
        result = _cli(*argv)
        assert result.returncode == 1, argv
        assert "synthetic" in result.stderr
    assert not (tmp_path / "run").exists()

    canonical = json.loads((dataset / "normalized.jsonl").read_text(encoding="utf-8").splitlines()[0])
    canonical["synthetic"] = False
    canonical_path = _write_jsonl(tmp_path / "canonical.jsonl", [canonical])
    for command in ("dedupe", "classify", "detect"):
        result = _cli(command, "-i", str(canonical_path), "-o", str(tmp_path / f"{command}.out"))
        assert result.returncode == 1, command
        assert "synthetic" in result.stderr


def test_redact_ips_flag_controls_ip_redaction(tmp_path: Path):
    record = dict(SYNTHETIC_AUTH_RECORD)
    record["message"] = "connection from 203.0.113.7 to 198.51.100.9"
    raw = _write_jsonl(tmp_path / "ips.jsonl", [record])

    plain = _cli("normalize", "-i", str(raw), "-o", "-", "--quiet")
    assert plain.returncode == 0, plain.stderr
    assert "203.0.113.7" in json.loads(plain.stdout)["message"]

    redacted = _cli("normalize", "-i", str(raw), "-o", "-", "--redact-ips", "--quiet")
    assert redacted.returncode == 0, redacted.stderr
    message = json.loads(redacted.stdout)["message"]
    assert "203.0.113.7" not in message
    assert "<REDACTED:ipv4>" in message


def test_mode_and_salt_flags_select_hash_redaction(tmp_path: Path):
    record = dict(SYNTHETIC_AUTH_RECORD)
    record["message"] = "reset link mailed to alice@example.com"
    raw = _write_jsonl(tmp_path / "email.jsonl", [record])

    masked = _cli("normalize", "-i", str(raw), "-o", "-", "--quiet")
    assert masked.returncode == 0, masked.stderr
    assert "<REDACTED:email>" in json.loads(masked.stdout)["message"]

    hashed = _cli(
        "normalize",
        "-i",
        str(raw),
        "-o",
        "-",
        "--mode",
        "hash",
        "--salt",
        "unit-test-salt",
        "--quiet",
    )
    assert hashed.returncode == 0, hashed.stderr
    message = json.loads(hashed.stdout)["message"]
    assert "<HASH:email:" in message
    assert "alice@example.com" not in message
