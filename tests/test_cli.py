from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from conftest import REPO_ROOT


def run_cli(*args, input_text=None, cwd=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-m", "cybersec_automation", *args],
        input=input_text,
        text=True,
        capture_output=True,
        cwd=str(cwd or REPO_ROOT),
        env=env,
        check=False,
    )


def test_help_and_version():
    help_result = run_cli("--help")
    assert help_result.returncode == 0
    assert "offline defensive security toolkit" in help_result.stdout.lower()
    for command in ("generate", "normalize", "dedupe", "classify", "detect", "report", "run", "rules"):
        assert command in help_result.stdout

    version = run_cli("--version")
    assert version.returncode == 0
    assert "cybersec" in version.stdout


def test_adapters_command():
    result = run_cli("adapters")
    assert result.returncode == 0
    for adapter in ("edr", "auth", "firewall", "cloud_audit", "ids", "generic"):
        assert adapter in result.stdout


def test_rules_validate_and_list():
    ok = run_cli("rules", "validate")
    assert ok.returncode == 0
    assert "OK: 15 rules validated" in ok.stdout

    listed = run_cli("rules", "list")
    assert listed.returncode == 0
    assert "AUTH-001" in listed.stdout
    assert "sequence" in listed.stdout


def test_rules_validate_rejects_broken_file(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text('{"rules": [{"id": "bad id", "name": "x"}]}', encoding="utf-8")
    result = run_cli("rules", "validate", "--rules", str(path))
    assert result.returncode == 1
    assert "error:" in result.stderr


def test_generate_normalize_dedupe_classify_detect_chain(tmp_path):
    raw = tmp_path / "events.jsonl"
    generated = run_cli("generate", "--scenario", "mixed", "--count", "40", "--seed", "5", "-o", str(raw))
    assert generated.returncode == 0
    assert raw.exists()
    assert len(raw.read_text().splitlines()) >= 40

    normalized = tmp_path / "normalized.jsonl"
    result = run_cli("normalize", "-i", str(raw), "-o", str(normalized))
    assert result.returncode == 0, result.stderr
    assert normalized.exists()
    first = json.loads(normalized.read_text().splitlines()[0])
    assert {"event_id", "timestamp", "source_type", "event_type", "severity"} <= set(first)

    deduped = tmp_path / "deduped.jsonl"
    stats = tmp_path / "dedupe.json"
    result = run_cli(
        "dedupe", "-i", str(normalized), "-o", str(deduped), "--stats-out", str(stats)
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(stats.read_text())["duplicate_events"] >= 1
    assert len(deduped.read_text().splitlines()) < len(normalized.read_text().splitlines())

    classified = tmp_path / "classified.jsonl"
    result = run_cli("classify", "-i", str(deduped), "-o", str(classified))
    assert result.returncode == 0, result.stderr
    severities = {
        json.loads(line)["severity"] for line in classified.read_text().splitlines()
    }
    assert severities - {"info"}

    findings = tmp_path / "findings.json"
    result = run_cli("detect", "-i", str(classified), "-o", str(findings))
    assert result.returncode == 0, result.stderr
    payload = json.loads(findings.read_text())
    assert payload["findings"]
    assert payload["stats"]["findings_total"] == len(payload["findings"])


def test_full_run_writes_all_artifacts(tmp_path):
    out_dir = tmp_path / "out"
    result = run_cli(
        "run",
        "-i",
        str(REPO_ROOT / "examples" / "events" / "mixed.jsonl"),
        "-o",
        str(out_dir),
    )
    assert result.returncode == 0, result.stderr
    for name in (
        "events.normalized.jsonl",
        "events.unique.jsonl",
        "findings.json",
        "incidents.json",
        "report.json",
        "report.md",
        "report.html",
        "run-summary.json",
    ):
        assert (out_dir / name).exists(), name
    report = json.loads((out_dir / "report.json").read_text())
    assert report["dataset"]["synthetic"] is True
    assert report["summary"]["findings_total"] > 0
    assert "Security Incident Summary" in (out_dir / "report.md").read_text()
    assert (out_dir / "report.html").read_text().startswith("<!DOCTYPE html>")
    summary = json.loads((out_dir / "run-summary.json").read_text())
    assert summary["artifacts"]["report_md"].endswith("report.md")
    assert "findings:" in result.stdout
    assert "artifacts:" in result.stdout


def test_run_fail_on_threshold_controls_exit_code(tmp_path):
    dataset = str(REPO_ROOT / "examples" / "events" / "auth.jsonl")
    ok = run_cli("run", "-i", dataset, "-o", str(tmp_path / "a"), "--fail-on", "none", "--quiet")
    assert ok.returncode == 0
    blocked = run_cli(
        "run", "-i", dataset, "-o", str(tmp_path / "b"), "--fail-on", "critical", "--quiet"
    )
    assert blocked.returncode == 2
    assert "fail-on=critical" in blocked.stderr
    below = run_cli(
        "run", "-i", dataset, "-o", str(tmp_path / "c"), "--fail-on", "critical", "--quiet",
        "--min-severity", "critical",
    )
    assert below.returncode == 2


def test_run_rejects_non_synthetic_input(tmp_path):
    dataset = tmp_path / "real.jsonl"
    dataset.write_text(
        json.dumps(
            {
                "timestamp": "2026-12-20T10:00:00Z",
                "synthetic": False,
                "message": "production event",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    rejected = run_cli("run", "-i", str(dataset), "-o", str(tmp_path / "x"))
    assert rejected.returncode == 1
    assert "synthetic" in rejected.stderr
    assert not (tmp_path / "x" / "run-summary.json").exists()


def test_allow_non_synthetic_flag_is_gone(tmp_path):
    dataset = tmp_path / "real.jsonl"
    dataset.write_text(
        json.dumps({"timestamp": "2026-12-20T10:00:00Z", "synthetic": False}) + "\n",
        encoding="utf-8",
    )
    result = run_cli(
        "run", "-i", str(dataset), "-o", str(tmp_path / "y"), "--allow-non-synthetic"
    )
    assert result.returncode == 2
    assert "unrecognized arguments" in result.stderr


def test_normalize_rejects_missing_or_false_marker(tmp_path):
    for name, record in (
        ("false", {"timestamp": "2026-12-20T10:00:00Z", "synthetic": False}),
        ("missing", {"timestamp": "2026-12-20T10:00:00Z"}),
    ):
        path = tmp_path / f"{name}.jsonl"
        path.write_text(json.dumps(record) + "\n", encoding="utf-8")
        result = run_cli("normalize", "-i", str(path), "-o", str(tmp_path / f"{name}-out.jsonl"))
        assert result.returncode == 1
        assert "synthetic" in result.stderr


def _canonical_event(synthetic: bool):
    return {
        "event_id": "evt-1",
        "timestamp": "2026-12-20T10:00:00Z",
        "source_type": "auth",
        "event_type": "login_failure",
        "synthetic": synthetic,
    }


@pytest.mark.parametrize("command", ["dedupe", "classify", "detect"])
def test_canonical_commands_reject_non_synthetic_events(tmp_path, command):
    path = tmp_path / "canonical.jsonl"
    path.write_text(json.dumps(_canonical_event(False)) + "\n", encoding="utf-8")
    result = run_cli(command, "-i", str(path), "-o", str(tmp_path / "out.jsonl"))
    assert result.returncode == 1
    assert "synthetic" in result.stderr


def test_normalize_stdin_and_stdout_round_trip():
    record = {
        "synthetic": True,
        "timestamp": "2026-12-20T10:00:00Z",
        "message": "hello from stdin",
    }
    result = run_cli("normalize", "-i", "-", "-o", "-", input_text=json.dumps(record) + "\n")
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout.strip().splitlines()[0])
    assert payload["source_type"] == "generic"
    assert payload["message"] == "hello from stdin"


def test_normalize_reports_errors_with_exit_code_one(tmp_path):
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"synthetic": true, "message": "no timestamp"}\n', encoding="utf-8")
    result = run_cli("normalize", "-i", str(bad), "-o", str(tmp_path / "out.jsonl"))
    assert result.returncode == 1
    assert "no timestamp" in result.stderr


def test_report_rerender(tmp_path):
    out_dir = tmp_path / "out"
    run = run_cli(
        "run",
        "-i",
        str(REPO_ROOT / "examples" / "events" / "ids.jsonl"),
        "-o",
        str(out_dir),
        "--quiet",
    )
    assert run.returncode == 0, run.stderr
    rendered = tmp_path / "report.md"
    result = run_cli(
        "report", "-i", str(out_dir / "report.json"), "-o", str(rendered), "--format", "markdown"
    )
    assert result.returncode == 0, result.stderr
    assert "Security Incident Summary" in rendered.read_text()


def test_no_redact_flag_is_gone(tmp_path):
    result = run_cli(
        "run",
        "-i",
        str(REPO_ROOT / "examples" / "events" / "cloud_audit.jsonl"),
        "-o",
        str(tmp_path / "out"),
        "--no-redact",
    )
    assert result.returncode == 2
    assert "unrecognized arguments" in result.stderr


def test_redaction_is_always_applied(tmp_path):
    out_dir = tmp_path / "out"
    result = run_cli(
        "run",
        "-i",
        str(REPO_ROOT / "examples" / "events" / "cloud_audit.jsonl"),
        "-o",
        str(out_dir),
        "--quiet",
    )
    assert result.returncode == 0, result.stderr
    events = (out_dir / "events.normalized.jsonl").read_text()
    assert "AKIAIOSFODNN7EXAMPLE" not in events
    summary = json.loads((out_dir / "run-summary.json").read_text())
    assert summary["redaction"]["enabled"] is True
    assert summary["redaction"]["total"] > 0


def test_invalid_dedupe_config_returns_error(tmp_path):
    result = run_cli(
        "dedupe",
        "-i",
        str(REPO_ROOT / "examples" / "events" / "auth.jsonl"),
        "-o",
        str(tmp_path / "out.jsonl"),
    )
    assert result.returncode == 1
    assert "error:" in result.stderr


def test_report_rejects_non_report_input(tmp_path):
    path = tmp_path / "not-report.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")
    result = run_cli("report", "-i", str(path), "-o", str(tmp_path / "out.md"))
    assert result.returncode == 1
    assert "error:" in result.stderr
