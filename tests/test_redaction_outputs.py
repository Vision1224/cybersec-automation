"""Negative regression tests: sensitive values never reach serialized outputs."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from conftest import REPO_ROOT

MARKERS = (
    "alice@example.com",
    "bob@example.com",
    "host-alice@example.com",
    "203.0.113.44",
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_" + "a" * 30,
    "Hunter2!",
)


def run_cli(*args, input_text=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "cybersec_automation", *args],
        input=input_text,
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        env=env,
    )


def _auth_records():
    records = []
    for minute in range(5):
        records.append(
            {
                "synthetic": True,
                "ts": f"2026-12-20T10:0{minute}:00Z",
                "user": "alice@example.com",
                "src": "203.0.113.44",
                "result": "failure",
                "service": "vpn",
                "host": "host-alice@example.com",
                "event_id": "AKIAIOSFODNN7EXAMPLE",
                "mfa": "token ghp_" + "a" * 30,
                "message": "failed login for alice@example.com password=Hunter2!",
            }
        )
    records.append(
        {
            "synthetic": True,
            "ts": "2026-12-20T10:10:00Z",
            "user": "alice@example.com",
            "src": "203.0.113.44",
            "result": "success",
            "service": "vpn",
            "host": "host-alice@example.com",
            "message": "login ok for alice@example.com",
        }
    )
    records.append(
        {
            "synthetic": True,
            "ts": "2026-12-20T10:11:00Z",
            "user": "bob@example.com",
            "src": "198.51.100.23",
            "result": "failure",
            "service": "sso",
            "host": "host-bob@example.com",
            "message": "failed login for bob@example.com",
        }
    )
    return records


def _write_jsonl(path: Path, records) -> None:
    path.write_text(
        "\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8"
    )


def _assert_absent(text: str, label: str) -> None:
    for marker in MARKERS:
        assert marker not in text, f"{label} leaked {marker!r}"


def _canonical_event() -> dict:
    return {
        "event_id": "AKIAIOSFODNN7EXAMPLE",
        "timestamp": "2026-12-20T10:00:00Z",
        "source": "test",
        "source_type": "auth",
        "event_type": "login_failure",
        "action": "login",
        "outcome": "failure",
        "severity": "medium",
        "user": "alice@example.com",
        "src_ip": "203.0.113.44",
        "host": "host-alice@example.com",
        "message": "failed login for alice@example.com password=Hunter2!",
        "attributes": {
            "token": "ghp_" + "a" * 30,
            "owner": "bob@example.com",
        },
        "synthetic": True,
    }


def test_run_outputs_carry_no_raw_sensitive_values(tmp_path):
    dataset = tmp_path / "events.jsonl"
    _write_jsonl(dataset, _auth_records())
    out_dir = tmp_path / "out"
    result = run_cli(
        "run", "-i", str(dataset), "-o", str(out_dir), "--redact-ips", "--quiet"
    )
    assert result.returncode == 0, result.stderr
    _assert_absent(result.stdout, "run stdout")
    _assert_absent(result.stderr, "run stderr")

    artifacts = sorted(path for path in out_dir.iterdir() if path.is_file())
    assert artifacts, "run produced no artifacts"
    for path in artifacts:
        _assert_absent(path.read_text(encoding="utf-8"), path.name)

    events = (out_dir / "events.normalized.jsonl").read_text(encoding="utf-8")
    assert "<ID:email:" in events
    assert "<ID:ipv4:" in events

    report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    ids = {finding["rule_id"] for finding in report["findings"]}
    assert "AUTH-001" in ids
    assert report["summary"]["incidents_total"] > 0
    users = {entity["value"] for entity in report["summary"]["top_users"]}
    assert len(users) >= 2, "stable pseudonyms must keep distinct users distinct"


def test_chained_commands_redact_their_outputs(tmp_path):
    raw = tmp_path / "raw.jsonl"
    _write_jsonl(raw, _auth_records())

    normalized = tmp_path / "normalized.jsonl"
    result = run_cli(
        "normalize", "-i", str(raw), "-o", str(normalized), "--redact-ips", "--quiet"
    )
    assert result.returncode == 0, result.stderr
    _assert_absent(normalized.read_text(encoding="utf-8"), "normalize output")

    canonical = tmp_path / "canonical.jsonl"
    _write_jsonl(canonical, [_canonical_event()] * 5)

    for command in ("dedupe", "classify"):
        target = tmp_path / f"{command}.jsonl"
        stats = tmp_path / f"{command}-stats.json"
        args = [command, "-i", str(canonical), "-o", str(target), "--redact-ips", "--quiet"]
        if command == "dedupe":
            args += ["--stats-out", str(stats)]
        result = run_cli(*args)
        assert result.returncode == 0, result.stderr
        _assert_absent(target.read_text(encoding="utf-8"), f"{command} output")
        if command == "dedupe":
            _assert_absent(stats.read_text(encoding="utf-8"), "dedupe stats")

    for fmt in ("json", "jsonl"):
        target = tmp_path / f"findings.{fmt}"
        result = run_cli(
            "detect",
            "-i",
            str(canonical),
            "-o",
            str(target),
            "--format",
            fmt,
            "--redact-ips",
            "--quiet",
        )
        assert result.returncode == 0, result.stderr
        _assert_absent(target.read_text(encoding="utf-8"), f"detect {fmt} output")


def test_report_rerender_redacts_injected_values(tmp_path):
    dataset = tmp_path / "events.jsonl"
    _write_jsonl(dataset, _auth_records())
    out_dir = tmp_path / "out"
    result = run_cli(
        "run", "-i", str(dataset), "-o", str(out_dir), "--redact-ips", "--quiet"
    )
    assert result.returncode == 0, result.stderr

    report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    report["findings"][0]["rule_name"] = "alice@example.com password=Hunter2!"
    report["incidents"][0]["title"] = "203.0.113.44 token ghp_" + "a" * 30
    report["summary"]["top_users"] = [{"value": "bob@example.com", "count": 1}]
    injected = tmp_path / "injected.json"
    injected.write_text(json.dumps(report), encoding="utf-8")

    for fmt in ("json", "markdown", "html"):
        target = tmp_path / f"rendered.{fmt}"
        result = run_cli(
            "report",
            "-i",
            str(injected),
            "-o",
            str(target),
            "--format",
            fmt,
            "--redact-ips",
            "--quiet",
        )
        assert result.returncode == 0, result.stderr
        _assert_absent(target.read_text(encoding="utf-8"), f"report {fmt}")


def test_error_diagnostics_redact_record_values(tmp_path):
    bad = tmp_path / "bad.jsonl"
    _write_jsonl(
        bad,
        [
            {
                "synthetic": True,
                "timestamp": "alice@example.com",
                "message": "password=Hunter2!",
            }
        ],
    )
    result = run_cli("normalize", "-i", str(bad), "-o", str(tmp_path / "out.jsonl"))
    assert result.returncode == 1
    _assert_absent(result.stderr, "error diagnostics")


def test_summary_and_console_outputs_stay_clean(tmp_path):
    dataset = tmp_path / "events.jsonl"
    _write_jsonl(dataset, _auth_records())
    out_dir = tmp_path / "out"
    result = run_cli("run", "-i", str(dataset), "-o", str(out_dir), "--redact-ips")
    assert result.returncode == 0, result.stderr
    _assert_absent(result.stdout, "console summary")
    _assert_absent(result.stderr, "console diagnostics")
    _assert_absent(
        (out_dir / "run-summary.json").read_text(encoding="utf-8"), "run summary"
    )
