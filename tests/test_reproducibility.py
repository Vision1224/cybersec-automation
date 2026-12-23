"""Reproducible demonstrations: fixed inputs and SOURCE_DATE_EPOCH give identical bytes."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone

from conftest import FIXTURES, REPO_ROOT

EVENTS = str(FIXTURES / "mixed.jsonl")
PINNED_EPOCH = "1797757200"  # 2026-12-20T09:00:00Z
ARTIFACTS = (
    "events.normalized.jsonl",
    "events.unique.jsonl",
    "findings.json",
    "incidents.json",
    "report.json",
    "report.md",
    "report.html",
    "run-summary.json",
)


def run_cli(*args, env_extra=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env.pop("SOURCE_DATE_EPOCH", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "cybersec_automation", *args],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        env=env,
        check=False,
    )


def _run_into(tmp_path, name, epoch=PINNED_EPOCH):
    out = tmp_path / name
    result = run_cli(
        "run",
        "-i",
        EVENTS,
        "-o",
        str(out),
        "--rules",
        "config/rules.json",
        "--profile",
        "config/severity_profile.json",
        "--redaction-config",
        "config/redaction_policy.json",
        "--formats",
        "json,markdown,html",
        "--quiet",
        env_extra={"SOURCE_DATE_EPOCH": epoch} if epoch else None,
    )
    assert result.returncode == 0, result.stderr
    return out


def test_repeated_runs_are_byte_identical(tmp_path):
    first = _run_into(tmp_path, "first")
    second = _run_into(tmp_path, "second")
    for name in ARTIFACTS:
        assert (first / name).read_bytes() == (second / name).read_bytes(), name


def test_generated_at_follows_source_date_epoch(tmp_path):
    out = _run_into(tmp_path, "pinned")
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["generated_at"] == "2026-12-20T09:00:00Z"
    summary = json.loads((out / "run-summary.json").read_text(encoding="utf-8"))
    assert summary["generated_at"] == "2026-12-20T09:00:00Z"


def test_epoch_is_the_only_difference_between_runs(tmp_path):
    early = _run_into(tmp_path, "early", epoch="1797757200")
    late = _run_into(tmp_path, "late", epoch="1797843600")
    early_report = json.loads((early / "report.json").read_text(encoding="utf-8"))
    late_report = json.loads((late / "report.json").read_text(encoding="utf-8"))
    assert early_report.pop("generated_at") == "2026-12-20T09:00:00Z"
    assert late_report.pop("generated_at") == "2026-12-21T09:00:00Z"
    assert early_report == late_report
    for name in ("events.normalized.jsonl", "events.unique.jsonl", "findings.json"):
        assert (early / name).read_bytes() == (late / name).read_bytes(), name


def test_default_run_timestamp_is_current_utc(tmp_path):
    out = _run_into(tmp_path, "live", epoch=None)
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    generated = datetime.strptime(
        report["generated_at"], "%Y-%m-%dT%H:%M:%SZ"
    ).replace(tzinfo=timezone.utc)
    delta = abs((datetime.now(tz=timezone.utc) - generated).total_seconds())
    assert delta < 300, report["generated_at"]


def test_committed_example_artifacts_match_a_fresh_run(tmp_path):
    fresh = _run_into(tmp_path, "fresh")
    committed = REPO_ROOT / "examples" / "output"
    for name in ARTIFACTS:
        assert (committed / name).read_bytes() == (fresh / name).read_bytes(), (
            name,
            "run 'bash examples/demo.sh' to refresh committed artifacts",
        )


def test_demo_check_mode_succeeds():
    result = subprocess.run(
        ["bash", str(REPO_ROOT / "examples" / "demo.sh"), "--check"],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "reproducible" in result.stdout
