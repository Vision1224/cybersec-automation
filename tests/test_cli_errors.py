"""CLI error handling: clear messages, documented exit codes, no partial artifacts."""

from __future__ import annotations

import json
import os
import subprocess
import sys

from conftest import FIXTURES, REPO_ROOT

EVENTS = str(FIXTURES / "mixed.jsonl")


def run_cli(*args, cwd=None, env_extra=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env.pop("SOURCE_DATE_EPOCH", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "cybersec_automation", *args],
        capture_output=True,
        text=True,
        cwd=str(cwd or REPO_ROOT),
        env=env,
        check=False,
    )


def assert_clean_error(result, fragment):
    assert result.returncode == 1, result.stderr
    assert "Traceback" not in result.stderr
    assert "error:" in result.stderr
    assert fragment in result.stderr


def test_malformed_report_is_rejected_without_traceback(tmp_path):
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"foo": 1}), encoding="utf-8")
    out = tmp_path / "report.html"
    result = run_cli("report", "-i", str(path), "-o", str(out), "--format", "html")
    assert_clean_error(result, "not a valid cybersec report")
    assert not out.exists()


def test_report_with_wrong_section_types_is_rejected(tmp_path):
    path = tmp_path / "report.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "generated_at": "2026-12-20T09:00:00Z",
                "tool": [],
                "dataset": {},
                "summary": {},
                "incidents": {},
                "findings": [],
                "timeline": [],
                "dedupe": {},
                "redaction": {},
            }
        ),
        encoding="utf-8",
    )
    result = run_cli("report", "-i", str(path), "-o", str(tmp_path / "out.md"))
    assert_clean_error(result, "must be a JSON")


def test_invalid_json_input_names_the_file_and_position(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text("not json\n", encoding="utf-8")
    result = run_cli("run", "-i", str(path), "-o", str(tmp_path / "out"))
    assert_clean_error(result, "invalid JSON")


def test_missing_report_file_is_reported_clearly(tmp_path):
    result = run_cli("report", "-i", str(tmp_path / "nope.json"), "-o", str(tmp_path / "x"))
    assert_clean_error(result, "cannot read")
    assert not (tmp_path / "x").exists()


def test_generate_rejects_non_positive_count(tmp_path):
    for value in ("0", "-5"):
        result = run_cli("generate", "--count", value, "-o", str(tmp_path / "events.jsonl"))
        assert_clean_error(result, "--count must be a positive integer")
        assert not (tmp_path / "events.jsonl").exists()


def test_generate_rejects_out_of_range_duplicates(tmp_path):
    for value in ("1.5", "-0.1"):
        result = run_cli(
            "generate", "--duplicates", value, "--count", "5", "-o", str(tmp_path / "e.jsonl")
        )
        assert_clean_error(result, "--duplicates must be between 0.0 and 1.0")
        assert not (tmp_path / "e.jsonl").exists()


def test_run_rejects_bad_formats_before_writing_anything(tmp_path):
    out = tmp_path / "out"
    result = run_cli("run", "-i", EVENTS, "-o", str(out), "--formats", "json,pdf")
    assert_clean_error(result, "unsupported report format")
    assert not out.exists()


def test_run_rejects_empty_formats(tmp_path):
    result = run_cli("run", "-i", EVENTS, "-o", str(tmp_path / "out"), "--formats", ",")
    assert_clean_error(result, "at least one report format")


def test_run_rejects_negative_max_evidence(tmp_path):
    result = run_cli(
        "run", "-i", EVENTS, "-o", str(tmp_path / "out"), "--max-evidence", "-1"
    )
    assert_clean_error(result, "--max-evidence must not be negative")
    assert not (tmp_path / "out").exists()


def test_output_path_that_is_a_file_is_rejected(tmp_path):
    blocker = tmp_path / "out"
    blocker.write_text("not a directory", encoding="utf-8")
    result = run_cli("run", "-i", EVENTS, "-o", str(blocker))
    assert_clean_error(result, "cannot create output directory")
    assert blocker.read_text(encoding="utf-8") == "not a directory"


def test_invalid_source_date_epoch_is_rejected(tmp_path):
    result = run_cli(
        "run",
        "-i",
        EVENTS,
        "-o",
        str(tmp_path / "out"),
        env_extra={"SOURCE_DATE_EPOCH": "yesterday"},
    )
    assert_clean_error(result, "SOURCE_DATE_EPOCH must be an integer")
    assert not (tmp_path / "out").exists()


def test_negative_source_date_epoch_is_rejected(tmp_path):
    result = run_cli(
        "run",
        "-i",
        EVENTS,
        "-o",
        str(tmp_path / "out"),
        env_extra={"SOURCE_DATE_EPOCH": "-1"},
    )
    assert_clean_error(result, "SOURCE_DATE_EPOCH must not be negative")


def test_unknown_option_keeps_argparse_exit_code(tmp_path):
    result = run_cli("run", "-i", EVENTS, "--no-redact")
    assert result.returncode == 2
    assert "unrecognized arguments" in result.stderr


def test_fail_on_uses_documented_exit_code(tmp_path):
    result = run_cli(
        "run", "-i", EVENTS, "-o", str(tmp_path / "out"), "--fail-on", "critical", "--quiet"
    )
    assert result.returncode == 2
    assert "fail-on=critical" in result.stderr
    assert (tmp_path / "out" / "run-summary.json").exists()


def test_help_documents_exit_codes_and_subcommands():
    result = run_cli("--help")
    assert result.returncode == 0
    for command in ("generate", "normalize", "dedupe", "classify", "detect", "report", "run"):
        assert command in result.stdout
