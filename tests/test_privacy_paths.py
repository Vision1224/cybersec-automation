"""Privacy gates: shareable path labels and no absolute-path leakage in artifacts."""

from __future__ import annotations

import json
import os
import subprocess
import sys

from cybersec_automation.util import display_path

from conftest import FIXTURES, REPO_ROOT

EVENTS = str(FIXTURES / "mixed.jsonl")


def run_cli(*args, cwd=None, env_extra=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["SOURCE_DATE_EPOCH"] = "1797757200"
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


def test_display_path_relative_inside_working_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    nested = tmp_path / "data" / "events.jsonl"
    nested.parent.mkdir()
    nested.write_text("", encoding="utf-8")
    assert display_path(str(nested)) == os.path.join("data", "events.jsonl")
    assert display_path("data/events.jsonl") == os.path.join("data", "events.jsonl")


def test_display_path_outside_working_directory_uses_basename(tmp_path, monkeypatch):
    work = tmp_path / "client-secret-project" / "run"
    work.mkdir(parents=True)
    other = tmp_path / "elsewhere" / "events.jsonl"
    other.parent.mkdir()
    other.write_text("", encoding="utf-8")
    monkeypatch.chdir(work)
    assert display_path(str(other)) == "events.jsonl"


def test_display_path_uses_home_notation(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    assert display_path(str(home / "cases" / "events.jsonl")) == "~/cases/events.jsonl"
    assert display_path(str(home / "cases" / "events.jsonl"), base=str(home)) == os.path.join(
        "cases", "events.jsonl"
    )


def test_display_path_keeps_stdin_marker():
    assert display_path("-") == "-"


def test_run_summary_paths_are_relative_and_shareable(tmp_path):
    out = tmp_path / "out"
    input_path = tmp_path / "events.jsonl"
    input_path.write_text((FIXTURES / "mixed.jsonl").read_text(encoding="utf-8"), encoding="utf-8")
    result = run_cli("run", "-i", str(input_path), "-o", str(out), "--quiet")
    assert result.returncode == 0, result.stderr

    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    summary = json.loads((out / "run-summary.json").read_text(encoding="utf-8"))
    assert report["dataset"]["input"] == "events.jsonl"
    assert summary["input"] == "events.jsonl"
    for name, value in summary["artifacts"].items():
        assert "/" not in value and "\\" not in value, (name, value)
        assert value in {
            "events.normalized.jsonl",
            "events.unique.jsonl",
            "findings.json",
            "incidents.json",
            "report.json",
            "report.md",
            "report.html",
            "run-summary.json",
        }, (name, value)


def test_absolute_paths_never_reach_artifacts(tmp_path):
    out = tmp_path / "private-client-workdir" / "out"
    result = run_cli("run", "-i", EVENTS, "-o", str(out), "--quiet")
    assert result.returncode == 0, result.stderr
    marker = str(tmp_path)
    for path in out.iterdir():
        text = path.read_text(encoding="utf-8")
        assert marker not in text, path.name
        assert "private-client-workdir" not in text, path.name


def test_email_in_input_path_is_redacted(tmp_path):
    folder = tmp_path / "alice.analyst@example.com"
    folder.mkdir()
    input_path = folder / "events.jsonl"
    input_path.write_text((FIXTURES / "auth.jsonl").read_text(encoding="utf-8"), encoding="utf-8")
    out = tmp_path / "out"
    result = run_cli("run", "-i", str(input_path), "-o", str(out), "--quiet")
    assert result.returncode == 0, result.stderr
    report_text = (out / "report.json").read_text(encoding="utf-8")
    summary_text = (out / "run-summary.json").read_text(encoding="utf-8")
    assert "alice.analyst@example.com" not in report_text
    assert "alice.analyst@example.com" not in summary_text


def test_home_directory_is_shown_as_tilde(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    (home / "events.jsonl").write_text(
        (FIXTURES / "mixed.jsonl").read_text(encoding="utf-8"), encoding="utf-8"
    )
    work = tmp_path / "work"
    work.mkdir()
    out = tmp_path / "out"
    result = run_cli(
        "run",
        "-i",
        "~/events.jsonl",
        "-o",
        str(out),
        "--quiet",
        env_extra={"HOME": str(home), "USERPROFILE": str(home)},
        cwd=work,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["dataset"]["input"] == "~/events.jsonl"
    assert str(home) not in json.dumps(report)
