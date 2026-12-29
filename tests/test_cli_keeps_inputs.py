"""No command may write an artifact over the file it is reading."""

from __future__ import annotations

from pathlib import Path

import pytest
from cybersec_automation.cli import main

EVENTS = Path(__file__).resolve().parents[1] / "examples" / "events" / "mixed.jsonl"


@pytest.fixture
def raw(tmp_path):
    path = tmp_path / "raw.jsonl"
    path.write_bytes(EVENTS.read_bytes())
    return path


@pytest.fixture
def canonical(tmp_path, raw):
    path = tmp_path / "canonical.jsonl"
    assert main(["normalize", "-i", str(raw), "-o", str(path), "--quiet"]) == 0
    return path


def _refused(argv, path, capsys):
    before = path.read_bytes()
    assert main(argv) == 1
    assert "refusing to overwrite input" in capsys.readouterr().err
    assert path.read_bytes() == before


def test_normalize(raw, capsys):
    _refused(["normalize", "-i", str(raw), "-o", str(raw)], raw, capsys)


@pytest.mark.parametrize("command", ["dedupe", "classify", "detect"])
def test_event_commands(command, canonical, capsys):
    _refused([command, "-i", str(canonical), "-o", str(canonical)], canonical, capsys)


def test_dedupe_stats(canonical, tmp_path, capsys):
    out = tmp_path / "unique.jsonl"
    _refused(
        ["dedupe", "-i", str(canonical), "-o", str(out), "--stats-out", str(canonical)],
        canonical,
        capsys,
    )
    assert not out.exists()


def test_report(raw, tmp_path, capsys):
    out = tmp_path / "out"
    assert main(["run", "-i", str(raw), "-o", str(out), "--quiet"]) == 0
    report = out / "report.json"
    _refused(["report", "-i", str(report), "-o", str(report)], report, capsys)


@pytest.mark.parametrize("name", ["events.normalized.jsonl", "report.json", "run-summary.json"])
def test_run(name, tmp_path, capsys):
    source = tmp_path / name
    source.write_bytes(EVENTS.read_bytes())
    _refused(["run", "-i", str(source), "-o", str(tmp_path)], source, capsys)
    assert [p.name for p in tmp_path.iterdir()] == [name]
