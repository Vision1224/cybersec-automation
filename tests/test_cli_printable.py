"""Untrusted file names and rule names cannot add lines or send terminal sequences."""

from __future__ import annotations

from pathlib import Path

import pytest
from cybersec_automation.cli import main
from cybersec_automation.util import printable

EVENTS = Path(__file__).resolve().parents[1] / "examples" / "events" / "auth.jsonl"
FORGED = "x\n\nfindings: 0\x1b[2J\r"


def _clean(text):
    assert "\x1b" not in text and "\r" not in text
    assert not any(line.startswith("findings: 0") for line in text.splitlines())


def _hostile(tmp_path, content):
    target = tmp_path / f"{FORGED}.jsonl"
    try:
        target.write_text(content, encoding="utf-8")
    except OSError:
        pytest.skip("this file system refuses the name")
    return str(target)


def test_run_summary_and_errors_stay_on_one_line(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    good = _hostile(tmp_path, EVENTS.read_text(encoding="utf-8"))
    assert main(["run", "--input", good, "--out-dir", str(tmp_path / FORGED) + "-out"]) == 0
    captured = capsys.readouterr()
    _clean(captured.out)
    _clean(captured.err)
    assert main(["detect", "--input", good]) == 1
    _clean(capsys.readouterr().err)


def test_unknown_arguments_stay_on_one_line(capsys):
    with pytest.raises(SystemExit):
        main(["detect", "--" + FORGED])
    _clean(capsys.readouterr().err)


def test_printable_keeps_ordinary_text():
    ordinary = "می\u200cشود a\u00a0b 👩\u200d💻"
    assert printable(ordinary) == ordinary
    assert printable("a\r\n\tb\x1b\x9b\u202e\udcff") == r"a b\x1b\x9b\u202e\udcff"
