"""An empty log must not pass silently as a clean one."""

from __future__ import annotations

import pytest
from cybersec_automation.cli import main

WARNING = "warning: no records"


def _args(command: str, source, tmp_path) -> list:
    if command == "run":
        return [command, "-i", str(source), "-o", str(tmp_path / "out")]
    return [command, "-i", str(source), "-o", str(tmp_path / "out.json")]


@pytest.mark.parametrize("command", ["run", "normalize", "dedupe", "classify", "detect"])
@pytest.mark.parametrize("content", ["", "\n\n", "# only a comment\n", "[]", '{"events": []}'])
def test_empty_input_warns_even_when_quiet(command, content, tmp_path, capsys) -> None:
    source = tmp_path / "events.jsonl"
    source.write_text(content, encoding="utf-8")
    assert main(_args(command, source, tmp_path) + ["--quiet"]) == 0
    assert WARNING in capsys.readouterr().err


def test_input_with_records_does_not_warn(tmp_path, capsys) -> None:
    events = tmp_path / "events.jsonl"
    assert main(["generate", "-o", str(events)]) == 0
    capsys.readouterr()
    assert main(["run", "-i", str(events), "-o", str(tmp_path / "out"), "--quiet"]) == 0
    assert WARNING not in capsys.readouterr().err


def test_redacted_file_name_keeps_the_whole_warning(tmp_path, capsys) -> None:
    source = tmp_path / "it's password=Hunter2xyz99"
    source.write_text("", encoding="utf-8")
    assert main(["detect", "-i", str(source), "-o", str(tmp_path / "out.json"), "--quiet"]) == 0
    err = capsys.readouterr().err
    assert "Hunter2xyz99" not in err
    assert "nothing was analyzed" in err


def test_warning_stays_off_stdout_without_stderr(tmp_path, capsys, monkeypatch) -> None:
    source = tmp_path / "events.jsonl"
    source.write_text("", encoding="utf-8")
    monkeypatch.setattr("sys.stderr", None)
    assert main(["detect", "-i", str(source), "--quiet"]) == 0
    assert WARNING not in capsys.readouterr().out
