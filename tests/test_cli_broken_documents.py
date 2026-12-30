"""A broken or hostile document ends in one error line, never a traceback."""

from __future__ import annotations

import pytest
from cybersec_automation.cli import main

DEEP = "[" * 100000


def _one_error(capsys):
    err = capsys.readouterr().err
    assert err.startswith("error: ") and err.count("\n") == 1, err[:400]
    return err


@pytest.mark.parametrize(
    "argv",
    [
        ["run", "-i", "deep.json"],
        ["detect", "-i", "deep.json"],
        ["report", "-i", "deep.json"],
        ["rules", "validate", "--rules", "deep.json"],
    ],
)
def test_deeply_nested_json(argv, tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "deep.json").write_text(DEEP, encoding="utf-8")
    assert main(argv) == 1
    assert "nested too deeply" in _one_error(capsys)


@pytest.mark.parametrize(
    "text",
    [
        "rules:\n  - id: [a\n",
        "a: !!python/name:os.system\n",
        "rules: '\u202e\n",
        DEEP,
        "a: !!bool abc\n",
        "a: !!timestamp abc\n",
        "a: !!int ''\n",
    ],
)
def test_broken_yaml_rules(text, tmp_path, capsys, monkeypatch):
    pytest.importorskip("yaml")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "bad.yaml").write_text(text, encoding="utf-8")
    assert main(["rules", "validate", "--rules", "bad.yaml"]) == 1
    assert "\u202e" not in _one_error(capsys)


RULE = (
    '{"id": "r1", "name": "n", "kind": "threshold", "severity": "low", '
    '"threshold": 2, "group_by": ["user"], "condition": {"field": "action", "op": "eq", "value": "x"}%s}'
)


@pytest.mark.parametrize(
    "document",
    [
        '{"rules": [%s]}' % (RULE % ', "tags": 5'),
        '{"rules": [%s]}' % (RULE % ', "max_findings": null'),
        '{"rules": [%s]}' % (RULE % ', "window_seconds": []'),
        '{"rules": [%s]}' % (RULE % ', "max_findings": 1e999'),
        '{"metadata": 5, "rules": [%s]}' % (RULE % ""),
        '{"metadata": [1], "rules": [%s]}' % (RULE % ""),
    ],
)
def test_wrong_value_types_in_rules(document, tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "rules.json").write_text(document, encoding="utf-8")
    assert main(["rules", "validate", "--rules", "rules.json"]) == 1
    assert "invalid rules document" in _one_error(capsys)


def test_the_rule_used_above_is_otherwise_valid(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "rules.json").write_text('{"rules": [%s]}' % (RULE % ""), encoding="utf-8")
    assert main(["rules", "validate", "--rules", "rules.json"]) == 0
