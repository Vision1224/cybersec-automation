"""Quoted and escaped password arguments, and every Slack webhook form."""

from __future__ import annotations

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor


@pytest.mark.parametrize(
    "line",
    [
        'mysql -p"abc Zq81fake" db',
        "mysql -p'abc Zq81fake' db",
        'mysql -p"ab\\"Zq81fake" db',
        'mysql -u root -p"abc Zq81fake" db',
        "mysql -pab\\ Zq81fake db",
        'mysqldump -p"abc Zq81fake',
        'sshpass -p "ab\\"Zq81fake" ssh host',
        'sshpass -p"abc Zq81fake" ssh host',
        'curl -u "bob:ab\\"Zq81fake" https://host',
        'curl --user="bob:abc Zq81fake" https://host',
        "https://hooks.slack.com/services/T000/B000/Zq81fake",
        "https://hooks.slack.com/workflows/T000/B000/Zq81fake",
        "https://hooks.slack.com/triggers/T000/123/Zq81fake",
    ],
)
def test_secret_is_hidden_and_redaction_is_stable(line):
    redactor = Redactor(RedactionPolicy.default())
    once = redactor.redact_text(line)[0]
    assert "Zq81fake" not in once
    assert redactor.redact_text(once)[0] == once


@pytest.mark.parametrize(
    "line",
    ["mysql -u root -h db prod", "curl -s https://host"],
)
def test_ordinary_commands_are_unchanged(line):
    assert Redactor(RedactionPolicy.default()).redact_text(line)[0] == line
