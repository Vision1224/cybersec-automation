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
        "sshpass -pZq81fake ssh u@h \"mkdir -p\"",
        "sshpass -pZq81fake ssh -p\"22\" u@h",
        "sshpass -pZq81fake ssh -p 22 u@h",
        "mysql -uroot -pZq81fake mydb -e \"source mkdir -p\"",
        "mysql -h db -pZq81fake -e \"x\" -p\"y\"",
        "curl -u admin:'Zq81fake' https://h",
        'curl -u admin:"abc Zq81fake" https://h',
        'curl -u "$USER":"Zq81fake" https://h',
        'curl -su "bob:Zq81fake" https://h',
        "mysql -pab\\;Zq81fake db",
        "mysql -pab\\&Zq81fake db",
        "mysql -pab\\,Zq81fake db",
        "mysql -p'it'\\''Zq81fake' db",
        "sshpass -p 'it'\\''Zq81fake' ssh h",
        'mysql "-pabc Zq81fake" db',
        "https://hooks.slack-gov.com/services/T0/B0/Zq81fake",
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


@pytest.mark.parametrize(
    "line",
    [
        "mysql -pab|Zq81fake",
        "sshpass -p ab|Zq81fake ssh u@h",
        "curl -u admin:ab|Zq81fake http://x",
        "bash -c \"mysql -p'Zq81fake' db\"",
        "ssh db1 \"mysql -p'Zq81fake' db\"",
        "x=$(curl -u admin:'Zq81fake' http://x)",
        "(mysql -p'Zq81fake')",
        "can't connect: mysql -p'Zq81fake'",
        "cmd=mysql -p'Zq81fake'",
        "echo hi|mysql -p'abc Zq81fake'",
    ],
)
def test_wrapped_and_piped_commands(line):
    redactor = Redactor(RedactionPolicy.default())
    once = redactor.redact_text(line)[0]
    assert "Zq81fake" not in once
    assert redactor.redact_text(once)[0] == once


@pytest.mark.parametrize(
    "line",
    [
        '"mysql" -pZq81fake',
        '"/usr/bin/mysql" -u root -pZq81fake',
        "mysql '-pMysqlZq81fake'",
        'mysql "-pcurlZq81fake"',
        "sshpass -p a'b Zq81fake' ssh h",
        "curl -u a:b'c Zq81fake' x",
    ],
)
def test_quoted_words_that_name_a_program(line):
    assert "Zq81fake" not in Redactor(RedactionPolicy.default()).redact_text(line)[0]
