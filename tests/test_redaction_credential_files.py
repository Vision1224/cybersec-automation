"""Credential file lines and Java system properties. Fake values only."""

from __future__ import annotations

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

HIDDEN = [
    ("machine h login u password FakeNa1", "FakeNa1"),
    ("default login anonymous password FakeNa3", "FakeNa3"),
    ("db.example.com:5432:app:user:FakePa1", "FakePa1"),
    ("*:*:*:postgres:FakePa2", "FakePa2"),
    ("-Djavax.net.ssl.keyStorePassword=FakeSa3", "FakeSa3"),
    ("java -Dfoo=bar -Dspring.datasource.password=FakeSa4 -jar app.jar", "FakeSa4"),
]

UNCHANGED = [
    "10:30:00:INFO:started",
    "a:1:b:c:d e",
    "machine h login u",
    "-Dfile.encoding=UTF-8",
]


def _redact(text: str) -> str:
    return Redactor(RedactionPolicy.default(), salt="t").redact_text(text)[0]


@pytest.mark.parametrize(("text", "secret"), HIDDEN, ids=[t for t, _ in HIDDEN])
def test_credential_line_secret_is_hidden(text, secret):
    out = _redact(text)
    assert secret not in out
    assert _redact(out) == out


@pytest.mark.parametrize("text", UNCHANGED)
def test_credential_line_harmless_is_kept(text):
    assert _redact(text) == text


def test_java_property_keeps_the_rest_of_the_command():
    out = _redact("java -Dspring.datasource.password=FakeSa4 -jar app.jar")
    assert out.endswith(" -jar app.jar")
