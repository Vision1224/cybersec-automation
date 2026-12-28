"""Secrets printed as Python dicts, lists and tuples (quoted keys). Fake values only.

These forms were hidden at 89bd478 and 964035c and leaked from 13f895f on.
"""

from __future__ import annotations

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

HIDDEN = [
    ("{'password': 'FakePy1'}", "FakePy1"),
    ("{'token': 'FakePy2'}", "FakePy2"),
    ("{'api_key': 'FakePy3'}", "FakePy3"),
    ("{'X-Api-Key': 'FakePy4'}", "FakePy4"),
    ("headers={'X-Auth-Token': 'FakePy5'}", "FakePy5"),
    ("[('x-auth-token', 'FakePy6')]", "FakePy6"),
    ("{'password': \"FakePy7\"}", "FakePy7"),
    ("{\"password\": 'FakePy8'}", "FakePy8"),
    ('log x {"password": "FakeQ1"} y', "FakeQ1"),
    ('log "password": "FakeQ2"', "FakeQ2"),
    ("log 'password'='FakeQ3'", "FakeQ3"),
    ("{'user': 'a', 'password': 'FakePyA'}", "FakePyA"),
    ("{'password': FakeBare1, 'u': 2}", "FakeBare1"),
]

UNCHANGED = [
    "{'password_policy': 'strict'}",
    "('password', 'required')",
    "'password': ''",
    "[('password', None)]",
    "{'pass': 3}",
    "{'user': 'alice', 'role': 'admin'}",
]


def _redact(text: str) -> str:
    return Redactor(RedactionPolicy.default(), salt="t").redact_text(text)[0]


@pytest.mark.parametrize(("text", "secret"), HIDDEN, ids=[t for t, _ in HIDDEN])
def test_quoted_key_secret_is_hidden(text, secret):
    out = _redact(text)
    assert secret not in out
    assert _redact(out) == out


@pytest.mark.parametrize("text", UNCHANGED)
def test_quoted_key_harmless_value_is_kept(text):
    assert _redact(text) == text


def test_container_survives_after_unquoted_value():
    out = _redact("{'password': FakeBare1, 'u': 2}")
    assert out.endswith(", 'u': 2}")
