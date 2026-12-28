"""Credential headers in less common forms. Fake values only."""

from __future__ import annotations

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

HIDDEN = [
    ("header X-Auth-Token FakeHa9value sent", "FakeHa9value"),
    ("Ocp-Apim-Subscription-Key: FakeHa13value", "FakeHa13value"),
    ("X-Api-Key%3A%20FakeHa15value", "FakeHa15value"),
    ("Authorization: Bearer: FakeAa2Token12345", "FakeAa2Token12345"),
    ('authorization: "Bearer FakeAa4Token12345"', "FakeAa4Token12345"),
    ("Authorization: HOBA result=FakeAa6", "FakeAa6"),
    ("x-api-key:FakeHa2value", "FakeHa2value"),
    ("X-Goog-Api-Key: FakeGoog12345", "FakeGoog12345"),
    # Any Authorization scheme carries a credential, not only the registered ones.
    ("Authorization: CustomScheme FakeUnknown1", "FakeUnknown1"),
    ("Authorization: SomeNewAuth FakeUnknown2", "FakeUnknown2"),
    ("Proxy-Authorization: Whatever FakeUnknown3", "FakeUnknown3"),
    ("X-Authorization: CustomScheme FakeUnknown4", "FakeUnknown4"),
    ("Authorization: CustomScheme short1", "short1"),
    ("upstream sent Authorization: CustomScheme FakeUnknown5 to the gateway", "FakeUnknown5"),
    ('curl -H "Authorization: CustomScheme FakeUnknown6" https://h.example', "FakeUnknown6"),
    # Everything after an unknown scheme is the credential.
    ("Authorization: CustomScheme 987654321", "987654321"),
    (
        "Authorization: CustomScheme id=FakeId123 signature=FakeSig456789",
        "FakeSig456789",
    ),
    ("Authorization: FakeStandalone123", "FakeStandalone123"),
    ("Authorization: CustomScheme Q9", "Q9"),
    ("Proxy-Authorization: Whatever 246813579", "246813579"),
    # Equals sign instead of a colon.
    ("Authorization=Weird abcdef123456", "abcdef123456"),
    ("Authorization=Bearer FakeEquals1", "FakeEquals1"),
    ("Authorization=FakeEquals2", "FakeEquals2"),
    ("Proxy-Authorization=Weird FakeEquals3", "FakeEquals3"),
    ("X-Authorization=Weird FakeEquals4", "FakeEquals4"),
    ("Authorization%3DWeird FakeEquals5", "FakeEquals5"),
]

UNCHANGED = [
    "X-Auth-Token header missing",
    "X-Api-Key header is required",
    "Authorization: required for /admin",
    "Authorization: Basic realm required",
    "Authorization=denied",
    "Authorization=required for /admin",
    "Authorization=see docs",
    "Proxy-Authorization=denied",
]


def _redact(text: str) -> str:
    return Redactor(RedactionPolicy.default(), salt="t").redact_text(text)[0]


@pytest.mark.parametrize(("text", "secret"), HIDDEN, ids=[t for t, _ in HIDDEN])
def test_header_secret_is_hidden(text, secret):
    out = _redact(text)
    assert secret not in out
    assert _redact(out) == out


@pytest.mark.parametrize("text", UNCHANGED)
def test_header_harmless_is_kept(text):
    assert _redact(text) == text


@pytest.mark.parametrize(
    "text",
    [
        'curl -H "X-Api-Key: FakeHa6value" https://h.example',
        "curl -H 'Authorization: Bearer FakeTok12345' https://h.example",
    ],
)
def test_quoted_header_keeps_the_rest_of_the_command(text):
    out = _redact(text)
    assert "Fake" not in out
    assert out.endswith(text[-len("' https://h.example"):])
