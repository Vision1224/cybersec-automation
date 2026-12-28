from __future__ import annotations

import pytest
from cybersec_automation.redact import Redactor


@pytest.mark.parametrize(
    "text, secret",
    [
        ("redis-cli -a SECRET", "SECRET"),
        ("redis-cli -h my-app -a SECRET", "SECRET"),
        ("redis-cli -aSECRET", "SECRET"),
        ('redis-cli -a "quoted secret"', "quoted secret"),
        ("redis-cli -a'quoted-secret'", "quoted-secret"),
        ("openssl enc -k SECRET", "SECRET"),
        ("openssl enc -in my-key.pem -k SECRET", "SECRET"),
        ("openssl enc -kSECRET", "SECRET"),
        ('openssl enc -k "quoted secret"', "quoted secret"),
        ("openssl enc -K deadbeef0123456789", "deadbeef0123456789"),
        ("openssl enc -pass pass:SECRET", "SECRET"),
        ("openssl enc -pass pass:PASS_SECRET -K deadbeef0123456789", "PASS_SECRET"),
        ("openssl enc -pass pass:PASS_SECRET -K deadbeef0123456789", "deadbeef0123456789"),
        ("openssl enc -pass pass:'quoted secret'", "quoted secret"),
    ],
)
def test_command_specific_secret_flags_are_redacted(text, secret):
    redacted, counts = Redactor().redact_text(text)

    assert secret not in redacted
    assert "<REDACTED:" in redacted
    assert counts


@pytest.mark.parametrize(
    "text",
    [
        "ls -a SECRET",
        "curl -k SECRET",
        "tar -a SECRET",
    ],
)
def test_short_flags_in_other_commands_are_left_alone(text):
    redacted, counts = Redactor().redact_text(text)

    assert redacted == text
    assert counts == {}
