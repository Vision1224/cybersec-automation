"""A card number's redaction keeps the space or dash that follows it."""

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

CASES = [
    ("card 4111 1111 1111 1111 then more", "card <REDACTED:credit_card> then more"),
    ("card 4111-1111-1111-1111 - paid", "card <REDACTED:credit_card> - paid"),
    ("4111111111111111 ok", "<REDACTED:credit_card> ok"),
]


@pytest.mark.parametrize(("text", "expected"), CASES)
def test_card_keeps_following_separator(text, expected):
    out, _ = Redactor(RedactionPolicy.default(), salt="t").redact_text(text)
    assert out == expected
