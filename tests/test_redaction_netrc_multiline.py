"""A .netrc entry spread over several lines, or indented, has its password hidden."""

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

HIDDEN = [
    ("machine h\n  login u\n  password FakeNm1\n", "FakeNm1"),
    ("default\n  login anon\n  password FakeNm2\nmachine b\n login c\n password FakeNm3", "FakeNm3"),
    ("default\n  login anon\n  password FakeNm2\nmachine b\n login c\n password FakeNm3", "FakeNm2"),
    ("  machine h login u password FakeNm4", "FakeNm4"),
    ("x\n\tmachine h\n\t\tlogin u\n\t\tpassword FakeNm5\n", "FakeNm5"),
]
UNCHANGED = ["machine learning is a password manager topic", "machine h\n  login u\n"]


@pytest.mark.parametrize(("text", "secret"), HIDDEN)
def test_netrc_password_is_hidden(text, secret):
    out, _ = Redactor(RedactionPolicy.default(), salt="t").redact_text(text)
    assert secret not in out
    assert out.count("\n") == text.count("\n")


@pytest.mark.parametrize("text", UNCHANGED)
def test_netrc_like_text_is_kept(text):
    out, _ = Redactor(RedactionPolicy.default(), salt="t").redact_text(text)
    assert out == text
