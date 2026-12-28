"""A password inside a connection string is hidden and the rest of the string kept."""

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

CASES = [
    (
        '<add name="db" connectionString="Server=s;Password=FakeCs1;"/> next',
        '<add name="db" connectionString="Server=s;Password=<REDACTED:password_assignment>;"/> next',
    ),
    ("Server=s;Password=FakeCs2;Database=d", "Server=s;Password=<REDACTED:password_assignment>;Database=d"),
    (
        'x="Data Source=h;User ID=u;Pwd=FakeCs5" y',
        'x="Data Source=h;User ID=u;Pwd=<REDACTED:bare_env_secret_assignment>" y',
    ),
    ("cs='Host=h;Password=FakeCs6;'", "cs='Host=h;Password=<REDACTED:password_assignment>;'"),
]

# A ';' that does not start another key=value pair stays part of the password.
INSIDE = ["Server=s;Password=Fa;keCs3", "Server=s;Password=Fa;ke Cs7;Database=d"]


@pytest.mark.parametrize(("text", "expected"), CASES)
def test_connection_string_rest_is_kept(text, expected):
    out, _ = Redactor(RedactionPolicy.default(), salt="t").redact_text(text)
    assert out == expected


@pytest.mark.parametrize("text", INSIDE)
def test_semicolon_inside_password_stays_hidden(text):
    out, _ = Redactor(RedactionPolicy.default(), salt="t").redact_text(text)
    assert "keCs" not in out and "ke Cs" not in out
