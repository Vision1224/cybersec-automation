"""Python triple-quoted secret values are hidden, over one line or several."""

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

HIDDEN = [
    ('password = """\nFakeTq1\n"""', "FakeTq1"),
    ("secret = '''FakeTq2''' after", "FakeTq2"),
    ('API_KEY = """FakeTq3\nFakeTq4"""', "FakeTq4"),
]


@pytest.mark.parametrize(("text", "secret"), HIDDEN)
def test_triple_quoted_secret_is_hidden(text, secret):
    out, _ = Redactor(RedactionPolicy.default(), salt="t").redact_text(text)
    assert secret not in out
    assert out.endswith(text[text.index(secret) + len(secret) :])


def test_empty_triple_quotes_are_kept():
    text = 'password = """"""'
    out, _ = Redactor(RedactionPolicy.default(), salt="t").redact_text(text)
    assert out == text
