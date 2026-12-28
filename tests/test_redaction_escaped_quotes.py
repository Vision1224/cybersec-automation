"""A quoted secret value that holds an escaped quote is hidden whole."""

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

HIDDEN = [
    ("{'password': 'it\\'s FakeEq1'}", "FakeEq1"),
    ("password='a\\'b FakeEq2' rest", "FakeEq2"),
    ('password="a\\"b FakeEq3" rest', "FakeEq3"),
    ("--password 'x\\'y FakeEq4' -h db", "FakeEq4"),
    ("env PGPASSWORD='p\\'q FakeEq5' psql", "FakeEq5"),
]

KEPT_AFTER = [
    ("{'password': 'it\\'s FakeEq6', 'user': 'bob'}", ", 'user': 'bob'}"),
    ('password="C:\\\\dir\\\\" next', '" next'),
]


@pytest.mark.parametrize(("text", "secret"), HIDDEN)
def test_escaped_quote_value_is_hidden(text, secret):
    out, _ = Redactor(RedactionPolicy.default(), salt="t").redact_text(text)
    assert secret not in out


@pytest.mark.parametrize(("text", "tail"), KEPT_AFTER)
def test_text_after_the_value_is_kept(text, tail):
    out, _ = Redactor(RedactionPolicy.default(), salt="t").redact_text(text)
    assert out.endswith(tail)
