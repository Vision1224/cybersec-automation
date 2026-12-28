"""Secret values after shell line continuations, also several in a row and after export."""

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

HIDDEN = [
    ("export DB_PASSWORD=\\\n\\\n  FakeSc1", "FakeSc1"),
    ("export DB_PASSWORD=\\\n  FakeSc2", "FakeSc2"),
    ("PASSWORD=\\\n\\\n\\\nFakeSc3\n", "FakeSc3"),
    ("set API_TOKEN=\\\n  FakeSc4", "FakeSc4"),
]


@pytest.mark.parametrize(("text", "secret"), HIDDEN)
def test_value_after_continuations_is_hidden(text, secret):
    out, _ = Redactor(RedactionPolicy.default(), salt="t").redact_text(text)
    assert secret not in out
    assert out.startswith(text[: text.index(secret)])
