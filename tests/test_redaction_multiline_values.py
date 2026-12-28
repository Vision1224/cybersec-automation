"""Secret values that start on a later line than their key. Fake values only."""

from __future__ import annotations

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

HIDDEN = [
    ("secret = <<EOF\nFakeHcl1\nEOF", "FakeHcl1"),
    ("password = <<-EOT\n  FakeHcl2\n  EOT\nnext = 1", "FakeHcl2"),
    ('"password":\n\n"FakeMa2"', "FakeMa2"),
    ("PASSWORD=\\\n FakeMa3", "FakeMa3"),
    ("PASSWORD=\\\r\n FakeMa4", "FakeMa4"),
]

UNCHANGED = [
    "x = <<EOF\nhello\nEOF",
    "password:\n\n\n\n\nnot_this",
]


def _redact(text: str) -> str:
    return Redactor(RedactionPolicy.default(), salt="t").redact_text(text)[0]


@pytest.mark.parametrize(("text", "secret"), HIDDEN, ids=[repr(t) for t, _ in HIDDEN])
def test_later_line_secret_is_hidden(text, secret):
    out = _redact(text)
    assert secret not in out
    assert _redact(out) == out


@pytest.mark.parametrize("text", UNCHANGED, ids=[repr(t) for t in UNCHANGED])
def test_later_line_harmless_is_kept(text):
    assert _redact(text) == text


def test_heredoc_keeps_its_terminator():
    out = _redact("password = <<-EOT\n  FakeHcl2\n  EOT\nnext = 1")
    assert out.endswith("\n  EOT\nnext = 1")
