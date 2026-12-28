"""XML forms that hold a secret in an attribute pair, CDATA or escaped markup. Fake values only."""

from __future__ import annotations

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

HIDDEN = [
    ('<add key="DbPassword" value="FakeXa3"/>', "FakeXa3"),
    ("<add key='ApiKey' value='FakeSq1' />", "FakeSq1"),
    ('<entry key="password">FakeXa4</entry>', "FakeXa4"),
    ("<password><![CDATA[FakeXa5]]></password>", "FakeXa5"),
    ("&lt;password&gt;FakeXa9&lt;/password&gt;", "FakeXa9"),
    ('<property name="password" value="FakeXa10"/>', "FakeXa10"),
    ('<user password="FakeAttr1"/>', "FakeAttr1"),
    ("<password>XmlFake31</password>", "XmlFake31"),
]

UNCHANGED = [
    '<add key="Timeout" value="30"/>',
    '<property name="url" value="jdbc:x"/>',
    '<entry key="color">red</entry>',
    "<password/>",
    "&lt;b&gt;bold&lt;/b&gt;",
]


def _redact(text: str) -> str:
    return Redactor(RedactionPolicy.default(), salt="t").redact_text(text)[0]


@pytest.mark.parametrize(("text", "secret"), HIDDEN, ids=[t for t, _ in HIDDEN])
def test_xml_secret_is_hidden(text, secret):
    out = _redact(text)
    assert secret not in out
    assert _redact(out) == out


@pytest.mark.parametrize("text", UNCHANGED)
def test_xml_harmless_is_kept(text):
    assert _redact(text) == text


def test_xml_pair_keeps_the_rest_of_the_tag():
    out = _redact('<add key="DbPassword" value="FakeXa3"/>')
    assert out.startswith('<add key="DbPassword" value="') and out.endswith('"/>')
