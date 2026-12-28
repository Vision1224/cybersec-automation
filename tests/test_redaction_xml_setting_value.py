"""A .NET <setting name="..."><value>x</value></setting> secret is hidden."""

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

HIDDEN = [
    ('<setting name="ClientSecret"><value>FakeXs1</value></setting>', "FakeXs1"),
    ('<setting name="ClientSecret" serializeAs="String">\n  <value>FakeXs2</value>\n</setting>', "FakeXs2"),
    ('<setting name="ApiKey"><value><![CDATA[FakeXs3]]></value></setting>', "FakeXs3"),
    ('<entry key="password">FakeXs4</entry>', "FakeXs4"),
]
UNCHANGED = [
    '<setting name="Theme"><value>dark</value></setting>',
    '<setting name="ClientSecret"><other>x</other></setting>',
]


@pytest.mark.parametrize(("text", "secret"), HIDDEN)
def test_setting_value_secret_is_hidden(text, secret):
    out, _ = Redactor(RedactionPolicy.default(), salt="t").redact_text(text)
    assert secret not in out
    assert out.endswith(text[text.index(secret) + len(secret) :])


@pytest.mark.parametrize("text", UNCHANGED)
def test_other_settings_are_kept(text):
    out, _ = Redactor(RedactionPolicy.default(), salt="t").redact_text(text)
    assert out == text
