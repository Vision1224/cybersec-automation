"""Escaped XML name/value attribute pairs (&quot; and &#34;) are hidden."""

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

HIDDEN = [
    ("&lt;add key=&quot;password&quot; value=&quot;FakeXe1&quot;/&gt;", "FakeXe1"),
    ("&lt;add key=&#34;DbPassword&#34; value=&#34;FakeXe2&#34; /&gt; after", "FakeXe2"),
    ("&lt;property name=&apos;secret&apos; value=&apos;FakeXe3&apos;/&gt;", "FakeXe3"),
]
UNCHANGED = [
    "&lt;add key=&quot;Theme&quot; value=&quot;dark&quot;/&gt;",
    "a &lt; b &amp;&amp; c &gt; d",
]


@pytest.mark.parametrize(("text", "secret"), HIDDEN)
def test_escaped_attribute_secret_is_hidden(text, secret):
    out, _ = Redactor(RedactionPolicy.default(), salt="t").redact_text(text)
    assert secret not in out
    assert out.endswith(text[text.index(secret) + len(secret) :])


@pytest.mark.parametrize("text", UNCHANGED)
def test_harmless_escaped_markup_is_kept(text):
    out, _ = Redactor(RedactionPolicy.default(), salt="t").redact_text(text)
    assert out == text
