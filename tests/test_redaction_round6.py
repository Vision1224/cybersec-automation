"""Round-six redaction regressions: timing, leaks and over-redaction."""

from __future__ import annotations

import json
import time

import pytest
from cybersec_automation.redact import Redactor

TIMING_UNITS = ["a-", "a.", "a_", "a/", "a=", "a:"]
GITLAB_TOKEN = "gl" + "pat-" + "FAKE1234567890abcdef"


@pytest.mark.parametrize("unit", TIMING_UNITS)
def test_alternating_character_runs_stay_linear(unit):
    text = unit * 50_000
    started = time.perf_counter()
    Redactor().redact_text(text)
    assert time.perf_counter() - started < 1.0


LEAK_CASES = [
    ("nested_yaml_inline", "db:\n  password: FAKENESTED\n", "FAKENESTED"),
    ("nested_yaml_literal_value", "db:\n  password: VALUE\n", "VALUE"),
    (
        "nested_yaml_block",
        "db:\n  password:\n    - FAKENESTEDBLOCK\n",
        "FAKENESTEDBLOCK",
    ),
    ("wget_http_password", "wget --http-password=FAKEWGET https://x", "FAKEWGET"),
    ("wget_http_password_literal", "wget --http-password=VALUE https://x", "VALUE"),
    ("bare_bearer", "Bearer FAKEBEARER", "FAKEBEARER"),
    (
        "basic_header_non_base64",
        "Authorization: Basic not-base64-value",
        "not-base64-value",
    ),
    (
        "basic_x_header_non_base64",
        "X-Authorization: Basic FAKE!@#value",
        "FAKE!@#value",
    ),
    (
        "json_authorization",
        '{"Authorization": "Digest username=\\"bob\\", response=\\"FAKEDIGEST\\""}',
        "FAKEDIGEST",
    ),
    ("gitlab_pat", GITLAB_TOKEN, GITLAB_TOKEN),
    (
        "json_escaped_quote",
        '{"password": "FAKE\\"QUOTE"}',
        'FAKE"QUOTE',
    ),
    (
        "json_array_password",
        '{"passwords": ["FAKEJSONARRAY1", "FAKEJSONARRAY2"]}',
        "FAKEJSONARRAY1",
    ),
    (
        "json_pin_passcode_auth",
        '{"pin": "FAKEPIN", "passcode": "FAKEPASSCODE", "auth": "FAKEAUTH"}',
        "FAKEPIN",
    ),
    (
        "yaml_plain_multiline",
        "password:\n  FAKEYAMLPLAIN1\n  FAKEYAMLPLAIN2\n",
        "FAKEYAMLPLAIN1",
    ),
    (
        "yaml_list_items",
        "password:\n  - FAKEYAMLLIST1\n  - FAKEYAMLLIST2\n",
        "FAKEYAMLLIST1",
    ),
    ("env_secrets", "SECRETS=FAKESECRETS", "FAKESECRETS"),
    ("env_auth", "AUTH=FAKEAUTH", "FAKEAUTH"),
    (
        "db_password_comma",
        "DB_PASSWORD=FAKECOMMA,rest",
        "FAKECOMMA,rest",
    ),
    (
        "db_password_semicolon",
        "DB_PASSWORD=FAKESEMI;rest",
        "FAKESEMI;rest",
    ),
    (
        "db_password_amp",
        "DB_PASSWORD=FAKEAMP&rest",
        "FAKEAMP&rest",
    ),
    (
        "db_password_brace",
        "DB_PASSWORD=FAKEBRACE}rest",
        "FAKEBRACE}rest",
    ),
    (
        "db_password_ordinary_word",
        "DB_PASSWORD=the actual password",
        "the actual password",
    ),
    ("query_auth", "GET /?auth=FAKEAUTH&x=1", "FAKEAUTH"),
    ("query_ticket", "GET /?ticket=FAKETICKET&x=1", "FAKETICKET"),
    ("query_saml", "GET /?SAMLResponse=FAKESAML&x=1", "FAKESAML"),
    ("fragment_access_token", "https://x/#access_token=FAKEFRAG", "FAKEFRAG"),
    ("percent_key", "GET /?pass%77ord=FAKEPCT", "FAKEPCT"),
    ("userinfo_no_scheme", "//user:FAKEPW@host", "FAKEPW"),
    ("userinfo_space", "https://user:FA KE@host", "FA KE"),
    (
        "putty_private_key",
        "PuTTY-User-Key-File-2: ssh-rsa\nPrivate-Lines: 1\nFAKEPUTTYLINE\n"
        "Private-MAC: deadbeef\n",
        "FAKEPUTTYLINE",
    ),
]


@pytest.mark.parametrize("case_id,payload,secret", LEAK_CASES, ids=[c[0] for c in LEAK_CASES])
def test_round_six_leaks_are_redacted(case_id, payload, secret):
    redacted, _ = Redactor().redact_text(payload)
    assert secret not in redacted, case_id


def test_json_array_values_under_password_keys_are_redacted():
    payload = {"passwords": ["FAKEJSONLIST1", "FAKEJSONLIST2"]}
    redacted = Redactor().redact_value(payload)
    assert "FAKEJSONLIST1" not in json.dumps(redacted)
    assert "FAKEJSONLIST2" not in json.dumps(redacted)


def test_json_escaped_quote_stays_valid_json():
    payload = '{"password": "FAKE\\"QUOTE"}'
    redacted, _ = Redactor().redact_text(payload)
    parsed = json.loads(redacted)
    assert 'FAKE"QUOTE' not in json.dumps(parsed)


@pytest.mark.parametrize(
    "payload,tail",
    [
        ("DB_PASSWORD=FAKECOMMA,rest", "rest"),
        ("DB_PASSWORD=FAKESEMI;rest", "rest"),
        ("DB_PASSWORD=FAKEAMP&rest", "rest"),
        ("DB_PASSWORD=FAKEBRACE}rest", "rest"),
    ],
)
def test_db_password_delimiters_redact_the_whole_value(payload, tail):
    redacted, _ = Redactor().redact_text(payload)
    assert tail not in redacted


def test_python_dict_pin_is_redacted():
    redacted = Redactor().redact_value({"pin": 1234})
    assert "1234" not in str(redacted)


def test_python_dict_bytes_under_password_are_redacted():
    redacted = Redactor().redact_value({"password": b"FAKEBYTES"})
    assert "FAKEBYTES" not in str(redacted)


OVER_REDACTION_CASES = [
    "credential: none",
    "credential: expired",
    "credential: false",
    "Secret: the meeting moved",
    "Password: must be 12 characters",
    "password reset requested",
    "auth: none",
    "Basic authentication is required",
    "Bearer of good news",
]


@pytest.mark.parametrize("payload", OVER_REDACTION_CASES)
def test_round_six_ordinary_text_stays_readable(payload):
    redacted, counts = Redactor().redact_text(payload)
    assert redacted == payload
    assert counts == {}
