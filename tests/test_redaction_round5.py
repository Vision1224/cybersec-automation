"""Round-five redaction tests: performance, leaks and over-redaction."""

from __future__ import annotations

import json
import time

import pytest
from cybersec_automation.redact import Redactor

AUTH_CASES = [
    (
        "digest",
        'Authorization: Digest username="bob", realm="corp", nonce="FAKE", response="FAKEDIGEST"',
        "FAKEDIGEST",
    ),
    ("negotiate", "Authorization: Negotiate FAKENEGOTIATE", "FAKENEGOTIATE"),
    ("ntlm", "Authorization: NTLM FAKENTLM", "FAKENTLM"),
    (
        "aws4",
        "Authorization: AWS4-HMAC-SHA256 Credential=AKIAFAKE/20260101/us-east-1/s3/"
        "aws4_request, SignedHeaders=host, Signature=FAKEAWS4SIG",
        "FAKEAWS4SIG",
    ),
    ("apikey", "Authorization: ApiKey FAKEAPIKEY", "FAKEAPIKEY"),
    (
        "proxy_digest",
        "Proxy-Authorization: Digest username=\"bob\", response=\"FAKEPROXYDIGEST\"",
        "FAKEPROXYDIGEST",
    ),
]


DELIMITER_CASES = [
    ("login_comma", "login -p FAKELOGIN,next", "FAKELOGIN", ",next"),
    ("mysql_semicolon", "mysql -pFAKEMYSQL;next", "FAKEMYSQL", ";next"),
    ("sshpass_amp", "sshpass -p FAKESSH&next", "FAKESSH", "&next"),
    ("curl_brace", "curl -u bob:FAKECURL}rest https://intranet.example", "FAKECURL", "}rest"),
    (
        "powershell_comma",
        "ConvertTo-SecureString FAKEPOWERSHELL,next -AsPlainText",
        "FAKEPOWERSHELL",
        ",next",
    ),
    (
        "htpasswd_semicolon",
        "htpasswd -b /etc/nginx/.htpasswd alice FAKEHTPASSWD;next",
        "FAKEHTPASSWD",
        ";next",
    ),
]


KEY_NAME_CASES = [
    ("secret_key_base", "SECRET_KEY_BASE=FAKEKEYBASE", "FAKEKEYBASE"),
    ("api_key_2", "API_KEY_2=FAKEKEYTWO", "FAKEKEYTWO"),
    ("x_secret", "X_SECRET=FAKEXSECRET", "FAKEXSECRET"),
    ("camel_password", "dbPassword=FAKECAMEL", "FAKECAMEL"),
    ("aws_secret_access_key", "AWS_SECRET_ACCESS_KEY=FAKEAWSACCESS", "FAKEAWSACCESS"),
    ("prefixed_api_key_2", "X_API_KEY_2=FAKEPREFIXED", "FAKEPREFIXED"),
    ("long_password_flag", "rclone --password=FAKELONGFLAG", "FAKELONGFLAG"),
]


JSON_CASES = [
    ("number", {"password": 1234}, "1234"),
    ("float", {"api_key": 98765.5}, "98765.5"),
    ("list", {"secret": ["FAKEJSONLIST1", "FAKEJSONLIST2"]}, "FAKEJSONLIST1"),
    ("nested", {"token": {"nested": "FAKEJSONNESTED"}}, "FAKEJSONNESTED"),
    (
        "mixed",
        {"db_password": {"items": [65535, "FAKEJSONMIXED"], "enabled": True}},
        "FAKEJSONMIXED",
    ),
    (
        "list_of_objects",
        {"client_secret": [{"value": "FAKEJSONOBJ1"}, {"value": 4242}]},
        "FAKEJSONOBJ1",
    ),
]


YAML_CASES = [
    (
        "multiline",
        "password:\n  FAKEYAMLMULTI1\n  FAKEYAMLMULTI2\n",
        ["FAKEYAMLMULTI1", "FAKEYAMLMULTI2"],
    ),
    (
        "list",
        "password:\n  - FAKEYAMLLIST1\n  - FAKEYAMLLIST2\n",
        ["FAKEYAMLLIST1", "FAKEYAMLLIST2"],
    ),
    (
        "inline_anchor",
        "secret: &pw FAKEYAMLANCHOR\n",
        ["FAKEYAMLANCHOR"],
    ),
    (
        "block_anchor",
        "password:\n  &pw FAKEYAMLBLOCKANCHOR\n",
        ["FAKEYAMLBLOCKANCHOR"],
    ),
    (
        "nested_list",
        "secret:\n  values:\n    - FAKEYAMLNESTED1\n    - FAKEYAMLNESTED2\n",
        ["FAKEYAMLNESTED1", "FAKEYAMLNESTED2"],
    ),
]


PRIVATE_KEY_CASES = [
    (
        "lower_rsa",
        "-----begin rsa private key-----\nFAKELOWERRSA\n-----end rsa private key-----",
        "FAKELOWERRSA",
    ),
    (
        "mixed_ec",
        "-----Begin EC Private Key-----\nFAKEMIXEDEC\n-----End EC Private Key-----",
        "FAKEMIXEDEC",
    ),
    (
        "lower_openssh",
        "-----begin openssh private key-----\nFAKELOWEROPENSSH\n"
        "-----end openssh private key-----",
        "FAKELOWEROPENSSH",
    ),
    (
        "lower_pgp",
        "-----begin pgp private key block-----\nFAKELOWERPGP\n"
        "-----end pgp private key block-----",
        "FAKELOWERPGP",
    ),
    (
        "lower_header_only",
        "-----begin private key-----\nFAKELOWERHEADERONLY\n",
        "FAKELOWERHEADERONLY",
    ),
    (
        "mixed_dsa",
        "-----Begin DSA Private Key-----\nFAKEMIXEDDSA\n-----End DSA Private Key-----",
        "FAKEMIXEDDSA",
    ),
]


NUMERIC_CASES = [
    ("password", "password=1234", "1234"),
    ("secret", "secret: 65535", "65535"),
    ("api_key", "api_key=42", "42"),
    ("env_set", "set PGPASSWORD=8080", "8080"),
    ("env_export", "export DB_PASSWORD=9999", "9999"),
]


OVER_REDACTION_CASES = [
    "Pass: 3 tests",
    "Secret: the meeting moved",
    "Password: must be 12 characters",
    "TURKEY=FAKETURKEY",
    "GET /search?key=page&page=2",
    "compass=north",
    "bypass=true",
]


@pytest.mark.parametrize("case_id,payload,secret", AUTH_CASES, ids=[c[0] for c in AUTH_CASES])
def test_authorization_schemes_are_redacted(case_id, payload, secret):
    redacted, _ = Redactor().redact_text(payload)
    assert secret not in redacted, case_id


@pytest.mark.parametrize(
    "case_id,payload,secret,tail",
    DELIMITER_CASES,
    ids=[c[0] for c in DELIMITER_CASES],
)
def test_unquoted_values_stop_at_delimiters(case_id, payload, secret, tail):
    redacted, _ = Redactor().redact_text(payload)
    assert secret not in redacted, case_id
    assert tail in redacted, case_id


@pytest.mark.parametrize(
    "case_id,payload,secret", KEY_NAME_CASES, ids=[c[0] for c in KEY_NAME_CASES]
)
def test_secret_key_names_with_prefixes_and_suffixes(case_id, payload, secret):
    redacted, _ = Redactor().redact_text(payload)
    assert secret not in redacted, case_id


@pytest.mark.parametrize(
    "case_id,payload,secret", JSON_CASES, ids=[c[0] for c in JSON_CASES]
)
def test_json_values_under_secret_keys(case_id, payload, secret):
    redacted = Redactor().redact_value(payload)
    serialized = json.dumps(redacted)
    assert secret not in serialized, case_id
    assert json.loads(serialized) == redacted, case_id


@pytest.mark.parametrize(
    "case_id,payload,secrets", YAML_CASES, ids=[c[0] for c in YAML_CASES]
)
def test_yaml_multiline_lists_and_anchors(case_id, payload, secrets):
    redacted, _ = Redactor().redact_text(payload)
    for secret in secrets:
        assert secret not in redacted, case_id


@pytest.mark.parametrize(
    "case_id,payload,secret",
    PRIVATE_KEY_CASES,
    ids=[c[0] for c in PRIVATE_KEY_CASES],
)
def test_unusual_private_key_headers(case_id, payload, secret):
    redacted, _ = Redactor().redact_text(payload)
    assert secret not in redacted, case_id


@pytest.mark.parametrize(
    "case_id,payload,secret", NUMERIC_CASES, ids=[c[0] for c in NUMERIC_CASES]
)
def test_numeric_passwords_under_secret_keys(case_id, payload, secret):
    redacted, _ = Redactor().redact_text(payload)
    assert secret not in redacted, case_id


@pytest.mark.parametrize("payload", OVER_REDACTION_CASES)
def test_ordinary_text_stays_readable(payload):
    redacted, counts = Redactor().redact_text(payload)
    assert redacted == payload
    assert counts == {}


def test_identifier_json_keys_stay_readable():
    payload = {"sort_key": "a", "cache_key": "b", "public_key": "c"}
    assert Redactor().redact_value(payload) == payload


@pytest.mark.parametrize(
    "payload",
    ["a" * 100_000, "1" * 100_000, "A" * 100_000],
    ids=["letters", "digits", "base64"],
)
def test_long_unbroken_runs_finish_quickly(payload):
    started = time.perf_counter()
    Redactor().redact_text(payload)
    assert time.perf_counter() - started < 1.0
