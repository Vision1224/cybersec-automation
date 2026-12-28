"""Regression tests for the wider redaction review: leaks and false positives."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

from conftest import REPO_ROOT

LEAK_CASES = [
    ("bare_db_password", "DB_PASSWORD=FAKEDB", "FAKEDB"),
    ("bare_name_password", "NAME_PASSWORD=FAKENAME", "FAKENAME"),
    ("bare_github_token", "GITHUB_TOKEN=FAKEGH", "FAKEGH"),
    ("bare_my_secret", "MY_SECRET=FAKEMY", "FAKEMY"),
    ("bare_api_key", "API_KEY=FAKEAPI", "FAKEAPI"),
    ("bare_encryption_key", "ENCRYPTION_KEY=FAKEENC", "FAKEENC"),
    ("bare_signing_key", "SIGNING_KEY=FAKESIGN", "FAKESIGN"),
    (
        "docker_env_password",
        "docker run -e DB_PASSWORD=FAKEDOCKERDB image",
        "FAKEDOCKERDB",
    ),
    (
        "docker_env_pgpassword",
        "docker run -e PGPASSWORD=FAKEPG image",
        "FAKEPG",
    ),
    ("json_camel_key", '{"dbPassword": "FAKEJSONCAMEL"}', "FAKEJSONCAMEL"),
    ("json_secret_key", '{"secretKey": "FAKEJSONSECRET"}', "FAKEJSONSECRET"),
    ("json_api_key", '{"api_key": "FAKEJSONAPI"}', "FAKEJSONAPI"),
    ("json_private_key", '{"private_key": "FAKEJSONPRIVATE"}', "FAKEJSONPRIVATE"),
    ("yaml_camel_key", "dbPassword: FAKEYAMLCAMEL", "FAKEYAMLCAMEL"),
    ("yaml_secret_key", "secret_key: FAKEYAMLSECRET", "FAKEYAMLSECRET"),
    ("yaml_api_key", "api_key: FAKEYAMLAPI", "FAKEYAMLAPI"),
    ("yaml_private_key", "private_key: FAKEYAMLPRIVATE", "FAKEYAMLPRIVATE"),
    ("short_bearer", "Authorization: Bearer FAKEBEARER", "FAKEBEARER"),
    ("short_token", "Authorization: Token FAKETOKEN", "FAKETOKEN"),
    ("x_api_key", "X-Api-Key: FAKEAPIKEY", "FAKEAPIKEY"),
    ("x_auth_token", "X-Auth-Token: FAKEAUTHTOKEN", "FAKEAUTHTOKEN"),
    ("url_userinfo_empty_user", "redis://:FAKEREDIS@cache.example:6379", "FAKEREDIS"),
    (
        "url_userinfo_slash",
        "https://user:FA/KE@host.example/path",
        "FA/KE",
    ),
    (
        "url_userinfo_at",
        "https://user:FA@KE@host.example/path",
        "@KE",
    ),
    (
        "url_userinfo_both",
        "postgres://app:Sup3r@S3cret@db.example:5432/prod",
        "S3cret",
    ),
    ("stripe_live_key", "sk_live_FAKE1234567890abcdef", "sk_live_FAKE1234567890abcdef"),
    ("openai_project_key", "sk-proj-FAKE1234567890abcdef", "sk-proj-FAKE1234567890abcdef"),
    ("google_api_key", "AIzaSyFAKE1234567890abcdefghijklmnop", "AIzaSyFAKE1234567890abcdefghijklmnop"),
    ("google_short_key", "AIzaFAKE12345", "AIzaFAKE12345"),
    (
        "slack_webhook",
        "https://hooks.slack.com/services/T00000000/FAKESLACK/B00000000",
        "FAKESLACK",
    ),
    ("aws_session_token", "AWS_SESSION_TOKEN=FAKEAWSSESSION", "FAKEAWSSESSION"),
    (
        "aws_security_token_header",
        "X-Amz-Security-Token: FAKEAWSSECURITY",
        "FAKEAWSSECURITY",
    ),
    ("net_use", "net use \\\\srv\\share FAKENETUSE /user:x", "FAKENETUSE"),
    (
        "net_use_user_first",
        "net use \\\\srv\\share /user:x FAKENETUSE2",
        "FAKENETUSE2",
    ),
    ("psexec", "psexec -p FAKEPSEXEC \\\\host cmd.exe", "FAKEPSEXEC"),
    (
        "powershell_secure_string",
        "ConvertTo-SecureString 'FAKEPOWERSHELL' -AsPlainText -Force",
        "FAKEPOWERSHELL",
    ),
    (
        "powershell_secure_string_param",
        "ConvertTo-SecureString -String 'FAKEPOWERSHELL2' -AsPlainText -Force",
        "FAKEPOWERSHELL2",
    ),
    ("openssl_passout", "openssl -passout pass:FAKEOPENSSL", "FAKEOPENSSL"),
    (
        "mysql_long_password",
        "mysql -u root --password FAKEMYSQL2",
        "FAKEMYSQL2",
    ),
    (
        "password_with_spaces",
        "password=correct horse battery staple",
        "horse battery staple",
    ),
    (
        "env_password_with_spaces",
        "DB_PASSWORD=correct horse battery staple",
        "horse battery staple",
    ),
    (
        "cookie_trailing_fields",
        "Cookie: sid=FAKECOOKIE4; then status=200 user=alice action=login",
        "FAKECOOKIE4",
    ),
    (
        "json_cookie_header",
        '{"headers":{"Cookie":"sid=FAKEJSONCOOKIEHEADER"}}',
        "FAKEJSONCOOKIEHEADER",
    ),
    (
        "json_cookie_lower",
        '{"cookie": "sid=FAKEJSONCOOKIELOWER"}',
        "FAKEJSONCOOKIELOWER",
    ),
    ("basic_short", "Authorization: Basic YTpi", "YTpi"),
    (
        "basic_header_invalid_base64",
        "Authorization: Basic AbC123notb64xyz",
        "AbC123notb64xyz",
    ),
    (
        "basic_bare",
        "curl -H 'Basic dXNlcjpwYXNz' https://intranet.example",
        "dXNlcjpwYXNz",
    ),
    (
        "aws_secret_word",
        "secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    ),
    (
        "aws_secret_word_long",
        "secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEKEY0001 used",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEKEY0001",
    ),
    (
        "aws_secret_key_word_long",
        "secret key wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEKEY0001 used",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEKEY0001",
    ),
    (
        "private_key_id",
        '{"private_key_id": "FAKEPRIVATEKEYID"}',
        "FAKEPRIVATEKEYID",
    ),
    (
        "truncated_private_key",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAFAKETRUNCATED\n",
        "MIIEowIBAAKCAQEAFAKETRUNCATED",
    ),
    (
        "pgp_private_key",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\nFAKEPGPBODY\n"
        "-----END PGP PRIVATE KEY BLOCK-----",
        "FAKEPGPBODY",
    ),
    (
        "yaml_block_password",
        "password: |\n  FAKEYAMLBLOCK\n",
        "FAKEYAMLBLOCK",
    ),
    (
        "yaml_block_secret_folded",
        "secret: >\n  FAKEYAMLFOLDED\n",
        "FAKEYAMLFOLDED",
    ),
    ("url_encoded_password", "password%3DFAKEURLENCODED", "FAKEURLENCODED"),
    ("form_encoded_pass", "pass=FAKEFORMENCODED", "FAKEFORMENCODED"),
    (
        "x_amz_signature",
        "https://bucket.s3.amazonaws.com/x?X-Amz-Signature=FAKEAMZSIG&X-Amz-Credential=AKIA",
        "FAKEAMZSIG",
    ),
    (
        "kubectl_literal",
        "kubectl create secret generic demo --from-literal=API_KEY=FAKEKUBELITERAL",
        "FAKEKUBELITERAL",
    ),
    (
        "kubectl_literal_anykey",
        "kubectl create secret generic demo --from-literal=ANYKEY=FAKEKUBEANY",
        "FAKEKUBEANY",
    ),
    (
        "k8s_secret_yaml",
        "kind: Secret\nmetadata:\n  name: demo\ndata:\n"
        "  username: FAKEK8SUSER\n  password: FAKEK8SPASS\n",
        "FAKEK8SUSER",
    ),
    (
        "docker_password_stdin",
        "echo FAKESTDIN | docker login --password-stdin",
        "FAKESTDIN",
    ),
    (
        "htpasswd",
        "htpasswd -b /etc/nginx/.htpasswd alice FAKEHTPASS",
        "FAKEHTPASS",
    ),
]

OVER_REDACTION_CASES = [
    "set MONKEY 5",
    "nginx: GET /?code=200 status=ok",
    "/search?key=value&page=2",
    "login failed for bob -p 22 ssh",
    "mysql slow query took 3s -p filter",
    "secret: false",
    "user changed password: success",
    "passphrase: none configured, see docs",
    "Login page: --password flag deprecated",
    "session=closed key=disk1",
    "GET /login?session=expired&sig=",
    "compass=north",
    "bypass=true",
    "Basic authentication is required",
    "secret documents are stored safely",
    "secret key rotation policy",
]


def run_cli(*args, input_text=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "cybersec_automation", *args],
        input=input_text,
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        env=env,
    )


def _records(payload: str):
    return [
        {
            "synthetic": True,
            "ts": "2026-12-20T10:00:00Z",
            "user": "alice",
            "src": "203.0.113.44",
            "result": "failure",
            "service": "synthetic-idp",
            "method": "password",
            "host": "srv-dc01.example.com",
            "message": payload,
        },
        {
            "synthetic": True,
            "@timestamp": "2026-12-20T10:00:01Z",
            "event": {"category": "process", "action": "start", "outcome": "success"},
            "host": {"name": "ws-027.example.com", "criticality": "high"},
            "user": {"name": "alice", "type": "human"},
            "process": {"name": "cmd.exe", "command_line": payload},
            "message": "process cmd.exe started",
        },
    ]


@pytest.mark.parametrize("case_id,payload,secret", LEAK_CASES, ids=[case[0] for case in LEAK_CASES])
def test_review_leaks_are_redacted(case_id, payload, secret):
    redacted, counts = Redactor().redact_text(payload)
    assert secret not in redacted, case_id
    assert counts, case_id


@pytest.mark.parametrize("mode", ["mask", "hash", "partial"])
@pytest.mark.parametrize("case_id,payload,secret", LEAK_CASES, ids=[case[0] for case in LEAK_CASES])
def test_review_leaks_are_idempotent(case_id, payload, secret, mode):
    redactor = Redactor(RedactionPolicy(mode=mode))
    once, _ = redactor.redact_text(payload)
    twice, counts = redactor.redact_text(once)
    assert secret not in once, case_id
    assert once == twice, case_id
    assert counts == {}, case_id


@pytest.mark.parametrize("case_id,payload,secret", LEAK_CASES, ids=[case[0] for case in LEAK_CASES])
def test_review_leaks_do_not_reach_run_artifacts(tmp_path, case_id, payload, secret):
    dataset = tmp_path / "events.jsonl"
    dataset.write_text(
        "".join(json.dumps(record) + "\n" for record in _records(payload)),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    result = run_cli("run", "-i", str(dataset), "-o", str(out_dir), "--quiet")
    assert result.returncode == 0, result.stderr
    assert secret not in result.stdout, case_id
    assert secret not in result.stderr, case_id
    for path in sorted(out_dir.iterdir()):
        if path.is_file():
            assert secret not in path.read_text(encoding="utf-8"), f"{case_id}: {path.name}"


@pytest.mark.parametrize("text", OVER_REDACTION_CASES)
def test_review_over_redaction_cases_stay_readable(text):
    redacted, counts = Redactor().redact_text(text)
    assert redacted == text
    assert counts == {}


def test_json_secret_keys_are_redacted_but_identifiers_are_kept():
    payload = {
        "dbPassword": "FAKEJSONCAMEL",
        "secretKey": "FAKEJSONSECRET",
        "api_key": "FAKEJSONAPI",
        "private_key": "FAKEJSONPRIVATE",
        "password": "FAKEJSONPASSWORD",
        "token": "FAKEJSONTOKEN",
        "private_key_id": "FAKEJSONPRIVATEID",
        "secretId": "keep-me",
    }
    redacted = Redactor().redact_value(payload)
    for secret in (
        "FAKEJSONCAMEL",
        "FAKEJSONSECRET",
        "FAKEJSONAPI",
        "FAKEJSONPRIVATE",
        "FAKEJSONPASSWORD",
        "FAKEJSONTOKEN",
        "FAKEJSONPRIVATEID",
    ):
        assert secret not in json.dumps(redacted)
    assert redacted["secretId"] == "keep-me"


def test_k8s_secret_data_values_are_redacted_but_keys_kept():
    text = (
        "kind: Secret\nmetadata:\n  name: demo\ndata:\n"
        "  username: FAKEK8SUSER2\n  password: FAKEK8SPASS2\n"
        "stringData:\n  token: FAKEK8STOKEN2\n"
    )
    redacted, counts = Redactor().redact_text(text)
    assert "FAKEK8SUSER2" not in redacted
    assert "FAKEK8SPASS2" not in redacted
    assert "FAKEK8STOKEN2" not in redacted
    assert "username:" in redacted
    assert "password:" in redacted
    assert "token:" in redacted
    assert counts["k8s_secret"] == 3


def test_masked_password_does_not_eat_the_rest_of_the_line():
    redactor = Redactor()
    redacted, counts = redactor.redact_text("password: ******** rest of line")
    assert "********" not in redacted
    assert "rest of line" in redacted
    assert counts["password_assignment"] == 1
    again, second_counts = redactor.redact_text(redacted)
    assert again == redacted
    assert second_counts == {}


def test_cookie_json_values_are_redacted_and_names_kept():
    payload = {
        "headers": {"Cookie": "sid=FAKEJSONCOOKIE"},
        "cookie": "session=FAKEJSONSESSION; theme=dark",
        "Set-Cookie": "sid=FAKEJSONSETCOOKIE; Path=/app; HttpOnly",
    }
    redacted = Redactor().redact_value(payload)
    serialized = json.dumps(redacted)
    assert "FAKEJSONCOOKIE" not in serialized
    assert "FAKEJSONSESSION" not in serialized
    assert "FAKEJSONSETCOOKIE" not in serialized
    assert "sid=" in redacted["headers"]["Cookie"]
    assert "session=" in redacted["cookie"]
    assert "Path=/app" in redacted["Set-Cookie"]
    assert "HttpOnly" in redacted["Set-Cookie"]


def test_cookie_headers_keep_trailing_fields_and_attributes():
    redactor = Redactor()
    text = "Cookie: sid=FAKECOOKIE5; then status=200 user=alice action=login"
    redacted, counts = redactor.redact_text(text)
    assert "FAKECOOKIE5" not in redacted
    assert "then status=200 user=alice action=login" in redacted
    assert counts["cookie_header"] == 1

    text = "Set-Cookie: sid=FAKECOOKIE6; Path=/app; Domain=example; HttpOnly; Secure; SameSite=Lax"
    redacted, counts = redactor.redact_text(text)
    assert "FAKECOOKIE6" not in redacted
    assert "Path=/app" in redacted
    assert "Domain=example" in redacted
    assert "HttpOnly" in redacted
    assert "Secure" in redacted
    assert "SameSite=Lax" in redacted
    assert counts["cookie_header"] == 1

    text = '{"Set-Cookie":"sid=FAKEJSONSET; Path=/app; HttpOnly"}'
    redacted, counts = redactor.redact_text(text)
    assert "FAKEJSONSET" not in redacted
    assert "sid=" in redacted
    assert "Path=/app" in redacted
    assert "HttpOnly" in redacted
    assert counts["cookie_header"] == 1
