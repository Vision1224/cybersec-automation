"""Regression tests for credential forms that used to survive redaction."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

from conftest import REPO_ROOT

CREDENTIAL_CASES = [
    (
        "authorization_basic",
        "Authorization: Basic dXNlcjpTM2NyZXRCYXNpYyE=",
        "dXNlcjpTM2NyZXRCYXNpYyE=",
    ),
    ("net_user", "net user bob S3cretNetPwd! /add", "S3cretNetPwd!"),
    ("mysql_inline_password", "mysql -uroot -pS3cretMysql! prod", "S3cretMysql!"),
    ("sshpass", "sshpass -p S3cretSshpass! ssh admin@host", "S3cretSshpass!"),
    ("curl_user", "curl -u bob:S3cretCurl! https://intranet.example", "S3cretCurl!"),
    ("url_token", "GET /api?token=S3cretToken123&x=1", "S3cretToken123"),
    ("url_key", "GET /api?key=S3cretKey456&x=1", "S3cretKey456"),
    ("url_sig", "GET /api?sig=S3cretSig789&x=1", "S3cretSig789"),
    ("url_signature", "GET /api?signature=S3cretSig012&x=1", "S3cretSig012"),
    ("url_code", "GET /api?code=S3cretCode345&x=1", "S3cretCode345"),
    ("url_session", "GET /api?session=S3cretSession678&x=1", "S3cretSession678"),
    ("url_sid", "GET /api?sid=S3cretSid901&x=1", "S3cretSid901"),
    (
        "azure_account_key",
        "DefaultEndpointsProtocol=https;AccountName=synthacct;"
        "AccountKey=S3cretAccountKey123;EndpointSuffix=core.windows.net",
        "S3cretAccountKey123",
    ),
    (
        "azure_shared_access_signature",
        "SharedAccessSignature=S3cretSharedAccess123&sig=S3cretSasSig456",
        "S3cretSharedAccess123",
    ),
    ("azure_sas_sig", "https://acct.blob.core.windows.net/c?sv=2020&sig=S3cretSasSig789", "S3cretSasSig789"),
    ("passphrase", "passphrase: S3cret Correct Horse Battery Staple", "S3cret Correct Horse Battery Staple"),
    ("xml_password", "<password>XmlFake31</password>", "XmlFake31"),
    ("x_api_key_equals", "X-Api-Key=FAKEAAAA00", "FAKEAAAA00"),
    ("x_auth_token_equals", "X-Auth-Token=FAKEAAAA00", "FAKEAAAA00"),
    ("api_key_equals", "Api-Key=FAKEAAAA00", "FAKEAAAA00"),
    ("env_set", "set PGPASSWORD=S3cretPgPwd!", "S3cretPgPwd!"),
    ("env_export", "export MY_SECRET=S3cretExport!", "S3cretExport!"),
    ("env_setx", "setx API_TOKEN S3cretSetx!", "S3cretSetx!"),
    ("env_dollar", "$env:PASSWORD = 'S3cretDollarEnv!'", "S3cretDollarEnv!"),
    (
        "cookie_header",
        "header Cookie: session=FAKECOOKIE1; theme=FAKETHEME2",
        "FAKECOOKIE1",
    ),
    (
        "set_cookie_header",
        "Set-Cookie: session=FAKECOOKIE3; Path=/app; HttpOnly",
        "FAKECOOKIE3",
    ),
    (
        "docker_login_short",
        "docker login -u bob -p FAKEDOCKER1 registry.example",
        "FAKEDOCKER1",
    ),
    (
        "docker_login_long_space",
        "docker login -u bob --password FAKEDOCKER2 registry.example",
        "FAKEDOCKER2",
    ),
    (
        "docker_login_long_equals",
        "docker login -u bob --password=FAKEDOCKER3 registry.example",
        "FAKEDOCKER3",
    ),
    (
        "podman_login",
        "podman login -u bob -p FAKEPODMAN4 registry.example",
        "FAKEPODMAN4",
    ),
    (
        "helm_registry_login",
        "helm registry login -u bob -p FAKEHELM5 registry.example",
        "FAKEHELM5",
    ),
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


@pytest.mark.parametrize("case_id,payload,secret", CREDENTIAL_CASES, ids=[case[0] for case in CREDENTIAL_CASES])
def test_run_artifacts_do_not_contain_credential_forms(tmp_path, case_id, payload, secret):
    dataset = tmp_path / "events.jsonl"
    dataset.write_text(
        "".join(json.dumps(record) + "\n" for record in _records(payload)),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    result = run_cli("run", "-i", str(dataset), "-o", str(out_dir), "--quiet")
    assert result.returncode == 0, result.stderr
    assert secret not in result.stdout, f"{case_id} leaked through stdout"
    assert secret not in result.stderr, f"{case_id} leaked through stderr"

    artifacts = sorted(path for path in out_dir.iterdir() if path.is_file())
    suffixes = {path.suffix for path in artifacts}
    assert {".json", ".jsonl", ".md", ".html"} <= suffixes
    for path in artifacts:
        text = path.read_text(encoding="utf-8")
        assert secret not in text, f"{case_id} leaked {secret!r} through {path.name}"


@pytest.mark.parametrize("mode", ["mask", "hash", "partial"])
@pytest.mark.parametrize("case_id,payload,secret", CREDENTIAL_CASES, ids=[case[0] for case in CREDENTIAL_CASES])
def test_new_credential_patterns_are_idempotent(case_id, payload, secret, mode):
    redactor = Redactor(RedactionPolicy(mode=mode))
    once, counts = redactor.redact_text(payload)
    twice, second_counts = redactor.redact_text(once)
    assert secret not in once, case_id
    assert once == twice, case_id
    assert second_counts == {}, case_id
    assert counts, case_id


def test_cookie_header_redacts_every_value_but_keeps_names():
    redactor = Redactor()
    redacted, counts = redactor.redact_text(
        "header Cookie: session=FAKECOOKIE1; theme=FAKETHEME2"
    )
    assert "FAKECOOKIE1" not in redacted
    assert "FAKETHEME2" not in redacted
    assert "session=" in redacted
    assert "theme=" in redacted
    assert counts["cookie_header"] == 2

    redacted, counts = redactor.redact_text(
        "Set-Cookie: session=FAKECOOKIE3; Path=/app; HttpOnly"
    )
    assert "FAKECOOKIE3" not in redacted
    assert "session=" in redacted
    assert "Path=/app" in redacted
    assert "HttpOnly" in redacted
    assert counts["cookie_header"] == 1


def test_login_password_flags_outside_login_commands_stay_readable():
    text = "start the service with -p 8080 and --password-file /tmp/creds"
    redacted, counts = Redactor().redact_text(text)
    assert redacted == text
    assert counts == {}


def test_ordinary_text_stays_readable():
    text = (
        "password reset requested; retry with -p 8080 on the proxy; "
        "the token bucket is empty"
    )
    redacted, counts = Redactor().redact_text(text)
    assert redacted == text
    assert counts == {}
