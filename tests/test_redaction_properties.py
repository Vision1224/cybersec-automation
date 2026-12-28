"""Property-based redaction tests using Hypothesis.

The generated values are fake secrets only. Settings are small and derandomized so the
suite stays fast and deterministic in CI.
"""

from __future__ import annotations

import json
import os
import string
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Tuple

from cybersec_automation.redact import Redactor
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from conftest import REPO_ROOT

KEYS = [
    "password",
    "passwd",
    "pass",
    "pwd",
    "passphrase",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "secret_key",
    "private_key",
    "private_key_id",
    "db_password",
    "SECRET_KEY_BASE",
    "API_KEY_2",
    "X_SECRET",
    "dbPassword",
    "X-Api-Key",
    "client_secret",
    "refresh_token",
]
FLAGS = ["--password", "--passwd", "--secret", "--token", "--api-key", "--access-key"]
SCHEMES = [
    "Basic",
    "Bearer",
    "Token",
    "Digest",
    "Negotiate",
    "NTLM",
    "ApiKey",
    "AWS4-HMAC-SHA256",
]
QUERY_KEYS = ["token", "key", "sig", "signature", "code", "session", "sid", "X-Amz-Signature"]

SECRET_TEXT = st.from_regex(r"FAKE[A-Za-z]{4,8}[0-9]{2,6}", fullmatch=True)

SETTINGS = settings(
    max_examples=30,
    deadline=1000,
    derandomize=True,
    database=None,
    suppress_health_check=[HealthCheck.too_slow],
)


@st.composite
def secret_payloads(draw) -> Tuple[str, str]:
    secret = draw(SECRET_TEXT)
    kind = draw(
        st.sampled_from(
            [
                "assignment",
                "colon",
                "encoded",
                "flag",
                "auth",
                "query",
                "yaml_list",
                "yaml_anchor",
                "private_key",
            ]
        )
    )
    if kind == "assignment":
        return f"{draw(st.sampled_from(KEYS))}={secret}", secret
    if kind == "colon":
        return f"{draw(st.sampled_from(KEYS))}: {secret}", secret
    if kind == "encoded":
        return f"{draw(st.sampled_from(KEYS))}%3D{secret}", secret
    if kind == "flag":
        return f"tool {draw(st.sampled_from(FLAGS))}={secret}", secret
    if kind == "auth":
        return f"Authorization: {draw(st.sampled_from(SCHEMES))} {secret}", secret
    if kind == "query":
        return f"GET /api?{draw(st.sampled_from(QUERY_KEYS))}={secret}&x=1", secret
    if kind == "yaml_list":
        return f"{draw(st.sampled_from(KEYS))}:\n  - {secret}\n", secret
    if kind == "yaml_anchor":
        return f"secret: &anchor {secret}\n", secret
    return f"-----begin rsa private key-----\n{secret}\n-----end rsa private key-----", secret


@st.composite
def json_payloads(draw) -> Tuple[dict, str]:
    secret = draw(SECRET_TEXT)
    scalar = st.one_of(
        st.just(secret),
        st.text(alphabet=string.ascii_letters + string.digits, max_size=12),
        st.integers(min_value=-(10**6), max_value=10**6),
        st.booleans(),
        st.none(),
    )
    nested = st.recursive(
        scalar,
        lambda children: st.one_of(
            st.lists(children, max_size=3),
            st.dictionaries(st.sampled_from(KEYS), children, max_size=3),
        ),
        max_leaves=12,
    )
    return {draw(st.sampled_from(KEYS)): draw(nested)}, secret


@given(secret_payloads())
@SETTINGS
def test_property_generated_secret_never_survives_redaction(payload_and_secret):
    payload, secret = payload_and_secret
    redacted, counts = Redactor().redact_text(payload)
    assert secret not in redacted
    assert counts


@given(secret_payloads())
@SETTINGS
def test_property_redaction_is_idempotent(payload_and_secret):
    payload, _ = payload_and_secret
    redactor = Redactor()
    once, _ = redactor.redact_text(payload)
    twice, counts = redactor.redact_text(once)
    assert twice == once
    assert counts == {}


@given(
    st.lists(
        st.sampled_from(
            [
                "password",
                "reset",
                "requested",
                "token",
                "bucket",
                "secret",
                "meeting",
                "moved",
                "pass",
                "tests",
                "key",
                "page",
                "sort",
                "cache",
                "public",
                "compass",
                "north",
                "ordinary",
                "text",
            ]
        ),
        min_size=1,
        max_size=10,
    ).map(" ".join)
)
@SETTINGS
def test_property_plain_text_without_secret_content_is_unchanged(text):
    redacted, counts = Redactor().redact_text(text)
    assert redacted == text
    assert counts == {}


@given(
    st.text(
        alphabet=string.ascii_letters + string.digits + "+/=",
        min_size=1000,
        max_size=100000,
    )
)
@settings(
    max_examples=5,
    deadline=2000,
    derandomize=True,
    database=None,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_property_long_random_strings_stay_linear(text):
    started = time.perf_counter()
    Redactor().redact_text(text)
    assert time.perf_counter() - started < 1.0


@given(json_payloads())
@SETTINGS
def test_property_json_stays_valid_and_secret_is_redacted(payload_and_secret):
    payload, secret = payload_and_secret
    redacted = Redactor().redact_value(payload)
    serialized = json.dumps(redacted)
    assert secret not in serialized
    assert json.loads(serialized) == redacted


@given(json_payloads())
@SETTINGS
def test_property_json_redaction_is_idempotent(payload_and_secret):
    payload, _ = payload_and_secret
    redactor = Redactor()
    once = redactor.redact_value(payload)
    twice = redactor.redact_value(once)
    assert twice == once


def _run_artifacts(payload: str) -> str:
    records = [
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
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir)
        dataset = root / "events.jsonl"
        dataset.write_text(
            "".join(json.dumps(record) + "\n" for record in records),
            encoding="utf-8",
        )
        out_dir = root / "out"
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "cybersec_automation",
                "run",
                "-i",
                str(dataset),
                "-o",
                str(out_dir),
                "--quiet",
            ],
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
            env=env,
        )
        assert result.returncode == 0, result.stderr
        output = [result.stdout, result.stderr]
        for path in sorted(out_dir.rglob("*")):
            if path.is_file():
                output.append(path.read_text(encoding="utf-8"))
        return "\n".join(output)


@given(secret_payloads())
@settings(
    max_examples=6,
    deadline=5000,
    derandomize=True,
    database=None,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_property_generated_secret_never_reaches_artifacts(payload_and_secret):
    payload, secret = payload_and_secret
    artifacts = _run_artifacts(payload)
    assert secret not in artifacts
