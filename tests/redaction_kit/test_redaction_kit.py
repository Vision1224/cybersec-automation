"""Shared redaction test kit (fake values only).

The tables in this folder are shared by cybersec-automation and support-engineer-toolkit
and are built from every independent-review finding so far. Do not edit the tables to
make a test pass; fix the redactor. A case with "gate": false is a documented known
limit and is reported, not enforced.
"""
import json
import os
import subprocess
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
HIDE = json.load(open(os.path.join(HERE, "must_hide.json"), encoding="utf-8"))
KEEP = json.load(open(os.path.join(HERE, "must_keep.json"), encoding="utf-8"))

try:
    from cybersec_automation.redact import Redactor, RedactionPolicy

    _R = Redactor(RedactionPolicy.default(), salt="kit")

    def redact(text):
        return _R.redact_text(text)[0]

    _IMPORT = "from cybersec_automation.redact import Redactor, RedactionPolicy; r = Redactor(RedactionPolicy.default(), salt='kit'); f = lambda s: r.redact_text(s)[0]"
except ImportError:  # support-engineer-toolkit
    from support_engineer_toolkit.logs.redaction import redact_text as redact

    _IMPORT = "from support_engineer_toolkit.logs.redaction import redact_text as f"

GATED_HIDE = [c for c in HIDE if c.get("gate", True)]
GATED_KEEP = [c for c in KEEP if c.get("gate", True)]


@pytest.mark.parametrize("case", GATED_HIDE, ids=[c["label"] for c in GATED_HIDE])
def test_secret_is_hidden(case):
    out = redact(case["text"])
    assert case["secret"] not in out
    assert redact(out) == out  # idempotent


@pytest.mark.parametrize("case", GATED_KEEP, ids=[c["text"][:40] for c in GATED_KEEP])
def test_harmless_text_is_unchanged(case):
    assert redact(case["text"]) == case["text"]


SHAPES = {
    "a-": "a-", "a.": "a.", "a_": "a_", "a/": "a/", "a=": "a=", "a:": "a:", "a@": "a@",
    "a;": "a;", "a space": "a ", "backslash-quote": '\\"', "quote": '"',
    "base64": "QUJDRGVmZ2g0NTY3", "alnum": "a1", "letters": "a", "digits": "1",
    "password=": "password=",
    # v2 (Dec 28): shapes that escaped v1 on support 698e63f (slow or crash)
    "key: ": "key: ", "json-open": '{"a":', "eq-quote": '="', "xml-open": "<password>",
    "userinfo": "u:p@", "query-amp": "&x=", "bearer": "Bearer ", "cli-password": "--password ",
    "pem-begin": "-----BEGIN ", "alnum-dash": "a1-", "pct-encoded": "token%3D", "pw-comma": "password=a,",
}


@pytest.mark.parametrize("label", list(SHAPES))
def test_one_mib_line_is_linear_time(label):
    """v3: growth from 256 KiB to 1 MiB under 6x, and 1 MiB under 3 s."""
    unit = SHAPES[label]
    code = (
        "import sys, time\n"
        f"{_IMPORT}\n"
        f"u = {unit!r}\n"
        "def best(n):\n"
        "    s = (u * (n // len(u) + 1))[:n]\n"
        "    r = []\n"
        "    for _ in range(2):\n"
        "        t = time.perf_counter(); f(s); r.append(time.perf_counter() - t)\n"
        "    return min(r)\n"
        "print(best(262144), best(1048576))\n"
    )
    try:
        p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        pytest.fail(f"{label}: long lines did not finish within 30 s")
    assert p.returncode == 0, p.stderr
    small, big = (float(x) for x in p.stdout.strip().splitlines()[-1].split())
    assert big < 3.0, f"{label}: 1 MiB took {big:.2f}s"
    if big >= 0.25:
        assert big / small < 6.0, f"{label}: grew {big / small:.1f}x from 256 KiB to 1 MiB"
