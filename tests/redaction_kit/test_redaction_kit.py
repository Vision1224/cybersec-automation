"""Shared redaction test kit (fake values only).

The tables in this folder are shared by cybersec-automation and support-engineer-toolkit
and are built from every independent-review finding so far. Do not edit the tables to
make a test pass; fix the redactor. A case with "gate": false is a documented known
limit and is reported, not enforced.
"""
import importlib
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "must_hide.json"), encoding="utf-8") as _fh:
    HIDE = json.load(_fh)
with open(os.path.join(HERE, "must_keep.json"), encoding="utf-8") as _fh:
    KEEP = json.load(_fh)

try:
    from cybersec_automation.redact import RedactionPolicy, Redactor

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


sys.path.insert(0, HERE)
kit_timing = importlib.import_module("kit_timing")

# The repo under test is the checkout this file lives in (tests/redaction_kit/ -> repo root),
# not whatever package happens to be installed.
REPO = os.path.abspath(os.path.join(HERE, os.pardir, os.pardir))


@pytest.mark.parametrize("label", list(kit_timing.SHAPES))
def test_long_line_is_hidden_and_linear(label):
    """v5: one run in a worker process timed on this process's clock; planted secrets
    hidden at three sizes, growth per step under 5x, fitted exponent under 1.2, every
    size under 60x a reference scan of the same line (kit_timing.check_shape)."""
    result, fails, rc, err = kit_timing.check_shape(REPO, label)
    assert result is not None, f"{label}: child failed (returncode {rc}): {err}"
    assert not fails, "; ".join(fails)
