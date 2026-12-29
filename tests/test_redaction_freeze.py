"""No crafted line may make a secret-hiding pattern freeze.

A line where many keys share one long value was O(n^2): "pass:could pass:could ..."
took 16 s at 256 KiB. Each key copied the rest of the line only to find that the value
starts with an ordinary word. These tests time that family, and then lines built at
random from the redactor's own words, so a new pattern is covered without listing it.
"""

from __future__ import annotations

import ast
import random
import time

import pytest
from cybersec_automation import redact
from cybersec_automation.redact import IP_PATTERNS, RedactionPolicy, Redactor

# 4x the size should cost about 4x the time; a quadratic scan costs about 16x.
MAX_GROWTH = 8.0
# Below this the ratio is mostly timer noise.
NOISE_FLOOR = 0.25

KEYS = (
    "pass:", "password=", "password: ", "secret:", "SECRET=", "token=", "password%3d",
    '"password": ', "'password', ", "-passout pass:", "PWD=", ";Password=", "pwd:",
)
# Values that are looked at and then left alone.
VALUES = ("could", "true", "5", "a***", "/x")


def _line(prefix: str, unit: str, size: int, tail: str = "") -> str:
    return prefix + (unit * (size // len(unit) + 1))[:size] + tail


def _seconds(text: str) -> float:
    redactor = Redactor(RedactionPolicy(patterns=["all"]))
    started = time.perf_counter()
    redactor.redact_text(text)
    return time.perf_counter() - started


def _assert_linear(prefix: str, unit: str, tail: str = "", small: int = 64 * 1024) -> None:
    large = _seconds(_line(prefix, unit, small * 4, tail))
    if large < NOISE_FLOOR:
        return
    base = min(_seconds(_line(prefix, unit, small, tail)) for _ in range(2))
    large = min(large, _seconds(_line(prefix, unit, small * 4, tail)))
    assert large < NOISE_FLOOR or large / base < MAX_GROWTH, (
        f"{prefix!r} + {unit!r}*n + {tail[:8]!r}: {base:.2f}s then {large:.2f}s for 4x the size"
    )


@pytest.mark.parametrize("key", KEYS)
def test_keys_sharing_one_long_value_stay_linear(key):
    for value in VALUES:
        # A key at the start of a line takes another path than one inside it.
        _assert_linear("", f"{key}{value} ")
        _assert_linear("x ", f"{key}{value} ")


@pytest.mark.parametrize("key", ('"password": ', "password=", "token="))
def test_trailing_blanks_are_not_rescanned_by_every_key(key):
    _assert_linear("", f"{key}true ", tail=" " * 20000, small=16 * 1024)


@pytest.mark.parametrize("head", ("token=true", "token=a***", 'password: "', "PWD=", "pass:could"))
def test_one_long_run_of_blanks_stays_linear(head):
    for blank in (" ", "\t"):
        _assert_linear(head, blank, small=8 * 1024)


def _vocabulary() -> list:
    """The redactor's own short strings, plus punctuation that shapes a line."""
    with open(redact.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    words = sorted(
        {
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and 0 < len(node.value) <= 24
            and node.value.isascii()
        }
    )
    return words + list("=:;&?/@\"'{}[]()<>|`$#!*,. \t\n\\-_%+a1A0") * 4


@pytest.mark.parametrize("seed", range(2))
def test_random_crafted_lines_stay_linear(seed):
    """Seeded, so a failure repeats. IP patterns are on: they are off by default."""
    assert set(IP_PATTERNS) <= set(redact.ALL_PATTERN_NAMES)
    atoms = _vocabulary()
    rng = random.Random(seed)
    for _ in range(100):
        unit = "".join(rng.choice(atoms) for _ in range(rng.choice((1, 2, 2, 3, 3, 4, 5))))[:48]
        prefix = "".join(rng.choice(atoms) for _ in range(rng.choice((0, 0, 1, 2, 3))))
        tail = rng.choice(("", " token secret password", rng.choice(atoms)))
        if unit:
            _assert_linear(prefix, unit, tail, small=4 * 1024)
