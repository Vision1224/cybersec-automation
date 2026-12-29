"""No crafted line may make a secret-hiding pattern freeze.

A line where many keys share one long value was O(n^2): "pass:could pass:could ..."
took 16 s at 256 KiB. Each key copied the rest of the line only to find that the value
is ordinary text or already masked. These tests time the shapes found so far. They
cannot show that no other shape exists.
"""

from __future__ import annotations

import time

import pytest
from cybersec_automation.redact import RedactionPolicy, Redactor

SMALL = 32 * 1024
# 4x the size should cost about 4x the time; a quadratic scan costs about 16x.
MAX_GROWTH = 8.0
# Below this the ratio is mostly timer noise. A quadratic case takes seconds here.
NOISE_FLOOR = 0.4

KEYS = (
    "pass:", "password=", "password: ", "token=", "password%3d", '"password": ',
    "'password': ", "-passout pass:", "--password ", "PWD=", ";Password=",
    "set PASSWORD=", "export token=",
)
# (value, end of line): each value is looked at and then left alone.
VALUES = (
    ("could", ""),
    ("true", ""),
    ("* ", "***"),
    ("a***", ""),
    ("1" * 70, ""),
    ("/x", ""),
)


def _line(prefix: str, unit: str, size: int, tail: str) -> str:
    return prefix + (unit * (size // len(unit) + 1))[:size] + tail


def _seconds(text: str) -> float:
    redactor = Redactor(RedactionPolicy(patterns=["all"]))
    started = time.perf_counter()
    redactor.redact_text(text)
    return time.perf_counter() - started


def _assert_linear(prefix: str, unit: str, tail: str = "", small: int = SMALL) -> None:
    large = _seconds(_line(prefix, unit, small * 4, tail))
    if large < NOISE_FLOOR:
        return
    base = min(_seconds(_line(prefix, unit, small, tail)) for _ in range(2))
    large = min(large, _seconds(_line(prefix, unit, small * 4, tail)))
    assert large < NOISE_FLOOR or large / base < MAX_GROWTH, (
        f"{prefix!r} + {unit[:30]!r}*n + {tail[:8]!r}: "
        f"{base:.2f}s then {large:.2f}s for 4x the size"
    )


@pytest.mark.parametrize("key", KEYS)
def test_keys_sharing_one_long_value_stay_linear(key):
    for value, tail in VALUES:
        # A key at the start of a line takes another path than one inside it.
        _assert_linear("", f"{key}{value} ", tail)
        _assert_linear("x ", f"{key}{value} ", tail)


@pytest.mark.parametrize("key", ('"password": ', "password=", "token="))
def test_trailing_blanks_are_not_rescanned_by_every_key(key):
    _assert_linear("", f"{key}true ", tail=" " * 20000, small=16 * 1024)


@pytest.mark.parametrize("head", ("token=true", "token=a***", "password=", "x PWD=", "pass:could"))
def test_one_long_run_of_blanks_stays_linear(head):
    # Form feed and no-break space are not skipped by the key scanners, so they reach
    # the value checks, which "***" at the end sends down their longest path.
    for blank in (" ", "\t", "\x0c", "\xa0"):
        _assert_linear(head, blank, tail="***", small=8 * 1024)


@pytest.mark.parametrize("text", ("curl -u a:5\u00b2 h", "mysql -p5\u00b2", "?token=\u00b2"))
def test_digit_like_characters_do_not_crash(text):
    Redactor().redact_text(text)
