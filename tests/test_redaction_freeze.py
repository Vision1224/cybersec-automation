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


@pytest.mark.parametrize(
    "unit",
    (
        '"password": true password=true ',
        "password=true -Dpassword=true ",
        "password=true ;password=true; ",
    ),
)
def test_keys_with_different_value_ends_stay_linear(unit):
    # Quoted, "-D" and ";" keys end their values in different places on one line, so
    # one remembered end was thrown away and the long tail walked again for each key.
    # The keys and the tail both grow, which is what made the cost quadratic.
    for blank in (" ", "\x0c", "'"):
        base, large = (
            _seconds(unit * pairs + blank * (20 * pairs)) for pairs in (500, 2000)
        )
        assert large < NOISE_FLOOR or large / base < MAX_GROWTH, (
            f"{unit!r} with {blank!r} tail: {base:.2f}s then {large:.2f}s for 4x the size"
        )


@pytest.mark.parametrize("unit", ("pass:;", "pass:x;", "pass:a***;", "password%3d;", "--password=***"))
def test_keys_separated_without_blanks_stay_linear(unit):
    _assert_linear("x ", unit, tail="***", small=16 * 1024)


@pytest.mark.parametrize("flag", ("--password=", "--token=", "--password ", "password=", "token="))
def test_words_joined_by_other_spaces_stay_linear(flag):
    # Key scanners do not end a value at these, but the value checks split on them.
    for space in ("\xa0", "\x0b"):
        for value in ("true", "|"):
            _assert_linear("x ", f"{flag}{value}{space}", small=16 * 1024)


@pytest.mark.parametrize("head", ("token=true", "token=a***", "password=", "x PWD=", "pass:could"))
def test_one_long_run_of_blanks_stays_linear(head):
    # Form feed and no-break space are not skipped by the key scanners, so they reach
    # the value checks, which "***" at the end sends down their longest path.
    for blank in (" ", "\t", "\x0c", "\xa0"):
        _assert_linear(head, blank, tail="***", small=8 * 1024)


@pytest.mark.parametrize(
    "text, expected",
    (
        ("curl -u a:5\u00b2 h", "curl -u a:<REDACTED:curl_user_password> h"),
        ("mysql -p5\u00b2", "mysql -p<REDACTED:mysql_password>"),
        ("?token=\u00b2", "?token=<REDACTED:url_secret_param>"),
    ),
)
def test_digit_like_characters_do_not_crash(text, expected):
    assert Redactor().redact_text(text)[0] == expected


def test_redacting_the_same_string_again_hides_the_same_password():
    text = "docker login -p hunter2Zk9\ndocker login x"
    redactor = Redactor()
    first = redactor.redact_text(text)[0]
    assert "hunter2Zk9" not in first
    assert redactor.redact_text(text)[0] == first
