"""Every repeated short unit must stay linear at one MiB."""

from __future__ import annotations

import time

import pytest
from cybersec_automation.redact import Redactor

SMALL_SIZE = 256 * 1024
LARGE_SIZE = 1024 * 1024
# The 1 MiB ceiling is a multiple of a plain Python scan of the same line, timed here,
# so a slower machine gets a higher ceiling (a fixed 3 s failed on a slower runner).
CEILING_FACTOR = 60.0
MAX_GROWTH = 6.0
UNITS = (
    "=", ":", ";", "&", "?", "/", "@", '"', "'", "{", "}", "[", "]",
    "<", ">", " ", "-", "_", ".", "%", "+", "a", "1", "a1", "a-", "a1-",
    "<password>", "</password>", "<token>", "password", "password=",
    "token", "key", "secret", "Bearer ", "--password ", "-----BEGIN ",
    "key: ", "X-Api-Key=", "X-Auth-Token=", "Api-Key=", "token%3D",
    "u:p@", "&x=", '{"a":', '="', "set PGPASSWORD=", "mysql -p",
    "sshpass -p ", "Authorization: Basic ", "curl -u bob:",
    # quadratic before this fix: digit runs (phone, card, IP scans), JWT runs,
    # repeated command words, and query markers with no "="
    "1.", "1-", "+1 ", "1 ", "1.2.", "10.0.", "eyJa.", "eyJ-",
    "curl ", "mysql ", "kubectl ", "#//", "?//",
)

# The same units with keywords at the end, so the early exit for lines without any
# keyword cannot hide a slow scan ("<" repeated was O(n^2) only in this form).
KEYWORD_TAIL = " token secret password"


def _reference(text: str) -> str:
    out = []
    append = out.append
    for i in range(len(text)):
        ch = text[i]
        if ch.isalnum() or ch in "_-.":
            append(ch)
        elif ch in " \t":
            append(" ")
        else:
            append(ch)
    return "".join(out)


def _ceiling(unit: str, tail: str = "") -> float:
    text = (unit * (LARGE_SIZE // len(unit) + 1))[: LARGE_SIZE - len(tail)] + tail
    runs = []
    for _ in range(2):
        started = time.perf_counter()
        _reference(text)
        runs.append(time.perf_counter() - started)
    return CEILING_FACTOR * min(runs)


def _best_time(unit: str, size: int, tail: str = "") -> float:
    text = (unit * (size // len(unit) + 1))[: size - len(tail)] + tail
    runs = []
    for _ in range(3):
        started = time.perf_counter()
        Redactor().redact_text(text)
        runs.append(time.perf_counter() - started)
    return min(runs)


@pytest.mark.parametrize("unit", UNITS, ids=[repr(unit) for unit in UNITS])
def test_repeated_unit_is_linear(unit):
    small = _best_time(unit, SMALL_SIZE)
    large = _best_time(unit, LARGE_SIZE)
    ceiling = _ceiling(unit)
    assert large < ceiling, f"{unit!r} took {large:.3f}s at 1 MiB (ceiling {ceiling:.2f}s)"
    if large >= 0.5:
        assert large / small < MAX_GROWTH, (
            f"{unit!r} grew {large / small:.1f}x from 256 KiB to 1 MiB"
        )


KEYWORD_UNITS = (
    "<", "</", "`<&", "<a", ".'mysql -p", "a=", "1.", "curl ", "#//", "://AKIA=", "//a=",
    "password=<<A\nx", "PASSWORD=\\\n", "password:\n\n",
    "password='\\'", "\\'", "'\\\\'",
    "&lt;", "&lt;a=&quot;", "&lt;key=&quot;password&quot; value=&quot;",
    '<setting name="secret">', '<setting name="secret"> ',
    'password="""', "secret='''x", 'password="""\n',
    "export PASSWORD=\\\n", "\\\n", "PASSWORD=\\\n\\\n",
    "machine h\n", "\n  machine ", "machine h login u\n", " m",
)


@pytest.mark.parametrize("unit", KEYWORD_UNITS, ids=[repr(unit) for unit in KEYWORD_UNITS])
def test_repeated_unit_with_keywords_is_linear(unit):
    small = _best_time(unit, SMALL_SIZE, KEYWORD_TAIL)
    large = _best_time(unit, LARGE_SIZE, KEYWORD_TAIL)
    ceiling = _ceiling(unit, KEYWORD_TAIL)
    assert large < ceiling, f"{unit!r} took {large:.3f}s at 1 MiB (ceiling {ceiling:.2f}s)"
    if large >= 0.5:
        assert large / small < MAX_GROWTH, (
            f"{unit!r} grew {large / small:.1f}x from 256 KiB to 1 MiB"
        )
