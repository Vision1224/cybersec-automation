"""Every repeated short unit must stay linear at one MiB."""

from __future__ import annotations

import time

import pytest
from cybersec_automation.redact import Redactor

SIZE = 1024 * 1024
LIMIT_SECONDS = 1.0
UNITS = (
    "=", ":", ";", "&", "?", "/", "@", '"', "'", "{", "}", "[", "]",
    "<", ">", " ", "-", "_", ".", "%", "+", "a", "1", "a1", "a-", "a1-",
    "<password>", "</password>", "<token>", "password", "password=",
    "token", "key", "secret", "Bearer ", "--password ", "-----BEGIN ",
    "key: ", "X-Api-Key=", "X-Auth-Token=", "Api-Key=", "token%3D",
    "u:p@", "&x=", '{"a":', '="', "set PGPASSWORD=", "mysql -p",
    "sshpass -p ", "Authorization: Basic ", "curl -u bob:",
)


@pytest.mark.parametrize("unit", UNITS, ids=[repr(unit) for unit in UNITS])
def test_repeated_unit_is_linear(unit):
    text = (unit * (SIZE // len(unit) + 1))[:SIZE]
    started = time.perf_counter()
    Redactor().redact_text(text)
    elapsed = time.perf_counter() - started
    assert elapsed < LIMIT_SECONDS, f"{unit!r} took {elapsed:.3f}s at 1 MiB"
