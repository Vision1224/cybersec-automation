"""Shared fixtures and helpers for the test suite."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from cybersec_automation.models import SecurityEvent
from cybersec_automation.rules import RuleSet
from cybersec_automation.util import parse_timestamp
from hypothesis import HealthCheck, settings

settings.register_profile(
    "default",
    max_examples=30,
    deadline=1000,
    derandomize=True,
    database=None,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.register_profile(
    "ci",
    max_examples=500,
    deadline=None,
    derandomize=False,
    database=None,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "examples" / "events"


def make_event(**overrides) -> SecurityEvent:
    payload = {
        "timestamp": parse_timestamp("2026-12-20T10:00:00Z"),
        "source": "test-sensor",
        "source_type": "auth",
        "event_type": "login_failure",
        "event_id": overrides.pop("event_id", "evt-test"),
    }
    payload.update(overrides)
    return SecurityEvent(**payload)


def write_jsonl(path: Path, records) -> Path:
    path.write_text(
        "".join(json.dumps(record) + "\n" for record in records), encoding="utf-8"
    )
    return path


@pytest.fixture
def event_factory():
    return make_event


@pytest.fixture
def default_rules() -> RuleSet:
    return RuleSet.bundled()


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES
