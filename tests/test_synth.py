from __future__ import annotations

import ipaddress
import json
import re

import pytest
from cybersec_automation.synth import SCENARIOS, generate_events

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ALLOWED_NETWORKS = [
    ipaddress.ip_network("10.10.0.0/16"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


def _walk_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _walk_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_strings(item)


def test_generation_is_deterministic_for_a_seed():
    first = generate_events(scenario="mixed", count=40, seed=11)
    second = generate_events(scenario="mixed", count=40, seed=11)
    assert first == second
    other = generate_events(scenario="mixed", count=40, seed=12)
    assert first != other


def test_every_record_is_marked_synthetic():
    for record in generate_events(scenario="mixed", count=30, seed=3):
        assert record.get("synthetic") is True


def test_only_reserved_addresses_are_used():
    for record in generate_events(scenario="mixed", count=80, seed=5):
        for text in _walk_strings(record):
            for match in IP_RE.findall(text):
                address = ipaddress.ip_address(match)
                assert any(address in network for network in ALLOWED_NETWORKS), match


def test_count_target_and_duplicates():
    records = generate_events(scenario="mixed", count=50, seed=7, duplicate_ratio=0.1)
    assert len(records) >= 50
    assert len(records) > 50  # duplicates were injected on top of the target
    fingerprints = {
        json.dumps(
            {
                key: value
                for key, value in record.items()
                if key not in ("ts", "@timestamp", "time", "eventTime", "alert_time")
            },
            sort_keys=True,
        )
        for record in records
    }
    assert len(fingerprints) < len(records)


def test_duplicate_ratio_increases_record_count():
    base = generate_events(scenario="mixed", count=60, seed=7, duplicate_ratio=0)
    duplicated = generate_events(scenario="mixed", count=60, seed=7, duplicate_ratio=0.2)
    assert len(duplicated) > len(base)


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_all_scenarios_generate_synthetic_records(scenario):
    records = generate_events(scenario=scenario, count=20, seed=1)
    assert records
    assert all(record["synthetic"] is True for record in records)
    for record in records:
        assert any(key in record for key in ("ts", "@timestamp", "time", "eventTime", "alert_time"))


def test_brute_force_story_contains_failures_and_success():
    records = generate_events(scenario="brute_force", count=20, seed=7, duplicate_ratio=0)
    failures = [r for r in records if r.get("result") == "failure" and r.get("user") == "alice"]
    successes = [r for r in records if r.get("result") == "success" and r.get("user") == "alice"]
    privileged = [r for r in records if r.get("user") == "admin" and r.get("is_admin")]
    assert len(failures) >= 5
    assert len(successes) == 1
    assert privileged


def test_unknown_scenario_raises():
    with pytest.raises(ValueError, match="unknown scenario"):
        generate_events(scenario="nope")


def test_base_time_is_respected():
    from datetime import datetime, timezone

    base = datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc)
    records = generate_events(scenario="benign", count=5, seed=2, base_time=base)
    timestamps = sorted(
        record.get("ts")
        or record.get("@timestamp")
        or record.get("time")
        or record.get("eventTime")
        for record in records
    )
    assert timestamps[0].startswith("2027-01-01")
