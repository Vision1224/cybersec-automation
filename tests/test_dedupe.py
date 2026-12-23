from __future__ import annotations

import pytest
from cybersec_automation.dedupe import (
    DedupeConfig,
    DedupeError,
    deduplicate,
    event_fingerprint,
)
from cybersec_automation.util import parse_timestamp

from conftest import make_event


def at(minute: int, second: int = 0):
    return parse_timestamp(f"2026-12-20T10:{minute:02d}:{second:02d}Z")


def test_identical_events_inside_window_are_suppressed():
    events = [
        make_event(timestamp=at(0), event_id="evt-1", src_ip="203.0.113.44"),
        make_event(timestamp=at(1), event_id="evt-2", src_ip="203.0.113.44"),
    ]
    result = deduplicate(events, DedupeConfig(window_seconds=300))
    assert len(result.unique_events) == 1
    assert len(result.duplicates) == 1
    survivor = result.unique_events[0]
    assert survivor.event_id == "evt-1"
    assert survivor.duplicate_count == 1
    assert result.duplicates[0].duplicate_of == "evt-1"
    assert result.stats["duplicate_ratio"] == 0.5
    assert result.stats["groups"][0]["count"] == 2


def test_events_outside_window_are_kept():
    events = [
        make_event(timestamp=at(0), event_id="evt-1"),
        make_event(timestamp=at(10), event_id="evt-2"),
    ]
    result = deduplicate(events, DedupeConfig(window_seconds=300))
    assert len(result.unique_events) == 2
    assert result.duplicates == []
    assert result.stats["duplicate_ratio"] == 0.0


def test_different_key_fields_are_not_duplicates():
    events = [
        make_event(timestamp=at(0), event_id="evt-1", user="alice"),
        make_event(timestamp=at(1), event_id="evt-2", user="bob"),
    ]
    result = deduplicate(events)
    assert len(result.unique_events) == 2
    assert result.duplicates == []


def test_exact_mode_ignores_the_window():
    events = [
        make_event(timestamp=at(0), event_id="evt-1"),
        make_event(timestamp=at(59), event_id="evt-2"),
    ]
    result = deduplicate(events, DedupeConfig(mode="exact", window_seconds=1))
    assert len(result.unique_events) == 1


def test_custom_key_fields():
    events = [
        make_event(timestamp=at(0), event_id="evt-1", user="alice", src_ip="10.0.0.1"),
        make_event(timestamp=at(1), event_id="evt-2", user="bob", src_ip="10.0.0.1"),
    ]
    config = DedupeConfig(key_fields=["source_type", "event_type", "src_ip"])
    result = deduplicate(events, config)
    assert len(result.unique_events) == 1
    assert result.unique_events[0].duplicate_count == 1


def test_fingerprint_is_stable_and_field_sensitive():
    event = make_event(user="alice")
    assert event_fingerprint(event, list(DedupeConfig().key_fields)) == event_fingerprint(
        event, list(DedupeConfig().key_fields)
    )
    other = make_event(user="bob")
    assert event_fingerprint(event, list(DedupeConfig().key_fields)) != event_fingerprint(
        other, list(DedupeConfig().key_fields)
    )


def test_empty_input_and_config_validation():
    result = deduplicate([])
    assert result.unique_events == [] and result.stats["input_events"] == 0
    with pytest.raises(DedupeError):
        DedupeConfig(key_fields=[])
    with pytest.raises(DedupeError):
        DedupeConfig(mode="fuzzy")
    with pytest.raises(DedupeError):
        DedupeConfig(window_seconds=-1)


def test_stats_include_key_and_window():
    result = deduplicate([make_event()], DedupeConfig(window_seconds=120))
    assert result.stats["window_seconds"] == 120
    assert "event_type" in result.stats["key_fields"]
    assert result.stats["unique_events"] == 1
