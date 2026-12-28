from __future__ import annotations

import pytest
from cybersec_automation.models import Finding, Incident, SecurityEvent, Severity
from cybersec_automation.util import parse_timestamp


def test_severity_aliases_and_ordering():
    assert Severity.parse("CRITICAL") is Severity.CRITICAL
    assert Severity.parse("moderate") is Severity.MEDIUM
    assert Severity.parse("warning") is Severity.MEDIUM
    assert Severity.parse("debug") is Severity.INFO
    assert Severity.parse("nonsense", Severity.LOW) is Severity.LOW
    assert Severity.HIGH > Severity.MEDIUM
    assert Severity.LOW < Severity.HIGH
    assert Severity.HIGH >= Severity.HIGH
    assert Severity.highest(["low", "critical", "medium"]) is Severity.CRITICAL
    assert Severity.highest([]) is Severity.INFO


def test_severity_rejects_unknown_value():
    with pytest.raises(ValueError):
        Severity.parse("apocalyptic")


def test_event_round_trip():
    event = SecurityEvent(
        timestamp=parse_timestamp("2026-12-20T10:00:00Z"),
        source="sensor",
        source_type="edr",
        event_type="process_start",
        event_id="evt-1",
        user="alice",
        src_ip="10.0.0.5",
        src_internal=True,
        bytes_out=1024,
        mitre=["T1059"],
        tags=["endpoint"],
        attributes={"rule.name": "demo"},
        duplicate_count=2,
        synthetic=True,
    )
    payload = event.to_dict()
    assert payload["timestamp"] == "2026-12-20T10:00:00Z"
    assert payload["duplicate_count"] == 2
    assert payload["src_internal"] is True
    restored = SecurityEvent.from_dict(payload)
    assert restored.to_dict() == payload


def test_event_to_dict_omits_empty_optional_fields():
    event = SecurityEvent(
        timestamp=parse_timestamp("2026-12-20T10:00:00Z"),
        source="sensor",
        source_type="auth",
        event_type="login_failure",
    )
    payload = event.to_dict()
    assert "user" not in payload
    assert "raw" not in payload
    assert "mitre" not in payload
    assert payload["synthetic"] is True


def test_event_from_dict_requires_core_fields():
    with pytest.raises(ValueError, match="timestamp"):
        SecurityEvent.from_dict({"source_type": "auth", "event_type": "login_failure"})
    with pytest.raises(ValueError, match="source_type"):
        SecurityEvent.from_dict({"timestamp": "2026-12-20T10:00:00Z", "event_type": "x"})


def test_event_replace_is_copy_on_write():
    event = SecurityEvent(
        timestamp=parse_timestamp("2026-12-20T10:00:00Z"),
        source="sensor",
        source_type="auth",
        event_type="login_failure",
    )
    updated = event.replace(severity="high")
    assert updated.severity == "high"
    assert event.severity == "info"


def test_finding_and_incident_serialization():
    moment = parse_timestamp("2026-12-20T10:00:00Z")
    finding = Finding(
        finding_id="FND-0001",
        rule_id="AUTH-001",
        rule_name="Repeated failures",
        kind="threshold",
        severity="high",
        description="five failures",
        first_seen=moment,
        last_seen=moment,
        count=5,
        event_ids=["evt-1"],
        group={"user": "alice"},
        entities={"user": "alice"},
        evidence=[{"event_id": "evt-1"}],
        mitre=["T1110"],
        tags=["authentication"],
    )
    payload = finding.to_dict()
    assert payload["finding_id"] == "FND-0001"
    assert payload["first_seen"] == "2026-12-20T10:00:00Z"
    assert payload["group"] == {"user": "alice"}

    incident = Incident(
        incident_id="INC-0001",
        title="demo",
        severity="high",
        status="open",
        created_at=moment,
        updated_at=moment,
        finding_ids=["FND-0001"],
        event_count=5,
        entities={"user": "alice"},
        recommended_actions=["Review"],
    )
    incident_payload = incident.to_dict()
    assert incident_payload["incident_id"] == "INC-0001"
    assert incident_payload["severity"] == "high"
    assert incident_payload["recommended_actions"] == ["Review"]
