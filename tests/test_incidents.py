from __future__ import annotations

import pytest
from cybersec_automation.incidents import CorrelationConfig, build_incidents
from cybersec_automation.models import Finding
from cybersec_automation.util import parse_timestamp


def finding(
    finding_id: str,
    minute: int,
    *,
    user=None,
    src_ip=None,
    severity="high",
    mitre=None,
    tags=None,
    count=1,
):
    moment = parse_timestamp(f"2026-12-20T10:{minute:02d}:00Z")
    return Finding(
        finding_id=finding_id,
        rule_id="RULE-1",
        rule_name="demo rule",
        kind="match",
        severity=severity,
        description="demo",
        first_seen=moment,
        last_seen=moment,
        count=count,
        event_ids=[f"evt-{finding_id}"],
        group={"user": user} if user else {"src_ip": src_ip} if src_ip else {},
        entities={key: value for key, value in {"user": user, "src_ip": src_ip}.items() if value},
        mitre=list(mitre or []),
        tags=list(tags or []),
    )


def test_findings_sharing_an_entity_are_correlated():
    incidents = build_incidents(
        [
            finding("FND-0001", 0, user="alice", severity="high"),
            finding("FND-0002", 10, user="alice", severity="critical"),
        ]
    )
    assert len(incidents) == 1
    incident = incidents[0]
    assert incident.severity == "critical"
    assert incident.finding_ids == ["FND-0001", "FND-0002"]
    assert incident.event_count == 2
    assert incident.entities["user"] == "alice"
    assert incident.status == "open"
    assert incident.recommended_actions


def test_findings_outside_the_window_stay_separate():
    incidents = build_incidents(
        [
            finding("FND-0001", 0, user="alice"),
            finding("FND-0002", 50, user="alice"),
        ],
        CorrelationConfig(window_seconds=600),
    )
    assert len(incidents) == 2


def test_findings_without_shared_entities_stay_separate():
    incidents = build_incidents(
        [
            finding("FND-0001", 0, user="alice"),
            finding("FND-0002", 1, src_ip="203.0.113.44"),
        ]
    )
    assert len(incidents) == 2


def test_correlation_chains_through_shared_entities():
    incidents = build_incidents(
        [
            finding("FND-0001", 0, user="alice", src_ip="203.0.113.44"),
            finding("FND-0002", 5, src_ip="203.0.113.44"),
            finding("FND-0003", 9, user="bob"),
        ],
        CorrelationConfig(window_seconds=600),
    )
    assert len(incidents) == 2
    sizes = sorted(len(incident.finding_ids) for incident in incidents)
    assert sizes == [1, 2]


def test_incident_merges_mitre_and_playbook_actions():
    incidents = build_incidents(
        [
            finding("FND-0001", 0, user="alice", mitre=["T1003"], tags=["endpoint"]),
            finding("FND-0002", 1, user="alice", mitre=["T1567"], tags=["exfiltration"]),
        ]
    )
    incident = incidents[0]
    assert set(incident.mitre) == {"T1003", "T1567"}
    assert any("Isolate the endpoint" in action for action in incident.recommended_actions)
    assert any("outbound transfer" in action for action in incident.recommended_actions)
    assert incident.timeline[0]["finding_id"] == "FND-0001"


def test_incident_ids_are_ordered_by_severity():
    incidents = build_incidents(
        [
            finding("FND-0001", 0, user="alice", severity="low"),
            finding("FND-0002", 1, user="bob", severity="critical"),
        ]
    )
    assert incidents[0].incident_id == "INC-0001"
    assert incidents[0].severity == "critical"
    assert incidents[1].severity == "low"


def test_empty_findings_produce_no_incidents():
    assert build_incidents([]) == []


def test_correlation_config_validation():
    with pytest.raises(ValueError):
        CorrelationConfig(window_seconds=-5)
