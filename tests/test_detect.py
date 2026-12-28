from __future__ import annotations

from cybersec_automation.detect import DetectionEngine, detect
from cybersec_automation.rules import RuleSet
from cybersec_automation.util import parse_timestamp

from conftest import make_event


def rule(**overrides):
    payload = {
        "id": "TEST-001",
        "name": "test rule",
        "kind": "match",
        "severity": "high",
        "condition": {"field": "event_type", "op": "eq", "value": "login_failure"},
    }
    payload.update(overrides)
    return payload


def at(minute: int, second: int = 0):
    return parse_timestamp(f"2026-12-20T10:{minute:02d}:{second:02d}Z")


def test_match_rule_produces_one_finding_per_event():
    events = [
        make_event(timestamp=at(0), event_id="evt-1"),
        make_event(timestamp=at(1), event_id="evt-2", event_type="login_success"),
        make_event(timestamp=at(2), event_id="evt-3"),
    ]
    result = detect(events, RuleSet.from_dict({"rules": [rule()]}))
    assert len(result.findings) == 2
    assert result.findings[0].event_ids == ["evt-1"]
    assert result.findings[0].finding_id == "FND-0001"
    assert result.findings[1].finding_id == "FND-0002"
    assert result.stats["findings_total"] == 2
    assert result.stats["rules_with_findings"] == 1


def test_match_rule_counts_suppressed_duplicates():
    events = [make_event(timestamp=at(0), event_id="evt-1", duplicate_count=4)]
    result = detect(events, RuleSet.from_dict({"rules": [rule()]}))
    assert result.findings[0].count == 5
    assert result.findings[0].event_ids == ["evt-1"]


def test_grouped_match_rule_aggregates_within_window():
    events = [
        make_event(timestamp=at(0), event_id="evt-1", src_ip="203.0.113.44"),
        make_event(timestamp=at(1), event_id="evt-2", src_ip="203.0.113.44"),
        make_event(timestamp=at(10), event_id="evt-3", src_ip="203.0.113.44"),
        make_event(timestamp=at(11), event_id="evt-4", src_ip="198.51.100.23"),
    ]
    rules = RuleSet.from_dict(
        {"rules": [rule(group_by=["src_ip"], window_seconds=900)]}
    )
    result = detect(events, rules)
    assert len(result.findings) == 2
    assert result.findings[0].count == 3
    assert result.findings[0].group == {"src_ip": "203.0.113.44"}


def test_threshold_rule_sliding_window():
    events = [
        make_event(timestamp=at(0), event_id=f"evt-{index}", user="alice")
        for index in range(3)
    ] + [make_event(timestamp=at(10), event_id="evt-late", user="alice")]
    rules = RuleSet.from_dict(
        {
            "rules": [
                rule(
                    id="THR-1",
                    kind="threshold",
                    group_by=["user"],
                    threshold=3,
                    window_seconds=60,
                )
            ]
        }
    )
    result = detect(events, rules)
    assert len(result.findings) == 1
    assert result.findings[0].count == 3
    assert result.findings[0].group == {"user": "alice"}


def test_threshold_rule_weights_duplicates():
    events = [
        make_event(timestamp=at(0), event_id="evt-1", user="alice", duplicate_count=2),
        make_event(timestamp=at(1), event_id="evt-2", user="alice"),
    ]
    rules = RuleSet.from_dict(
        {
            "rules": [
                rule(
                    id="THR-1",
                    kind="threshold",
                    group_by=["user"],
                    threshold=4,
                    window_seconds=60,
                )
            ]
        }
    )
    result = detect(events, rules)
    assert len(result.findings) == 1
    assert result.findings[0].count == 4


def test_sequence_rule_requires_ordered_steps():
    rules = RuleSet.from_dict(
        {
            "rules": [
                rule(
                    id="SEQ-1",
                    kind="sequence",
                    severity="critical",
                    group_by=["user"],
                    window_seconds=300,
                    steps=[
                        {
                            "min_count": 2,
                            "condition": {"field": "event_type", "op": "eq", "value": "login_failure"},
                        },
                        {
                            "condition": {"field": "event_type", "op": "eq", "value": "login_success"},
                        },
                    ],
                )
            ]
        }
    )
    events = [
        make_event(timestamp=at(0), event_id="evt-1", user="alice"),
        make_event(timestamp=at(1), event_id="evt-2", user="alice"),
        make_event(timestamp=at(2), event_id="evt-3", user="alice", event_type="login_success"),
    ]
    result = detect(events, rules)
    assert len(result.findings) == 1
    assert result.findings[0].count == 3
    assert result.findings[0].kind == "sequence"

    unmatched = [
        make_event(timestamp=at(0), event_id="evt-1", user="alice"),
        make_event(timestamp=at(1), event_id="evt-2", user="alice"),
        make_event(timestamp=at(2), event_id="evt-3", user="bob", event_type="login_success"),
    ]
    assert detect(unmatched, rules).findings == []


def test_min_severity_filters_findings():
    rules = RuleSet.from_dict(
        {
            "rules": [
                rule(id="LOW-1", severity="low"),
                rule(id="CRIT-1", severity="critical"),
            ]
        }
    )
    events = [make_event(timestamp=at(0), event_id="evt-1")]
    result = detect(events, rules, min_severity="high")
    assert [finding.rule_id for finding in result.findings] == ["CRIT-1"]


def test_max_findings_cap_is_enforced():
    events = [
        make_event(timestamp=at(0, index), event_id=f"evt-{index}") for index in range(10)
    ]
    rules = RuleSet.from_dict({"rules": [rule(max_findings=3)]})
    result = detect(events, rules)
    assert len(result.findings) == 3


def test_findings_are_sorted_by_severity_then_time():
    rules = RuleSet.from_dict(
        {
            "rules": [
                rule(id="LOW-1", severity="low"),
                rule(id="CRIT-1", severity="critical"),
            ]
        }
    )
    events = [make_event(timestamp=at(0), event_id="evt-1")]
    result = detect(events, rules)
    assert [finding.severity for finding in result.findings] == ["critical", "low"]


def test_evidence_is_limited_and_entities_are_extracted():
    events = [
        make_event(
            timestamp=at(0, index),
            event_id=f"evt-{index}",
            user="alice",
            src_ip="203.0.113.44",
            host="ws-001.example.com",
        )
        for index in range(8)
    ]
    grouped = rule(group_by=["user"], window_seconds=900)
    engine = DetectionEngine(RuleSet.from_dict({"rules": [grouped]}), max_evidence=3)
    result = engine.run(events)
    assert len(result.findings[0].evidence) == 3
    assert result.findings[0].entities["user"] == "alice"
    assert result.findings[0].entities["src_ip"] == "203.0.113.44"
    assert result.findings[0].evidence[0]["event_id"] == "evt-0"


def test_no_rules_means_no_findings():
    result = detect([make_event()], RuleSet.from_dict({"rules": []}))
    assert result.findings == []
    assert result.stats["rules_loaded"] == 0


def test_disabled_rules_are_skipped():
    rules = RuleSet.from_dict({"rules": [rule(enabled=False)]})
    result = detect([make_event()], rules)
    assert result.findings == []
    assert result.stats["rules_evaluated"] == 0


def test_bundled_rules_detect_the_brute_force_story():
    from cybersec_automation.normalize import normalize_records

    raw = [
        {
            "synthetic": True,
            "ts": f"2026-12-20T10:0{minute}:00Z",
            "user": "alice",
            "result": "failure",
            "service": "vpn",
            "src": "203.0.113.44",
        }
        for minute in range(5)
    ] + [
        {
            "synthetic": True,
            "ts": "2026-12-20T10:06:00Z",
            "user": "alice",
            "result": "success",
            "service": "vpn",
            "src": "203.0.113.44",
        }
    ]
    events, _ = normalize_records(raw)
    result = detect(events, RuleSet.bundled())
    rule_ids = {finding.rule_id for finding in result.findings}
    assert {"AUTH-001", "AUTH-003"} <= rule_ids
    sequence = next(f for f in result.findings if f.rule_id == "AUTH-003")
    assert sequence.severity == "critical"
    assert sequence.mitre == ["T1110", "T1078"]
