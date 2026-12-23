from __future__ import annotations

import json

import pytest
from cybersec_automation.incidents import build_incidents
from cybersec_automation.models import Finding
from cybersec_automation.report import build_report, render, render_html, render_markdown
from cybersec_automation.util import parse_timestamp

from conftest import make_event


def sample_report():
    events = [
        make_event(
            timestamp=parse_timestamp("2026-12-20T10:00:00Z"),
            event_id="evt-1",
            severity="high",
            user="alice",
            src_ip="203.0.113.44",
            message="failed login for <alice@example.com>",
        ),
        make_event(
            timestamp=parse_timestamp("2026-12-20T10:30:00Z"),
            event_id="evt-2",
            event_type="login_success",
            severity="low",
            user="bob",
            src_ip="10.10.5.44",
        ),
    ]
    moment = parse_timestamp("2026-12-20T10:00:00Z")
    finding = Finding(
        finding_id="FND-0001",
        rule_id="AUTH-001",
        rule_name="Repeated failures | demo",
        kind="threshold",
        severity="high",
        description="five failures",
        first_seen=moment,
        last_seen=moment,
        count=5,
        event_ids=["evt-1"],
        group={"user": "alice"},
        entities={"user": "alice", "src_ip": "203.0.113.44"},
        evidence=[{"event_id": "evt-1"}],
        mitre=["T1110"],
        tags=["authentication"],
    )
    incidents = build_incidents([finding])
    return build_report(
        events=events,
        unique_events=events,
        findings=[finding],
        incidents=incidents,
        dedupe_stats={
            "mode": "window",
            "window_seconds": 300,
            "input_events": 3,
            "unique_events": 2,
            "duplicate_events": 1,
            "duplicate_ratio": 0.3333,
            "groups": [
                {
                    "fingerprint": "abc",
                    "count": 2,
                    "first_seen": "2026-12-20T10:00:00Z",
                    "last_seen": "2026-12-20T10:01:00Z",
                    "event_ids": ["evt-1", "evt-3"],
                    "key": {"user": "alice"},
                }
            ],
        },
        normalize_stats={
            "records": 3,
            "normalized": 2,
            "errors": [],
            "by_source_type": {"auth": 2},
            "by_event_type": {"login_failure": 1, "login_success": 1},
            "non_synthetic": 0,
            "redactions": {"email": 1},
        },
        detection_stats={
            "events_analyzed": 2,
            "rules_loaded": 15,
            "rules_evaluated": 15,
            "rules_with_findings": 1,
            "findings_total": 1,
            "findings_by_rule": {"AUTH-001": 1},
            "findings_by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
            "rules_by_kind": {"match": 11, "threshold": 3, "sequence": 1},
        },
        redaction={
            "enabled": True,
            "mode": "mask",
            "redact_ips": False,
            "salt_configured": False,
            "counts": {"email": 1},
            "total": 1,
        },
        rules={"loaded": 15, "enabled": 15, "by_kind": {"match": 11}, "metadata": {}},
        input_label="unit-test.jsonl",
        generated_at=parse_timestamp("2026-12-22T12:00:00Z"),
    )


def test_report_structure_and_counts():
    report = sample_report()
    assert report["schema_version"] == "1.0"
    assert report["generated_at"] == "2026-12-22T12:00:00Z"
    assert report["dataset"]["events_total"] == 2
    assert report["dataset"]["synthetic"] is True
    assert report["summary"]["findings_total"] == 1
    assert report["summary"]["findings_by_severity"]["high"] == 1
    assert report["summary"]["top_rules"][0]["rule_id"] == "AUTH-001"
    assert report["summary"]["top_users"][0] == {"value": "alice", "count": 1}
    assert report["timeline"][0]["bucket"] == "2026-12-20T10:00:00Z"
    assert report["timeline"][0]["total"] == 2
    assert report["timeline"][0]["by_severity"]["high"] == 1
    assert report["timeline"][0]["by_severity"]["low"] == 1
    assert report["incidents"][0]["incident_id"] == "INC-0001"
    assert report["dedupe"]["duplicate_events"] == 1


def test_markdown_report_contains_sections_and_escapes_pipes():
    markdown = render_markdown(sample_report())
    assert "# Security Incident Summary" in markdown
    assert "## Executive summary" in markdown
    assert "## Incidents" in markdown
    assert "## Data handling" in markdown
    assert "## Findings detail" in markdown
    assert "Repeated failures \\| demo" in markdown
    assert "INC-0001" in markdown
    assert "synthetic security events" in markdown


def test_html_report_is_self_contained_and_escaped():
    html = render_html(sample_report())
    assert html.startswith("<!DOCTYPE html>")
    assert "<script" not in html.lower()
    assert "http://" not in html and "https://" not in html
    assert "Repeated failures | demo" in html
    assert "INC-0001" in html
    assert "Recommended defensive actions" in html


def test_html_escapes_untrusted_text():
    report = sample_report()
    report["findings"][0]["rule_name"] = "<script>alert(1)</script>"
    html = render_html(report)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_json_render_is_valid_json():
    payload = json.loads(render(sample_report(), "json"))
    assert payload["tool"]["name"] == "cybersec-automation"
    assert render(sample_report(), "md").startswith("#")


def test_invalid_report_format_raises():
    with pytest.raises(ValueError, match="unsupported report format"):
        render(sample_report(), "pdf")


def test_empty_report_renders_without_findings():
    report = build_report(
        events=[],
        unique_events=[],
        findings=[],
        incidents=[],
        dedupe_stats={"input_events": 0, "unique_events": 0, "duplicate_events": 0, "duplicate_ratio": 0},
        normalize_stats={},
        detection_stats={},
        redaction={"enabled": True, "mode": "mask", "counts": {}, "total": 0},
        rules={"loaded": 0},
        input_label="empty.jsonl",
    )
    markdown = render_markdown(report)
    assert "No incidents were correlated" in markdown
    assert "No findings matched" in markdown
    assert report["dataset"]["time_range"] is None
