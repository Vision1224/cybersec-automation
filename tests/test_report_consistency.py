"""Cross-format consistency: JSON, Markdown and HTML report the same facts."""

from __future__ import annotations

import json
import re

import pytest
from cybersec_automation.pipeline import PipelineConfig, run_pipeline
from cybersec_automation.report import render_html, render_json, render_markdown
from cybersec_automation.rules import RuleSet
from cybersec_automation.severity import SeverityProfile
from cybersec_automation.util import load_records, parse_timestamp

from conftest import FIXTURES, REPO_ROOT


@pytest.fixture(scope="module")
def report() -> dict:
    records = load_records(str(FIXTURES / "mixed.jsonl"))
    config = PipelineConfig(
        rules=RuleSet.from_file(str(REPO_ROOT / "config" / "rules.json")),
        severity_profile=SeverityProfile.from_file(
            str(REPO_ROOT / "config" / "severity_profile.json")
        ),
    )
    result = run_pipeline(
        records,
        config,
        input_label="examples/events/mixed.jsonl",
        generated_at=parse_timestamp("2026-12-20T09:00:00Z"),
    )
    return result.report


def test_every_finding_and_incident_appears_in_all_formats(report):
    markdown = render_markdown(report)
    html = render_html(report)
    payload = json.loads(render_json(report))
    assert payload == report
    for finding in report["findings"]:
        for text in (markdown, html):
            assert finding["finding_id"] in text
            assert finding["rule_id"] in text
    for incident in report["incidents"]:
        for text in (markdown, html):
            assert incident["incident_id"] in text
            assert incident["severity"].upper() in text.upper()


def test_summary_counts_match_detail_rows(report):
    markdown = render_markdown(report)
    html = render_html(report)
    summary = report["summary"]
    for text in (markdown, html):
        assert str(summary["findings_total"]) in text
        assert str(summary["incidents_total"]) in text
    assert html.count("finding_id") == 0
    rows = re.findall(r'<th scope="row"><code>(FND-\d+)</code></th>', html)
    assert len(rows) == summary["findings_total"]
    assert len(set(rows)) == len(rows)


def test_severity_counts_agree_with_findings(report):
    counts = report["summary"]["findings_by_severity"]
    for severity in ("critical", "high", "medium", "low", "info"):
        observed = sum(
            1 for finding in report["findings"] if finding["severity"] == severity
        )
        assert counts[severity] == observed, severity


def test_top_entities_and_techniques_render_everywhere(report):
    markdown = render_markdown(report)
    html = render_html(report)
    for group in ("top_users", "top_source_ips", "top_techniques"):
        for item in report["summary"][group]:
            assert item["value"] in markdown, (group, item)
            assert item["value"] in html, (group, item)


def test_activity_timeline_renders_everywhere(report):
    markdown = render_markdown(report)
    html = render_html(report)
    assert report["timeline"]
    for bucket in report["timeline"]:
        assert bucket["bucket"] in markdown
        assert bucket["bucket"] in html
    assert "Hour (UTC)" in markdown
    assert "Hour (UTC)" in html


def test_incident_timelines_and_actions_render_everywhere(report):
    markdown = render_markdown(report)
    html = render_html(report)
    assert report["incidents"]
    for incident in report["incidents"]:
        for action in incident["recommended_actions"]:
            assert action in markdown
            assert action in html
        for entry in incident["timeline"]:
            assert entry["rule_id"] in markdown
            assert entry["rule_id"] in html
    assert "Recommended defensive actions" in markdown
    assert "Recommended defensive actions" in html


def test_redaction_and_dedupe_statistics_agree(report):
    markdown = render_markdown(report)
    html = render_html(report)
    for value in (
        report["redaction"]["total"],
        report["dedupe"]["duplicate_events"],
        report["dedupe"]["unique_events"],
    ):
        assert str(value) in markdown
        assert str(value) in html
    assert "{:.1f}%".format(report["dedupe"]["duplicate_ratio"] * 100) in markdown
    assert "{:.1f}%".format(report["dedupe"]["duplicate_ratio"] * 100) in html


def test_detection_coverage_is_reported_everywhere(report):
    markdown = render_markdown(report)
    html = render_html(report)
    for text in (markdown, html):
        assert "Detection coverage" in text
        assert str(report["detection"]["rules_loaded"]) in text
        assert str(report["detection"]["rules_evaluated"]) in text


def test_report_is_self_describing(report):
    markdown = render_markdown(report)
    html = render_html(report)
    assert report["tool"]["name"] in markdown and report["tool"]["name"] in html
    assert report["tool"]["version"] in markdown and report["tool"]["version"] in html
    assert report["schema_version"] in json.dumps(report)
    assert "synthetic" in markdown and "synthetic" in html
