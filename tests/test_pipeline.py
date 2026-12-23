from __future__ import annotations

import json

import pytest
from cybersec_automation.normalize import NormalizationError
from cybersec_automation.pipeline import PipelineConfig, run_pipeline
from cybersec_automation.rules import RuleSet
from cybersec_automation.util import load_records

from conftest import FIXTURES


def config(**overrides):
    payload = {"rules": RuleSet.bundled()}
    payload.update(overrides)
    return PipelineConfig(**payload)


def test_pipeline_end_to_end_on_example_dataset():
    records = load_records(str(FIXTURES / "mixed.jsonl"))
    result = run_pipeline(records, config(), input_label="mixed.jsonl")
    assert len(result.events) == len(records)
    assert len(result.unique_events) < len(result.events)
    assert result.findings
    assert result.incidents
    report = result.report
    assert report["dataset"]["synthetic"] is True
    assert report["dataset"]["input"] == "mixed.jsonl"
    assert report["summary"]["findings_total"] == len(result.findings)
    assert report["summary"]["incidents_total"] == len(result.incidents)
    assert report["redaction"]["total"] > 0
    assert report["detection"]["rules_loaded"] == 15
    assert result.stats["normalization"]["normalized"] == len(records)


def test_pipeline_requires_synthetic_events_by_default():
    records = [
        {
            "timestamp": "2026-12-20T10:00:00Z",
            "synthetic": False,
            "user": "real-user",
            "message": "production event",
        }
    ]
    with pytest.raises(NormalizationError, match="synthetic"):
        run_pipeline(records, config(), input_label="real.jsonl")
    result = run_pipeline(
        records, config(require_synthetic=False), input_label="real.jsonl"
    )
    assert result.report["dataset"]["non_synthetic_events"] == 1
    assert result.report["dataset"]["synthetic"] is False


def test_pipeline_min_severity_filters_findings():
    records = load_records(str(FIXTURES / "mixed.jsonl"))
    everything = run_pipeline(records, config(), input_label="mixed.jsonl")
    critical_only = run_pipeline(
        records, config(min_severity="critical"), input_label="mixed.jsonl"
    )
    assert 0 < len(critical_only.findings) <= len(everything.findings)
    assert all(finding.severity == "critical" for finding in critical_only.findings)


def test_pipeline_redacts_secrets_in_artifacts():
    records = load_records(str(FIXTURES / "cloud_audit.jsonl"))
    result = run_pipeline(records, config(), input_label="cloud.jsonl")
    serialized = json.dumps([event.to_dict() for event in result.events])
    for secret in ("Exfil#2026", "AKIAIOSFODNN7EXAMPLE", "ghp_A1b2"):
        assert secret not in serialized
    assert result.report["redaction"]["counts"]
    assert result.report["redaction"]["enabled"] is True


def test_pipeline_keep_raw_and_custom_rules():
    records = load_records(str(FIXTURES / "auth.jsonl"))
    rules = RuleSet.from_dict(
        {
            "rules": [
                {
                    "id": "CUSTOM-1",
                    "name": "any login failure",
                    "kind": "match",
                    "severity": "low",
                    "condition": {"field": "event_type", "op": "eq", "value": "login_failure"},
                }
            ]
        }
    )
    result = run_pipeline(
        records, config(rules=rules, keep_raw=True), input_label="auth.jsonl"
    )
    assert result.events[0].raw
    assert [finding.rule_id for finding in result.findings] == ["CUSTOM-1"]
    assert len(result.findings) == 1
    assert result.findings[0].count == 5  # duplicate failures collapse into one weighted finding


def test_pipeline_with_redaction_disabled():
    from cybersec_automation.redact import RedactionPolicy

    records = load_records(str(FIXTURES / "cloud_audit.jsonl"))
    result = run_pipeline(
        records,
        config(redaction_policy=RedactionPolicy(enabled=False)),
        input_label="cloud.jsonl",
    )
    assert result.report["redaction"]["enabled"] is False
    assert result.report["redaction"]["total"] == 0


def test_pipeline_is_deterministic():
    records = load_records(str(FIXTURES / "mixed.jsonl"))
    first = run_pipeline(records, config(), input_label="mixed.jsonl")
    second = run_pipeline(records, config(), input_label="mixed.jsonl")
    assert [f.to_dict() for f in first.findings] == [f.to_dict() for f in second.findings]
    assert [i.to_dict() for i in first.incidents] == [i.to_dict() for i in second.incidents]
