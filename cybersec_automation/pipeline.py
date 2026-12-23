"""End-to-end pipeline: normalize, score, dedupe, detect, correlate, report."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from cybersec_automation.dedupe import DedupeConfig, DedupeResult, deduplicate
from cybersec_automation.detect import DetectionResult, detect
from cybersec_automation.incidents import CorrelationConfig, build_incidents
from cybersec_automation.models import Finding, Incident, SecurityEvent
from cybersec_automation.normalize import NormalizeOptions, NormalizeStats, normalize_records
from cybersec_automation.redact import RedactionPolicy, Redactor
from cybersec_automation.report import build_report
from cybersec_automation.rules import RuleSet
from cybersec_automation.severity import SeverityProfile, apply_severity


@dataclass
class PipelineConfig:
    rules: RuleSet
    severity_profile: SeverityProfile = field(default_factory=SeverityProfile.default)
    dedupe_config: DedupeConfig = field(default_factory=DedupeConfig)
    correlation_config: CorrelationConfig = field(default_factory=CorrelationConfig)
    redaction_policy: RedactionPolicy = field(default_factory=RedactionPolicy.default)
    source: Optional[str] = None
    keep_raw: bool = False
    require_synthetic: bool = True
    min_severity: Optional[str] = None
    max_evidence: int = 5

    def make_redactor(self) -> Redactor:
        return Redactor(self.redaction_policy)


@dataclass
class PipelineResult:
    events: List[SecurityEvent]
    unique_events: List[SecurityEvent]
    duplicates: List[SecurityEvent]
    findings: List[Finding]
    incidents: List[Incident]
    report: Dict[str, Any]
    normalize_stats: NormalizeStats
    dedupe_result: DedupeResult
    detection_result: DetectionResult

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            "normalization": self.normalize_stats.as_dict(),
            "dedupe": self.dedupe_result.stats,
            "detection": self.detection_result.stats,
            "correlation": {"incidents_total": len(self.incidents)},
            "redaction": self.report.get("redaction", {}),
        }


def run_pipeline(
    records: List[Dict[str, Any]],
    config: PipelineConfig,
    *,
    input_label: str = "<memory>",
    generated_at: Optional[datetime] = None,
) -> PipelineResult:
    redactor = config.make_redactor()
    options = NormalizeOptions(
        source=config.source,
        keep_raw=config.keep_raw,
        require_synthetic=config.require_synthetic,
        redactor=redactor,
        strict=True,
    )
    events, normalize_stats = normalize_records(records, options)
    events = apply_severity(events, config.severity_profile)

    dedupe_result = deduplicate(events, config.dedupe_config)
    unique_events = dedupe_result.unique_events

    detection_result = detect(
        unique_events,
        config.rules,
        max_evidence=config.max_evidence,
        min_severity=config.min_severity,
    )
    findings = detection_result.findings
    incidents = build_incidents(findings, config.correlation_config)

    redaction = {
        "enabled": config.redaction_policy.enabled,
        "mode": config.redaction_policy.mode,
        "redact_ips": config.redaction_policy.redact_ips,
        "salt_configured": bool(config.redaction_policy.salt),
        "counts": dict(redactor.counts),
        "total": redactor.total_redactions,
    }
    report = build_report(
        events=events,
        unique_events=unique_events,
        findings=findings,
        incidents=incidents,
        dedupe_stats=dedupe_result.stats,
        normalize_stats=normalize_stats.as_dict(),
        detection_stats=detection_result.stats,
        redaction=redaction,
        rules={
            "loaded": len(config.rules.rules),
            "enabled": len(config.rules.enabled),
            "by_kind": config.rules.by_kind(),
            "metadata": dict(config.rules.metadata),
        },
        input_label=input_label,
        generated_at=generated_at,
    )
    return PipelineResult(
        events=events,
        unique_events=unique_events,
        duplicates=dedupe_result.duplicates,
        findings=findings,
        incidents=incidents,
        report=report,
        normalize_stats=normalize_stats,
        dedupe_result=dedupe_result,
        detection_result=detection_result,
    )
