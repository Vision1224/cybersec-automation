"""Detection engine: evaluate a rule set against normalized events."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from cybersec_automation.models import Finding, SecurityEvent, Severity
from cybersec_automation.rules import Rule, RuleSet, evaluate_condition, event_value

ENTITY_FIELDS = ("user", "host", "src_ip", "dst_ip", "dst_host", "process_name")


@dataclass
class DetectionResult:
    findings: List[Finding]
    stats: Dict[str, Any]

    def as_dict(self) -> Dict[str, Any]:
        return {
            "stats": dict(self.stats),
            "findings": [finding.to_dict() for finding in self.findings],
        }


class DetectionEngine:
    def __init__(
        self,
        rules: RuleSet,
        *,
        max_evidence: int = 5,
        min_severity: Optional[str] = None,
    ):
        self.rules = rules
        self.max_evidence = max(0, max_evidence)
        self.min_severity = Severity.parse(min_severity) if min_severity else None

    def run(self, events: List[SecurityEvent]) -> DetectionResult:
        ordered = sorted(events, key=lambda item: (item.timestamp, item.event_id))
        findings: List[Finding] = []
        by_rule: Dict[str, int] = {}
        for rule in self.rules.enabled:
            rule_findings: List[Finding] = []
            if rule.kind == "match":
                rule_findings = self._run_match(rule, ordered)
            elif rule.kind == "threshold":
                rule_findings = self._run_threshold(rule, ordered)
            else:
                rule_findings = self._run_sequence(rule, ordered)
            rule_findings = rule_findings[: rule.max_findings]
            if rule_findings:
                by_rule[rule.id] = len(rule_findings)
            findings.extend(rule_findings)

        if self.min_severity is not None:
            findings = [
                finding
                for finding in findings
                if Severity.coerce(finding.severity).rank >= self.min_severity.rank
            ]
        findings.sort(
            key=lambda item: (-Severity.coerce(item.severity).rank, item.first_seen, item.rule_id)
        )
        for index, finding in enumerate(findings, 1):
            finding.finding_id = f"FND-{index:04d}"

        severity_counts: Dict[str, int] = {name: 0 for name in ("critical", "high", "medium", "low", "info")}
        for finding in findings:
            severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1

        stats = {
            "events_analyzed": len(ordered),
            "rules_loaded": len(self.rules.rules),
            "rules_evaluated": len(self.rules.enabled),
            "rules_with_findings": len(by_rule),
            "findings_total": len(findings),
            "findings_by_rule": by_rule,
            "findings_by_severity": severity_counts,
            "rules_by_kind": self.rules.by_kind(),
        }
        return DetectionResult(findings=findings, stats=stats)

    # ------------------------------------------------------------------ kinds
    def _run_match(self, rule: Rule, events: List[SecurityEvent]) -> List[Finding]:
        findings: List[Finding] = []
        if not rule.group_by:
            for event in events:
                if rule.matches(event):
                    findings.append(self._make_finding(rule, [event], {}))
                    if len(findings) >= rule.max_findings:
                        break
            return findings

        buckets: Dict[Tuple[Any, ...], List[SecurityEvent]] = {}
        for event in events:
            if not rule.matches(event):
                continue
            key = tuple(_hashable(event_value(event, name)) for name in rule.group_by)
            buckets.setdefault(key, []).append(event)

        for bucket in buckets.values():
            window_start = None
            collected: List[SecurityEvent] = []
            for event in bucket:
                if (
                    window_start is not None
                    and (event.timestamp - window_start).total_seconds() > rule.window_seconds
                ):
                    group = {name: event_value(collected[0], name) for name in rule.group_by}
                    findings.append(self._make_finding(rule, collected, group))
                    collected, window_start = [], None
                    if len(findings) >= rule.max_findings:
                        return findings
                if window_start is None:
                    window_start = event.timestamp
                collected.append(event)
            if collected:
                group = {name: event_value(collected[0], name) for name in rule.group_by}
                findings.append(self._make_finding(rule, collected, group))
                if len(findings) >= rule.max_findings:
                    return findings
        return findings

    def _run_threshold(self, rule: Rule, events: List[SecurityEvent]) -> List[Finding]:
        findings: List[Finding] = []
        buckets: Dict[Tuple[Any, ...], List[SecurityEvent]] = {}
        for event in events:
            if not rule.matches(event):
                continue
            key = tuple(_hashable(event_value(event, name)) for name in rule.group_by)
            buckets.setdefault(key, []).append(event)

        for bucket in buckets.values():
            window: List[SecurityEvent] = []
            weight = 0
            for event in bucket:
                window.append(event)
                weight += 1 + event.duplicate_count
                while (
                    window
                    and (event.timestamp - window[0].timestamp).total_seconds()
                    > rule.window_seconds
                ):
                    weight -= 1 + window[0].duplicate_count
                    window.pop(0)
                if weight >= rule.threshold:
                    group = {
                        name: event_value(window[0], name) for name in rule.group_by
                    }
                    findings.append(
                        self._make_finding(rule, list(window), group, count=weight)
                    )
                    window, weight = [], 0
                    if len(findings) >= rule.max_findings:
                        return findings
        return findings

    def _run_sequence(self, rule: Rule, events: List[SecurityEvent]) -> List[Finding]:
        findings: List[Finding] = []
        groups: Dict[Tuple[Any, ...], List[SecurityEvent]] = {}
        if rule.group_by:
            for event in events:
                key = tuple(_hashable(event_value(event, name)) for name in rule.group_by)
                groups.setdefault(key, []).append(event)
        else:
            groups[()] = events

        for bucket in groups.values():
            state = 0
            hits = 0
            collected: List[SecurityEvent] = []
            start_ts = None
            for event in bucket:
                if (
                    start_ts is not None
                    and (event.timestamp - start_ts).total_seconds() > rule.window_seconds
                ):
                    state, hits, collected, start_ts = 0, 0, [], None
                step = rule.steps[state]
                if not evaluate_condition(step.get("condition"), event):
                    continue
                if start_ts is None:
                    start_ts = event.timestamp
                collected.append(event)
                hits += 1 + event.duplicate_count
                if hits < int(step.get("min_count", 1)):
                    continue
                state += 1
                hits = 0
                if state == len(rule.steps):
                    group = {name: event_value(collected[0], name) for name in rule.group_by}
                    findings.append(self._make_finding(rule, list(collected), group))
                    state, hits, collected, start_ts = 0, 0, [], None
                    if len(findings) >= rule.max_findings:
                        return findings
        return findings

    # ----------------------------------------------------------------- helpers
    def _make_finding(
        self,
        rule: Rule,
        events: List[SecurityEvent],
        group: Optional[Dict[str, Any]] = None,
        count: Optional[int] = None,
    ) -> Finding:
        group = {key: value for key, value in (group or {}).items() if value not in (None, "")}
        first = events[0]
        entities: Dict[str, Any] = dict(group)
        for name in ENTITY_FIELDS:
            value = event_value(first, name)
            if value not in (None, "") and name not in entities:
                entities[name] = value
        evidence = [
            {
                "event_id": event.event_id,
                "timestamp": event.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "event_type": event.event_type,
                "severity": event.severity,
                "user": event.user,
                "src_ip": event.src_ip,
                "dst_ip": event.dst_ip,
                "dst_port": event.dst_port,
                "host": event.host,
                "process_name": event.process_name,
                "message": event.message,
            }
            for event in events[: self.max_evidence]
        ]
        effective_count = count if count is not None else sum(
            1 + event.duplicate_count for event in events
        )
        description = rule.description or _default_description(rule, effective_count, group)
        return Finding(
            finding_id="",
            rule_id=rule.id,
            rule_name=rule.name,
            kind=rule.kind,
            severity=rule.severity,
            description=description,
            first_seen=min(event.timestamp for event in events),
            last_seen=max(event.timestamp for event in events),
            count=effective_count,
            event_ids=[event.event_id for event in events],
            group=group,
            entities=entities,
            evidence=evidence,
            mitre=list(rule.mitre),
            tags=list(rule.tags),
            synthetic=all(event.synthetic for event in events),
        )


def _hashable(value: Any) -> Any:
    if isinstance(value, (list, dict, set)):
        return str(value)
    return value


def _default_description(rule: Rule, count: int, group: Dict[str, Any]) -> str:
    target = ", ".join(f"{key}={value}" for key, value in group.items()) or "matching events"
    if rule.kind == "threshold":
        return f"{count} {rule.name} events within {rule.window_seconds}s ({target})"
    if rule.kind == "sequence":
        return f"{rule.name} sequence completed with {count} events ({target})"
    return f"{rule.name} ({target})"


def detect(
    events: List[SecurityEvent],
    rules: RuleSet,
    *,
    max_evidence: int = 5,
    min_severity: Optional[str] = None,
) -> DetectionResult:
    return DetectionEngine(
        rules, max_evidence=max_evidence, min_severity=min_severity
    ).run(events)
