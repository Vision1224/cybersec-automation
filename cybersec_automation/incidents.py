"""Correlate findings into incidents.

Findings that share an entity (user, host, source/destination address) and sit
close in time are merged into a single incident. The result is a stable,
ordered list with defensive response guidance attached.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from cybersec_automation.models import Finding, Incident, Severity
from cybersec_automation.util import format_timestamp

DEFAULT_ENTITY_FIELDS = ("user", "src_ip")


@dataclass
class CorrelationConfig:
    window_seconds: int = 3600
    entity_fields: Sequence[str] = DEFAULT_ENTITY_FIELDS
    max_timeline: int = 25
    max_actions: int = 6

    def __post_init__(self) -> None:
        if self.window_seconds < 0:
            raise ValueError("correlation window_seconds cannot be negative")


_PLAYBOOKS: Tuple[Tuple[str, str], ...] = (
    ("T1110", "Rate-limit or block the source address and verify the account lockout policy."),
    ("T1078", "Confirm the account owner initiated the session; reset credentials and enforce MFA if not."),
    ("T1003", "Isolate the endpoint, preserve volatile evidence and rotate credentials exposed on the host."),
    ("T1059", "Review the script or command line, block the parent payload and check for persistence."),
    ("T1562.008", "Restore audit logging and review the logging gap for unrecorded activity."),
    ("T1098", "Validate the IAM change against an approved change record and revert if unapproved."),
    ("T1567", "Inspect outbound transfer logs, confirm the data classification and block the destination if unauthorized."),
    ("T1041", "Inspect outbound transfer logs, confirm the data classification and block the destination if unauthorized."),
    ("T1021", "Review lateral authentication logs and confirm the remote session was authorized."),
    ("T1486", "Isolate affected hosts and restore from a verified offline backup."),
)


def _playbook_for(finding: Finding) -> List[str]:
    actions: List[str] = []
    for technique, action in _PLAYBOOKS:
        if technique in finding.mitre:
            actions.append(action)
    for tag in finding.tags:
        if tag == "authentication":
            actions.append(
                "Review authentication telemetry and confirm the account owner initiated the activity."
            )
        elif tag == "exfiltration":
            actions.append(
                "Confirm the data classification of the transfer and contact the data owner."
            )
        elif tag == "endpoint":
            actions.append("Collect endpoint telemetry and check the process lineage for persistence.")
        elif tag == "network":
            actions.append("Review firewall and IDS logs for the same source over the last 24 hours.")
        elif tag == "cloud":
            actions.append("Review the cloud audit trail for adjacent API calls by the same principal.")
    return actions


def _recommended_actions(findings: List[Finding], severity: Severity, limit: int) -> List[str]:
    ordered = sorted(findings, key=lambda item: -Severity.coerce(item.severity).rank)
    actions: List[str] = []
    for finding in ordered:
        for action in _playbook_for(finding):
            if action not in actions:
                actions.append(action)
    if severity.rank >= Severity.HIGH.rank:
        actions.append("Open an incident record and notify the on-call security analyst.")
    actions.append("Validate the correlated finding against the original telemetry before closing.")
    return actions[:limit]


def _entity_summary(entities: Dict[str, Any], primary_group: Dict[str, Any]) -> str:
    for key, value in primary_group.items():
        if value not in (None, ""):
            return f"{key}={value}"
    for key in ("user", "src_ip", "host", "dst_ip"):
        if entities.get(key):
            return f"{key}={entities[key]}"
    return "multiple entities"


class _UnionFind:
    def __init__(self, size: int) -> None:
        self.parent = list(range(size))

    def find(self, item: int) -> int:
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, left: int, right: int) -> None:
        left_root, right_root = self.find(left), self.find(right)
        if left_root != right_root:
            self.parent[right_root] = left_root


def build_incidents(
    findings: List[Finding],
    config: Optional[CorrelationConfig] = None,
) -> List[Incident]:
    config = config or CorrelationConfig()
    if not findings:
        return []

    union = _UnionFind(len(findings))
    buckets: Dict[Tuple[str, str], List[int]] = {}
    for index, finding in enumerate(findings):
        for field_name in config.entity_fields:
            value = finding.entities.get(field_name)
            if value in (None, ""):
                continue
            buckets.setdefault((field_name, str(value)), []).append(index)

    for indexes in buckets.values():
        ordered = sorted(indexes, key=lambda item: findings[item].first_seen)
        for left, right in zip(ordered, ordered[1:]):
            gap = (findings[right].first_seen - findings[left].last_seen).total_seconds()
            if gap <= config.window_seconds:
                union.union(left, right)

    clusters: Dict[int, List[Finding]] = {}
    for index, finding in enumerate(findings):
        clusters.setdefault(union.find(index), []).append(finding)

    incidents: List[Incident] = []
    ordered_clusters = sorted(
        clusters.values(),
        key=lambda cluster: (
            -max(Severity.coerce(item.severity).rank for item in cluster),
            min(item.first_seen for item in cluster),
        ),
    )
    for index, cluster in enumerate(ordered_clusters, 1):
        cluster.sort(key=lambda item: (item.first_seen, item.rule_id))
        severity = Severity.highest(item.severity for item in cluster)
        entities: Dict[str, Any] = {}
        for finding in cluster:
            for key, value in finding.entities.items():
                if value not in (None, ""):
                    entities.setdefault(key, value)
        mitre: List[str] = []
        for finding in cluster:
            for technique in finding.mitre:
                if technique not in mitre:
                    mitre.append(technique)
        timeline = [
            {
                "timestamp": format_timestamp(finding.first_seen),
                "finding_id": finding.finding_id,
                "rule_id": finding.rule_id,
                "rule_name": finding.rule_name,
                "severity": finding.severity,
                "count": finding.count,
                "summary": finding.description,
            }
            for finding in cluster[: config.max_timeline]
        ]
        incidents.append(
            Incident(
                incident_id=f"INC-{index:04d}",
                title=f"{cluster[0].rule_name} - {_entity_summary(entities, cluster[0].group)}",
                severity=severity.value,
                status="open",
                created_at=min(item.first_seen for item in cluster),
                updated_at=max(item.last_seen for item in cluster),
                finding_ids=[item.finding_id for item in cluster],
                event_count=sum(item.count for item in cluster),
                entities=entities,
                mitre=mitre,
                timeline=timeline,
                recommended_actions=_recommended_actions(cluster, severity, config.max_actions),
                synthetic=all(item.synthetic for item in cluster),
            )
        )
    return incidents


def incidents_as_dicts(incidents: Iterable[Incident]) -> List[Dict[str, Any]]:
    return [incident.to_dict() for incident in incidents]
