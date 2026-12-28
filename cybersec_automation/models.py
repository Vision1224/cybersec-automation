"""Canonical data model shared by every stage of the pipeline."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from cybersec_automation.util import format_timestamp, parse_timestamp, to_bool, to_int

SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")
_RANK = {name: index for index, name in enumerate(SEVERITY_ORDER)}
_SEVERITY_ALIASES = {
    "info": "info",
    "informational": "info",
    "debug": "info",
    "none": "info",
    "low": "low",
    "minor": "low",
    "medium": "medium",
    "moderate": "medium",
    "warning": "medium",
    "warn": "medium",
    "high": "high",
    "major": "high",
    "severe": "high",
    "error": "high",
    "critical": "critical",
    "crit": "critical",
    "fatal": "critical",
}


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RANK[self.value]

    @classmethod
    def parse(cls, value: Any, default: Optional["Severity"] = None) -> "Severity":
        if isinstance(value, Severity):
            return value
        if isinstance(value, str):
            candidate = _SEVERITY_ALIASES.get(value.strip().lower())
            if candidate:
                return cls(candidate)
        if default is not None:
            return default
        raise ValueError(f"unknown severity: {value!r}")

    @classmethod
    def coerce(cls, value: Any, default: "Severity" = None) -> "Severity":  # type: ignore[assignment]
        return cls.parse(value, default or cls.INFO)

    @classmethod
    def highest(cls, values: Any) -> "Severity":
        best = cls.INFO
        for value in values:
            try:
                candidate = cls.parse(value)
            except ValueError:
                continue
            if candidate.rank > best.rank:
                best = candidate
        return best

    def at_least(self, other: "Severity") -> bool:
        return self.rank >= other.rank

    def __lt__(self, other: Any) -> bool:  # type: ignore[override]
        return self.rank < Severity.parse(other).rank

    def __le__(self, other: Any) -> bool:  # type: ignore[override]
        return self.rank <= Severity.parse(other).rank

    def __gt__(self, other: Any) -> bool:  # type: ignore[override]
        return self.rank > Severity.parse(other).rank

    def __ge__(self, other: Any) -> bool:  # type: ignore[override]
        return self.rank >= Severity.parse(other).rank


@dataclass
class SecurityEvent:
    """One normalized security event.

    Fields are intentionally flat so detection rules can address them with
    simple dotted paths (``src_ip``, ``attributes.rule_name``, ...).
    """

    timestamp: datetime
    source: str
    source_type: str
    event_type: str
    event_id: str = ""
    action: str = "unknown"
    outcome: str = "unknown"
    severity: str = "info"
    severity_hint: Optional[str] = None
    user: Optional[str] = None
    user_type: str = "unknown"
    privileged: bool = False
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    src_country: Optional[str] = None
    src_internal: Optional[bool] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    dst_host: Optional[str] = None
    host: Optional[str] = None
    host_os: Optional[str] = None
    asset_criticality: str = "unknown"
    process_name: Optional[str] = None
    process_cmdline: Optional[str] = None
    process_hash: Optional[str] = None
    protocol: Optional[str] = None
    bytes_out: Optional[int] = None
    bytes_in: Optional[int] = None
    mitre: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    message: Optional[str] = None
    vendor: Optional[str] = None
    product: Optional[str] = None
    attributes: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)
    synthetic: bool = True
    fingerprint: Optional[str] = None
    duplicate_of: Optional[str] = None
    duplicate_count: int = 0
    severity_factors: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "event_id": self.event_id,
            "timestamp": format_timestamp(self.timestamp),
            "source": self.source,
            "source_type": self.source_type,
            "event_type": self.event_type,
            "action": self.action,
            "outcome": self.outcome,
            "severity": self.severity,
        }
        optional = {
            "severity_hint": self.severity_hint,
            "user": self.user,
            "user_type": self.user_type if self.user else None,
            "privileged": self.privileged if self.user else None,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "src_country": self.src_country,
            "src_internal": self.src_internal,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "dst_host": self.dst_host,
            "host": self.host,
            "host_os": self.host_os,
            "asset_criticality": self.asset_criticality
            if self.asset_criticality != "unknown"
            else None,
            "process_name": self.process_name,
            "process_cmdline": self.process_cmdline,
            "process_hash": self.process_hash,
            "protocol": self.protocol,
            "bytes_out": self.bytes_out,
            "bytes_in": self.bytes_in,
            "mitre": self.mitre or None,
            "tags": self.tags or None,
            "message": self.message,
            "vendor": self.vendor,
            "product": self.product,
            "attributes": self.attributes or None,
            "raw": self.raw or None,
            "fingerprint": self.fingerprint,
            "duplicate_of": self.duplicate_of,
            "duplicate_count": self.duplicate_count or None,
            "severity_factors": self.severity_factors or None,
            "synthetic": self.synthetic,
        }
        for key, value in optional.items():
            if value is None:
                continue
            if value is False and key not in {"src_internal", "privileged", "synthetic"}:
                continue
            payload[key] = value
        return payload

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SecurityEvent":
        if not isinstance(data, dict):
            raise ValueError("event payload must be an object")
        missing = [key for key in ("timestamp", "source_type", "event_type") if not data.get(key)]
        if missing:
            raise ValueError(f"event is missing required field(s): {', '.join(missing)}")
        return cls(
            timestamp=parse_timestamp(data["timestamp"]),
            source=str(data.get("source") or data.get("source_type")),
            source_type=str(data["source_type"]),
            event_type=str(data["event_type"]),
            event_id=str(data.get("event_id") or ""),
            action=str(data.get("action") or "unknown"),
            outcome=str(data.get("outcome") or "unknown"),
            severity=str(data.get("severity") or "info"),
            severity_hint=data.get("severity_hint"),
            user=data.get("user"),
            user_type=str(data.get("user_type") or "unknown"),
            privileged=to_bool(data.get("privileged")),
            src_ip=data.get("src_ip"),
            src_port=to_int(data.get("src_port")),
            src_country=data.get("src_country"),
            src_internal=data.get("src_internal"),
            dst_ip=data.get("dst_ip"),
            dst_port=to_int(data.get("dst_port")),
            dst_host=data.get("dst_host"),
            host=data.get("host"),
            host_os=data.get("host_os"),
            asset_criticality=str(data.get("asset_criticality") or "unknown"),
            process_name=data.get("process_name"),
            process_cmdline=data.get("process_cmdline"),
            process_hash=data.get("process_hash"),
            protocol=data.get("protocol"),
            bytes_out=to_int(data.get("bytes_out")),
            bytes_in=to_int(data.get("bytes_in")),
            mitre=[str(item) for item in data.get("mitre") or []],
            tags=[str(item) for item in data.get("tags") or []],
            message=data.get("message"),
            vendor=data.get("vendor"),
            product=data.get("product"),
            attributes=dict(data.get("attributes") or {}),
            raw=dict(data.get("raw") or {}),
            synthetic=to_bool(data.get("synthetic", True), True),
            fingerprint=data.get("fingerprint"),
            duplicate_of=data.get("duplicate_of"),
            duplicate_count=to_int(data.get("duplicate_count")) or 0,
            severity_factors=list(data.get("severity_factors") or []),
        )

    def replace(self, **changes: Any) -> "SecurityEvent":
        return dataclasses.replace(self, **changes)


@dataclass
class Finding:
    finding_id: str
    rule_id: str
    rule_name: str
    kind: str
    severity: str
    description: str
    first_seen: datetime
    last_seen: datetime
    count: int
    event_ids: List[str] = field(default_factory=list)
    group: Dict[str, Any] = field(default_factory=dict)
    entities: Dict[str, Any] = field(default_factory=dict)
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    mitre: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    synthetic: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "kind": self.kind,
            "severity": self.severity,
            "description": self.description,
            "first_seen": format_timestamp(self.first_seen),
            "last_seen": format_timestamp(self.last_seen),
            "count": self.count,
            "event_ids": list(self.event_ids),
            "group": dict(self.group),
            "entities": dict(self.entities),
            "evidence": list(self.evidence),
            "mitre": list(self.mitre),
            "tags": list(self.tags),
            "synthetic": self.synthetic,
        }


@dataclass
class Incident:
    incident_id: str
    title: str
    severity: str
    status: str
    created_at: datetime
    updated_at: datetime
    finding_ids: List[str] = field(default_factory=list)
    event_count: int = 0
    entities: Dict[str, Any] = field(default_factory=dict)
    mitre: List[str] = field(default_factory=list)
    timeline: List[Dict[str, Any]] = field(default_factory=list)
    recommended_actions: List[str] = field(default_factory=list)
    synthetic: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "created_at": format_timestamp(self.created_at),
            "updated_at": format_timestamp(self.updated_at),
            "finding_ids": list(self.finding_ids),
            "event_count": self.event_count,
            "entities": dict(self.entities),
            "mitre": list(self.mitre),
            "timeline": list(self.timeline),
            "recommended_actions": list(self.recommended_actions),
            "synthetic": self.synthetic,
        }

