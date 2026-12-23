"""Explainable severity classification.

A transparent additive model: every event starts from a base score for its
event type, then context adjustments (privileged account, external source,
asset criticality, MITRE technique, large outbound transfer, ...) are applied.
The final score maps onto ``info/low/medium/high/critical`` and every delta is
recorded in ``severity_factors`` so a reviewer can see *why* an event scored
the way it did.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from cybersec_automation.models import SecurityEvent, Severity

DEFAULT_PROFILE: Dict[str, Any] = {
    "version": 1,
    "name": "default",
    "base_scores": {
        "login_failure": 20,
        "login_attempt": 15,
        "login_success": 10,
        "logout": 2,
        "mfa_failure": 25,
        "process_start": 10,
        "process_stop": 2,
        "process_activity": 8,
        "network_connection": 12,
        "network_flow": 8,
        "network_allow": 10,
        "network_deny": 20,
        "file_change": 15,
        "dns_query": 5,
        "script_execution": 30,
        "credential_access": 70,
        "privilege_escalation": 65,
        "iam_change": 30,
        "credential_creation": 40,
        "defense_evasion": 75,
        "config_change": 25,
        "data_access": 30,
        "data_deletion": 45,
        "reconnaissance": 25,
        "ids_alert": 40,
        "exfiltration": 85,
        "malware_detected": 90,
        "policy_violation": 35,
    },
    "default_base": 15,
    "privileged_bonus": 15,
    "service_account_bonus": 5,
    "external_src_bonus": 10,
    "internal_src_penalty": 5,
    "asset_criticality_bonus": {"medium": 5, "high": 15, "critical": 25},
    "outcome_bonus": {"failure": 5},
    "mitre_weights": {
        "T1110": 15,
        "T1078": 10,
        "T1003": 25,
        "T1059": 15,
        "T1562.008": 20,
        "T1098": 20,
        "T1567": 20,
        "T1041": 20,
        "T1071": 10,
        "T1021": 10,
        "T1486": 25,
    },
    "large_transfer_bytes": 50000000,
    "large_transfer_bonus": 20,
    "hint_floor": True,
    "thresholds": {"critical": 80, "high": 60, "medium": 40, "low": 20},
}


class SeverityProfileError(ValueError):
    pass


@dataclass
class ClassificationResult:
    severity: Severity
    score: int
    factors: List[Dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "severity": self.severity.value,
            "score": self.score,
            "factors": list(self.factors),
        }


@dataclass
class SeverityProfile:
    data: Dict[str, Any] = field(default_factory=lambda: copy.deepcopy(DEFAULT_PROFILE))

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        required = ("base_scores", "thresholds")
        for key in required:
            if key not in self.data:
                raise SeverityProfileError(f"severity profile is missing {key!r}")
        thresholds = self.data["thresholds"]
        for name in ("critical", "high", "medium", "low"):
            if name not in thresholds:
                raise SeverityProfileError(f"severity profile thresholds missing {name!r}")
        if not (thresholds["critical"] >= thresholds["high"] >= thresholds["medium"] >= thresholds["low"]):
            raise SeverityProfileError("severity thresholds must be descending")

    @classmethod
    def default(cls) -> "SeverityProfile":
        return cls()

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SeverityProfile":
        if not isinstance(data, dict):
            raise SeverityProfileError("severity profile must be a JSON object")
        merged = copy.deepcopy(DEFAULT_PROFILE)
        for key, value in data.items():
            if isinstance(value, dict) and isinstance(merged.get(key), dict):
                merged[key].update(value)
            else:
                merged[key] = value
        return cls(data=merged)

    @classmethod
    def from_file(cls, path: str) -> "SeverityProfile":
        with open(path, "r", encoding="utf-8") as handle:
            return cls.from_dict(json.load(handle))

    @property
    def base_scores(self) -> Dict[str, Any]:
        return self.data["base_scores"]

    def base_score(self, event_type: str) -> Tuple[int, str]:
        if event_type in self.base_scores:
            return int(self.base_scores[event_type]), event_type
        for pattern, value in self.base_scores.items():
            if pattern.endswith("*") and event_type.startswith(pattern[:-1]):
                return int(value), pattern
        return int(self.data.get("default_base", 15)), "default"

    def classify(self, event: SecurityEvent) -> ClassificationResult:
        factors: List[Dict[str, Any]] = []
        score = 0

        base, base_key = self.base_score(event.event_type)
        score += base
        factors.append({"factor": "base_event_type", "detail": base_key, "delta": base})

        bonus = int(self.data.get("privileged_bonus", 0))
        if event.privileged and bonus:
            score += bonus
            factors.append({"factor": "privileged_account", "detail": event.user, "delta": bonus})

        service_bonus = int(self.data.get("service_account_bonus", 0))
        if event.user_type == "service" and service_bonus:
            score += service_bonus
            factors.append(
                {"factor": "service_account", "detail": event.user, "delta": service_bonus}
            )

        if event.src_ip:
            if event.src_internal is False:
                delta = int(self.data.get("external_src_bonus", 0))
                if delta:
                    score += delta
                    factors.append(
                        {"factor": "external_source", "detail": event.src_ip, "delta": delta}
                    )
            elif event.src_internal is True:
                delta = -int(self.data.get("internal_src_penalty", 0))
                if delta:
                    score += delta
                    factors.append(
                        {"factor": "internal_source", "detail": event.src_ip, "delta": delta}
                    )

        criticality = (event.asset_criticality or "unknown").lower()
        asset_bonus = int(self.data.get("asset_criticality_bonus", {}).get(criticality, 0))
        if asset_bonus:
            score += asset_bonus
            factors.append(
                {"factor": "asset_criticality", "detail": criticality, "delta": asset_bonus}
            )

        outcome_bonus = int(self.data.get("outcome_bonus", {}).get(event.outcome, 0))
        if outcome_bonus:
            score += outcome_bonus
            factors.append({"factor": "outcome", "detail": event.outcome, "delta": outcome_bonus})

        mitre_weights = self.data.get("mitre_weights", {})
        for technique in event.mitre:
            weight = int(mitre_weights.get(technique, 0))
            if weight:
                score += weight
                factors.append(
                    {"factor": "mitre_technique", "detail": technique, "delta": weight}
                )

        threshold_bytes = int(self.data.get("large_transfer_bytes", 0))
        if threshold_bytes and event.bytes_out and event.bytes_out >= threshold_bytes:
            delta = int(self.data.get("large_transfer_bonus", 0))
            if delta:
                score += delta
                factors.append(
                    {
                        "factor": "large_outbound_transfer",
                        "detail": event.bytes_out,
                        "delta": delta,
                    }
                )

        score = max(0, min(100, score))
        severity = self.score_to_severity(score)

        if event.severity_hint and self.data.get("hint_floor", True):
            hint = Severity.coerce(event.severity_hint)
            if hint.rank > severity.rank:
                factors.append(
                    {
                        "factor": "source_severity_floor",
                        "detail": hint.value,
                        "delta": 0,
                    }
                )
                severity = hint

        return ClassificationResult(severity=severity, score=score, factors=factors)

    def score_to_severity(self, score: int) -> Severity:
        thresholds = self.data["thresholds"]
        if score >= thresholds["critical"]:
            return Severity.CRITICAL
        if score >= thresholds["high"]:
            return Severity.HIGH
        if score >= thresholds["medium"]:
            return Severity.MEDIUM
        if score >= thresholds["low"]:
            return Severity.LOW
        return Severity.INFO

    def as_dict(self) -> Dict[str, Any]:
        return copy.deepcopy(self.data)


def apply_severity(
    events: List[SecurityEvent],
    profile: Optional[SeverityProfile] = None,
) -> List[SecurityEvent]:
    profile = profile or SeverityProfile.default()
    classified: List[SecurityEvent] = []
    for event in events:
        result = profile.classify(event)
        classified.append(
            event.replace(severity=result.severity.value, severity_factors=result.factors)
        )
    return classified
