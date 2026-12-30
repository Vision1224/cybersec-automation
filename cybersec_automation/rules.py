"""Configurable detection rules.

Three rule kinds are supported:

``match``      a condition evaluated against every event
``threshold``  a condition counted per group inside a sliding time window
``sequence``   an ordered chain of conditions (with optional per-step counts)

Rules are plain JSON (YAML is accepted when PyYAML is installed) and are
validated before use so a typo cannot silently disable detection.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

from cybersec_automation.models import SecurityEvent, Severity
from cybersec_automation.util import (
    get_path,
    ip_in_cidrs,
    parse_timestamp,
    to_bool,
    to_float,
)

RULE_KINDS = ("match", "threshold", "sequence")
OPERATORS = (
    "eq",
    "ne",
    "ieq",
    "contains",
    "icontains",
    "not_contains",
    "startswith",
    "endswith",
    "regex",
    "in",
    "not_in",
    "gt",
    "gte",
    "lt",
    "lte",
    "cidr",
    "exists",
    "not_exists",
)
_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$")


class RuleError(ValueError):
    """Raised for malformed or invalid rule definitions."""


def event_value(event: SecurityEvent, path: str) -> Any:
    if not path:
        return None
    if path.startswith("attributes."):
        return get_path(event.attributes, path[len("attributes.") :])
    if path.startswith("raw."):
        return get_path(event.raw, path[len("raw.") :])
    if path == "timestamp":
        return event.timestamp
    if hasattr(event, path) and not callable(getattr(event, path)):
        return getattr(event, path)
    if "." in path:
        return get_path(event.to_dict(), path)
    return None


def _as_text(value: Any) -> str:
    return "" if value is None else str(value)


def _equals(actual: Any, expected: Any, ignore_case: bool) -> bool:
    if actual is None:
        return expected is None
    if isinstance(actual, bool) or isinstance(expected, bool):
        return to_bool(actual) == to_bool(expected)
    if isinstance(actual, datetime):
        try:
            return actual == parse_timestamp(expected)
        except ValueError:
            return False
    if isinstance(actual, (int, float)) and not isinstance(actual, bool):
        number = to_float(expected)
        return number is not None and float(actual) == number
    left, right = _as_text(actual), _as_text(expected)
    return left.lower() == right.lower() if ignore_case else left == right


def _ordered(actual: Any, expected: Any) -> Tuple[Optional[float], Optional[float]]:
    if isinstance(actual, datetime):
        try:
            return actual.timestamp(), parse_timestamp(expected).timestamp()
        except ValueError:
            return None, None
    left = to_float(actual)
    right = to_float(expected)
    return left, right


def _contains(actual: Any, expected: Any, ignore_case: bool) -> bool:
    needle = _as_text(expected)
    if isinstance(actual, (list, tuple, set)):
        if ignore_case:
            return any(_as_text(item).lower() == needle.lower() for item in actual)
        return any(_as_text(item) == needle for item in actual)
    haystack = _as_text(actual)
    if ignore_case:
        return needle.lower() in haystack.lower()
    return needle in haystack


def evaluate_condition(condition: Any, event: SecurityEvent) -> bool:
    if not isinstance(condition, dict):
        raise RuleError("condition must be an object")
    if "all" in condition:
        return all(evaluate_condition(item, event) for item in condition["all"])
    if "any" in condition:
        return any(evaluate_condition(item, event) for item in condition["any"])
    if "none" in condition:
        return not any(evaluate_condition(item, event) for item in condition["none"])
    if "not" in condition:
        return not evaluate_condition(condition["not"], event)

    field_name = condition.get("field")
    if not field_name:
        raise RuleError("condition leaf requires a 'field'")
    op = condition.get("op", "eq")
    if op not in OPERATORS:
        raise RuleError(f"unsupported operator {op!r}")
    expected = condition.get("value")
    ignore_case = bool(condition.get("ignore_case", False))
    actual = event_value(event, str(field_name))

    if op == "exists":
        return actual not in (None, "", [], {})
    if op == "not_exists":
        return actual in (None, "", [], {})
    if op == "eq":
        return _equals(actual, expected, ignore_case)
    if op == "ne":
        return not _equals(actual, expected, ignore_case)
    if op == "ieq":
        return _equals(actual, expected, True)
    if op == "contains":
        return _contains(actual, expected, ignore_case)
    if op == "icontains":
        return _contains(actual, expected, True)
    if op == "not_contains":
        return not _contains(actual, expected, ignore_case)
    if op == "startswith":
        return _as_text(actual).lower().startswith(_as_text(expected).lower()) if ignore_case else _as_text(actual).startswith(_as_text(expected))
    if op == "endswith":
        return _as_text(actual).lower().endswith(_as_text(expected).lower()) if ignore_case else _as_text(actual).endswith(_as_text(expected))
    if op == "regex":
        flags = re.IGNORECASE if ignore_case else 0
        return re.search(_as_text(expected), _as_text(actual), flags) is not None
    if op == "in":
        options = expected if isinstance(expected, (list, tuple, set)) else [expected]
        return any(_equals(actual, option, ignore_case) for option in options)
    if op == "not_in":
        options = expected if isinstance(expected, (list, tuple, set)) else [expected]
        return not any(_equals(actual, option, ignore_case) for option in options)
    if op == "cidr":
        options = expected if isinstance(expected, (list, tuple, set)) else [expected]
        return ip_in_cidrs(actual, [str(item) for item in options])
    left, right = _ordered(actual, expected)
    if left is None or right is None:
        return False
    if op == "gt":
        return left > right
    if op == "gte":
        return left >= right
    if op == "lt":
        return left < right
    return left <= right


def _validate_condition(condition: Any, path: str) -> None:
    if not isinstance(condition, dict):
        raise RuleError(f"{path}: condition must be an object")
    if any(key in condition for key in ("all", "any", "none")):
        key = next(key for key in ("all", "any", "none") if key in condition)
        items = condition[key]
        if not isinstance(items, list) or not items:
            raise RuleError(f"{path}.{key}: expected a non-empty list of conditions")
        for index, item in enumerate(items):
            _validate_condition(item, f"{path}.{key}[{index}]")
        return
    if "not" in condition:
        _validate_condition(condition["not"], f"{path}.not")
        return
    if not condition.get("field"):
        raise RuleError(f"{path}: condition leaf requires a 'field'")
    op = condition.get("op", "eq")
    if op not in OPERATORS:
        raise RuleError(f"{path}: unsupported operator {op!r}")
    if op == "regex":
        try:
            re.compile(str(condition.get("value")))
        except re.error as exc:
            raise RuleError(f"{path}: invalid regular expression: {exc}") from exc
    if op == "cidr":
        from ipaddress import ip_network

        options = condition.get("value")
        options = options if isinstance(options, (list, tuple, set)) else [options]
        for option in options:
            try:
                ip_network(str(option), strict=False)
            except ValueError as exc:
                raise RuleError(f"{path}: invalid CIDR {option!r}") from exc


@dataclass
class Rule:
    id: str
    name: str
    kind: str
    severity: str
    description: str = ""
    enabled: bool = True
    condition: Optional[Dict[str, Any]] = None
    group_by: List[str] = field(default_factory=list)
    window_seconds: int = 300
    threshold: int = 1
    steps: List[Dict[str, Any]] = field(default_factory=list)
    mitre: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    max_findings: int = 200
    references: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any], index: int = 0) -> "Rule":
        if not isinstance(data, dict):
            raise RuleError(f"rule #{index} must be an object")
        rule_id = str(data.get("id") or "").strip()
        if not _RULE_ID_RE.match(rule_id):
            raise RuleError(
                f"rule #{index}: id {rule_id!r} must match {_RULE_ID_RE.pattern}"
            )
        name = str(data.get("name") or "").strip()
        if not name:
            raise RuleError(f"rule {rule_id}: name is required")
        kind = str(data.get("kind") or "match").strip().lower()
        if kind not in RULE_KINDS:
            raise RuleError(f"rule {rule_id}: kind must be one of {', '.join(RULE_KINDS)}")
        try:
            severity = Severity.parse(data.get("severity", "medium")).value
        except ValueError as exc:
            raise RuleError(f"rule {rule_id}: {exc}") from exc

        window = int(data.get("window_seconds", 300))
        if window <= 0:
            raise RuleError(f"rule {rule_id}: window_seconds must be positive")
        threshold = int(data.get("threshold", 1))
        if threshold < 1:
            raise RuleError(f"rule {rule_id}: threshold must be >= 1")
        max_findings = int(data.get("max_findings", 200))
        if max_findings < 1:
            raise RuleError(f"rule {rule_id}: max_findings must be >= 1")

        rule = cls(
            id=rule_id,
            name=name,
            kind=kind,
            severity=severity,
            description=str(data.get("description") or ""),
            enabled=to_bool(data.get("enabled", True), True),
            condition=data.get("condition"),
            group_by=[str(item) for item in data.get("group_by", [])],
            window_seconds=window,
            threshold=threshold,
            steps=list(data.get("steps") or []),
            mitre=[str(item) for item in data.get("mitre", [])],
            tags=[str(item) for item in data.get("tags", [])],
            max_findings=max_findings,
            references=[str(item) for item in data.get("references", [])],
        )
        rule.validate()
        return rule

    def validate(self) -> None:
        if self.kind == "sequence":
            if len(self.steps) < 2:
                raise RuleError(f"rule {self.id}: sequence rules need at least two steps")
            for index, step in enumerate(self.steps):
                if not isinstance(step, dict):
                    raise RuleError(f"rule {self.id}: step {index} must be an object")
                _validate_condition(step.get("condition"), f"rule {self.id}.steps[{index}]")
                if int(step.get("min_count", 1)) < 1:
                    raise RuleError(f"rule {self.id}: step {index} min_count must be >= 1")
            return
        if self.condition is None:
            raise RuleError(f"rule {self.id}: {self.kind} rules require a condition")
        _validate_condition(self.condition, f"rule {self.id}.condition")
        if self.kind == "threshold" and not self.group_by:
            raise RuleError(f"rule {self.id}: threshold rules require group_by")

    def matches(self, event: SecurityEvent) -> bool:
        return self.condition is not None and evaluate_condition(self.condition, event)

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "kind": self.kind,
            "severity": self.severity,
            "enabled": self.enabled,
        }
        for key in ("description", "condition", "group_by", "window_seconds", "threshold"):
            value = getattr(self, key)
            if value in (None, [], ""):
                continue
            payload[key] = value
        if self.steps:
            payload["steps"] = list(self.steps)
        for key in ("mitre", "tags", "references"):
            value = getattr(self, key)
            if value:
                payload[key] = value
        if self.max_findings != 200:
            payload["max_findings"] = self.max_findings
        return payload


@dataclass
class RuleSet:
    rules: List[Rule] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Any) -> "RuleSet":
        if isinstance(data, list):
            raw_rules, metadata = data, {}
        elif isinstance(data, dict):
            raw_rules = data.get("rules")
            metadata = dict(data.get("metadata") or {})
            if not isinstance(raw_rules, list):
                raise RuleError("rules file must contain a 'rules' list")
        else:
            raise RuleError("rules file must be a JSON object or list")
        rules: List[Rule] = []
        seen = set()
        for index, raw in enumerate(raw_rules):
            rule = Rule.from_dict(raw, index)
            if rule.id in seen:
                raise RuleError(f"duplicate rule id {rule.id!r}")
            seen.add(rule.id)
            rules.append(rule)
        return cls(rules=rules, metadata=metadata)

    @classmethod
    def from_file(cls, path: str) -> "RuleSet":
        data = _load_document(path)
        try:
            return cls.from_dict(data)
        except (TypeError, OverflowError) as exc:  # a value of the wrong type
            raise RuleError(f"{path}: invalid rules document: {exc}") from exc

    @classmethod
    def bundled(cls) -> "RuleSet":
        from pathlib import Path

        path = Path(__file__).with_name("data") / "rules" / "default_rules.json"
        return cls.from_file(str(path))

    @property
    def enabled(self) -> List[Rule]:
        return [rule for rule in self.rules if rule.enabled]

    def by_kind(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for rule in self.rules:
            counts[rule.kind] = counts.get(rule.kind, 0) + 1
        return counts

    def get(self, rule_id: str) -> Optional[Rule]:
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        return None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "version": 1,
            "metadata": dict(self.metadata),
            "rules": [rule.to_dict() for rule in self.rules],
        }


def _load_document(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    if path.lower().endswith((".yaml", ".yml")):
        try:
            import yaml  # type: ignore
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise RuleError(
                "YAML rules require PyYAML; install with 'pip install cybersec-automation[yaml]' "
                "or convert the file to JSON"
            ) from exc
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise RuleError(f"{path}: invalid YAML: {exc}") from exc
        except RecursionError:
            raise
        except Exception as exc:  # bad explicit tags raise KeyError, IndexError and others
            raise RuleError(f"{path}: invalid YAML: {type(exc).__name__}: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise RuleError(f"{path}: invalid JSON: {exc.msg} at line {exc.lineno}") from exc


def load_rules(path: str) -> RuleSet:
    return RuleSet.from_file(path)


def rules_from_iterable(items: Iterable[Dict[str, Any]]) -> RuleSet:
    return RuleSet.from_dict(list(items))
