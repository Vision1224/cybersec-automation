"""Normalize heterogeneous synthetic security events into one schema.

Supported synthetic sources (auto-detected, or forced with ``source=``):

``edr``          endpoint telemetry (process, file, network, credential access)
``auth``         authentication logs (login success/failure, MFA, logout)
``firewall``     network verdicts (allow/deny, bytes, ports)
``cloud_audit``  cloud control-plane audit events (IAM, logging, storage)
``ids``          network intrusion-detection alerts
``generic``      best-effort fallback for JSON events with common keys

Adapters only read local dictionaries. Nothing here performs network I/O.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from cybersec_automation.models import SecurityEvent, Severity
from cybersec_automation.redact import Redactor
from cybersec_automation.util import (
    first_path,
    format_timestamp,
    get_path,
    is_internal_ip,
    parse_timestamp,
    stable_hash,
    to_bool,
    to_int,
)

_SUFFIX_RE = re.compile(r"[^a-z0-9]+")


class NormalizationError(ValueError):
    """Raised when a record cannot be normalized."""


def _slug(value: Any, default: str = "unknown") -> str:
    if value is None:
        return default
    text = _SUFFIX_RE.sub("_", str(value).strip().lower()).strip("_")
    return text or default


def _clean(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        value = str(value)
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [str(value)]


def _ip_or_none(value: Any) -> Optional[str]:
    text = _clean(value)
    if text is None:
        return None
    try:
        import ipaddress

        ipaddress.ip_address(text)
    except ValueError:
        return None
    return text


def _derive_internal(value: Optional[str]) -> Optional[bool]:
    if not value:
        return None
    return is_internal_ip(value)


@dataclass
class Adapter:
    name: str
    source_type: str
    signatures: Tuple[str, ...] = ()

    def score(self, raw: Dict[str, Any]) -> int:
        return sum(1 for path in self.signatures if get_path(raw, path) not in (None, ""))

    def map(self, raw: Dict[str, Any]) -> Dict[str, Any]:  # pragma: no cover - abstract
        raise NotImplementedError


class EdrAdapter(Adapter):
    def __init__(self) -> None:
        super().__init__(
            name="edr",
            source_type="edr",
            signatures=(
                "@timestamp",
                "event.category",
                "process.name",
                "host.name",
                "event.action",
            ),
        )

    def map(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        action = _slug(first_path(raw, ["event.action", "event.type", "action"], ""))
        category = _slug(first_path(raw, ["event.category", "category"], ""))
        process_name = _clean(first_path(raw, ["process.name", "process_name"]))
        event_type = self._event_type(action, category, process_name)
        return {
            "timestamp": first_path(raw, ["@timestamp", "timestamp", "event.created", "time"]),
            "vendor": _clean(first_path(raw, ["agent.type", "vendor", "host.vendor"])) or "synthetic-edr",
            "product": _clean(first_path(raw, ["event.module", "product"])) or "endpoint",
            "event_type": event_type,
            "action": action or "observe",
            "outcome": _slug(first_path(raw, ["event.outcome", "outcome"], "success")),
            "severity_hint": first_path(raw, ["event.severity", "severity"]),
            "user": _clean(first_path(raw, ["user.name", "user", "process.user.name"])),
            "user_type": _slug(first_path(raw, ["user.type", "user_type"], "unknown")),
            "privileged": to_bool(first_path(raw, ["user.privileged", "privileged"], False)),
            "src_ip": _ip_or_none(first_path(raw, ["source.ip", "src_ip"])),
            "src_port": to_int(first_path(raw, ["source.port", "src_port"])),
            "dst_ip": _ip_or_none(first_path(raw, ["destination.ip", "dst_ip"])),
            "dst_port": to_int(first_path(raw, ["destination.port", "dst_port"])),
            "host": _clean(first_path(raw, ["host.name", "host.hostname", "host"])),
            "host_os": _clean(first_path(raw, ["host.os.name", "host.os.type", "os"])),
            "asset_criticality": _slug(first_path(raw, ["host.criticality", "asset_criticality"], "unknown")),
            "process_name": process_name,
            "process_cmdline": _clean(first_path(raw, ["process.command_line", "process.cmdline"])),
            "process_hash": _clean(first_path(raw, ["process.hash.sha256", "process.hash"])),
            "protocol": _slug(first_path(raw, ["network.protocol", "network.transport"], "")) or None,
            "bytes_out": to_int(first_path(raw, ["network.bytes_out", "network.bytes"])),
            "mitre": _as_list(first_path(raw, ["threat.technique.id", "mitre.technique", "mitre"])),
            "tags": _as_list(raw.get("tags")),
            "message": _clean(first_path(raw, ["message", "event.original", "event.reason"])),
            "attributes": {
                key: first_path(raw, [key])
                for key in (
                    "event.dataset",
                    "event.module",
                    "event.code",
                    "rule.name",
                    "process.parent.name",
                    "file.path",
                    "registry.path",
                    "dns.question.name",
                    "network.direction",
                    "signature",
                )
                if first_path(raw, [key]) is not None
            },
        }

    @staticmethod
    def _event_type(action: str, category: str, process_name: Optional[str]) -> str:
        if action in {"start", "process_start", "exec", "execution"} or (
            category == "process" and not action
        ):
            return "process_start"
        if action in {"end", "terminate", "process_stop"}:
            return "process_stop"
        if action in {"network_connection", "connection", "connect"} or category == "network":
            return "network_connection"
        if action in {"file_write", "file_create", "file_modify", "write"}:
            return "file_change"
        if action in {"credential_access", "dump_credentials", "lsass_access"}:
            return "credential_access"
        if action in {"dns_query", "dns"}:
            return "dns_query"
        if action in {"script_execution", "script"}:
            return "script_execution"
        if action in {"privilege_escalation", "elevate"}:
            return "privilege_escalation"
        if category in {"process", "file", "network", "credential_access"}:
            return category
        if process_name:
            return "process_start"
        return "process_activity"


class AuthAdapter(Adapter):
    def __init__(self) -> None:
        super().__init__(
            name="auth",
            source_type="auth",
            signatures=("result", "service", "method", "src_ip", "auth_result"),
        )

    def map(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        result = _slug(first_path(raw, ["result", "auth_result", "outcome"], "unknown"))
        method = _slug(first_path(raw, ["method", "auth_method", "service"], "password"))
        outcome = self._outcome(result)
        user = _clean(first_path(raw, ["user", "username", "user.name", "account"]))
        role = _slug(first_path(raw, ["role", "account_type", "user_type"], ""))
        privileged = to_bool(first_path(raw, ["is_admin", "is_privileged", "privileged"], False)) or role in {
            "admin",
            "administrator",
            "root",
            "superuser",
            "domain_admin",
        }
        event_type = self._event_type(result, method)
        return {
            "timestamp": first_path(raw, ["ts", "timestamp", "@timestamp", "time"]),
            "vendor": _clean(raw.get("vendor")) or "synthetic-idp",
            "product": _clean(raw.get("product")) or "sso",
            "event_type": event_type,
            "action": "login" if "login" in event_type else _slug(result, "authenticate"),
            "outcome": outcome,
            "severity_hint": first_path(raw, ["severity", "level"]),
            "user": user,
            "user_type": "service" if role == "service" or (user or "").endswith("$") else "human",
            "privileged": privileged,
            "src_ip": _ip_or_none(first_path(raw, ["src", "src_ip", "source_ip", "ip"])),
            "src_port": to_int(first_path(raw, ["src_port", "source_port"])),
            "src_country": _clean(first_path(raw, ["country", "geo.country", "src_country"])),
            "dst_host": _clean(first_path(raw, ["host", "target", "service_host"])),
            "host": _clean(first_path(raw, ["host", "target", "service_host"])),
            "message": _clean(raw.get("message"))
            or f"authentication {outcome} for {user or 'unknown user'} via {method}",
            "attributes": {
                key: first_path(raw, [key])
                for key in ("service", "method", "mfa", "mfa_used", "reason", "session_id", "asn")
                if first_path(raw, [key]) is not None
            },
        }

    @staticmethod
    def _outcome(result: str) -> str:
        if result in {"success", "succeeded", "allow", "allowed", "ok", "pass", "accepted"}:
            return "success"
        if result in {"failure", "failed", "fail", "denied", "invalid", "error", "blocked"}:
            return "failure"
        return "unknown"

    @staticmethod
    def _event_type(result: str, method: str) -> str:
        if result in {"logout", "logoff"}:
            return "logout"
        if result in {"success", "succeeded", "allow", "allowed", "ok", "pass", "accepted"}:
            return "login_success"
        if result in {"failure", "failed", "fail", "denied", "invalid", "error", "blocked"}:
            return "mfa_failure" if method == "mfa" else "login_failure"
        return "login_attempt"


class FirewallAdapter(Adapter):
    def __init__(self) -> None:
        super().__init__(
            name="firewall",
            source_type="firewall",
            signatures=("src_ip", "dst_ip", "dport", "verdict", "bytes"),
        )

    def map(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        verdict = _slug(first_path(raw, ["verdict", "action", "decision"], "unknown"))
        if verdict in {"allow", "allowed", "accept", "accepted", "permit", "pass"}:
            event_type, outcome, action = "network_allow", "success", "allow"
        elif verdict in {"deny", "denied", "drop", "dropped", "block", "blocked", "reject"}:
            event_type, outcome, action = "network_deny", "blocked", "deny"
        else:
            event_type, outcome, action = "network_flow", "unknown", verdict or "observe"
        return {
            "timestamp": first_path(raw, ["time", "timestamp", "ts", "@timestamp"]),
            "vendor": _clean(raw.get("vendor")) or "synthetic-fw",
            "product": _clean(raw.get("product")) or "edge-firewall",
            "event_type": event_type,
            "action": action,
            "outcome": outcome,
            "severity_hint": first_path(raw, ["severity", "level"]),
            "src_ip": _ip_or_none(first_path(raw, ["src_ip", "src", "source_ip"])),
            "src_port": to_int(first_path(raw, ["sport", "src_port", "source_port"])),
            "src_country": _clean(first_path(raw, ["src_country", "country"])),
            "dst_ip": _ip_or_none(first_path(raw, ["dst_ip", "dst", "dest_ip", "destination_ip"])),
            "dst_port": to_int(first_path(raw, ["dport", "dst_port", "destination_port"])),
            "dst_host": _clean(first_path(raw, ["dst_host", "domain", "hostname"])),
            "host": _clean(first_path(raw, ["device", "firewall", "host"])),
            "protocol": _slug(first_path(raw, ["proto", "protocol"], "")) or None,
            "bytes_out": to_int(first_path(raw, ["bytes", "bytes_out"])),
            "bytes_in": to_int(first_path(raw, ["bytes_in"])),
            "message": _clean(raw.get("message"))
            or f"{action} {first_path(raw, ['proto', 'protocol'], 'tcp')} traffic to port "
            f"{first_path(raw, ['dport', 'dst_port'], '?')}",
            "attributes": {
                key: first_path(raw, [key])
                for key in ("rule", "policy", "interface", "asn", "direction", "threat_name")
                if first_path(raw, [key]) is not None
            },
        }


class CloudAuditAdapter(Adapter):
    _EVENT_TYPES = {
        "createuser": "iam_change",
        "deleteuser": "iam_change",
        "createaccesskey": "credential_creation",
        "updateaccesskey": "credential_creation",
        "updateloginprofile": "iam_change",
        "attachuserpolicy": "privilege_escalation",
        "attachrolepolicy": "privilege_escalation",
        "putuserpolicy": "privilege_escalation",
        "putrolepolicy": "privilege_escalation",
        "updateassumerolepolicy": "privilege_escalation",
        "addusertogroup": "privilege_escalation",
        "createrole": "privilege_escalation",
        "deletetrail": "defense_evasion",
        "stoplogging": "defense_evasion",
        "deleteflowlogs": "defense_evasion",
        "puteventselectors": "defense_evasion",
        "disablekey": "defense_evasion",
        "getsecretvalue": "credential_access",
        "getparameter": "credential_access",
        "decrypt": "credential_access",
        "consolelogin": "login_success",
        "createbucket": "config_change",
        "putbucketacl": "config_change",
        "putbucketpolicy": "config_change",
        "deletebucket": "data_deletion",
        "deleteobject": "data_deletion",
        "listusers": "reconnaissance",
        "describeinstances": "reconnaissance",
        "getcalleridentity": "reconnaissance",
    }

    def __init__(self) -> None:
        super().__init__(
            name="cloud_audit",
            source_type="cloud_audit",
            signatures=("eventName", "eventTime", "sourceIPAddress", "userIdentity", "eventSource"),
        )

    def map(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        event_name = _clean(first_path(raw, ["eventName", "event_name", "operation"])) or "Unknown"
        key = re.sub(r"[^a-z0-9]", "", event_name.lower())
        event_type = self._EVENT_TYPES.get(key, "config_change")
        error_code = _clean(first_path(raw, ["errorCode", "error_code"]))
        console_login = _clean(first_path(raw, ["responseElements.ConsoleLogin"]))
        outcome = "success"
        if error_code or (console_login and console_login.lower() == "failure"):
            outcome = "failure"
            if event_type == "login_success":
                event_type = "login_failure"
        user = _clean(
            first_path(
                raw,
                [
                    "actor.userName",
                    "userIdentity.userName",
                    "userIdentity.arn",
                    "user",
                ],
            )
        )
        identity_type = _slug(first_path(raw, ["userIdentity.type"], "unknown"))
        src_ip = _ip_or_none(first_path(raw, ["sourceIPAddress", "source_ip", "src_ip"]))
        privileged = identity_type == "root" or event_type == "privilege_escalation"
        return {
            "timestamp": first_path(raw, ["eventTime", "event_time", "timestamp", "time"]),
            "vendor": _clean(raw.get("vendor")) or "synthetic-cloud",
            "product": _clean(raw.get("product")) or "control-plane",
            "event_type": event_type,
            "action": _slug(event_name),
            "outcome": outcome,
            "severity_hint": first_path(raw, ["severity", "level"]),
            "user": user,
            "user_type": "service" if identity_type in {"assumedrole", "service"} else "human",
            "privileged": privileged,
            "src_ip": src_ip,
            "src_country": _clean(first_path(raw, ["awsRegion", "region", "country"])),
            "host": _clean(first_path(raw, ["resource.name", "resource", "host"])),
            "message": _clean(raw.get("message"))
            or f"{event_name} performed by {user or 'unknown principal'}"
            + (f" from {src_ip}" if src_ip else ""),
            "mitre": _as_list(first_path(raw, ["mitre", "threat.technique.id"])),
            "attributes": {
                key: first_path(raw, [key])
                for key in (
                    "eventSource",
                    "awsRegion",
                    "userIdentity.type",
                    "userAgent",
                    "errorCode",
                    "errorMessage",
                    "requestParameters",
                    "mfaUsed",
                )
                if first_path(raw, [key]) is not None
            },
        }


class IdsAdapter(Adapter):
    def __init__(self) -> None:
        super().__init__(
            name="ids",
            source_type="ids",
            signatures=("signature", "alert_time", "sig_id", "proto", "sensor"),
        )

    def map(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        signature = _clean(first_path(raw, ["signature", "rule", "alert", "name"])) or "network alert"
        return {
            "timestamp": first_path(raw, ["alert_time", "timestamp", "ts", "time"]),
            "vendor": _clean(raw.get("vendor")) or "synthetic-ids",
            "product": _clean(raw.get("product")) or "nids",
            "event_type": "ids_alert",
            "action": "alert",
            "outcome": "detected",
            "severity_hint": first_path(raw, ["severity", "level", "priority"]),
            "src_ip": _ip_or_none(first_path(raw, ["src", "src_ip", "source_ip"])),
            "src_port": to_int(first_path(raw, ["sport", "src_port"])),
            "dst_ip": _ip_or_none(first_path(raw, ["dest", "dst", "dst_ip", "dest_ip"])),
            "dst_port": to_int(first_path(raw, ["dport", "dst_port"])),
            "host": _clean(first_path(raw, ["sensor", "host"])),
            "protocol": _slug(first_path(raw, ["proto", "protocol"], "")) or None,
            "mitre": _as_list(first_path(raw, ["mitre", "technique", "threat.technique.id"])),
            "tags": _as_list(raw.get("tags")) or ["network"],
            "message": signature,
            "attributes": {
                key: first_path(raw, [key])
                for key in ("sig_id", "category", "sensor", "confidence", "direction", "payload")
                if first_path(raw, [key]) is not None
            },
        }


class GenericAdapter(Adapter):
    def __init__(self) -> None:
        super().__init__(
            name="generic",
            source_type="generic",
            signatures=("timestamp", "ts", "time", "@timestamp", "message", "msg"),
        )

    def map(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        action = _slug(first_path(raw, ["action", "event_type", "event", "type"], "observe"))
        outcome = _slug(first_path(raw, ["outcome", "result", "status"], "unknown"))
        if outcome in {"ok", "okay", "passed", "allowed"}:
            outcome = "success"
        if outcome in {"failed", "denied", "error"}:
            outcome = "failure"
        user = _clean(first_path(raw, ["user", "username", "user.name", "actor"]))
        return {
            "timestamp": first_path(raw, ["timestamp", "ts", "time", "@timestamp", "event_time"]),
            "vendor": _clean(first_path(raw, ["vendor", "source", "logger"])) or "synthetic-generic",
            "product": _clean(first_path(raw, ["product", "app", "service"])),
            "event_type": action,
            "action": action,
            "outcome": outcome,
            "severity_hint": first_path(raw, ["severity", "level", "priority"]),
            "user": user,
            "user_type": _slug(first_path(raw, ["user_type"], "unknown")),
            "privileged": to_bool(first_path(raw, ["privileged", "is_admin"], False)),
            "src_ip": _ip_or_none(first_path(raw, ["src_ip", "src", "source_ip", "source.ip"])),
            "src_port": to_int(first_path(raw, ["src_port", "sport", "source.port"])),
            "dst_ip": _ip_or_none(first_path(raw, ["dst_ip", "dst", "dest_ip", "destination.ip"])),
            "dst_port": to_int(first_path(raw, ["dst_port", "dport", "destination.port"])),
            "host": _clean(first_path(raw, ["host", "hostname", "host.name", "device"])),
            "message": _clean(first_path(raw, ["message", "msg", "description"])),
            "mitre": _as_list(first_path(raw, ["mitre", "technique"])),
            "tags": _as_list(raw.get("tags")),
        }


ADAPTERS: Tuple[Adapter, ...] = (
    EdrAdapter(),
    AuthAdapter(),
    FirewallAdapter(),
    CloudAuditAdapter(),
    IdsAdapter(),
    GenericAdapter(),
)
_ADAPTER_BY_NAME = {adapter.name: adapter for adapter in ADAPTERS}


def adapter_names() -> Tuple[str, ...]:
    return tuple(_ADAPTER_BY_NAME)


def detect_adapter(raw: Dict[str, Any]) -> Adapter:
    best: Optional[Adapter] = None
    best_score = -1
    for adapter in ADAPTERS:
        score = adapter.score(raw)
        if score > best_score:
            best, best_score = adapter, score
    if best is None or best_score <= 0:
        return _ADAPTER_BY_NAME["generic"]
    return best


@dataclass
class NormalizeOptions:
    source: Optional[str] = None
    keep_raw: bool = False
    require_synthetic: bool = False
    redactor: Optional[Redactor] = None
    strict: bool = True
    default_synthetic: bool = True

    def adapter_for(self, raw: Dict[str, Any]) -> Adapter:
        if self.source:
            key = self.source.strip().lower()
            if key not in _ADAPTER_BY_NAME:
                raise NormalizationError(
                    f"unknown source adapter {self.source!r}; choose from {', '.join(adapter_names())}"
                )
            return _ADAPTER_BY_NAME[key]
        return detect_adapter(raw)


@dataclass
class NormalizeStats:
    records: int = 0
    normalized: int = 0
    errors: List[Dict[str, Any]] = field(default_factory=list)
    by_source_type: Dict[str, int] = field(default_factory=dict)
    by_event_type: Dict[str, int] = field(default_factory=dict)
    non_synthetic: int = 0
    redactions: Dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "records": self.records,
            "normalized": self.normalized,
            "errors": list(self.errors),
            "by_source_type": dict(self.by_source_type),
            "by_event_type": dict(self.by_event_type),
            "non_synthetic": self.non_synthetic,
            "redactions": dict(self.redactions),
        }


def _event_content(event: SecurityEvent) -> Dict[str, Any]:
    return {
        "source_type": event.source_type,
        "timestamp": format_timestamp(event.timestamp),
        "event_type": event.event_type,
        "action": event.action,
        "user": event.user,
        "src_ip": event.src_ip,
        "dst_ip": event.dst_ip,
        "dst_port": event.dst_port,
        "host": event.host,
        "process_name": event.process_name,
        "message": event.message,
    }


def normalize_record(
    raw: Dict[str, Any],
    options: Optional[NormalizeOptions] = None,
) -> SecurityEvent:
    options = options or NormalizeOptions()
    if not isinstance(raw, dict):
        raise NormalizationError("event payload must be a JSON object")
    adapter = options.adapter_for(raw)
    mapped = adapter.map(raw)
    timestamp_value = mapped.get("timestamp")
    if timestamp_value is None:
        raise NormalizationError(
            f"record has no timestamp (adapter={adapter.name}); expected one of "
            "timestamp/ts/time/@timestamp/eventTime/alert_time"
        )
    try:
        timestamp = parse_timestamp(timestamp_value)
    except ValueError as exc:
        raise NormalizationError(f"invalid timestamp {timestamp_value!r}: {exc}") from exc

    synthetic = to_bool(raw.get("synthetic", options.default_synthetic), options.default_synthetic)
    severity_hint = None
    if mapped.get("severity_hint") is not None:
        severity_hint = Severity.coerce(mapped["severity_hint"]).value

    src_ip = _ip_or_none(mapped.get("src_ip"))
    dst_ip = _ip_or_none(mapped.get("dst_ip"))
    event = SecurityEvent(
        timestamp=timestamp,
        source=_clean(mapped.get("vendor")) or adapter.name,
        source_type=_clean(mapped.get("source_type")) or adapter.source_type,
        event_type=_slug(mapped.get("event_type"), "unknown"),
        action=_slug(mapped.get("action"), "unknown"),
        outcome=_slug(mapped.get("outcome"), "unknown"),
        severity_hint=severity_hint,
        severity=severity_hint or "info",
        user=_clean(mapped.get("user")),
        user_type=_slug(mapped.get("user_type"), "unknown"),
        privileged=to_bool(mapped.get("privileged"), False),
        src_ip=src_ip,
        src_port=to_int(mapped.get("src_port")),
        src_country=_clean(mapped.get("src_country")),
        src_internal=_derive_internal(src_ip),
        dst_ip=dst_ip,
        dst_port=to_int(mapped.get("dst_port")),
        dst_host=_clean(mapped.get("dst_host")),
        host=_clean(mapped.get("host")),
        host_os=_clean(mapped.get("host_os")),
        asset_criticality=_slug(mapped.get("asset_criticality"), "unknown"),
        process_name=_clean(mapped.get("process_name")),
        process_cmdline=_clean(mapped.get("process_cmdline")),
        process_hash=_clean(mapped.get("process_hash")),
        protocol=_slug(mapped.get("protocol"), "") or None,
        bytes_out=to_int(mapped.get("bytes_out")),
        bytes_in=to_int(mapped.get("bytes_in")),
        mitre=_as_list(mapped.get("mitre")),
        tags=_as_list(mapped.get("tags")),
        message=_clean(mapped.get("message")),
        vendor=_clean(mapped.get("vendor")),
        product=_clean(mapped.get("product")),
        attributes=dict(mapped.get("attributes") or {}),
        raw=dict(raw) if options.keep_raw else {},
        synthetic=synthetic,
    )
    event.event_id = _clean(first_path(raw, ["event_id", "id", "uuid", "event.id"])) or (
        "evt-" + stable_hash(_event_content(event))
    )
    if options.require_synthetic and not event.synthetic:
        raise NormalizationError(
            "record is not marked synthetic=true; this toolkit is for synthetic events only"
        )
    if options.redactor is not None:
        event, _ = options.redactor.redact_event(event)
    return event


def normalize_records(
    records: List[Dict[str, Any]],
    options: Optional[NormalizeOptions] = None,
) -> Tuple[List[SecurityEvent], NormalizeStats]:
    options = options or NormalizeOptions()
    stats = NormalizeStats(records=len(records))
    events: List[SecurityEvent] = []
    seen_ids: Dict[str, int] = {}
    for index, raw in enumerate(records):
        try:
            event = normalize_record(raw, options)
        except NormalizationError as exc:
            if options.strict:
                raise NormalizationError(f"record {index}: {exc}") from exc
            stats.errors.append({"index": index, "error": str(exc)})
            continue
        if not event.synthetic:
            stats.non_synthetic += 1
        if event.event_id in seen_ids:
            seen_ids[event.event_id] += 1
            event.event_id = f"{event.event_id}-{seen_ids[event.event_id]}"
        else:
            seen_ids[event.event_id] = 1
        events.append(event)
        stats.normalized += 1
        stats.by_source_type[event.source_type] = stats.by_source_type.get(event.source_type, 0) + 1
        stats.by_event_type[event.event_type] = stats.by_event_type.get(event.event_type, 0) + 1
    if options.redactor is not None:
        stats.redactions = dict(options.redactor.counts)
    return events, stats
