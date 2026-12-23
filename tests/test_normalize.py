from __future__ import annotations

import pytest
from cybersec_automation.normalize import (
    NormalizationError,
    NormalizeOptions,
    adapter_names,
    detect_adapter,
    normalize_record,
    normalize_records,
)
from cybersec_automation.redact import RedactionPolicy, Redactor


def edr_raw(**overrides):
    payload = {
        "synthetic": True,
        "@timestamp": "2026-12-20T10:00:00Z",
        "event": {"category": "process", "action": "start", "outcome": "success", "module": "endpoint"},
        "host": {"name": "ws-001.example.com", "os": {"name": "Windows 11"}, "criticality": "high"},
        "user": {"name": "alice", "type": "human"},
        "process": {
            "name": "powershell.exe",
            "command_line": "powershell.exe -nop",
            "hash": {"sha256": "abc"},
        },
        "message": "process started",
    }
    payload.update(overrides)
    return payload


def test_edr_adapter_maps_nested_ecs_fields():
    event = normalize_record(edr_raw())
    assert event.source_type == "edr"
    assert event.event_type == "process_start"
    assert event.action == "start"
    assert event.outcome == "success"
    assert event.user == "alice"
    assert event.host == "ws-001.example.com"
    assert event.host_os == "Windows 11"
    assert event.asset_criticality == "high"
    assert event.process_name == "powershell.exe"
    assert event.process_hash == "abc"
    assert event.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ") == "2026-12-20T10:00:00Z"
    assert event.synthetic is True


def test_edr_network_fields_and_internal_flag():
    raw = edr_raw(
        event={"category": "network", "action": "network_connection", "outcome": "success"},
        source={"ip": "10.10.5.44"},
        destination={"ip": "203.0.113.201", "port": 443},
        network={"bytes_out": 5000, "protocol": "tcp"},
    )
    event = normalize_record(raw)
    assert event.event_type == "network_connection"
    assert event.src_ip == "10.10.5.44"
    assert event.src_internal is True
    assert event.dst_ip == "203.0.113.201"
    assert event.dst_port == 443
    assert event.bytes_out == 5000
    assert event.protocol == "tcp"


def test_auth_adapter_outcomes():
    raw = {
        "synthetic": True,
        "ts": "2026-12-20T10:00:00Z",
        "user": "bob",
        "result": "failure",
        "service": "mfa",
        "method": "mfa",
        "src": "203.0.113.44",
        "host": "srv-vpn01.example.com",
        "is_admin": True,
    }
    event = normalize_record(raw)
    assert event.source_type == "auth"
    assert event.event_type == "mfa_failure"
    assert event.outcome == "failure"
    assert event.privileged is True
    assert event.src_internal is False
    assert event.user_type == "human"


def test_auth_service_account_detection():
    raw = {
        "synthetic": True,
        "ts": "2026-12-20T10:00:00Z",
        "user": "svc_backup$",
        "result": "success",
        "service": "rdp",
        "src": "10.10.5.31",
    }
    event = normalize_record(raw)
    assert event.event_type == "login_success"
    assert event.user_type == "service"


def test_firewall_adapter_verdicts():
    deny = normalize_record(
        {
            "synthetic": True,
            "time": "2026-12-20T10:00:00Z",
            "src_ip": "198.51.100.23",
            "dst_ip": "10.10.0.20",
            "dport": 445,
            "proto": "tcp",
            "verdict": "deny",
            "bytes": 0,
        }
    )
    assert deny.source_type == "firewall"
    assert deny.event_type == "network_deny"
    assert deny.outcome == "blocked"
    assert deny.src_internal is False

    allow = normalize_record(
        {
            "synthetic": True,
            "time": "2026-12-20T10:00:00Z",
            "src_ip": "10.10.5.44",
            "dst_ip": "203.0.113.10",
            "dport": 443,
            "verdict": "allow",
        }
    )
    assert allow.event_type == "network_allow"
    assert allow.outcome == "success"


@pytest.mark.parametrize(
    "event_name, expected",
    [
        ("AttachRolePolicy", "privilege_escalation"),
        ("CreateAccessKey", "credential_creation"),
        ("GetSecretValue", "credential_access"),
        ("StopLogging", "defense_evasion"),
        ("DeleteTrail", "defense_evasion"),
        ("ConsoleLogin", "login_success"),
        ("DescribeInstances", "reconnaissance"),
        ("PutBucketAcl", "config_change"),
        ("SomethingNew", "config_change"),
    ],
)
def test_cloud_adapter_event_types(event_name, expected):
    raw = {
        "synthetic": True,
        "eventTime": "2026-12-20T10:00:00Z",
        "eventName": event_name,
        "sourceIPAddress": "192.0.2.77",
        "userIdentity": {"type": "IAMUser", "userName": "bob"},
    }
    event = normalize_record(raw)
    assert event.source_type == "cloud_audit"
    assert event.event_type == expected
    assert event.user == "bob"


def test_cloud_adapter_failure_and_root():
    raw = {
        "synthetic": True,
        "eventTime": "2026-12-20T10:00:00Z",
        "eventName": "ConsoleLogin",
        "sourceIPAddress": "192.0.2.77",
        "userIdentity": {"type": "Root", "userName": "root"},
        "responseElements": {"ConsoleLogin": "Failure"},
    }
    event = normalize_record(raw)
    assert event.event_type == "login_failure"
    assert event.outcome == "failure"
    assert event.privileged is True


def test_ids_adapter():
    raw = {
        "synthetic": True,
        "alert_time": "2026-12-20T10:00:00Z",
        "signature": "Synthetic SMB sweep",
        "sensor": "ids-01.example.com",
        "severity": "high",
        "src": "198.51.100.23",
        "dest": "10.10.0.20",
        "dport": 445,
        "proto": "tcp",
        "mitre": ["T1046"],
    }
    event = normalize_record(raw)
    assert event.source_type == "ids"
    assert event.event_type == "ids_alert"
    assert event.outcome == "detected"
    assert event.severity_hint == "high"
    assert event.message == "Synthetic SMB sweep"
    assert event.mitre == ["T1046"]


def test_generic_adapter_fallback():
    raw = {
        "synthetic": True,
        "timestamp": "2026-12-20T10:00:00Z",
        "user": "carol",
        "action": "export_report",
        "outcome": "failed",
        "src_ip": "10.10.5.44",
        "message": "report export failed",
        "custom_field": "kept",
    }
    event = normalize_record(raw)
    assert event.source_type == "generic"
    assert event.event_type == "export_report"
    assert event.outcome == "failure"
    assert event.src_internal is True


def test_adapter_autodetection_prefers_specific_sources():
    assert detect_adapter({"eventName": "X", "eventTime": "t"}).name == "cloud_audit"
    assert detect_adapter({"result": "success", "service": "sso", "ts": "t"}).name == "auth"
    assert detect_adapter({"verdict": "deny", "src_ip": "1.2.3.4", "dport": 22}).name == "firewall"
    assert detect_adapter({"signature": "x", "alert_time": "t"}).name == "ids"
    assert detect_adapter({"message": "hello", "timestamp": "t"}).name == "generic"


def test_forced_source_and_unknown_source():
    raw = {"synthetic": True, "timestamp": "2026-12-20T10:00:00Z", "message": "x"}
    event = normalize_record(raw, NormalizeOptions(source="generic"))
    assert event.source_type == "generic"
    with pytest.raises(NormalizationError, match="unknown source adapter"):
        normalize_record(raw, NormalizeOptions(source="nope"))


def test_missing_and_invalid_timestamp_raise():
    with pytest.raises(NormalizationError, match="no timestamp"):
        normalize_record({"synthetic": True, "message": "no time"})
    with pytest.raises(NormalizationError, match="invalid timestamp"):
        normalize_record({"synthetic": True, "timestamp": "yesterday"})


def test_require_synthetic_rejects_real_events():
    raw = {"timestamp": "2026-12-20T10:00:00Z", "message": "real", "synthetic": False}
    with pytest.raises(NormalizationError, match="synthetic"):
        normalize_record(raw, NormalizeOptions(require_synthetic=True))
    event = normalize_record(raw)
    assert event.synthetic is False


def test_synthetic_defaults_to_true():
    event = normalize_record({"timestamp": "2026-12-20T10:00:00Z", "message": "x"})
    assert event.synthetic is True


def test_event_ids_from_raw_and_uniqueness():
    records = [
        {"synthetic": True, "id": "raw-1", "timestamp": "2026-12-20T10:00:00Z", "message": "a"},
        {"synthetic": True, "id": "raw-1", "timestamp": "2026-12-20T10:00:01Z", "message": "b"},
        {"synthetic": True, "timestamp": "2026-12-20T10:00:02Z", "message": "c"},
    ]
    events, stats = normalize_records(records)
    assert events[0].event_id == "raw-1"
    assert events[1].event_id == "raw-1-2"
    assert events[2].event_id.startswith("evt-")
    assert stats.normalized == 3


def test_keep_raw_and_attributes():
    raw = edr_raw(custom={"nested": 1})
    without_raw = normalize_record(raw)
    assert without_raw.raw == {}
    with_raw = normalize_record(raw, NormalizeOptions(keep_raw=True))
    assert with_raw.raw["message"] == "process started"
    assert with_raw.attributes["event.module"] == "endpoint"


def test_redaction_is_applied_to_messages():
    raw = {
        "synthetic": True,
        "ts": "2026-12-20T10:00:00Z",
        "user": "alice",
        "result": "failure",
        "service": "vpn",
        "src": "203.0.113.44",
        "message": "login failed for alice@example.com with password=Hunter2!",
    }
    redactor = Redactor(RedactionPolicy.default())
    event = normalize_record(raw, NormalizeOptions(redactor=redactor))
    assert "alice@example.com" not in event.message
    assert "Hunter2!" not in event.message
    assert "REDACTED:email" in event.message
    assert event.user == "alice"  # identity fields stay usable


def test_stats_by_source_and_type():
    records = [
        {"synthetic": True, "ts": "2026-12-20T10:00:00Z", "result": "success", "user": "a", "src": "10.0.0.1"},
        {"synthetic": True, "time": "2026-12-20T10:00:00Z", "src_ip": "10.0.0.1", "dst_ip": "1.1.1.1", "dport": 443, "verdict": "allow"},
    ]
    events, stats = normalize_records(records)
    assert len(events) == 2
    assert stats.by_source_type == {"auth": 1, "firewall": 1}
    assert stats.by_event_type["login_success"] == 1
    assert stats.records == 2


def test_non_strict_collects_errors():
    records = [
        {"synthetic": True, "message": "no timestamp"},
        {"synthetic": True, "timestamp": "2026-12-20T10:00:00Z", "message": "ok"},
    ]
    events, stats = normalize_records(records, NormalizeOptions(strict=False))
    assert len(events) == 1
    assert stats.errors and stats.errors[0]["index"] == 0


def test_adapter_names_are_stable():
    assert adapter_names() == ("edr", "auth", "firewall", "cloud_audit", "ids", "generic")
