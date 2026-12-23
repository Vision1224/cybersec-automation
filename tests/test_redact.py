from __future__ import annotations

import pytest
from cybersec_automation.models import SecurityEvent
from cybersec_automation.redact import (
    RedactionPolicy,
    Redactor,
    available_patterns,
)
from cybersec_automation.util import parse_timestamp


@pytest.mark.parametrize(
    "text, secret, marker",
    [
        ("contact alice@example.com now", "alice@example.com", "email"),
        ("card 4111 1111 1111 1111 used", "4111 1111 1111 1111", "credit_card"),
        ("ssn 123-45-6789", "123-45-6789", "ssn"),
        ("call 555-123-4567", "555-123-4567", "phone"),
        ("key AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE", "aws_access_key"),
        ("token ghp_" + "a" * 30, "ghp_" + "a" * 30, "github_token"),
        ("slack xoxb-1234567890-abcdef", "xoxb-1234567890-abcdef", "slack_token"),
        (
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "jwt",
        ),
        ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345", "abcdefghijklmnopqrstuvwxyz012345", "bearer_token"),
        ("password=Hunter2!", "Hunter2!", "password_assignment"),
        ("postgres://app:Sup3rS3cret@db.example.com:5432/prod", "Sup3rS3cret", "db_url"),
    ],
)
def test_individual_patterns(text, secret, marker):
    redactor = Redactor()
    redacted, counts = redactor.redact_text(text)
    assert secret not in redacted
    assert f"<REDACTED:{marker}>" in redacted
    assert counts.get(marker, 0) >= 1


def test_private_key_block_is_removed():
    text = (
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n"
        "-----END RSA PRIVATE KEY-----"
    )
    redacted, counts = Redactor().redact_text(text)
    assert "MIIEowIBAAKCAQEA" not in redacted
    assert counts["private_key"] == 1


def test_credit_card_requires_valid_luhn():
    redacted, counts = Redactor().redact_text("number 4111 1111 1111 1112")
    assert "4111 1111 1111 1112" in redacted
    assert "credit_card" not in counts


def test_aws_secret_key_is_redacted_but_prefix_kept():
    text = "AWS_SECRET_ACCESS_KEY=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd"
    redacted, counts = Redactor().redact_text(text)
    assert "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd" not in redacted
    assert redacted.startswith("AWS_SECRET_ACCESS_KEY=")
    assert counts["aws_secret_key"] == 1


@pytest.mark.parametrize("mode", ["mask", "hash", "partial"])
def test_redaction_is_idempotent(mode):
    text = (
        "alice@example.com password=Hunter2! key AKIAIOSFODNN7EXAMPLE "
        "card 4111 1111 1111 1111"
    )
    redactor = Redactor(RedactionPolicy(mode=mode))
    once, _ = redactor.redact_text(text)
    twice, counts = redactor.redact_text(once)
    assert once == twice
    assert counts == {}


def test_hash_mode_is_deterministic_and_salted():
    text = "alice@example.com"
    first = Redactor(RedactionPolicy(mode="hash", salt="s1")).redact_text(text)[0]
    second = Redactor(RedactionPolicy(mode="hash", salt="s1")).redact_text(text)[0]
    other = Redactor(RedactionPolicy(mode="hash", salt="s2")).redact_text(text)[0]
    assert first == second
    assert first != other
    assert "alice" not in first
    assert first.startswith("<HASH:email:")


def test_partial_mode_keeps_only_a_hint():
    policy = RedactionPolicy(mode="partial")
    redactor = Redactor(policy)
    email = redactor.redact_text("alice@example.com")[0]
    card = redactor.redact_text("4111 1111 1111 1111")[0]
    assert email == "a***@example.com"
    assert card == "***1111"


def test_key_aware_secret_redaction():
    payload = {
        "password": "Hunter2!",
        "token": "abc123",
        "secretId": "prod/payments/db",
        "note": "password=Hunter2!",
    }
    redacted = Redactor().redact_value(payload)
    assert redacted["password"] == "<REDACTED:secret_field>"
    assert redacted["token"] == "<REDACTED:secret_field>"
    assert redacted["secretId"] == "prod/payments/db"
    assert "Hunter2!" not in redacted["note"]


def test_ip_redaction_is_opt_in():
    text = "connection from 203.0.113.44 to 10.10.0.20"
    default, counts = Redactor().redact_text(text)
    assert "203.0.113.44" in default
    assert counts == {}
    policy = RedactionPolicy(redact_ips=True)
    redacted, counts = Redactor(policy).redact_text(text)
    assert "203.0.113.44" not in redacted
    assert counts.get("ipv4") == 2


def test_recursive_redaction_of_nested_structures():
    payload = {"outer": [{"inner": "alice@example.com"}, "plain"], "n": 1}
    redacted = Redactor().redact_value(payload)
    assert redacted["outer"][0]["inner"] == "<REDACTED:email>"
    assert redacted["outer"][1] == "plain"
    assert redacted["n"] == 1


def test_event_redaction_preserves_detection_fields():
    event = SecurityEvent(
        timestamp=parse_timestamp("2026-12-20T10:00:00Z"),
        source="auth",
        source_type="auth",
        event_type="login_failure",
        event_id="evt-1",
        user="alice@example.com",
        src_ip="203.0.113.44",
        message="failed login for alice@example.com with password=Hunter2!",
        attributes={"api_key": "abc123", "note": "token=zzz"},
        tags=["authentication"],
    )
    redacted, counts = Redactor().redact_event(event)
    assert redacted.event_id == "evt-1"
    assert redacted.user.startswith("<ID:email:")
    assert "alice@example.com" not in redacted.user
    assert redacted.src_ip == "203.0.113.44"
    assert "alice@example.com" not in redacted.message
    assert "Hunter2!" not in redacted.message
    assert redacted.attributes["api_key"] == "<REDACTED:secret_field>"
    assert counts["secret_field"] >= 1
    assert counts["password_assignment"] >= 1


def test_redaction_removes_secrets_from_detection_fields():
    event = SecurityEvent(
        timestamp=parse_timestamp("2026-12-20T10:00:00Z"),
        source="auth",
        source_type="auth",
        event_type="login_failure",
        event_id="evt-AKIAIOSFODNN7EXAMPLE",
        user="alice password=Hunter2!",
        host="ws-1 token=ghp_" + "a" * 30,
        src_ip="203.0.113.44",
        message="contact alice@example.com",
    )
    redacted, counts = Redactor().redact_event(event)
    assert "Hunter2!" not in redacted.user
    assert redacted.user.startswith("alice")
    assert "ghp_" not in (redacted.host or "")
    assert "AKIAIOSFODNN7EXAMPLE" not in (redacted.event_id or "")
    assert redacted.src_ip == "203.0.113.44"
    assert "alice@example.com" not in redacted.message
    assert counts["password_assignment"] >= 1
    assert counts["github_token"] >= 1
    assert counts["aws_access_key"] >= 1


def test_only_recognized_placeholders_are_preserved():
    redactor = Redactor()
    for value in (
        "<REDACTED:email>",
        "<HASH:email:0123456789ab>",
        "<ID:email:0123456789ab>",
    ):
        assert redactor.redact_value({"note": value}) == {"note": value}
        assert redactor.redact_text(f"note {value}")[0] == f"note {value}"
    text = "password=<REDACTED:password_assignment>"
    assert redactor.redact_text(text)[0] == text


def test_arbitrary_angle_bracket_values_are_still_redacted():
    redactor = Redactor()
    text, counts = redactor.redact_text("password=<Hunter2>")
    assert "Hunter2" not in text
    assert counts["password_assignment"] == 1
    value = redactor.redact_value({"password": "<Hunter2>"})
    assert value["password"] == "<REDACTED:secret_field>"


def test_identity_pseudonyms_are_stable_and_distinct():
    def event(user: str) -> SecurityEvent:
        return SecurityEvent(
            timestamp=parse_timestamp("2026-12-20T10:00:00Z"),
            source="test",
            source_type="auth",
            event_type="login_failure",
            user=user,
        )

    redactor = Redactor()
    first, _ = redactor.redact_event(event("alice@example.com"))
    second, _ = redactor.redact_event(event("alice@example.com"))
    other, _ = redactor.redact_event(event("bob@example.com"))
    assert first.user == second.user
    assert first.user != other.user
    assert first.user.startswith("<ID:email:")


def test_ip_pseudonyms_preserve_correlation_when_enabled():
    def event(src_ip: str) -> SecurityEvent:
        return SecurityEvent(
            timestamp=parse_timestamp("2026-12-20T10:00:00Z"),
            source="test",
            source_type="firewall",
            event_type="network_deny",
            src_ip=src_ip,
            message=f"denied from {src_ip}",
        )

    redactor = Redactor(RedactionPolicy(redact_ips=True))
    first, _ = redactor.redact_event(event("203.0.113.44"))
    second, _ = redactor.redact_event(event("203.0.113.44"))
    other, _ = redactor.redact_event(event("198.51.100.23"))
    assert first.src_ip == second.src_ip
    assert first.src_ip != other.src_ip
    assert first.src_ip.startswith("<ID:ipv4:")
    assert "203.0.113.44" not in first.message
    assert first.message == "denied from <REDACTED:ipv4>"


def test_policy_cannot_disable_redaction():
    policy = RedactionPolicy.from_dict({"mode": "mask", "enabled": False})
    assert not hasattr(policy, "enabled")
    redacted, _ = Redactor(policy).redact_text("alice@example.com")
    assert "alice@example.com" not in redacted


def test_policy_validation():
    with pytest.raises(ValueError, match="mode"):
        RedactionPolicy(mode="scramble")
    with pytest.raises(ValueError, match="unknown redaction pattern"):
        RedactionPolicy(patterns=["nope"])
    with pytest.raises(ValueError, match="unknown disabled pattern"):
        RedactionPolicy(disabled_patterns=["nope"])


def test_policy_from_dict_and_file(tmp_path):
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(
        '{"mode": "hash", "salt": "pepper", "patterns": ["email"], "redact_ips": false}',
        encoding="utf-8",
    )
    policy = RedactionPolicy.from_file(str(policy_file))
    assert policy.mode == "hash"
    assert policy.salt == "pepper"
    redactor = Redactor.from_file(str(policy_file))
    redacted, counts = redactor.redact_text("alice@example.com")
    assert counts == {"email": 1}
    assert redacted.startswith("<HASH:email:")


def test_pattern_inventory_is_exposed():
    names = available_patterns()
    assert "email" in names and "ipv4" in names and "private_key" in names
