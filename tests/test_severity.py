from __future__ import annotations

import pytest
from cybersec_automation.models import Severity
from cybersec_automation.severity import (
    SeverityProfile,
    SeverityProfileError,
    apply_severity,
)

from conftest import make_event


def test_base_event_type_mapping_and_thresholds():
    profile = SeverityProfile.default()
    low = profile.classify(make_event(event_type="logout"))
    assert low.severity is Severity.INFO
    medium = profile.classify(make_event(event_type="login_failure", src_internal=None))
    assert medium.severity is Severity.LOW
    critical = profile.classify(make_event(event_type="malware_detected"))
    assert critical.severity is Severity.CRITICAL
    assert critical.score >= 80


def test_context_adjustments_are_explained():
    event = make_event(
        event_type="login_failure",
        src_ip="203.0.113.44",
        src_internal=False,
        privileged=True,
        asset_criticality="critical",
        mitre=["T1110"],
        user_type="service",
    )
    result = SeverityProfile.default().classify(event)
    factors = {factor["factor"] for factor in result.factors}
    assert {
        "base_event_type",
        "privileged_account",
        "service_account",
        "external_source",
        "asset_criticality",
        "mitre_technique",
    } <= factors
    assert result.severity is Severity.CRITICAL
    assert 0 <= result.score <= 100


def test_internal_source_penalty_and_large_transfer_bonus():
    event = make_event(
        event_type="network_connection",
        src_ip="10.10.5.44",
        src_internal=True,
        bytes_out=120_000_000,
    )
    result = SeverityProfile.default().classify(event)
    factors = {factor["factor"]: factor["delta"] for factor in result.factors}
    assert factors["internal_source"] < 0
    assert factors["large_outbound_transfer"] > 0


def test_source_severity_hint_sets_a_floor():
    event = make_event(event_type="logout", severity_hint="high")
    result = SeverityProfile.default().classify(event)
    assert result.severity is Severity.HIGH
    assert any(factor["factor"] == "source_severity_floor" for factor in result.factors)


def test_hint_floor_can_be_disabled():
    profile = SeverityProfile.from_dict({"hint_floor": False})
    result = profile.classify(make_event(event_type="logout", severity_hint="critical"))
    assert result.severity is Severity.INFO


def test_custom_profile_overrides_and_validation():
    profile = SeverityProfile.from_dict(
        {"base_scores": {"custom_event": 95}, "thresholds": {"critical": 90}}
    )
    result = profile.classify(make_event(event_type="custom_event"))
    assert result.severity is Severity.CRITICAL
    assert profile.data["thresholds"]["high"] == 60
    with pytest.raises(SeverityProfileError):
        SeverityProfile.from_dict(
            {"thresholds": {"critical": 10, "high": 90, "medium": 40, "low": 20}}
        )


def test_wildcard_base_scores():
    profile = SeverityProfile.from_dict({"base_scores": {"login_*": 55}})
    result = profile.classify(make_event(event_type="login_custom"))
    assert result.score == 55
    assert result.severity is Severity.MEDIUM


def test_score_is_clamped():
    profile = SeverityProfile.from_dict(
        {
            "base_scores": {"noisy": 100},
            "privileged_bonus": 50,
            "mitre_weights": {"T1003": 50},
        }
    )
    result = profile.classify(make_event(event_type="noisy", privileged=True, mitre=["T1003"]))
    assert result.score == 100


def test_apply_severity_sets_fields_and_preserves_events():
    events = [make_event(event_id="evt-1", event_type="credential_access", mitre=["T1003"])]
    classified = apply_severity(events, SeverityProfile.default())
    assert classified[0].severity == "critical"
    assert classified[0].severity_factors
    assert classified[0].event_id == "evt-1"
    assert events[0].severity == "info"


def test_profile_round_trip():
    profile = SeverityProfile.from_dict({"name": "custom"})
    assert profile.as_dict()["name"] == "custom"
    assert profile.as_dict()["base_scores"]["login_failure"] == 20
