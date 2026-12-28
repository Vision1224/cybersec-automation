from __future__ import annotations

import pytest
from cybersec_automation.rules import (
    Rule,
    RuleError,
    RuleSet,
    evaluate_condition,
    event_value,
    load_rules,
)

from conftest import REPO_ROOT, make_event


def test_bundled_rules_load_and_are_valid():
    rules = RuleSet.bundled()
    assert len(rules.rules) == 15
    assert rules.by_kind() == {"match": 11, "threshold": 3, "sequence": 1}
    ids = [rule.id for rule in rules.rules]
    assert len(ids) == len(set(ids))
    assert rules.get("AUTH-001") is not None
    assert rules.get("NOPE") is None
    assert rules.enabled


def test_example_config_matches_bundled_rules():
    example = load_rules(str(REPO_ROOT / "config" / "rules.json"))
    bundled = RuleSet.bundled()
    assert [rule.to_dict() for rule in example.rules] == [
        rule.to_dict() for rule in bundled.rules
    ]


def test_rule_round_trip():
    raw = {
        "id": "TEST-001",
        "name": "demo",
        "kind": "match",
        "severity": "high",
        "condition": {"field": "user", "op": "eq", "value": "alice"},
    }
    rule = Rule.from_dict(raw)
    assert rule.to_dict()["id"] == "TEST-001"
    assert rule.matches(make_event(user="alice"))
    assert not rule.matches(make_event(user="bob"))


@pytest.mark.parametrize(
    "payload, message",
    [
        ({"id": "bad id!", "name": "x", "kind": "match", "severity": "low",
          "condition": {"field": "user", "op": "eq", "value": "a"}}, "must match"),
        ({"id": "X-1", "name": "", "kind": "match", "severity": "low",
          "condition": {"field": "user", "op": "eq", "value": "a"}}, "name is required"),
        ({"id": "X-2", "name": "x", "kind": "fuzzy", "severity": "low",
          "condition": {"field": "user", "op": "eq", "value": "a"}}, "kind must be"),
        ({"id": "X-3", "name": "x", "kind": "match", "severity": "apocalyptic",
          "condition": {"field": "user", "op": "eq", "value": "a"}}, "unknown severity"),
        ({"id": "X-4", "name": "x", "kind": "match", "severity": "low"}, "require a condition"),
        ({"id": "X-5", "name": "x", "kind": "threshold", "severity": "low",
          "condition": {"field": "user", "op": "eq", "value": "a"}}, "require group_by"),
        ({"id": "X-6", "name": "x", "kind": "sequence", "severity": "low",
          "steps": [{"condition": {"field": "user", "op": "eq", "value": "a"}}]}, "at least two steps"),
        ({"id": "X-7", "name": "x", "kind": "match", "severity": "low",
          "condition": {"field": "user", "op": "regex", "value": "["}}, "invalid regular expression"),
        ({"id": "X-8", "name": "x", "kind": "match", "severity": "low",
          "condition": {"field": "src_ip", "op": "cidr", "value": "not-a-cidr"}}, "invalid CIDR"),
        ({"id": "X-9", "name": "x", "kind": "match", "severity": "low",
          "condition": {"field": "user", "op": "eq", "value": "a"}, "window_seconds": 0}, "window_seconds"),
        ({"id": "X-10", "name": "x", "kind": "threshold", "severity": "low",
          "group_by": ["user"], "threshold": 0,
          "condition": {"field": "user", "op": "eq", "value": "a"}}, "threshold"),
        ({"id": "X-11", "name": "x", "kind": "match", "severity": "low",
          "condition": {"field": "user", "op": "teleport", "value": "a"}}, "unsupported operator"),
        ({"id": "X-12", "name": "x", "kind": "match", "severity": "low",
          "condition": {"all": []}}, "non-empty"),
    ],
)
def test_rule_validation_errors(payload, message):
    with pytest.raises(RuleError, match=message):
        Rule.from_dict(payload)


def test_duplicate_rule_ids_are_rejected():
    rule = {
        "id": "DUP-1",
        "name": "x",
        "kind": "match",
        "severity": "low",
        "condition": {"field": "user", "op": "eq", "value": "a"},
    }
    with pytest.raises(RuleError, match="duplicate rule id"):
        RuleSet.from_dict({"rules": [rule, rule]})


def test_rules_file_shape_validation(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text('{"not_rules": []}', encoding="utf-8")
    with pytest.raises(RuleError, match="rules"):
        load_rules(str(path))
    path.write_text("{oops}", encoding="utf-8")
    with pytest.raises(RuleError, match="invalid JSON"):
        load_rules(str(path))


def test_rule_list_form_is_accepted():
    rules = RuleSet.from_dict(
        [
            {
                "id": "LIST-1",
                "name": "x",
                "kind": "match",
                "severity": "low",
                "condition": {"field": "user", "op": "eq", "value": "a"},
            }
        ]
    )
    assert len(rules.rules) == 1


@pytest.mark.parametrize(
    "condition, expected",
    [
        ({"field": "user", "op": "eq", "value": "alice"}, True),
        ({"field": "user", "op": "eq", "value": "ALICE", "ignore_case": True}, True),
        ({"field": "user", "op": "ieq", "value": "ALICE"}, True),
        ({"field": "user", "op": "ne", "value": "bob"}, True),
        ({"field": "message", "op": "contains", "value": "denied"}, True),
        ({"field": "message", "op": "icontains", "value": "DENIED"}, True),
        ({"field": "message", "op": "not_contains", "value": "granted"}, True),
        ({"field": "message", "op": "startswith", "value": "access"}, True),
        ({"field": "message", "op": "endswith", "value": "host"}, True),
        ({"field": "message", "op": "regex", "value": r"denied.*host"}, True),
        ({"field": "event_type", "op": "in", "value": ["login_failure", "x"]}, True),
        ({"field": "event_type", "op": "not_in", "value": ["login_success"]}, True),
        ({"field": "src_port", "op": "gt", "value": 1000}, True),
        ({"field": "src_port", "op": "gte", "value": 4433}, True),
        ({"field": "src_port", "op": "lt", "value": 5000}, True),
        ({"field": "src_port", "op": "lte", "value": 4433}, True),
        ({"field": "src_ip", "op": "cidr", "value": ["10.0.0.0/8"]}, True),
        ({"field": "src_ip", "op": "cidr", "value": "203.0.113.0/24"}, False),
        ({"field": "user", "op": "exists"}, True),
        ({"field": "process_name", "op": "not_exists"}, True),
        ({"field": "tags", "op": "contains", "value": "authentication"}, True),
        ({"field": "tags", "op": "not_contains", "value": "network"}, True),
        ({"field": "src_internal", "op": "eq", "value": True}, True),
        ({"field": "privileged", "op": "eq", "value": False}, True),
        ({"field": "timestamp", "op": "gte", "value": "2026-12-20T09:00:00Z"}, True),
        ({"field": "timestamp", "op": "lt", "value": "2026-12-20T09:00:00Z"}, False),
        ({"field": "missing_field", "op": "eq", "value": "x"}, False),
        ({"field": "missing_field", "op": "ne", "value": "x"}, True),
    ],
)
def test_condition_operators(condition, expected):
    event = make_event(
        user="alice",
        message="access denied for host",
        src_ip="10.10.5.44",
        src_internal=True,
        src_port=4433,
        tags=["authentication"],
        privileged=False,
    )
    assert evaluate_condition(condition, event) is expected


def test_boolean_condition_groups():
    event = make_event(user="alice", event_type="login_failure")
    assert evaluate_condition(
        {"all": [{"field": "user", "op": "eq", "value": "alice"},
                 {"field": "event_type", "op": "eq", "value": "login_failure"}]},
        event,
    )
    assert evaluate_condition(
        {"any": [{"field": "user", "op": "eq", "value": "bob"},
                 {"field": "event_type", "op": "eq", "value": "login_failure"}]},
        event,
    )
    assert evaluate_condition({"not": {"field": "user", "op": "eq", "value": "bob"}}, event)
    assert evaluate_condition(
        {"none": [{"field": "user", "op": "eq", "value": "bob"}]}, event
    )


def test_event_value_supports_attributes_and_raw():
    event = make_event(attributes={"rule.name": "demo"}, raw={"original": {"x": 1}})
    assert event_value(event, "attributes.rule.name") == "demo"
    assert event_value(event, "raw.original.x") == 1
    assert event_value(event, "user") is None
    assert event_value(event, "") is None


def test_sequence_rule_validation_accepts_valid_steps():
    rule = Rule.from_dict(
        {
            "id": "SEQ-1",
            "name": "sequence",
            "kind": "sequence",
            "severity": "high",
            "window_seconds": 60,
            "steps": [
                {"condition": {"field": "event_type", "op": "eq", "value": "login_failure"}},
                {"condition": {"field": "event_type", "op": "eq", "value": "login_success"}},
            ],
        }
    )
    assert rule.kind == "sequence"


def test_yaml_rules_are_supported_when_pyyaml_is_installed(tmp_path):
    pytest.importorskip("yaml")
    path = tmp_path / "rules.yaml"
    path.write_text(
        "rules:\n"
        "  - id: YAML-1\n"
        "    name: yaml rule\n"
        "    kind: match\n"
        "    severity: low\n"
        "    condition:\n"
        "      field: user\n"
        "      op: eq\n"
        "      value: alice\n",
        encoding="utf-8",
    )
    rules = load_rules(str(path))
    assert rules.rules[0].id == "YAML-1"
