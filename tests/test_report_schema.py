"""The JSON report contract is documented as a JSON Schema and enforced."""

from __future__ import annotations

import json

import pytest
from cybersec_automation.pipeline import PipelineConfig, run_pipeline
from cybersec_automation.rules import RuleSet
from cybersec_automation.util import load_records, parse_timestamp

from conftest import FIXTURES, REPO_ROOT

jsonschema = pytest.importorskip("jsonschema")

SCHEMA_PATH = REPO_ROOT / "schema" / "report.schema.json"


@pytest.fixture(scope="module")
def schema() -> dict:
    with SCHEMA_PATH.open(encoding="utf-8") as handle:
        data = json.load(handle)
    jsonschema.Draft202012Validator.check_schema(data)
    return data


@pytest.fixture(scope="module")
def report() -> dict:
    config = PipelineConfig(
        rules=RuleSet.from_file(str(REPO_ROOT / "config" / "rules.json"))
    )
    result = run_pipeline(
        load_records(str(FIXTURES / "mixed.jsonl")),
        config,
        input_label="examples/events/mixed.jsonl",
        generated_at=parse_timestamp("2026-12-20T09:00:00Z"),
    )
    return result.report


def test_schema_is_published_and_valid(schema):
    assert schema["$schema"].endswith("2020-12/schema")
    assert schema["properties"]["schema_version"]["pattern"] == "^[0-9]+\\.[0-9]+$"


def test_generated_report_matches_published_schema(schema, report):
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(report), key=lambda error: list(error.path))
    assert not errors, [error.message for error in errors[:5]]


def test_committed_example_report_matches_published_schema(schema):
    with (REPO_ROOT / "examples" / "output" / "report.json").open(encoding="utf-8") as handle:
        report = json.load(handle)
    validator = jsonschema.Draft202012Validator(schema)
    assert list(validator.iter_errors(report)) == []


def test_schema_rejects_non_synthetic_incident(schema, report):
    tampered = json.loads(json.dumps(report))
    tampered["incidents"][0]["synthetic"] = False
    validator = jsonschema.Draft202012Validator(schema)
    assert list(validator.iter_errors(tampered))


def test_schema_rejects_unknown_severity(schema, report):
    tampered = json.loads(json.dumps(report))
    tampered["findings"][0]["severity"] = "urgent"
    validator = jsonschema.Draft202012Validator(schema)
    assert list(validator.iter_errors(tampered))
