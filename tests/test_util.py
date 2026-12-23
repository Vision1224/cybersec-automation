from __future__ import annotations

import gzip
from datetime import datetime, timezone

import pytest
from cybersec_automation.util import (
    InputError,
    canonical_json,
    format_timestamp,
    get_path,
    human_duration,
    ip_in_cidrs,
    is_internal_ip,
    load_records,
    parse_timestamp,
    stable_hash,
    to_bool,
    to_float,
    to_int,
)

UTC = timezone.utc


@pytest.mark.parametrize(
    "value, expected",
    [
        ("2026-12-20T10:00:00Z", datetime(2026, 12, 20, 10, 0, 0, tzinfo=UTC)),
        ("2026-12-20T10:00:00+02:00", datetime(2026, 12, 20, 8, 0, 0, tzinfo=UTC)),
        ("2026-12-20 10:00:00", datetime(2026, 12, 20, 10, 0, 0, tzinfo=UTC)),
        ("2026-12-20", datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)),
        ("2026-12-20T10:00:00.123456789Z", datetime(2026, 12, 20, 10, 0, 0, 123456, tzinfo=UTC)),
        (1766224800, datetime(2025, 12, 20, 10, 0, 0, tzinfo=UTC)),
        (1766224800000, datetime(2025, 12, 20, 10, 0, 0, tzinfo=UTC)),
        ("1766224800", datetime(2025, 12, 20, 10, 0, 0, tzinfo=UTC)),
    ],
)
def test_parse_timestamp_variants(value, expected):
    assert parse_timestamp(value) == expected


def test_parse_timestamp_naive_datetime_is_utc():
    parsed = parse_timestamp(datetime(2026, 12, 20, 10, 0, 0))
    assert parsed.tzinfo == UTC


@pytest.mark.parametrize("value", ["", "not-a-date", None, True, [], {}])
def test_parse_timestamp_rejects_invalid(value):
    with pytest.raises(ValueError):
        parse_timestamp(value)


def test_format_timestamp_normalizes_to_utc():
    moment = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc).astimezone(
        timezone(__import__("datetime").timedelta(hours=2))
    )
    assert format_timestamp(moment) == "2026-12-20T12:00:00Z"


def test_get_path_nested_list_and_literal_key():
    data = {"a": {"b": [{"c": 1}]}, "x.y": 2}
    assert get_path(data, "a.b.0.c") == 1
    assert get_path(data, "x.y") == 2
    assert get_path(data, "a.missing", "fallback") == "fallback"
    assert get_path(data, "") is None


def test_canonical_json_and_hash_are_stable():
    left = {"b": 2, "a": 1}
    right = {"a": 1, "b": 2}
    assert canonical_json(left) == canonical_json(right)
    assert stable_hash(left) == stable_hash(right)
    assert stable_hash(left) != stable_hash({"a": 2})
    assert len(stable_hash(left, length=8)) == 8


@pytest.mark.parametrize(
    "value, expected",
    [("true", True), ("YES", True), ("0", False), ("off", False), (1, True), (None, False)],
)
def test_to_bool(value, expected):
    assert to_bool(value) is expected


def test_numeric_coercion():
    assert to_int("42") == 42
    assert to_int("42.9") == 42
    assert to_int("abc") is None
    assert to_int(True) is None
    assert to_float("1.5") == 1.5
    assert to_float("abc") is None


@pytest.mark.parametrize(
    "value, expected",
    [
        ("10.10.5.31", True),
        ("192.168.1.10", True),
        ("127.0.0.1", True),
        ("203.0.113.44", False),
        ("198.51.100.23", False),
        ("192.0.2.77", False),
        ("8.8.8.8", False),
        ("not-an-ip", None),
        (None, None),
    ],
)
def test_is_internal_ip(value, expected):
    assert is_internal_ip(value) is expected


def test_ip_in_cidrs():
    assert ip_in_cidrs("10.10.5.31", ["10.0.0.0/8"])
    assert not ip_in_cidrs("203.0.113.44", ["10.0.0.0/8"])
    assert not ip_in_cidrs("nonsense", ["10.0.0.0/8"])
    assert not ip_in_cidrs("10.0.0.1", ["not-a-cidr"])


def test_load_records_json_array_jsonl_and_wrapper(tmp_path):
    array_file = tmp_path / "array.json"
    array_file.write_text('[{"a": 1}, {"a": 2}]', encoding="utf-8")
    assert load_records(str(array_file)) == [{"a": 1}, {"a": 2}]

    jsonl_file = tmp_path / "events.jsonl"
    jsonl_file.write_text('# comment\n{"a": 1}\n\n{"a": 2}\n', encoding="utf-8")
    assert load_records(str(jsonl_file)) == [{"a": 1}, {"a": 2}]

    wrapper = tmp_path / "wrapper.json"
    wrapper.write_text('{"events": [{"a": 1}]}', encoding="utf-8")
    assert load_records(str(wrapper)) == [{"a": 1}]

    single = tmp_path / "single.json"
    single.write_text('{"a": 1}', encoding="utf-8")
    assert load_records(str(single)) == [{"a": 1}]


def test_load_records_gzip(tmp_path):
    path = tmp_path / "events.jsonl.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        handle.write('{"a": 1}\n')
    assert load_records(str(path)) == [{"a": 1}]


def test_load_records_reports_bad_line(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text('{"a": 1}\n{oops}\n', encoding="utf-8")
    with pytest.raises(InputError, match="line 2"):
        load_records(str(path))


def test_load_records_rejects_non_object_records(tmp_path):
    path = tmp_path / "list.json"
    path.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(InputError):
        load_records(str(path))


def test_human_duration():
    assert human_duration(45) == "45s"
    assert human_duration(90) == "1m30s"
    assert human_duration(3700) == "1h01m"
