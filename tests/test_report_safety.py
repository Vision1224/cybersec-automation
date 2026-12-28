"""Rendering safety and accessibility gates for HTML, Markdown and JSON reports."""

from __future__ import annotations

import json
from datetime import datetime
from html.parser import HTMLParser

import pytest
from cybersec_automation.models import Finding, Incident, SecurityEvent
from cybersec_automation.report import (
    SEVERITY_COLORS,
    ReportError,
    build_report,
    render_html,
    render_json,
    render_markdown,
    validate_report,
)
from cybersec_automation.util import parse_timestamp, sanitize_text

PAYLOADS = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "'><svg/onload=alert(1)>",
    "</title><script>x</script>",
    "javascript:alert(1)",
    "<style>body{display:none}</style>",
    "a|b`c\\d",
    "# heading",
    "~~~~",
]


def _report_with_payloads() -> dict:
    now = parse_timestamp("2026-12-20T09:00:00Z")
    events = [
        SecurityEvent(
            timestamp=now,
            source="audit",
            source_type="audit",
            event_type="login_failure",
            event_id=f"evt-{index}",
            user=payload,
            host=payload,
            message=payload,
            attributes={"note": payload, "nested": {"deep": payload}},
            severity="high",
        )
        for index, payload in enumerate(PAYLOADS)
    ]
    findings = [
        Finding(
            finding_id="FND-0001",
            rule_id="AUTH-001",
            rule_name=PAYLOADS[0],
            kind="threshold",
            severity="high",
            description=PAYLOADS[1],
            first_seen=now,
            last_seen=now,
            count=3,
            group={"user": PAYLOADS[2]},
            entities={"user": PAYLOADS[0], "src_ip": PAYLOADS[1]},
            evidence=[{"message": PAYLOADS[3]}],
            mitre=["T1110"],
            tags=["authentication"],
        )
    ]
    incidents = [
        Incident(
            incident_id="INC-0001",
            title=PAYLOADS[0],
            severity="high",
            status="open",
            created_at=now,
            updated_at=now,
            finding_ids=["FND-0001"],
            event_count=3,
            entities={"user": PAYLOADS[4], "host": ""},
            mitre=["T1110"],
            timeline=[
                {
                    "timestamp": "2026-12-20T09:00:00Z",
                    "rule_id": PAYLOADS[5],
                    "severity": "high",
                    "count": 1,
                    "summary": PAYLOADS[6],
                }
            ],
            recommended_actions=[PAYLOADS[7]],
        )
    ]
    return build_report(
        events=events,
        unique_events=events,
        findings=findings,
        incidents=incidents,
        dedupe_stats={
            "input_events": 3,
            "unique_events": 3,
            "duplicate_events": 0,
            "duplicate_ratio": 0.0,
        },
        normalize_stats={"records": 3, "normalized": 3},
        detection_stats={"rules_loaded": 1, "findings_by_rule": {"AUTH-001": 1}},
        redaction={"enabled": True, "mode": "mask", "counts": {}, "total": 0},
        rules={"loaded": 1},
        input_label=PAYLOADS[0],
        generated_at=now,
    )


class _StructureParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags = []
        self.headings = []
        self.ids = set()
        self.hrefs = []
        self.captions = 0
        self.col_scopes = 0
        self.row_scopes = 0
        self.tables = 0
        self._heading = None

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        self.tags.append(tag)
        if "id" in attributes:
            self.ids.add(attributes["id"])
        if tag == "a" and attributes.get("href", "").startswith("#"):
            self.hrefs.append(attributes["href"][1:])
        if tag == "caption":
            self.captions += 1
        if tag == "table":
            self.tables += 1
        if tag == "th":
            if attributes.get("scope") == "col":
                self.col_scopes += 1
            if attributes.get("scope") == "row":
                self.row_scopes += 1
        if tag in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            self._heading = int(tag[1])
            self.headings.append(self._heading)

    def handle_endtag(self, tag):
        if tag in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            self._heading = None


def _parse(html: str) -> _StructureParser:
    parser = _StructureParser()
    parser.feed(html)
    parser.close()
    return parser


def test_html_never_contains_executable_markup():
    import re

    html = render_html(_report_with_payloads())
    parser = _parse(html)
    assert "script" not in parser.tags
    assert "img" not in parser.tags
    assert "svg" not in parser.tags
    assert not re.search(r"<[^>]+\son[a-z]+\s*=", html)
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert html.count("<style>") == 1  # only the document stylesheet


def test_html_declares_offline_content_policy():
    html = render_html(_report_with_payloads())
    assert 'http-equiv="Content-Security-Policy"' in html
    assert "default-src 'none'" in html
    assert 'name="referrer" content="no-referrer"' in html
    assert "<html lang=\"en\">" in html
    assert "http://" not in html and "https://" not in html


def test_html_has_landmarks_skip_link_and_heading_outline():
    html = render_html(_report_with_payloads())
    parser = _parse(html)
    assert "header" in parser.tags and "main" in parser.tags and "footer" in parser.tags
    assert "nav" in parser.tags
    assert "Skip to report content" in html
    assert "main" in parser.ids
    assert parser.headings[0] == 1
    assert all(
        following <= previous + 1
        for previous, following in zip(parser.headings, parser.headings[1:])
    )


def test_html_table_accessibility():
    html = render_html(_report_with_payloads())
    parser = _parse(html)
    assert parser.tables > 0
    assert parser.captions >= parser.tables
    assert parser.col_scopes > 0
    assert parser.row_scopes > 0


def test_html_internal_links_resolve():
    html = render_html(_report_with_payloads())
    parser = _parse(html)
    assert parser.hrefs
    missing = [anchor for anchor in parser.hrefs if anchor not in parser.ids]
    assert not missing, missing


def test_html_has_focus_and_print_styles():
    html = render_html(_report_with_payloads())
    assert ":focus-visible" in html
    assert "@media print" in html
    assert "visually-hidden" in html


def test_empty_entity_values_are_not_rendered():
    html = render_html(_report_with_payloads())
    assert "host = " not in html


def test_markdown_neutralises_raw_html():
    markdown = render_markdown(_report_with_payloads())
    assert "<script" not in markdown
    assert "<img" not in markdown
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in markdown
    assert "a\\|b" in markdown


def test_markdown_escapes_image_and_link_syntax_in_user_values():
    report = _report_with_payloads()
    payload = "![x](https://example.invalid/p.png)"
    report["incidents"][0]["title"] = payload
    report["incidents"][0]["entities"]["user"] = payload
    report["findings"][0]["rule_name"] = payload
    markdown = render_markdown(report)
    heading = next(line for line in markdown.splitlines() if line.startswith("### INC-"))
    assert payload not in heading
    assert "!\\[x\\](https://example.invalid/p.png)" in heading
    assert "!\\[x\\](https://example.invalid/p.png)" in markdown
    # Code spans are safe even when the value contains Markdown syntax.
    assert "`![x](https://example.invalid/p.png)`" in markdown


def test_markdown_and_html_sections_are_consistent():
    report = _report_with_payloads()
    markdown = render_markdown(report)
    html = render_html(report)
    for heading in (
        "Executive summary",
        "Incidents",
        "Findings detail",
        "Activity timeline",
        "Data handling",
    ):
        assert heading in markdown, heading
    for section in ("summary", "incidents", "findings", "entities", "timeline", "data-handling"):
        assert 'id="{}"'.format(section) in html, section


def test_json_render_is_stable_and_valid():
    report = _report_with_payloads()
    text = render_json(report)
    assert json.loads(text)["schema_version"] == "1.0"
    assert text == render_json(report)
    assert "\x00" not in text


def test_surrogates_and_control_characters_never_break_output():
    report = _report_with_payloads()
    report["incidents"][0]["title"] = "bad\ud800title\x00"
    report["findings"][0]["rule_name"] = "nul\x00and\udfff"
    outputs = {
        "html": render_html(report),
        "markdown": render_markdown(report),
        "json": render_json(report),
    }
    for name, text in outputs.items():
        text.encode("utf-8")
        assert "\x00" not in text, name
        assert "\ud800" not in text and "\udfff" not in text, name
    assert "\ufffd" in outputs["html"]


def test_sanitize_text_is_idempotent():
    assert sanitize_text(sanitize_text("a\x00b\ud800c")) == "ab\ufffdc"


@pytest.mark.parametrize("severity", list(SEVERITY_COLORS))
def test_severity_badges_meet_wcag_aa_contrast(severity):
    def luminance(hex_color: str) -> float:
        channels = [int(hex_color[index:index + 2], 16) / 255.0 for index in (1, 3, 5)]

        def linear(value: float) -> float:
            return value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4

        red, green, blue = (linear(channel) for channel in channels)
        return 0.2126 * red + 0.7152 * green + 0.0722 * blue

    background = luminance(SEVERITY_COLORS[severity])
    white = luminance("#ffffff")
    ratio = (max(background, white) + 0.05) / (min(background, white) + 0.05)
    assert ratio >= 4.5, (severity, ratio)


def test_body_text_palette_meets_wcag_aa():
    def ratio(first: str, second: str) -> float:
        def luminance(hex_color: str) -> float:
            channels = [int(hex_color[index:index + 2], 16) / 255.0 for index in (1, 3, 5)]

            def linear(value: float) -> float:
                return value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4

            red, green, blue = (linear(channel) for channel in channels)
            return 0.2126 * red + 0.7152 * green + 0.0722 * blue

        high, low = sorted((luminance(first), luminance(second)), reverse=True)
        return (high + 0.05) / (low + 0.05)

    for foreground, background in (
        ("#0f172a", "#f1f5f9"),
        ("#475569", "#ffffff"),
        ("#475569", "#f1f5f9"),
        ("#475569", "#f8fafc"),
        ("#1e3a8a", "#eff6ff"),
        ("#cbd5e1", "#0f172a"),
    ):
        assert ratio(foreground, background) >= 4.5, (foreground, background)


def test_validate_report_rejects_missing_and_wrong_typed_keys():
    with pytest.raises(ReportError, match="missing key"):
        validate_report({"schema_version": "1.0"})
    with pytest.raises(ReportError, match="must be a JSON object"):
        validate_report([1, 2, 3])
    report = _report_with_payloads()
    report["findings"][0]["severity"] = "urgent"
    with pytest.raises(ReportError, match="not a known severity"):
        validate_report(report)


def test_rendering_rejects_foreign_json_without_traceback():
    with pytest.raises(ReportError):
        render_html({"foo": 1})
    with pytest.raises(ReportError):
        render_markdown({"foo": 1})
    with pytest.raises(ReportError):
        render_json({"foo": 1})


def test_report_generated_at_is_used_in_every_format():
    report = _report_with_payloads()
    stamp = datetime(2026, 12, 20, 9, 0).strftime("%Y-%m-%dT%H:%M:%SZ")
    for text in (render_html(report), render_markdown(report), render_json(report)):
        assert stamp in text
