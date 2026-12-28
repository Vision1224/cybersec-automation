"""Incident-summary reporting in JSON, Markdown and standalone HTML.

The HTML report is self-contained (inline CSS, no scripts, no external assets)
so it can be opened offline and shared without leaking data to third parties.
"""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

from cybersec_automation import __version__
from cybersec_automation.models import Finding, Incident, SecurityEvent
from cybersec_automation.util import format_timestamp, sanitize_text, utcnow

SCHEMA_VERSION = "1.0"
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
SEVERITY_COLORS = {
    "critical": "#7f1d1d",
    "high": "#b91c1c",
    "medium": "#b45309",
    "low": "#1d4ed8",
    "info": "#475569",
}


def _severity_counts(values: Iterable[str]) -> Dict[str, int]:
    counts = Counter(values)
    return {name: counts.get(name, 0) for name in SEVERITY_ORDER}


def _top(counter: Counter, limit: int = 5) -> List[Dict[str, Any]]:
    return [
        {"value": value, "count": count}
        for value, count in counter.most_common(limit)
        if value not in (None, "")
    ]


def _timeline(events: List[SecurityEvent]) -> List[Dict[str, Any]]:
    buckets: Dict[str, Dict[str, Any]] = {}
    for event in sorted(events, key=lambda item: item.timestamp):
        bucket = event.timestamp.replace(minute=0, second=0, microsecond=0)
        key = format_timestamp(bucket)
        entry = buckets.setdefault(
            key,
            {"bucket": key, "total": 0, "by_severity": {name: 0 for name in SEVERITY_ORDER}},
        )
        entry["total"] += 1
        entry["by_severity"][event.severity] = entry["by_severity"].get(event.severity, 0) + 1
    return [buckets[key] for key in sorted(buckets)]


def build_report(
    *,
    events: List[SecurityEvent],
    unique_events: List[SecurityEvent],
    findings: List[Finding],
    incidents: List[Incident],
    dedupe_stats: Dict[str, Any],
    normalize_stats: Dict[str, Any],
    detection_stats: Dict[str, Any],
    redaction: Dict[str, Any],
    rules: Dict[str, Any],
    input_label: str = "<memory>",
    generated_at: Optional[datetime] = None,
) -> Dict[str, Any]:
    generated_at = generated_at or utcnow()
    ordered_events = sorted(events, key=lambda item: item.timestamp)
    time_range = None
    if ordered_events:
        time_range = {
            "start": format_timestamp(ordered_events[0].timestamp),
            "end": format_timestamp(ordered_events[-1].timestamp),
            "duration_seconds": int(
                (ordered_events[-1].timestamp - ordered_events[0].timestamp).total_seconds()
            ),
        }

    rule_counter = Counter(finding.rule_id for finding in findings)
    rule_names = {finding.rule_id: finding.rule_name for finding in findings}
    user_counter = Counter(event.user for event in unique_events if event.user)
    src_counter = Counter(event.src_ip for event in unique_events if event.src_ip)
    source_counter = Counter(event.source_type for event in unique_events)
    technique_counter = Counter(
        technique for finding in findings for technique in finding.mitre
    )

    synthetic = all(event.synthetic for event in events) if events else True
    report: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": format_timestamp(generated_at),
        "tool": {
            "name": "cybersec-automation",
            "version": __version__,
            "mode": "offline-defensive",
        },
        "dataset": {
            "input": input_label,
            "synthetic": synthetic,
            "events_total": len(events),
            "events_unique": len(unique_events),
            "duplicates_suppressed": len(events) - len(unique_events),
            "non_synthetic_events": int(normalize_stats.get("non_synthetic", 0)),
            "time_range": time_range,
            "source_types": dict(source_counter),
            "event_types": dict(normalize_stats.get("by_event_type", {})),
        },
        "summary": {
            "findings_total": len(findings),
            "incidents_total": len(incidents),
            "findings_by_severity": _severity_counts(finding.severity for finding in findings),
            "events_by_severity": _severity_counts(event.severity for event in unique_events),
            "incidents_by_severity": _severity_counts(
                incident.severity for incident in incidents
            ),
            "top_rules": [
                {"rule_id": rule_id, "rule_name": rule_names.get(rule_id, rule_id), "count": count}
                for rule_id, count in rule_counter.most_common(5)
            ],
            "top_users": _top(user_counter),
            "top_source_ips": _top(src_counter),
            "top_source_types": _top(source_counter),
            "top_techniques": _top(technique_counter),
        },
        "incidents": [incident.to_dict() for incident in incidents],
        "findings": [finding.to_dict() for finding in findings],
        "timeline": _timeline(unique_events),
        "dedupe": dedupe_stats,
        "normalization": normalize_stats,
        "detection": detection_stats,
        "redaction": redaction,
        "rules": rules,
    }
    return report


class ReportError(ValueError):
    """Raised when report JSON does not match the documented contract."""


REQUIRED_KEYS = {
    "schema_version": str,
    "generated_at": str,
    "tool": dict,
    "dataset": dict,
    "summary": dict,
    "incidents": list,
    "findings": list,
    "timeline": list,
    "dedupe": dict,
    "redaction": dict,
}

REQUIRED_NESTED = {
    "tool": ("name", "version"),
    "dataset": ("input", "synthetic", "events_total", "events_unique", "duplicates_suppressed"),
    "summary": (
        "findings_total",
        "incidents_total",
        "findings_by_severity",
        "incidents_by_severity",
        "top_rules",
    ),
    "dedupe": ("input_events", "unique_events", "duplicate_events", "duplicate_ratio"),
    "redaction": ("mode", "total", "counts"),
}

REQUIRED_INCIDENT_KEYS = (
    "incident_id",
    "title",
    "severity",
    "created_at",
    "updated_at",
    "event_count",
)
REQUIRED_FINDING_KEYS = (
    "finding_id",
    "severity",
    "rule_id",
    "rule_name",
    "kind",
    "count",
    "first_seen",
)


def validate_report(report: Any) -> Dict[str, Any]:
    """Check the minimum shape every renderer relies on.

    Hand-edited or foreign JSON must fail with a precise message instead of a
    ``KeyError`` traceback deep inside a renderer.
    """

    if not isinstance(report, dict):
        raise ReportError(
            "report input must be a JSON object produced by 'cybersec run'"
        )
    problems: List[str] = []
    for key, expected in REQUIRED_KEYS.items():
        if key not in report:
            problems.append(f"missing key {key!r}")
        elif not isinstance(report[key], expected):
            problems.append(
                "key {!r} must be a JSON {}".format(key, "array" if expected is list else "object")
            )
    for key, nested in REQUIRED_NESTED.items():
        section = report.get(key)
        if not isinstance(section, dict):
            continue
        for child in nested:
            if child not in section:
                problems.append(f"missing key {key}.{child}")
    for index, incident in enumerate(report.get("incidents") or []):
        if not isinstance(incident, dict):
            problems.append(f"incidents[{index}] must be a JSON object")
            continue
        for child in REQUIRED_INCIDENT_KEYS:
            if child not in incident:
                problems.append(f"missing key incidents[{index}].{child}")
        severity = incident.get("severity")
        if isinstance(severity, str) and severity not in SEVERITY_ORDER:
            problems.append(f"incidents[{index}].severity {severity!r} is not a known severity")
    for index, finding in enumerate(report.get("findings") or []):
        if not isinstance(finding, dict):
            problems.append(f"findings[{index}] must be a JSON object")
            continue
        for child in REQUIRED_FINDING_KEYS:
            if child not in finding:
                problems.append(f"missing key findings[{index}].{child}")
        severity = finding.get("severity")
        if isinstance(severity, str) and severity not in SEVERITY_ORDER:
            problems.append(f"findings[{index}].severity {severity!r} is not a known severity")
    if problems:
        detail = "; ".join(problems[:5])
        if len(problems) > 5:
            detail += f"; and {len(problems) - 5} more"
        raise ReportError(
            "report JSON is not a valid cybersec report ({}). "
            "Re-run 'cybersec run' to produce one.".format(detail)
        )
    return report


class _Safe(str):
    """Inline Markdown that has already been escaped exactly once."""


def _clean(value: Any) -> str:
    if value is None:
        return ""
    return sanitize_text(str(value))


def _text(value: Any) -> str:
    """Inline Markdown text: no raw HTML, no line breaks, no table breakage."""

    if isinstance(value, _Safe):
        return value
    text = _clean(value).replace("\r", " ").replace("\n", " ")
    text = text.replace("\\", "\\\\")
    for char, entity in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ("|", "\\|")):
        text = text.replace(char, entity)
    for char in ("`", "*", "[", "]", "!", "~"):
        text = text.replace(char, "\\" + char)
    return _Safe(text)


def _concat(*parts: Any) -> str:
    return _Safe("".join(str(_text(part)) for part in parts))


def _join(separator: str, parts: Any) -> str:
    return _Safe(separator.join(str(_text(part)) for part in parts))


def _percent(value: Any) -> str:
    try:
        return "{:.1f}%".format(float(value) * 100.0)
    except (TypeError, ValueError):
        return _clean(value)


def _code(value: Any) -> str:
    """Markdown code span, falling back to escaped text for HTML-significant values."""

    if isinstance(value, _Safe):
        return value
    text = " ".join(_clean(value).replace("`", "'").split())
    if any(char in text for char in "<>&"):
        return _text(text)
    # A literal pipe would split a Markdown table cell even inside a code span.
    return _Safe("`{}`".format(text.replace("|", "\\|")))


def _cell(value: Any) -> str:
    return str(_text(value))


def _md_table(headers: List[str], rows: List[List[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(_cell(item) for item in row) + " |")
    return "\n".join(lines)


def render_markdown(report: Dict[str, Any]) -> str:
    validate_report(report)
    dataset = report["dataset"]
    summary = report["summary"]
    lines: List[str] = []
    lines.append("# Security Incident Summary")
    lines.append("")
    lines.append(f"- **Generated:** {_text(report['generated_at'])}")
    lines.append(
        f"- **Tool:** {_text(report['tool']['name'])} {_text(report['tool']['version'])} "
        f"({_text(report['tool'].get('mode', 'offline-defensive'))})"
    )
    lines.append(f"- **Input:** {_code(dataset['input'])}")
    lines.append(
        f"- **Dataset:** {'synthetic' if dataset['synthetic'] else 'mixed/non-synthetic'}"
    )
    if dataset.get("time_range"):
        lines.append(
            "- **Time range:** {} to {}".format(
                _text(dataset["time_range"].get("start")),
                _text(dataset["time_range"].get("end")),
            )
        )
    lines.append("")
    lines.append(
        "> This report was generated offline from synthetic security events. "
        "No external systems were contacted."
    )
    lines.append("")

    lines.append("## Executive summary")
    lines.append("")
    severity_rows = [
        [name.capitalize(), summary["findings_by_severity"].get(name, 0)]
        for name in SEVERITY_ORDER
    ]
    lines.append(
        _md_table(
            ["Metric", "Value"],
            [
                ["Events ingested", dataset["events_total"]],
                ["Unique events analysed", dataset["events_unique"]],
                ["Duplicates suppressed", dataset["duplicates_suppressed"]],
                ["Findings", summary["findings_total"]],
                ["Incidents", summary["incidents_total"]],
                ["Redactions applied", report["redaction"].get("total", 0)],
            ],
        )
    )
    lines.append("")
    lines.append("### Findings by severity")
    lines.append("")
    lines.append(_md_table(["Severity", "Findings"], severity_rows))
    lines.append("")

    if summary.get("top_rules"):
        lines.append("### Top detection rules")
        lines.append("")
        lines.append(
            _md_table(
                ["Rule", "Name", "Findings"],
                [
                    [_code(item.get("rule_id")), _text(item.get("rule_name")), item.get("count")]
                    for item in summary["top_rules"]
                ],
            )
        )
        lines.append("")

    top_users = summary.get("top_users") or []
    top_ips = summary.get("top_source_ips") or []
    top_techniques = summary.get("top_techniques") or []
    if top_users or top_ips or top_techniques:
        lines.append("### Top entities and techniques")
        lines.append("")
        if top_users:
            lines.append(
                _md_table(
                    ["Account", "Events"],
                    [[_code(item.get("value")), item.get("count")] for item in top_users],
                )
            )
            lines.append("")
        if top_ips:
            lines.append(
                _md_table(
                    ["Source address", "Events"],
                    [[_code(item.get("value")), item.get("count")] for item in top_ips],
                )
            )
            lines.append("")
        if top_techniques:
            lines.append(
                _md_table(
                    ["MITRE ATT&CK technique", "Findings"],
                    [
                        [_code(item.get("value")), item.get("count")]
                        for item in top_techniques
                    ],
                )
            )
            lines.append("")

    lines.append("## Incidents")
    lines.append("")
    if not report["incidents"]:
        lines.append("No incidents were correlated from the findings in this dataset.")
        lines.append("")
    for incident in report["incidents"]:
        lines.append(
            "### {} - {} ({})".format(
                _text(incident.get("incident_id")),
                _text(incident.get("title")),
                _text(incident.get("severity")).upper(),
            )
        )
        lines.append("")
        lines.append(
            "- **Window:** {} to {}".format(
                _text(incident.get("created_at")), _text(incident.get("updated_at"))
            )
        )
        lines.append(f"- **Events:** {_text(incident.get('event_count'))}")
        entities = _join(
            ", ",
            [
                _concat(_code(key), "=", _code(value))
                for key, value in (incident.get("entities") or {}).items()
                if value not in (None, "")
            ],
        )
        if entities:
            lines.append(f"- **Entities:** {entities}")
        if incident.get("mitre"):
            lines.append(
                "- **MITRE ATT&CK:** " + ", ".join(_text(item) for item in incident["mitre"])
            )
        lines.append("")
        if incident.get("timeline"):
            lines.append(
                _md_table(
                    ["Time", "Rule", "Severity", "Events", "Summary"],
                    [
                        [
                            _text(entry.get("timestamp")),
                            _code(entry.get("rule_id")),
                            _text(entry.get("severity")),
                            _text(entry.get("count")),
                            _text(entry.get("summary")),
                        ]
                        for entry in incident["timeline"]
                    ],
                )
            )
            lines.append("")
        if incident.get("recommended_actions"):
            lines.append("**Recommended defensive actions**")
            lines.append("")
            for action in incident["recommended_actions"]:
                lines.append(f"- {_text(action)}")
            lines.append("")

    lines.append("## Detection coverage")
    lines.append("")
    detection = report.get("detection") or {}
    lines.append(
        _md_table(
            ["Metric", "Value"],
            [
                ["Rules loaded", detection.get("rules_loaded", 0)],
                ["Rules evaluated", detection.get("rules_evaluated", 0)],
                ["Rules with findings", detection.get("rules_with_findings", 0)],
                ["Events analysed", detection.get("events_analyzed", 0)],
            ],
        )
    )
    lines.append("")
    if detection.get("findings_by_rule"):
        lines.append(
            _md_table(
                ["Rule", "Findings"],
                [
                    [_code(key), value]
                    for key, value in sorted(detection["findings_by_rule"].items())
                ],
            )
        )
        lines.append("")

    lines.append("## Activity timeline")
    lines.append("")
    if report.get("timeline"):
        lines.append(
            _md_table(
                ["Hour (UTC)", "Events", "Critical", "High", "Medium", "Low", "Info"],
                [
                    [
                        _text(bucket.get("bucket")),
                        bucket.get("total", 0),
                        (bucket.get("by_severity") or {}).get("critical", 0),
                        (bucket.get("by_severity") or {}).get("high", 0),
                        (bucket.get("by_severity") or {}).get("medium", 0),
                        (bucket.get("by_severity") or {}).get("low", 0),
                        (bucket.get("by_severity") or {}).get("info", 0),
                    ]
                    for bucket in report["timeline"]
                ],
            )
        )
    else:
        lines.append("No timestamped events were analysed.")
    lines.append("")

    lines.append("## Duplicate suppression")
    lines.append("")
    dedupe = report["dedupe"]
    lines.append(
        _md_table(
            ["Metric", "Value"],
            [
                ["Mode", _text(dedupe.get("mode", "window"))],
                ["Window (seconds)", dedupe.get("window_seconds", 0)],
                ["Input events", dedupe.get("input_events", 0)],
                ["Unique events", dedupe.get("unique_events", 0)],
                ["Duplicates", dedupe.get("duplicate_events", 0)],
                ["Duplicate ratio", _percent(dedupe.get("duplicate_ratio", 0))],
            ],
        )
    )
    lines.append("")
    if dedupe.get("groups"):
        lines.append("Largest duplicate clusters:")
        lines.append("")
        lines.append(
            _md_table(
                ["Fingerprint", "Events", "First seen", "Last seen", "Key"],
                [
                    [
                        _code(group.get("fingerprint")),
                        group.get("count"),
                        _text(group.get("first_seen")),
                        _text(group.get("last_seen")),
                        _join(
                            ", ",
                            [
                                _concat(_code(key), "=", _code(value))
                                for key, value in (group.get("key") or {}).items()
                                if value
                            ],
                        ),
                    ]
                    for group in dedupe["groups"][:5]
                ],
            )
        )
        lines.append("")

    lines.append("## Data handling")
    lines.append("")
    redaction = report["redaction"]
    lines.append(
        _md_table(
            ["Setting", "Value"],
            [
                ["Redaction enabled", redaction.get("enabled", False)],
                ["Redaction mode", _text(redaction.get("mode", "mask"))],
                ["Redactions applied", redaction.get("total", 0)],
                [
                    "Redacted types",
                    _join(
                        ", ",
                        [
                            _concat(_text(key), " (", _text(value), ")")
                            for key, value in sorted((redaction.get("counts") or {}).items())
                        ],
                    )
                    or "none",
                ],
            ],
        )
    )
    lines.append("")
    lines.append(
        "Sensitive values are replaced before the report is written. "
        "Detection fields (timestamps, users, addresses, process names) are preserved "
        "so findings remain actionable."
    )
    lines.append("")

    lines.append("## Findings detail")
    lines.append("")
    if not report["findings"]:
        lines.append("No findings matched the configured detection rules.")
        lines.append("")
    else:
        lines.append(
            _md_table(
                ["ID", "Severity", "Rule", "Kind", "Events", "First seen", "Entities"],
                [
                    [
                        _code(finding.get("finding_id")),
                        _text(finding.get("severity")),
                        _join(
                            " ",
                            [_code(finding.get("rule_id")), _text(finding.get("rule_name"))],
                        ),
                        _text(finding.get("kind")),
                        finding.get("count"),
                        _text(finding.get("first_seen")),
                        _join(
                            ", ",
                            [
                                _concat(_code(key), "=", _code(value))
                                for key, value in (finding.get("group") or {}).items()
                                if value
                            ],
                        )
                        or "-",
                    ]
                    for finding in report["findings"]
                ],
            )
        )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _h(value: Any) -> str:
    return html.escape(_clean(value), quote=True)


def _badge(severity: Any) -> str:
    name = _clean(severity).lower()
    color = SEVERITY_COLORS.get(name, "#475569")
    return (
        '<span class="badge" style="background:{color}">{label}</span>'.format(
            color=color, label=_h(name.upper())
        )
    )


def _html_table(
    caption: str,
    headers: List[str],
    rows: List[str],
    *,
    empty: str = "No rows.",
) -> str:
    head = "".join('<th scope="col">{}</th>'.format(_h(header)) for header in headers)
    body = "".join(rows) or '<tr><td colspan="{}">{}</td></tr>'.format(
        len(headers), _h(empty)
    )
    return (
        '<table>\n<caption class="visually-hidden">{caption}</caption>\n'
        "<thead><tr>{head}</tr></thead>\n<tbody>{body}</tbody>\n</table>"
    ).format(caption=_h(caption), head=head, body=body)


def _entity_rows(items: List[Dict[str, Any]]) -> List[str]:
    return [
        "<tr><th scope=\"row\"><code>{}</code></th><td>{}</td></tr>".format(
            _h(item.get("value")), _h(item.get("count"))
        )
        for item in items
    ]


def render_html(report: Dict[str, Any]) -> str:
    validate_report(report)
    dataset = report["dataset"]
    summary = report["summary"]
    redaction = report["redaction"]
    cards = [
        ("Events", dataset["events_total"]),
        ("Unique", dataset["events_unique"]),
        ("Findings", summary["findings_total"]),
        ("Incidents", summary["incidents_total"]),
        ("Critical", summary["findings_by_severity"].get("critical", 0)),
        ("High", summary["findings_by_severity"].get("high", 0)),
    ]
    cards_html = "".join(
        '<div class="card"><div class="card-value">{}</div>'
        '<div class="card-label">{}</div></div>'.format(_h(value), _h(label))
        for label, value in cards
    )

    severity_rows = [
        "<tr><th scope=\"row\">{}</th><td>{}</td><td>{}</td></tr>".format(
            _badge(name),
            _h(summary["findings_by_severity"].get(name, 0)),
            _h(summary["incidents_by_severity"].get(name, 0)),
        )
        for name in SEVERITY_ORDER
    ]

    incidents_html: List[str] = []
    for incident in report["incidents"]:
        timeline_rows = [
            '<tr><td class="time">{}</td><td><code>{}</code></td><td>{}</td><td>{}</td>'
            "<td>{}</td></tr>".format(
                _h(entry.get("timestamp")),
                _h(entry.get("rule_id")),
                _badge(entry.get("severity")),
                _h(entry.get("count")),
                _h(entry.get("summary")),
            )
            for entry in incident.get("timeline") or []
        ]
        actions = "".join(
            "<li>{}</li>".format(_h(item)) for item in incident.get("recommended_actions") or []
        )
        entities = ", ".join(
            "{} = <code>{}</code>".format(_h(key), _h(value))
            for key, value in (incident.get("entities") or {}).items()
            if value not in (None, "")
        )
        mitre = ", ".join(_h(item) for item in incident.get("mitre") or [])
        meta = [
            "{} &rarr; {}".format(_h(incident.get("created_at")), _h(incident.get("updated_at"))),
            "{} events".format(_h(incident.get("event_count"))),
        ]
        if entities:
            meta.append(entities)
        if mitre:
            meta.append("MITRE ATT&amp;CK: " + mitre)
        timeline_table = _html_table(
            "Timeline for incident {}".format(_clean(incident.get("incident_id"))),
            ["Time", "Rule", "Severity", "Events", "Summary"],
            timeline_rows,
            empty="No timeline entries.",
        )
        incidents_html.append(
            """
            <details class="incident" open>
              <summary>{badge} <span class="incident-id">{incident_id}</span>
                <strong>{title}</strong></summary>
              <p class="meta">{meta}</p>
              {timeline_table}
              <h3>Recommended defensive actions</h3>
              <ul>{actions}</ul>
            </details>""".format(
                badge=_badge(incident.get("severity")),
                incident_id=_h(incident.get("incident_id")),
                title=_h(incident.get("title")),
                meta=" &middot; ".join(meta),
                timeline_table=timeline_table,
                actions=actions or "<li>Follow the organisation's incident-response process.</li>",
            )
        )
    if not incidents_html:
        incidents_html.append("<p>No incidents were correlated from this dataset.</p>")

    finding_rows = [
        "<tr><th scope=\"row\"><code>{}</code></th><td>{}</td><td><code>{}</code> {}</td>"
        "<td>{}</td><td>{}</td><td>{}</td></tr>".format(
            _h(finding.get("finding_id")),
            _badge(finding.get("severity")),
            _h(finding.get("rule_id")),
            _h(finding.get("rule_name")),
            _h(finding.get("kind")),
            _h(finding.get("count")),
            _h(finding.get("first_seen")),
        )
        for finding in report["findings"]
    ]

    top_rules = [
        "<tr><th scope=\"row\"><code>{}</code></th><td>{}</td><td>{}</td></tr>".format(
            _h(item.get("rule_id")), _h(item.get("rule_name")), _h(item.get("count"))
        )
        for item in summary.get("top_rules") or []
    ]

    top_users = summary.get("top_users") or []
    top_ips = summary.get("top_source_ips") or []
    top_techniques = summary.get("top_techniques") or []
    timeline = report.get("timeline") or []
    timeline_rows = [
        "<tr><th scope=\"row\">{}</th><td>{}</td><td>{}</td><td>{}</td><td>{}</td>"
        "<td>{}</td><td>{}</td></tr>".format(
            _h(bucket.get("bucket")),
            _h(bucket.get("total", 0)),
            _h((bucket.get("by_severity") or {}).get("critical", 0)),
            _h((bucket.get("by_severity") or {}).get("high", 0)),
            _h((bucket.get("by_severity") or {}).get("medium", 0)),
            _h((bucket.get("by_severity") or {}).get("low", 0)),
            _h((bucket.get("by_severity") or {}).get("info", 0)),
        )
        for bucket in timeline
    ]

    redaction_counts = ", ".join(
        "{} ({})".format(_h(key), _h(value))
        for key, value in sorted((redaction.get("counts") or {}).items())
    ) or "none"

    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light">
<meta name="description" content="Offline defensive security incident summary generated from synthetic events.">
<title>Security Incident Summary - {generated_at}</title>
<style>
:root {{ color-scheme: light; }}
* {{ box-sizing: border-box; }}
body {{ font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  margin: 0; background: #f1f5f9; color: #0f172a; line-height: 1.5; }}
.skip-link {{ position: absolute; left: 12px; top: -60px; z-index: 10; background: #ffffff;
  color: #0f172a; padding: 8px 14px; border-radius: 6px; border: 2px solid #0f172a;
  font-weight: 600; }}
.skip-link:focus {{ top: 12px; }}
header {{ background: #0f172a; color: #f8fafc; padding: 28px 32px; }}
header h1 {{ margin: 0 0 6px; font-size: 26px; }}
header p {{ margin: 0; color: #cbd5e1; font-size: 14px; }}
nav {{ max-width: 1100px; margin: 0 auto; padding: 14px 20px 0; }}
nav ul {{ list-style: none; display: flex; flex-wrap: wrap; gap: 8px; margin: 0; padding: 0;
  font-size: 13px; }}
nav a {{ color: #1e3a8a; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 999px;
  padding: 3px 10px; text-decoration: none; }}
nav a:hover {{ border-color: #1d4ed8; text-decoration: underline; }}
a:focus-visible, summary:focus-visible, nav a:focus-visible {{
  outline: 3px solid #1d4ed8; outline-offset: 2px; }}
main {{ max-width: 1100px; margin: 0 auto; padding: 20px 20px 60px; }}
section {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px;
  padding: 20px 24px; margin-bottom: 20px; scroll-margin-top: 12px; }}
h2 {{ font-size: 18px; margin: 0 0 14px; }}
h3 {{ font-size: 15px; margin: 18px 0 8px; }}
.cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; }}
.card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 14px; }}
.card-value {{ font-size: 24px; font-weight: 700; }}
.card-label {{ font-size: 12px; text-transform: uppercase; letter-spacing: .04em;
  color: #475569; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin: 8px 0; }}
th, td {{ text-align: left; padding: 7px 9px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
thead th {{ background: #f8fafc; font-size: 12px; text-transform: uppercase;
  letter-spacing: .03em; color: #475569; }}
tbody th[scope="row"] {{ background: transparent; font-size: 13px; font-weight: 600;
  text-transform: none; letter-spacing: 0; color: inherit; }}
.badge {{ display: inline-block; color: #ffffff; border-radius: 999px; padding: 1px 9px;
  font-size: 11px; font-weight: 700; letter-spacing: .04em; }}
.incident {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 16px; margin-bottom: 14px; }}
.incident summary {{ cursor: pointer; font-size: 14px; }}
.incident-id {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
.meta {{ color: #475569; font-size: 12px; margin: 8px 0; }}
.time {{ white-space: nowrap; }}
.panels {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 18px; }}
code {{ background: #f1f5f9; padding: 1px 5px; border-radius: 4px; font-size: 12px; }}
.notice {{ background: #eff6ff; border: 1px solid #bfdbfe; color: #1e3a8a;
  padding: 10px 14px; border-radius: 8px; font-size: 13px; margin-bottom: 20px; }}
footer {{ text-align: center; color: #475569; font-size: 12px; padding: 20px; }}
.visually-hidden {{ position: absolute !important; width: 1px; height: 1px; margin: -1px;
  padding: 0; overflow: hidden; clip: rect(0 0 0 0); clip-path: inset(50%);
  white-space: nowrap; border: 0; }}
@media print {{
  body {{ background: #ffffff; }}
  nav, .skip-link {{ display: none; }}
  header {{ background: #ffffff; color: #0f172a; border-bottom: 2px solid #0f172a;
    padding: 12px 0; }}
  header p {{ color: #334155; }}
  main {{ max-width: none; padding: 0; }}
  section {{ border: 1px solid #94a3b8; break-inside: avoid; page-break-inside: avoid; }}
  .incident {{ break-inside: avoid; }}
}}
@media (prefers-reduced-motion: reduce) {{
  * {{ scroll-behavior: auto !important; transition: none !important; }}
}}
</style>
</head>
<body>
<a class="skip-link" href="#main">Skip to report content</a>
<header>
  <h1>Security Incident Summary</h1>
  <p>Generated {generated_at} by {tool_name} {tool_version} &middot; offline defensive analysis</p>
</header>
<nav aria-label="Report sections">
  <ul>
    <li><a href="#summary">Summary</a></li>
    <li><a href="#incidents">Incidents ({incident_total})</a></li>
    <li><a href="#findings">Findings ({finding_total})</a></li>
    <li><a href="#entities">Entities</a></li>
    <li><a href="#timeline">Timeline</a></li>
    <li><a href="#data-handling">Data handling</a></li>
  </ul>
</nav>
<main id="main">
  <div class="notice" role="note">
    This report was produced offline from synthetic security events.
    No external systems were contacted, no credentials were used and the page loads
    no external resources. Input: <code>{input_label}</code>.
  </div>

  <section id="summary" aria-labelledby="summary-heading">
    <h2 id="summary-heading">Executive summary</h2>
    <div class="cards">{cards_html}</div>
    <h3>Findings and incidents by severity</h3>
    {severity_table}
    <h3>Top detection rules</h3>
    {top_rules_table}
  </section>

  <section id="incidents" aria-labelledby="incidents-heading">
    <h2 id="incidents-heading">Incidents ({incident_total})</h2>
    {incidents_html}
  </section>

  <section id="findings" aria-labelledby="findings-heading">
    <h2 id="findings-heading">Findings ({finding_total})</h2>
    {findings_table}
  </section>

  <section id="entities" aria-labelledby="entities-heading">
    <h2 id="entities-heading">Top entities and techniques</h2>
    <div class="panels">
      <div>
        <h3>Top accounts</h3>
        {users_table}
      </div>
      <div>
        <h3>Top source addresses</h3>
        {ips_table}
      </div>
      <div>
        <h3>MITRE ATT&amp;CK techniques</h3>
        {techniques_table}
      </div>
    </div>
  </section>

  <section id="timeline" aria-labelledby="timeline-heading">
    <h2 id="timeline-heading">Activity timeline</h2>
    {timeline_table}
  </section>

  <section id="data-handling" aria-labelledby="data-handling-heading">
    <h2 id="data-handling-heading">Data handling</h2>
    {dedupe_table}
    <h3>Detection coverage</h3>
    {detection_table}
    <h3>Redaction</h3>
    <p>Redaction mode: <strong>{redaction_mode}</strong> &middot;
       Redactions applied: <strong>{redaction_total}</strong></p>
    <p>Redacted types: {redaction_counts}</p>
    <p>Sensitive values are replaced before this report is written. Detection fields
       (timestamps, users, addresses, process names) are preserved so findings remain
       actionable. Addressed entities are pseudonymized consistently, not removed.</p>
  </section>
</main>
<footer>cybersec-automation &middot; offline defensive security toolkit &middot; synthetic data only</footer>
</body>
</html>
""".format(
        generated_at=_h(report["generated_at"]),
        tool_name=_h(report["tool"]["name"]),
        tool_version=_h(report["tool"]["version"]),
        incident_total=_h(summary["incidents_total"]),
        finding_total=_h(summary["findings_total"]),
        input_label=_h(dataset["input"]),
        cards_html=cards_html,
        severity_table=_html_table(
            "Findings and incidents by severity",
            ["Severity", "Findings", "Incidents"],
            severity_rows,
            empty="No severity data.",
        ),
        top_rules_table=_html_table(
            "Detection rules with the most findings",
            ["Rule", "Name", "Findings"],
            top_rules,
            empty="No rule produced findings.",
        ),
        incidents_html="".join(incidents_html),
        findings_table=_html_table(
            "Findings with severity, rule, kind, event count and first-seen time",
            ["ID", "Severity", "Rule", "Kind", "Events", "First seen"],
            finding_rows,
            empty="No findings.",
        ),
        users_table=_html_table(
            "Accounts with the most events",
            ["Account", "Events"],
            _entity_rows(top_users),
            empty="No accounts observed.",
        ),
        ips_table=_html_table(
            "Source addresses with the most events",
            ["Source address", "Events"],
            _entity_rows(top_ips),
            empty="No source addresses observed.",
        ),
        techniques_table=_html_table(
            "MITRE ATT&CK techniques with the most findings",
            ["Technique", "Findings"],
            _entity_rows(top_techniques),
            empty="No techniques observed.",
        ),
        timeline_table=_html_table(
            "Events per hour by severity",
            ["Hour (UTC)", "Events", "Critical", "High", "Medium", "Low", "Info"],
            timeline_rows,
            empty="No timestamped events were analysed.",
        ),
        dedupe_table=_html_table(
            "Duplicate suppression statistics",
            ["Metric", "Value"],
            [
                "<tr><th scope=\"row\">Input events</th><td>{}</td></tr>".format(
                    _h(report["dedupe"].get("input_events", 0))
                ),
                "<tr><th scope=\"row\">Unique events</th><td>{}</td></tr>".format(
                    _h(report["dedupe"].get("unique_events", 0))
                ),
                "<tr><th scope=\"row\">Duplicates suppressed</th><td>{}</td></tr>".format(
                    _h(report["dedupe"].get("duplicate_events", 0))
                ),
                "<tr><th scope=\"row\">Duplicate ratio</th><td>{}</td></tr>".format(
                    _h(_percent(report["dedupe"].get("duplicate_ratio", 0)))
                ),
            ],
        ),
        detection_table=_html_table(
            "Detection coverage statistics",
            ["Metric", "Value"],
            [
                "<tr><th scope=\"row\">{}</th><td>{}</td></tr>".format(
                    _h(label), _h((report.get("detection") or {}).get(key, 0))
                )
                for key, label in (
                    ("rules_loaded", "Rules loaded"),
                    ("rules_evaluated", "Rules evaluated"),
                    ("rules_with_findings", "Rules with findings"),
                    ("events_analyzed", "Events analysed"),
                )
            ],
        ),
        redaction_mode=_h(redaction.get("mode")),
        redaction_total=_h(redaction.get("total", 0)),
        redaction_counts=redaction_counts,
    )


def render_json(report: Dict[str, Any]) -> str:
    validate_report(report)
    return sanitize_text(
        json.dumps(report, indent=2, ensure_ascii=False, default=str)
    ) + "\n"


def render(report: Dict[str, Any], fmt: str) -> str:
    fmt = fmt.lower()
    if fmt == "json":
        return render_json(report)
    if fmt == "markdown" or fmt == "md":
        return render_markdown(report)
    if fmt == "html":
        return render_html(report)
    raise ValueError(f"unsupported report format {fmt!r}; choose json, markdown or html")
