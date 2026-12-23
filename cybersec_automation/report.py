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
from cybersec_automation.util import format_timestamp, utcnow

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


def _cell(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).replace("|", "\\|").replace("\n", " ")
    return text


def _md_table(headers: List[str], rows: List[List[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(_cell(item) for item in row) + " |")
    return "\n".join(lines)


def render_markdown(report: Dict[str, Any]) -> str:
    dataset = report["dataset"]
    summary = report["summary"]
    lines: List[str] = []
    lines.append("# Security Incident Summary")
    lines.append("")
    lines.append(f"- **Generated:** {report['generated_at']}")
    lines.append(
        f"- **Tool:** {report['tool']['name']} {report['tool']['version']} "
        f"({report['tool']['mode']})"
    )
    lines.append(f"- **Input:** `{dataset['input']}`")
    lines.append(
        f"- **Dataset:** {'synthetic' if dataset['synthetic'] else 'mixed/non-synthetic'}"
    )
    if dataset.get("time_range"):
        lines.append(
            f"- **Time range:** {dataset['time_range']['start']} to {dataset['time_range']['end']}"
        )
    lines.append("")
    lines.append(
        "> This report was generated offline from synthetic security events. "
        "No external systems were contacted."
    )
    lines.append("")

    lines.append("## Executive summary")
    lines.append("")
    severity_rows = [[name.capitalize(), summary["findings_by_severity"].get(name, 0)] for name in SEVERITY_ORDER]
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

    if summary["top_rules"]:
        lines.append("### Top detection rules")
        lines.append("")
        lines.append(
            _md_table(
                ["Rule", "Name", "Findings"],
                [
                    [item["rule_id"], item["rule_name"], item["count"]]
                    for item in summary["top_rules"]
                ],
            )
        )
        lines.append("")

    top_users = summary.get("top_users") or []
    top_ips = summary.get("top_source_ips") or []
    if top_users or top_ips:
        lines.append("### Top entities")
        lines.append("")
        if top_users:
            lines.append(
                "Accounts: "
                + ", ".join(f"`{item['value']}` ({item['count']})" for item in top_users)
            )
        if top_ips:
            lines.append(
                "Source addresses: "
                + ", ".join(f"`{item['value']}` ({item['count']})" for item in top_ips)
            )
        lines.append("")

    lines.append("## Incidents")
    lines.append("")
    if not report["incidents"]:
        lines.append("No incidents were correlated from the findings in this dataset.")
        lines.append("")
    for incident in report["incidents"]:
        lines.append(
            f"### {incident['incident_id']} - {incident['title']} "
            f"({incident['severity'].upper()})"
        )
        lines.append("")
        lines.append(
            f"- **Window:** {incident['created_at']} to {incident['updated_at']}"
        )
        lines.append(f"- **Events:** {incident['event_count']}")
        entities = ", ".join(
            f"{key}=`{value}`" for key, value in incident.get("entities", {}).items()
        )
        if entities:
            lines.append(f"- **Entities:** {entities}")
        if incident.get("mitre"):
            lines.append(f"- **MITRE ATT&CK:** {', '.join(incident['mitre'])}")
        lines.append("")
        if incident.get("timeline"):
            lines.append(
                _md_table(
                    ["Time", "Rule", "Severity", "Events", "Summary"],
                    [
                        [
                            entry["timestamp"],
                            entry["rule_id"],
                            entry["severity"],
                            entry["count"],
                            entry["summary"],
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
                lines.append(f"- {action}")
            lines.append("")

    lines.append("## Detection coverage")
    lines.append("")
    detection = report["detection"]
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
                [[key, value] for key, value in sorted(detection["findings_by_rule"].items())],
            )
        )
        lines.append("")

    lines.append("## Duplicate suppression")
    lines.append("")
    dedupe = report["dedupe"]
    lines.append(
        _md_table(
            ["Metric", "Value"],
            [
                ["Mode", dedupe.get("mode", "window")],
                ["Window (seconds)", dedupe.get("window_seconds", 0)],
                ["Input events", dedupe.get("input_events", 0)],
                ["Unique events", dedupe.get("unique_events", 0)],
                ["Duplicates", dedupe.get("duplicate_events", 0)],
                ["Duplicate ratio", dedupe.get("duplicate_ratio", 0)],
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
                        group["fingerprint"],
                        group["count"],
                        group["first_seen"],
                        group["last_seen"],
                        ", ".join(f"{key}={value}" for key, value in group["key"].items() if value),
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
                ["Redaction mode", redaction.get("mode", "mask")],
                ["Redactions applied", redaction.get("total", 0)],
                [
                    "Redacted types",
                    ", ".join(
                        f"{key} ({value})"
                        for key, value in sorted((redaction.get("counts") or {}).items())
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
                        finding["finding_id"],
                        finding["severity"],
                        f"{finding['rule_id']} {finding['rule_name']}",
                        finding["kind"],
                        finding["count"],
                        finding["first_seen"],
                        ", ".join(
                            f"{key}={value}"
                            for key, value in finding.get("group", {}).items()
                            if value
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
    return html.escape("" if value is None else str(value))


def _badge(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, "#475569")
    return (
        f'<span class="badge" style="background:{color}">{_h(severity.upper())}</span>'
    )


def render_html(report: Dict[str, Any]) -> str:
    dataset = report["dataset"]
    summary = report["summary"]
    cards = [
        ("Events", dataset["events_total"]),
        ("Unique", dataset["events_unique"]),
        ("Findings", summary["findings_total"]),
        ("Incidents", summary["incidents_total"]),
        ("Critical", summary["findings_by_severity"].get("critical", 0)),
        ("High", summary["findings_by_severity"].get("high", 0)),
    ]
    cards_html = "".join(
        f'<div class="card"><div class="card-value">{_h(value)}</div>'
        f'<div class="card-label">{_h(label)}</div></div>'
        for label, value in cards
    )

    severity_rows = "".join(
        f"<tr><td>{_badge(name)}</td><td>{summary['findings_by_severity'].get(name, 0)}</td>"
        f"<td>{summary['incidents_by_severity'].get(name, 0)}</td></tr>"
        for name in SEVERITY_ORDER
    )

    incidents_html: List[str] = []
    for incident in report["incidents"]:
        timeline_rows = "".join(
            f"<tr><td>{_h(entry['timestamp'])}</td><td>{_h(entry['rule_id'])}</td>"
            f"<td>{_badge(entry['severity'])}</td><td>{_h(entry['count'])}</td>"
            f"<td>{_h(entry['summary'])}</td></tr>"
            for entry in incident.get("timeline", [])
        )
        actions = "".join(f"<li>{_h(item)}</li>" for item in incident.get("recommended_actions", []))
        entities = ", ".join(
            f"{_h(key)}=<code>{_h(value)}</code>"
            for key, value in incident.get("entities", {}).items()
        )
        incidents_html.append(
            f"""
            <details class="incident" open>
              <summary>{_h(incident['incident_id'])} {_badge(incident['severity'])}
                <strong>{_h(incident['title'])}</strong></summary>
              <p class="meta">{_h(incident['created_at'])} &rarr; {_h(incident['updated_at'])}
                &middot; {_h(incident['event_count'])} events &middot; {entities}</p>
              <table><thead><tr><th>Time</th><th>Rule</th><th>Severity</th><th>Events</th><th>Summary</th></tr></thead>
              <tbody>{timeline_rows}</tbody></table>
              <h4>Recommended defensive actions</h4>
              <ul>{actions}</ul>
            </details>"""
        )
    if not incidents_html:
        incidents_html.append("<p>No incidents were correlated from this dataset.</p>")

    finding_rows = "".join(
        f"<tr><td>{_h(finding['finding_id'])}</td><td>{_badge(finding['severity'])}</td>"
        f"<td>{_h(finding['rule_id'])} {_h(finding['rule_name'])}</td>"
        f"<td>{_h(finding['kind'])}</td><td>{_h(finding['count'])}</td>"
        f"<td>{_h(finding['first_seen'])}</td></tr>"
        for finding in report["findings"]
    )

    top_rules = "".join(
        f"<tr><td>{_h(item['rule_id'])}</td><td>{_h(item['rule_name'])}</td>"
        f"<td>{_h(item['count'])}</td></tr>"
        for item in summary.get("top_rules", [])
    )

    redaction = report["redaction"]
    redaction_counts = ", ".join(
        f"{_h(key)} ({_h(value)})" for key, value in sorted((redaction.get("counts") or {}).items())
    ) or "none"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Incident Summary - {_h(report['generated_at'])}</title>
<style>
:root {{ color-scheme: light; }}
* {{ box-sizing: border-box; }}
body {{ font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  margin: 0; background: #f1f5f9; color: #0f172a; line-height: 1.5; }}
header {{ background: #0f172a; color: #f8fafc; padding: 28px 32px; }}
header h1 {{ margin: 0 0 6px; font-size: 26px; }}
header p {{ margin: 0; color: #cbd5e1; font-size: 14px; }}
main {{ max-width: 1100px; margin: 0 auto; padding: 24px 20px 60px; }}
section {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px;
  padding: 20px 24px; margin-bottom: 20px; }}
h2 {{ font-size: 18px; margin: 0 0 14px; }}
h3 {{ font-size: 15px; margin: 18px 0 8px; }}
h4 {{ font-size: 14px; margin: 14px 0 6px; }}
.cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; }}
.card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 14px; }}
.card-value {{ font-size: 24px; font-weight: 700; }}
.card-label {{ font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: #64748b; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin: 8px 0; }}
th, td {{ text-align: left; padding: 7px 9px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
th {{ background: #f8fafc; font-size: 12px; text-transform: uppercase; letter-spacing: .03em; color: #475569; }}
.badge {{ display: inline-block; color: #fff; border-radius: 999px; padding: 1px 9px;
  font-size: 11px; font-weight: 700; letter-spacing: .04em; }}
.incident {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 16px; margin-bottom: 14px; }}
.incident summary {{ cursor: pointer; font-size: 14px; }}
.meta {{ color: #475569; font-size: 12px; margin: 8px 0; }}
code {{ background: #f1f5f9; padding: 1px 5px; border-radius: 4px; font-size: 12px; }}
.notice {{ background: #eff6ff; border: 1px solid #bfdbfe; color: #1e3a8a;
  padding: 10px 14px; border-radius: 8px; font-size: 13px; margin-bottom: 20px; }}
footer {{ text-align: center; color: #64748b; font-size: 12px; padding: 20px; }}
</style>
</head>
<body>
<header>
  <h1>Security Incident Summary</h1>
  <p>Generated {_h(report['generated_at'])} by {_h(report['tool']['name'])}
     {_h(report['tool']['version'])} &middot; offline defensive analysis</p>
</header>
<main>
  <div class="notice">
    This report was produced offline from synthetic security events.
    No external systems were contacted and no credentials were used.
    Input: <code>{_h(dataset['input'])}</code>.
  </div>
  <section>
    <h2>Executive summary</h2>
    <div class="cards">{cards_html}</div>
    <h3>Findings and incidents by severity</h3>
    <table><thead><tr><th>Severity</th><th>Findings</th><th>Incidents</th></tr></thead>
    <tbody>{severity_rows}</tbody></table>
    <h3>Top detection rules</h3>
    <table><thead><tr><th>Rule</th><th>Name</th><th>Findings</th></tr></thead>
    <tbody>{top_rules or '<tr><td colspan="3">No rule produced findings.</td></tr>'}</tbody></table>
  </section>
  <section>
    <h2>Incidents</h2>
    {''.join(incidents_html)}
  </section>
  <section>
    <h2>Findings</h2>
    <table><thead><tr><th>ID</th><th>Severity</th><th>Rule</th><th>Kind</th><th>Events</th><th>First seen</th></tr></thead>
    <tbody>{finding_rows or '<tr><td colspan="6">No findings.</td></tr>'}</tbody></table>
  </section>
  <section>
    <h2>Data handling</h2>
    <p>Redaction mode: <strong>{_h(redaction.get('mode'))}</strong> &middot;
       Redactions applied: <strong>{_h(redaction.get('total', 0))}</strong></p>
    <p>Redacted types: {redaction_counts}</p>
    <p>Duplicate suppression: {_h(report['dedupe'].get('duplicate_events', 0))} of
       {_h(report['dedupe'].get('input_events', 0))} events
       (ratio {_h(report['dedupe'].get('duplicate_ratio', 0))}).</p>
  </section>
</main>
<footer>cybersec-automation &middot; offline defensive security toolkit &middot; synthetic data only</footer>
</body>
</html>
"""


def render_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False, default=str) + "\n"


def render(report: Dict[str, Any], fmt: str) -> str:
    fmt = fmt.lower()
    if fmt == "json":
        return render_json(report)
    if fmt == "markdown" or fmt == "md":
        return render_markdown(report)
    if fmt == "html":
        return render_html(report)
    raise ValueError(f"unsupported report format {fmt!r}; choose json, markdown or html")
