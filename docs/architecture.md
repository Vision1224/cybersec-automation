# Architecture

## Pipeline

```
records (JSON / JSONL / gzip)
   |
   v
normalize.py      adapter detection -> canonical SecurityEvent, redaction applied
   |
   v
severity.py       explainable score -> severity + severity_factors
   |
   v
dedupe.py         fingerprint + window -> unique stream, duplicate counts folded in
   |
   v
detect.py         match / threshold / sequence rules -> findings
   |
   v
incidents.py      entity + time correlation -> incidents + defensive playbooks
   |
   v
report.py         report dict -> JSON / Markdown / HTML
```

`pipeline.py` wires the stages and is the only place that knows the order. Each stage is
also usable on its own, which is what the subcommands do.

## Contracts

| Boundary | Shape |
|---|---|
| Input records | JSON objects (vendor-specific keys), optional `synthetic` flag |
| Canonical event | flat fields + `attributes` + optional `raw`; see `models.SecurityEvent` |
| Finding | `rule_id`, `severity`, time range, weighted `count`, group, entities, evidence |
| Incident | findings + merged entities + timeline + `recommended_actions` |
| Report | `schema_version` `1.0`, dataset/summary/incidents/findings/timeline/stats |

Every stage returns new objects (`dataclasses.replace`) instead of mutating inputs, so the
same normalized list can be scored, deduplicated or re-detected without surprises.

## Design decisions

**Flat canonical fields.** Rules and reports address fields like `src_ip` or
`attributes.rule.name`. Nesting is preserved only where vendors force it, and `event_value`
falls back to `raw.*` so no data is unreachable.

**Adapter scoring.** Each adapter declares signature fields. Detection picks the highest
score, with a generic fallback, so mixed feeds can be normalized in one pass. Forcing an
adapter (`--source`) exists for ambiguous feeds and for tests.

**Weighted duplicate counts.** Suppressing identical alerts is necessary, but it must not
hide a brute-force pattern. The survivor records `duplicate_count`; threshold and sequence
rules count `1 + duplicate_count`. Reports still show the suppression ratio.

**Explainable severity.** The score is additive and every delta is recorded. Analysts can
answer "why is this critical?" without reading code, and profiles can be tuned without
touching logic.

**Validated rules.** Rules are data, but a typo must not silently disable detection.
Loading validates ids, kinds, severities, windows, thresholds, operators, regexes and
CIDRs. Bundled rules are exercised by tests.

**Idempotent redaction.** Placeholders are recognisable, so re-running redaction over
already-redacted data is a no-op. Dictionary keys with secret semantics (`password`,
`token`, ...) are handled in addition to text patterns, because JSON credentials do not
look like `key=value`.

**Offline reports.** HTML is a single file with inline CSS and no scripts. Every dynamic
value is escaped once, attributes are never populated from report data, and a restrictive
`Content-Security-Policy` meta tag blocks execution if markup ever slips through. Markdown
neutralizes raw HTML and keeps table cells single-line. This keeps reports shareable without
a server or third-party assets.

**Stable, shareable output.** Renderers read the report dict only, so JSON, Markdown and HTML
describe the same facts. `report.json` follows `schema/report.schema.json`. The report
timestamp comes from `SOURCE_DATE_EPOCH`, and input paths are reduced to shareable labels
(working-directory-relative, `~/…` or a bare file name), so repeated runs are byte-identical
and a shared bundle does not disclose where it ran.

## Determinism

- timestamps are normalized to UTC and rendered as `YYYY-MM-DDTHH:MM:SSZ`;
- findings are sorted by severity then first-seen, and numbered `FND-0001…`;
- incidents are ordered by severity then start time, and numbered `INC-0001…`;
- the generator is seeded;
- hash-mode redaction is salted (a fixed salt yields stable pseudonyms).

Given the same input, rules and profile, a run produces identical findings and incidents.
Only `generated_at` changes.

## Error handling

| Situation | Behaviour |
|---|---|
| Unreadable/invalid JSON | `InputError` with file/line, CLI exit 1 |
| Missing/invalid timestamp | `NormalizationError` naming the record index |
| Non-synthetic input (any CLI ingestion path) | `NormalizationError`/`CliError`; no opt-out flag |
| Sensitive value in any report/artifact/diagnostic field | Redacted at write time; identity fields use stable pseudonyms |
| Invalid rules | `RuleError` with rule id and path |
| Invalid policy/profile | `ValueError`/`SeverityProfileError` at load time |
| `--fail-on` threshold reached | CLI exit 2 after artifacts are written |

## Extension points

- **New source**: subclass `Adapter` in `normalize.py`, add it to `ADAPTERS`, declare
  signature fields. Add fixture data and a mapping test.
- **New rule**: add JSON to `config/rules.json` and the bundled file, then run
  `cybersec rules validate` and add a detection test.
- **New redaction pattern**: add a `Pattern` to `_PATTERNS`, include it in
  `DEFAULT_PATTERNS`, and add a positive plus an idempotency test.
- **New report format**: add a renderer in `report.py` and register it in `render`.

## Performance

The pipeline is single-pass per stage and in-memory. Threshold rules bucket by group and
use a sliding window, so cost is linear in matching events. On the 76-record example
dataset a full run takes well under a second; tens of thousands of events remain
comfortable for a CLI demonstration. There is no database, queue or daemon.
