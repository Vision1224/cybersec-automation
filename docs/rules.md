# Detection rule reference

Rules are loaded from a JSON document:

```json
{"version": 1, "metadata": {"name": "my rules"}, "rules": [ ... ]}
```

A bare JSON list of rules is also accepted. `.yaml`/`.yml` files work when PyYAML is
installed. Validate before deploying:

```bash
cybersec rules validate --rules config/rules.json
cybersec rules list --rules config/rules.json
```

## Rule fields

| Field | Required | Default | Notes |
|---|---|---|---|
| `id` | yes | — | `^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$`, unique |
| `name` | yes | — | human-readable |
| `kind` | yes | `match` | `match`, `threshold`, `sequence` |
| `severity` | yes | `medium` | `info`…`critical` (aliases accepted) |
| `description` | no | generated | shown in findings and reports |
| `enabled` | no | `true` | disabled rules are not evaluated |
| `condition` | match/threshold | — | condition tree |
| `group_by` | threshold; optional for match | `[]` | field names |
| `window_seconds` | no | `300` | sliding window / aggregation window |
| `threshold` | threshold | `1` | weighted event count that fires |
| `steps` | sequence | — | ordered steps with `condition` and optional `min_count` |
| `mitre` | no | `[]` | technique ids copied into findings |
| `tags` | no | `[]` | used for playbook selection |
| `max_findings` | no | `200` | per-rule safety cap |
| `references` | no | `[]` | documentation links |

## Conditions

A leaf is `{"field": "...", "op": "...", "value": ...}` with optional
`"ignore_case": true`. Groups are `{"all": [...]}`, `{"any": [...]}`, `{"none": [...]}`
or `{"not": {...}}`, and can nest.

| Operator | Behaviour |
|---|---|
| `eq`, `ne` | equality (bools, numbers, timestamps and strings handled) |
| `ieq` | case-insensitive equality |
| `contains`, `icontains`, `not_contains` | substring, or membership for list fields |
| `startswith`, `endswith` | string prefix/suffix |
| `regex` | `re.search`, validated at load time |
| `in`, `not_in` | value in/not in a list |
| `gt`, `gte`, `lt`, `lte` | numeric or timestamp ordering |
| `cidr` | IP inside one or more networks |
| `exists`, `not_exists` | field present and non-empty |

Fields resolve to canonical event attributes first (`src_ip`, `severity_hint`, …), then
`attributes.*` and `raw.*`. Timestamps compare against ISO strings.

## Kinds

### match

One finding per matching event. If `group_by` is set, matching events for the same group
are aggregated into one finding per non-overlapping `window_seconds` window — useful for
noisy perimeter rules.

```json
{
  "id": "FW-001",
  "name": "Inbound deny to a sensitive service port",
  "kind": "match",
  "severity": "medium",
  "group_by": ["src_ip"],
  "window_seconds": 300,
  "condition": {"all": [
    {"field": "event_type", "op": "eq", "value": "network_deny"},
    {"field": "dst_port", "op": "in", "value": [22, 3389, 445, 3306]},
    {"field": "src_internal", "op": "eq", "value": false}
  ]}
}
```

### threshold

Counts matching events per group in a sliding window. The count includes suppressed
duplicates (`1 + duplicate_count`), so a replayed feed does not hide the pattern.

```json
{
  "id": "AUTH-001",
  "name": "Repeated failed logins for one account and source",
  "kind": "threshold",
  "severity": "high",
  "group_by": ["user", "src_ip"],
  "window_seconds": 300,
  "threshold": 5,
  "condition": {"field": "event_type", "op": "eq", "value": "login_failure"}
}
```

### sequence

A state machine per group. Steps advance when the current step's condition matches
`min_count` times (weighted). State resets when the window is exceeded or the sequence
completes.

```json
{
  "id": "AUTH-003",
  "name": "Failed logins followed by a successful login",
  "kind": "sequence",
  "severity": "critical",
  "group_by": ["user"],
  "window_seconds": 600,
  "steps": [
    {"min_count": 3, "condition": {"field": "event_type", "op": "eq", "value": "login_failure"}},
    {"condition": {"field": "event_type", "op": "eq", "value": "login_success"}}
  ],
  "mitre": ["T1110", "T1078"]
}
```

## Authoring checklist

1. Pick the narrowest kind that expresses the behaviour (match → threshold → sequence).
2. Group by the entity an analyst would act on (`user`, `src_ip`, `host`).
3. Set `window_seconds` from the telemetry cadence, not from guesswork.
4. Include `mitre`, `tags` and `references` so reports and playbooks are useful.
5. Run `cybersec rules validate` and add a detection test with synthetic events.
6. Confirm the rule fires on the intended scenario and stays quiet on benign traffic.

## Tuning notes

- Threshold counts are weighted by duplicate suppression; check `dedupe` statistics before
  lowering a threshold.
- Severity in a rule is the finding severity; the event severity comes from
  `severity.py`. Keep the two consistent but independent.
- `max_findings` protects reports from a runaway rule. Raise it deliberately.
- Rules are evaluated in file order but findings are sorted by severity and time, so order
  only affects caps.
