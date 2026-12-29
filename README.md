# cybersec-automation

An offline, dependency-free Python toolkit for **defensive** security operations. It turns
messy security telemetry into a normalized event stream, removes duplicate noise, scores
severity with an explainable model, evaluates configurable detection rules, correlates
findings into incidents and renders incident-summary reports in JSON, Markdown and HTML.

Everything runs locally against **synthetic security events**. The toolkit performs no
network calls, uses no credentials and contains no offensive capability.

```
raw JSON/JSONL  ->  normalize  ->  severity  ->  dedupe  ->  detect  ->  correlate  ->  report
   (5 vendors)      (canonical)    (scored)     (unique)    (rules)     (incidents)    (json/md/html)
```

## Why this exists

Security teams drown in heterogeneous, duplicated and inconsistently severe alerts. This
project demonstrates the boring, essential engineering underneath a SOC pipeline:

- one canonical schema for events from endpoint, authentication, firewall, cloud-audit and
  IDS sources, with automatic source detection;
- deterministic duplicate suppression that **keeps the suppressed count** so thresholds
  still fire;
- a transparent severity score where every point is attributed to a factor;
- a validated, declarative rule language (match / threshold / sequence) with no code
  changes required to add a detection;
- incident correlation with defensive response guidance;
- sensitive-data redaction that is idempotent and does not destroy detection fields.

## Safety and scope

| Property | Value |
|---|---|
| Network access | none (no sockets, no HTTP clients, no scanners) |
| Credentials | none required or read |
| Input | synthetic events only (`"synthetic": true`), required on every CLI path |
| Offensive capability | none (no exploitation, no payloads, no scanning) |
| Runtime | Python 3.9+, standard library only |

`normalize`, `dedupe`, `classify`, `detect` and `run` all reject records without
`synthetic: true`; there is no opt-out flag, and the marker is a workflow scope guard, not
proof of provenance. The library API remains available for tests and controlled evaluation.
See [docs/safety.md](docs/safety.md).

`generate` is an input simulator: it intentionally writes fake credentials and PII into
synthetic raw records so the redaction path can be exercised. Those values are never real,
and `run`/`normalize` remove them from every artifact.

## Quick start

```bash
git clone https://github.com/Vision1224/cybersec-automation.git
cd cybersec-automation

# no installation needed:
python3 -m cybersec_automation run \
  -i examples/events/mixed.jsonl \
  --rules config/rules.json \
  -o /tmp/incident-run

# optional install (adds the `cybersec` console script):
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
cybersec --version
bash examples/demo.sh

# verify a built wheel in a clean environment
python3 -m build --wheel
python3 -m venv /tmp/cybersec-verify
/tmp/cybersec-verify/bin/pip install dist/cybersec_automation-*.whl
/tmp/cybersec-verify/bin/cybersec --version
/tmp/cybersec-verify/bin/cybersec rules validate --rules config/rules.json
```

`cybersec --version` must print the same version as `pyproject.toml`. The wheel bundles the
default rule pack, so `cybersec run` works without the source tree.

The run writes `report.json`, `report.md`, `report.html`, `findings.json`,
`incidents.json`, `events.normalized.jsonl`, `events.unique.jsonl` and
`run-summary.json` into the output directory. Open `report.html` in a browser — it is
self-contained and loads nothing from the network.

A committed example report lives in [examples/output/report.md](examples/output/report.md)
and [examples/output/report.html](examples/output/report.html).

## CLI reference

```
cybersec generate    generate deterministic synthetic events
cybersec normalize   map raw vendor events onto the canonical schema
cybersec dedupe      suppress duplicate events inside a time window
cybersec classify    re-score event severity
cybersec detect      evaluate detection rules and write findings
cybersec report      re-render a saved JSON report as Markdown/HTML
cybersec run         full pipeline + all report artifacts
cybersec rules       validate | list detection rules
cybersec adapters    list supported source adapters
```

Common patterns:

```bash
# 1. generate a reproducible dataset
cybersec generate --scenario mixed --count 80 --seed 7 -o events.jsonl

# 2. inspect what the normalizer produced
cybersec normalize -i events.jsonl -o normalized.jsonl
cybersec dedupe -i normalized.jsonl -o unique.jsonl --stats-out dedupe.json
cybersec classify -i unique.jsonl -o scored.jsonl --profile config/severity_profile.json
cybersec detect -i scored.jsonl --rules config/rules.json -o findings.json

# 3. end-to-end, failing CI when a critical finding exists
cybersec run -i events.jsonl --rules config/rules.json -o out --fail-on critical
```

Exit codes: `0` success, `1` invalid input or configuration found while running, `2` a
finding at or above `--fail-on` severity or a command line the argument parser rejects.
`-` means stdin/stdout. `.gz` input is supported. An output that would overwrite a file the
command is reading is refused. Runtime errors print a single `error:` line with no traceback,
a rejected command line prints usage and an `error:` line, and validation happens before any
artifact is written, so a failed run never leaves a partial report directory.

## Example run

`bash examples/demo.sh` on the committed dataset prints:

```
input: examples/events/mixed.jsonl (76 records)
normalized: 66 unique events (auth=16, cloud_audit=10, edr=12, firewall=27, ids=1)
duplicates suppressed: 10 (13.2%)
findings: 14 (critical=4, high=7, medium=3, low=0, info=0)
incidents: 5
redactions: 30 (email=22, long_password_flag=2, secret_field=6)

INC-0001  critical  Repeated failed logins for one account and source - user=alice
INC-0002  critical  Sustained inbound denies from one source - src_ip=198.51.100.23
INC-0003  critical  Cloud IAM privilege escalation - user=bob
INC-0004  high      Remote service execution utility - user=svc_backup
INC-0005  high      Bulk transfer utility started - user=dave
```

## Normalization

Each adapter maps a vendor shape onto one flat, rule-friendly event schema. Adapters are
auto-detected by signature fields; force one with `--source edr`.

| Adapter | Signature fields | Typical event types |
|---|---|---|
| `edr` | `@timestamp`, `event.category`, `process.name`, `host.name` | `process_start`, `network_connection`, `file_change`, `credential_access` |
| `auth` | `result`, `service`, `method`, `src` | `login_success`, `login_failure`, `mfa_failure`, `logout` |
| `firewall` | `src_ip`, `dst_ip`, `dport`, `verdict` | `network_allow`, `network_deny`, `network_flow` |
| `cloud_audit` | `eventName`, `eventTime`, `sourceIPAddress`, `userIdentity` | `iam_change`, `privilege_escalation`, `defense_evasion`, `credential_access`, `config_change` |
| `ids` | `signature`, `alert_time`, `sig_id` | `ids_alert` |
| `generic` | `timestamp`/`ts`/`time` plus common keys | best-effort fallback |

Canonical fields include `event_id`, `timestamp` (UTC), `source_type`, `event_type`,
`action`, `outcome`, `severity`, `user`, `privileged`, `src_ip`/`src_internal`,
`dst_ip`/`dst_port`, `host`, `asset_criticality`, `process_name`/`process_cmdline`,
`protocol`, `bytes_out`, `mitre`, `tags`, `message`, `attributes`, `synthetic`,
`fingerprint`, `duplicate_of`, `duplicate_count` and `severity_factors`.

Unknown vendor fields are preserved under `attributes`; `--keep-raw` also retains the
original record.

## Duplicate detection

Events are fingerprinted over configurable key fields
(`source_type, event_type, action, outcome, user, src_ip, dst_ip, dst_port, host,
process_name`) inside a suppression window (default 300 s). Duplicates are marked with
`duplicate_of` and **their count is folded into the surviving event** as
`duplicate_count`.

That last detail matters: a feed that replays the same failed login five times still counts
as five events for threshold and sequence rules, while reports show how much noise was
suppressed. `dedupe.mode=exact` suppresses across the whole run instead of a window.

## Severity model

Severity is additive and explainable: `base_event_type + context adjustments`, clamped to
0–100, mapped through configurable thresholds.

| Factor | Example |
|---|---|
| Base event type | `credential_access` 70, `login_failure` 20, `logout` 2 |
| Privileged account | +15 |
| Service account | +5 |
| External source | +10 |
| Internal source | −5 |
| Asset criticality | +5 / +15 / +25 |
| MITRE technique | +10…+25 |
| Large outbound transfer | +20 above 50 MB |
| Source severity hint | floor only (never downgrades) |

Every delta is written to `severity_factors`, for example:

```json
{"severity": "critical", "severity_factors": [
  {"factor": "base_event_type", "detail": "credential_access", "delta": 70},
  {"factor": "privileged_account", "detail": "bob", "delta": 20},
  {"factor": "external_source", "detail": "203.0.113.201", "delta": 12}
]}
```

Override the profile with `--profile config/severity_profile.json`.

## Detection rules

Rules are JSON (YAML is accepted when PyYAML is installed) and validated before use.

```json
{
  "id": "AUTH-001",
  "name": "Repeated failed logins for one account and source",
  "kind": "threshold",
  "severity": "high",
  "group_by": ["user", "src_ip"],
  "window_seconds": 300,
  "threshold": 5,
  "condition": {"all": [{"field": "event_type", "op": "eq", "value": "login_failure"}]},
  "mitre": ["T1110"],
  "tags": ["authentication"]
}
```

- `match` — evaluate a condition per event (optionally grouped into one finding per group
  per window);
- `threshold` — count matching events per `group_by` inside a sliding window;
- `sequence` — ordered steps with optional `min_count` per step (for example
  *N failures then a success*).

Conditions support `all` / `any` / `none` / `not` groups and the operators `eq`, `ne`,
`ieq`, `contains`, `icontains`, `not_contains`, `startswith`, `endswith`, `regex`, `in`,
`not_in`, `gt`, `gte`, `lt`, `lte`, `cidr`, `exists`, `not_exists`. Fields are addressed
by name (`src_ip`) or path (`attributes.rule.name`). Invalid ids, kinds, severities,
windows, thresholds, regexes and CIDRs are rejected with a precise error.

The bundled rule set (15 rules) covers brute force, credential dumping, remote service
execution, bulk exfiltration, cloud IAM changes, audit-logging tampering, secret access,
perimeter denies and scanning. See [docs/rules.md](docs/rules.md) for the full schema and
authoring guide.

## Redaction

Redaction runs during normalization, before anything is written or reported.

| Mode | Output |
|---|---|
| `mask` | `<REDACTED:email>` |
| `hash` | `<HASH:email:9f2c…>` (salted SHA-256) |
| `partial` | `a***@example.com`, `***1111` |

Detected forms include:

- the common credential shapes seen in review: `Authorization: Basic <base64>`,
  `net user bob <password> /add`, `mysql -uroot -p<password> prod`,
  `sshpass -p <password> ssh admin@host`, `curl -u bob:<password> https://intranet.example`,
  URL query keys `token`, `key`, `sig`, `signature`, `code`, `session` and `sid`,
  Azure storage `AccountKey=` / `SharedAccessSignature=` and SAS `sig=`,
  `passphrase: <value>`, and `set` / `export` / `$env:` variables whose names end in
  `PASSWORD`, `SECRET`, `TOKEN` or `KEY`;
- header-style names such as `X-Api-Key`, `X-Auth-Token` and `Api-Key` in colon,
  `key=value`, JSON and URL-query forms, and XML elements such as
  `<password>…</password>`;
- private keys (including truncated PEM blocks, PGP private key blocks, case-insensitive
  or unusual headers such as `-----begin EC private key-----`, and PuTTY key files with
  `Private-Lines:`), AWS keys and session tokens, GitHub/GitLab/Slack tokens, Stripe,
  OpenAI and Google vendor keys, Slack webhook URLs, JWTs, bearer tokens (including bare
  `Bearer …` values without an `Authorization` header) and every `Authorization` /
  `Proxy-Authorization` scheme (Basic, Bearer, Token, Digest, Negotiate, NTLM, ApiKey,
  AWS4-HMAC-SHA256), including short values, non-base64 `Authorization: Basic` values and
  bare `Basic …` values such as `curl -H 'Basic …'`;
- password, passphrase, API-key and secret assignments, including bare environment-style
  names such as `DB_PASSWORD=…`, `SECRETS=…`, `AUTH=…`, `GITHUB_TOKEN=…`,
  `docker run -e NAME=…`, JSON/YAML keys whose names end in `PASSWORD`, `PASSWD`, `PASS`,
  `SECRET`, `TOKEN`, `API_KEY`, `PRIVATE_KEY`, `PRIVATE_KEY_ID`, `ACCESS_KEY`,
  `CREDENTIAL`, `PASSCODE` or `PIN` (any case, camelCase, snake_case or plural), prefixed
  and suffixed names such as `SECRET_KEY_BASE`, `API_KEY_2` and `X_SECRET`, quoted values
  and values containing spaces, YAML block scalars (`password: |` / `password: >`), YAML
  multi-line values, nested YAML blocks, list items and anchors, JSON documents with
  escaped quotes, JSON values under secret keys that are numbers, arrays, lists or nested
  objects, URL-encoded and form-encoded values (`password%3D…`, `pass=…`,
  `pass%77ord=…`), long flags (`--password=…`, `--http-password=…`, `--token …`), and
  Windows `net user <name> <password> /add` and `net use <share> <password> /user:<name>`
  commands;
- a 40-or-more-character AWS-style base64 secret after `secret` or `secret key`, even
  without an `=` sign;
- short `Authorization: Bearer …` / `Authorization: Token …` values and `X-Api-Key`-style
  headers;
- `Cookie` and `Set-Cookie` header values, including JSON `Cookie`/`Set-Cookie` keys.
  Cookie names are kept; `Set-Cookie` attributes such as `Path`, `Domain`, `Expires`,
  `HttpOnly`, `Secure` and `SameSite` are kept;
- inline passwords in `mysql -p…`, `sshpass -p …`, `psexec -p …`,
  `curl -u user:password`, `openssl -passout pass:…`,
  `ConvertTo-SecureString … -AsPlainText`, `echo … | docker login --password-stdin`,
  `htpasswd -b FILE USER …` and container or registry `login` commands (`-p`,
  `--password`, `--password=`);
- Kubernetes secrets in `kubectl create secret --from-literal=KEY=VALUE` and in the
  `data:` / `stringData:` entries of YAML with `kind: Secret`;
- credentials in database and service URLs (including `redis://:password@host`,
  scheme-less `//user:password@host`, passwords containing `/`, `@` or spaces),
  URL query parameters (`token`, `key`, `sig`, `signature`, `code`, `session`, `sid`,
  `auth`, `ticket`, `SAMLResponse`, `access_token`, `refresh_token`, and vendor-prefixed
  forms such as `X-Amz-Signature`; a bare `key=` is redacted only when its value looks
  secret-like), URL fragments such as `#access_token=…`, and Azure storage connection
  strings or SAS values (`AccountKey`, `SharedAccessSignature`, `sig`);
- credit cards (Luhn-validated), SSNs, emails and phone numbers. IP redaction is opt-in
  (`--redact-ips`).

Booleans, small integers, port numbers and status words after a password or query key are
left readable, and masked passwords do not consume trailing text. For example,
`secret: false`, `?code=200`, `-p 22`, `password: success`,
`passphrase: none configured`, `password: ******** rest of line`, `session=closed key=disk1`,
`GET /login?session=expired&sig=`, `Pass: 3 tests`, `Secret: the meeting moved`,
`Password: must be 12 characters`, `credential: none`, `credential: expired`,
`credential: false`, `auth: none`, `sort_key`, `cache_key`, `public_key`, `TURKEY` and
`GET /search?key=page` keep their ordinary text readable. Numeric values under an actual
secret key (for example `password=1234`) are still redacted.

Redaction is **pattern based**. It recognizes the common forms above, but it is not a
compliance control and can miss other credential formats. Review the artifacts before
sharing them. The pattern set is written to stay linear on long unbroken input for any
repeated short unit, including punctuation runs, words such as `password`, `Bearer ` and
`-----BEGIN `, and XML tags repeated to 1,000,000 (1 MiB) characters, so a single large
event cannot stall the pipeline.

Known limits: homoglyph or fullwidth key names, zero-width characters inside key names,
base64-encoded config text, and a key name split across fields are not detected. These
forms are out of scope for the pattern set and must be handled by upstream data hygiene or
a dedicated parser.

Redaction is **idempotent** and cannot be disabled. Every sensitive pattern is applied to
**every field**. Detection fields (`user`, `src_ip`, `event_type`, `event_id`, process
names) use stable pseudonyms (`<ID:email:…>`, `<ID:ipv4:…>`) instead of masks so distinct
entities stay distinct for dedupe, threshold and correlation rules. Narrative fields
(`message`, `attributes`, command lines) receive full mask/hash/partial redaction. Only
placeholders produced by this redactor (`<REDACTED:…>`, `<HASH:…>`, `<ID:…>`) are treated
as already redacted; arbitrary `<...>` values are still scanned.

Use `--mode hash --salt "$SECRET"` for pseudonymization; without a salt the digest is
reproducible across runs.

## Reporting

`report.json` is the machine-readable contract (schema version `1.0`): dataset metadata,
severity counts, top rules/entities/techniques, hourly timeline, incidents with timelines
and recommended actions, findings with evidence, dedupe/redaction/detection statistics.

`report.md` is a review-friendly summary. `report.html` is a standalone, script-free page
with inline CSS. Re-render from JSON at any time:

```bash
cybersec report -i out/report.json -o out/report.html --format html
```

Rendering treats every dynamic value as untrusted, because a log message or username can
contain markup:

| Format | Guarantee |
|---|---|
| HTML | no `<script>`, no event-handler attributes, no remote resources; every value escaped; CSP `default-src 'none'`; `referrer=no-referrer` |
| Markdown | raw HTML neutralized to visible text; code spans, pipes and line breaks cannot break the document |
| JSON | UTF-8, NUL-free, stable key order, validated against [`schema/report.schema.json`](schema/report.schema.json) |

The report is accessible by construction: `lang`, heading order, landmarks, skip link,
table captions, `scope`-ed headers, severity text that does not rely on colour, 4.5:1
contrast, focus outlines and print styles. See [docs/safety.md](docs/safety.md).

Reports are also privacy-safe to share as a bundle: the dataset input is recorded as a
shareable label (working-directory-relative, `~/…` or a bare file name) and
`run-summary.json` lists artifact file names only, never absolute paths.

## Tests

```bash
pip install -e ".[dev]"
pytest -q          # unit, integration, CLI and release gates
ruff check .
bash examples/demo.sh --check
```

The suite covers timestamp/IO helpers, every adapter, redaction (including leak and
idempotency checks), dedupe windows and weighted counts, severity factors, rule validation
and every operator, all three rule kinds, correlation, synthetic data guarantees and
subprocess-level CLI behaviour.

Release gates added for this candidate:

- **rendering safety**: hostile payloads (`<script>`, `onerror=`, `javascript:`, table
  pipes, NUL bytes, lone surrogates) never become executable or broken markup in any format;
- **accessibility**: landmarks, heading order, table captions/scopes, internal anchors and
  WCAG AA contrast for the palette;
- **consistency**: every finding, incident, entity, technique and timeline bucket in JSON
  appears in Markdown and HTML, and summary counts match detail rows;
- **privacy**: absolute paths, home directories and emails in input paths never reach
  artifacts;
- **error handling**: malformed input fails with exit code `1`, a one-line message and no
  traceback, and never leaves partial artifacts;
- **reproducibility**: `SOURCE_DATE_EPOCH` pins `generated_at`; repeated runs are
  byte-identical and the committed `examples/output/` matches a fresh run;
- **schema**: `report.json` validates against the published JSON Schema.

## Project layout

```
cybersec_automation/
  cli.py          argparse CLI and artifact writing
  pipeline.py     orchestration of all stages
  normalize.py    source adapters -> canonical events
  redact.py       sensitive-data redaction
  dedupe.py       fingerprinting and window suppression
  severity.py     explainable scoring
  rules.py        rule loading, validation, condition evaluation
  detect.py       match / threshold / sequence engine
  incidents.py    correlation and defensive playbooks
  report.py       JSON / Markdown / HTML rendering
  synth.py        deterministic synthetic event generator
  models.py       event, finding and incident models
  util.py         timestamps, hashing, JSON IO
  data/rules/     bundled detection rules
config/           example rules, severity profile, redaction policy
schema/           published JSON Schema for report.json
examples/         synthetic datasets, demo script, committed sample output
docs/             architecture, rules reference, safety notes
tests/            pytest suite and release gates
```

## Reproducibility

- Deterministic generator (`--seed`) and deterministic rule evaluation.
- `SOURCE_DATE_EPOCH` pins the report timestamp; `bash examples/demo.sh` sets it, so the
  committed artifacts are byte-identical on every run. `bash examples/demo.sh --check`
  regenerates them in a temporary directory and fails on any difference.
- CI pins every action to an immutable commit SHA and bounds each job with a timeout and
  concurrency cancellation.
- No runtime dependencies; the wheel bundles the default rules
  (`cybersec_automation/data/rules/default_rules.json`).
- Clean checkout check:

```bash
git clone <repo> && cd cybersec-automation
python3 -m pytest -q
python3 -m cybersec_automation run -i examples/events/mixed.jsonl -o /tmp/out --quiet
```

## Limitations

- Detection quality is bounded by the synthetic scenarios; there are no live integrations.
- Correlation is entity + time-window based (no graph analytics).
- Rule language is intentionally small; it does not execute code.
- Reports are point-in-time; there is no long-term storage or case management.

## License

MIT — see [LICENSE](LICENSE).
