# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Redaction now covers HTTP Basic and short Bearer/Token authorization headers,
  `X-Api-Key`-style headers, bare environment assignments (`DB_PASSWORD=…`,
  `GITHUB_TOKEN=…`), `docker run -e`, JSON/YAML secret keys, quoted and multi-word
  passwords, vendor keys (Stripe, OpenAI, Google, Slack webhooks, AWS session tokens),
  URL userinfo such as `redis://:password@host` (including `/` and `@` in passwords),
  `Cookie`/`Set-Cookie` values and JSON cookie keys (keeping cookie names and Set-Cookie
  attributes), `net user`/`net use`, `psexec -p`, `ConvertTo-SecureString` and
  `openssl -passout`, inline `mysql`/`sshpass`/`curl` credentials, container and registry
  `login` password flags, URL query secrets, Azure storage keys and SAS values, and
  `set`/`setx`/`export`/`$env:` variables ending in `PASSWORD`, `PASSWD`, `SECRET`,
  `TOKEN`, `API_KEY`, `PRIVATE_KEY`, `ACCESS_KEY` or `CREDENTIAL`, so those values no
  longer reach events, findings, incidents or reports.
- Booleans, small integers, port numbers and status words after password or query keys are
  no longer redacted, so ordinary text such as `secret: false`, `?code=200`, `-p 22` and
  `password: success` stays readable.
- Markdown reports now escape link/image syntax in user-controlled values, matching the
  HTML report's escaping.

## [1.0.0rc1] - 2026-12-23

First release candidate of the offline defensive security toolkit: synthetic event
normalization, dedupe, severity scoring, configurable detection rules, incident
correlation and JSON/Markdown/HTML reporting, with no network access and no runtime
dependencies.

### Added

- `cybersec` CLI (`generate`, `normalize`, `dedupe`, `classify`, `detect`, `report`,
  `run`, `rules validate|list`, `adapters`) with exit codes `0`, `1` and `2`.
- Five source adapters (EDR, authentication, firewall, cloud audit, IDS) plus a generic
  fallback, and one flat canonical event schema.
- Window and exact duplicate suppression that keeps the suppressed count for threshold and
  sequence rules.
- Explainable additive severity model with per-factor attribution and a configurable
  profile.
- Validated `match`/`threshold`/`sequence` rule language, 15 bundled rules and example
  `config/`.
- Entity + time-window incident correlation with defensive recommended actions.
- Idempotent redaction for credentials and PII, with stable pseudonyms for identity fields.
- `report.json`, `report.md` and `report.html` artifacts, plus normalized/unique event
  streams, findings, incidents and `run-summary.json`.
- Published report contract in `schema/report.schema.json` (JSON Schema 2020-12).
- `examples/demo.sh --check` reproducibility gate and committed `examples/output/`.

### Changed

- Project version is sourced from `cybersec_automation.__version__` (PEP 621 dynamic
  version) so the package, CLI and report metadata cannot drift.
- The HTML report gained a table of contents, landmarks, skip link, table captions and
  scoped headers, print styles and percentage formatting for the duplicate ratio.
- Report timestamps honour `SOURCE_DATE_EPOCH`; `run-summary.json` records artifact file
  names instead of absolute paths.
- Markdown tables now use row headers and single-line cells; code spans fall back to escaped
  text when a value contains HTML-significant characters.

### Fixed

- Markdown and HTML renderers escaped values inconsistently: payloads could appear as raw
  markup, tables could break on pipes, line breaks could inject blocks and values were
  double-escaped in some cells.
- NUL bytes and unpaired UTF-16 surrogates in input data could produce unopenable
  artifacts; they are now replaced with U+FFFD and every artifact is written as UTF-8.
- Artifacts are written atomically, so a failed render no longer leaves a partial file.
- `cybersec report` on a malformed or non-report JSON file failed with a traceback; it now
  returns exit code `1` with a one-line explanation and writes nothing.
- `generate` accepted `--count 0`/negative counts and out-of-range `--duplicates`; both are
  rejected before writing.
- `run` accepted unknown `--formats` after creating the output directory and some
  artifacts; formats and `--max-evidence` are now validated first.
- Missing or unreadable input files and output paths that are not directories reported raw
  `OSError` text; they now name the path and the reason.
- Absolute input paths and home directories were written into `report.json` and
  `run-summary.json`, disclosing the analyst's environment in shared bundles.

### Security

- HTML reports contain no scripts, event handlers or remote resources and carry a
  `default-src 'none'` Content-Security-Policy with `referrer=no-referrer`.
- Redaction remains mandatory and idempotent; no CLI opt-out was added.
