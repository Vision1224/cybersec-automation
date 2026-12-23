# Repository guide

Offline defensive security toolkit. Read `README.md` for the product description and
`docs/architecture.md` for the pipeline.

## Commands

```bash
python3 -m pytest -q                      # full suite
python3 -m ruff check .                   # lint
pip install -e ".[dev]"                   # editable install + dev tools
bash examples/demo.sh                     # end-to-end demo, writes examples/output/
python3 -m cybersec_automation run -i examples/events/mixed.jsonl -o /tmp/out
```

Always run `pytest` and `ruff check .` before committing.

## Layout

- `cybersec_automation/` — library and CLI (stdlib only, Python 3.9+)
- `cybersec_automation/data/rules/default_rules.json` — bundled rules, packaged in the wheel
- `config/` — example rules, severity profile and redaction policy
- `examples/events/` — synthetic datasets; `examples/output/` — committed demo artifacts
- `tests/` — pytest suite (unit, integration, subprocess CLI)
- `docs/` — architecture, rule reference, safety notes

## Conventions

- No third-party runtime dependencies. Dev extras only (`pytest`, `ruff`, optional `PyYAML`).
- Every module starts with `from __future__ import annotations` and uses `typing` generics
  for Python 3.9 compatibility.
- No network access, no credentials, no offensive capability. Keep synthetic-only defaults.
- New code needs a test; detection rules need a synthetic scenario that fires them.

## Gotchas

- RFC 5737 documentation ranges are treated as **external** in `util.is_internal_ip`; they
  represent the public internet in synthetic data.
- Dedupe folds suppressed duplicates into `duplicate_count`; threshold and sequence rules
  count `1 + duplicate_count`. Do not "fix" this to count unique events only — it would
  hide brute-force patterns.
- `SecurityEvent.to_dict` must keep `synthetic: false` and `src_internal: false`; the
  `False`-omission special case excludes those keys on purpose.
- Redaction must stay idempotent and cannot be disabled. Every pattern is applied to every
  field. Identity/detection fields use stable pseudonyms (`<ID:name:digest>`) so distinct
  entities stay distinct; only exact `<REDACTED:...>` / `<HASH:...>` / `<ID:...>` placeholders
  are skipped, while arbitrary `<...>` values must still be scanned. Add positive,
  field-scope, output-path and idempotency tests for new patterns.
- Every CLI ingestion path requires `synthetic: true`; do not reintroduce
  `--allow-non-synthetic` or `--no-redact` opt-outs.
- `config/rules.json` mirrors the bundled rules; a test compares them, so update both.
- Reports are rendered from the report dict only; escape all dynamic text in HTML/Markdown.
