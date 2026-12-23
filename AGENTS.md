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
- Redaction must stay idempotent and must preserve `user`, `src_ip`, `event_type` and
  `event_id`. Add both a positive and an idempotency test for new patterns.
- `config/rules.json` mirrors the bundled rules; a test compares them, so update both.
- Reports are rendered from the report dict only; escape all dynamic text in HTML/Markdown.
