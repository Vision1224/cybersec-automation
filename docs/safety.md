# Safety, privacy and responsible use

## Defensive-only scope

This project exists to demonstrate defensive security engineering:

- it parses local telemetry, scores it, applies detection rules and writes reports;
- it does not scan hosts, open sockets, brute force, exploit, persist, exfiltrate or
  generate payloads;
- detection content is limited to recognizing simulated attacker behaviour in synthetic
  logs (for example repeated failed logins or an audit-logging change).

Nothing in the repository should be repurposed as an offensive tool. Do not point the
normalizer at data you are not authorized to process.

## Synthetic data policy

- The generator uses RFC 5737 documentation ranges (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`), RFC 1918 private space and reserved
  `example.com` domains.
- Every generated record carries `"synthetic": true`.
- `normalize`, `dedupe`, `classify`, `detect` and `run` all reject records without the
  marker. There is no opt-out flag. The marker is a scope guard, not proof of provenance.
- Committed example events are synthetic; committed sample reports derive from them.

## Redaction

Redaction is applied during normalization, before artifacts are written.

- Default mode is `mask`; `hash` and `partial` are available.
- Detected classes: private keys, AWS keys, GitHub/Slack tokens, JWTs, bearer tokens,
  password/API-key assignments (text and JSON key/value), database URLs with credentials,
  Luhn-valid card numbers, SSNs, emails and phone numbers.
- Identity and detection fields (`user`, `src_ip`, `event_type`, `event_id`, process
  names) apply every sensitive pattern. PII values there are replaced with stable
  pseudonyms (`<ID:email:…>`, `<ID:ipv4:…>`) so findings stay actionable and distinct
  entities stay distinct; credentials are masked/hashed as elsewhere.
- Redaction cannot be disabled through the CLI or a policy file; only exact placeholders
  produced by the redactor are treated as already redacted.
- All report, artifact and diagnostic paths are redacted, including chained CLI commands,
  re-rendered reports and CLI error messages.
- `generate` is an input simulator and deliberately embeds fake credentials/PII in synthetic
  raw records; no real data is involved and downstream commands redact those values.
- IP redaction is opt-in because addresses are core detection evidence.
- Redaction is best-effort pattern matching, not a compliance control. It can miss
  domain-specific secrets. Review `report.redaction.counts` and sample artifacts before
  sharing a report outside your team.
- Hash mode without a salt produces reproducible digests. Supply a secret salt
  (`--salt` or `CYBERSEC_REDACT_SALT`) when pseudonyms must not be guessable.

## Data handling

- No network access at runtime; reports are local files.
- HTML reports are self-contained, script-free and escaped, so they can be opened offline.
- `--keep-raw` retains the original vendor record; redaction is applied to it, but review
  before sharing.
- Generated artifacts may still contain hostnames, usernames and addresses. Treat them as
  sensitive operational data.

## Operational guardrails

- Run against copies of data, not production systems.
- Keep `config/rules.json` under review; detections are assertions about behaviour.
- Use `--fail-on high` (or `critical`) in CI to make the pipeline actionable.
- Correlated incidents include defensive response suggestions. They are guidance, not
  authorization to act; follow your incident-response process.
