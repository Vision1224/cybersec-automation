# Security policy

## Supported versions

The `main` branch and the latest tagged release receive fixes.

## Reporting a vulnerability

Please report security issues privately to the maintainers through the repository's
private vulnerability reporting (GitHub Security Advisories) rather than a public issue.
Include the affected version, a minimal reproduction and the impact you observed.

Do not include real credentials, personal data or production logs in a report. Use the
synthetic generator or hand-crafted minimal events.

## Scope

In scope:

- defects that cause sensitive data to appear in artifacts despite redaction being enabled;
- rule-validation bypasses that silently disable detection;
- path traversal or unsafe file handling in the CLI;
- report injection (unescaped content in Markdown/HTML output).

Out of scope:

- detection efficacy against real-world adversaries (this is a synthetic demonstration);
- requests to add scanning, exploitation or other offensive capability;
- issues that require running against systems you do not own.

## Design commitments

- no network access at runtime;
- no credentials required or read;
- synthetic-only processing enforced on every CLI ingestion path, with no opt-out flag;
- redaction applied before artifacts are written and not disableable;
- deterministic, auditable rule evaluation.
