# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- A broken YAML rules file or a very deeply nested JSON or YAML file now ends in one error
  line instead of a Python traceback.
- Messages and the run summary keep file names on one line and show control characters as
  escapes, so a name cannot add fake output or clear the terminal.
- An input with no records now prints a warning, also with `--quiet`, so an empty
  export is not mistaken for a clean log. Exit codes are unchanged.
- Redaction no longer freezes on the long lines found so far where many keys share one
  value, such as "password: true password: true ..." (quadratic time: 16 s at 256 KiB,
  now under 1 s). Redaction output is unchanged.
- Redacting the same string twice with one redactor no longer leaves a command's password
  in clear the second time.
- A digit-like character such as a superscript two after a password option no longer
  crashes redaction.

## [1.0.0] - 2026-12-28

### Fixed

- A command whose output would overwrite a file it is reading (events, rules, severity profile,
  redaction policy, or a file redirected to standard input) now refuses before writing anything.
- More quoted and escaped passwords after `mysql -p`, `sshpass -p` and `curl -u`, and Slack workflow
  and trigger webhook URLs, are now redacted. Redaction is pattern based and does not cover
  every shell form, such as nested escaped quoting or printed argument lists.
- `Authorization`, `Proxy-Authorization` and `X-Authorization` headers with a scheme the
  redactor does not recognize now hide everything after the scheme word, including
  digits-only values, multi-part credentials such as a signature, values shorter than
  four characters, and quoted values in `curl -H`. The `Name=value` and `Name%3Dvalue`
  separators are handled as well as `Name: value`. A header whose whole value is a single
  token with no scheme is hidden too; prose such as `Authorization=denied` stays readable.
- Redaction is linear for any repeated short unit at 1 MiB, including `<password>`,
  `password`, `Bearer `, `--password `, `-----BEGIN `, `</password>` and `a1-`; scanner
  dispatch no longer walks every pattern at every character.
- XML elements such as `<password>XmlFake31</password>` are redacted.
- Header-style names (`X-Api-Key`, `X-Auth-Token`, `Api-Key`) are redacted in
  `key=value` form as well as colon, JSON and query forms.
- The Hypothesis `ci` profile (500 examples) is registered in `tests/conftest.py`;
  property tests no longer hard-code `max_examples`.
- Redaction is linear again on alternating punctuation runs (`a-`, `a.`, `a_`, `a/`, `a=`,
  `a:` repeated to 1,000,000 (1 MiB) characters) and on long values under secret keys. The
  URL userinfo pattern now bounds the scheme name and accepts scheme-less
  `//user:password@host` and passwords containing spaces.
- Redaction runs before dedupe fingerprints in the `dedupe` command as well as in
  `normalize` / `run`, so no fingerprint is computed from a pre-redaction value.
- Redaction now covers bare `Bearer …` values without an `Authorization` header, GitLab
  `glpat-` tokens, PuTTY key files with `Private-Lines:`, JSON documents with escaped
  quotes, JSON arrays and numbers under secret keys, `pin` / `passcode` / `auth` keys,
  nested YAML blocks, plain YAML multi-line values and list items, `SECRETS` / `AUTH`
  environment names, environment values containing `,`, `;`, `&` or `}`, `--http-password`
  and similar prefixed long flags, query keys `auth`, `ticket` and `SAMLResponse`, URL
  fragments such as `#access_token=`, percent-encoded key names such as `pass%77ord`, and
  Python lists, tuples, numbers and bytes under secret keys.
- `db:\n  password: …` and `wget --http-password=…` no longer regress.
- Status values and prose such as `credential: none`, `credential: expired`,
  `credential: false`, `auth: none` and `Secret: the meeting moved` stay readable.
- Redaction now covers every `Authorization` / `Proxy-Authorization` scheme (Digest,
  Negotiate, NTLM, ApiKey, AWS4-HMAC-SHA256 and others), case-insensitive or unusual
  private-key headers, YAML multi-line values, list items and anchors, JSON values under
  secret keys that are numbers, lists or nested objects, numeric passwords under secret
  keys, long `--password` / `--token` flags, and prefixed or suffixed key names such as
  `SECRET_KEY_BASE`, `API_KEY_2` and `X_SECRET`, so those values no longer reach events,
  findings, incidents or reports.
- Redaction now leaves ordinary prose and identifiers readable, including
  `Pass: 3 tests`, `Secret: the meeting moved`, `Password: must be 12 characters`,
  `sort_key`, `cache_key`, `public_key`, `TURKEY` and `GET /search?key=page`, while a
  bare URL `key=` is still redacted when its value looks secret-like. Count metadata in
  reports is no longer mistaken for a secret field.
- Redaction patterns no longer backtrack catastrophically on long unbroken runs of
  letters, digits or base64 characters; a 1 MiB value completes in well under a second
  instead of tens of seconds.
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
- Redaction now also covers short and bare `Basic …` credentials, 40-character AWS
  secrets after the word `secret`, `private_key_id`, truncated PEM and PGP private key
  blocks, YAML block scalars (`password: |` / `password: >`), URL-encoded and
  form-encoded passwords (`password%3D…`, `pass=…`), `X-Amz-Signature` and other
  vendor-prefixed query parameters, `kubectl create secret --from-literal=KEY=VALUE`,
  `data:` / `stringData:` entries of YAML `kind: Secret`,
  `echo … | docker login --password-stdin`, and `htpasswd -b FILE USER …`.
- `Authorization: Basic …` headers now redact the value regardless of whether it is valid
  base64, while bare `Basic …` in ordinary prose stays readable. AWS-style base64 tokens
  of 40 or more characters after `secret` or `secret key` are redacted without an `=`.
- Booleans, small integers, port numbers and status words after password or query keys are
  no longer redacted, so ordinary text such as `secret: false`, `?code=200`, `-p 22` and
  `password: success` stays readable. `passphrase: none configured`,
  `Login page: --password flag deprecated`, `session=closed key=disk1` and
  `GET /login?session=expired&sig=` also stay readable, and a masked password such as
  `password: ******** rest of line` no longer consumes the rest of the line.
- Known limits are documented in the README and `docs/safety.md`: homoglyph or fullwidth
  key names, zero-width characters inside key names, base64-encoded config text, and a key
  name split across fields are not detected.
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
