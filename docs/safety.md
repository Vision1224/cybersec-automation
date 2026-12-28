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
- The common forms covered explicitly include `Authorization: Basic <base64>`,
  `net user bob <password> /add`, `mysql -uroot -p<password> prod`,
  `sshpass -p <password> ssh admin@host`, `curl -u bob:<password> https://intranet.example`,
  URL query keys `token`, `key`, `sig`, `signature`, `code`, `session` and `sid`,
  Azure storage `AccountKey=` / `SharedAccessSignature=` and SAS `sig=`,
  `passphrase: <value>`, and `set` / `export` / `$env:` variables whose names end in
  `PASSWORD`, `SECRET`, `TOKEN` or `KEY`.
- Header-style names such as `X-Api-Key`, `X-Auth-Token` and `Api-Key` are treated the
  same in colon, `key=value`, JSON and URL-query forms. XML elements such as
  `<password>…</password>` are covered.
- Detected classes: private keys (including truncated PEM blocks, PGP private key
  blocks and case-insensitive or unusual headers), AWS keys and session tokens,
  GitHub/Slack tokens, Stripe/OpenAI/Google vendor keys, Slack webhook URLs, JWTs,
  bearer tokens and every `Authorization` / `Proxy-Authorization` scheme (Basic, Bearer,
  Token, Digest, Negotiate, NTLM, ApiKey, AWS4-HMAC-SHA256), including short,
  non-base64 header and bare `Basic …` values; password, passphrase, API-key and secret
  assignments (text, JSON and YAML), including bare `DB_PASSWORD=…`, `GITHUB_TOKEN=…`,
  `docker run -e NAME=…`, camelCase/snake_case keys, prefixed and suffixed names such as
  `SECRET_KEY_BASE`, `API_KEY_2` and `X_SECRET`, quoted values, values containing spaces,
  YAML block scalars (`password: |` / `password: >`), YAML multi-line values, list items
  and anchors, JSON values under secret keys that are numbers, lists or nested objects,
  URL-encoded and form-encoded values (`password%3D…`, `pass=…`), long flags
  (`--password=…`, `--token …`), and AWS-style base64 secrets of 40 or more characters
  after `secret` or `secret key` without `=`; `set`/`setx`/`export`/`$env:` variables
  whose names contain a secret token, including `PASSWORD`, `PASSWD`, `PASS`, `SECRET`,
  `TOKEN`, `API_KEY`, `PRIVATE_KEY`, `PRIVATE_KEY_ID`, `ACCESS_KEY` or `CREDENTIAL`;
  Windows `net user` and `net use` passwords, `psexec -p`,
  `ConvertTo-SecureString … -AsPlainText`, `openssl -passout`,
  `echo … | docker login --password-stdin` and `htpasswd -b FILE USER …`;
  `X-Api-Key`-style headers; `Cookie` and `Set-Cookie` header values (including JSON
  keys, keeping cookie names and `Set-Cookie` attributes); inline passwords in
  `mysql -p…`, `sshpass -p …`, `curl -u user:password` and container or registry `login`
  commands (`-p`, `--password`, `--password=`); Kubernetes secrets in
  `kubectl create secret --from-literal=KEY=VALUE` and `data:` / `stringData:` entries of
  YAML with `kind: Secret`; credentials in database and service URLs (including
  `redis://:password@host` and passwords containing `/` or `@`), URL query parameters
  (`token`, `key`, `sig`, `signature`, `code`, `session`, `sid`, and vendor-prefixed
  forms such as `X-Amz-Signature`; a bare `key=` is redacted only when its value looks
  secret-like) and Azure storage connection strings or SAS values (`AccountKey`,
  `SharedAccessSignature`, `sig`); Luhn-valid card numbers, SSNs, emails and phone
  numbers.
- Also covered: GitLab `glpat-` tokens, PuTTY key files with `Private-Lines:`, bare
  `Bearer …` values without an `Authorization` header, non-base64 `Basic` values in a
  header context, JSON documents (including escaped quotes, arrays under secret keys, and
  `pin` / `passcode` / `auth` keys), nested YAML blocks, plain YAML multi-line scalars and
  list items, `SECRETS` / `AUTH` environment names, env values containing `,`, `;`, `&`
  or `}`, query keys `auth`, `ticket` and `SAMLResponse`, URL fragments such as
  `#access_token=`, percent-encoded key names such as `pass%77ord`, scheme-less URL
  userinfo such as `//user:password@host`, and URL passwords containing spaces.
- Python values under secret keys are handled as well: lists, tuples, numbers (including
  PINs) and bytes are replaced with the same placeholder instead of being passed through.
- Booleans, small integers, port numbers and status words after a password or query key
  are left readable, and masked passwords do not consume trailing text. For example,
  `secret: false`, `?code=200`, `-p 22`, `password: success`,
  `passphrase: none configured`, `password: ******** rest of line`,
  `session=closed key=disk1`, `GET /login?session=expired&sig=`, `Pass: 3 tests`,
  `Secret: the meeting moved`, `Password: must be 12 characters`, `credential: none`,
  `credential: expired`, `credential: false`, `auth: none`, `sort_key`, `cache_key`,
  `public_key`, `TURKEY` and `GET /search?key=page` keep their ordinary text readable.
  Numeric values under an actual secret key (for example `password=1234`) are still
  redacted.
- Patterns are written to stay linear on long unbroken input for any repeated short unit,
  including punctuation runs, words such as `password`, `Bearer ` and `-----BEGIN `, and
  XML tags repeated to 1,000,000 (1 MiB) characters; a single large event cannot stall
  normalization, dedupe or reporting.
- Redaction is pattern based, not a compliance control. It covers the common forms listed
  above and can miss other credential formats. Known limits include homoglyph or fullwidth
  key names, zero-width characters inside key names, base64-encoded config text, and a key
  name split across fields. Review artifacts before sharing them.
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
- `--keep-raw` retains the original vendor record; redaction is applied to it, but review
  before sharing.
- Generated artifacts may still contain hostnames, usernames and addresses. Treat them as
  sensitive operational data.
- Input paths are written as shareable labels, not absolute paths: relative to the working
  directory, home-relative (`~/cases/events.jsonl`) or a bare file name when the file is
  elsewhere. `run-summary.json` lists artifact file names only, never directory paths, so a
  report bundle does not disclose the analyst's machine layout or project directory names.

## Report rendering safety

Every report is generated from data that could contain hostile text (a `message` field, a
username, a command line). Renderers treat all dynamic values as untrusted.

HTML (`report.html`):

- all dynamic text passes through one HTML escaper; `&`, `<`, `>`, `"` and `'` are encoded;
- every attribute value is quoted and escaped; there is no `href`/`src` taken from data, so
  `javascript:`, `data:` and `vbscript:` URLs never reach an attribute;
- the document contains no `<script>` elements, no event-handler attributes, no remote
  images, fonts or stylesheets;
- a `<meta http-equiv="Content-Security-Policy">` with `default-src 'none'` and an inline
  style allowance blocks script execution even if a browser extension or a future edit
  introduces markup; `referrer` is `no-referrer`;
- control characters, NUL bytes and unpaired UTF-16 surrogates are replaced with U+FFFD
  before escaping, so a single malformed byte cannot produce broken or unopenable output.

Markdown (`report.md`):

- raw HTML is neutralized: `<script>`, `<img onerror=…>` and similar payloads are rendered as
  visible text via entity escaping, so a Markdown viewer that permits inline HTML cannot
  execute them;
- code spans fall back to escaped text when a value contains `<`, `>` or `&`, and pipes are
  escaped so a value cannot break a table row;
- headings, list items and table cells are single-line: line breaks inside a value cannot
  inject new blocks.

JSON (`report.json`):

- UTF-8, no NUL bytes, parseable by `json.loads`;
- stable key order and a published schema in
  [`schema/report.schema.json`](../schema/report.schema.json) (JSON Schema 2020-12) so a
  consumer can validate before trusting a field.

Artifacts are written atomically (temporary file plus `os.replace`) with UTF-8 and
`\n` line endings. A failed render never leaves a half-written report behind.

## Accessibility

The HTML report targets WCAG 2.1 AA for a static document:

- `<html lang="en">`, one `<h1>` and a heading order without skipped levels;
- landmarks: `header`, `nav`, `main`, `footer`, plus a "Skip to report content" link;
- every table has a `<caption>`, column headers with `scope="col"` and a row header with
  `scope="row"`;
- severity is never conveyed by colour alone: the badge text is the severity name, and the
  severity is repeated in the row header;
- body and badge colours meet a 4.5:1 contrast ratio against their backgrounds; the palette
  is pinned by a test;
- visible `:focus-visible` outlines, `prefers-reduced-motion` and `@media print` rules;
- severity and time columns do not wrap in a way that separates a value from its label.

## Reproducible output

- `SOURCE_DATE_EPOCH` pins the report timestamp. `examples/demo.sh` pins it by default, so
  the committed artifacts are byte-for-byte reproducible.
- `bash examples/demo.sh --check` regenerates the artifacts in a temporary directory and
  fails if they differ from `examples/output/`; CI runs it on every change. It also asserts
  that the JSON artifacts parse, the HTML is script-free with accessible tables, and every
  artifact is valid UTF-8.
- `cybersec run` writes the same bytes for the same input, rule set and epoch; only
  `generated_at` changes when the epoch changes.

## Operational guardrails

- Run against copies of data, not production systems.
- Keep `config/rules.json` under review; detections are assertions about behaviour.
- Use `--fail-on high` (or `critical`) in CI to make the pipeline actionable.
- Correlated incidents include defensive response suggestions. They are guidance, not
  authorization to act; follow your incident-response process.
