#!/usr/bin/env bash
# Offline end-to-end demonstration of the cybersec-automation toolkit.
# Uses only synthetic events committed in examples/events/.
#
# Usage:
#   bash examples/demo.sh                  # regenerate examples/output
#   bash examples/demo.sh /tmp/out         # write artifacts elsewhere
#   bash examples/demo.sh --check          # verify examples/output is reproducible
#
# SOURCE_DATE_EPOCH is pinned so report timestamps - and therefore the whole
# artifact set - are byte-for-byte reproducible across runs and checkouts.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK=0
if [[ "${1:-}" == "--check" ]]; then
  CHECK=1
  shift
fi

OUT="${1:-$ROOT/examples/output}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1797757200}"  # 2026-12-20T09:00:00Z

cd "$ROOT"

TMP_DIR=""
cleanup() {
  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then rm -rf "$TMP_DIR"; fi
}
trap cleanup EXIT

if [[ "$CHECK" == "1" ]]; then
  TMP_DIR="$(mktemp -d)"
  OUT="$TMP_DIR"
fi
mkdir -p "$OUT"

echo "== 1/5 validate detection rules =="
python3 -m cybersec_automation rules validate --rules config/rules.json

echo
echo "== 2/5 generate a fresh synthetic dataset (temporary, not part of the report) =="
GEN_DIR="$(mktemp -d)"
python3 -m cybersec_automation generate \
  --scenario mixed --count 40 --seed 11 \
  -o "$GEN_DIR/generated-events.jsonl"
echo "  generated $(wc -l < "$GEN_DIR/generated-events.jsonl") records in a temporary directory"
rm -rf "$GEN_DIR"

echo
echo "== 3/5 run the full pipeline on the committed example dataset =="
python3 -m cybersec_automation run \
  -i examples/events/mixed.jsonl \
  --rules config/rules.json \
  --profile config/severity_profile.json \
  --redaction-config config/redaction_policy.json \
  --formats json,markdown,html \
  -o "$OUT"

echo
echo "== 4/5 show the worst incidents =="
python3 - "$OUT/report.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    report = json.load(handle)
for incident in report["incidents"]:
    print(f"  {incident['incident_id']}  {incident['severity']:<8}  {incident['title']}")
print()
print(f"  findings={report['summary']['findings_total']} "
      f"incidents={report['summary']['incidents_total']} "
      f"redactions={report['redaction']['total']}")
PY

echo
echo "== 5/5 verify artifacts (JSON parses, HTML is script-free and escaped) =="
python3 - "$OUT" <<'PY'
import json
import pathlib
import sys

out = pathlib.Path(sys.argv[1])
for path in sorted(out.glob("*.json")):
    with path.open(encoding="utf-8") as handle:
        json.load(handle)
for path in sorted(out.glob("*.jsonl")):
    for line in path.read_text(encoding="utf-8").splitlines():
        json.loads(line)
html = (out / "report.html").read_text(encoding="utf-8")
assert html.startswith("<!DOCTYPE html>"), "report.html is not an HTML document"
assert "Content-Security-Policy" in html, "report.html lost its CSP meta tag"
assert "<script" not in html.lower(), "report.html contains a script element"
assert "<table" in html and "<caption" in html, "report.html lost accessible tables"
assert "\x00" not in html, "report.html contains NUL bytes"
for path in sorted(out.iterdir()):
    path.read_text(encoding="utf-8")
print("  JSON/JSONL parse, HTML structure and UTF-8 encoding verified")
PY

if [[ "$CHECK" == "1" ]]; then
  echo
  echo "== reproducibility check against examples/output =="
  if diff -ru "$ROOT/examples/output" "$OUT"; then
    echo "  reproducible: regenerated artifacts are byte-identical to examples/output"
  else
    echo "  NOT reproducible: examples/output differs from a fresh run" >&2
    exit 1
  fi
fi

echo
echo "Reports: ${OUT#"$ROOT/"}/report.md and ${OUT#"$ROOT/"}/report.html"
