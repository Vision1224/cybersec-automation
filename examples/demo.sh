#!/usr/bin/env bash
# Offline end-to-end demonstration of the cybersec-automation toolkit.
# Uses only synthetic events committed in examples/events/.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/examples/output}"
mkdir -p "$OUT"

cd "$ROOT"

echo "== 1/4 validate detection rules =="
python3 -m cybersec_automation rules validate --rules config/rules.json

echo
echo "== 2/4 generate a fresh synthetic dataset (temporary, not part of the report) =="
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
python3 -m cybersec_automation generate \
  --scenario mixed --count 40 --seed 11 \
  -o "$TMP_DIR/generated-events.jsonl"
echo "  generated $(wc -l < "$TMP_DIR/generated-events.jsonl") records in a temporary directory"

echo
echo "== 3/4 run the full pipeline on the committed example dataset =="
python3 -m cybersec_automation run \
  -i examples/events/mixed.jsonl \
  --rules config/rules.json \
  --profile config/severity_profile.json \
  --redaction-config config/redaction_policy.json \
  --formats json,markdown,html \
  -o "$OUT"

echo
echo "== 4/4 show the worst incidents =="
python3 - "$OUT/report.json" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
for incident in report["incidents"]:
    print(f"  {incident['incident_id']}  {incident['severity']:<8}  {incident['title']}")
print()
print(f"  findings={report['summary']['findings_total']} "
      f"incidents={report['summary']['incidents_total']} "
      f"redactions={report['redaction']['total']}")
PY

echo
echo "Reports: $OUT/report.md and $OUT/report.html"
