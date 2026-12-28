"""Shared redaction test kit for cybersec-automation and support-engineer-toolkit.
Fake values only. Source tables: must_hide.json and must_keep.json (built by build_tables.py
from every reviewer finding in ../*review*/).

Usage: python3 -I run_kit.py <repo-path> [--json out.json]
Exit 0 (GREEN) only when every gated check passes:
  - every must_hide secret is absent from the output
  - redacting the output again changes nothing (idempotence)
  - every gated must_keep line comes back unchanged
  - every long-line shape passes kit_timing.judge(): planted secrets hidden at 64 KiB,
    256 KiB and 1 MiB, growth per step under 5x, fitted exponent under 1.2, and 1 MiB
    under 60x a reference loop timed on the same machine (each shape in its own
    process with a 60 s cap and its exit code checked)
"""
import importlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
repo = os.path.abspath(sys.argv[1])
sys.path.insert(0, repo)
if os.path.isdir(os.path.join(repo, "cybersec_automation")):
    from cybersec_automation.redact import RedactionPolicy, Redactor
    _r = Redactor(RedactionPolicy.default(), salt="kit")
    def redact(s):
        return _r.redact_text(s)[0]
    name = "cybersec-automation"
else:
    from support_engineer_toolkit.logs.redaction import redact_text as redact
    name = "support-engineer-toolkit"

MB = 1024 * 1024
sys.path.insert(0, HERE)
kit_timing = importlib.import_module("kit_timing")

with open(os.path.join(HERE, "must_hide.json"), encoding="utf-8") as _fh:
    hide = json.load(_fh)
with open(os.path.join(HERE, "must_keep.json"), encoding="utf-8") as _fh:
    keep = json.load(_fh)
res = {"repo": name, "hide_fail": [], "keep_fail": [], "keep_policy_changed": [],
       "time_fail": [], "idempotence_fail": [], "timings": {}}

for c in hide:
    out = redact(c["text"])
    if c["secret"] in out:
        (res["hide_fail"] if c.get("gate", True) else res.setdefault("known_limit_leaks", [])).append(c["label"])
    if redact(out) != out:
        res["idempotence_fail"].append(c["label"])
for c in keep:
    out = redact(c["text"])
    if out != c["text"]:
        (res["keep_fail"] if c.get("gate", True) else res["keep_policy_changed"]).append(c["text"])

failing_shapes = set()
for label in kit_timing.SHAPES:
    result, rc, err = kit_timing.run_shape(repo, label)
    res["timings"][label] = result if result is not None else {"error": err, "returncode": rc}
    fails = kit_timing.judge(label, result)
    if fails:
        failing_shapes.add(label)
    res["time_fail"].extend(fails)

gated_keep = sum(1 for c in keep if c.get("gate", True))
gated_hide = sum(1 for c in hide if c.get("gate", True))
res["counts"] = {"must_hide_gated": gated_hide, "must_keep_gated": gated_keep, "time_shapes": len(kit_timing.SHAPES)}
res["green"] = not (res["hide_fail"] or res["keep_fail"] or res["time_fail"] or res["idempotence_fail"])
print(f"{name}: hidden {gated_hide - len(res['hide_fail'])}/{gated_hide}, "
      f"kept {gated_keep - len(res['keep_fail'])}/{gated_keep}, "
      f"long-line shapes passing {len(kit_timing.SHAPES) - len(failing_shapes)}/{len(kit_timing.SHAPES)}, "
      f"idempotence failures {len(res['idempotence_fail'])} -> {'GREEN' if res['green'] else 'RED'}")
if "--json" in sys.argv:
    with open(sys.argv[sys.argv.index("--json") + 1], "w", encoding="utf-8") as _fh:
        json.dump(res, _fh, indent=1, ensure_ascii=False)
sys.exit(0 if res["green"] else 1)
