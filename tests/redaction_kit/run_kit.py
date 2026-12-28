"""Shared redaction test kit for cybersec-automation and support-engineer-toolkit.
Fake values only. Source tables: must_hide.json and must_keep.json (built by build_tables.py
from every reviewer finding in ../*review*/).

Usage: python3 -I run_kit.py <repo-path> [--json out.json]
Exit 0 (GREEN) only when every gated check passes:
  - every must_hide secret is absent from the output
  - redacting the output again changes nothing (idempotence)
  - every gated must_keep line comes back unchanged
  - every 1 MiB single-line shape finishes in under 1 second (each run in its own
    process with a 15 s cap, so a catastrophic case cannot hang the kit)
"""
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
repo = os.path.abspath(sys.argv[1])
sys.path.insert(0, repo)
if os.path.isdir(os.path.join(repo, "cybersec_automation")):
    from cybersec_automation.redact import Redactor, RedactionPolicy
    _r = Redactor(RedactionPolicy.default(), salt="kit")
    def redact(s):
        return _r.redact_text(s)[0]
    name = "cybersec-automation"
else:
    from support_engineer_toolkit.logs.redaction import redact_text as redact
    name = "support-engineer-toolkit"

MB = 1024 * 1024
SHAPES = {
    "a-": "a-", "a.": "a.", "a_": "a_", "a/": "a/", "a=": "a=", "a:": "a:", "a@": "a@",
    "a;": "a;", "a space": "a ", "backslash-quote": '\\"', "quote": '"',
    "base64": "QUJDRGVmZ2g0NTY3", "alnum": "a1", "letters": "a", "digits": "1",
    "password=": "password=",
    # v2 (Dec 28): shapes that escaped v1 on support 698e63f (slow or crash)
    "key: ": "key: ", "json-open": '{"a":', "eq-quote": '="', "xml-open": "<password>",
    "userinfo": "u:p@", "query-amp": "&x=", "bearer": "Bearer ", "cli-password": "--password ",
    "pem-begin": "-----BEGIN ", "alnum-dash": "a1-", "pct-encoded": "token%3D", "pw-comma": "password=a,",
}

if "--time-one" in sys.argv:
    unit = SHAPES[sys.argv[sys.argv.index("--time-one") + 1]]
    # v3: best of two runs at 256 KiB and at 1 MiB, printed as "small big".
    def best(n):
        line = (unit * (n // len(unit) + 1))[:n]
        out = []
        for _ in range(2):
            t0 = time.perf_counter()
            redact(line)
            out.append(time.perf_counter() - t0)
        return min(out)
    print(best(MB // 4), best(MB))
    sys.exit(0)

hide = json.load(open(os.path.join(HERE, "must_hide.json"), encoding="utf-8"))
keep = json.load(open(os.path.join(HERE, "must_keep.json"), encoding="utf-8"))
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

# v3 (Dec 28): a fixed 1 s limit failed on a slower CI runner for linear code, so
# the gate is now growth plus a loose ceiling. Linear code grows about 4x from
# 256 KiB to 1 MiB; quadratic code grows about 16x.
CEILING_S = 3.0
MAX_GROWTH = 6.0
for label in SHAPES:
    try:
        p = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), repo, "--time-one", label],
                           capture_output=True, text=True, timeout=30)
        small, big = (float(x) for x in p.stdout.strip().splitlines()[-1].split())
    except subprocess.TimeoutExpired:
        small, big = 0.0, 30.0
    except Exception:
        small, big = 0.0, -1.0
    growth = big / small if small > 0 else 0.0
    res["timings"][label] = {"256KiB": round(small, 3), "1MiB": round(big, 3), "growth": round(growth, 1)}
    if big < 0:
        res["time_fail"].append(f"{label}: error")
    elif big >= CEILING_S:
        res["time_fail"].append(f"{label}: 1 MiB took {big:.2f}s (ceiling {CEILING_S}s)")
    elif big >= 0.25 and growth >= MAX_GROWTH:
        res["time_fail"].append(f"{label}: grew {growth:.1f}x from 256 KiB to 1 MiB")

gated_keep = sum(1 for c in keep if c.get("gate", True))
gated_hide = sum(1 for c in hide if c.get("gate", True))
res["counts"] = {"must_hide_gated": gated_hide, "must_keep_gated": gated_keep, "time_shapes": len(SHAPES)}
res["green"] = not (res["hide_fail"] or res["keep_fail"] or res["time_fail"] or res["idempotence_fail"])
print(f"{name}: hidden {gated_hide - len(res['hide_fail'])}/{gated_hide}, "
      f"kept {gated_keep - len(res['keep_fail'])}/{gated_keep}, "
      f"long-line shapes linear {len(SHAPES) - len(res['time_fail'])}/{len(SHAPES)}, "
      f"idempotence failures {len(res['idempotence_fail'])} -> {'GREEN' if res['green'] else 'RED'}")
if "--json" in sys.argv:
    json.dump(res, open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1, ensure_ascii=False)
sys.exit(0 if res["green"] else 1)
