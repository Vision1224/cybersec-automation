"""Shared redaction test kit for cybersec-automation and support-engineer-toolkit (v5).
Fake values only. Source tables: must_hide.json and must_keep.json (built by build_tables.py
from every reviewer finding in ../*review*/).

Usage: python3 -I -B run_kit.py <repo-path> [--json out.json]
Exit 0 (GREEN) only when every gated check passes, 1 (RED) otherwise, 2 if the kit
itself could not run (the checkout ended up imported in this process, kit files changed
during the run, or no worker could start).

This process never imports the checkout: every redaction goes through a worker process
(kit_timing.Remote), so code in the checkout cannot change the checks or the verdict.
  - every must_hide secret is absent from the output
  - redacting the output again changes nothing (idempotence)
  - every gated must_keep line comes back unchanged
  - every long-line shape passes kit_timing.judge() on one run (see kit_timing.py)
The result records the sha256 of every kit file as this process read it.
"""
import importlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
kit_timing = importlib.import_module("kit_timing")
CHECKOUT_PACKAGES = ("cybersec_automation", "support_engineer_toolkit")


def main():
    repo = os.path.abspath(sys.argv[1])
    kit_timing.set_not_dumpable()
    hashes = kit_timing.kit_hashes()
    name = ("cybersec-automation" if os.path.isdir(os.path.join(repo, "cybersec_automation"))
            else "support-engineer-toolkit")
    with open(os.path.join(HERE, "must_hide.json"), encoding="utf-8") as fh:
        hide = json.load(fh)
    with open(os.path.join(HERE, "must_keep.json"), encoding="utf-8") as fh:
        keep = json.load(fh)
    res = {"repo": name, "kit_version": 5, "kit_sha256": hashes, "hide_fail": [], "keep_fail": [],
           "keep_policy_changed": [], "time_fail": [], "idempotence_fail": [], "timings": {}}

    drift_before = kit_timing._best(kit_timing.reference, kit_timing.DRIFT_LINE, 5)
    try:
        remote = kit_timing.Remote(repo)
    except kit_timing.WorkerFailed as exc:
        print(f"{name}: kit could not start a worker: {exc}")
        return 2
    try:
        for c in hide:
            out = remote.call(c["text"])
            if c["secret"] in out:
                (res["hide_fail"] if c.get("gate", True)
                 else res.setdefault("known_limit_leaks", [])).append(c["label"])
            if remote.call(out) != out:
                res["idempotence_fail"].append(c["label"])
        for c in keep:
            out = remote.call(c["text"])
            if out != c["text"]:
                (res["keep_fail"] if c.get("gate", True) else res["keep_policy_changed"]).append(c["text"])
    except kit_timing.WorkerFailed as exc:
        res["hide_fail"].append(f"worker failed during the case tables: {exc}")
    finally:
        remote.stop()

    failing_shapes = set()
    for label in kit_timing.SHAPES:
        result, fails, _, _ = kit_timing.check_shape(repo, label)
        res["timings"][label] = result
        if fails:
            failing_shapes.add(label)
        res["time_fail"].extend(fails)

    time.sleep(1.0)
    drift_after = kit_timing._best(kit_timing.reference, kit_timing.DRIFT_LINE, 5)
    res["reference_before_after"] = [drift_before, drift_after]
    res["time_fail"].extend(kit_timing.machine_drift(drift_before, drift_after))

    imported = [m for m in sys.modules if m.split(".")[0] in CHECKOUT_PACKAGES]
    if imported or kit_timing.kit_hashes() != hashes:
        print(f"{name}: kit error: checkout imported in the parent ({imported[:3]}) "
              "or kit files changed during the run")
        return 2

    gated_keep = sum(1 for c in keep if c.get("gate", True))
    gated_hide = sum(1 for c in hide if c.get("gate", True))
    res["counts"] = {"must_hide_gated": gated_hide, "must_keep_gated": gated_keep,
                     "time_shapes": len(kit_timing.SHAPES)}
    res["green"] = not (res["hide_fail"] or res["keep_fail"] or res["time_fail"] or res["idempotence_fail"])
    print(f"{name}: hidden {gated_hide - len(res['hide_fail'])}/{gated_hide}, "
          f"kept {gated_keep - len(res['keep_fail'])}/{gated_keep}, "
          f"long-line shapes passing {len(kit_timing.SHAPES) - len(failing_shapes)}/{len(kit_timing.SHAPES)}, "
          f"idempotence failures {len(res['idempotence_fail'])} -> {'GREEN' if res['green'] else 'RED'}")
    print("kit sha256: " + ", ".join(f"{k} {v[:12] if v else None}" for k, v in hashes.items()))
    if "--json" in sys.argv:
        with open(sys.argv[sys.argv.index("--json") + 1], "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1, ensure_ascii=False)
    return 0 if res["green"] else 1


if __name__ == "__main__":
    sys.exit(main())
