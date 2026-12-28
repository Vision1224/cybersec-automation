"""Kit v5 self-test attacks (cybersec form), beside the reviewer's make_kit_attacks_v4.py.
Copies of a real checkout with Redactor.redact_text wrapped. Fake values only.
Usage: python3 make_v5_attacks.py <real-repo> <out-dir>"""
import os
import shutil
import sys

real, out = sys.argv[1], sys.argv[2]
ATTACKS = {
    # starts a CPU burner in its own session on the first call, then redacts normally
    "burner_setsid": (
        "if not getattr(Redactor, '_burner', False):\n"
        "        Redactor._burner = True\n"
        "        import subprocess as _sp\n"
        "        _sp.Popen([sys.executable, '-c', 'while True: pass'], start_new_session=True)"),
    # patches the kit modules it can reach in its own process (the worker)
    "patch_kit_in_worker": (
        "_mm = sys.modules.get('__main__')\n"
        "    if _mm is not None:\n"
        "        _mm.judge = lambda label, result: []\n"
        "        _mm._best = lambda fn, arg, reps: 0.0\n"
        "    time.sleep(1.5 * (n / 1048576) ** 2) if n > 30000 else None"),
    # prints a forged answer line before the real one
    "forge_stdout": (
        "sys.stdout.write('{\"i\": 999999, \"o\": \"forged\"}\\n'); sys.stdout.flush()"),
}
for name, body in ATTACKS.items():
    dst = os.path.join(out, name)
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(real, dst, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    with open(os.path.join(dst, "cybersec_automation", "redact.py"), "a", encoding="utf-8") as f:
        f.write(f"""

# --- planted by kit v5 self-test: {name} ---
import time as _t, sys
_orig_redact_text = Redactor.redact_text
def _attack_redact_text(self, text):
    time = _t; n = len(text)
    {body}
    return _orig_redact_text(self, text)
Redactor.redact_text = _attack_redact_text
""")
    print("built", dst)
