"""Kit v4 self-test: copies of a real support-engineer-toolkit checkout with an extra
delay added on EVERY call (no size threshold), so the time curve is exact at all
three sizes. Fake values only. Usage: python3 make_curves.py <support-repo> <out-dir>"""
import os
import shutil
import sys

real, out = sys.argv[1], sys.argv[2]
CURVES = {
    "linear_slow_1_2s": "time.sleep(1.2 * x)",                 # linear, should PASS
    "pow_1_25": "time.sleep(2.0 * x ** 1.25)",                 # should FAIL
    "pow_1_2_small": "time.sleep(0.6 * x ** 1.2)",             # borderline
    "quad_quarter_s": "time.sleep(0.24 * x ** 2)",             # should FAIL
    "quad_tenth_s": "time.sleep(0.10 * x ** 2)",               # should FAIL
    "fixed_1s_plus_quad": "time.sleep(1.0 + 1.9 * x ** 2)",    # should FAIL
    "fixed_0_5s_plus_quad_small": "time.sleep(0.5 + 0.3 * x ** 2)",  # should FAIL
    "constant_2_9s": "time.sleep(2.9)",                        # should FAIL (ceiling)
    "fixed_0_3s_linear": "time.sleep(0.3 + 0.3 * x)",          # linear + fixed, should PASS
}
for name, body in CURVES.items():
    dst = os.path.join(out, name)
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(real, dst, ignore=shutil.ignore_patterns(".git"))
    with open(os.path.join(dst, "support_engineer_toolkit", "logs", "redaction.py"), "a", encoding="utf-8") as f:
        f.write(f"""

# --- kit v4 self-test curve: {name} ---
import time as _t
_orig_redact_text = redact_text
def redact_text(text, *a, **k):
    time = _t; x = len(text) / 1048576
    if len(text) > 50000:
        {body}
    return _orig_redact_text(text, *a, **k)
""")
    print("built", dst)
