"""Long-line timing gate for the shared redaction test kit (v4). Fake values only.

Child mode (one shape, run in its own process):
    python3 -I kit_timing.py <repo-path> <shape-label>
prints one JSON line: {"t": [t64k, t256k, t1m], "ref": r, "secret_ok": [...]}.

Rules (judge()), each checked per shape (check_shape() times a shape once more when
it fails on timing alone, and judges the second run):
  - the child exits 0 and prints its JSON line (no crash, no hang past the cap)
  - timing uses the plain repeated shape and the same shape ending in keywords
    (the slower of the two counts); then a copy with three fake secrets
    (start, middle, end) is redacted at each size and none may survive, so a
    redactor that skips long lines fails
  - growth from 64 KiB to 256 KiB and from 256 KiB to 1 MiB must each stay under
    MAX_STEP_GROWTH (linear code grows about 4x per step)
  - the fitted exponent of the size-dependent part, from the differences between
    the three sizes, must stay under MAX_EXPONENT, so a fixed cost cannot hide
    quadratic growth (a fixed cost cancels out in the differences)
  - the time at every size must stay under CEILING_FACTOR times a linear pure-Python
    reference timed on the same line in the same process, so the ceiling follows the
    machine and a large fixed cost fails at the smallest size
"""
import json
import math
import os
import sys
import time

SIZES = (64 * 1024, 256 * 1024, 1024 * 1024)
REPS = (3, 3, 2)
MAX_STEP_GROWTH = 5.0      # 4x is linear; n^1.16 reaches 5x per 4x step
MAX_EXPONENT = 1.2         # fitted on the differences between sizes
CEILING_FACTOR = 60.0      # times the reference scan, at every size
MIN_CEILING_S = 0.05        # below this, process and timer noise dominate
MIN_TIME_FOR_GROWTH = 0.02  # seconds; below this, timer noise dominates
MIN_DIFF_FOR_FIT = 0.03     # seconds
CHILD_TIMEOUT_S = 60
SIZE_BUDGET_S = 8.0      # stop growing the line once one size takes this long

SHAPES = {
    # v1
    "a-": "a-", "a.": "a.", "a_": "a_", "a/": "a/", "a=": "a=", "a:": "a:", "a@": "a@",
    "a;": "a;", "a space": "a ", "backslash-quote": '\\"', "quote": '"',
    "base64": "QUJDRGVmZ2g0NTY3", "alnum": "a1", "letters": "a", "digits": "1",
    "password=": "password=",
    # v2 (Dec 28): escaped v1 on support 698e63f (slow or crash)
    "key: ": "key: ", "json-open": '{"a":', "eq-quote": '="', "xml-open": "<password>",
    "userinfo": "u:p@", "query-amp": "&x=", "bearer": "Bearer ", "cli-password": "--password ",
    "pem-begin": "-----BEGIN ", "alnum-dash": "a1-", "pct-encoded": "token%3D", "pw-comma": "password=a,",
    # v4 (Dec 28): quadratic on cybersec f45005d (independent review)
    "digit-dot": "1.", "digit-dash": "1-", "plus-digit-space": "+1 ", "jwt-head": "eyJa.",
    # v4: neighbours of those, so the fix is general
    "digit-colon": "1:", "digit-e": "1e", "hex-prefix": "0x", "minus-digit": "-1",
    "alnum-dot": "a1.", "jwt-dot2": "eyJa.b.", "digit-comma": "1,",
    # v4 (Dec 28): slow only once the line holds a keyword (cybersec, support)
    "lt": "<", "lt-slash": "</", "backtick-lt-amp": "`<&", "dot-quote-mysql": ".'mysql -p",
    "curl-word": "curl ", "query-slash": "#//",
}

PLANT = " ;; password=KitLongFake{tag}9 ;; "
KEYWORD_TAIL = " token secret password"


def build_line(unit, n):
    """A line of about n characters: the unit repeated, with three fake secrets."""
    body = (unit * (n // len(unit) + 1))[:n]
    third = len(body) // 2
    return (PLANT.format(tag="S") + body[:third] + PLANT.format(tag="M")
            + body[third:] + PLANT.format(tag="E"))


def timing_lines(unit, n):
    """The two lines timed per size: the plain shape, and the shape ending in a
    keyword, so a redactor that returns early on lines without keywords still has
    to scan the whole shape. The keyword is last so it cannot swallow the shape."""
    body = (unit * (n // len(unit) + 1))[:n]
    return body, body[: n - len(KEYWORD_TAIL)] + KEYWORD_TAIL


def reference(s):
    """A linear pure-Python scanner pass over the line: index each character, test
    it with str methods and set membership, and build the output. It does the same
    kind of work a hand-written redaction scanner does, so the ratio between them
    stays close across Python versions (a bare counting loop did not: 3.11 ran it
    twice as fast relative to real scanners as 3.13 did)."""
    out = []
    append = out.append
    for i in range(len(s)):
        ch = s[i]
        if ch.isalnum() or ch in "_-.":
            append(ch)
        elif ch in " \t":
            append(" ")
        else:
            append(ch)
    return "".join(out)


def _load_redactor(repo):
    sys.path.insert(0, repo)
    if os.path.isdir(os.path.join(repo, "cybersec_automation")):
        from cybersec_automation.redact import RedactionPolicy, Redactor
        r = Redactor(RedactionPolicy.default(), salt="kit")
        return lambda s: r.redact_text(s)[0]
    from support_engineer_toolkit.logs.redaction import redact_text
    return redact_text


def child(repo, label):
    f = _load_redactor(repo)
    unit = SHAPES[label]
    times, secret_ok = [], []
    # Time the shape without a planted secret: a plant could make a redactor treat the
    # rest of the line as one value and skip the slow part.
    for n, reps in zip(SIZES, REPS):
        best = 0.0
        for line in timing_lines(unit, n):
            one = _timed(f, line)
            if one <= SIZE_BUDGET_S:
                for _ in range(reps - 1):
                    one = min(one, _timed(f, line))
            best = max(best, one)
        times.append(best)
        print(json.dumps({"partial": True, "t": times}), flush=True)
        if best > SIZE_BUDGET_S:
            # Too slow to try the next size inside the child's time cap; judge() fails it.
            print(json.dumps({"t": times, "ref": None, "secret_ok": [], "stopped": True}))
            return
    # Then check the planted line at each size: a redactor that skips long lines fails.
    for n in SIZES:
        out = f(build_line(unit, n))
        secret_ok.append(not any(f"KitLongFake{t}9" in out for t in "SME"))
    refs = []
    for n in SIZES:
        plain = (unit * (n // len(unit) + 1))[:n]
        refs.append(min(_timed(reference, plain) for _ in range(3)))
    print(json.dumps({"t": times, "ref": refs[-1], "refs": refs, "secret_ok": secret_ok}))


def _timed(fn, arg):
    t0 = time.perf_counter()
    fn(arg)
    return time.perf_counter() - t0


def judge(label, result):
    """Return a list of failure strings for one shape (empty means pass)."""
    if result is None:
        return [f"{label}: crashed, hung past {CHILD_TIMEOUT_S}s, or printed no result"]
    if result.get("stopped"):
        t = result["t"]
        if "timeout_at_kib" in result:
            return [f"{label}: {result['timeout_at_kib']} KiB did not finish inside the {CHILD_TIMEOUT_S}s cap"]
        return [f"{label}: {SIZES[len(t) - 1] // 1024} KiB took {t[-1]:.1f}s, stopped before larger sizes"]
    fails = []
    t, ref = result["t"], result["ref"]
    for size, ok in zip(SIZES, result["secret_ok"]):
        if not ok:
            fails.append(f"{label}: a planted secret survived at {size // 1024} KiB")
    for i in range(len(t) - 1):
        a, b, sa, sb = t[i], t[i + 1], SIZES[i], SIZES[i + 1]
        if b >= MIN_TIME_FOR_GROWTH and a > 0 and b / a >= MAX_STEP_GROWTH:
            fails.append(f"{label}: grew {b / a:.1f}x from {sa // 1024} to {sb // 1024} KiB")
    d1, d2 = t[1] - t[0], t[2] - t[1]
    if d2 >= MIN_DIFF_FOR_FIT and d1 > 0:
        k = math.log(d2 / d1) / math.log(4)
        if k >= MAX_EXPONENT:
            fails.append(f"{label}: size-dependent time grows like n^{k:.2f}")
    refs = result.get("refs") or [ref * size / SIZES[-1] for size in SIZES]
    for size, took, base in zip(SIZES, t, refs):
        ceiling = max(CEILING_FACTOR * base, MIN_CEILING_S)
        if took >= ceiling:
            fails.append(f"{label}: {size // 1024} KiB took {took:.2f}s, ceiling {ceiling:.2f}s "
                         f"({CEILING_FACTOR:g}x a {base * 1000:.1f} ms reference loop)")
            break
    return fails


def check_shape(repo, label, python=sys.executable):
    """Run and judge one shape; return (result, fails, returncode, stderr_tail).

    A shape that fails only on timing (growth, exponent or ceiling) is timed once
    more and judged on the second run, so one noisy sample on a shared CI runner does
    not fail the gate. A real superlinear or slow scanner fails both runs. A planted
    secret that survives, a crash or a hang is never retried."""
    result, rc, err = run_shape(repo, label, python)
    fails = judge(label, result)
    timing_only = (result is not None and not result.get("stopped")
                   and fails and not any("planted secret" in f for f in fails))
    if timing_only:
        result, rc, err = run_shape(repo, label, python)
        fails = judge(label, result)
        if result is not None:
            result["retried"] = True
    return result, fails, rc, err


def run_shape(repo, label, python=sys.executable):
    """Run one shape in a child process; return (result_or_None, returncode, stderr_tail)."""
    import subprocess
    try:
        p = subprocess.run([python, "-I", os.path.abspath(__file__), repo, label],
                           capture_output=True, text=True, timeout=CHILD_TIMEOUT_S, check=False)
    except subprocess.TimeoutExpired as exc:
        done = _last_json(exc.stdout)
        times = done["t"] if done else []
        size = SIZES[len(times)] // 1024 if len(times) < len(SIZES) else SIZES[-1] // 1024
        return ({"t": times + [float(CHILD_TIMEOUT_S)], "stopped": True, "timeout_at_kib": size},
                None, "timeout")
    if p.returncode != 0:
        return None, p.returncode, p.stderr[-300:]
    done = _last_json(p.stdout)
    if not done or done.get("partial"):
        return None, 0, "no result line"
    return done, 0, ""


def _last_json(text):
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    for raw in reversed((text or "").strip().splitlines()):
        try:
            return json.loads(raw)
        except ValueError:
            continue
    return None


if __name__ == "__main__":
    child(os.path.abspath(sys.argv[1]), sys.argv[2])
