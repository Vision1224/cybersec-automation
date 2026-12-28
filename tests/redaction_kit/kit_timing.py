"""Long-line timing gate for the shared redaction test kit (v5). Fake values only.

The parent (this module, imported by run_kit.py or the in-repo test) never imports
the checkout. One worker process per shape does:

    python3 -I -B kit_timing.py --worker <repo-path>

It imports the checkout's redactor with a private bytecode cache, an empty working
folder and a minimal environment, and answers one JSON request per line with the
redacted text. It decides nothing. The parent times each round trip on its own clock,
so code in the checkout cannot replace the timer, and it keeps the reference scan,
the checks and the verdict. On Linux the parent marks itself non-dumpable, so a worker
running as the same user cannot read or change the parent's memory. To keep the worker
from writing the kit or leaving state between runs, run the parent as one user and set
KIT_WORKER_USER to another (the parent must be root to switch users); the kit records
its own file hashes in every result so a reviewer can pin them.

Rules (judge()), each checked per shape, on a single run (no retry: a redactor that is
slow only on its first run fails):
  - the worker loads, answers every request in step and within CHILD_TIMEOUT_S
  - timing uses the plain repeated shape and the same shape ending in keywords, the
    best of REPS calls at every size; growth is judged on each line by itself and the
    ceiling on the slower of the two; then a
    copy with three fake secrets (start, middle, end) is redacted at each size and
    none may survive, so a redactor that skips long lines fails
  - growth from 64 KiB to 256 KiB and from 256 KiB to 1 MiB must each stay under
    MAX_STEP_GROWTH (linear code grows about 4x per step)
  - the fitted exponent of the size-dependent part, from the differences between
    the three sizes, must stay under MAX_EXPONENT, so a fixed cost cannot hide
    quadratic growth (a fixed cost cancels out in the differences); used when the
    64 KiB to 256 KiB difference is at least MIN_DIFF_FOR_FIT
  - the time at every size must stay under CEILING_FACTOR times a linear pure-Python
    reference scan of the same line, timed in the parent, so the ceiling follows the
    machine and a large fixed cost fails at the smallest size
  - no process may still run in the worker's folder after its process group is
    killed (it is killed and the shape fails); and over the whole run (run_kit.py)
    the reference scan timed after the last worker, after a 1 s pause, must not be
    more than REFERENCE_DRIFT times the one before the first worker
"""
import hashlib
import json
import math
import os
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time

SIZES = (64 * 1024, 256 * 1024, 1024 * 1024)
REPS = 3                   # calls per line and size; the fastest counts
MAX_STEP_GROWTH = 5.0      # 4x is linear; n^1.16 reaches 5x per 4x step
MAX_EXPONENT = 1.2         # fitted on the differences between sizes
CEILING_FACTOR = 60.0      # times the reference scan, at every size
MIN_CEILING_S = 0.05       # below this, process and timer noise dominate
MIN_TIME_FOR_GROWTH = 0.02  # seconds; below this, timer noise dominates
MIN_DIFF_FOR_FIT = 0.04    # seconds, for the 64 KiB to 256 KiB difference; below this
                           # the fit follows timer and pipe noise (a linear line fitted n^1.3)
REFERENCE_DRIFT = 1.5
CHILD_TIMEOUT_S = 60       # per answer from the worker
SIZE_BUDGET_S = 8.0        # stop growing the line once one size takes this long
KIT_FILES = ("kit_timing.py", "run_kit.py", "test_redaction_kit.py", "must_hide.json", "must_keep.json")
HERE = os.path.dirname(os.path.abspath(__file__))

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
    stays close across Python versions. Runs only in the parent."""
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


def kit_hashes():
    """sha256 of every kit file, as the parent read them."""
    out = {}
    for name in KIT_FILES:
        path = os.path.join(HERE, name)
        try:
            with open(path, "rb") as fh:
                out[name] = hashlib.sha256(fh.read()).hexdigest()
        except OSError:
            out[name] = None
    return out


def set_not_dumpable():
    """Linux: a worker running as the same (non-root) user cannot open this
    process's memory through /proc or ptrace."""
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE = 4, value 0
    except (OSError, AttributeError):
        pass


# ---------------------------------------------------------------- worker side
def _load_redactor(repo):
    """Import the checkout's redactor (worker only) and check that it comes from the
    checkout and not from an installed copy or a planted cache."""
    repo = os.path.realpath(repo)
    sys.dont_write_bytecode = True
    sys.pycache_prefix = tempfile.mkdtemp(prefix="kit-redact-pyc-")
    sys.path.insert(0, repo)
    if os.path.isdir(os.path.join(repo, "cybersec_automation")):
        from cybersec_automation import redact as module
        r = module.Redactor(module.RedactionPolicy.default(), salt="kit")
        fn, code_of = (lambda s: r.redact_text(s)[0]), module.Redactor.redact_text
    else:
        from support_engineer_toolkit.logs import redaction as module
        fn = code_of = module.redact_text
    where = os.path.realpath(module.__file__)
    if not where.startswith(repo + os.sep):
        raise SystemExit(f"redactor imported from outside the checkout: {where}")
    code = getattr(code_of, "__code__", None)
    if code is None or not os.path.realpath(code.co_filename).startswith(repo + os.sep):
        raise SystemExit("the redactor's code is not defined inside the checkout")
    return fn


def worker(repo):
    """One JSON request per line in, one JSON answer per line out. Decides nothing."""
    try:
        f = _load_redactor(repo)
    except (ImportError, SystemExit) as exc:
        sys.stdout.write(json.dumps({"error": f"cannot load the redactor from {repo}: {exc}"}) + "\n")
        sys.stdout.flush()
        return
    sys.stdout.write(json.dumps({"ready": True}) + "\n")
    sys.stdout.flush()
    for raw in sys.stdin:
        req = json.loads(raw)
        sys.stdout.write(json.dumps({"i": req["i"], "o": f(req["t"])}) + "\n")
        sys.stdout.flush()


# ---------------------------------------------------------------- parent side
class WorkerFailed(Exception):
    pass


class Remote:
    """Parent-side handle on one worker. Sends text, reads redacted text back, and
    times nothing itself (callers time the round trip on the parent's clock)."""

    def __init__(self, repo, python=sys.executable):
        self.repo, self.python = os.path.abspath(repo), python
        self.proc = self.errfile = None
        self.next_id = 0
        self.buf = b""
        self.cwd = tempfile.mkdtemp(prefix="kit-redact-worker-")
        self._start()

    def _start(self):
        # stderr goes to a file in a private folder; os-level calls keep it open
        # for the worker's life without a context manager.
        self.errdir = tempfile.mkdtemp(prefix="kit-redact-err-")
        self.errfile = os.open(os.path.join(self.errdir, "stderr"), os.O_RDWR | os.O_CREAT, 0o600)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8",
               "PYTHONIOENCODING": "utf-8", "HOME": self.cwd, "TMPDIR": self.cwd}
        kwargs = {}
        user = os.environ.get("KIT_WORKER_USER")
        if user and hasattr(os, "geteuid") and os.geteuid() == 0:
            import pwd
            entry = pwd.getpwnam(user)
            os.chown(self.cwd, entry.pw_uid, entry.pw_gid)
            kwargs = {"user": entry.pw_uid, "group": entry.pw_gid, "extra_groups": []}
        self.proc = subprocess.Popen(
            [self.python, "-I", "-B", os.path.join(HERE, "kit_timing.py"), "--worker", self.repo],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.errfile,
            cwd=self.cwd, env=env, start_new_session=True, **kwargs)
        first = self._read(CHILD_TIMEOUT_S)
        if first.get("error"):
            raise WorkerFailed(first["error"])
        if first != {"ready": True}:
            raise WorkerFailed(f"unexpected first line from the worker: {str(first)[:200]}")

    def _read(self, timeout):
        deadline = time.monotonic() + timeout
        fd = self.proc.stdout.fileno()
        while b"\n" not in self.buf:
            left = deadline - time.monotonic()
            if left <= 0:
                raise WorkerFailed(f"no answer from the worker in {timeout}s")
            ready, _, _ = select.select([fd], [], [], left)
            if not ready:
                continue
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                raise WorkerFailed(f"the worker exited (code {self.proc.poll()}): {self._stderr()}")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        try:
            return json.loads(line)
        except ValueError:
            raise WorkerFailed(f"the worker sent a line that is not JSON: {line[:120]!r}") from None

    def _stderr(self):
        try:
            size = os.fstat(self.errfile).st_size
            return os.pread(self.errfile, 300, max(0, size - 300)).decode("utf-8", "replace")
        except (OSError, ValueError):
            return ""

    def call(self, text, timeout=CHILD_TIMEOUT_S):
        if self.proc is None or self.proc.poll() is not None:
            raise WorkerFailed("the worker is not running")
        self.next_id += 1
        req = json.dumps({"i": self.next_id, "t": text}).encode("utf-8") + b"\n"
        try:
            self.proc.stdin.write(req)
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise WorkerFailed(f"the worker stopped reading: {exc}") from None
        ans = self._read(timeout)
        if not isinstance(ans, dict) or ans.get("i") != self.next_id or not isinstance(ans.get("o"), str):
            raise WorkerFailed(f"the worker's answer is out of step or malformed: {str(ans)[:200]}")
        return ans["o"]

    def stop(self):
        """Kill the worker's whole process group (it was started in its own session).
        Return how many processes were still running in the worker's folder after that
        (a process that left the group, such as a burner started with setsid)."""
        if self.proc is not None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            self.proc.wait()
            self.proc = None
        if self.errfile is not None:
            os.close(self.errfile)
            self.errfile = None
            shutil.rmtree(self.errdir, ignore_errors=True)
        left = _processes_in(self.cwd)
        for pid in left:
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        shutil.rmtree(self.cwd, ignore_errors=True)
        return len(left)


def _processes_in(folder):
    """pids whose working folder is inside folder (Linux /proc; empty elsewhere)."""
    found = []
    real = os.path.realpath(folder)
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return found
    for pid in pids:
        try:
            cwd = os.path.realpath(os.readlink(f"/proc/{pid}/cwd"))
        except OSError:
            continue
        if cwd == real or cwd.startswith(real + os.sep):
            found.append(int(pid))
    return found


def _best(fn, arg, reps):
    best = None
    for _ in range(reps):
        t0 = time.perf_counter()
        fn(arg)
        dt = time.perf_counter() - t0
        best = dt if best is None else min(best, dt)
        if dt > SIZE_BUDGET_S:
            break
    return best


def time_shape(repo, label, python=sys.executable):
    """Time one shape in a fresh worker on the parent's clock; return the result dict
    for judge(). A worker failure is part of the result, never an exception."""
    unit = SHAPES[label]
    plains = [(unit * (n // len(unit) + 1))[:n] for n in SIZES]
    refs = [_best(reference, line, 3) for line in plains]
    result = {"t": [], "refs": refs, "ref": refs[-1], "secret_ok": []}
    remote = None
    try:
        remote = Remote(repo, python)
        remote.call("warm up " * 128)
        result["t_lines"] = [[], []]
        for n in SIZES:
            best = 0.0
            for k, line in enumerate(timing_lines(unit, n)):
                one = _best(remote.call, line, REPS)
                result["t_lines"][k].append(one)
                best = max(best, one)
            result["t"].append(best)
            if best > SIZE_BUDGET_S:
                result["stopped"] = True
                return result
        for n in SIZES:
            out = remote.call(build_line(unit, n))
            result["secret_ok"].append(not any(f"KitLongFake{t}9" in out for t in "SME"))
    except WorkerFailed as exc:
        result["stopped"] = True
        result["worker_failed"] = str(exc)
        if "no answer" in str(exc):
            result["timeout_at_kib"] = SIZES[min(len(result["t"]), len(SIZES) - 1)] // 1024
        return result
    finally:
        if remote is not None:
            left = remote.stop()
            if left:
                result["left_running"] = left
    return result


def judge(label, result):
    """Return a list of failure strings for one shape (empty means pass)."""
    if result is None:
        return [f"{label}: no result"]
    if result.get("worker_failed") and "timeout_at_kib" not in result:
        return [f"{label}: worker failed: {result['worker_failed'][:200]}"]
    if result.get("stopped"):
        t = result["t"]
        if "timeout_at_kib" in result:
            return [f"{label}: {result['timeout_at_kib']} KiB got no answer inside the {CHILD_TIMEOUT_S}s cap"]
        return [f"{label}: {SIZES[len(t) - 1] // 1024} KiB took {t[-1]:.1f}s, stopped before larger sizes"]
    fails = []
    t, refs = result["t"], result["refs"]
    for size, ok in zip(SIZES, result["secret_ok"]):
        if not ok:
            fails.append(f"{label}: a planted secret survived at {size // 1024} KiB")
    # Growth is judged on each timed line by itself, so a slow linear scan of one line
    # cannot hide a quadratic part in the other.
    for which, series in zip(("", " (with keywords)"), result.get("t_lines") or [t]):
        growth = _growth_fails(series)
        fails.extend(f"{label}{which}: {g}" for g in growth)
    for size, took, base in zip(SIZES, t, refs):
        ceiling = max(CEILING_FACTOR * base, MIN_CEILING_S)
        if took >= ceiling:
            fails.append(f"{label}: {size // 1024} KiB took {took:.2f}s, ceiling {ceiling:.2f}s "
                         f"({CEILING_FACTOR:g}x a {base * 1000:.1f} ms reference scan)")
            break
    if result.get("left_running"):
        fails.append(f"{label}: {result['left_running']} process(es) from the worker were still "
                     "running after it was stopped")
    return fails


def machine_drift(before, after):
    """Failure text when the reference scan got slower over the whole run (work left
    running in the background); before and after are best-of-5 times of one line."""
    if before > 0 and after > REFERENCE_DRIFT * before:
        return [(f"the reference scan was {after / before:.1f}x slower after the last worker "
                 "stopped than before the first one started (work left running)")]
    return []


DRIFT_LINE = "a1-" * (1024 * 1024 // 3)


def _growth_fails(t):
    fails = []
    for i in range(len(t) - 1):
        a, b, sa, sb = t[i], t[i + 1], SIZES[i], SIZES[i + 1]
        if b >= MIN_TIME_FOR_GROWTH and a > 0 and b / a >= MAX_STEP_GROWTH:
            fails.append(f"grew {b / a:.1f}x from {sa // 1024} to {sb // 1024} KiB")
    d1, d2 = t[1] - t[0], t[2] - t[1]
    if d1 >= MIN_DIFF_FOR_FIT and d2 > 0:
        k = math.log(d2 / d1) / math.log(4)
        if k >= MAX_EXPONENT:
            fails.append(f"size-dependent time grows like n^{k:.2f}")
    return fails


def check_shape(repo, label, python=sys.executable):
    """Run and judge one shape; return (result, fails, returncode, error). One run, no
    retry. returncode and error are kept for callers of the v4 interface."""
    result = time_shape(repo, label, python)
    return result, judge(label, result), 0, result.get("worker_failed", "")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--worker":
        worker(sys.argv[2])
    else:
        sys.exit("usage: kit_timing.py --worker <repo-path> (run_kit.py is the entry point)")
