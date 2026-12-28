# Kit v2 (2026-12-28)
Added after support 698e63f passed v1 but failed a held-out probe:
- 12 more 1 MiB timing shapes (run_kit.py and test_redaction_kit.py SHAPES). On 698e63f, "key: " took 19.7 s at 64 KiB and '{"a":' crashed with RecursionError.
- one must_hide case: xml element password (<password>...</password>), leaked on both repos.
v1 copies: run_kit.py and test_redaction_kit.py before v2 are on each repo's test-kit/redaction-v1 branch.
A held-out probe set stays with the reviewer (not in this folder) so a green kit is not the only check.

# Kit v3 (2026-12-28, timing only; tables unchanged from v2)
A fixed "1 MiB under 1 s" limit failed on GitHub's Python 3.9 runner for linear code (cybersec 066d6d2, 'a1-' took 1.10 s there, 0.7 s here). The timing gate is now:
best of two runs at 256 KiB and at 1 MiB; fail if 1 MiB takes 3 s or more, or if it takes 0.25 s or more and grew 6x or more from 256 KiB (linear code grows about 4x, quadratic about 16x). A planted catastrophic regex still fails (30 s timeout).

# Kit v4 (2026-12-28; timing gate rewritten, tables unchanged from v2/v3)
After the independent review of v3 (reviews/redaction-kit-v3.md) found five ways to pass a slow or lazy redactor:
- timing lives in kit_timing.py, shared by run_kit.py and test_redaction_kit.py; each shape runs in its own `python -I` process with a 60 s cap, and its exit code is checked
- three sizes (64 KiB, 256 KiB, 1 MiB) of the plain shape; growth per step must stay under 5x (no small-time floor except 0.02 s timer noise); the size-dependent part, fitted from the differences between sizes, must grow slower than n^1.2, so a fixed cost cannot hide quadratic growth
- the 1 MiB time must stay under 60x a linear pure-Python reference loop timed in the same process, not a fixed number of seconds
- a copy of each long line carries three fake secrets (start, middle, end) that must all be hidden at every size, so skipping long lines fails; timing never uses the planted copy, because a planted secret can make a redactor treat the rest of the line as its value
- 11 new shapes: 1. 1- +1 eyJa. (quadratic on cybersec f45005d) and neighbours 1: 1e 0x -1 a1. eyJa.b. 1,
- the pytest file times the checkout it lives in (repo root two levels up), not whatever package is installed
Self-test: selftest/RESULTS.md.

# Kit v5 (2026-12-28; timing and checks moved out of the checkout's process, tables unchanged)
After the independent review of v4 at f24f61e: a checkout that replaced the kit's timer passed a quadratic redactor, and a redactor slow only on its first run passed on the retry.
- run_kit.py (the parent) never imports the checkout; it checks sys.modules at the end and exits 2 if it was imported, or if any kit file changed during the run. Every redaction, the case tables included, goes through a worker process (kit_timing.py --worker) that imports the checkout with a private bytecode cache, an empty working folder, a minimal environment and its own session, checks the redactor's code comes from the checkout, and only returns redacted text, one JSON line per request, with request ids checked.
- timing is on the parent's clock around each round trip; the reference scan runs only in the parent, before the worker starts and again after its process group is killed (more than 1.5x slower after = RED, work left running)
- one run per shape, no retry; noise is handled by the best of 3 calls at every size and by judging growth on the plain line and the keyword-ending line separately (the slower one still sets the ceiling); the exponent fit is used once the 64 KiB to 256 KiB difference is at least 0.04 s
- the parent marks itself non-dumpable on Linux; set KIT_WORKER_USER (parent run as root) to run the worker as another user who cannot write the kit
- every result records the sha256 of the kit files; v4 files are in history/ (renamed with a v4- prefix so pytest does not collect them)
