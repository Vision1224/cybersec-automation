# Kit v2 (2026-12-28)
Added after support 698e63f passed v1 but failed a held-out probe:
- 12 more 1 MiB timing shapes (run_kit.py and test_redaction_kit.py SHAPES). On 698e63f, "key: " took 19.7 s at 64 KiB and '{"a":' crashed with RecursionError.
- one must_hide case: xml element password (<password>...</password>), leaked on both repos.
v1 copies: run_kit.py and test_redaction_kit.py before v2 are on each repo's test-kit/redaction-v1 branch.
A held-out probe set stays with the reviewer (not in this folder) so a green kit is not the only check.

# Kit v3 (2026-12-28, timing only; tables unchanged from v2)
A fixed "1 MiB under 1 s" limit failed on GitHub's Python 3.9 runner for linear code (cybersec 066d6d2, 'a1-' took 1.10 s there, 0.7 s here). The timing gate is now:
best of two runs at 256 KiB and at 1 MiB; fail if 1 MiB takes 3 s or more, or if it takes 0.25 s or more and grew 6x or more from 256 KiB (linear code grows about 4x, quadratic about 16x). A planted catastrophic regex still fails (30 s timeout).
