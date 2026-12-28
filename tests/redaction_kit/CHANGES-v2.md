# Kit v2 (2026-12-28)
Added after support 698e63f passed v1 but failed a held-out probe:
- 12 more 1 MiB timing shapes (run_kit.py and test_redaction_kit.py SHAPES). On 698e63f, "key: " took 19.7 s at 64 KiB and '{"a":' crashed with RecursionError.
- one must_hide case: xml element password (<password>...</password>), leaked on both repos.
v1 copies: run_kit.py and test_redaction_kit.py before v2 are on each repo's test-kit/redaction-v1 branch.
A held-out probe set stays with the reviewer (not in this folder) so a green kit is not the only check.
