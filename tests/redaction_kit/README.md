# Shared redaction test kit

Shared by cybersec-automation and support-engineer-toolkit. Built from every independent-review finding so far. All values are fake.

- `must_hide.json`: secret shapes that must not appear in redacted output. `gate: false` marks a documented known limit.
- `must_keep.json`: harmless text that must come back unchanged. `gate: false` marks a policy-dependent line (for example email or IP pseudonymisation).
- `test_redaction_kit.py`: pytest version, including a 1 MiB single-line time limit of under 1 second for 16 shapes.
- `run_kit.py`: standalone runner that prints GREEN or RED, for attaching to a review request.

Rule: do not edit the tables to make a test pass; fix the redactor. A builder attaches green kit output before asking for review.
