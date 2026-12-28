# Kit v4 self-test (Duet, 2026-12-28 ~05:10Z, cloud sandbox, Python 3.13)

Curves (selftest/make_curves.py) add an exact delay on every call over 50 000 chars to a copy of support-engineer-toolkit 2ec645a, 6 shapes each (letters, a-, base64, digits, password=, alnum-dash). Runs were in parallel, so timings carry some contention.

| curve | shapes failing | example |
| --- | --- | --- |
| linear_slow_1_2s (1.2 s per MiB) | 0/6 | passes, as it should |
| fixed_0_3s_linear | 0/6 | passes, as it should |
| pow_1_2_small (0.6 x^1.2) | 4/6 | grew 5.1x 256->1024 KiB |
| pow_1_25 (2.0 x^1.25) | 6/6 | grew 5.5x 64->256 KiB |
| quad_tenth_s (0.10 x^2) | 6/6 | grew 6.0x 256->1024 KiB |
| quad_quarter_s (0.24 x^2) | 6/6 | grew 8.6x |
| fixed_0_5s_plus_quad_small | 6/6 | size-dependent part grows like n^1.69 |
| fixed_1s_plus_quad | 6/6 | n^1.94 |
| constant_2_9s | 6/6 | 3.00 s, ceiling 2.09 s (60x a 34.9 ms loop) |

The reviewer's v3 attacks (make_attacks.py, delays only above 100 000 chars, on a copy of cybersec f45005d): skip_long_lines, quad_under_quarter_s, quad_control, pow_1_25 and crash_control are all RED, 0/39 shapes passing (the base f45005d also fails 4 digit shapes on its own).

Real redactors with v4: cybersec f45005d RED (digit-dot, digit-dash, plus-digit-space, jwt-head and neighbours do not finish 64 KiB in 60 s); support 2ec645a RED (planted secrets survive in backslash-quote and json-open lines: a password after a run of \" leaks even at 1 000 chars, and after deep '{"a":' nesting at 64 KiB).

Known limits of the gate: timer noise on very fast shapes (growth checks skip results under 0.02 s, the fit skips differences under 0.03 s); n^1.15 or flatter passes; a delay that only starts above 1 MiB is not seen.
