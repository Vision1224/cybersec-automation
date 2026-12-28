"""Collect every reviewer case into two JSON tables. Fake values only.

Run: python3 -I build_tables.py
(reads ../*review*/ folders, writes must_hide.json and must_keep.json)
"""

import ast
import glob
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
hide, keep = {}, {}


def lists(path):
    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.List):
            try:
                yield node.targets[0].id, ast.literal_eval(node.value)
            except Exception:
                pass


for path in sorted(glob.glob(os.path.join(ROOT, "*review*", "*.py"))):
    src = os.path.relpath(path, ROOT)
    for name, items in lists(path):
        for it in items:
            if (
                isinstance(it, tuple)
                and len(it) == 3
                and isinstance(it[1], str)
                and isinstance(it[2], str)
            ):
                hide.setdefault(
                    it[1],
                    {"label": it[0], "text": it[1], "secret": it[2], "source": src},
                )
            elif (
                isinstance(it, str)
                and name == "texts"
                and "over" in os.path.basename(path)
            ):
                keep.setdefault(it, {"text": it, "source": src})
extra_keep = [
    "pass=120",
    "sid=1 event",
    "mysql -P 3306",
    "Secret: the meeting moved",
    "sort_key=asc",
    "cache_key=user:42",
    "public_key=ssh-ed25519.pub",
    "TURKEY sandwich",
    "/search?key=value&page=2",
    "Pass: 3 tests",
    "Password: must be 12 characters",
    "nc -p 8080 listener up",
    "session started",
    "code review done",
]
for text in extra_keep:
    keep.setdefault(text, {"text": text, "source": "coordinator 02:53Z list"})
# v2 (Dec 28): escaped on both repos in a held-out probe
extra_hide = [("xml element password", "<password>XmlFake31</password>", "XmlFake31")]
for label, text, secret in extra_hide:
    hide.setdefault(
        text,
        {
            "label": label,
            "text": text,
            "secret": secret,
            "source": "held-out probe Dec 28",
        },
    )
with open(os.path.join(HERE, "must_hide.json"), "w", encoding="utf-8") as handle:
    json.dump(list(hide.values()), handle, indent=1, ensure_ascii=False)
with open(os.path.join(HERE, "must_keep.json"), "w", encoding="utf-8") as handle:
    json.dump(list(keep.values()), handle, indent=1, ensure_ascii=False)
print("must_hide", len(hide), "must_keep", len(keep))
