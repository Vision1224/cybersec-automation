"""Collect every reviewer case into the two JSON tables. Fake values only.

Run: python3 -I build_tables.py   (reads ../*review*/ folders, updates must_hide.json and
must_keep.json in this folder). Existing entries keep their "gate" and "note" fields, so a
rerun never re-enables a documented known limit or drops a case.
"""
import ast
import glob
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

EXTRA_KEEP = [
    "pass=120", "sid=1 event", "mysql -P 3306", "Secret: the meeting moved", "sort_key=asc",
    "cache_key=user:42", "public_key=ssh-ed25519.pub", "TURKEY sandwich", "/search?key=value&page=2",
    "Pass: 3 tests", "Password: must be 12 characters", "nc -p 8080 listener up", "session started",
    "code review done",
]
# v2 (Dec 28): escaped on both repos in a held-out probe
EXTRA_HIDE = [("xml element password", "<password>XmlFake31</password>", "XmlFake31")]


def _read_json(name):
    path = os.path.join(HERE, name)
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _write_json(name, rows):
    with open(os.path.join(HERE, name), "w", encoding="utf-8") as fh:
        json.dump(rows, fh, indent=1, ensure_ascii=False)


def _lists(path):
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.List):
            target = node.targets[0]
            if not isinstance(target, ast.Name):
                continue
            try:
                yield target.id, ast.literal_eval(node.value)
            except (ValueError, SyntaxError):
                continue


def main():
    hide = {row["text"]: row for row in _read_json("must_hide.json")}
    keep = {row["text"]: row for row in _read_json("must_keep.json")}
    for path in sorted(glob.glob(os.path.join(ROOT, "*review*", "*.py"))):
        src = os.path.relpath(path, ROOT)
        for name, items in _lists(path):
            for it in items:
                if (isinstance(it, tuple) and len(it) == 3
                        and isinstance(it[1], str) and isinstance(it[2], str)):
                    hide.setdefault(it[1], {"label": it[0], "text": it[1], "secret": it[2], "source": src})
                elif isinstance(it, str) and name == "texts" and "over" in os.path.basename(path):
                    keep.setdefault(it, {"text": it, "source": src})
    for text in EXTRA_KEEP:
        keep.setdefault(text, {"text": text, "source": "coordinator 02:53Z list"})
    for label, text, secret in EXTRA_HIDE:
        hide.setdefault(text, {"label": label, "text": text, "secret": secret,
                               "source": "held-out probe Dec 28"})
    _write_json("must_hide.json", list(hide.values()))
    _write_json("must_keep.json", list(keep.values()))
    print("must_hide", len(hide), "must_keep", len(keep))


if __name__ == "__main__":
    main()
