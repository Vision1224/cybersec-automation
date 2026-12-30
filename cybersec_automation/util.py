"""Shared helpers: timestamps, hashing, JSON I/O, safe path access."""

from __future__ import annotations

import gzip
import hashlib
import ipaddress
import json
import os
import re
import sys
import unicodedata
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Iterator, List, Optional

UTC = timezone.utc

_SURROGATE_RE = re.compile("[\ud800-\udfff]")
_CONTROL_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_STRPTIME_FORMATS = (
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%d/%b/%Y:%H:%M:%S %z",
    "%d/%b/%Y:%H:%M:%S",
)

_FRACTION_RE = re.compile(r"(\.\d{6})\d+")
_RECORD_KEYS = ("events", "records", "items", "data")


class InputError(Exception):
    """Raised when an input file cannot be parsed."""


def utcnow() -> datetime:
    return datetime.now(tz=UTC)


def sanitize_text(value: str) -> str:
    """Make text safe to serialize as UTF-8 and embed in HTML/JSON/Markdown.

    Telemetry can carry lone UTF-16 surrogates (undecodable as UTF-8) and C0
    control characters that are invalid in HTML. Surrogates become U+FFFD and
    control characters are removed; tabs and newlines are preserved.
    """

    if not value:
        return value
    return _CONTROL_RE.sub("", _SURROGATE_RE.sub("\ufffd", value))


# Line breaks become a space; other controls, surrogates and reordering marks are escaped.
_BREAKS = re.compile("[\t\n\v\f\r\x1c-\x1e\x85\u2028\u2029]+")
_BIDI_CONTROLS = frozenset(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)


def printable(text: str) -> str:
    """One safe terminal line: file names and rule files are untrusted."""

    return "".join(
        char.encode("unicode_escape").decode("ascii")
        if unicodedata.category(char) in {"Cc", "Cs"} or char in _BIDI_CONTROLS
        else char
        for char in _BREAKS.sub(" ", text)
    )


def run_timestamp() -> datetime:
    """Return the run timestamp, honouring ``SOURCE_DATE_EPOCH`` when set."""

    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if not raw:
        return utcnow()
    try:
        epoch = int(raw)
    except ValueError as exc:
        raise ValueError(
            f"SOURCE_DATE_EPOCH must be an integer number of seconds, got {raw!r}"
        ) from exc
    if epoch < 0:
        raise ValueError(f"SOURCE_DATE_EPOCH must not be negative, got {epoch}")
    return datetime.fromtimestamp(epoch, tz=UTC)


def display_path(path: str, base: Optional[str] = None) -> str:
    """Return a shareable path label.

    Absolute paths outside the working directory are reduced to their basename
    so reports do not disclose home directories or client folder names.
    """

    if not path or path == "-":
        return path
    try:
        expanded = os.path.abspath(os.path.expanduser(path))
    except (OSError, ValueError):
        return path
    base_dir = os.path.abspath(os.path.expanduser(base or os.getcwd()))
    if expanded == base_dir or expanded.startswith(base_dir + os.sep):
        try:
            return os.path.relpath(expanded, base_dir)
        except ValueError:  # pragma: no cover - different drive on Windows
            return os.path.basename(expanded)
    if base:
        return os.path.basename(expanded)
    home = os.path.abspath(os.path.expanduser("~"))
    if home and home != os.sep and expanded.startswith(home + os.sep):
        return "~" + expanded[len(home):]
    return os.path.basename(expanded)


def _from_epoch(value: float) -> datetime:
    if value >= 1e14:
        seconds = value / 1e6
    elif value >= 1e11:
        seconds = value / 1e3
    else:
        seconds = value
    return datetime.fromtimestamp(seconds, tz=UTC)


def parse_timestamp(value: Any) -> datetime:
    """Parse a timestamp into an aware UTC datetime.

    Accepts ``datetime`` objects, epoch numbers (seconds, milliseconds or
    microseconds) and the common ISO-8601 / syslog string shapes.
    """

    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    if isinstance(value, bool):
        raise ValueError(f"unsupported timestamp value: {value!r}")
    if isinstance(value, (int, float)):
        return _from_epoch(float(value))
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("empty timestamp")
        try:
            return _from_epoch(float(text))
        except ValueError:
            pass
        normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
        normalized = _FRACTION_RE.sub(r"\1", normalized)
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            parsed = None
        if parsed is not None:
            if parsed.tzinfo is None:
                return parsed.replace(tzinfo=UTC)
            return parsed.astimezone(UTC)
        for fmt in _STRPTIME_FORMATS:
            try:
                parsed = datetime.strptime(text, fmt)
            except ValueError:
                continue
            if parsed.tzinfo is None:
                return parsed.replace(tzinfo=UTC)
            return parsed.astimezone(UTC)
    raise ValueError(f"unsupported timestamp value: {value!r}")


def format_timestamp(value: datetime) -> str:
    """Render a timestamp as ``YYYY-MM-DDTHH:MM:SSZ``."""

    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def stable_hash(value: Any, length: int = 16) -> str:
    digest = hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()
    return digest[:length]


def get_path(data: Any, path: str, default: Any = None) -> Any:
    """Read ``a.b.0.c`` from nested dicts/lists, tolerating literal dotted keys."""

    if not path:
        return default
    if isinstance(data, dict) and path in data:
        return data[path]
    current = data
    for part in path.split("."):
        if isinstance(current, dict):
            if part not in current:
                return default
            current = current[part]
        elif isinstance(current, (list, tuple)):
            if not part.isdigit() or int(part) >= len(current):
                return default
            current = current[int(part)]
        else:
            return default
    return current


def first_path(data: Any, paths: Iterable[str], default: Any = None) -> Any:
    for path in paths:
        value = get_path(data, path)
        if value is not None and value != "":
            return value
    return default


def to_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in {"1", "true", "yes", "y", "on"}:
            return True
        if text in {"0", "false", "no", "n", "off"}:
            return False
    return default


def to_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(float(text))
        except ValueError:
            return None
    return None


def to_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


_DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def is_internal_ip(value: Any) -> Optional[bool]:
    """Return True/False for a valid IP, ``None`` when the value is not an IP.

    Documentation ranges (RFC 5737 / RFC 3849) are reported as external: they
    are used by synthetic data to represent the public internet.
    """

    if not value or not isinstance(value, str):
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if any(address in network for network in _DOCUMENTATION_NETWORKS):
        return False
    return bool(address.is_private or address.is_loopback or address.is_link_local)


def ip_in_cidrs(value: Any, cidrs: Iterable[str]) -> bool:
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            if address in ipaddress.ip_network(str(cidr), strict=False):
                return True
        except ValueError:
            continue
    return False


def _read_text(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    path = os.path.expanduser(path)
    if path.endswith(".gz"):
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            return handle.read()
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _require_mapping(value: Any, position: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise InputError(f"record {position} is not a JSON object")
    return value


def load_records(path: str) -> List[Dict[str, Any]]:
    """Load JSON records from a JSON array, JSON-lines file or single object.

    ``path`` may be ``-`` for stdin and may end in ``.gz``.
    """

    try:
        text = _read_text(path)
    except OSError as exc:
        raise InputError(
            "cannot read {!r}: {}".format(path, exc.strerror or exc)
        ) from exc
    stripped = text.strip()
    if not stripped:
        return []
    if stripped[0] in "[{":
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = None
        if parsed is not None:
            if isinstance(parsed, list):
                return [_require_mapping(item, index) for index, item in enumerate(parsed)]
            if isinstance(parsed, dict):
                for key in _RECORD_KEYS:
                    candidate = parsed.get(key)
                    if isinstance(candidate, list):
                        return [
                            _require_mapping(item, f"{key}[{index}]")
                            for index, item in enumerate(candidate)
                        ]
                return [parsed]
    records: List[Dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            raise InputError(f"line {lineno}: invalid JSON: {exc.msg}") from exc
        records.append(_require_mapping(parsed, f"line {lineno}"))
    return records


def _write_direct(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def write_text(path: str, text: str) -> None:
    """Write ``text`` as UTF-8, sanitized, and atomically for regular files.

    Atomic replacement means a failed render cannot leave a truncated report
    behind; the previous artifact stays intact instead.
    """

    text = sanitize_text(text)
    if path == "-":
        sys.stdout.write(text)
        if text and not text.endswith("\n"):
            sys.stdout.write("\n")
        sys.stdout.flush()
        return
    if os.path.islink(path) or (os.path.exists(path) and not os.path.isfile(path)):
        _write_direct(path, text)
        return
    tmp_path = "{}.tmp-{}".format(path, os.getpid())
    try:
        handle = open(tmp_path, "w", encoding="utf-8", newline="\n")
    except OSError:
        # Creating the sibling failed; write directly so the error names the
        # real target instead of an internal temporary file.
        _write_direct(path, text)
        return
    try:
        with handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def write_json(path: str, value: Any) -> None:
    write_text(path, json.dumps(value, indent=2, ensure_ascii=False, default=str) + "\n")


def write_jsonl(path: str, rows: Iterable[Dict[str, Any]]) -> None:
    payload = "".join(
        json.dumps(row, ensure_ascii=False, default=str, separators=(",", ":")) + "\n"
        for row in rows
    )
    write_text(path, payload)


def iter_batches(items: List[Any], size: int) -> Iterator[List[Any]]:
    for start in range(0, len(items), max(1, size)):
        yield items[start : start + max(1, size)]


def human_duration(seconds: float) -> str:
    seconds = int(round(seconds))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m{seconds % 60:02d}s"
    if seconds < 86400:
        return f"{seconds // 3600}h{(seconds % 3600) // 60:02d}m"
    return f"{seconds // 86400}d{(seconds % 86400) // 3600:02d}h"
