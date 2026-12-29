"""Sensitive-data redaction for security events and free-text fields.

The redactor is deterministic and idempotent: running it twice over the same
payload produces the same output and never re-redacts its own placeholders.
Three modes are supported:

``mask``    replace the secret with ``<REDACTED:type>``
``hash``    replace it with ``<HASH:type:digest>`` (HMAC-style salted SHA-256)
``partial`` keep a non-reversible hint such as the last four digits
"""

from __future__ import annotations

import base64
import bisect
import functools
import hashlib
import ipaddress
import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import unquote

from cybersec_automation.models import SecurityEvent

MODES = ("mask", "hash", "partial")
DEFAULT_SALT_ENV = "CYBERSEC_REDACT_SALT"

# Fields that must survive redaction so detection, dedupe and correlation still work.
DEFAULT_SKIP_FIELDS = (
    "event_id",
    "timestamp",
    "source",
    "source_type",
    "event_type",
    "action",
    "outcome",
    "severity",
    "severity_hint",
    "user",
    "user_type",
    "privileged",
    "src_ip",
    "src_port",
    "src_country",
    "src_internal",
    "dst_ip",
    "dst_port",
    "host",
    "host_os",
    "asset_criticality",
    "process_name",
    "process_hash",
    "protocol",
    "bytes_out",
    "bytes_in",
    "mitre",
    "fingerprint",
    "duplicate_of",
    "severity_factors",
    "synthetic",
)

DEFAULT_PATTERNS = (
    "private_key",
    "putty_private_key",
    "aws_secret_key",
    "aws_secret_word",
    "aws_access_key",
    "github_token",
    "gitlab_token",
    "slack_token",
    "jwt",
    "vendor_token",
    "bearer_token",
    "basic_auth",
    "authorization_header",
    "yaml_block_secret",
    "yaml_secret_block",
    "k8s_secret",
    "long_password_flag",
    "bare_env_secret_assignment",
    "password_assignment",
    "login_password",
    "passphrase_assignment",
    "env_secret_assignment",
    "cookie_header",
    "windows_net_user",
    "windows_net_use",
    "windows_net_use_user",
    "mysql_password",
    "sshpass_password",
    "curl_user_password",
    "powershell_secure_string",
    "openssl_passout",
    "docker_password_stdin",
    "htpasswd_password",
    "kubectl_literal",
    "url_secret_param",
    "azure_storage_key",
    "db_url",
    "credit_card",
    "ssn",
    "email",
    "phone",
)

IP_PATTERNS = ("ipv4", "ipv6")


# PII patterns that are pseudonymized, not masked, inside identity fields so
# that dedupe, grouping and correlation keep distinct entities distinct.
IDENTITY_PATTERNS = frozenset({"email", "phone", "ipv4", "ipv6"})

# Only placeholders produced by this module count as already redacted. An
# arbitrary "<...>" value is data and must still be scanned.
PLACEHOLDER_RE = re.compile(
    r"<(?:REDACTED:[a-z0-9_]+|HASH:[a-z0-9_]+:[0-9a-f]{12}|ID:[a-z0-9_]+:[0-9a-f]{12})>"
)


def is_placeholder(value: str) -> bool:
    """Return True only for placeholders emitted by this redactor."""
    return bool(PLACEHOLDER_RE.fullmatch(value.strip()))


def _inside_placeholder(match: "re.Match[str]") -> bool:
    for placeholder in PLACEHOLDER_RE.finditer(match.string):
        if placeholder.start() <= match.start() < placeholder.end():
            return True
    return False


def _starts_with_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER_RE.match(value.strip()))

# Dictionary keys whose whole value is treated as a secret regardless of format.
SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "pwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "client_secret",
        "authorization",
        "access_key",
        "secret_key",
        "private_key",
        "private_key_id",
        "private-key-id",
        "privatekeyid",
        "credentials",
        "session_token",
        "refresh_token",
        "pin",
        "pins",
        "passcode",
        "passcodes",
        "passwords",
        "secrets",
        "auth",
        "ticket",
        "samlresponse",
    }
)

# Key names are matched as one bounded token and classified in code. The
# lookbehind keeps a long unbroken run from being retried at every offset.
_KEY_TOKEN = r"[A-Za-z0-9_.%][A-Za-z0-9_.%-]{0,63}"
_KEY_TOKEN_PATTERN = r"(?<![A-Za-z0-9_.%-])" + _KEY_TOKEN
_UNQUOTED_SECRET = r"[^\s,;&}]+"
_KEY_SECRET_TOKENS = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "credential",
        "credentials",
        "authorization",
        "signature",
        "sig",
        "secrets",
        "passwords",
        "passcodes",
        "pins",
        "pin",
        "passcode",
    }
)
_KEY_PAIR_PREFIXES = frozenset(
    {
        "api",
        "secret",
        "private",
        "access",
        "signing",
        "encryption",
        "master",
        "root",
        "service",
        "auth",
        "client",
        "session",
        "refresh",
        "account",
        "license",
        "deploy",
    }
)
_KEY_QUALIFIERS = frozenset(
    {
        "assignment",
        "field",
        "access",
        "creation",
        "policy",
        "count",
        "counts",
        "status",
        "hash",
        "reset",
        "expiry",
        "rotation",
        "list",
        "map",
        "info",
        "name",
        "type",
        "types",
        "summary",
        "total",
        "details",
        "length",
        "minimum",
        "maximum",
        "rules",
    }
)
_COUNT_CONTAINER_KEYS = frozenset({"event_types", "redactions", "counts"})
_SECRET_KEY_COMPACT_SUFFIXES = (
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "secrets",
    "token",
    "apikey",
    "secretkey",
    "privatekey",
    "privatekeyid",
    "accesskey",
    "credential",
    "credentials",
    "passwords",
    "passcodes",
    "pins",
    "passcode",
    "accountkey",
    "sharedaccesssignature",
)
_SECRET_KEY_COMPACT_PREFIXES = (
    "apikey",
    "secretkey",
    "privatekey",
    "accesskey",
)

_BENIGN_SECRET_VALUES = frozenset(
    {
        "true",
        "false",
        "yes",
        "no",
        "on",
        "off",
        "null",
        "none",
        "nil",
        "ok",
        "success",
        "succeeded",
        "failed",
        "failure",
        "error",
        "unknown",
        "value",
        "enabled",
        "disabled",
        "closed",
        "expired",
        "empty",
        "unset",
        "missing",
        "absent",
        "undefined",
        "not",
        "required",
        "see",
        "rotated",
        "valid",
        "(none)",
        "<none>",
        "configured",
        "flag",
        "option",
        "parameter",
        "argument",
        "switch",
        "deprecated",
        "stdin",
        "prompt",
        "help",
        "|",
        ">",
        "|-",
        ">-",
        "|+",
        ">+",
    }
)


_PROSE_FIRST_WORDS = frozenset(
    {
        "a",
        "an",
        "the",
        "this",
        "that",
        "these",
        "those",
        "must",
        "should",
        "will",
        "would",
        "can",
        "could",
        "may",
        "might",
        "is",
        "are",
        "was",
        "were",
        "has",
        "have",
        "had",
        "needs",
        "need",
        "requires",
        "require",
        "changed",
        "change",
        "updated",
        "update",
        "reset",
        "expires",
        "meeting",
        "tests",
        "characters",
        "minimum",
        "maximum",
        "policy",
        "rules",
        "documentation",
        "docs",
    }
)

# Words that follow "Authorization:" in prose, not credentials.
_AUTH_PROSE_WORDS = (
    _BENIGN_SECRET_VALUES
    | _PROSE_FIRST_WORDS
    | {
        "allowed",
        "blocked",
        "denied",
        "forbidden",
        "granted",
        "invalid",
        "needed",
        "needs",
        "pending",
        "unauthorized",
    }
)


_NON_SECRET_IDENTIFIER_KEYS = frozenset(
    {
        "next_token",
        "max_tokens",
        "input_tokens",
        "output_tokens",
        "token_count",
        "tokenizer",
        "tokens",
        "public_key",
        "sort_key",
        "cache_key",
        "foreign_key",
        "primary_key",
        "partition_key",
        "idempotency_key",
        "keyboard",
        "monkey",
        "turkey",
        "hockey",
        "bypass",
        "compass",
        "passenger",
        "passport",
        "passwordless",
    }
)


@functools.lru_cache(maxsize=8192)
def _is_secret_key(key: str) -> bool:
    # Pure function of the key; cached because logs repeat the same keys, and a long
    # line can hold hundreds of thousands of them.
    normalized = unquote(key).strip().strip("\"'").strip().lower()
    if not normalized:
        return False
    if normalized in SENSITIVE_KEYS:
        return True
    compact = re.sub(r"[^a-z0-9]+", "", normalized)
    if normalized in _NON_SECRET_IDENTIFIER_KEYS:
        return False
    if compact.endswith(_SECRET_KEY_COMPACT_SUFFIXES):
        return True
    if compact.startswith(_SECRET_KEY_COMPACT_PREFIXES):
        return True
    tokens = [token for token in re.split(r"[^a-z0-9]+", normalized) if token]
    if tokens and tokens[-1] in _KEY_QUALIFIERS:
        return False
    if any(token in _KEY_SECRET_TOKENS for token in tokens):
        return True
    return any(
        right == "key" and left in _KEY_PAIR_PREFIXES
        for left, right in zip(tokens, tokens[1:])
    )


# Unquoted "," and "}" also end a word, so a printed list or dict keeps its shape.
# "|" does not: it can be part of a password in a logged argument list.
_WORD_BREAKS = " \t\r;&,}"


_CONTRACTION = re.compile(r"(?:s|t|re|ll|ve|d|m)\b")


def _shell_words(line: str) -> Iterator[Tuple[int, int, str]]:
    """Yield (start, end, value) for each shell word, joining quoted and escaped parts.

    One pass over the line; an unclosed quote runs to the end of it.
    """

    index, length = 0, len(line)
    while index < length:
        if line[index] in _WORD_BREAKS:
            index += 1
            continue
        start = index
        value: List[str] = []
        quote = ""
        while index < length:
            char = line[index]
            if char == "\\" and quote != "'" and index + 1 < length:
                value.append(line[index + 1])
                index += 2
                continue
            if quote:
                if char == quote:
                    quote = ""
                else:
                    value.append(char)
            elif (
                char == "'"
                and 0 < index < length - 1
                and line[start] != "-"
                and line[index - 1].isalpha()
                and _CONTRACTION.match(line, index + 1)
            ):
                value.append(char)  # an apostrophe in prose, as in "can't"
            elif char in "\"'":
                quote = char
            elif char in _WORD_BREAKS:
                break
            else:
                value.append(char)
            index += 1
        yield start, index, "".join(value)


_PASSWORD_PROGRAMS = ("mysql", "mysqldump", "mysqladmin", "mysqlsh", "sshpass", "curl")
_PROGRAM_PREFIX = re.compile(r"[|(`=]")


def _secret_span(line: str, start: int, end: int) -> Tuple[int, int]:
    """Keep the quotes around a secret that is exactly one quoted string."""

    if end - start >= 2 and line[start] in "\"'" and line.find(line[start], start + 1) == end - 1:
        return start + 1, end - 1
    return start, end


def _password_arguments(line: str, depth: int = 0) -> List[Tuple[int, int, str]]:
    """Spans of the passwords given to mysql, sshpass and curl on one line."""

    spans: List[Tuple[int, int, str]] = []
    command = ""
    expected = ""  # pattern name, when the next word is the password
    for start, end, value in _shell_words(line):
        if expected:
            raw, expected_name, expected = start, expected, ""
            if expected_name == "curl_user_password":
                colon = line.find(":", start, end)
                if colon < 0:
                    continue
                raw = colon + 1
                # "user:password" in one pair of quotes: leave the closing quote.
                if line[start] in "\"'" and line.find(line[start], start + 1) == end - 1:
                    end -= 1
            spans.append(_secret_span(line, raw, end) + (expected_name,))
            continue
        if (
            depth < 2  # bash -c "..." and ssh host "...": read the quoted command too
            and line[start] in "\"'"
            and end - start > 2
            and line[end - 1] == line[start]
            and any(name in value.lower() for name in _PASSWORD_PROGRAMS)
        ):
            inner = _password_arguments(line[start + 1 : end - 1], depth + 1)
            if inner and not expected:
                spans.extend((a + start + 1, b + start + 1, name) for a, b, name in inner)
                continue
        # "$(curl", "(mysql", "cmd=mysql" and "x|mysql" all start the program.
        program = _PROGRAM_PREFIX.split(value)[-1].rsplit("/", 1)[-1].lower()
        if program in _PASSWORD_PROGRAMS:
            command = program
            continue
        if not value.startswith("-"):
            if command == "sshpass":
                command = ""  # the wrapped command starts; its -p is a port
            continue
        # Offset of the flag inside the raw word, past an opening quote.
        offset = start + (1 if line[start] in "\"'" else 0)
        last = end - 1 if offset > start and line[end - 1] == line[start] else end
        if command.startswith("mysql"):
            if value.startswith("-p") and len(value) > 2:
                spans.append(_secret_span(line, offset + 2, last) + ("mysql_password",))
        elif command == "sshpass":
            if value == "-p":
                expected = "sshpass_password"
            elif value.startswith("-p"):
                spans.append(_secret_span(line, offset + 2, last) + ("sshpass_password",))
        elif command == "curl":
            if value == "--user" or (value[1:].isalpha() and value.endswith("u")):
                expected = "curl_user_password"
            elif value.startswith(("-u", "--user=")):
                colon = line.find(":", start, end)
                if colon >= 0:
                    spans.append(_secret_span(line, colon + 1, last) + ("curl_user_password",))
    return [span for span in spans if span[1] > span[0]]


def _is_meaningful_secret(value: str) -> bool:
    cleaned = value.strip().strip("\"'").strip()
    if not cleaned:
        return False
    lowered = cleaned.lower()
    if "***" in cleaned and not all(char == "*" for char in cleaned):
        return False
    if lowered in _BENIGN_SECRET_VALUES:
        return False
    if re.fullmatch(r"[|>][-+]?[0-9]?", lowered):
        return False
    parts = lowered.split()
    if len(parts) > 1 and (
        parts[0] in _BENIGN_SECRET_VALUES
        or parts[0] in _PROSE_FIRST_WORDS
        or parts[0].isdigit()
    ):
        return False
    if lowered.isdecimal() and int(lowered) <= 65535:
        return False
    return True


def _is_meaningful_assignment_secret(value: str) -> bool:
    cleaned = value.strip().strip("\"'").strip()
    if not cleaned:
        return False
    if cleaned.lower() == "value":
        return True
    if cleaned.isdigit():
        return True
    return _is_meaningful_secret(value)


_STAR_RUN = re.compile(r"\**")
_NON_SPACE_RUN = re.compile(r"\S*")
_PATH_START = re.compile(r"\s*/")


def _is_meaningful_env_secret(value: str) -> bool:
    cleaned = value.strip().strip("\"'").strip()
    if not cleaned:
        return False
    lowered = cleaned.lower()
    if "***" in cleaned and not all(char == "*" for char in cleaned):
        return False
    if lowered in _BENIGN_SECRET_VALUES:
        return False
    if re.fullmatch(r"[|>][-+]?[0-9]?", lowered):
        return False
    return True


def _is_basic_credential(value: str) -> bool:
    cleaned = value.strip().strip("\"'")
    if len(cleaned) < 4:
        return False
    try:
        decoded = base64.b64decode(cleaned, validate=True)
    except (ValueError, TypeError):
        return False
    return b":" in decoded


def _secret_key_context(match: "re.Match[str]") -> bool:
    key = match.groupdict().get("key")
    return bool(key and _is_secret_key(key))


def _env_secret_key_context(match: "re.Match[str]") -> bool:
    key = match.groupdict().get("key", "").strip().strip("\"'")
    return bool(key and ("_" in key or key.isupper()) and _is_secret_key(key))


def _password_assignment_context(match: "re.Match[str]") -> bool:
    key = match.groupdict().get("key", "")
    if key.strip().strip("\"'").lower() in {"authorization", "proxy-authorization"}:
        return False
    return _is_secret_key(key)


def _looks_like_secret_value(value: str) -> bool:
    cleaned = value.strip().strip("\"'")
    if len(cleaned) < 8:
        return False
    classes = sum(
        (
            any(char.islower() for char in cleaned),
            any(char.isupper() for char in cleaned),
            any(char.isdigit() for char in cleaned),
            any(not char.isalnum() for char in cleaned),
        )
    )
    return classes >= 2 or len(cleaned) >= 24


def _url_secret_context(match: "re.Match[str]") -> bool:
    if match.groupdict().get("key", "").lower() == "key":
        return _looks_like_secret_value(match.group("secret"))
    return True



# Longest run each PII scan reads from one start. A run longer than this cannot be a
# phone number, card number or address, so the scan gives up instead of reading to the
# end of the line from every digit (which made "1.1.1..." lines O(n^2)). Each run is
# matched by a bounded character class, so one start costs at most maximum + 1 steps.
_PHONE_MAX = 40
_PHONE_RUN = re.compile(r"[0-9\-. ()+]{1,%d}" % (_PHONE_MAX + 1))
_CARD_MAX = 40
_CARD_RUN = re.compile(r"[0-9 \-]{1,%d}" % (_CARD_MAX + 1))
_IPV4_MAX = 15
_IPV4_RUN = re.compile(r"[0-9.]{1,%d}" % (_IPV4_MAX + 1))
_IPV6_MAX = 45
_IPV6_RUN = re.compile(r"[0-9a-fA-F:]{1,%d}" % (_IPV6_MAX + 1))
# At least four digits within the next 32 characters of phone/card punctuation.
# A "<...>" span inside a URL or query value (a placeholder): no "<" inside, bounded.
_ANGLE_SPAN = re.compile(r"<[^<>]{0,256}>")
# Same character classes as the old loops: isalnum() or "._%+-" (local part), and
# isalnum() or ".-" (domain); [^\W_] is a letter or digit.
# isalnum() or "_.%-", not running into "%3d" (an encoded "=")
# .netrc: "machine <host>" or "default", then login/account/password pairs, on one
# line or one per line (tokens may be separated by any whitespace, newlines too).
_NETRC_LINE = re.compile(
    r"[ \t]*(?:machine[ \t]+\S+|default)(?:\s+(?:login|account)\s+\S+){0,8}"
    r"\s+password[ \t]+(?P<secret>\S+)"
)
_NETRC_SPAN = 4096
# .pgpass: host:port:database:user:password, the port a number or "*".
# The host is "*" or holds a letter, so a time stamp such as 10:30:00:INFO:x is not one.
_PGPASS_LINE = re.compile(
    r"(?:\*|[^:\s]{0,254}[A-Za-z][^:\s]{0,254}):(?:[0-9]{1,5}|\*):[^:\s]{1,255}:[^:\s]{1,255}:"
    r"(?P<secret>[^\s]{1,1024})[ \t]*\r?$"
)
_HEREDOC_START = re.compile(
    r"<<-?[ \t]*(?P<q>[\"']?)(?P<marker>[A-Za-z_][A-Za-z0-9_]{0,31})(?P=q)[ \t]*\r?\n"
)
_URL_HARD_RUN = re.compile(r"[^ \t\r\n\"')>?#]*")
_URL_HOST_RUN = re.compile(r"[^ \t\r\n\"')>/?#]*")
_URL_TAIL_RUN = re.compile(r"[^ \t\r\n\"')>\]]*")
_URL_DELIM = re.compile(r"[\r\n?#\"')>]")
_HEADER_BARE_VALUE = re.compile(r"[^\s\"',;]{0,4096}")
_KEY_RUN = re.compile(r"(?:(?!%3[dD])[\w.%\-])*")
# isalnum() or "-_"
_HEADER_NAME_RUN = re.compile(r"[\w\-]*")
_EMAIL_LOCAL = re.compile(r"(?:[^\W_]|[._%+\-])*")
_EMAIL_DOMAIN = re.compile(r"(?:[^\W_]|[.\-])*")
_XML_ATTR = re.compile(
    r"""(?P<name>[A-Za-z_][\w:.-]{0,63})\s*=\s*(?:"(?P<dq>[^"]{0,4096})"|'(?P<sq>[^']{0,4096})')"""
)
_XML_ESCAPED_OPEN = re.compile(r"&lt;(?P<name>[a-z_][\w:.-]{0,63})&gt;")
# An escaped tag, &lt;add key=&quot;password&quot; value=&quot;x&quot;/&gt;, ending at
# the first &gt; and never running past the next &lt; (so it stays linear).
_XML_ESCAPED_TAG = re.compile(r"&lt;(?:[^&<>]|&(?!lt;|gt;)){1,4096}?&gt;")
_XML_ESCAPED_ATTR = re.compile(
    r"(?P<name>[A-Za-z_][\w:.-]{0,63})\s*=\s*(?P<q>&quot;|&#34;|&apos;|&#39;)"
    r"(?P<v>(?:(?!&quot;|&#34;|&apos;|&#39;).){0,4096})(?P=q)",
    re.IGNORECASE,
)
_XML_TAG = re.compile(r"<[^<>]{0,4096}>")
_CONTAINER_VALUE = re.compile(r"[^,)\]}\r\n]*")
# Connection strings: "Server=s;Password=x;Database=d", in an attribute or alone.
_CONN_PAIRS_BEFORE = re.compile(r"(?:\s*[A-Za-z][A-Za-z0-9 _.]{0,63}=[^;\"'\r\n]{0,1024};)*\s*")
_CONN_STOP = re.compile(r"[;\"'\r\n]")
_CONN_NEXT_KEY = re.compile(r"\s*[A-Za-z][A-Za-z0-9 _.]{0,63}=")
_QUERY_KEY = re.compile(r"[^= \t\r\n&?#]*")
_SSN_RE = re.compile(r"\d{3}-\d{2}-\d{4}")
_FOUR_DIGITS = re.compile(r"(?:[\-. ()+]*[0-9]){4}")


def _closing_quote(text: str, start: int, quote: str) -> int:
    """Index of the quote that closes a string opened just before start; -1 if none.

    A quote after an odd number of backslashes is escaped ('it\\'s' as Python prints
    it) and does not close the string. If no unescaped quote follows, the first quote
    closes it, so a value that ends in a backslash ("C:\\dir\\") is still read. Each
    backslash is looked at once, so this stays linear."""
    first = text.find(quote, start)
    pos = first
    while pos >= 0:
        slashes = 0
        back = pos - 1
        while back >= start and text[back] == "\\":
            slashes += 1
            back -= 1
        if slashes % 2 == 0:
            return pos
        pos = text.find(quote, pos + 1)
    return first


_TRIPLE_LOOKAHEAD = 65536
_triple_memo: Dict[str, Tuple[Any, int, int]] = {}


def _next_triple_quote(text: str, start: int, triple: str) -> int:
    """Start of the next triple quote at or after start, at most 64 KiB ahead; -1 if
    none. The last answer per kind of quote is kept, so a line of many unclosed
    openers searches each part of the line about once."""
    hit = _triple_memo.get(triple)
    if hit is not None and hit[0] is text and hit[1] <= start and (hit[2] >= start or hit[2] < 0):
        found = hit[2]
        if found < 0 or found - start > _TRIPLE_LOOKAHEAD:
            return -1
        return found
    found = text.find(triple, start)
    _triple_memo[triple] = (text, start, found)
    if found < 0 or found - start > _TRIPLE_LOOKAHEAD:
        return -1
    return found


def _value_start(text: str, cursor: int, blank_lines: bool) -> int:
    """Where a value starts when its key ends a line: past shell line continuations
    (up to three "\\" lines in a row) and, when blank_lines is set, past up to three
    blank lines (JSON, YAML). Returns cursor unchanged when no value follows."""
    probe = cursor
    if text.startswith("\\\n", probe) or text.startswith("\\\r\n", probe):
        # Up to three continuation lines in a row ("PASSWORD=\\" then "\\" then x).
        for _ in range(3):
            probe = text.find("\n", probe) + 1
            while probe < len(text) and text[probe] in " \t":
                probe += 1
            if not (text.startswith("\\\n", probe) or text.startswith("\\\r\n", probe)):
                break
        if probe < len(text) and text[probe] not in "\r\n\\":
            cursor = probe
    elif blank_lines and cursor < len(text) and text[cursor] in "\r\n":
        for _ in range(4):
            if probe < len(text) and text[probe] == "\r":
                probe += 1
            if probe >= len(text) or text[probe] != "\n":
                break
            probe += 1
            while probe < len(text) and text[probe] in " \t":
                probe += 1
            if probe < len(text) and text[probe] not in "\r\n":
                cursor = probe
                break
    return cursor


def _indented_line_start(text: str, index: int) -> bool:
    """True when only spaces or tabs stand between the line start and index."""
    back = index - 1
    while back >= 0 and text[back] in " \t":
        back -= 1
    return back < 0 or text[back] == "\n"


def _bounded_run(text: str, index: int, run: "re.Pattern[str]", maximum: int) -> int:
    """End of the run that run matches at index, or -1 if it is longer than maximum."""
    match = run.match(text, index)
    if match is None:
        return index
    end = match.end()
    if end - index > maximum:
        return -1
    return end



def _xml_attr_value(match: "re.Match[str]") -> str:
    value = match.group("dq")
    return value if value is not None else (match.group("sq") or "")


_HEREDOC_LOOKAHEAD = 65536
_heredoc_memo: Dict[str, Tuple[Any, int, int, int]] = {}


@functools.lru_cache(maxsize=64)
def _heredoc_line(marker: str) -> "re.Pattern[str]":
    return re.compile(r"(?m)^[ \t]*" + re.escape(marker) + r"[ \t]*\r?$")


def _heredoc_terminator(text: str, start: int, marker: str) -> int:
    """Start of the line that ends a heredoc body (the marker alone, maybe indented),
    looking at most 64 KiB ahead; -1 if there is none.

    The last answer per marker is remembered, so many heredoc starts on one long
    line do not each search the same 64 KiB again.
    """
    limit = min(len(text), start + _HEREDOC_LOOKAHEAD)
    hit = _heredoc_memo.get(marker)
    search_from = start
    if hit is not None and hit[0] is text and hit[1] <= start:
        found, searched_to = hit[2], hit[3]
        if found >= start:
            return found if found < limit else -1
        if searched_to >= limit:
            return -1
        search_from = max(start, searched_to - len(marker) - 64)
    match = _heredoc_line(marker).search(text, search_from, limit)
    found = match.start() if match else -1
    if len(_heredoc_memo) > 64:
        _heredoc_memo.clear()
    _heredoc_memo[marker] = (text, start, found, limit)
    return found


def _luhn(candidate: str) -> bool:
    digits = [int(char) for char in candidate if char.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _is_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def _is_ipv6(value: str) -> bool:
    if ":" not in value:
        return False
    try:
        ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class Pattern:
    name: str


_PATTERNS: Dict[str, Pattern] = {
    name: Pattern(name) for name in DEFAULT_PATTERNS + IP_PATTERNS
}
ALL_PATTERN_NAMES = tuple(_PATTERNS)


def available_patterns() -> Tuple[str, ...]:
    return ALL_PATTERN_NAMES


@dataclass
class RedactionPolicy:
    mode: str = "mask"
    salt: str = ""
    redact_ips: bool = False
    patterns: List[str] = field(default_factory=lambda: list(DEFAULT_PATTERNS))
    disabled_patterns: List[str] = field(default_factory=list)
    skip_fields: List[str] = field(default_factory=lambda: list(DEFAULT_SKIP_FIELDS))

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ValueError(f"redaction mode must be one of {MODES}, got {self.mode!r}")
        if "all" in self.patterns:
            self.patterns = list(ALL_PATTERN_NAMES)
        if self.redact_ips:
            for name in IP_PATTERNS:
                if name not in self.patterns:
                    self.patterns.append(name)
        unknown = sorted(set(self.patterns) - set(ALL_PATTERN_NAMES))
        if unknown:
            raise ValueError(f"unknown redaction pattern(s): {', '.join(unknown)}")
        disabled = sorted(set(self.disabled_patterns) - set(ALL_PATTERN_NAMES))
        if disabled:
            raise ValueError(f"unknown disabled pattern(s): {', '.join(disabled)}")

    @classmethod
    def default(cls) -> "RedactionPolicy":
        return cls()

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RedactionPolicy":
        if not isinstance(data, dict):
            raise ValueError("redaction policy must be a JSON object")
        return cls(
            mode=str(data.get("mode", "mask")),
            salt=str(data.get("salt", "")),
            redact_ips=bool(data.get("redact_ips", False)),
            patterns=[str(item) for item in data.get("patterns", DEFAULT_PATTERNS)],
            disabled_patterns=[str(item) for item in data.get("disabled_patterns", [])],
            skip_fields=[str(item) for item in data.get("skip_fields", DEFAULT_SKIP_FIELDS)],
        )

    @classmethod
    def from_file(cls, path: str) -> "RedactionPolicy":
        with open(path, "r", encoding="utf-8") as handle:
            return cls.from_dict(json.load(handle))

    def active_patterns(self) -> List[Pattern]:
        return [
            _PATTERNS[name]
            for name in self.patterns
            if name in _PATTERNS and name not in self.disabled_patterns
        ]


class Redactor:
    """Apply a :class:`RedactionPolicy` to text, values and events."""

    def __init__(self, policy: Optional[RedactionPolicy] = None, salt: Optional[str] = None):
        self.policy = policy or RedactionPolicy.default()
        if salt is not None:
            self.policy.salt = salt
        elif not self.policy.salt:
            self.policy.salt = os.environ.get(DEFAULT_SALT_ENV, "")
        self.patterns = self.policy.active_patterns()
        self.counts: Counter = Counter()

    @classmethod
    def from_file(cls, path: str, salt: Optional[str] = None) -> "Redactor":
        return cls(RedactionPolicy.from_file(path), salt=salt)

    def _placeholder(self, name: str, secret: str) -> str:
        mode = self.policy.mode
        if mode == "hash":
            digest = hashlib.sha256(
                f"{self.policy.salt}:{name}:{secret}".encode("utf-8")
            ).hexdigest()[:12]
            return f"<HASH:{name}:{digest}>"
        if mode == "partial":
            return _partial(name, secret)
        return f"<REDACTED:{name}>"

    def _stable_placeholder(self, name: str, secret: str) -> str:
        digest = hashlib.sha256(
            f"{self.policy.salt}:{name}:{secret}".encode("utf-8")
        ).hexdigest()[:12]
        return f"<ID:{name}:{digest}>"

    # ------------------------------------------------------------------
    # Linear scanner
    # ------------------------------------------------------------------

    _HEADER_NAMES = frozenset(
        {
            "authorization",
            "proxy-authorization",
            "x-authorization",
            "x-api-key",
            "x-auth-token",
            "x-amz-security-token",
            "private-token",
            "cookie",
            "set-cookie",
            "ocp-apim-subscription-key",
            "x-functions-key",
            "x-goog-api-key",
            "api-key",
            "apikey",
            "x-access-token",
        }
    )
    _HEADER_FIRST_LETTERS = frozenset(name[0] for name in _HEADER_NAMES)
    # Authorization headers also appear as "Name=value" as well as "Name: value".
    _AUTH_HEADERS = frozenset(
        {
            "authorization",
            "proxy-authorization",
            "x-authorization",
        }
    )
    # Headers whose whole value is the credential (no scheme word).
    _TOKEN_HEADERS = frozenset(
        {
            "x-api-key",
            "x-auth-token",
            "x-amz-security-token",
            "private-token",
            "ocp-apim-subscription-key",
            "x-functions-key",
            "x-goog-api-key",
            "api-key",
            "apikey",
            "x-access-token",
        }
    )
    _AUTH_SCHEMES = frozenset(
        {
            "bearer",
            "token",
            "digest",
            "negotiate",
            "ntlm",
            "apikey",
            "sso-key",
            "aws4-hmac-sha256",
            "basic",
            # other registered schemes (IANA HTTP Authentication Scheme Registry)
            "hoba",
            "mutual",
            "scram-sha-1",
            "scram-sha-256",
            "vapid",
            "dpop",
            "gnap",
            "privatetoken",
            "concealed",
        }
    )
    _COMMANDS = frozenset(
        {
            "mysql",
            "mysqldump",
            "mysqladmin",
            "mysqlsh",
            "sshpass",
            "curl",
            "psexec",
            "psexec64",
            "login",
            "docker",
            "podman",
            "helm",
            "az",
            "htpasswd",
            "openssl",
            "converttosecurestring",
            "echo",
            "net",
            "kubectl",
            "wget",
            "rediscli",
        }
    )
    # First letters of every command word, a cheap test before _scan_command.
    _COMMAND_FIRST_LETTERS = frozenset(word[0] for word in _COMMANDS)
    _SECRET_FLAG_WORDS = frozenset(
        {
            "password",
            "passwd",
            "pwd",
            "secret",
            "token",
            "apikey",
            "api-key",
            "access-key",
            "secret-key",
            "passphrase",
        }
    )
    _QUERY_SECRET_KEYS = frozenset(
        {
            "token",
            "key",
            "sig",
            "signature",
            "code",
            "session",
            "sid",
            "auth",
            "ticket",
            "samlresponse",
            "access_token",
            "refresh_token",
            "password",
            "pass",
            "pwd",
            "api_key",
            "apikey",
            "client_secret",
        }
    )

    @staticmethod
    def _is_word_char(char: str) -> bool:
        return char.isalnum() or char in "_-."

    @classmethod
    def _at_word_start(cls, text: str, index: int) -> bool:
        return index == 0 or not cls._is_word_char(text[index - 1])

    @staticmethod
    def _is_key_char(char: str) -> bool:
        return char.isalnum() or char in "_.%-"

    @classmethod
    def _read_key(cls, text: str, index: int) -> int:
        # Key characters are isalnum() or "_.%-", stopping before "%3d" (an encoded
        # "="), at most 128 of them. One regex match instead of a Python loop.
        return _KEY_RUN.match(text, index, index + 128).end()

    def _read_token(self, text: str, index: int, extra: str = "") -> int:
        # Every position inside one run of token characters ends at the same place, so
        # remember the last run per character set. Without this, a line such as
        # "eyJa.eyJa.eyJa..." rescans the rest of the run from every start: O(n^2).
        cache = self.__dict__.setdefault("_token_run_cache", {})
        hit = cache.get(extra)
        if hit is not None and hit[0] is text and hit[1] <= index < hit[2]:
            return hit[2]
        allowed = "_" + extra
        end = index
        while end < len(text) and (text[end].isalnum() or text[end] in allowed):
            end += 1
        cache[extra] = (text, index, end)
        return end

    def _run_dots(self, text: str, start: int, end: int) -> List[int]:
        """Positions of '.' in text[start:end], computed once per token run."""
        hit = self.__dict__.get("_jwt_dot_cache")
        if hit is not None and hit[0] is text and hit[1] <= start and end == hit[2]:
            return hit[3]
        dots = [i for i in range(start, end) if text[i] == "."]
        self.__dict__["_jwt_dot_cache"] = (text, start, end, dots)
        return dots

    def _container_end(self, text: str, cursor: int) -> int:
        # Every start inside one run without ",)]}" or a newline ends at the same place.
        # Trailing blanks are trimmed here too, once per run.
        hit = self.__dict__.get("_container_cache")
        if hit is not None and hit[0] is text and hit[1] <= cursor <= hit[2]:
            return hit[2]
        end = _CONTAINER_VALUE.match(text, cursor).end()
        while end > cursor and text[end - 1] in " \t":
            end -= 1
        self.__dict__["_container_cache"] = (text, cursor, end)
        return end

    # A value that runs to the end of the line is shared by every key before it on that
    # line. _refused_in_place says "not a secret" without copying the rest of the line
    # each time, which made "pass:could pass:could ..." O(n^2). Each helper remembers
    # its last answer, so a shared stretch of text is walked once.

    def _cleaned_end(self, text: str, start: int, end: int) -> int:
        """End of text[start:end] after strip(), strip quotes, strip()."""
        # One answer per end: keys on one line can have different value ends.
        cache = self.__dict__.get("_cleaned_end_cache")
        if cache is None or cache[0] is not text:
            cache = self.__dict__["_cleaned_end_cache"] = (text, {})
        hit = cache[1].get(end)
        if hit is not None and start < hit:
            return hit
        stop = end
        while stop > start and text[stop - 1].isspace():
            stop -= 1
        while stop > start and text[stop - 1] in "\"'":
            stop -= 1
        while stop > start and text[stop - 1].isspace():
            stop -= 1
        if stop > start:  # otherwise the trimming stopped only because of start
            cache[1][end] = stop
        return stop

    def _word_end(self, text: str, start: int) -> int:
        hit = self.__dict__.get("_word_end_cache")
        if hit is not None and hit[0] is text and hit[1] <= start <= hit[2]:
            return hit[2]
        end = _NON_SPACE_RUN.match(text, start).end()
        self.__dict__["_word_end_cache"] = (text, start, end)
        return end

    def _digits_end(self, text: str, start: int) -> int:
        hit = self.__dict__.get("_digits_end_cache")
        if hit is not None and hit[0] is text and hit[1] <= start < hit[2]:
            return hit[2]
        end = start
        while end < len(text) and text[end].isdigit():
            end += 1
        self.__dict__["_digits_end_cache"] = (text, start, end)
        return end

    def _refused_in_place(self, text: str, start: int, end: int, prose: bool) -> bool:
        """True only when the value checks would refuse text[start:end]: it is blank,
        holds "***" beside other characters, or (when prose is set) is several words
        of which the first is ordinary."""
        while start < end and text[start].isspace():
            start += 1
        while start < end and text[start] in "\"'":
            start += 1
        while start < end and text[start].isspace():
            start += 1
        end = self._cleaned_end(text, start, end)
        if start >= end:
            return True
        if self._holds_mask(text, start, end) and _STAR_RUN.match(text, start, end).end() < end:
            return True
        if not prose:
            return False
        space = self._word_end(text, start)
        if space >= end:
            return False
        if space - start <= 16:
            word = text[start:space].lower()
            if word in _BENIGN_SECRET_VALUES or word in _PROSE_FIRST_WORDS:
                return True
        return self._digits_end(text, start) >= space

    def _holds_mask(self, text: str, start: int, end: int) -> bool:
        """"***" in text[start:end], searching each part of a text about once."""
        hit = self.__dict__.get("_mask_cache")
        if hit is None or hit[0] is not text or hit[1] > start or 0 <= hit[2] < start:
            hit = self.__dict__["_mask_cache"] = (text, start, text.find("***", start))
        return 0 <= hit[2] <= end - 3

    def _read_value(self, text: str, index: int) -> int:
        # As in _read_token: every start inside one run ends at the same place.
        hit = self.__dict__.get("_value_run_cache")
        if hit is not None and hit[0] is text and hit[1] <= index < hit[2]:
            return hit[2]
        end = index
        while end < len(text) and text[end] not in " \t\r\n,;&}\"'":
            end += 1
        self.__dict__["_value_run_cache"] = (text, index, end)
        return end

    def _emit(self, name: str, secret: str, quote: str = "", stable: bool = False) -> str:
        self._last_emit_name = name
        if is_placeholder(secret) or _starts_with_placeholder(secret):
            return quote + secret + quote
        if stable and name in IDENTITY_PATTERNS:
            return quote + self._stable_placeholder(name, secret) + quote
        return quote + self._placeholder(name, secret) + quote

    def _scan_xml(self, text: str, lower: str, index: int):
        if text[index] != "<":
            return None
        # A tag holds no "<" and is bounded, so a line of many "<" without ">" no
        # longer searches the rest of the line from each one (that was O(n^2)).
        tag_match = _XML_TAG.match(text, index)
        if tag_match is None:
            return None
        tag_end = tag_match.end() - 1
        tag = text[index + 1 : tag_end].strip()
        if not tag:
            return None
        if tag[0] in "/!?":
            return tag_end + 1, text[index : tag_end + 1]
        tag_name = tag.split(None, 1)[0].rstrip("/")
        local_name = tag_name.split(":")[-1]
        raw_tag = text[index : tag_end + 1]
        # Name/value pairs in attributes: <add key="DbPassword" value="..."/>,
        # <property name="password" value="..."/>.
        names = {}
        for attr in _XML_ATTR.finditer(raw_tag):
            names[attr.group("name").lower()] = attr
        label = names.get("key") or names.get("name")
        labelled_secret = label is not None and _is_secret_key(_xml_attr_value(label))
        value_attr = names.get("value")
        if labelled_secret and value_attr is not None:
            secret = _xml_attr_value(value_attr)
            if (
                secret
                and not is_placeholder(secret)
                and _is_meaningful_assignment_secret(secret)
            ):
                group = "dq" if value_attr.group("dq") is not None else "sq"
                start, stop = value_attr.start(group), value_attr.end(group)
                return tag_end + 1, (
                    raw_tag[:start] + self._emit("password_assignment", secret) + raw_tag[stop:]
                )
            return tag_end + 1, raw_tag
        if not (_is_secret_key(local_name) or labelled_secret):
            return None
        if raw_tag.endswith("/>"):
            return tag_end + 1, raw_tag
        close_tag = "</" + tag_name + ">"
        body_start = tag_end + 1
        if labelled_secret and not _is_secret_key(local_name):
            # .NET settings: <setting name="ClientSecret"><value>x</value></setting>;
            # <entry key="password">x</entry> keeps its own text body.
            child = body_start
            while child < len(text) and child < body_start + 256 and text[child] in " \t\r\n":
                child += 1
            if lower.startswith("<value>", child):
                tag_name, close_tag, body_start = "value", "</value>", child + 7
        cdata = lower.startswith("<![cdata[", body_start)
        if cdata:
            cdata_end = text.find("]]>", body_start + 9, body_start + 9 + 8192)
            if cdata_end < 0:
                return tag_end + 1, raw_tag
            value_start, value_stop = body_start + 9, cdata_end
            close = cdata_end + 3
        else:
            close = text.find("<", body_start, body_start + 8192)
            value_start, value_stop = body_start, close
        if close < 0 or not lower.startswith(close_tag.lower(), close):
            return tag_end + 1, raw_tag
        value = text[value_start:value_stop]
        if (
            not value
            or is_placeholder(value.strip())
            or _starts_with_placeholder(value.strip())
            or not _is_meaningful_assignment_secret(value)
        ):
            return None
        end = close + len(close_tag)
        return (
            end,
            text[index:value_start]
            + self._emit("password_assignment", value)
            + text[value_stop:end],
        )

    def _scan_xml_escaped_attrs(self, text: str, lower: str, index: int):
        """&lt;add key=&quot;password&quot; value=&quot;x&quot;/&gt;: the escaped form
        of a name/value attribute pair."""
        tag = _XML_ESCAPED_TAG.match(text, index)
        if tag is None or "=" not in text[index : tag.end()]:
            return None
        raw = text[index : tag.end()]
        names = {}
        for attr in _XML_ESCAPED_ATTR.finditer(raw):
            names[attr.group("name").lower()] = attr
        label = names.get("key") or names.get("name")
        value_attr = names.get("value")
        if label is None or value_attr is None or not _is_secret_key(label.group("v")):
            return None
        secret = value_attr.group("v")
        if not secret or is_placeholder(secret) or not _is_meaningful_assignment_secret(secret):
            return None
        start, stop = value_attr.span("v")
        return tag.end(), raw[:start] + self._emit("password_assignment", secret) + raw[stop:]

    def _scan_xml_escaped(self, text: str, lower: str, index: int):
        """&lt;password&gt;value&lt;/password&gt; as XML appears inside HTML or logs."""
        match = _XML_ESCAPED_OPEN.match(lower, index)
        if match is None:
            return self._scan_xml_escaped_attrs(text, lower, index)
        name = text[match.start("name") : match.end("name")]
        if not _is_secret_key(name.split(":")[-1]):
            return None
        close_tag = "&lt;/" + name.lower() + "&gt;"
        body_start = match.end()
        close = lower.find("&lt;", body_start, body_start + 8192)
        if close < 0 or not lower.startswith(close_tag, close):
            return None
        value = text[body_start:close]
        if (
            not value
            or is_placeholder(value.strip())
            or not _is_meaningful_assignment_secret(value)
        ):
            return None
        end = close + len(close_tag)
        replacement = self._emit("password_assignment", value)
        return end, text[index:body_start] + replacement + text[close:end]

    def _scan_private_key(self, text: str, lower: str, index: int):
        if not lower.startswith("-----begin ", index):
            return None
        header_end = text.find("-----", index + 11)
        if header_end < 0:
            return None
        header = lower[index : header_end + 5]
        if "private key" not in header:
            return None
        body_start = header_end + 5
        end_marker = lower.find("-----end ", body_start)
        if end_marker >= 0:
            close = text.find("-----", end_marker + 9)
            if close >= 0:
                end = close + 5
                return end, self._emit("private_key", text[index:end])
        return len(text), self._emit("private_key", text[index:])

    def _scan_putty(self, text: str, lower: str, index: int):
        if lower.startswith("putty-user-key-file-", index):
            return len(text), self._emit("putty_private_key", text[index:])
        if not lower.startswith("private-lines:", index):
            return None
        line_end = text.find("\n", index)
        if line_end < 0:
            line_end = len(text)
        end = line_end
        while end < len(text):
            next_end = text.find("\n", end + 1)
            if next_end < 0:
                next_end = len(text)
            body = text[end + 1 : next_end].strip()
            if not body or not all(c.isalnum() or c in "+/=" for c in body):
                break
            end = next_end
        return end, self._emit("putty_private_key", text[index:end])

    def _known_token_at(self, text: str, lower: str, index: int):
        if index > 0 and (text[index - 1].isalnum() or text[index - 1] == "_"):
            return None
        candidates = (
            ("akia", "aws_access_key", 16, ""),
            ("asia", "aws_access_key", 16, ""),
            ("ghp_", "github_token", 20, ""),
            ("gho_", "github_token", 20, ""),
            ("ghu_", "github_token", 20, ""),
            ("ghs_", "github_token", 20, ""),
            ("ghr_", "github_token", 20, ""),
            ("github_pat_", "github_token", 20, "_"),
            ("glpat-", "gitlab_token", 8, "_-"),
            ("xoxb-", "slack_token", 10, "-"),
            ("xoxa-", "slack_token", 10, "-"),
            ("xoxp-", "slack_token", 10, "-"),
            ("xoxr-", "slack_token", 10, "-"),
            ("xoxs-", "slack_token", 10, "-"),
            ("npm_", "vendor_token", 10, ""),
            ("sk_live_", "vendor_token", 4, ""),
            ("sk_test_", "vendor_token", 4, ""),
            ("rk_live_", "vendor_token", 4, ""),
            ("rk_test_", "vendor_token", 4, ""),
            ("sk-proj-", "vendor_token", 8, "_-"),
            ("sk-", "vendor_token", 8, "_-"),
            ("aiza", "vendor_token", 4, "_-"),
            ("fwogzxyvyxdz", "vendor_token", 20, "+/="),
            ("iqojb3jpz2lu", "vendor_token", 20, "+/="),
        )
        for prefix, name, minimum, extra in candidates:
            if not lower.startswith(prefix, index):
                continue
            body_start = index + len(prefix)
            end = self._read_token(text, body_start, extra)
            if end - body_start < minimum:
                continue
            if name == "aws_access_key" and not all(
                text[i].isupper() or text[i].isdigit() for i in range(body_start, end)
            ):
                continue
            return end, self._emit(name, text[index:end])
        if lower.startswith("eyj", index):
            end = self._read_token(text, index, ".-")
            dots = self._run_dots(text, index, end)
            first = bisect.bisect_left(dots, index)
            inside = dots[first : first + 3]
            if len(inside) == 2:
                d1, d2 = inside
                if d1 - index >= 5 and d2 - d1 - 1 >= 5 and end - d2 - 1 >= 5:
                    return end, self._emit("jwt", text[index:end])
        if lower.startswith(
            (
                "https://hooks.slack.com/services/",
                "https://hooks.slack.com/workflows/",
                "https://hooks.slack.com/triggers/",
                "https://hooks.slack-gov.com/services/",
            ),
            index,
        ):
            end = index
            while end < len(text) and text[end] not in " \t\r\n\"')>":
                end += 1
            return end, self._emit("slack_token", text[index:end])
        return None

    def _scan_aws_secret_word(self, text: str, lower: str, index: int):
        if not self._at_word_start(text, index) or not lower.startswith("secret", index):
            return None
        end_word = index + 6
        if end_word < len(text) and self._is_word_char(text[end_word]):
            return None
        cursor = end_word
        if lower.startswith(" key", cursor):
            cursor += 4
        while cursor < len(text) and text[cursor] in " \t":
            cursor += 1
        value_start = cursor
        while cursor < len(text) and (text[cursor].isalnum() or text[cursor] in "/+="):
            cursor += 1
        value = text[value_start:cursor]
        if len(value) < 40:
            return None
        if all(c in "0123456789abcdefABCDEF" for c in value):
            return None
        return cursor, text[index:value_start] + self._emit("aws_secret_word", value)

    def _authorization_value(self, value: str) -> Tuple[str, int]:
        leading = value[: len(value) - len(value.lstrip())]
        body = value.strip()
        if not body:
            return value, 0
        first, _, rest = body.partition(" ")
        scheme = first.lower().rstrip(":")
        if scheme == "basic":
            token = rest.strip()
            if not token or " " in token:
                return value, 0
            if _is_basic_credential(token) or not token.isalpha():
                return leading + self._emit("basic_auth", token), 1
            return value, 0
        if scheme in self._AUTH_SCHEMES and rest.strip():
            name = "bearer_token" if scheme == "bearer" else "authorization_header"
            return leading + self._emit(name, rest.strip()), 1
        if is_placeholder(body) or _starts_with_placeholder(body):
            return value, 0
        if rest.strip():
            # Unknown scheme: everything after the scheme word is the credential.
            if scheme in _AUTH_PROSE_WORDS:
                return value, 0
            secret = rest.strip()
            if is_placeholder(secret) or _starts_with_placeholder(secret):
                return value, 0
            start = value.index(secret, len(leading) + len(first))
            end = start + len(secret)
            return (
                value[:start]
                + self._emit("authorization_header", secret)
                + value[end:]
            ), 1
        # No scheme word: a lone token is the credential itself.
        if scheme in self._AUTH_SCHEMES or scheme in _AUTH_PROSE_WORDS:
            return value, 0
        trailing = value[len(value.rstrip()) :]
        return leading + self._emit("authorization_header", body) + trailing, 1

    def _redact_cookie_line(self, value: str, set_cookie: bool) -> Tuple[str, int]:
        segments = value.split(";")
        output: List[str] = []
        count = 0
        for position, segment in enumerate(segments):
            if set_cookie and position > 0:
                output.append(segment)
                continue
            leading = segment[: len(segment) - len(segment.lstrip())]
            body = segment[len(leading) :]
            name, separator, secret = body.partition("=")
            if not separator or not name.strip() or not secret:
                output.append(segment)
                continue
            if not set_cookie and " " in name.strip():
                output.append(segment)
                continue
            if (
                is_placeholder(secret)
                or _starts_with_placeholder(secret)
                or ("***" in secret and not all(c == "*" for c in secret))
            ):
                output.append(segment)
                continue
            output.append(leading + name + "=" + self._emit("cookie_header", secret))
            count += 1
        return ";".join(output), count

    def _scan_header(self, text: str, lower: str, index: int):
        if not self._at_word_start(text, index):
            return None
        name_end = _HEADER_NAME_RUN.match(text, index, index + 64).end()
        name = lower[index:name_end]
        if name not in self._HEADER_NAMES:
            return None
        cursor = name_end
        while cursor < len(text) and text[cursor] in " \t":
            cursor += 1
        if lower.startswith("%3a", cursor):
            # URL-encoded "Name%3A%20value"
            cursor += 3
            while lower.startswith("%20", cursor):
                cursor += 3
        elif name in self._AUTH_HEADERS and lower.startswith("%3d", cursor):
            # URL-encoded "Name%3Dvalue"
            cursor += 3
            while lower.startswith("%20", cursor):
                cursor += 3
        elif cursor < len(text) and text[cursor] == ":":
            cursor += 1
        elif name in self._AUTH_HEADERS and cursor < len(text) and text[cursor] == "=":
            cursor += 1
        elif (
            name in self._TOKEN_HEADERS
            and cursor > name_end
            and _looks_like_secret_value(_HEADER_BARE_VALUE.match(text, cursor).group(0))
        ):
            # "header X-Auth-Token <value> sent": no colon, but a credential-shaped word.
            value_end = _HEADER_BARE_VALUE.match(text, cursor).end()
            return value_end, text[index:cursor] + self._emit(
                "authorization_header", text[cursor:value_end]
            )
        else:
            return None
        while cursor < len(text) and text[cursor] in " \t":
            cursor += 1
        line_end = self._line_end(text, cursor)
        # Inside a quoted argument (curl -H "X-Api-Key: x" https://h) the value ends at
        # the closing quote, so the quote and the rest of the command are kept.
        opener = text[index - 1] if index > 0 else ""
        if opener and opener in "\"'":
            closing = text.find(opener, cursor, line_end)
            if closing >= 0:
                line_end = closing
        value = text[cursor:line_end]
        # A quoted value: authorization: "Bearer x"
        inner_quote = value[:1] if value[:1] and value[:1] in "\"'" else ""
        if inner_quote:
            closing = value.find(inner_quote, 1)
            if closing > 0:
                replacement, found = self._header_value(name, value[1:closing])
                if found:
                    return cursor + closing + 1, (
                        text[index:cursor] + inner_quote + replacement + inner_quote
                    )
                return cursor + closing + 1, text[index : cursor + closing + 1]
        folded_header = not value.strip()
        if value.strip():
            parts = value.strip().split()
            folded_header = len(parts) == 1 and parts[0].lower() in self._AUTH_SCHEMES
        if folded_header and line_end < len(text) and text[line_end] == "\n":
            next_start = line_end + 1
            next_end = text.find("\n", next_start)
            if next_end < 0:
                next_end = len(text)
            folded = text[next_start:next_end]
            if folded[:1] in (" ", "\t") and folded.strip():
                lead_end = next_start
                while lead_end < next_end and text[lead_end] in " \t":
                    lead_end += 1
                token = text[lead_end:next_end].strip()
                return next_end, text[index:lead_end] + self._emit(
                    "authorization_header", token
                )
        if name in {"cookie", "set-cookie"}:
            replacement, found = self._redact_cookie_line(value, name == "set-cookie")
            if found:
                self._last_counts = Counter({"cookie_header": found})
                return line_end, text[index:cursor] + replacement
            return line_end, text[index:line_end]
        replacement, found = self._header_value(name, value)
        if found:
            return line_end, text[index:cursor] + replacement
        return line_end, text[index:line_end]

    def _header_value(self, name: str, value: str) -> Tuple[str, int]:
        if name in self._TOKEN_HEADERS:
            token = value.strip()
            if token and not is_placeholder(token):
                leading = value[: len(value) - len(value.lstrip())]
                trailing = value[len(value.rstrip()) :]
                return leading + self._emit("authorization_header", token) + trailing, 1
            return value, 0
        return self._authorization_value(value)

    def _query_key_is_secret(self, key: str) -> bool:
        normalized = unquote(key).strip().strip("\"'").lower()
        if normalized in self._QUERY_SECRET_KEYS:
            return True
        return _is_secret_key(normalized)

    def _query_value_is_secret(self, key: str, value: str) -> bool:
        cleaned = unquote(value).strip()
        if not cleaned or is_placeholder(cleaned) or _starts_with_placeholder(cleaned):
            return False
        normalized = unquote(key).strip().strip("\"'").lower()
        if normalized == "key":
            return _looks_like_secret_value(cleaned)
        if normalized in {"code", "session", "sid", "sig", "signature", "auth"}:
            if re.fullmatch(r"[A-Z]\d+", cleaned):
                return False
            return _is_meaningful_secret(cleaned)
        if normalized in {
            "token",
            "ticket",
            "samlresponse",
            "access_token",
            "refresh_token",
        }:
            if cleaned.lower() in {"<none>", "none", "null", "true", "false"}:
                return False
            return _is_meaningful_secret(cleaned)
        return _is_meaningful_secret(cleaned)

    def _redact_query_text(self, text: str) -> Tuple[str, int]:
        output: List[str] = []
        count = 0
        cursor = 0
        length = len(text)
        while cursor < length:
            char = text[cursor]
            if char not in "?&#":
                output.append(char)
                cursor += 1
                continue
            # The key runs to the next delimiter; only a "=" there makes a parameter.
            # Searching the whole rest of the text for "=" from every "?&#" made
            # lines like "#//#//..." O(n^2).
            equals = _QUERY_KEY.match(text, cursor + 1).end()
            if equals >= length or text[equals] != "=":
                output.append(char)
                cursor += 1
                continue
            key = text[cursor + 1 : equals]
            value_end = equals + 1
            if value_end < length and text[value_end] == "<":
                bracket = _ANGLE_SPAN.match(text, value_end)
                if bracket is not None:
                    value_end = bracket.end()
            if value_end == equals + 1 or text[value_end - 1] != ">":
                while value_end < length and text[value_end] not in "&# \t\r\n\"')>":
                    value_end += 1
            value = text[equals + 1 : value_end]
            if value.startswith("<") and ">" not in value:
                output.append(text[cursor:value_end])
                cursor = value_end
                continue
            if self._query_key_is_secret(key) and self._query_value_is_secret(
                key, value
            ):
                output.append(
                    text[cursor : equals + 1] + self._emit("url_secret_param", value)
                )
                count += 1
            else:
                output.append(text[cursor:value_end])
            cursor = value_end
        return "".join(output), count

    def _url_run_end(self, text: str, start: int, key: str, pattern: "re.Pattern[str]") -> int:
        """End of the run that pattern matches at start, remembered per run.

        Every start inside one run ends at the same place, so a line with many URL
        starts no longer rescans the same run from each one (that was O(n^2)).
        """
        memo = self.__dict__.setdefault("_url_run_memo", {})
        hit = memo.get(key)
        if hit is not None and hit[0] is text and hit[1] <= start <= hit[2]:
            return hit[2]
        end = pattern.match(text, start).end()
        memo[key] = (text, start, end)
        return end

    def _last_at_before(self, text: str, start: int, stop: int) -> int:
        """text.rfind("@", start, stop), remembered per stop: the answer for a later
        start is the same position when it is still at or after that start."""
        memo = self.__dict__.setdefault("_url_at_memo", {})
        hit = memo.get(stop)
        if hit is not None and hit[0] is text and start >= hit[1]:
            return hit[2] if hit[2] >= start else -1
        at = text.rfind("@", start, stop)
        if len(memo) > 64:
            memo.clear()
        memo[stop] = (text, start, at)
        return at

    def _first_url_delim(self, text: str, start: int) -> int:
        """Index of the first of CR, LF, ?, #, quote, ')' or '>' at or after start."""
        hit = self.__dict__.get("_url_delim_memo")
        if hit is not None and hit[0] is text and hit[1] <= start <= hit[2]:
            return hit[2]
        match = _URL_DELIM.search(text, start)
        pos = match.start() if match else len(text)
        self.__dict__["_url_delim_memo"] = (text, start, pos)
        return pos

    def _scan_url(self, text: str, lower: str, index: int):
        if not self._at_word_start(text, index):
            return None
        if lower.startswith("//", index):
            authority_start = index + 2
        else:
            cursor = index
            scheme_limit = min(len(text), index + 64)
            while cursor < scheme_limit and (
                text[cursor].isalnum() or text[cursor] in "+.-"
            ):
                cursor += 1
            if not lower.startswith("://", cursor):
                return None
            authority_start = cursor + 3
        hard_end = self._url_run_end(text, authority_start, "hard", _URL_HARD_RUN)
        at = self._last_at_before(text, authority_start, hard_end)
        if at < 0:
            last_at = self.__dict__.get("_url_last_at")
            if last_at is None or last_at[0] is not text:
                last_at = (text, text.rfind("@"))
                self.__dict__["_url_last_at"] = last_at
            at = last_at[1] if last_at[1] >= authority_start else -1
            if at >= 0 and self._first_url_delim(text, authority_start) < at:
                at = -1
        if at < 0:
            host_start = authority_start
        else:
            userinfo = text[authority_start:at]
            user, separator, secret = userinfo.partition(":")
            host_start = at + 1
            if separator and secret:
                host_end = self._url_run_end(text, host_start, "host", _URL_HOST_RUN)
                url_end = self._url_run_end(text, host_end, "url", _URL_TAIL_RUN)
                tail, found = self._redact_query_text(text[host_end:url_end])
                if found:
                    tail = text[host_start:host_end] + tail
                else:
                    tail = text[host_start:url_end]
                return url_end, (
                    text[index:authority_start]
                    + user
                    + ":"
                    + self._emit("db_url", secret)
                    + "@"
                    + tail
                )
        host_end = self._url_run_end(text, host_start, "host", _URL_HOST_RUN)
        url_end = self._url_run_end(text, host_end, "url", _URL_TAIL_RUN)
        # Query redaction only looks forward from each "?&#", so if it found nothing in
        # text[a:url_end] it finds nothing in any later suffix text[b:url_end], b > a.
        memo = self.__dict__.get("_url_nothing_memo")
        if memo is not None and memo[0] is text and memo[1] == url_end and host_end >= memo[2]:
            tail, found = "", 0
        else:
            tail, found = self._redact_query_text(text[host_end:url_end])
            if not found:
                self.__dict__["_url_nothing_memo"] = (text, url_end, host_end)
        if not found:
            if text.find("=", host_end, url_end) >= 0:
                return None
            return url_end, text[index:url_end]
        return url_end, text[index:host_end] + tail

    def _scan_query(self, text: str, index: int):
        end = index
        while end < len(text) and text[end] not in " \t\r\n\"')>":
            if text[end] == "<":
                bracket = _ANGLE_SPAN.match(text, end)
                if bracket is not None:
                    end = bracket.end()
                    continue
            end += 1
        replacement, _ = self._redact_query_text(text[index:end])
        return end, replacement

    def _scan_long_flag(self, text: str, lower: str, index: int):
        if not lower.startswith("--", index) or not self._at_word_start(text, index):
            return None
        name_end = index + 2
        while name_end < len(text) and (
            text[name_end].isalnum() or text[name_end] in "-_"
        ):
            name_end += 1
        flag = lower[index + 2 : name_end]
        parts = flag.split("-")
        if not (
            flag in self._SECRET_FLAG_WORDS
            or (parts and parts[-1] in self._SECRET_FLAG_WORDS)
        ):
            return None
        cursor = name_end
        if cursor < len(text) and text[cursor] == "=":
            cursor += 1
        elif cursor < len(text) and text[cursor] in " \t":
            while cursor < len(text) and text[cursor] in " \t":
                cursor += 1
        else:
            return None
        if cursor < len(text) and text[cursor] in "\"'":
            quote = text[cursor]
            close = _closing_quote(text, cursor + 1, quote)
            if close < 0:
                return None
            value = text[cursor + 1 : close]
            if not _is_meaningful_assignment_secret(value):
                return None
            return close + 1, (
                text[index:cursor]
                + quote
                + self._emit("long_password_flag", value)
                + quote
            )
        value_end = self._read_value(text, cursor)
        # "--password=***--password=***..." is one run that every flag on it shares.
        # prose=True: _read_value does not stop at a no-break space or vertical tab, so
        # that run can also be several words, refused for its first one.
        if self._refused_in_place(text, cursor, value_end, prose=True):
            return None
        value = text[cursor:value_end]
        if not _is_meaningful_assignment_secret(value):
            return None
        return value_end, text[index:cursor] + self._emit("long_password_flag", value)

    def _flag_value_span(self, line: str, flag: str, start: int = 0):
        cursor = start
        while True:
            found = line.find(flag, cursor)
            if found < 0:
                return None
            before_ok = found == 0 or not self._is_word_char(line[found - 1])
            after = found + len(flag)
            if before_ok and after < len(line) and line[after] in "= \t":
                value_start = after
                if line[value_start] == "=":
                    value_start += 1
                while value_start < len(line) and line[value_start] in " \t":
                    value_start += 1
                value_end = self._read_value(line, value_start)
                return found, value_start, value_end
            cursor = found + 1

    def _short_flag_span(self, line: str, flag: str, start: int = 0):
        found = line.find(flag, start)
        if found < 0:
            return None
        if found > 0 and self._is_word_char(line[found - 1]):
            return None
        after = found + len(flag)
        if after < len(line) and line[after] not in " \t=":
            value_end = self._read_value(line, after)
            if value_end > after:
                return found, after, value_end
        return None

    def _command_option_span(self, line: str, flag: str, start: int = 0):
        """Return the next command option value span, skipping embedded flag text."""
        search = start
        while True:
            found = line.find(flag, search)
            if found < 0:
                return None
            search = found + len(flag)
            if found and not line[found - 1].isspace():
                continue
            cursor = found + len(flag)
            if flag == "-pass" and line[cursor:].lower().startswith(("in", "out")):
                continue
            if cursor < len(line) and line[cursor] == "=":
                cursor += 1
            elif cursor < len(line) and line[cursor] not in " \t\"'":
                # A short option may attach its value directly (for example, -aSECRET).
                pass
            else:
                while cursor < len(line) and line[cursor] in " \t":
                    cursor += 1
            if cursor >= len(line):
                continue
            if line[cursor] in "\"'":
                quote = line[cursor]
                close = _closing_quote(line, cursor + 1, quote)
                if close >= 0:
                    return found, cursor + 1, close
                continue
            end = self._read_value(line, cursor)
            if end > cursor:
                return found, cursor, end

    def _line_tokens(self, line: str) -> List[Tuple[int, int]]:
        tokens: List[Tuple[int, int]] = []
        cursor = 0
        length = len(line)
        while cursor < length:
            while cursor < length and line[cursor] in " \t":
                cursor += 1
            if cursor >= length:
                break
            start = cursor
            if line[cursor] in "\"'":
                quote = line[cursor]
                cursor += 1
                while cursor < length and line[cursor] != quote:
                    cursor += 1
                cursor = min(cursor + 1, length)
            else:
                while cursor < length and line[cursor] not in " \t":
                    cursor += 1
            tokens.append((start, cursor))
        return tokens

    def _replace_line_span(
        self, line: str, spans: List[Tuple[int, int, str, str]]
    ) -> Tuple[str, Counter]:
        spans.sort()
        output: List[str] = []
        counts: Counter = Counter()
        cursor = 0
        for start, end, name, value in spans:
            output.append(line[cursor:start])
            output.append(self._emit(name, value))
            counts[name] += 1
            cursor = end
        output.append(line[cursor:])
        return "".join(output), counts

    def _redact_command_line(self, line: str, word: str) -> Tuple[str, Counter]:
        spans: List[Tuple[int, int, str, str]] = []
        lower = line.lower()
        if word in {"mysql", "mysqldump", "mysqladmin", "mysqlsh"}:
            cursor = lower.find(word) + len(word)
            while cursor < len(line) and line[cursor] in " \t":
                cursor += 1
            if cursor >= len(line) or line[cursor] != "-":
                return line, Counter()
            span = None
            for flag in ("--password", "-p"):
                span = self._flag_value_span(line, flag, cursor)
                if span is None and flag == "-p":
                    found = line.find("-p", cursor)
                    if found >= 0:
                        value_start = found + 2
                        value_end = self._read_value(line, value_start)
                        if value_end > value_start:
                            span = (found, value_start, value_end)
                if span is not None:
                    _, start, end = span
                    value = line[start:end]
                    if _is_meaningful_secret(value):
                        spans.append((start, end, "mysql_password", value))
                    break
        elif word == "sshpass":
            span = self._flag_value_span(line, "-p")
            if span is None:
                span = self._short_flag_span(line, "-p")
            if span is not None:
                _, start, end = span
                value = line[start:end]
                if _is_meaningful_secret(value):
                    spans.append((start, end, "sshpass_password", value))
        elif word == "curl":
            for flag in ("--user", "-u"):
                span = self._flag_value_span(line, flag)
                if span is None and flag == "-u":
                    span = self._short_flag_span(line, "-u")
                if span is not None:
                    _, start, end = span
                    value = line[start:end]
                    _, separator, secret = value.partition(":")
                    if separator and secret:
                        secret_start = start + value.find(":") + 1
                        spans.append((secret_start, end, "curl_user_password", secret))
                    break
        elif word in {"psexec", "psexec64", "login"}:
            for flag in ("--password", "-p"):
                span = self._flag_value_span(line, flag)
                if span is None and flag == "-p":
                    span = self._short_flag_span(line, "-p")
                if span is not None:
                    _, start, end = span
                    value = line[start:end]
                    if _is_meaningful_secret(value):
                        spans.append((start, end, "login_password", value))
                    break
        elif word in {"docker", "podman", "helm", "az"}:
            if "login" not in lower or "--password-stdin" in lower:
                return line, Counter()
            for flag in ("--password", "-p"):
                span = self._flag_value_span(line, flag)
                if span is None and flag == "-p":
                    span = self._short_flag_span(line, "-p")
                if span is not None:
                    _, start, end = span
                    value = line[start:end]
                    if _is_meaningful_secret(value):
                        spans.append((start, end, "login_password", value))
                    break
        elif word == "htpasswd":
            tokens = self._line_tokens(line)
            for position, (start, end) in enumerate(tokens):
                token = line[start:end]
                if token.startswith("-") and "b" in token:
                    if position + 3 < len(tokens):
                        start, end = tokens[position + 3]
                        for delimiter in ",;&}":
                            found = line.find(delimiter, start, end)
                            if found >= 0:
                                end = found
                        value = line[start:end]
                        if _is_meaningful_secret(value):
                            spans.append((start, end, "htpasswd_password", value))
                    break
        elif word == "openssl":
            for flag in ("-passout", "-passin", "-pass", "-K", "-k"):
                search = 0
                while True:
                    span = self._command_option_span(line, flag, search)
                    if span is None:
                        break
                    found, start, end = span
                    search = end
                    value = line[start:end]
                    if value.lower() == "pass:" and end < len(line) and line[end] in "\"'":
                        quote = line[end]
                        close = _closing_quote(line, end + 1, quote)
                        if close >= 0:
                            start, end = end + 1, close
                            value = line[start:end]
                    if value.lower().startswith("pass:"):
                        start += 5
                        value = value[5:]
                    if _is_meaningful_secret(value):
                        spans.append((start, end, "openssl_passout", value))
        elif word == "rediscli":
            span = self._command_option_span(line, "-a")
            if span is not None:
                _, start, end = span
                value = line[start:end]
                if _is_meaningful_secret(value):
                    spans.append((start, end, "long_password_flag", value))
        elif word == "converttosecurestring":
            cursor = lower.find("convertto-securestring") + 22
            while cursor < len(line) and line[cursor] in " \t":
                cursor += 1
            if lower.startswith("-string", cursor):
                cursor += 7
                while cursor < len(line) and line[cursor] in " \t":
                    cursor += 1
            if cursor < len(line) and line[cursor] in "\"'":
                quote = line[cursor]
                close = line.find(quote, cursor + 1)
                if close > cursor:
                    spans.append(
                        (
                            cursor + 1,
                            close,
                            "powershell_secure_string",
                            line[cursor + 1 : close],
                        )
                    )
            else:
                end = self._read_value(line, cursor)
                if end > cursor:
                    spans.append(
                        (cursor, end, "powershell_secure_string", line[cursor:end])
                    )
        elif word == "echo":
            if "--password-stdin" in lower and "docker" in lower and "login" in lower:
                cursor = lower.find("echo") + 4
                while cursor < len(line) and line[cursor] in " \t":
                    cursor += 1
                if lower.startswith("-n", cursor):
                    cursor += 2
                    while cursor < len(line) and line[cursor] in " \t":
                        cursor += 1
                end = self._read_value(line, cursor)
                if end > cursor:
                    spans.append(
                        (cursor, end, "docker_password_stdin", line[cursor:end])
                    )
        elif word == "net":
            tokens = self._line_tokens(line)
            if len(tokens) >= 3:
                second = line[tokens[1][0] : tokens[1][1]].lower()
                if (
                    second == "user"
                    and len(tokens) >= 5
                    and not line[tokens[3][0] : tokens[3][1]].startswith("/")
                ):
                    start, end = tokens[3]
                    value = line[start:end]
                    if _is_meaningful_secret(value):
                        spans.append((start, end, "windows_net_user", value))
                elif second == "use":
                    user_position = None
                    for position, (start, end) in enumerate(tokens[2:], start=2):
                        if line[start:end].lower().startswith("/user:"):
                            user_position = position
                            break
                    if user_position is not None:
                        if user_position + 1 < len(tokens):
                            start, end = tokens[user_position + 1]
                            value = line[start:end]
                            if _is_meaningful_secret(value):
                                spans.append(
                                    (start, end, "windows_net_use_user", value)
                                )
                        elif user_position > 2:
                            start, end = tokens[user_position - 1]
                            value = line[start:end]
                            if _is_meaningful_secret(value):
                                spans.append((start, end, "windows_net_use", value))
                    elif len(tokens) >= 4:
                        start, end = tokens[2]
                        value = line[start:end]
                        if _is_meaningful_secret(value):
                            spans.append((start, end, "windows_net_use", value))
        elif word == "kubectl":
            cursor = 0
            marker = "--from-literal="
            while True:
                found = lower.find(marker, cursor)
                if found < 0:
                    break
                value_start = found + len(marker)
                equals = line.find("=", value_start)
                if equals >= 0:
                    end = self._read_value(line, equals + 1)
                    if end > equals + 1:
                        spans.append(
                            (
                                equals + 1,
                                end,
                                "kubectl_literal",
                                line[equals + 1 : end],
                            )
                        )
                cursor = found + 1
        elif word == "wget":
            span = self._flag_value_span(line, "--http-password")
            if span is not None:
                _, start, end = span
                value = line[start:end]
                if _is_meaningful_assignment_secret(value):
                    spans.append((start, end, "long_password_flag", value))
        if not spans:
            return line, Counter()
        return self._replace_line_span(line, spans)

    def _line_end(self, text: str, index: int) -> int:
        """Index of the newline ending the line at index (or len(text)), cached per line."""
        memo = self.__dict__.get("_line_end_memo")
        if memo is not None and memo[0] is text and memo[1] <= index <= memo[2]:
            return memo[2]
        end = text.find("\n", index)
        if end < 0:
            end = len(text)
        self.__dict__["_line_end_memo"] = (text, index, end)
        return end

    def _scan_command(self, text: str, lower: str, index: int):
        if not self._at_word_start(text, index):
            return None
        end_word = _HEADER_NAME_RUN.match(text, index, index + 64).end()
        word = lower[index:end_word].replace("-", "")
        if word not in self._COMMANDS:
            return None
        line_end = self._line_end(text, index)
        # If this command word already left the rest of this line unchanged from an
        # earlier start, a later start of the same word only sees a suffix of the same
        # arguments, so skip it. Without this, "curl curl curl ..." is O(n^2).
        memo = self.__dict__.get("_command_unchanged")
        if memo is not None and memo[0] is text and index < memo[1] and word in memo[2]:
            return None
        line = text[index:line_end]
        replacement, counts = self._redact_command_line(line, word)
        if replacement == line:
            if memo is None or memo[0] is not text or memo[1] != line_end:
                memo = (text, line_end, set())
                self.__dict__["_command_unchanged"] = memo
            memo[2].add(word)
            return None
        return line_end, replacement, counts

    def _yaml_line(self, line: str, name: str) -> Tuple[str, bool]:
        newline = ""
        body = line
        if body.endswith("\r\n"):
            newline, body = "\r\n", body[:-2]
        elif body.endswith("\n"):
            newline, body = "\n", body[:-1]
        stripped = body.strip()
        if not stripped or stripped.startswith("#"):
            return line, False
        unquoted = stripped.strip("\"'")
        if is_placeholder(unquoted) or _starts_with_placeholder(unquoted):
            return line, False
        leading = body[: len(body) - len(body.lstrip())]
        rest = body[len(leading) :]
        if rest.startswith("- "):
            raw = rest[2:]
            value = raw.strip()
            if value.startswith("&") and " " in value:
                value = value.split(" ", 1)[1]
            if is_placeholder(value.strip("\"'")) or _starts_with_placeholder(value.strip("\"'")):
                return line, False
            if value and not is_placeholder(value) and _is_meaningful_assignment_secret(value):
                prefix = leading + "- " + raw[: len(raw) - len(raw.lstrip())]
                return prefix + self._emit(name, value) + newline, True
            return line, False
        key_end = rest.find(":")
        if key_end > 0:
            after = rest[key_end + 1 :]
            value = after.strip()
            if value.startswith("&") and " " in value:
                value = value.split(" ", 1)[1]
            if is_placeholder(value.strip("\"'")) or _starts_with_placeholder(value.strip("\"'")):
                return line, False
            if not value or value in {"|", ">", "|-", ">-", "|+", ">+"}:
                return line, False
            if _is_meaningful_assignment_secret(value):
                prefix = leading + rest[: key_end + 1]
                prefix += after[: len(after) - len(after.lstrip())]
                return prefix + self._emit(name, value) + newline, True
            return line, False
        if is_placeholder(rest.strip("\"'")) or _starts_with_placeholder(rest.strip("\"'")):
            return line, False
        if _is_meaningful_assignment_secret(rest):
            return leading + self._emit(name, rest) + newline, True
        return line, False

    def _scan_yaml(self, text: str, lower: str, index: int):
        if index > 0 and text[index - 1] != "\n":
            return None
        line_start = index
        cursor = index
        while cursor < len(text) and text[cursor] in " \t":
            cursor += 1
        key_start = cursor
        key_end = self._read_key(text, key_start)
        if key_end == key_start:
            return None
        key = text[key_start:key_end]
        normalized_key = key.strip().strip("\"'").lower()
        if normalized_key in self._HEADER_NAMES:
            return None
        k8s_data = (
            normalized_key in {"data", "stringdata"}
            and "kind: secret" in lower[:index]
        )
        if not _is_secret_key(key) and not k8s_data:
            return None
        cursor = key_end
        while cursor < len(text) and text[cursor] in " \t":
            cursor += 1
        if cursor >= len(text) or text[cursor] != ":":
            return None
        cursor += 1
        while cursor < len(text) and text[cursor] in " \t":
            cursor += 1
        line_end = text.find("\n", cursor)
        if line_end < 0:
            line_end = len(text)
        rest = text[cursor:line_end]
        indent = key_start - line_start
        name = (
            "k8s_secret"
            if k8s_data
            else (
                "yaml_block_secret"
                if rest.strip().startswith(("|", ">"))
                else "yaml_secret_block"
            )
        )
        if rest.strip() and not rest.strip().startswith(("|", ">")):
            value = rest.strip()
            if value.startswith("&") and " " in value:
                value = value.split(" ", 1)[1]
            if value.startswith("***"):
                stars_end = cursor + len(rest) - len(rest.lstrip())
                while stars_end < len(text) and text[stars_end] == "*":
                    stars_end += 1
                return (
                    stars_end,
                    text[index:cursor]
                    + self._emit("password_assignment", text[cursor:stars_end]),
                    Counter({"password_assignment": 1}),
                )
            if is_placeholder(value.strip("\"'")) or _starts_with_placeholder(value.strip("\"'")):
                return line_end, text[index:line_end]
            if value[:1] in "\"'" and value.count(value[0]) == 1:
                close = text.find(value[0], cursor + 1)
                if close > cursor:
                    secret = text[cursor + 1 : close]
                    if _is_meaningful_assignment_secret(secret):
                        return close + 1, (
                            text[index:cursor]
                            + value[0]
                            + self._emit(name, secret)
                            + value[0]
                        )
            if not _is_meaningful_assignment_secret(value):
                block_end = line_end
                while block_end < len(text):
                    next_end = text.find("\n", block_end + 1)
                    if next_end < 0:
                        next_end = len(text)
                    line = text[block_end + 1 : next_end]
                    if line.strip() and (len(line) - len(line.lstrip()) <= indent):
                        break
                    block_end = next_end
                return block_end, text[index:block_end]
            value_start = cursor + len(rest) - len(rest.lstrip())
            block_end = line_end
            while block_end < len(text):
                next_end = text.find("\n", block_end + 1)
                if next_end < 0:
                    next_end = len(text)
                line = text[block_end + 1 : next_end]
                if line.strip() and (len(line) - len(line.lstrip()) <= indent):
                    break
                block_end = next_end
            output = [text[index:value_start] + self._emit(name, value)]
            for line in text[line_end:block_end].splitlines(True):
                replaced, line_changed = self._yaml_line(line, name)
                output.append(replaced)
            return block_end, "".join(output)
        block_end = line_end
        while block_end < len(text):
            next_end = text.find("\n", block_end + 1)
            if next_end < 0:
                next_end = len(text)
            line = text[block_end + 1 : next_end]
            if line.strip() and (len(line) - len(line.lstrip()) <= indent):
                break
            block_end = next_end
        output = [text[index:line_end]]
        changed = 0
        for line in text[line_end:block_end].splitlines(True):
            replaced, line_changed = self._yaml_line(line, name)
            output.append(replaced)
            changed += int(line_changed)
        if not changed:
            return block_end, "".join(output)
        return block_end, "".join(output), Counter({name: changed})

    def _scan_env_command(self, text: str, lower: str, index: int):
        if lower.startswith("$env:", index):
            cursor = index + 5
        else:
            if not self._at_word_start(text, index):
                return None
            end_word = index
            while end_word < len(text) and (
                text[end_word].isalnum() or text[end_word] == "_"
            ):
                end_word += 1
            word = lower[index:end_word]
            if word not in {"set", "setx", "export"}:
                return None
            cursor = end_word
        while cursor < len(text) and text[cursor] in " \t":
            cursor += 1
        key_start = cursor
        key_end = self._read_key(text, key_start)
        if key_end == key_start or not _is_secret_key(text[key_start:key_end]):
            return None
        cursor = key_end
        while cursor < len(text) and text[cursor] in " \t":
            cursor += 1
        if cursor < len(text) and text[cursor] == "=":
            cursor += 1
            while cursor < len(text) and text[cursor] in " \t":
                cursor += 1
        cursor = _value_start(text, cursor, blank_lines=False)
        if cursor >= len(text):
            return None
        if text[cursor] in "\"'":
            quote = text[cursor]
            close = _closing_quote(text, cursor + 1, quote)
            if close < 0:
                return None
            value = text[cursor + 1 : close]
            if not _is_meaningful_env_secret(value):
                return None
            return close + 1, (
                text[index:cursor]
                + quote
                + self._emit("env_secret_assignment", value)
                + quote
            )
        value_end = self._line_end(text, cursor)
        if self._refused_in_place(text, cursor, value_end, prose=False):
            return None
        value = text[cursor:value_end].strip()
        if not value or not _is_meaningful_env_secret(value):
            return None
        return value_end, text[index:cursor] + self._emit(
            "env_secret_assignment", value
        )

    def _scan_credential_file_line(self, text: str, lower: str, index: int):
        """One line of a .netrc ("machine h login u password x") or a .pgpass
        ("host:port:database:user:password") file."""
        if lower.startswith("machine", index) or lower.startswith("default", index):
            netrc = _NETRC_LINE.match(text, index, min(len(text), index + _NETRC_SPAN))
            if netrc is not None:
                secret = netrc.group("secret")
                if is_placeholder(secret) or not _is_meaningful_assignment_secret(secret):
                    return None
                start, stop = netrc.span("secret")
                return stop, text[index:start] + self._emit("password_assignment", secret)
        line_end = self._line_end(text, index)
        if line_end - index > 4096:
            return None
        line = text[index:line_end]
        pgpass = _PGPASS_LINE.match(line)
        if pgpass is not None:
            secret = pgpass.group("secret")
            if is_placeholder(secret) or not _is_meaningful_assignment_secret(secret):
                return None
            start = pgpass.start("secret")
            return line_end, line[:start] + self._emit("password_assignment", secret)
        return None

    def _connection_value_end(self, text: str, key_start: int, cursor: int) -> int:
        """In a connection string, where a password value ends; -1 if not in one.

        The key is in a connection string when it follows ';' or a quote that opens
        the string ('connectionString="Server=s;Password=x;"'). The value then ends at
        a ';' that begins the next 'key=' pair, at a ';' or the opening quote that
        closes the string, or at the line end. A ';' inside the password is kept in
        it."""
        line_start = max(text.rfind("\n", max(0, key_start - 512), key_start) + 1, key_start - 512)
        opener = ""
        q = max(text.rfind('"', line_start, key_start), text.rfind("'", line_start, key_start))
        if (q >= 0 and text.count(text[q], line_start, q) % 2 == 0
                and _CONN_PAIRS_BEFORE.fullmatch(text, q + 1, key_start)):
            opener = text[q]
        elif not (key_start > 0 and text[key_start - 1] == ";"):
            return -1
        line_end = self._line_end(text, cursor)
        # A value found from an earlier key also ends the value of any key inside it,
        # so a line of "pass:x;pass:x;..." is walked once per kind of opening quote.
        cache = self.__dict__.get("_conn_end_cache")
        if cache is None or cache[0] is not text:
            cache = self.__dict__["_conn_end_cache"] = (text, {})
        hit = cache[1].get((opener, line_end))
        if hit is not None and hit[0] <= cursor <= hit[1]:
            return hit[1]
        end = self._connection_stop(text, cursor, line_end, opener)
        cache[1][(opener, line_end)] = (cursor, end)
        return end

    def _connection_stop(self, text: str, cursor: int, line_end: int, opener: str) -> int:
        pos = cursor
        while True:
            stop = _CONN_STOP.search(text, pos, line_end)
            if stop is None:
                return line_end
            ch = text[stop.start()]
            if ch in "\"'":
                if ch == opener:
                    return stop.start()
                pos = stop.start() + 1
                continue
            if ch in "\r\n":
                return stop.start()
            after = stop.start() + 1
            if (after >= line_end or text[after] in opener + " \t/>"
                    or _CONN_NEXT_KEY.match(text, after, line_end)):
                return stop.start()
            pos = after

    def _unquoted_value_end(
        self, text: str, cursor: int, quoted_key: bool, word_value: bool = False
    ) -> int:
        """End of an unquoted value: the line end, or inside a printed dict, list or
        tuple (quoted key) the next ',', ')', ']' or '}', so the container survives.
        A command-line property (word_value) ends at the next whitespace."""
        if word_value:
            return _HEADER_BARE_VALUE.match(text, cursor).end()
        if quoted_key:
            return self._container_end(text, cursor)
        return self._line_end(text, cursor)

    def _scan_assignment(
        self, text: str, lower: str, index: int, force_word: bool = False
    ):
        if not force_word and not self._at_word_start(text, index):
            return None
        key_end = self._read_key(text, index)
        if key_end == index:
            return None
        key = text[index:key_end]
        if not _is_secret_key(key):
            return None
        normalized = unquote(key).strip().strip("\"'").lower()
        if normalized in {"authorization", "proxy-authorization"}:
            return None
        cursor = key_end
        # A quoted key, as Python and many loggers print dicts and header lists:
        # {'password': 'x'}, {"X-Api-Key": "x"} in free text, [('x-auth-token', 'x')].
        opening = text[index - 1] if index > 0 else ""
        quoted_key = opening in "\"'" and opening != "" and text.startswith(opening, key_end)
        if quoted_key:
            cursor = key_end + 1
        while cursor < len(text) and text[cursor] in " \t":
            cursor += 1
        if text.startswith("=", cursor) or text.startswith(":", cursor):
            cursor += 1
        elif lower.startswith("%3d", cursor):
            cursor += 3
        elif (
            quoted_key
            and text.startswith(",", cursor)
            and index >= 2
            and text[index - 2] in "(["
        ):
            # ('x-auth-token', 'value') or ["password", "value"]: a pair.
            cursor += 1
        else:
            return None
        while cursor < len(text) and text[cursor] in " \t":
            cursor += 1
        cursor = _value_start(text, cursor, blank_lines=True)
        if cursor >= len(text):
            return None
        heredoc = _HEREDOC_START.match(text, cursor)
        if heredoc is not None:
            # secret = <<EOF ... EOF (HCL, shell): the body up to the terminator line.
            marker = heredoc.group("marker")
            body_start = heredoc.end()
            terminator = _heredoc_terminator(text, body_start, marker)
            if terminator < 0:
                return None
            body = text[body_start:terminator]
            newline = body[len(body.rstrip("\r\n")) :]
            body = body[: len(body) - len(newline)]
            if not body.strip() or not _is_meaningful_assignment_secret(body.strip()):
                return None
            return terminator, (
                text[index:body_start] + self._emit("password_assignment", body) + newline
            )
        triple = text[cursor : cursor + 3]
        if triple in ('"""', "'''"):
            # Python triple-quoted value: password = """\nx\n""".
            close = _next_triple_quote(text, cursor + 3, triple)
            if close < 0:
                return None
            body = text[cursor + 3 : close]
            if not body.strip() or not _is_meaningful_assignment_secret(body.strip()):
                return None
            # The newlines next to the quotes stay, so the layout is kept.
            lead = body[: len(body) - len(body.lstrip("\r\n"))]
            trail = body[len(body.rstrip("\r\n")) :]
            body = body[len(lead) : len(body) - len(trail)]
            return close + 3, (
                text[index : cursor + 3]
                + lead
                + self._emit("password_assignment", body)
                + trail
                + triple
            )
        if text[cursor] in "\"'":
            quote = text[cursor]
            close = _closing_quote(text, cursor + 1, quote)
            if close < 0:
                return None
            value = text[cursor + 1 : close]
            if not _is_meaningful_assignment_secret(value):
                return None
            return close + 1, (
                text[index:cursor]
                + quote
                + self._emit("password_assignment", value)
                + quote
            )
        if text.startswith("***", cursor):
            end = cursor
            while end < len(text) and text[end] == "*":
                end += 1
            return end, text[index:cursor] + self._emit(
                "password_assignment", text[cursor:end]
            )
        normalized = unquote(key).strip().strip("\"'").lower()
        env_style = (
            "_" in normalized
            or normalized.isupper()
            or normalized in {"pwd", "oldpwd"}
        )
        if env_style:
            value_end = -1
            if not quoted_key and not force_word:
                value_end = self._connection_value_end(text, index, cursor)
            if value_end < 0:
                value_end = self._unquoted_value_end(text, cursor, quoted_key, force_word)
            if normalized in {"pwd", "oldpwd"} and _PATH_START.match(text, cursor, value_end):
                return None
            if self._refused_in_place(text, cursor, value_end, prose=False):
                return None
            value = text[cursor:value_end].strip()
            if not value or is_placeholder(value):
                return None
            if not _is_meaningful_env_secret(value):
                return None
            name = "bare_env_secret_assignment"
            if normalized == "aws_secret_access_key":
                name = "aws_secret_key"
        else:
            value_end = -1
            if not quoted_key and not force_word:
                value_end = self._connection_value_end(text, index, cursor)
            if value_end < 0:
                value_end = self._unquoted_value_end(text, cursor, quoted_key, force_word)
            if self._known_token_at(text, lower, cursor):
                return None
            if self._refused_in_place(text, cursor, value_end, prose=True):
                return None
            value = text[cursor:value_end].strip()
            if not value or is_placeholder(value):
                return None
            if normalized == "pass" and value.isdigit():
                return None
            if not _is_meaningful_assignment_secret(value):
                return None
            name = (
                "passphrase_assignment"
                if normalized == "passphrase"
                else "password_assignment"
            )
            if normalized == "aws_secret_access_key":
                name = "aws_secret_key"
        return value_end, text[index:cursor] + self._emit(name, value)

    def _scan_bare_auth(self, text: str, lower: str, index: int):
        if not self._at_word_start(text, index):
            return None
        if lower.startswith("bearer", index):
            end_word = index + 6
            if end_word < len(text) and self._is_word_char(text[end_word]):
                return None
            cursor = end_word
            while cursor < len(text) and text[cursor] in " \t":
                cursor += 1
            end = self._read_token(text, cursor, "._~+/=-")
            token = text[cursor:end]
            if len(token) >= 5 and token.lower() not in {
                "of",
                "the",
                "authentication",
                "token",
                "plan",
                "training",
                "news",
            }:
                return end, text[index:cursor] + self._emit("bearer_token", token)
            return None
        if lower.startswith("basic", index):
            end_word = index + 5
            if end_word < len(text) and self._is_word_char(text[end_word]):
                return None
            cursor = end_word
            while cursor < len(text) and text[cursor] in " \t":
                cursor += 1
            end = self._read_value(text, cursor)
            token = text[cursor:end]
            if not token or " " in token:
                return None
            if _is_basic_credential(token) or not token.isalpha():
                return end, text[index:cursor] + self._emit("basic_auth", token)
        return None

    def _scan_pii(self, text: str, index: int, active: frozenset, stable: bool):
        char = text[index]
        if "email" in active and (char.isalnum() or char in "._%+-"):
            if index == 0 or not (
                text[index - 1].isalnum() or text[index - 1] in "._%+-"
            ):
                limit = min(len(text), index + 128)
                cursor = _EMAIL_LOCAL.match(text, index, limit).end()
                if cursor < limit and cursor < len(text) and text[cursor] == "@":
                    end = _EMAIL_DOMAIN.match(text, cursor + 1, cursor + 256).end()
                    candidate = text[index:end]
                    _, _, domain = candidate.partition("@")
                    suffix = domain.rsplit(".", 1)[-1] if "." in domain else ""
                    if suffix.isalpha() and len(suffix) >= 2:
                        return index, end, self._emit("email", candidate, stable=stable)
        if char.isdigit() and index > 0 and text[index - 1].isdigit():
            return None
        # _apply calls this for a digit only after _FOUR_DIGITS matched at index.
        if char.isdigit() and "ssn" in active and index + 11 <= len(text):
            candidate = text[index : index + 11]
            if _SSN_RE.fullmatch(candidate):
                return index, index + 11, self._emit("ssn", candidate)
        if char.isdigit() and "phone" in active:
            end = _bounded_run(text, index, _PHONE_RUN, _PHONE_MAX)
            if end < 0:
                end = index
            candidate = text[index:end]
            digits = sum(map(str.isdigit, candidate))
            if candidate.count(".") < 3 and digits in {10, 11} and any(
                c in "-. " for c in candidate
            ):
                return index, end, self._emit("phone", candidate)
        if char.isdigit() and "credit_card" in active:
            end = _bounded_run(text, index, _CARD_RUN, _CARD_MAX)
            candidate = text[index:end].rstrip(" -") if end > 0 else ""
            if len(candidate) >= 12 and _luhn(candidate):
                # The run may end in the space or dash that follows the number; keep it.
                return index, index + len(candidate), self._emit("credit_card", candidate)
        if char.isdigit() and "ipv4" in active:
            end = _bounded_run(text, index, _IPV4_RUN, _IPV4_MAX)
            candidate = text[index:end] if end > 0 else ""
            if candidate and "." in candidate and _is_ipv4(candidate):
                return index, end, self._emit("ipv4", candidate, stable=stable)
        if char in "0123456789abcdefABCDEF:" and "ipv6" in active:
            end = _bounded_run(text, index, _IPV6_RUN, _IPV6_MAX)
            candidate = text[index:end] if end > 0 else ""
            if candidate and ":" in candidate and _is_ipv6(candidate):
                return index, end, self._emit("ipv6", candidate, stable=stable)
        return None

    _TEXT_MEMOS = (
        "_cleaned_end_cache",
        "_command_unchanged",
        "_conn_end_cache",
        "_container_cache",
        "_digits_end_cache",
        "_jwt_dot_cache",
        "_line_end_memo",
        "_mask_cache",
        "_token_run_cache",
        "_url_at_memo",
        "_url_delim_memo",
        "_url_last_at",
        "_url_nothing_memo",
        "_url_run_memo",
        "_value_run_cache",
        "_word_end_cache",
    )

    def _apply(self, text, patterns, *args, **kwargs):
        # The scanners remember answers about the text in hand, keyed by the string
        # object. Forget them, or redacting the same object again skips a command and
        # leaves its password in clear.
        for name in self._TEXT_MEMOS:
            self.__dict__.pop(name, None)
        # Command arguments first: they need shell quoting rules that the scanner
        # does not follow. The scanner then sees placeholders and leaves them.
        text, first = self._redact_shell_arguments(text, {p.name for p in patterns})
        redacted, counts = self._scan_patterns(text, patterns, *args, **kwargs)
        return redacted, dict(Counter(counts) + first)

    def _redact_shell_arguments(self, text: str, active) -> Tuple[str, Counter]:
        """Hide the password argument of mysql, sshpass and curl, however it is quoted."""

        counts: Counter = Counter()
        lower = text.lower()
        if not any(name in lower for name in ("mysql", "sshpass", "curl")):
            return text, counts
        lines = text.split("\n")
        for number, line in enumerate(lines):
            spans = [span for span in _password_arguments(line) if span[2] in active]
            # Joined once at the end, so a line with many commands stays linear.
            parts: List[str] = []
            done = 0
            for start, end, name in spans:
                value = line[start:end]
                if start < done or _starts_with_placeholder(value):
                    continue
                if not _is_meaningful_secret(value):
                    continue
                parts += [line[done:start], self._emit(name, value)]
                done = end
                counts[name] += 1
            if parts:
                lines[number] = "".join(parts) + line[done:]
        return "\n".join(lines), counts

    def _scan_patterns(
        self, text: str, patterns: Sequence[Pattern], stable_identity: bool = False
    ) -> Tuple[str, Dict[str, int]]:
        if not text:
            return text, {}
        lower = text.lower()
        has_keyword = any(
            word in lower
            for word in (
                "password",
                "passwd",
                "passphrase",
                "pass",
                "pwd",
                "auth",
                "sig",
                "signature",
                "samlresponse",
                "accountkey",
                "sharedaccesssignature",
                "converttosecurestring",
                "sk-proj",
                "sk-",
                "://",
                "//",
                "secret",
                "token",
                "api_key",
                "api-key",
                "apikey",
                "auth-token",
                "x-api",
                "x-auth",
                "subscription-key",
                "functions-key",
                "x-goog",
                "x-access",
                "authorization",
                "cookie",
                "bearer",
                "basic",
                "mysql",
                "sshpass",
                "curl",
                "wget",
                "docker",
                "kubectl",
                "net use",
                "net user",
                "aws_secret",
                "github",
                "glpat",
                "sk_live",
                "xox",
                "aiza",
                "eyj",
                "-----begin",
                "putty",
                "akia",
                "asia",
                "ghp_",
                "encryption",
                "signing",
                "private_key",
                "secret_key",
                "api_key",
                "access_key",
                "auth_token",
                "session_token",
                "refresh_token",
                "client_secret",
                "pgpassword",
                "x-amz",
                "aws_session",
                "psexec",
                "login",
                "htpasswd",
                "openssl",
                "convertto-securestring",
                "powershell",
                "setx",
                "$env:",
                "accountkey",
                "sharedaccesssignature",
                "jdbc",
                "redis",
            )
        )
        has_email = "@" in text and "." in text
        has_number_pii = any(char.isdigit() for char in text) and any(
            char in text for char in "-. "
        )
        # A .pgpass line (host:port:db:user:password) may hold no keyword at all.
        has_colon_fields = text.count(":", 0, 8192) >= 4
        if not has_keyword and not has_email and not has_number_pii and not has_colon_fields:
            return text, {}
        active = frozenset(pattern.name for pattern in patterns)
        has_private = "private_key" in active
        has_putty = "putty_private_key" in active
        has_aws_word = "aws_secret_word" in active
        has_bare = bool(active.intersection({"bearer_token", "basic_auth"}))
        has_tokens = bool(
            active.intersection(
                {
                    "aws_access_key",
                    "github_token",
                    "gitlab_token",
                    "slack_token",
                    "jwt",
                    "vendor_token",
                }
            )
        )
        has_header = "authorization_header" in active
        has_url = "db_url" in active
        has_query = "url_secret_param" in active
        has_env = "env_secret_assignment" in active
        has_commands = bool(
            active.intersection(
                {
                    "mysql_password",
                    "sshpass_password",
                    "curl_user_password",
                    "login_password",
                    "powershell_secure_string",
                    "openssl_passout",
                    "docker_password_stdin",
                    "htpasswd_password",
                    "kubectl_literal",
                    "windows_net_user",
                    "windows_net_use",
                    "windows_net_use_user",
                    "long_password_flag",
                }
            )
        )
        has_yaml = bool(
            active.intersection(
                {"yaml_block_secret", "yaml_secret_block", "k8s_secret"}
            )
        )
        has_assignment = bool(
            active.intersection(
                {
                    "password_assignment",
                    "bare_env_secret_assignment",
                    "passphrase_assignment",
                    "aws_secret_key",
                }
            )
        )
        has_pii = bool(active.intersection(IDENTITY_PATTERNS))
        has_ipv6 = "ipv6" in active
        token_second = {
            "a": "kis",
            "g": "hil",
            "x": "o",
            "n": "p",
            "s": "kt",
            "r": "k",
            "f": "w",
            "i": "q",
            "e": "y",
            "h": "t",
        }
        counts: Counter = Counter()
        output: List[str] = []
        index = 0
        length = len(text)
        while index < length:
            ch = text[index]
            if ch == "<":
                placeholder = PLACEHOLDER_RE.match(text, index)
                if placeholder:
                    output.append(placeholder.group(0))
                    index = placeholder.end()
                    continue
            found = None
            pending = None
            at_word = False
            if ch == "<":
                if "password_assignment" in active:
                    found = self._scan_xml(text, lower, index)
            elif ch == "-":
                at_word = index == 0 or not self._is_word_char(text[index - 1])
                if (
                    at_word
                    and has_private
                    and lower.startswith("-----begin ", index)
                ):
                    found = self._scan_private_key(text, lower, index)
                if (
                    found is None
                    and at_word
                    and has_commands
                    and lower.startswith("--", index)
                    and index + 2 < length
                    and (text[index + 2].isalnum() or text[index + 2] == "_")
                ):
                    found = self._scan_long_flag(text, lower, index)
                if (
                    found is None
                    and at_word
                    and "password_assignment" in active
                    and lower.startswith("-d", index)
                    and index + 2 < length
                    and text[index + 2].isalpha()
                ):
                    # Java system property: -Djavax.net.ssl.keyStorePassword=...
                    inner = self._scan_assignment(
                        text, lower, index + 2, force_word=True
                    )
                    if inner is not None:
                        found = inner[0], text[index : index + 2] + inner[1]
            elif ch in "?&#":
                if (
                    ch == "&"
                    and "password_assignment" in active
                    and lower.startswith("&lt;", index)
                ):
                    found = self._scan_xml_escaped(text, lower, index)
                if found is None and has_query:
                    found = self._scan_query(text, index)
            elif ch == "/":
                if has_url and lower.startswith("//", index):
                    found = self._scan_url(text, lower, index)
            elif ch == "$":
                if has_env:
                    found = self._scan_env_command(text, lower, index)
            elif ch.isalnum() or ch == "_":
                at_word = index == 0 or not self._is_word_char(text[index - 1])
                if at_word and ch in "pP" and has_putty:
                    found = self._scan_putty(text, lower, index)
                if found is None and at_word and ch in "sS" and has_aws_word:
                    found = self._scan_aws_secret_word(text, lower, index)
                if found is None and at_word and ch in "bB" and has_bare:
                    found = self._scan_bare_auth(text, lower, index)
                token_start = index == 0 or not (
                    text[index - 1].isalnum() or text[index - 1] == "_"
                )
                if (
                    found is None
                    and token_start
                    and has_tokens
                    and ch.lower() in token_second
                    and index + 1 < length
                    and lower[index + 1] in token_second[ch.lower()]
                ):
                    found = self._known_token_at(text, lower, index)
                if (
                    found is None
                    and at_word
                    and has_header
                    and lower[index] in self._HEADER_FIRST_LETTERS
                ):
                    found = self._scan_header(text, lower, index)
                    if found is not None:
                        pending = getattr(self, "_last_counts", None)
                        self._last_counts = Counter()
                if (
                    found is None
                    and at_word
                    and has_url
                    and ch.isalpha()
                    and text.find("://", index, index + 64) >= 0
                ):
                    found = self._scan_url(text, lower, index)
                if found is None and at_word and has_env and ch in "sSeE":
                    found = self._scan_env_command(text, lower, index)
                if (
                    found is None
                    and at_word
                    and has_commands
                    and lower[index] in self._COMMAND_FIRST_LETTERS
                ):
                    found = self._scan_command(text, lower, index)
                    if found is not None and len(found) == 3:
                        pending = found[2]
                        found = found[:2]
            if (
                found is None
                and "password_assignment" in active
                and (ch.isalnum() or ch in "*[")
                and (
                    index == 0
                    or text[index - 1] == "\n"
                    or (ch in "mdMD" and _indented_line_start(text, index))
                )
            ):
                found = self._scan_credential_file_line(text, lower, index)
            if (
                found is None
                and has_yaml
                and (index == 0 or text[index - 1] == "\n")
            ):
                found = self._scan_yaml(text, lower, index)
                if found is not None and len(found) == 3:
                    pending = found[2]
                    found = found[:2]
            if (
                found is None
                and has_assignment
                and at_word
                and (ch.isalnum() or ch == "_")
            ):
                found = self._scan_assignment(text, lower, index)
            if found is None and has_pii and ch.isalnum():
                pii_trigger = False
                if ch.isdigit():
                    # Same test as before (four digits within 32 characters of phone
                    # punctuation), done by one bounded regex match in C.
                    pii_trigger = (
                        _FOUR_DIGITS.match(text, index, index + 32) is not None
                    )
                elif at_word and text.find("@", index, index + 256) >= 0:
                    pii_trigger = True
                elif has_ipv6 and ch in "0123456789abcdefABCDEF":
                    pii_trigger = True
                if pii_trigger:
                    pii = self._scan_pii(text, index, active, stable_identity)
                    if pii is not None:
                        start, end, replacement = pii
                        if start == index:
                            found = (end, replacement)
            if found is not None:
                end, replacement = found
                original = text[index:end]
                if replacement != original:
                    if pending:
                        counts.update(pending)
                    else:
                        name = getattr(self, "_last_emit_name", None)
                        if name in active:
                            counts[name] += 1
                elif pending:
                    counts.update(pending)
                output.append(replacement)
                index = end
                continue
            output.append(ch)
            index += 1
        return "".join(output), dict(counts)

    def redact_text(self, text: str) -> Tuple[str, Dict[str, int]]:
        parsed = self._parse_json_document(text)
        if parsed is not None:
            counts: Counter = Counter()
            redacted = self.redact_value(parsed, counts)
            if redacted == parsed:
                return text, {}
            return (
                json.dumps(redacted, ensure_ascii=False, separators=(",", ":")),
                dict(counts),
            )
        return self._apply(text, self.patterns)

    def redact_text_identity(self, text: str) -> Tuple[str, Dict[str, int]]:
        """Redact identity fields, pseudonymizing PII to keep entities distinct."""
        parsed = self._parse_json_document(text)
        if parsed is not None:
            counts: Counter = Counter()
            redacted = self.redact_value(parsed, counts, stable_identity=True)
            if redacted == parsed:
                return text, {}
            return (
                json.dumps(redacted, ensure_ascii=False, separators=(",", ":")),
                dict(counts),
            )
        return self._apply(text, self.patterns, stable_identity=True)

    @staticmethod
    def _parse_json_document(text: str) -> Any:
        stripped = text.strip()
        if len(stripped) < 2 or stripped[0] not in "[{" or stripped[-1] not in "]}":
            return None
        try:
            return json.loads(stripped)
        except (TypeError, ValueError):
            return None

    def _redact_secret_value(self, value: Any, counts: Counter) -> Any:
        if isinstance(value, str):
            if (
                not value
                or is_placeholder(value)
                or _starts_with_placeholder(value)
                or value.startswith("***")
                or not _is_meaningful_assignment_secret(value)
            ):
                return value
            counts["secret_field"] += 1
            return self._placeholder("secret_field", value)
        if isinstance(value, bool) or value is None:
            return value
        if isinstance(value, (int, float)):
            counts["secret_field"] += 1
            return self._placeholder("secret_field", str(value))
        if isinstance(value, (bytes, bytearray)):
            counts["secret_field"] += 1
            decoded = bytes(value).decode("utf-8", "replace")
            return self._placeholder("secret_field", decoded)
        if isinstance(value, dict):
            return {
                key: self._redact_secret_value(item, counts)
                for key, item in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self._redact_secret_value(item, counts) for item in value]
        return value

    def redact_value(
        self, value: Any, counts: Optional[Counter] = None, stable_identity: bool = False
    ) -> Any:
        counts = counts if counts is not None else Counter()
        if isinstance(value, str):
            redacted, found = (
                self.redact_text_identity(value)
                if stable_identity
                else self.redact_text(value)
            )
            counts.update(found)
            return redacted
        if isinstance(value, dict):
            redacted: Dict[str, Any] = {}
            for key, item in value.items():
                if isinstance(key, str):
                    lower = key.strip().lower()
                    if (
                        lower in {"cookie", "set-cookie"}
                        and isinstance(item, str)
                        and item
                        and not is_placeholder(item)
                    ):
                        cookie_value, found = self._redact_cookie_line(
                            item, set_cookie=lower == "set-cookie"
                        )
                        if found:
                            counts["cookie_header"] += found
                        redacted[key] = cookie_value
                        continue
                    if lower in _COUNT_CONTAINER_KEYS and isinstance(item, dict):
                        redacted[key] = {
                            inner_key: self.redact_value(
                                inner_value, counts, stable_identity=stable_identity
                            )
                            for inner_key, inner_value in item.items()
                        }
                        continue
                    if _is_secret_key(key):
                        if lower == "auth" and isinstance(item, (bool, int, float)):
                            redacted[key] = item
                        else:
                            redacted[key] = self._redact_secret_value(item, counts)
                        continue
                redacted[key] = self.redact_value(
                    item, counts, stable_identity=stable_identity
                )
            return redacted
        if isinstance(value, (list, tuple)):
            return [
                self.redact_value(item, counts, stable_identity=stable_identity)
                for item in value
            ]
        return value

    def redact_event(self, event: SecurityEvent) -> Tuple[SecurityEvent, Dict[str, int]]:
        payload = event.to_dict()
        counts: Counter = Counter()
        skip = set(self.policy.skip_fields)
        redacted: Dict[str, Any] = {}
        for key, value in payload.items():
            # Identity fields keep distinct entities distinct via stable
            # pseudonyms; all sensitive patterns are still applied.
            redacted[key] = self.redact_value(
                value, counts, stable_identity=key in skip
            )
        self.counts.update(counts)
        return SecurityEvent.from_dict(redacted), dict(counts)

    def reset(self) -> None:
        self.counts.clear()

    @property
    def total_redactions(self) -> int:
        return sum(self.counts.values())


def _partial(name: str, secret: str) -> str:
    cleaned = secret.strip("\"'")
    if name == "email" and "@" in cleaned:
        local, _, domain = cleaned.partition("@")
        return f"{local[:1]}***@{domain}"
    digits = "".join(char for char in cleaned if char.isdigit())
    if name in ("credit_card", "ssn", "phone") and len(digits) >= 4:
        return f"***{digits[-4:]}"
    if len(cleaned) <= 4:
        return "***"
    return f"{cleaned[:2]}***{cleaned[-2:]}"


def redact_records(
    records: Iterable[Dict[str, Any]], redactor: Redactor
) -> List[Dict[str, Any]]:
    """Redact raw records before normalization (best effort on string values)."""

    counts: Counter = Counter()
    output = []
    for record in records:
        output.append(redactor.redact_value(record, counts))
    redactor.counts.update(counts)
    return output
