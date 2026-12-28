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
import hashlib
import ipaddress
import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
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


def _is_secret_key(key: str) -> bool:
    normalized = unquote(key).strip().strip("\"'").strip().lower()
    if not normalized:
        return False
    if normalized in SENSITIVE_KEYS:
        return True
    compact = re.sub(r"[^a-z0-9]+", "", normalized)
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


def _is_meaningful_secret(value: str) -> bool:
    cleaned = value.strip().strip("\"'").strip()
    if not cleaned:
        return False
    lowered = cleaned.lower()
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
    if lowered.isdigit() and int(lowered) <= 65535:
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


def _is_meaningful_env_secret(value: str) -> bool:
    cleaned = value.strip().strip("\"'").strip()
    if not cleaned:
        return False
    lowered = cleaned.lower()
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
    regex: "re.Pattern[str]"
    preserve_prefix: bool = False
    validator: Optional[Callable[[str], bool]] = None
    context: Optional[Callable[["re.Match[str]"], bool]] = None


_COOKIE_HEADER_RE = re.compile(
    r"(?i)(?P<header>\b(?:Set-Cookie|Cookie)\s*:\s*)(?P<value>[^\r\n]*)"
)
_COOKIE_JSON_RE = re.compile(
    r"(?i)(?P<prefix>[\"']?(?P<key>set-cookie|cookie)[\"']?\s*:\s*)"
    r"(?P<quote>[\"'])(?P<value>.*?)(?P=quote)"
)
_COOKIE_PAIR_RE = re.compile(r"(?P<name>[^=;\s]+)=(?P<value>[^;\s]*)")

_K8S_KIND_RE = re.compile(
    r"(?im)^[ \t]*kind\s*:\s*[\"']?(?P<kind>[A-Za-z]+)[\"']?\s*(?:#.*)?$"
)
_K8S_DATA_BLOCK_RE = re.compile(
    r"(?im)^(?P<indent>[ \t]*)(?P<key>data|stringData)\s*:\s*(?:#.*)?\r?\n"
    r"(?P<block>(?:(?P=indent)[ \t]+[^\r\n]*(?:\r?\n|$))*)"
)
_K8S_ENTRY_RE = re.compile(
    r"(?m)^(?P<lead>[ \t]+)(?P<key>[^\s:#][^:\r\n]*):"
    r"(?P<sep>[ \t]*)(?P<value>[^\r\n]*)$"
)

_YAML_SECRET_BLOCK_RE = re.compile(
    r"(?im)^(?P<indent>[ \t]*)(?P<key>[\"']?"
    + _KEY_TOKEN_PATTERN
    + r"[\"']?)[ \t]*:[ \t]*(?:#.*)?\r?\n"
    r"(?P<block>(?:(?P=indent)[ \t]+[^\r\n]*(?:\r?\n|$))*)"
)
_YAML_LINE_RE = re.compile(
    r"(?P<lead>[ \t]*(?:-[ \t]+)?)"
    r"(?P<anchor>&[A-Za-z0-9_.-]{1,64}[ \t]+)?"
    r"(?P<rest>.*)$"
)
_YAML_NESTED_RE = re.compile(r"(?P<key>[^:\s][^:]*):(?P<sep>[ \t]+)(?P<val>.+)$")


def _redact_cookie_value(
    value: str,
    *,
    set_cookie: bool,
    make_placeholder: Callable[[str, str], str],
) -> Tuple[str, int]:
    """Redact cookie values only, leaving Set-Cookie attributes intact."""

    segments = value.split(";")
    output: List[str] = []
    count = 0
    for index, segment in enumerate(segments):
        if set_cookie and index > 0:
            output.append(segment)
            continue
        leading = segment[: len(segment) - len(segment.lstrip())]
        body = segment[len(leading) :]
        match = _COOKIE_PAIR_RE.match(body)
        if match is None:
            output.append(segment)
            if not set_cookie and index > 0:
                output.extend(segments[index + 1 :])
                break
            continue
        secret = match.group("value")
        replacement = secret
        if secret and not is_placeholder(secret):
            replacement = make_placeholder("cookie_header", secret)
        if replacement != secret:
            count += 1
            body = match.group("name") + "=" + replacement + body[match.end() :]
        output.append(leading + body)
    return ";".join(output), count


_PATTERNS: Dict[str, Pattern] = {
    "private_key": Pattern(
        "private_key",
        re.compile(
            r"-----BEGIN [A-Za-z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
            r"(?:.*?-----END [A-Za-z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|.*\Z)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    "putty_private_key": Pattern(
        "putty_private_key",
        re.compile(
            r"(?is)(?:PuTTY-User-Key-File-\d+:.*\Z"
            r"|Private-Lines:\s*\d+\r?\n(?:[A-Za-z0-9+/=]+\r?\n?)+)"
        ),
    ),
    "aws_secret_key": Pattern(
        "aws_secret_key",
        re.compile(
            r"(?i)aws_secret_access_key\s*[=:]\s*[\"']?(?P<secret>[A-Za-z0-9/+=]{40})[\"']?"
        ),
        preserve_prefix=True,
    ),
    "aws_secret_word": Pattern(
        "aws_secret_word",
        re.compile(
            r"(?i)\bsecret(?:\s+key)?\b\s+"
            r"(?P<secret>\"[A-Za-z0-9/+=]{40,}\"|'[A-Za-z0-9/+=]{40,}'"
            r"|[A-Za-z0-9/+=]{40,})(?![A-Za-z0-9/+=])"
        ),
        preserve_prefix=True,
    ),
    "aws_access_key": Pattern(
        "aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
    ),
    "github_token": Pattern(
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    "gitlab_token": Pattern(
        "gitlab_token",
        re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    ),
    "slack_token": Pattern(
        "slack_token",
        re.compile(
            r"\b(?:xox[abprs]-[A-Za-z0-9-]{10,}"
            r"|https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+)\b"
        ),
    ),
    "jwt": Pattern(
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"),
    ),
    "vendor_token": Pattern(
        "vendor_token",
        re.compile(
            r"\b(?:(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{4,}"
            r"|sk-(?:proj-)?[A-Za-z0-9_-]{8,}"
            r"|AIza[0-9A-Za-z_-]{4,}"
            r"|(?:FwoGZXIvYXdz|IQoJb3JpZ2luX2Vj)[A-Za-z0-9+/=]{20,})\b"
        ),
    ),
    "bearer_token": Pattern(
        "bearer_token",
        re.compile(r"(?i)\bBearer\s+(?P<secret>[A-Za-z0-9._~+/=-]{5,})"),
        preserve_prefix=True,
    ),
    "basic_auth": Pattern(
        "basic_auth",
        re.compile(r"(?i)\bBasic\s+(?P<secret>[A-Za-z0-9+/=]{4,})"),
        preserve_prefix=True,
        validator=_is_basic_credential,
    ),
    "authorization_header": Pattern(
        "authorization_header",
        re.compile(
            r"(?i)\b(?:Proxy-)?Authorization\s*:\s*"
            r"[A-Za-z][A-Za-z0-9-]*\s+(?P<secret>[^\r\n]+)"
        ),
        preserve_prefix=True,
    ),
    "long_password_flag": Pattern(
        "long_password_flag",
        re.compile(
            r"(?i)(?<!\w)--(?:[a-z0-9]{1,16}-){0,4}(?:password|passwd|pwd|secret|token|api-key"
            r"|apikey|access-key|secret-key)(?:=|\s+)"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|" + _UNQUOTED_SECRET + r")"
        ),
        preserve_prefix=True,
        validator=_is_meaningful_assignment_secret,
    ),
    "password_assignment": Pattern(
        "password_assignment",
        re.compile(
            r"(?i)(?P<key>[\"']?" + _KEY_TOKEN_PATTERN + r"[\"']?)[ \t]*"
            r"(?:[=:]|%3[Dd])[ \t]*"
            r"(?P<anchor>&[A-Za-z0-9_.-]{1,64}[ \t]+)?"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|\*+(?=\s|$)|[^\n,;&}]+)"
        ),
        preserve_prefix=True,
        validator=_is_meaningful_assignment_secret,
        context=_password_assignment_context,
    ),
    "bare_env_secret_assignment": Pattern(
        "bare_env_secret_assignment",
        re.compile(
            r"(?i)(?<![A-Za-z0-9_.%-])(?P<key>[A-Za-z_][A-Za-z0-9_]{1,63})"
            r"[ \t]*=[ \t]*(?P<secret>\"[^\"]*\"|'[^']*'|[^\n]+)"
        ),
        preserve_prefix=True,
        validator=_is_meaningful_env_secret,
        context=_env_secret_key_context,
    ),
    "yaml_block_secret": Pattern(
        "yaml_block_secret",
        re.compile(
            r"(?im)^(?P<prefix>[ \t]*(?P<key>[\"']?" + _KEY_TOKEN_PATTERN + r"[\"']?)"
            r"[ \t]*:[ \t]*[|>][-+]?[0-9]?[ \t]*(?:#.*)?\r?\n"
            r"(?:[ \t]*\r?\n)*(?P<indent>[ \t]+))"
            r"(?P<secret>[^\r\n]*(?:\r?\n(?:[ \t]+[^\r\n]*)?)*)"
        ),
        preserve_prefix=True,
        validator=_is_meaningful_assignment_secret,
        context=_secret_key_context,
    ),
    "yaml_secret_block": Pattern("yaml_secret_block", re.compile(r"(?!)")),
    "login_password": Pattern(
        "login_password",
        re.compile(
            r"(?i)\b(?:login|psexec(?:64)?)\b[^\n]*?\s(?:-p\s*|--password(?:=|\s+))"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|" + _UNQUOTED_SECRET + r")"
        ),
        preserve_prefix=True,
        validator=_is_meaningful_secret,
    ),
    "passphrase_assignment": Pattern(
        "passphrase_assignment",
        re.compile(
            r"(?i)\bpassphrase\b\s*[:=]\s*"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|[^\n,;&}]+)"
        ),
        preserve_prefix=True,
        validator=_is_meaningful_assignment_secret,
    ),
    "env_secret_assignment": Pattern(
        "env_secret_assignment",
        re.compile(
            r"(?i)(?:\b(?:set|setx|export)\s+|\$env:)"
            r"(?P<key>" + _KEY_TOKEN_PATTERN + r")\s*(?:=|\s)\s*"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|[^\n]+)"
        ),
        preserve_prefix=True,
        validator=_is_meaningful_env_secret,
        context=_secret_key_context,
    ),
    "cookie_header": Pattern("cookie_header", re.compile(r"(?!)")),
    "windows_net_user": Pattern(
        "windows_net_user",
        re.compile(
            r"(?i)\bnet\s+user\s+\S+\s+"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|" + _UNQUOTED_SECRET + r")"
            r"(?=\s+/(?:add|delete|domain)\b)"
        ),
        preserve_prefix=True,
    ),
    "windows_net_use": Pattern(
        "windows_net_use",
        re.compile(
            r"(?i)\bnet\s+use\s+\S+\s+"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|" + _UNQUOTED_SECRET + r")"
            r"(?=\s+/user:)"
        ),
        preserve_prefix=True,
    ),
    "windows_net_use_user": Pattern(
        "windows_net_use_user",
        re.compile(
            r"(?i)\bnet\s+use\s+\S+\s+/user:\S+\s+"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|" + _UNQUOTED_SECRET + r")"
        ),
        preserve_prefix=True,
    ),
    "mysql_password": Pattern(
        "mysql_password",
        re.compile(
            r"(?i)\bmysql(?:dump|admin|sh)?\b\s+"
            r"(?:-[^\n]*?\s)?(?:-p\s*|--password(?:=|\s+))"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|" + _UNQUOTED_SECRET + r")"
        ),
        preserve_prefix=True,
        validator=_is_meaningful_secret,
    ),
    "sshpass_password": Pattern(
        "sshpass_password",
        re.compile(
            r"(?i)\bsshpass\b[^\n]*?\s-p\s*"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|" + _UNQUOTED_SECRET + r")"
        ),
        preserve_prefix=True,
        validator=_is_meaningful_secret,
    ),
    "curl_user_password": Pattern(
        "curl_user_password",
        re.compile(
            r"(?i)\bcurl\b[^\n]*?\s(?:-u|--user)\s*[^\s:]+:"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|" + _UNQUOTED_SECRET + r")"
        ),
        preserve_prefix=True,
    ),
    "powershell_secure_string": Pattern(
        "powershell_secure_string",
        re.compile(
            r"(?i)\bConvertTo-SecureString\s+(?:-String\s+)?"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|" + _UNQUOTED_SECRET + r")"
        ),
        preserve_prefix=True,
    ),
    "openssl_passout": Pattern(
        "openssl_passout",
        re.compile(
            r"(?i)(?<!\w)-passout\s+(?:pass:)?"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|" + _UNQUOTED_SECRET + r")"
        ),
        preserve_prefix=True,
    ),
    "docker_password_stdin": Pattern(
        "docker_password_stdin",
        re.compile(
            r"(?i)\becho\s+(?:-n\s+)?"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|[^\s|,;&}]+)"
            r"\s*\|\s*docker\s+login\b[^\n]*--password-stdin"
        ),
        preserve_prefix=True,
        validator=_is_meaningful_secret,
    ),
    "htpasswd_password": Pattern(
        "htpasswd_password",
        re.compile(
            r"(?i)\bhtpasswd\b[^\n]*?\s-[A-Za-z]*b[A-Za-z]*"
            r"(?:\s+-[A-Za-z]+)*\s+(?P<file>\S+)\s+(?P<user>\S+)\s+"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|" + _UNQUOTED_SECRET + r")"
        ),
        preserve_prefix=True,
    ),
    "kubectl_literal": Pattern(
        "kubectl_literal",
        re.compile(
            r"(?i)(?<!\w)--from-literal(?:=|\s+)"
            r"(?P<key>[A-Za-z0-9_.-]+)="
            r"(?P<secret>\"[^\"]*\"|'[^']*'|" + _UNQUOTED_SECRET + r")"
        ),
        preserve_prefix=True,
    ),
    "k8s_secret": Pattern("k8s_secret", re.compile(r"(?!)")),
    "url_secret_param": Pattern(
        "url_secret_param",
        re.compile(
            r"(?i)(?P<prefix>[?&#](?:[A-Za-z0-9_.-]+-)?"
            r"(?P<key>token|key|signature|sig|code|session|sid|auth|ticket"
            r"|samlresponse|access_token|refresh_token)=)"
            r"(?P<secret>[^,;&#}\s\"']+)"
        ),
        preserve_prefix=True,
        validator=_is_meaningful_secret,
        context=_url_secret_context,
    ),
    "azure_storage_key": Pattern(
        "azure_storage_key",
        re.compile(
            r"(?i)\b(?:AccountKey|SharedAccessSignature)\s*=\s*"
            r"(?P<secret>[^,;&}\s\"']+)"
        ),
        preserve_prefix=True,
    ),
    "db_url": Pattern(
        "db_url",
        re.compile(
            r"(?i)(?P<prefix>(?:[a-z][a-z0-9+.-]{0,31}://[^:/\s@]*:|//[^:/\s@]*:))"
            r"(?P<secret>[^@\r\n]+?)@"
        ),
        preserve_prefix=True,
    ),
    "credit_card": Pattern(
        "credit_card",
        re.compile(r"\b(?:\d[ -]?){13,19}\b"),
        validator=_luhn,
    ),
    "ssn": Pattern("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    "email": Pattern(
        "email",
        re.compile(
            r"(?<![A-Za-z0-9._%+*-])"
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        ),
    ),
    "phone": Pattern(
        "phone",
        re.compile(r"(?<![\d.])(?:\+?1[-. ]?)?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}(?![\d.])"),
    ),
    "ipv4": Pattern(
        "ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), validator=_is_ipv4
    ),
    "ipv6": Pattern(
        "ipv6",
        re.compile(r"(?<![:.\w])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![:.\w])"),
        validator=_is_ipv6,
    ),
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

    def _redact_cookie_headers(self, text: str) -> Tuple[str, Dict[str, int]]:
        counts: Counter = Counter()

        def _sub(match: "re.Match[str]") -> str:
            set_cookie = match.group("header").lower().startswith("set-cookie")
            value, found = _redact_cookie_value(
                match.group("value"),
                set_cookie=set_cookie,
                make_placeholder=self._placeholder,
            )
            if found:
                counts["cookie_header"] += found
            return match.group("header") + value

        return _COOKIE_HEADER_RE.sub(_sub, text), dict(counts)

    def _redact_cookie_json(self, text: str) -> Tuple[str, Dict[str, int]]:
        counts: Counter = Counter()

        def _sub(match: "re.Match[str]") -> str:
            key = match.group("key").lower()
            value, found = _redact_cookie_value(
                match.group("value"),
                set_cookie=key == "set-cookie",
                make_placeholder=self._placeholder,
            )
            if found:
                counts["cookie_header"] += found
            quote = match.group("quote")
            return match.group("prefix") + quote + value + quote

        return _COOKIE_JSON_RE.sub(_sub, text), dict(counts)

    def _redact_k8s_secret_data(self, text: str) -> Tuple[str, Dict[str, int]]:
        kinds = list(_K8S_KIND_RE.finditer(text))
        if not kinds:
            return text, {}
        counts: Counter = Counter()

        def _sub(match: "re.Match[str]") -> str:
            last_kind = None
            for kind in kinds:
                if kind.start() < match.start():
                    last_kind = kind
                else:
                    break
            if last_kind is None or last_kind.group("kind").lower() != "secret":
                return match.group(0)

            def _entry(entry: "re.Match[str]") -> str:
                value = entry.group("value")
                if not value or is_placeholder(value) or "***" in value:
                    return entry.group(0)
                counts["k8s_secret"] += 1
                return (
                    entry.group("lead")
                    + entry.group("key")
                    + ":"
                    + entry.group("sep")
                    + self._placeholder("k8s_secret", value)
                )

            redacted_block = _K8S_ENTRY_RE.sub(_entry, match.group("block"))
            prefix = match.group(0)[: match.start("block") - match.start(0)]
            return prefix + redacted_block

        return _K8S_DATA_BLOCK_RE.sub(_sub, text), dict(counts)

    def _redact_yaml_secret_blocks(self, text: str) -> Tuple[str, Dict[str, int]]:
        counts: Counter = Counter()

        def _placeholder(value: str) -> Tuple[str, bool]:
            if (
                not value
                or is_placeholder(value)
                or _starts_with_placeholder(value)
                or value.startswith("***")
            ):
                return value, False
            counts["yaml_secret_block"] += 1
            return self._placeholder("yaml_secret_block", value), True

        def _line(line: str) -> str:
            newline = ""
            body = line
            if line.endswith("\r\n"):
                newline, body = "\r\n", line[:-2]
            elif line.endswith("\n"):
                newline, body = "\n", line[:-1]
            if not body.strip() or body.lstrip().startswith("#"):
                return line
            match = _YAML_LINE_RE.match(body)
            if match is None:
                return line
            lead = match.group("lead")
            anchor = match.group("anchor") or ""
            rest = match.group("rest")
            if not rest:
                return line
            nested = _YAML_NESTED_RE.match(rest)
            if nested is not None:
                value, changed = _placeholder(nested.group("val"))
                if not changed:
                    return line
                return (
                    lead
                    + anchor
                    + nested.group("key")
                    + ":"
                    + nested.group("sep")
                    + value
                    + newline
                )
            if rest.endswith(":"):
                return line
            value, changed = _placeholder(rest)
            if not changed:
                return line
            return lead + anchor + value + newline

        def _sub(match: "re.Match[str]") -> str:
            if not _is_secret_key(match.group("key")):
                nested_text, nested_counts = self._redact_yaml_secret_blocks(
                    match.group("block")
                )
                if not nested_counts:
                    return match.group(0)
                counts.update(nested_counts)
                prefix = match.group(0)[: match.start("block") - match.start(0)]
                return prefix + nested_text
            block = "".join(_line(line) for line in match.group("block").splitlines(True))
            prefix = match.group(0)[: match.start("block") - match.start(0)]
            return prefix + block

        return _YAML_SECRET_BLOCK_RE.sub(_sub, text), dict(counts)

    def _replace(
        self, pattern: Pattern, match: "re.Match[str]", stable_identity: bool = False
    ) -> str:
        if _inside_placeholder(match):
            return match.group(0)
        if pattern.context is not None and not pattern.context(match):
            return match.group(0)
        groupdict = match.groupdict()
        quote = ""
        if "secret" in groupdict and groupdict["secret"] is not None:
            secret = groupdict["secret"]
            if len(secret) >= 2 and secret[0] in "\"'" and secret[-1] == secret[0]:
                quote, secret = secret[0], secret[1:-1]
            if is_placeholder(secret) or _starts_with_placeholder(secret):
                return match.group(0)
        else:
            secret = match.group(0)
        if pattern.validator is not None and not pattern.validator(secret):
            return match.group(0)
        if stable_identity and pattern.name in IDENTITY_PATTERNS:
            placeholder = quote + self._stable_placeholder(pattern.name, secret) + quote
        else:
            placeholder = quote + self._placeholder(pattern.name, secret) + quote
        if pattern.preserve_prefix and "secret" in groupdict:
            start, end = match.span("secret")
            relative = (start - match.start(), end - match.start())
            whole = match.group(0)
            return whole[: relative[0]] + placeholder + whole[relative[1] :]
        return placeholder

    def _apply(
        self, text: str, patterns: Sequence[Pattern], stable_identity: bool = False
    ) -> Tuple[str, Dict[str, int]]:
        if not text:
            return text, {}
        counts: Counter = Counter()
        result = text
        for pattern in patterns:
            if pattern.name == "cookie_header":
                result, found = self._redact_cookie_headers(result)
                counts.update(found)
                result, found = self._redact_cookie_json(result)
                counts.update(found)
                continue

            if pattern.name == "k8s_secret":
                result, found = self._redact_k8s_secret_data(result)
                counts.update(found)
                continue

            if pattern.name == "yaml_secret_block":
                result, found = self._redact_yaml_secret_blocks(result)
                counts.update(found)
                continue

            def _sub(match: "re.Match[str]", pattern: Pattern = pattern) -> str:
                replaced = self._replace(pattern, match, stable_identity=stable_identity)
                if replaced != match.group(0):
                    counts[pattern.name] += 1
                return replaced

            result = pattern.regex.sub(_sub, result)
        return result, dict(counts)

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
                        cookie_value, found = _redact_cookie_value(
                            item,
                            set_cookie=lower == "set-cookie",
                            make_placeholder=self._placeholder,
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
