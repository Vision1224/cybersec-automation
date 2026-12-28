"""Sensitive-data redaction for security events and free-text fields.

The redactor is deterministic and idempotent: running it twice over the same
payload produces the same output and never re-redacts its own placeholders.
Three modes are supported:

``mask``    replace the secret with ``<REDACTED:type>``
``hash``    replace it with ``<HASH:type:digest>`` (HMAC-style salted SHA-256)
``partial`` keep a non-reversible hint such as the last four digits
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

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
    "aws_secret_key",
    "aws_access_key",
    "github_token",
    "slack_token",
    "jwt",
    "bearer_token",
    "basic_auth",
    "password_assignment",
    "login_password",
    "passphrase_assignment",
    "env_secret_assignment",
    "cookie_header",
    "windows_net_user",
    "mysql_password",
    "sshpass_password",
    "curl_user_password",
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

# Dictionary keys whose whole value is treated as a secret regardless of format.
SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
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
        "credentials",
        "session_token",
        "refresh_token",
    }
)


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


_COOKIE_HEADER_RE = re.compile(r"(?i)\b(?:Set-Cookie|Cookie)\s*:")


def _in_cookie_header(match: "re.Match[str]") -> bool:
    line_start = match.string.rfind("\n", 0, match.start()) + 1
    return bool(_COOKIE_HEADER_RE.search(match.string[line_start:match.start()]))


_PATTERNS: Dict[str, Pattern] = {
    "private_key": Pattern(
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
    ),
    "aws_secret_key": Pattern(
        "aws_secret_key",
        re.compile(
            r"(?i)aws_secret_access_key\s*[=:]\s*[\"']?(?P<secret>[A-Za-z0-9/+=]{40})[\"']?"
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
    "slack_token": Pattern(
        "slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")
    ),
    "jwt": Pattern(
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"),
    ),
    "bearer_token": Pattern(
        "bearer_token",
        re.compile(r"(?i)\bBearer\s+(?P<secret>[A-Za-z0-9._~+/=-]{16,})"),
        preserve_prefix=True,
    ),
    "basic_auth": Pattern(
        "basic_auth",
        re.compile(
            r"(?i)\b(?:Proxy-)?Authorization\s*:\s*Basic\s+"
            r"(?P<secret>[A-Za-z0-9+/=]{8,})"
        ),
        preserve_prefix=True,
    ),
    "password_assignment": Pattern(
        "password_assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token"
            r"|auth[_-]?token|client[_-]?secret)\b[\"']?\s*[=:]\s*"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|[^\s,;&}]{3,})"
        ),
        preserve_prefix=True,
    ),
    "login_password": Pattern(
        "login_password",
        re.compile(
            r"(?i)\blogin\b[^\n]*?\s(?:-p\s*|--password(?:=|\s+))"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|\S+)"
        ),
        preserve_prefix=True,
    ),
    "passphrase_assignment": Pattern(
        "passphrase_assignment",
        re.compile(
            r"(?i)\bpassphrase\b\s*[:=]\s*"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|[^\n,;]+)"
        ),
        preserve_prefix=True,
    ),
    "env_secret_assignment": Pattern(
        "env_secret_assignment",
        re.compile(
            r"(?i)(?:\b(?:set|setx|export)\s+|\$env:)"
            r"(?-i:(?=[A-Za-z0-9_]*[A-Z_]))"
            r"(?P<name>[A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|KEY))"
            r"\s*(?:=|\s)\s*"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|[^\s,;&}]+)"
        ),
        preserve_prefix=True,
    ),
    "cookie_header": Pattern(
        "cookie_header",
        re.compile(
            r"(?P<name>[A-Za-z0-9_.-]+)=(?P<secret>[^;\r\n]*)"
        ),
        preserve_prefix=True,
        context=_in_cookie_header,
    ),
    "windows_net_user": Pattern(
        "windows_net_user",
        re.compile(
            r"(?i)\bnet\s+user\s+\S+\s+"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|\S+)"
            r"(?=\s+/(?:add|delete|domain)\b)"
        ),
        preserve_prefix=True,
    ),
    "mysql_password": Pattern(
        "mysql_password",
        re.compile(
            r"(?i)\bmysql(?:dump|admin|sh)?\b[^\n]*?\s-p\s*"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|\S+)"
        ),
        preserve_prefix=True,
    ),
    "sshpass_password": Pattern(
        "sshpass_password",
        re.compile(
            r"(?i)\bsshpass\b[^\n]*?\s-p\s*"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|\S+)"
        ),
        preserve_prefix=True,
    ),
    "curl_user_password": Pattern(
        "curl_user_password",
        re.compile(
            r"(?i)\bcurl\b[^\n]*?\s(?:-u|--user)\s*[^\s:]+:"
            r"(?P<secret>\"[^\"]*\"|'[^']*'|\S+)"
        ),
        preserve_prefix=True,
    ),
    "url_secret_param": Pattern(
        "url_secret_param",
        re.compile(
            r"(?i)(?P<prefix>[?&](?:token|key|sig|signature|code|session|sid)=)"
            r"(?P<secret>[^&#;\s\"']+)"
        ),
        preserve_prefix=True,
    ),
    "azure_storage_key": Pattern(
        "azure_storage_key",
        re.compile(
            r"(?i)\b(?:AccountKey|SharedAccessSignature)\s*=\s*"
            r"(?P<secret>[^;&\s\"']+)"
        ),
        preserve_prefix=True,
    ),
    "db_url": Pattern(
        "db_url",
        re.compile(r"(?i)\b(?P<prefix>[a-z][a-z0-9+.-]*://[^/\s:@]+:)(?P<secret>[^@\s/]+)@"),
        preserve_prefix=True,
    ),
    "credit_card": Pattern(
        "credit_card",
        re.compile(r"\b(?:\d[ -]?){13,19}\b"),
        validator=_luhn,
    ),
    "ssn": Pattern("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    "email": Pattern(
        "email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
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

    def _replace(
        self, pattern: Pattern, match: "re.Match[str]", stable_identity: bool = False
    ) -> str:
        if pattern.context is not None and not pattern.context(match):
            return match.group(0)
        groupdict = match.groupdict()
        quote = ""
        if "secret" in groupdict and groupdict["secret"] is not None:
            secret = groupdict["secret"]
            if len(secret) >= 2 and secret[0] in "\"'" and secret[-1] == secret[0]:
                quote, secret = secret[0], secret[1:-1]
            if is_placeholder(secret):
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
            def _sub(match: "re.Match[str]", pattern: Pattern = pattern) -> str:
                replaced = self._replace(pattern, match, stable_identity=stable_identity)
                if replaced != match.group(0):
                    counts[pattern.name] += 1
                return replaced

            result = pattern.regex.sub(_sub, result)
        return result, dict(counts)

    def redact_text(self, text: str) -> Tuple[str, Dict[str, int]]:
        return self._apply(text, self.patterns)

    def redact_text_identity(self, text: str) -> Tuple[str, Dict[str, int]]:
        """Redact identity fields, pseudonymizing PII to keep entities distinct."""
        return self._apply(text, self.patterns, stable_identity=True)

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
                if (
                    isinstance(key, str)
                    and key.strip().lower() in SENSITIVE_KEYS
                    and isinstance(item, str)
                    and item
                    and not is_placeholder(item)
                ):
                    counts["secret_field"] += 1
                    redacted[key] = self._placeholder("secret_field", item)
                else:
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
