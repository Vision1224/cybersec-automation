"""Duplicate detection for normalized security events.

Two events are duplicates when their configurable key fields match and they
fall inside the same suppression window. Duplicates are kept in the output
(with ``duplicate_of`` set) so reports can quantify feed noise, but detection
only evaluates the unique stream.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from cybersec_automation.models import SecurityEvent
from cybersec_automation.util import format_timestamp, stable_hash

DEFAULT_KEY_FIELDS = (
    "source_type",
    "event_type",
    "action",
    "outcome",
    "user",
    "src_ip",
    "dst_ip",
    "dst_port",
    "host",
    "process_name",
)

DEFAULT_WINDOW_SECONDS = 300


class DedupeError(ValueError):
    pass


@dataclass
class DedupeConfig:
    key_fields: List[str] = field(default_factory=lambda: list(DEFAULT_KEY_FIELDS))
    window_seconds: int = DEFAULT_WINDOW_SECONDS
    mode: str = "window"

    def __post_init__(self) -> None:
        if not self.key_fields:
            raise DedupeError("dedupe key_fields cannot be empty")
        if self.mode not in {"window", "exact"}:
            raise DedupeError("dedupe mode must be 'window' or 'exact'")
        if self.window_seconds < 0:
            raise DedupeError("dedupe window_seconds cannot be negative")

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DedupeConfig":
        return cls(
            key_fields=[str(item) for item in data.get("key_fields", DEFAULT_KEY_FIELDS)],
            window_seconds=int(data.get("window_seconds", DEFAULT_WINDOW_SECONDS)),
            mode=str(data.get("mode", "window")),
        )


@dataclass
class DedupeResult:
    unique_events: List[SecurityEvent]
    duplicates: List[SecurityEvent]
    stats: Dict[str, Any]


def _field_value(event: SecurityEvent, path: str) -> Any:
    if path.startswith("attributes."):
        from cybersec_automation.util import get_path

        return get_path(event.attributes, path[len("attributes.") :])
    if path == "timestamp":
        return format_timestamp(event.timestamp)
    return getattr(event, path, None)


def event_fingerprint(event: SecurityEvent, key_fields: List[str]) -> str:
    payload = {name: _field_value(event, name) for name in key_fields}
    return stable_hash(payload, length=20)


def deduplicate(
    events: List[SecurityEvent],
    config: Optional[DedupeConfig] = None,
) -> DedupeResult:
    config = config or DedupeConfig()
    ordered = sorted(events, key=lambda item: (item.timestamp, item.event_id))
    unique: List[SecurityEvent] = []
    duplicates: List[SecurityEvent] = []
    active: Dict[str, SecurityEvent] = {}
    groups: Dict[str, Dict[str, Any]] = {}
    suppressed: Dict[str, int] = {}

    for event in ordered:
        fingerprint = event_fingerprint(event, config.key_fields)
        original = active.get(fingerprint)
        is_duplicate = False
        if original is not None:
            if config.mode == "exact":
                is_duplicate = True
            else:
                delta = (event.timestamp - original.timestamp).total_seconds()
                is_duplicate = delta <= config.window_seconds
        if is_duplicate and original is not None:
            duplicate = event.replace(fingerprint=fingerprint, duplicate_of=original.event_id)
            duplicates.append(duplicate)
            group = groups.setdefault(
                original.event_id,
                {
                    "fingerprint": fingerprint,
                    "count": 0,
                    "first_seen": format_timestamp(original.timestamp),
                    "last_seen": format_timestamp(original.timestamp),
                    "event_ids": [original.event_id],
                    "key": {name: _field_value(original, name) for name in config.key_fields},
                },
            )
            group["count"] += 1
            group["last_seen"] = format_timestamp(event.timestamp)
            group["event_ids"].append(event.event_id)
            suppressed[original.event_id] = suppressed.get(original.event_id, 0) + 1
            continue
        active[fingerprint] = event
        unique.append(event.replace(fingerprint=fingerprint, duplicate_of=None))

    unique = [
        event.replace(duplicate_count=suppressed.get(event.event_id, 0)) for event in unique
    ]
    total = len(ordered)
    stats: Dict[str, Any] = {
        "mode": config.mode,
        "key_fields": list(config.key_fields),
        "window_seconds": config.window_seconds,
        "input_events": total,
        "unique_events": len(unique),
        "duplicate_events": len(duplicates),
        "duplicate_ratio": round(len(duplicates) / total, 4) if total else 0.0,
        "groups": sorted(
            (
                {**group, "count": group["count"] + 1}
                for group in groups.values()
            ),
            key=lambda item: (-item["count"], item["fingerprint"]),
        )[:20],
    }
    return DedupeResult(unique_events=unique, duplicates=duplicates, stats=stats)
