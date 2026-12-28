"""Defensive security event automation toolkit.

Everything in this package is offline and deterministic: it reads synthetic
security events from local files, normalizes them, suppresses duplicates,
scores severity, evaluates configurable detection rules and renders incident
reports. It performs no scanning, no network calls and no offensive actions.
"""

__version__ = "1.0.0rc1"
__all__ = ["__version__"]
