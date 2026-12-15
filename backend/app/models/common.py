"""Shared model helpers."""

from datetime import datetime, timezone


def utcnow() -> datetime:
    """Return an aware UTC timestamp for application-managed defaults."""
    return datetime.now(timezone.utc)
