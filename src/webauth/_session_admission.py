"""The session gate's clock reading, expiry rule and tolerance.

Shared by the gate, the lifetime, the stores and the `postgres` clause.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from webauth.config import SessionLifetime

__all__ = ["CLOCK_TOLERANCE", "renewed_expiry", "whole_second_at"]

CLOCK_TOLERANCE: Final = timedelta(seconds=60)
"""How far a session's `created_at` may lie ahead of the clock, and its expiry beyond the idle
window, before the gate refuses it."""


def whole_second_at(timestamp: float) -> datetime:
    """The instant the gate reads for a clock's `timestamp`: whole seconds, the fraction dropped."""
    return datetime.fromtimestamp(int(timestamp), UTC)


def renewed_expiry(lifetime: SessionLifetime, *, now: datetime, created_at: datetime) -> datetime:
    """The expiry a session created at ``created_at`` gets at ``now``: one idle period, never
    beyond the absolute lifetime."""
    idle = timedelta(seconds=lifetime.idle_seconds)
    remaining_cap = timedelta(seconds=lifetime.absolute_max_age_seconds) - (now - created_at)
    return now + min(idle, remaining_cap)
