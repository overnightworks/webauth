"""The constants of the session gate's rule, shared by the gate and the `postgres` clause."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Final

__all__ = ["CLOCK_TOLERANCE", "whole_second_at"]

CLOCK_TOLERANCE: Final = timedelta(seconds=60)
"""How far a session's `created_at` may lie ahead of the clock, and its expiry beyond the idle
window, before the gate refuses it."""


def whole_second_at(timestamp: float) -> datetime:
    """The instant the gate reads for a clock's `timestamp`: whole seconds, the fraction dropped."""
    return datetime.fromtimestamp(int(timestamp), UTC)
