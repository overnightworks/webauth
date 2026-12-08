"""Doubles for the `RateLimitBackend` port."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CheckedBudget:
    limit: int
    window_seconds: int


class AllowingRateLimitBackend:
    """A backend that allows every request, for a configuration where nothing counts."""

    def is_allowed(self, key: str, *, limit: int, window_seconds: int) -> bool:
        return True


class AlwaysFailingRateLimitBackend:
    """A backend that can never answer, to prove the middleware fails closed."""

    def is_allowed(self, key: str, *, limit: int, window_seconds: int) -> bool:
        raise ConnectionError("rate limiter down")


class SwitchableRateLimitBackend:
    """A backend that raises while ``down`` and otherwise allows every request."""

    def __init__(self, *, failure: Exception) -> None:
        self.down = False
        self._failure = failure

    def is_allowed(self, key: str, *, limit: int, window_seconds: int) -> bool:
        if self.down:
            raise self._failure
        return True


class RecordingRateLimitBackend:
    """A backend that allows every request and remembers the limit and window each key was
    checked with."""

    def __init__(self) -> None:
        self.checked: dict[str, set[CheckedBudget]] = {}

    def is_allowed(self, key: str, *, limit: int, window_seconds: int) -> bool:
        self.checked.setdefault(key, set()).add(CheckedBudget(limit, window_seconds))
        return True

    def budgets_checked(self) -> set[CheckedBudget]:
        return {budget for budgets in self.checked.values() for budget in budgets}
