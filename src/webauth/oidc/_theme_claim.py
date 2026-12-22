"""The account's choice of light or dark, read from a verified ID token's claims."""

from __future__ import annotations

from typing import TYPE_CHECKING

from webauth.ports import AccountTheme

if TYPE_CHECKING:
    from collections.abc import Mapping

__all__ = ["account_theme_claim"]


def account_theme_claim(claims: Mapping[str, object]) -> AccountTheme | None:
    """The ``theme`` claim when it is exactly ``light`` or ``dark``, else ``None``. Never
    refuses: any other claim reads as no choice."""
    theme = claims.get("theme")
    return next((choice for choice in AccountTheme if choice.value == theme), None)
