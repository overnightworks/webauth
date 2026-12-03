"""What a language tag looks like, a leaf that imports only the standard library."""

from __future__ import annotations

import re
from typing import Final, TypeIs

__all__ = ["is_language_tag", "language_tag_rule"]

_LANGUAGE_TAG: Final = re.compile(r"[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*")
_LANGUAGE_TAG_RULE: Final = (
    "must be a language tag: subtags of letters and digits joined by hyphens, "
    "the first of 2 to 8 letters and each later one of 1 to 8"
)


def is_language_tag(value: object) -> TypeIs[str]:
    """Whether ``value`` is a string of letters and digits joined by hyphens, the first subtag of
    2 to 8 letters and each later one of 1 to 8 letters or digits."""
    return isinstance(value, str) and _LANGUAGE_TAG.fullmatch(value) is not None


def language_tag_rule(value: object) -> str | None:
    """The rule ``value`` breaks unless it is a language tag, or ``None``."""
    return None if is_language_tag(value) else _LANGUAGE_TAG_RULE
