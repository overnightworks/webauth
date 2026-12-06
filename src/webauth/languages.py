"""The languages an app answers a person's page in.

``request_language`` (``webauth.dependencies``) is the one decider of a request's language: it
answers one of ``AppLanguages.offered``, as the app spelled it, or ``AppLanguages.default``.
What a language tag looks like comes from ``webauth._language_tag``; ``is_language_tag`` is
forwarded from it.
"""

from __future__ import annotations

from dataclasses import dataclass

from webauth._language_tag import is_language_tag, language_tag_rule
from webauth._setting_error import WebAuthSettingError, require_rule_kept

__all__ = ["AppLanguages", "is_language_tag"]


@dataclass(frozen=True)
class AppLanguages:
    """The languages an app answers in: ``offered`` as the app spells them, and the ``default``,
    which is one of them.

    A refusal raises a ``WebAuthSettingError`` naming ``offered``, with the position of the entry
    counted from 1 and never its text, or ``default``."""

    offered: tuple[str, ...]
    default: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "offered", tuple(self.offered))
        for position, tag in enumerate(self.offered, 1):
            rule = language_tag_rule(tag)
            require_rule_kept("offered", rule and f"{rule}; entry {position} is not one")
        require_rule_kept("default", language_tag_rule(self.default))
        if self.default not in self.offered:
            raise WebAuthSettingError("default", "must be one of", peer="offered")
        if len({tag.lower() for tag in self.offered}) != len(self.offered):
            raise WebAuthSettingError(
                "offered", "must not hold two languages that are equal ignoring case"
            )
