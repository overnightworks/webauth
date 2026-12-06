"""The order that decides a request's language: the account's tag, then the browser's
``Accept-Language`` ranges by weight, then the app's default.

``resolve_language`` holds no state and does no I/O. ``webauth.dependencies.request_language`` is
its one caller.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from webauth._language_tag import is_language_tag

if TYPE_CHECKING:
    from webauth.languages import AppLanguages

__all__ = ["resolve_language"]

_WEIGHT = re.compile(r"[qQ]=(0(?:\.\d{0,3})?|1(?:\.0{0,3})?)", re.ASCII)
_OWS = " \t"


def resolve_language(
    languages: AppLanguages,
    *,
    account_tag: str | None,
    accept_language: str | None,
) -> str:
    """The app's language for one request: the first of the account's tag and the header's
    ranges, heaviest first, that finds an offered tag, or the default."""
    spelled_by_lowercase = {tag.lower(): tag for tag in languages.offered}
    for candidate in _candidate_ranges(account_tag, accept_language):
        spelled = _spelled_match(spelled_by_lowercase, candidate)
        if spelled is not None:
            return spelled
    return languages.default


def _candidate_ranges(account_tag: str | None, accept_language: str | None) -> list[str]:
    ranges = _acceptable_ranges(accept_language)
    if is_language_tag(account_tag):
        return [account_tag, *ranges]
    return ranges


def _spelled_match(spelled_by_lowercase: dict[str, str], language_range: str) -> str | None:
    """RFC 4647 Lookup: the range as given, then with its last subtag and any singleton left at
    the end removed, until an offered tag matches ignoring case or nothing is left."""
    subtags = language_range.split("-")
    while True:
        spelled = spelled_by_lowercase.get("-".join(subtags).lower())
        if spelled is not None or len(subtags) == 1:
            return spelled
        subtags.pop()
        while len(subtags) > 1 and len(subtags[-1]) == 1:
            subtags.pop()


def _acceptable_ranges(accept_language: str | None) -> list[str]:
    """RFC 9110 section 12.5.4: the header's ranges with a weight above 0, heaviest first, equal
    weights in header order. A malformed element is dropped alone."""
    if accept_language is None:
        return []
    weighted = [
        parsed
        for element in accept_language.split(",")
        if (parsed := _weighted_range(element)) is not None and parsed[1] > 0
    ]
    weighted.sort(key=lambda pair: -pair[1])
    return [language_range for language_range, _weight in weighted]


def _weighted_range(element: str) -> tuple[str, float] | None:
    language_range, *parameters = element.split(";")
    language_range = language_range.strip(_OWS)
    if not is_language_tag(language_range):
        return None
    if not parameters:
        return language_range, 1.0
    if (
        len(parameters) == 1
        and (weight := _WEIGHT.fullmatch(parameters[0].strip(_OWS))) is not None
    ):
        return language_range, float(weight.group(1))
    return None
