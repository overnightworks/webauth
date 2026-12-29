"""The checks that configuration (scope and method tokens, quantities), documents, claims share."""

from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Collection, Mapping
from typing import TYPE_CHECKING, TypeGuard, TypeIs

if TYPE_CHECKING:
    from pydantic import JsonValue

__all__: list[str] = []


# RFC 6749 section 3.3: a scope token is one or more printable ASCII
# characters other than space, `"` and `\`.
_SCOPE_TOKEN = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")


def _is_tuple(value: object) -> TypeIs[tuple[object, ...]]:
    """Whether ``value`` is a tuple; nothing is said of its items."""
    return isinstance(value, tuple)


def _holds_only_scope_tokens(items: tuple[object, ...]) -> bool:
    return all(isinstance(item, str) and _SCOPE_TOKEN.fullmatch(item) for item in items)


def is_scope_token_tuple(scopes: object) -> TypeGuard[tuple[str, ...]]:
    """Whether ``scopes`` is a tuple whose every item is one RFC 6749 scope token."""
    return _is_tuple(scopes) and _holds_only_scope_tokens(scopes)


# RFC 9110 section 5.6.2 token characters, with upper-case letters only: the
# methods the library compares against are the registered upper-case ones.
_METHOD_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Z]+", re.ASCII)


def is_method_token(method: object) -> TypeGuard[str]:
    """Whether ``method`` is one upper-case HTTP method token."""
    return isinstance(method, str) and _METHOD_TOKEN.fullmatch(method) is not None


def is_utf8(text: str) -> bool:
    """Whether ``text`` encodes as UTF-8, so it holds no lone surrogate.

    Refused, for example: a JSON ``\\ud800`` escape and a byte that failed to
    decode (``surrogateescape``), each of which leaves a lone surrogate.
    """
    try:
        text.encode()
    except UnicodeEncodeError:
        return False
    return True


def non_empty_string_rule(value: object) -> str | None:
    """The rule a value breaks unless it is a non-empty string."""
    if isinstance(value, str) and value:
        return None
    return "must be a non-empty string"


def is_whole_number(value: object) -> TypeGuard[int]:
    """Whether ``value`` is an ``int`` and not a ``bool``."""
    return isinstance(value, int) and not isinstance(value, bool)


def json_object(document: bytes) -> dict[str, JsonValue] | None:
    """The JSON object `document` holds, or `None` for anything else. The
    issuer is trusted for what it serves, so the stdlib parser reads it as is:
    a member named twice keeps its last value."""
    try:
        parsed: JsonValue = json.loads(document)
    except ValueError, RecursionError:
        return None
    return parsed if isinstance(parsed, dict) else None


def string_list_claim(claims: Mapping[str, JsonValue], claim_name: str) -> list[str] | None:
    """The strings the claim lists (none when missing), or `None` when it is no list of strings."""
    value = claims.get(claim_name, [])
    if not isinstance(value, list):
        return None
    strings = [item for item in value if isinstance(item, str)]
    return strings if len(strings) == len(value) else None


def non_negative_whole_number_rule(value: object, *, unit: str) -> str | None:
    """The rule a quantity breaks unless it is a whole number of ``unit`` from zero up."""
    if is_whole_number(value) and value >= 0:
        return None
    return f"must be a whole number of {unit} from 0 up"


def positive_whole_number_rule(value: object, *, unit: str) -> str | None:
    """The rule a quantity breaks unless it is a positive whole number of ``unit``.

    A zero or negative lifetime or window would not fail loudly later: it
    would expire every session at once, or make a limiter admit every request.
    """
    if is_whole_number(value) and value > 0:
        return None
    return f"must be a positive whole number of {unit}"


def collection_not_one_string_rule(
    value: object,
    *,
    noun: str,
    example: str | None = None,
) -> str | None:
    """The rule one string breaks where a collection of ``noun`` belongs, or `None`.

    Membership in a string is a substring test, so ``"/hooks/stripe"`` would
    admit ``"/"`` and ``"XPOST"`` would admit ``"POST"``.
    """
    if not isinstance(value, str):
        return None
    hint = f", for example {example}" if example else ""
    return (
        f"must be a collection of {noun}s, not one string; list each {noun} in a collection{hint}"
    )


def method_tokens_rule(methods: Collection[str] | None) -> str | None:
    """The rule one string or a method that is not an upper-case token breaks, or `None`.

    Requests are compared with the method as the server gives it, so a rule
    built with ``"post"`` would silently never apply.
    """
    if (rule := collection_not_one_string_rule(methods, noun="method")) is not None:
        return rule
    if methods is not None and not all(is_method_token(method) for method in methods):
        return "must hold only upper-case HTTP method tokens"
    return None


_URL_CONTROL_OR_SPACE = re.compile(r"[\x00-\x20\x7f-\x9f]")

HTTPS_URL_WORDING = (
    "an https URL naming a host, a valid port if any,"
    " and no control character, space or credentials"
)


def https_url_rule(url: object) -> str | None:
    """The rule a URL breaks unless it is an https URL, or `None`."""
    return None if is_https_url(url) else f"must be {HTTPS_URL_WORDING}"


def is_https_url(url: object) -> TypeGuard[str]:
    """A string that is an https URL naming a host, a valid port if any, and
    no control character, space or credentials.

    A control character or space is refused outright: the URL parser strips
    some of them before judging, so the parse would pass a URL that is not
    the one stored and later sent."""
    if not isinstance(url, str) or _URL_CONTROL_OR_SPACE.search(url):
        return False
    try:
        origin = urllib.parse.urlsplit(url)
        _ = origin.port
    except ValueError:
        return False
    return origin.scheme == "https" and bool(origin.hostname) and "@" not in origin.netloc
