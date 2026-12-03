"""The one decider of which addresses a browser may be sent back to, and of which paths a host
may name as a route of its own.

A return path is a same-origin path of this app, written the way the app saw
it on the wire: raw, percent-encoded, with ``root_path`` in front. Everything
else is ``None``, so a caller falls back to its default page and never sends a
browser to another site. A route path is an absolute path that reads as no other
host and holds no query, fragment or dot segment; ``route_path_problem`` names the
first rule one breaks.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Final
from urllib.parse import quote, quote_from_bytes

if TYPE_CHECKING:
    from starlette.requests import HTTPConnection

__all__ = []

MAX_RETURN_PATH_BYTES: Final = 512
_BROWSER_STRIPPED_CHARACTERS = str.maketrans("", "", "\t\r\n")
_ANOTHER_HOST_PREFIXES = ("//", "/\\", "\\/", "\\\\")
_CONTROL_CHARACTER: Final = re.compile(r"[\x00-\x1f\x7f]")
_NOT_ABSOLUTE: Final = "must be an absolute path"
_FRAGMENT_MARK: Final = "#"
_ALREADY_ASCII_SAFE: Final = "".join(chr(code) for code in range(0x21, 0x7F))
_PATH_ENDS: Final = ("/", "?")
_PLAIN_ROOT: Final = re.compile(r"[A-Za-z0-9\-._~/]*")
_SEGMENT_SEPARATORS: Final = re.compile(r"[/\\]")
_DOT_SEGMENT: Final = re.compile(r"(?:\.|%2e){1,2}", re.IGNORECASE)


def carries_control_character(path: str) -> bool:
    """Whether ``path`` holds a control character, U+0000 to U+001F or U+007F."""
    return _CONTROL_CHARACTER.search(path) is not None


def reads_as_another_host(path: str) -> bool:
    """Whether a browser reads ``path`` as an address on another host.

    Browsers drop tab, CR and LF and treat a backslash as a slash, so ``/\\x``
    and ``/<tab>/x`` lead off the site exactly as ``//x`` does.
    """
    return path.translate(_BROWSER_STRIPPED_CHARACTERS).startswith(_ANOTHER_HOST_PREFIXES)


def same_origin_path_problem(path: str) -> str | None:
    """What is wrong with ``path`` as a same-origin absolute path, or ``None`` when nothing is."""
    if not path.startswith("/"):
        return _NOT_ABSOLUTE
    if reads_as_another_host(path):
        return "must not read as another host"
    return None


def route_path_problem(path: object) -> str | None:
    """What is wrong with ``path`` as a route path, or ``None`` when nothing is."""
    if not isinstance(path, str):
        return _NOT_ABSOLUTE
    if (problem := same_origin_path_problem(path)) is not None:
        return problem
    if "?" in path or "#" in path:
        return "must not hold a query or a fragment"
    if has_dot_segment(path):
        return "must not hold a dot segment"
    return None


def same_app_path(connection: HTTPConnection, candidate: str | None) -> str | None:
    """``candidate`` as an ASCII path of the app serving ``connection``, or ``None``.

    The app is the one running the connection's route, so a login inside a
    mounted sub-app judges against that mount's ``root_path``. A ``root_path``
    with a character other than ASCII letters, digits, ``-._~`` and ``/`` keeps
    no return path. Non-ASCII characters of the candidate are percent-encoded; the
    cap on length applies to that encoded form. A browser resolves ``.`` and ``..``
    segments before it sends a request, so a path carrying one is not a deep link
    and is refused; so is a literal ``#``, which a browser reads as the start of a
    fragment before it resolves those segments and which a request never carries.
    """
    if not candidate or not candidate.startswith("/") or carries_control_character(candidate):
        return None
    if _FRAGMENT_MARK in candidate or reads_as_another_host(candidate):
        return None
    try:
        encoded = _ascii(candidate)
    except UnicodeEncodeError:
        return None
    root_path = connection.scope.get("root_path", "")
    if not _PLAIN_ROOT.fullmatch(root_path) or not _is_under(root_path, encoded):
        return None
    if has_dot_segment(encoded.partition("?")[0]):
        return None
    return encoded if len(encoded) <= MAX_RETURN_PATH_BYTES else None


def requested_address(connection: HTTPConnection) -> str:
    """The raw path and raw query the app was asked for, ``root_path`` included."""
    scope = connection.scope
    raw_path = scope.get("raw_path") or quote(scope["path"]).encode()
    root = scope.get("root_path", "").encode()
    if not _carries_root(raw_path, root):
        raw_path = root + raw_path
    address = raw_path.decode("utf-8", errors="surrogateescape")
    query = scope.get("query_string", b"").decode("utf-8", errors="surrogateescape")
    return f"{address}?{query}" if query else address


def _ascii(path: str) -> str:
    return quote_from_bytes(path.encode("utf-8"), safe=_ALREADY_ASCII_SAFE)


def _carries_root(raw_path: bytes, root: bytes) -> bool:
    if not root or not raw_path.startswith(root):
        return not root
    return raw_path[len(root) : len(root) + 1] in (b"", b"/")


def has_dot_segment(path: str) -> bool:
    segments = _SEGMENT_SEPARATORS.split(path)
    return any(_DOT_SEGMENT.fullmatch(segment) for segment in segments)


def _is_under(root_path: str, path: str) -> bool:
    return (
        not root_path
        or path == root_path
        or path.startswith(tuple(root_path + end for end in _PATH_ENDS))
    )
