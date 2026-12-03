"""The one decision whether an Origin names a host this application serves."""

from __future__ import annotations

import re
from enum import Enum, auto
from ipaddress import IPv6Address
from typing import TYPE_CHECKING, NamedTuple
from urllib.parse import ParseResult, urlparse

if TYPE_CHECKING:
    from starlette.datastructures import Headers

    from webauth.config import WebAuthConfig

__all__ = []

_HOSTNAME = re.compile(r"[a-z0-9._-]+")


class _Host(NamedTuple):
    """The two forms in which an allowed host may be listed: bare, and with the port."""

    bare: str
    with_port: str


def _host_of(parsed: ParseResult) -> _Host | None:
    """The host an ``Origin`` names, as ``WebAuthConfig.allowed_hosts_exact`` lists it: a
    lower-case hostname or a canonical IPv6 address without zone id in brackets, and its port when
    it has one. ``None`` for no host, userinfo, a hostname outside that form or a port that is no
    number."""
    try:
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if not hostname or parsed.username is not None or parsed.password is not None:
        return None
    if ":" in hostname:
        try:
            address = IPv6Address(hostname)
        except ValueError:
            return None
        if address.scope_id is not None or str(address) != hostname:
            return None
        hostname = f"[{hostname}]"
    elif not _HOSTNAME.fullmatch(hostname):
        return None
    return _Host(hostname, hostname if port is None else f"{hostname}:{port}")


def allowed_host_rule(entry: object) -> str | None:
    """The rule an ``allowed_hosts_exact`` entry breaks unless some ``Origin`` is read as it.

    An entry is what ``origin_is_allowed`` reads from an ``Origin``: the entry's own host, written
    back in either of its forms, is the entry.
    """
    host = None
    if isinstance(entry, str):
        try:
            host = _host_of(urlparse(f"//{entry}"))
        except ValueError:
            host = None
    if host is not None and entry in (host.bare, host.with_port):
        return None
    return (
        "must hold only the host an Origin names, in lower case, with an optional port: "
        "a hostname or an IPv6 address in brackets, no scheme, userinfo, path or wildcard"
    )


def origin_is_allowed(origin: str, config: WebAuthConfig) -> bool:
    try:
        parsed = urlparse(origin)
    except ValueError:
        return False
    host = _host_of(parsed)
    if host is None:
        return False
    if config.cookie_secure and parsed.scheme != "https":
        return False
    return host.with_port in config.allowed_hosts_exact or host.bare in config.allowed_hosts_exact


class OriginVerdict(Enum):
    ABSENT = auto()
    ALLOWED = auto()
    FOREIGN = auto()


def origin_verdict(headers: Headers, config: WebAuthConfig) -> OriginVerdict:
    """No ``Origin``, one allowed ``Origin``, or a foreign one; a repeated header is foreign."""
    origins = headers.getlist("origin")
    if not origins:
        return OriginVerdict.ABSENT
    if len(origins) > 1 or not origin_is_allowed(origins[0], config):
        return OriginVerdict.FOREIGN
    return OriginVerdict.ALLOWED
