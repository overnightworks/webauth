"""Proxy trust: which peers may name a client, and the client identity that follows."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)
from itertools import islice
from typing import TYPE_CHECKING, Final

from webauth._setting_error import WebAuthSettingError

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from starlette.requests import HTTPConnection

__all__ = [
    "TrustedProxies",
    "client_address",
    "request_is_https",
]

_log = logging.getLogger(__name__)
_IGNORED_EVENT: Final = "forwarded_for.ignored"

_IpAddress = IPv4Address | IPv6Address
_IpNetwork = IPv4Network | IPv6Network
_FORWARDED_FOR_HEADER: Final[str] = "x-forwarded-for"
_FORWARDED_PROTO_HEADER: Final[str] = "x-forwarded-proto"
_HTTPS_SCHEMES: Final[frozenset[str]] = frozenset({"https", "wss"})
_FORWARDED_HTTPS_PROTO: Final[str] = "https"
_CLIENT_SCOPE_KEY: Final[str] = "webauth.client"

# The identity used when the connection has no address at all (an ASGI
# transport without a client, as in tests). It is not an IP, so it is never
# trusted and never matches a configured network.
_UNKNOWN_CLIENT_IP: Final[str] = "unknown"

# A zone identifier ("fe80::1%eth0") is meaningful only on the host that owns
# the interface, and Python compares a scoped address against a network by its
# numeric value alone -- the zone silently disappears from the decision. So no
# address carrying one is ever matched or used as an identity here.
_ZONE_SEPARATOR: Final[str] = "%"

# The longest an address can be written is an IPv6 with an embedded IPv4 tail:
# "0000:0000:0000:0000:0000:0000:255.255.255.255", 45 characters. Longer text
# is not an address, and saying so without parsing keeps a header field full of
# dots or colons from being cut into thousands of pieces inside ipaddress. This
# is not a limit on what may be an identity -- nothing it rejects could parse.
_MAX_ADDRESS_CHARS: Final[int] = 45

# How many hops of a chain are ever read. Only the entries our own proxies
# appended decide the identity, and a real deployment appends three: the CDN
# edge, the tunnel, the container gateway. Reaching 16 means the server sits
# behind more trusted proxies than anyone configured -- the public client
# cannot cause it, because everything it writes lands left of the hop that
# decides; a caller on the host itself reaches the server through the bridge
# gateway, a trusted pass-through hop, and therefore can.
_MAX_FORWARDED_FOR_HOPS: Final[int] = 16


@dataclass(frozen=True)
class TrustedProxies:
    """The peers whose forwarding headers this server believes.

    Every entry is an IP network, so a CIDR block from configuration matches
    each address inside it and a bare address matches only itself. A peer
    whose address is not an IP at all (a test transport) is never trusted, and
    no entries means no peer is trusted.

    ``unix_socket_peer`` additionally trusts the peer of a connection the
    server reports as a unix socket, whether or not it reports a client: every
    process that can open the socket may then name any client, so the flag
    belongs behind a socket only the proxy and the app can reach. It is off by
    default and takes only a ``bool``. A refusal raises a ``WebAuthSettingError``.
    """

    networks: tuple[_IpNetwork, ...] = ()
    unix_socket_peer: bool = field(default=False, kw_only=True)

    def __post_init__(self) -> None:
        if not isinstance(self.unix_socket_peer, bool):
            raise WebAuthSettingError(
                "unix_socket_peer",
                "must be True or False; it alone decides whether every "
                "process that can open the unix socket may name any client",
            )

    @classmethod
    def parse(cls, raw: str) -> TrustedProxies:
        """Build from a CSV of addresses and CIDR blocks.

        A refused entry raises a ``WebAuthSettingError`` naming ``raw`` and the entry's position
        among the non-empty entries, never its text."""
        entries = (entry for entry in (entry.strip() for entry in raw.split(",")) if entry)
        return cls(
            tuple(_proxy_network(entry, position) for position, entry in enumerate(entries, 1))
        )

    def trusts(self, address: _IpAddress) -> bool:
        return any(address in network for network in self.networks)

    def __contains__(self, host: str) -> bool:
        address = _canonical_address(host)
        return address is not None and self.trusts(address)


def _proxy_network(entry: str, position: int) -> _IpNetwork:
    if _ZONE_SEPARATOR in entry:
        raise WebAuthSettingError(
            "raw",
            f"must hold no interface zone: entry {position} carries one, and a zone is "
            "local to one host and is ignored when an address is matched against a "
            "network, so it would widen the entry to every interface. Configure the "
            "address or network without it",
        )
    try:
        return ip_network(entry)
    except ValueError:
        raise WebAuthSettingError(
            "raw", f"must hold only IP addresses and CIDR networks: entry {position} is neither"
        ) from None


def _canonical_address(host: str) -> _IpAddress | None:
    """The one form of ``host`` every decision keys on, or None if it is not an IP.

    An IPv4-mapped IPv6 address collapses to its IPv4 form, so a client cannot
    hold two per-IP budgets by switching notation.
    """
    if len(host) > _MAX_ADDRESS_CHARS or _ZONE_SEPARATOR in host:
        return None
    try:
        address = ip_address(host)
    except ValueError:
        return None
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def _canonical_host(host: str) -> str:
    address = _canonical_address(host)
    return host if address is None else str(address)


_IPV6_BUDGET_PREFIX_BITS: Final = 64


def budget_address(address: str) -> str:
    """The rate-limit identity of a client ``address``: whom its budget pools with.

    One IPv6 subscriber holds a whole network (a /64 at least), so counting
    each address alone would let them mint a fresh budget per request; their
    budget is their /64 instead. A client that holds a wider network, such as
    a /56 or a /48, gets one budget per /64 in it. An IPv4 address, mapped or
    not, keeps a budget of its own, and an identity that is not an address
    stays what it is.
    """
    canonical = _canonical_address(address)
    if isinstance(canonical, IPv6Address):
        return str(IPv6Network((canonical, _IPV6_BUDGET_PREFIX_BITS), strict=False))
    return address if canonical is None else str(canonical)


def _forwarded_entries(header_values: Sequence[str]) -> Iterator[str]:
    """The entries of a forwarded header from right to left, newest hop first.

    A chain may arrive split across several header fields; together they are
    one ordered list, so the fields are walked back to front as well -- reading
    only one of them would let a client hide hops in another.

    Each entry is cut out by index from the right rather than by splitting the
    field, so a header carrying thousands of separators costs only the handful
    of entries the caller actually reads.
    """
    for header_value in reversed(header_values):
        end = len(header_value)
        while True:
            separator = header_value.rfind(",", 0, end)
            yield header_value[separator + 1 : end].strip()
            if separator < 0:
                break
            end = separator


def _client_from_chain(
    entries: Iterator[str],
    trusted_proxies: TrustedProxies,
) -> _IpAddress | None:
    """The rightmost hop no trusted proxy vouches for, or None when there is none.

    ``entries`` starts at the hop our own proxy appended, and each trusted hop
    is stepped over until one that is not trusted appears: that is the client.
    Whatever a client writes into the header itself ends up left of the entry
    its proxy appended for it, so it is never read -- a poisoned prefix cannot
    change this answer. An entry that is not an address, or a chain of trusted
    hops deeper than the deployment can plausibly be, names nobody; the
    warning states the reason only, because header contents are never logged.
    """
    for entry in islice(entries, _MAX_FORWARDED_FOR_HOPS):
        hop = _canonical_address(entry)
        if hop is None:
            _log.warning(_IGNORED_EVENT, extra={"reason": "not-an-address"})
            return None
        if not trusted_proxies.trusts(hop):
            return hop
    if next(entries, None) is not None:
        _log.warning(_IGNORED_EVENT, extra={"reason": "too-many-trusted-hops"})
    return None


def client_behind_trusted_peer(
    peer: str,
    forwarded_for_fields: Sequence[str],
    trusted_proxies: TrustedProxies,
) -> str:
    """The client's identity: the rightmost hop no trusted proxy vouches for.

    The chain is read from the right, where our own proxies appended. A client
    cannot change that answer by prepending entries of its own: forged or not,
    they sit left of the one hop that decides. When no hop names anybody the
    request keys on the peer -- a truncated or empty header must never become
    somebody's identity, because that identity only buys a rate-limit budget.
    """
    client = _client_from_chain(_forwarded_entries(forwarded_for_fields), trusted_proxies)
    return _canonical_host(peer) if client is None else str(client)


def _peer_host(connection: HTTPConnection) -> str:
    return connection.client.host if connection.client else _UNKNOWN_CLIENT_IP


def _server_is_a_unix_socket(connection: HTTPConnection) -> bool:
    """Whether the server reports the ASGI form of a unix socket: a path and no port.

    A server that reports no ``server`` at all is not read as one, and a TCP server's port is an
    integer.
    """
    match connection.scope.get("server"):
        case (str(), None):
            return True
        case _:
            return False


@dataclass(frozen=True)
class _RecordedClient:
    address: str
    https: bool


def record_client(connection: HTTPConnection, trusted_proxies: TrustedProxies) -> str:
    """Resolve the client of ``connection`` once, record it on the scope and return its address.

    Only a trusted peer may name another client, and a forwarded protocol counts under the same
    rule and only in its rightmost value -- the one the closest proxy appended, cut out the same
    bounded way -- so a client that prepends its own ``X-Forwarded-Proto`` cannot outvote it. The
    scope's own peer and scheme stay as the server set them. A unix-socket peer is trusted when
    the configuration says so, and without a forwarded address it reads as unknown, never as a
    client the server happened to report.
    """
    forwarded_for = connection.headers.getlist(_FORWARDED_FOR_HEADER)
    if trusted_proxies.unix_socket_peer and _server_is_a_unix_socket(connection):
        peer, peer_is_trusted = _UNKNOWN_CLIENT_IP, True
    else:
        peer = _peer_host(connection)
        peer_is_trusted = peer in trusted_proxies
    if peer_is_trusted:
        address = client_behind_trusted_peer(peer, forwarded_for, trusted_proxies)
    else:
        address = _canonical_host(peer)
    https = connection.scope.get("scheme") in _HTTPS_SCHEMES
    if not https and peer_is_trusted:
        newest = next(_forwarded_entries(connection.headers.getlist(_FORWARDED_PROTO_HEADER)), "")
        https = newest.lower() == _FORWARDED_HTTPS_PROTO
    connection.scope[_CLIENT_SCOPE_KEY] = _RecordedClient(address, https)
    return address


def _recorded_client(connection: HTTPConnection) -> _RecordedClient:
    try:
        return connection.scope[_CLIENT_SCOPE_KEY]
    except KeyError:
        raise no_client_recorded() from None


def no_client_recorded() -> RuntimeError:
    return RuntimeError(
        "No client address is recorded for this connection. An app built with "
        "ServedBehind.SHARED_FRONT is served through webauth.web_auth.web_auth_front(app, "
        "trusted_proxies=...), and the library never guesses the peer in its place.",
    )


def client_is_recorded(connection: HTTPConnection) -> bool:
    return _CLIENT_SCOPE_KEY in connection.scope


def client_address(connection: HTTPConnection) -> str:
    """The client identity the client-address writer recorded for ``connection``.

    The composition call or ``web_auth_front`` places the writer. It only reads: with no writer
    in front of the app it raises ``RuntimeError`` and never
    resolves, so the address is decided once per request and by one owner.
    """
    return _recorded_client(connection).address


def request_is_https(connection: HTTPConnection) -> bool:
    """Whether the client's own connection is HTTPS, forwarding included, as the writer recorded."""
    return _recorded_client(connection).https
