"""Which peer may name a client, and the identity that follows from the chain."""

from __future__ import annotations

import logging
import traceback
from typing import Literal, SupportsIndex

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from tests.support.client_address_arrangement import add_the_client_address_writer
from tests.support.log_records import WEBAUTH_LOGGER, fields_of
from tests.support.unix_socket_peer_arrangement import (
    UNIX_SOCKET_PATH,
    a_connection_scope,
    recorded_by_the_writer,
)
from webauth import proxies
from webauth.config import WebAuthSettingError
from webauth.proxies import TrustedProxies
from webauth.proxies._trust import budget_address, client_behind_trusted_peer

# -- Trusted proxies ---------------------------------------------------------


@pytest.mark.parametrize(
    ("configured", "peer", "trusted"),
    [
        ("172.16.0.0/12", "172.18.0.1", True),
        ("172.16.0.0/12", "172.31.255.254", True),
        ("172.16.0.0/12", "10.0.0.1", False),
        ("10.0.0.1", "10.0.0.1", True),
        ("10.0.0.1", "10.0.0.2", False),
        ("10.0.0.1, 172.16.0.0/12", "172.18.0.1", True),
        ("10.0.0.1, 172.16.0.0/12", "10.0.0.1", True),
        ("10.0.0.1, 172.16.0.0/12", "203.0.113.9", False),
        ("172.16.0.0/12", "::ffff:172.18.0.1", True),
        ("2001:db8::/32", "2001:db8::5", True),
        ("2001:db8::/32", "172.18.0.1", False),
        ("172.16.0.0/12", "testclient", False),
        ("", "172.18.0.1", False),
    ],
)
def test_trusted_proxies_membership(configured: str, peer: str, trusted: bool) -> None:
    assert (peer in TrustedProxies.parse(configured)) is trusted


@pytest.mark.parametrize(
    "entry",
    [
        pytest.param("not-an-ip", id="not-an-address"),
        pytest.param("10.0.0.0/33", id="prefix-too-long"),
        pytest.param("10.0.0.1/24", id="host-bits-set"),
        pytest.param("fe80::1%eth0", id="zone-scoped"),
    ],
)
def test_parsing_names_the_refused_entry_by_its_position_never_its_text(entry: str) -> None:
    """PROXY-11: a zone is local to one host and vanishes when an address is matched
    against a network, so the entry would silently widen to every interface."""
    with pytest.raises(WebAuthSettingError) as refusal:
        TrustedProxies.parse(f"10.0.0.1, ,{entry}")

    assert refusal.value.field == "raw"
    assert "entry 2 " in refusal.value.rule
    assert entry not in "".join(traceback.format_exception(refusal.value))


# -- client_behind_trusted_peer ----------------------------------------------

_PROXY_NETWORK = "172.16.0.0/12"
_TRUSTED_PEER = "172.18.0.1"
_TRUSTED_HOP = "172.18.0.9"
_CLIENT = "203.0.113.7"
_UNLISTED_PROXY = "198.51.100.9"
_HOPS_BEYOND_ANY_DEPLOYMENT = 10_000
_HOP_CEILING = 64


def _chain_of(trusted_hops: int) -> str:
    return ", ".join([_CLIENT, *[_TRUSTED_HOP] * trusted_hops])


def _trusted_hops_still_resolving_the_client() -> int:
    """The longest run of trusted hops right of the client that still names it,
    found by outcome: the library's bound is not restated."""
    trusted = TrustedProxies.parse(_PROXY_NETWORK)
    for trusted_hops in range(_HOPS_BEYOND_ANY_DEPLOYMENT):
        if client_behind_trusted_peer(_TRUSTED_PEER, [_chain_of(trusted_hops)], trusted) != _CLIENT:
            return trusted_hops - 1
    raise AssertionError("no hop bound: a chain of any length still resolves the client")


_TRUSTED_HOPS_AT_THE_BOUND = _trusted_hops_still_resolving_the_client()
_CLIENT_AT_THE_HOP_BOUND = _chain_of(_TRUSTED_HOPS_AT_THE_BOUND)
_CLIENT_BEYOND_THE_HOP_BOUND = _chain_of(_TRUSTED_HOPS_AT_THE_BOUND + 1)


@pytest.mark.parametrize(
    ("forwarded_for", "expected"),
    [
        pytest.param([], _TRUSTED_PEER, id="no header at all"),
        pytest.param([_CLIENT], _CLIENT, id="single hop"),
        pytest.param(
            [f"{_CLIENT}, {_TRUSTED_HOP}"],
            _CLIENT,
            id="rightmost untrusted hop",
        ),
        pytest.param(
            [f"{_CLIENT}, {_UNLISTED_PROXY}, {_TRUSTED_HOP}"],
            _UNLISTED_PROXY,
            id="an unlisted proxy becomes the client",
        ),
        pytest.param(
            [_CLIENT, _TRUSTED_HOP],
            _CLIENT,
            id="chain split across fields",
        ),
        pytest.param(
            ["10.9.9.9", _CLIENT],
            _CLIENT,
            id="a later field is not hidden by the first",
        ),
        pytest.param(
            [f"{_TRUSTED_HOP}, 172.18.0.8"],
            _TRUSTED_PEER,
            id="every hop trusted",
        ),
        pytest.param(["   "], _TRUSTED_PEER, id="whitespace only"),
        pytest.param([""], _TRUSTED_PEER, id="empty header"),
        pytest.param([f"{_CLIENT}, "], _TRUSTED_PEER, id="empty entry right of the client"),
        pytest.param([f", {_CLIENT}"], _CLIENT, id="empty entry left of the client"),
        pytest.param(["garbage"], _TRUSTED_PEER, id="not an address"),
        pytest.param(
            [f"garbage, {_CLIENT}, {_TRUSTED_HOP}"],
            _CLIENT,
            id="poisoned prefix left of a trusted hop",
        ),
        pytest.param(
            ["garbage", _CLIENT],
            _CLIENT,
            id="poisoned prefix in an earlier field",
        ),
        pytest.param([f"{_CLIENT}:443"], _TRUSTED_PEER, id="address with a port"),
        pytest.param(["fe80::1%eth0"], _TRUSTED_PEER, id="zone-scoped hop"),
        pytest.param([f"::ffff:{_CLIENT}"], _CLIENT, id="IPv4-mapped hop"),
        pytest.param(["2001:0DB8:0000::0001"], "2001:db8::1", id="uncompressed IPv6 hop"),
        pytest.param([_CLIENT_AT_THE_HOP_BOUND], _CLIENT, id="client at the hop bound"),
        pytest.param(
            [_CLIENT_BEYOND_THE_HOP_BOUND],
            _TRUSTED_PEER,
            id="client beyond the hop bound",
        ),
    ],
)
def test_client_ip_behind_a_trusted_proxy(
    forwarded_for: list[str],
    expected: str,
) -> None:
    """PROXY-02, PROXY-04, PROXY-05: the chain is read from the right.

    Our own proxies appended there.

    The first hop no trusted proxy vouches for is the client; entries further
    left are never read. When the readable part names nobody the request keys
    on the peer, because an empty or nonsense identity buys a
    rate-limit budget.
    """
    trusted = TrustedProxies.parse(_PROXY_NETWORK)
    assert client_behind_trusted_peer(_TRUSTED_PEER, forwarded_for, trusted) == expected


def test_a_poisoned_prefix_cannot_move_a_client_onto_the_gateway_identity() -> None:
    """PROXY-04: a client's own address is appended after whatever it sent.

    So junk it writes sits left of that entry and is never read: it keeps its
    own rate-limit key instead of escaping onto the peer's, which every other
    visitor behind the same gateway shares. Junk to the right of the client is
    a different story — there the chain says nothing believable, and the
    request keys on the peer.
    """
    trusted = TrustedProxies.parse(_PROXY_NETWORK)
    assert client_behind_trusted_peer(_TRUSTED_PEER, [f"garbage, {_CLIENT}"], trusted) == _CLIENT
    assert (
        client_behind_trusted_peer(_TRUSTED_PEER, [f"{_CLIENT}, garbage"], trusted) == _TRUSTED_PEER
    )


class _CountedEntry(str):
    """An entry that records every piece ever cut out of it."""

    pieces: list[str]

    def __new__(cls, value: str, pieces: list[str]) -> _CountedEntry:
        entry = super().__new__(cls, value)
        entry.pieces = pieces
        return entry

    def __str__(self) -> str:
        return self

    def strip(self, chars: str | None = None) -> _CountedEntry:
        return _CountedEntry(super().strip(chars), self.pieces)

    def split(self, sep: str | None = None, maxsplit: SupportsIndex = -1) -> list[str]:
        pieces = super().split(sep, maxsplit)
        self.pieces.extend(pieces)
        return pieces


class _CountedChain(str):
    """A header field that records every piece ever cut out of it, and every
    piece cut out of an entry taken from it.

    A chain is read from the right and only as far as the answer needs, so the
    pieces it hands out are what a huge header actually costs.
    """

    pieces: list[str]
    entry_pieces: list[str]

    def __new__(cls, value: str) -> _CountedChain:
        chain = super().__new__(cls, value)
        chain.pieces = []
        chain.entry_pieces = []
        return chain

    def split(self, sep: str | None = None, maxsplit: SupportsIndex = -1) -> list[str]:
        pieces = super().split(sep, maxsplit)
        self.pieces.extend(pieces)
        return pieces

    def __getitem__(self, key: SupportsIndex | slice) -> str:
        piece = super().__getitem__(key)
        self.pieces.append(piece)
        return _CountedEntry(piece, self.entry_pieces)


@pytest.mark.parametrize(
    ("chain", "expected"),
    [
        pytest.param(
            [*[_TRUSTED_HOP] * _HOPS_BEYOND_ANY_DEPLOYMENT, _CLIENT],
            _CLIENT,
            id="the client sits at the right end",
        ),
        pytest.param(
            [_TRUSTED_HOP] * _HOPS_BEYOND_ANY_DEPLOYMENT,
            _TRUSTED_PEER,
            id="every read hop is trusted",
        ),
    ],
)
def test_a_huge_chain_costs_only_the_entries_it_reads(
    chain: list[str],
    expected: str,
) -> None:
    """A client may send as many entries as the header size allows, and the
    hop bound must limit the work rather than only the parsing: the entries
    left of the answer are never cut out of the field at all."""
    header_field = _CountedChain(", ".join(chain))
    trusted = TrustedProxies.parse(_PROXY_NETWORK)
    assert client_behind_trusted_peer(_TRUSTED_PEER, [header_field], trusted) == expected
    assert len(header_field.pieces) <= _TRUSTED_HOPS_AT_THE_BOUND + 2


def test_an_entry_too_long_to_be_an_address_is_refused_without_being_cut_into_pieces() -> None:
    """No address is written in more than a few dozen characters, so longer
    text names nobody either way — but handing it to ipaddress would cut it
    into thousands of pieces along its dots, the very cost the bounded scan
    avoids."""
    header_field = _CountedChain("1." * _HOPS_BEYOND_ANY_DEPLOYMENT)
    trusted = TrustedProxies.parse(_PROXY_NETWORK)

    assert client_behind_trusted_peer(_TRUSTED_PEER, [header_field], trusted) == _TRUSTED_PEER
    assert header_field.entry_pieces == []


@pytest.mark.parametrize(
    ("forwarded_for", "reason"),
    [
        pytest.param(["garbage"], "not-an-address", id="an entry that is not an address"),
        pytest.param(
            [_CLIENT_BEYOND_THE_HOP_BOUND],
            "too-many-trusted-hops",
            id="more trusted hops than the bound",
        ),
        pytest.param(
            [_chain_of(_HOP_CEILING)],
            "too-many-trusted-hops",
            id="a chain of the ceiling in trusted hops",
        ),
    ],
)
def test_a_chain_that_names_nobody_is_logged(
    forwarded_for: list[str],
    reason: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """LOG-04: keying on the peer pools unrelated visitors into one budget, so a chain
    the proxy should have written correctly is a fault to see, not a default."""
    trusted = TrustedProxies.parse(_PROXY_NETWORK)
    with caplog.at_level(logging.WARNING, logger=WEBAUTH_LOGGER):
        assert client_behind_trusted_peer(_TRUSTED_PEER, forwarded_for, trusted) == _TRUSTED_PEER
    [record] = caplog.records
    assert (record.levelno, record.getMessage()) == (logging.WARNING, "forwarded_for.ignored")
    assert fields_of(record) == {"reason": reason}


def test_the_warning_for_a_nearest_entry_that_is_not_an_address_quotes_none_of_it(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Header contents are never logged, however recognisable."""
    trusted = TrustedProxies.parse(_PROXY_NETWORK)
    with caplog.at_level(logging.WARNING, logger=WEBAUTH_LOGGER):
        client_behind_trusted_peer(_TRUSTED_PEER, ["not-an-ip-SENTINEL"], trusted)
    assert caplog.records
    for record in caplog.records:
        logged = str(vars(record))
        assert "SENTINEL" not in logged
        assert "not-an-ip" not in logged


def test_client_ip_ignores_a_chain_when_no_proxy_is_configured() -> None:
    scope = a_connection_scope(client=("1.2.3.4", 55000), headers=_forwarded("5.6.7.8, 9.10.11.12"))
    assert recorded_by_the_writer(TrustedProxies(), scope).address == "1.2.3.4"


@pytest.mark.parametrize(
    ("peer", "expected"),
    [
        pytest.param("::ffff:203.0.113.50", "203.0.113.50", id="an IPv4-mapped peer is canonical"),
        pytest.param("testclient", "testclient", id="a peer that is not an address"),
    ],
)
def test_client_ip_of_an_untrusted_peer_is_its_canonical_host(peer: str, expected: str) -> None:
    """Same client, one identity — otherwise a form switch doubles the budget."""
    trusted = TrustedProxies.parse(_PROXY_NETWORK)
    scope = a_connection_scope(client=(peer, 55000), headers=_forwarded(_CLIENT))
    assert recorded_by_the_writer(trusted, scope).address == expected


def _client_ip_app(*, with_writer: bool = True) -> FastAPI:
    app = FastAPI()

    @app.get("/client-ip")
    def client_ip(request: Request) -> dict:
        return {"ip": proxies.client_address(request)}

    if with_writer:
        add_the_client_address_writer(app)
    return app


@pytest.mark.parametrize(
    ("peer", "expected"),
    [
        pytest.param(_TRUSTED_PEER, _CLIENT, id="trusted-peer-names-the-forwarded-client"),
        pytest.param("198.51.100.77", "198.51.100.77", id="untrusted-peer-ignores-a-forged-chain"),
    ],
)
def test_the_client_identity_the_writer_recorded(peer: str, expected: str) -> None:
    app = _client_ip_app()

    with TestClient(app, client=(peer, 55000)) as client:
        response = client.get("/client-ip", headers={"x-forwarded-for": _CLIENT})

    assert response.json() == {"ip": expected}


def test_the_client_identity_keeps_the_full_ipv6_address() -> None:
    """Only the rate-limit budget pools a network; the identity keeps the
    address the client actually used."""
    app = _client_ip_app()

    with TestClient(app, client=("2001:db8:1:2::1", 55000)) as client:
        response = client.get("/client-ip")

    assert response.json() == {"ip": "2001:db8:1:2::1"}


def test_an_application_without_the_writer_names_nobody() -> None:
    """Guessing here would hand a forged header the identity that buys a
    rate-limit budget, so a missing writer has to stop the request instead of
    falling back to the peer."""
    app = _client_ip_app(with_writer=False)

    with (
        TestClient(app, client=(_TRUSTED_PEER, 55000)) as client,
        pytest.raises(RuntimeError, match="web_auth_front"),
    ):
        client.get("/client-ip", headers={"x-forwarded-for": _CLIENT})


# -- Budget address ----------------------------------------------------------


@pytest.mark.parametrize(
    ("address", "budget"),
    [
        ("203.0.113.7", "203.0.113.7"),
        ("::ffff:203.0.113.7", "203.0.113.7"),
        ("2001:db8:1:2::1", "2001:db8:1:2::/64"),
        ("2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"),
        ("2001:db8:1:3::1", "2001:db8:1:3::/64"),
        ("2001:db8:1:ff::1", "2001:db8:1:ff::/64"),
        ("2001:0DB8:0001:0002:0000:0000:0000:0001", "2001:db8:1:2::/64"),
        ("testclient", "testclient"),
    ],
)
def test_the_budget_of_an_address_pools_its_ipv6_network(
    address: str,
    budget: str,
) -> None:
    """An address keys its budget by its own text, and an IPv6 address by its /64."""
    assert budget_address(address) == budget


def test_visitors_behind_an_unlisted_proxy_share_its_rate_limit_budget() -> None:
    """PROXY-06: two visitors that reach the app through one unlisted proxy share its budget."""
    trusted = TrustedProxies.parse(_PROXY_NETWORK)
    other_visitor = "203.0.113.8"

    chains = [
        f"{visitor}, {_UNLISTED_PROXY}, {_TRUSTED_HOP}" for visitor in (_CLIENT, other_visitor)
    ]

    budgets = {
        budget_address(client_behind_trusted_peer(_TRUSTED_PEER, [chain], trusted))
        for chain in chains
    }

    assert budgets == {_UNLISTED_PROXY}


# -- Forwarded protocol ------------------------------------------------------


def _scheme_app() -> FastAPI:
    app = FastAPI()

    @app.get("/is-https")
    def is_https(request: Request) -> dict:
        return {"https": proxies.request_is_https(request)}

    add_the_client_address_writer(app)
    return app


@pytest.mark.parametrize(
    ("base_url", "peer", "forwarded_proto", "https"),
    [
        pytest.param("https://testserver", "testclient", None, True, id="own-https-connection"),
        pytest.param(
            "http://testserver", _TRUSTED_PEER, "https", True, id="trusted-proxy-says-https"
        ),
        pytest.param(
            "http://testserver",
            _TRUSTED_PEER,
            "http, https",
            True,
            id="trusted-proxy-appended-https-last",
        ),
        pytest.param(
            "http://testserver",
            _TRUSTED_PEER,
            "https, http",
            False,
            id="client-prepended-https-before-trusted-http",
        ),
        pytest.param(
            "http://testserver", _TRUSTED_PEER, None, False, id="trusted-proxy-says-nothing"
        ),
        pytest.param("http://testserver", _CLIENT, "https", False, id="untrusted-peer-says-https"),
        pytest.param("http://testserver", _CLIENT, None, False, id="untrusted-plain-http"),
    ],
)
def test_https_counts_only_from_the_connection_or_a_trusted_proxy(
    base_url: str,
    peer: str,
    forwarded_proto: str | None,
    https: bool,
) -> None:
    """PROXY-01, PROXY-02: the scheme comes from the connection or a trusted proxy."""
    headers = {} if forwarded_proto is None else {"x-forwarded-proto": forwarded_proto}

    with TestClient(_scheme_app(), base_url=base_url, client=(peer, 55000)) as client:
        response = client.get("/is-https", headers=headers)

    assert response.json() == {"https": https}


def test_an_rfc_7239_forwarded_header_moves_neither_the_client_address_nor_the_scheme() -> None:
    """PROXY-03: a trusted proxy's Forwarded header alone changes nothing."""
    headers = {"forwarded": f"for={_CLIENT};proto=https"}
    app = _client_ip_app()

    with TestClient(app, base_url="http://testserver", client=(_TRUSTED_PEER, 55000)) as client:
        client_ip = client.get("/client-ip", headers=headers)
    with TestClient(
        _scheme_app(), base_url="http://testserver", client=(_TRUSTED_PEER, 55000)
    ) as client:
        is_https = client.get("/is-https", headers=headers)

    assert client_ip.json() == {"ip": _TRUSTED_PEER}
    assert is_https.json() == {"https": False}


# -- Unix-socket peer --------------------------------------------------------

_UNKNOWN = "unknown"
_UNIX_PEER_ON = TrustedProxies(unix_socket_peer=True)
_CONNECTION_KINDS = pytest.mark.parametrize("kind", ["http", "websocket"])


def _forwarded(chain: str | None) -> dict[str, str]:
    return {} if chain is None else {"x-forwarded-for": chain}


@_CONNECTION_KINDS
@pytest.mark.parametrize(
    ("chain", "client", "expected"),
    [
        pytest.param(_CLIENT, None, _CLIENT, id="the forwarded address names the client"),
        pytest.param(
            f"198.51.100.1, {_CLIENT}", None, _CLIENT, id="a forged entry left of the proxy's own"
        ),
        pytest.param(None, None, _UNKNOWN, id="no forwarded address reads as unknown"),
        pytest.param("garbage", None, _UNKNOWN, id="an unusable forwarded address reads unknown"),
        pytest.param(
            _CLIENT, ("127.0.0.1", 55000), _CLIENT, id="a client the server reports is not trusted"
        ),
        pytest.param(
            None, ("127.0.0.1", 55000), _UNKNOWN, id="a reported client is not the fallback"
        ),
    ],
)
def test_a_trusted_unix_socket_peer_names_the_forwarded_client(
    kind: Literal["http", "websocket"],
    chain: str | None,
    client: tuple[str, int] | None,
    expected: str,
) -> None:
    """PROXY-10: with `unix_socket_peer`, a unix-socket peer is trusted, client or not."""
    scope = a_connection_scope(kind=kind, client=client, headers=_forwarded(chain))

    assert recorded_by_the_writer(_UNIX_PEER_ON, scope).address == expected


@_CONNECTION_KINDS
@pytest.mark.parametrize(
    ("trusted_proxies", "server", "client", "expected"),
    [
        pytest.param(
            TrustedProxies(), (UNIX_SOCKET_PATH, None), None, _UNKNOWN, id="unix peer, flag off"
        ),
        pytest.param(
            TrustedProxies(),
            (UNIX_SOCKET_PATH, None),
            ("127.0.0.1", 55000),
            "127.0.0.1",
            id="unix peer with a client, flag off",
        ),
        pytest.param(
            _UNIX_PEER_ON, None, None, _UNKNOWN, id="server of None is no unix peer, flag on"
        ),
        pytest.param(
            _UNIX_PEER_ON,
            ("172.16.0.1", 8000),
            ("203.0.113.50", 55000),
            "203.0.113.50",
            id="TCP scope of an unlisted peer, flag on",
        ),
    ],
)
def test_a_peer_that_is_not_a_trusted_unix_socket_keeps_what_the_server_reports(
    kind: Literal["http", "websocket"],
    trusted_proxies: TrustedProxies,
    server: object,
    client: tuple[str, int] | None,
    expected: str,
) -> None:
    """PROXY-10: off, a unix-socket peer is never trusted, and neither is a scope that is no
    unix socket's: a forwarded address stays unread."""
    scope = a_connection_scope(kind=kind, server=server, client=client, headers=_forwarded(_CLIENT))

    assert recorded_by_the_writer(trusted_proxies, scope).address == expected


@_CONNECTION_KINDS
def test_a_tcp_scope_is_judged_by_the_networks_alone_with_the_flag_on(
    kind: Literal["http", "websocket"],
) -> None:
    """PROXY-10: a TCP scope (an integer port) trusts its listed peer, with the flag on or off."""
    scope = a_connection_scope(
        kind=kind,
        server=("172.16.0.1", 8000),
        client=(_TRUSTED_PEER, 55000),
        headers=_forwarded(_CLIENT),
    )
    listed = TrustedProxies.parse(_PROXY_NETWORK)
    listed_with_unix_peer = TrustedProxies(listed.networks, unix_socket_peer=True)

    assert (
        recorded_by_the_writer(listed, scope).address
        == recorded_by_the_writer(listed_with_unix_peer, scope).address
        == _CLIENT
    )


@_CONNECTION_KINDS
@pytest.mark.parametrize(
    ("trusted_proxies", "server", "forwarded_proto", "https"),
    [
        pytest.param(_UNIX_PEER_ON, (UNIX_SOCKET_PATH, None), "https", True, id="believed"),
        pytest.param(
            _UNIX_PEER_ON, (UNIX_SOCKET_PATH, None), "https, http", False, id="rightmost counts"
        ),
        pytest.param(TrustedProxies(), (UNIX_SOCKET_PATH, None), "https", False, id="flag off"),
        pytest.param(_UNIX_PEER_ON, None, "https", False, id="server of None"),
    ],
)
def test_a_trusted_unix_socket_peer_is_believed_about_the_scheme(
    kind: Literal["http", "websocket"],
    trusted_proxies: TrustedProxies,
    server: object,
    forwarded_proto: str,
    https: bool,
) -> None:
    """PROXY-10: `X-Forwarded-Proto` counts from a trusted unix-socket peer, as from a TCP one."""
    scope = a_connection_scope(
        kind=kind, server=server, headers={"x-forwarded-proto": forwarded_proto}
    )

    assert recorded_by_the_writer(trusted_proxies, scope).https is https


@pytest.mark.parametrize(
    ("trusted_proxies", "budgets"),
    [
        pytest.param(_UNIX_PEER_ON, 2, id="each forwarded address holds a budget"),
        pytest.param(TrustedProxies(), 1, id="flag off, everyone behind the socket shares one"),
    ],
)
def test_forwarded_addresses_behind_a_unix_socket_hold_budgets_of_their_own(
    trusted_proxies: TrustedProxies, budgets: int
) -> None:
    """PROXY-10: the rate-limit budget carries the forwarded address."""
    scopes = [
        a_connection_scope(headers=_forwarded(visitor)) for visitor in (_CLIENT, "203.0.113.8")
    ]

    held = {
        budget_address(recorded_by_the_writer(trusted_proxies, scope).address) for scope in scopes
    }

    assert len(held) == budgets


@pytest.mark.parametrize("flag", [1, "yes", None])
def test_a_flag_that_is_not_a_bool_is_refused_naming_it(flag: object) -> None:
    """PROXY-10, COMPOSE-27: a wrong type would pass silently, so construction refuses it."""
    with pytest.raises(WebAuthSettingError) as refusal:
        TrustedProxies(unix_socket_peer=flag)  # type: ignore[arg-type]

    assert refusal.value.field == "unix_socket_peer"


def test_the_flag_is_keyword_only() -> None:
    """PROXY-10: it is never the second positional argument next to the networks."""
    with pytest.raises(TypeError):
        TrustedProxies((), True)  # type: ignore[misc]  # noqa: FBT003
