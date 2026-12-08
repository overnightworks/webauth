"""What the private writer leaves of a unix-socket scope: its peer and its server."""

from __future__ import annotations

from typing import Literal

import pytest

from tests.support.unix_socket_peer_arrangement import (
    UNIX_SOCKET_PATH,
    a_connection_scope,
    recorded_by_the_writer,
)
from webauth.proxies import TrustedProxies


@pytest.mark.parametrize("kind", ["http", "websocket"])
def test_the_writer_rewrites_neither_the_peer_nor_the_server_of_a_unix_socket_scope(
    kind: Literal["http", "websocket"],
) -> None:
    """PROXY-12: the forwarded address is recorded beside the scope, not written into it."""
    scope = a_connection_scope(kind=kind, headers={"x-forwarded-for": "203.0.113.7"})

    recorded_by_the_writer(TrustedProxies(unix_socket_peer=True), scope)

    assert (scope["client"], scope["server"]) == (None, (UNIX_SOCKET_PATH, None))
