"""The scopes and drives that turn the unix-socket peer on, which httpx's transport cannot build."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from starlette.requests import HTTPConnection

from tests.support.asgi_arrangement import (
    an_http_scope,
    as_a_websocket_scope,
    drive,
)
from webauth.middleware._client_address import ClientAddressMiddleware
from webauth.proxies import TrustedProxies, client_address, request_is_https

if TYPE_CHECKING:
    from collections.abc import Mapping

    from starlette.types import Receive, Scope, Send

UNIX_SOCKET_PATH = "/run/app/app.sock"


@dataclass(frozen=True)
class Recorded:
    address: str
    https: bool


def a_connection_scope(
    *,
    kind: Literal["http", "websocket"] = "http",
    server: object = (UNIX_SOCKET_PATH, None),
    client: tuple[str, int] | None = None,
    headers: Mapping[str, str] | None = None,
) -> Scope:
    """The scope a server hands the app: by default a unix socket's, which has no client.

    Built from the raw-scope builder, as httpx's transport cannot build a unix scope.
    """
    scope = an_http_scope(
        headers=[(name.encode(), value.encode()) for name, value in (headers or {}).items()],
        scheme="http",
        client=client,
        server=server,
    )
    return scope if kind == "http" else as_a_websocket_scope(scope)


def recorded_by_the_writer(trusted_proxies: TrustedProxies, scope: Scope) -> Recorded:
    """What the client-address writer records for `scope`, read by the app inside it."""
    seen: list[Recorded] = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        connection = HTTPConnection(scope)
        seen.append(Recorded(client_address(connection), request_is_https(connection)))

    writer = ClientAddressMiddleware(app, trusted_proxies=trusted_proxies)
    _, raised = asyncio.run(drive(writer, scope))
    assert raised is None
    [recorded] = seen
    return recorded
