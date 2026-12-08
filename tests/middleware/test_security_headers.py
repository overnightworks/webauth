"""The security headers reach every response, including an unhandled exception's 500."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.support.asgi_arrangement import (
    no_receive,
)
from tests.support.client_address_arrangement import add_the_client_address_writer
from tests.support.security_headers_arrangement import (
    assert_carries_policy_headers,
)
from webauth.middleware._security_headers import SecurityHeadersMiddleware
from webauth.policies import (
    SecurityHeadersPolicy,
    default_content_security_policy,
)

if TYPE_CHECKING:
    from starlette.types import Message, Receive, Scope, Send

POLICY = SecurityHeadersPolicy(default_content_security_policy([]))
SERVER_ERROR_BODY = "Internal Server Error"


def an_app_without_a_configuration() -> FastAPI:
    app = FastAPI()
    app.add_middleware(SecurityHeadersMiddleware, policy=POLICY)
    add_the_client_address_writer(app)
    return app


def test_a_missing_configuration_answers_a_500_without_hsts_before_the_route_runs() -> None:
    route_ran: list[bool] = []
    app = an_app_without_a_configuration()

    @app.get("/side-effect")
    def side_effect() -> None:
        route_ran.append(True)

    response = TestClient(app, raise_server_exceptions=False).get("/side-effect")

    assert (response.status_code, response.text) == (500, SERVER_ERROR_BODY)
    assert_carries_policy_headers(response.headers, POLICY, hsts=False)
    assert route_ran == []
    client = TestClient(app)

    with pytest.raises(RuntimeError, match="WebAuth"):
        client.get("/side-effect")


@pytest.mark.anyio
async def test_a_websocket_passes_through_without_a_response() -> None:
    ran: list[str] = []

    async def websocket_app(scope: Scope, _receive: Receive, _send: Send) -> None:
        ran.append(scope["path"])

    async def no_send(_message: Message) -> None:
        raise AssertionError("the middleware sent on a websocket")

    scope: Scope = {"type": "websocket", "path": "/ws", "headers": []}
    middleware = SecurityHeadersMiddleware(websocket_app, POLICY)

    await middleware(scope, no_receive, no_send)

    assert ran == ["/ws"]
