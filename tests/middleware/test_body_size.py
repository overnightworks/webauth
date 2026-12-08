"""A body over the limit never earns a second response start."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from tests.support.asgi_arrangement import (
    drive,
)
from webauth.middleware._body_size import BodySizeLimitMiddleware
from webauth.policies import (
    BodySizePolicy,
)

if TYPE_CHECKING:
    from starlette.types import Receive, Scope, Send

pytestmark = pytest.mark.anyio

LIMIT = 100


@pytest.mark.parametrize("scope_type", ["websocket", "lifespan"])
async def test_a_scope_that_is_not_http_reaches_the_app_untouched(scope_type: str) -> None:
    received_scopes: list[Scope] = []

    async def recording_app(scope: Scope, receive: Receive, send: Send) -> None:
        received_scopes.append(scope)

    scope: Scope = {"type": scope_type}
    middleware = BodySizeLimitMiddleware(recording_app, BodySizePolicy(default_max_bytes=LIMIT))

    _, raised = await drive(middleware, scope)

    assert raised is None
    assert received_scopes == [{"type": scope_type}]
