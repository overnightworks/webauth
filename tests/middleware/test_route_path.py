"""Which path a policy rule is matched against: the one the application's router routes."""

from __future__ import annotations

import pytest
from fastapi import FastAPI

from tests.support.asgi_arrangement import (
    an_http_scope,
)
from webauth.middleware._route_path import route_path


@pytest.mark.parametrize(
    ("root_path", "asked_for", "routed"),
    [
        pytest.param("", "/api/x", "/api/x", id="an-empty-root-keeps-the-path"),
        pytest.param("/app", "/app/api/x", "/api/x", id="the-root-is-stripped"),
        pytest.param("/app", "/api/x", "/api/x", id="a-path-outside-the-root-stays-whole"),
        pytest.param("/app", "/application/x", "/application/x", id="a-segment-boundary-is-kept"),
        pytest.param("/app", "/app", "", id="a-path-equal-to-the-root-is-empty"),
        pytest.param("/app", "/app/", "/", id="the-root-with-a-slash-is-the-slash"),
        pytest.param("/app/", "/app/x", "/app/x", id="a-trailing-slash-root-is-not-trimmed"),
        pytest.param("/app/", "/app/", "", id="a-trailing-slash-root-equal-to-the-path-is-empty"),
        pytest.param("/a%20b", "/a b/x", "/a b/x", id="a-percent-encoded-root-is-not-decoded"),
        pytest.param("/a%20b", "/a%20b/x", "/x", id="a-percent-encoded-root-matches-literally"),
    ],
)
def test_the_router_path_strips_the_root_path_as_starlettes_router_does(
    root_path: str,
    asked_for: str,
    routed: str,
) -> None:
    scope = an_http_scope(FastAPI(), asked_for, root_path=root_path)

    assert route_path(scope) == routed
