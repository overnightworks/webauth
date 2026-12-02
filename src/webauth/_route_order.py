"""Where the routes the library registers stand among the host's: ahead of every one."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from fastapi import FastAPI

__all__ = []


def answer_ahead_of_the_routes_of_the_host(app: FastAPI, routes_of_the_host: int) -> None:
    """Move the routes added after the host's first ``routes_of_the_host`` to the front.

    The router answers with the first route that matches, so a host's catch-all registered
    before the install would otherwise take the sign-in start, the callback, the resource
    metadata and the people routes.
    """
    routes = app.router.routes
    own = routes[routes_of_the_host:]
    del routes[routes_of_the_host:]
    routes[:0] = own
