"""Turning a signed session cookie into the account that made the request.

Every protected route asks for these dependencies; they read the ``stores.sessions`` that
``WebAuth.install`` put on the application. Nothing here commits: the session renewal is
durable when the entry of ``stores.sessions`` exits.
Behind the gate, on a gated or optional path, `current_user` returns the
gate's admission when it was made for the request's own session cookie, and
on a public path it admits by itself; the gate committed its renewal through
the host's `SessionTransaction` before the route ran, and a route that fails
afterwards does not undo it.

On a request the bearer gate admitted, `current_user` returns the account behind the
token of a person path, or of a resource's entry point or marked route for its own method,
and raises on a machine path, where a route asks for `bearer_caller` instead.
"""

from __future__ import annotations

from webauth.dependencies._session_readers import (
    ConnectionRefusal,
    LoginRedirect,
    account_language_of_session,
    admin_user,
    admit_session,
    authenticate_websocket,
    current_user,
    request_language,
    session_id_from_request,
)

__all__ = [
    "LoginRedirect",
    "ConnectionRefusal",
    "account_language_of_session",
    "admin_user",
    "admit_session",
    "authenticate_websocket",
    "current_user",
    "request_language",
    "session_id_from_request",
]
