"""A session the gate admits, opened as sign-in opens one, for a host's tests."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie
from typing import TYPE_CHECKING

from starlette.responses import Response

from webauth.cookies import issue_session_cookies
from webauth.sessions import new_session_id

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pydantic import SecretStr

    from webauth.config import WebAuthConfig
    from webauth.ports import SignInTransaction

__all__ = ["SignedInSession", "session_cookies", "signed_in_session"]


@dataclass(frozen=True)
class SignedInSession:
    """A session a test opened: its id, its account and the cookies a browser holds for it."""

    session_id: str
    account_id: str
    cookies: Mapping[str, str]

    @property
    def cookie_header(self) -> str:
        """The ``Cookie`` header value a browser sends back."""
        return "; ".join(f"{name}={value}" for name, value in self.cookies.items())


def session_cookies(session_id: str, config: WebAuthConfig) -> Mapping[str, str]:
    """Each cookie's name to its value, as ``issue_session_cookies`` sets them for a session id."""
    response = Response()
    issue_session_cookies(response, session_id, config)
    jar: SimpleCookie = SimpleCookie()
    for header in response.headers.getlist("set-cookie"):
        jar.load(header)
    return {name: morsel.value for name, morsel in jar.items()}


def signed_in_session(
    sign_in: SignInTransaction,
    config: WebAuthConfig,
    account_id: str,
    *,
    max_sessions: int | None = None,
    refresh_token: SecretStr | None = None,
    id_token: SecretStr | None = None,
    account_language: str | None = None,
) -> SignedInSession:
    """Open a session for the existing ``account_id`` inside one entry of ``sign_in``.

    The row is what the callback writes at the same ``config.wall_clock`` second: a fresh
    ``new_session_id()``, created now and expiring one idle period later. Under ``max_sessions``
    the account keeps at most that many sessions. Only the entry's session store and ``config``
    are used: accounts and audit stay untouched, and the host's transaction commits.
    """
    now = datetime.fromtimestamp(int(config.wall_clock()), UTC)
    session_id = new_session_id()
    with sign_in() as stores:
        if max_sessions is not None:
            stores.sessions.prune_overflow(account_id, max_sessions - 1)
        stores.sessions.create(
            account_id,
            session_id=session_id,
            now=now,
            expires_at=now + timedelta(seconds=config.session_lifetime.idle_seconds),
            refresh_token=refresh_token,
            id_token=id_token,
            account_language=account_language,
        )
    return SignedInSession(session_id, account_id, session_cookies(session_id, config))
