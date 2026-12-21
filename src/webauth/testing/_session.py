"""A session the gate admits, opened as sign-in opens one, for a host's tests."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal, TypedDict

from webauth.cookies import session_cookie
from webauth.sessions import new_session_id

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pydantic import SecretStr

    from webauth.config import WebAuthConfig
    from webauth.cookies import SessionCookie
    from webauth.ports import AccountTheme, SignInTransaction

__all__ = ["BrowserCookie", "SignedInSession", "session_cookies", "signed_in_session"]

_BROWSER_SAME_SITE: Final[Mapping[str, Literal["Strict", "Lax"]]] = {
    "strict": "Strict",
    "lax": "Lax",
}


class BrowserCookie(TypedDict):
    """A cookie as Playwright's ``add_cookies`` and CDP's ``Network.setCookie`` take it."""

    name: str
    value: str
    domain: str
    path: str
    secure: bool
    httpOnly: bool
    sameSite: Literal["Strict", "Lax"]
    expires: int


@dataclass(frozen=True)
class SignedInSession:
    """A session a test opened: its id, its account, its session cookie and the clock second
    it was issued at."""

    session_id: str
    account_id: str
    session_cookie: SessionCookie
    issued_at: int

    @property
    def cookies(self) -> Mapping[str, str]:
        """Each cookie's name to its value, as ``issue_session_cookies`` sets them."""
        return {self.session_cookie.name: self.session_cookie.value}

    @property
    def cookie_header(self) -> str:
        """The ``Cookie`` header value a browser sends back."""
        return "; ".join(f"{name}={value}" for name, value in self.cookies.items())

    def browser_cookies(self, host: str) -> list[BrowserCookie]:
        """The session cookie for ``host`` as a browser driver sets it, by domain and path.

        ``expires`` is the absolute epoch second the cookie lapses at: its issue second plus
        its ``Max-Age``.
        """
        cookie = self.session_cookie
        return [
            BrowserCookie(
                name=cookie.name,
                value=cookie.value,
                domain=host,
                path=cookie.path,
                secure=cookie.secure,
                httpOnly=cookie.http_only,
                sameSite=_BROWSER_SAME_SITE[cookie.same_site],
                expires=self.issued_at + cookie.max_age,
            )
        ]


def session_cookies(session_id: str, config: WebAuthConfig) -> Mapping[str, str]:
    """Each cookie's name to its value, as ``issue_session_cookies`` sets them for a session id."""
    cookie = session_cookie(session_id, config)
    return {cookie.name: cookie.value}


def signed_in_session(
    sign_in: SignInTransaction,
    config: WebAuthConfig,
    account_id: str,
    *,
    max_sessions: int | None = None,
    refresh_token: SecretStr | None = None,
    id_token: SecretStr | None = None,
    account_language: str | None = None,
    account_theme: AccountTheme | None = None,
) -> SignedInSession:
    """Open a session for the existing ``account_id`` inside one entry of ``sign_in``.

    The row is what the callback writes at the same ``config.wall_clock`` second: a fresh
    ``new_session_id()``, created now and expiring one idle period later. Under ``max_sessions``
    the account keeps at most that many sessions. Only the entry's session store and ``config``
    are used: accounts and audit stay untouched, and the host's transaction commits.
    """
    created_at, expires_at = config.session_lifetime.opened_at(config.wall_clock())
    session_id = new_session_id()
    with sign_in() as stores:
        if max_sessions is not None:
            stores.sessions.prune_overflow(account_id, max_sessions - 1)
        stores.sessions.create(
            account_id,
            session_id=session_id,
            now=created_at,
            expires_at=expires_at,
            refresh_token=refresh_token,
            id_token=id_token,
            account_language=account_language,
            account_theme=account_theme,
        )
    return SignedInSession(
        session_id,
        account_id,
        session_cookie(session_id, config),
        int(created_at.timestamp()),
    )
