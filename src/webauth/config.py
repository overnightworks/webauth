"""The deployment facts the auth machinery reads, supplied by the host application.

The library decides nothing about its own deployment: the application builds
one `WebAuthConfig` at startup and installs it on the ASGI application, and
every reader below takes it from the request. Nothing here reaches for an
environment variable, a settings singleton, or the application's own context.
"""

from __future__ import annotations

import time
from collections.abc import Collection
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, get_args

from pydantic import SecretStr
from starlette.requests import HTTPConnection

from webauth._installed import installed_web_auth
from webauth._origins import allowed_host_rule
from webauth._session_admission import renewed_expiry, whole_second_at
from webauth._setting_error import WebAuthSettingError, require_rule_kept
from webauth._validation import (
    collection_not_one_string_rule,
    positive_whole_number_rule,
)
from webauth.cookies import CookieSameSite
from webauth.cookies._signed import (
    DEFAULT_COOKIE_SAMESITE,
    PLAIN_SESSION_COOKIE_NAME,
    cookie_name,
)

if TYPE_CHECKING:
    from datetime import datetime

    from starlette.applications import Starlette

    from webauth.ports import (
        RateLimitBackend,
        WallClock,
    )

__all__ = [
    "SessionLifetime",
    "WebAuthConfig",
    "WebAuthSettingError",
    "installed_web_auth_config",
    "web_auth_config",
]

_MIN_SESSION_SECRET_CHARS: Final = 32

_MAX_SESSION_LIFETIME_SECONDS: Final = 400 * 24 * 60 * 60
"""Browsers cap a cookie's lifetime at 400 days, so no session may be configured longer."""


@dataclass(frozen=True)
class SessionLifetime:
    """How long a session stands: idle between requests, and at most from creation."""

    idle_seconds: int
    absolute_max_age_seconds: int

    def __post_init__(self) -> None:
        require_rule_kept(
            "idle_seconds", positive_whole_number_rule(self.idle_seconds, unit="seconds")
        )
        require_rule_kept(
            "absolute_max_age_seconds",
            positive_whole_number_rule(self.absolute_max_age_seconds, unit="seconds"),
        )
        if self.absolute_max_age_seconds > _MAX_SESSION_LIFETIME_SECONDS:
            raise WebAuthSettingError(
                "absolute_max_age_seconds",
                f"must not exceed {_MAX_SESSION_LIFETIME_SECONDS} seconds (400 days)",
            )
        if self.idle_seconds > self.absolute_max_age_seconds:
            raise WebAuthSettingError(
                "idle_seconds", "must not exceed", peer="absolute_max_age_seconds"
            )

    def opened_at(self, reading: float) -> tuple[datetime, datetime]:
        """``(created_at, expires_at)`` of a session opened at the clock ``reading``.

        ``created_at`` is the reading in whole seconds as the session gate reads it;
        ``expires_at`` is its first expiry, one idle period on, within the absolute lifetime.
        """
        created_at = whole_second_at(reading)
        return created_at, renewed_expiry(self, now=created_at, created_at=created_at)


@dataclass(frozen=True, kw_only=True)
class WebAuthConfig:
    """Every deployment fact the library reads, built by keyword and installed once.

    ``session_secret`` signs every session cookie and must be a ``SecretStr`` of at least 32
    characters. ``cookie_samesite`` is ``"strict"`` (the default) or ``"lax"``;
    ``None`` is refused, because a cross-site cookie is not what this library
    issues. With ``"strict"``, the page the login's callback redirects to
    carries the session cookie only when the app and the issuer share a site
    (a registrable domain); across sites that first page renders signed out.
    ``wall_clock`` is the one reading of now behind every HTTP and WebSocket
    session decision, so a test fixes it.

    ``cookie_secure`` alone decides whether the session cookie carries
    ``Secure``, when it is set and when it is cleared, and whether
    the security-headers middleware sends HSTS. The request's scheme does not
    decide it, so a deployment behind a TLS proxy the host's
    ``TrustedProxies`` does not list still gets both. A browser does not send a ``Secure``
    cookie back over plain http, so a host's own session login over plain http
    works only with ``cookie_secure=False``, which drops ``Secure`` and HSTS
    together. Only ``False`` relaxes it: any other value is stored as ``True``.

    ``session_cookie_name`` follows ``cookie_secure``: ``__Host-session_id``, or
    ``session_id`` without it. A ``__Host-`` cookie carries ``Secure`` and
    ``Path=/`` and no ``Domain``, so only this exact host can set it and a
    sibling subdomain cannot plant one with ``Domain=parent``.

    ``allowed_hosts_exact`` lists hostnames, not origins, in lower case, as an ``Origin`` writes
    them; an entry no ``Origin`` can match, such as an empty one, ``*``, an origin, a path or
    userinfo, is refused. The CSRF origin check compares them with the hostname of ``Origin``.
    An entry without a port matches that hostname on every port; ``host:port`` matches only
    that port.
    A browser never writes the default port in ``Origin``, so an entry such as
    ``notes.test:443`` matches no browser's https origin; list ``notes.test``.
    With ``cookie_secure`` on, an ``Origin`` is admitted only over https: an
    ``http://`` origin is refused, in the CSRF origin check and in the WebSocket
    handshake alike. With it off, a plain-http deployment such as local
    development, the scheme is not compared. ``Sec-Fetch-Site: same-origin``
    still passes the CSRF origin check before the list is asked. Cookies do not
    isolate ports, so a service on another port of an allowed hostname, served
    over https, receives the session cookie anyway. A deployment must therefore
    never hand another party another port of an allowed hostname.
    """

    session_secret: SecretStr
    rate_limits: RateLimitBackend
    allowed_hosts_exact: Collection[str]
    session_lifetime: SessionLifetime
    cookie_samesite: CookieSameSite = DEFAULT_COOKIE_SAMESITE
    cookie_secure: bool = True
    wall_clock: WallClock = time.time

    def __post_init__(self) -> None:
        if len(self.session_secret.get_secret_value()) < _MIN_SESSION_SECRET_CHARS:
            raise WebAuthSettingError(
                "session_secret",
                "must be a SecretStr of at least "
                f"{_MIN_SESSION_SECRET_CHARS} characters: it signs every session cookie",
            )
        if self.cookie_samesite not in get_args(CookieSameSite):
            raise WebAuthSettingError(
                "cookie_samesite",
                "must be 'strict' or 'lax'; a cross-site cookie is not what this library issues",
            )
        object.__setattr__(self, "cookie_secure", self.cookie_secure is not False)
        require_rule_kept(
            "allowed_hosts_exact",
            collection_not_one_string_rule(
                self.allowed_hosts_exact, noun="host", example='{"notes.example"}'
            ),
        )
        object.__setattr__(self, "allowed_hosts_exact", frozenset(self.allowed_hosts_exact))
        if not self.allowed_hosts_exact:
            raise WebAuthSettingError(
                "allowed_hosts_exact",
                "must list at least one host this application serves, or no Origin is admitted; "
                'for local development, {"localhost", "127.0.0.1"}',
            )
        for entry in self.allowed_hosts_exact:
            require_rule_kept("allowed_hosts_exact", allowed_host_rule(entry))

    @property
    def session_cookie_name(self) -> str:
        """The session cookie's name, which follows ``cookie_secure``."""
        return cookie_name(PLAIN_SESSION_COOKIE_NAME, secure=self.cookie_secure)

    @property
    def signing_key(self) -> bytes:
        """The secret in the form the cookie signatures take."""
        return self.session_secret.get_secret_value().encode()


def installed_web_auth_config(app: Starlette) -> WebAuthConfig:
    """The configuration ``app`` was started with.

    An application that serves a request without having installed one raises
    ``RuntimeError``.
    """
    return installed_web_auth(app).config


def web_auth_config(connection: HTTPConnection) -> WebAuthConfig:
    """The configuration installed on the application serving ``connection``."""
    return installed_web_auth_config(connection.app)
