"""The cookies webauth sets: the session and a pending login.

A pending login is the OpenID Connect login a browser began and has not yet
brought back. It travels in a cookie of its own, named after its state, so
two tabs can each have one; the value is versioned, bounded field by field and
signed with HMAC-SHA256 under the session signing key with a prefix no other
cookie uses, the signature compared in constant time, and at most 896
characters. Its name is ``__Host-oidc_pending_`` followed by the
first 16 hex characters of the SHA-256 of the login's state; with
``cookie_secure=False`` it is the plain ``oidc_pending_`` form and the cookie is
not ``Secure``, which is for plain http on a loopback host, where a sibling
host or a network observer can set or read it. It is ``HttpOnly``, ``Path=/``,
``Max-Age=600`` and always ``SameSite=Lax``, whatever ``cookie_samesite`` says,
because the callback is a top-level navigation from the issuer's site, which a
``Strict`` cookie would not accompany. A browser holds at most five: a start
beyond them clears the oldest by ``issued_at``, a cookie that does not verify
or whose name appears twice counting as oldest, so repeated starts never crowd
out the session cookie. Only names of exactly that shape count; any
other cookie whose name merely starts with the prefix is neither counted nor
cleared.
"""

from __future__ import annotations

from webauth.cookies._signed import (
    DEFAULT_SESSION_COOKIE_NAME,
    MAX_SESSION_COOKIE_CHARS,
    CookieSameSite,
    PendingLogin,
    SessionCookie,
    issue_session_cookies,
    session_cookie,
    sign_session_id,
)

__all__ = [
    "DEFAULT_SESSION_COOKIE_NAME",
    "MAX_SESSION_COOKIE_CHARS",
    "CookieSameSite",
    "PendingLogin",
    "SessionCookie",
    "issue_session_cookies",
    "session_cookie",
    "sign_session_id",
]
