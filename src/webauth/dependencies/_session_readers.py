"""Turning a signed session cookie into the account that made the request."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from enum import Enum
from typing import Final
from urllib.parse import urlencode

from fastapi import Depends, HTTPException, Request
from logline import set_sub
from starlette.requests import HTTPConnection
from starlette.responses import JSONResponse, Response

from webauth import ports
from webauth._bearer_admission import (
    AUTHENTICATION_REQUIRED_DETAIL,
    admitted_token_person,
    is_bearer_admitted,
    require_admin,
    unauthenticated_without_redirect,
)
from webauth._installed import InstalledWebAuth, installed_web_auth
from webauth._media_types import prefers_html
from webauth._origins import OriginVerdict, origin_verdict
from webauth._paths import requested_address, route_path_problem, same_app_path
from webauth._setting_error import require_rule_kept
from webauth.config import (
    SessionLifetime,
    WebAuthConfig,
    web_auth_config,
)
from webauth.cookies import MAX_SESSION_COOKIE_CHARS
from webauth.cookies._signed import cookie_values, verify_session_cookie
from webauth.languages import resolve_language
from webauth.ports import SessionRenewalStore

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


_INVALID_SESSION_DETAIL: Final = "Invalid session"
_SESSION_EXPIRED_DETAIL: Final = "Session expired"
_EXPIRY_TOLERANCE: Final = timedelta(seconds=60)


@dataclass(frozen=True)
class LoginRedirect:
    """Where a server-rendered host sends a browser holding no live session.

    ``redirect_query_param`` is the host's own name for the query key that
    carries the address the browser asked for, so the login page reads it
    back under a name the host already chose rather than one this library
    invents; it carries the raw path and query the browser asked for. A
    request whose ``Accept`` header does not rate ``text/html`` above
    ``application/json`` by q-value — an API call, a fetch — still gets 401:
    only a browser navigation is redirected.

    ``path`` must be a route path, an absolute path of this site with no query, fragment or dot
    segment, since the library appends the query that carries the asked-for address. A path
    that a browser reads as another host is refused too: browsers drop tab, CR and LF and read a
    backslash as a slash, so ``/\\x`` and ``/<tab>/x`` lead off the site exactly as ``//x`` does.
    A path written otherwise is refused by a ``WebAuthSettingError`` naming ``path``, never its
    value.
    """

    path: str
    redirect_query_param: str

    def __post_init__(self) -> None:
        require_rule_kept("path", route_path_problem(self.path))


def current_user(request: Request) -> ports.AuthenticatedUser:
    """The account behind the request, from the handle installed on the serving application.

    Opens and closes exactly one ``stores.sessions()`` entry of that handle and answers 401
    when no live session speaks for the request. The session renewal is durable when the
    entry's exit returns, before the endpoint runs: a failing exit means no endpoint runs, and
    an endpoint that fails afterwards keeps the renewal. Behind the session gate the gate's
    admission is returned when it was made for this request's own session cookie, and on a
    person path or at a resource the account behind the token. The account's ``id`` is also
    the ``sub`` of the request line.

    The function is a stable ``Depends`` key, so ``app.dependency_overrides[current_user]``
    replaces the identity behind it and behind ``admin_user``. A direct call, as a stream
    makes before it opens its own store, bypasses the overrides.
    """
    with installed_web_auth(request.app).sessions() as sessions:
        user = _gate_or_own_admission(request, sessions)
    if isinstance(user, ConnectionRefusal):
        raise _http_refusal(request, user, None)
    set_sub(request.scope, user.id)
    return user


def admin_user(
    request: Request,
    user: ports.AuthenticatedUser = Depends(current_user),
) -> ports.AuthenticatedUser:
    """The account itself when its role is ``AppRole.ADMIN``; else the 403.

    Opens no store: it checks the identity ``current_user`` gives, so an override of
    ``current_user`` decides both.
    """
    return require_admin(request, user)


def authenticate_websocket(
    connection: HTTPConnection,
) -> ports.AuthenticatedUser | ConnectionRefusal:
    """The account behind a WebSocket handshake, or why the handshake is refused.

    The Origin is decided first, so a refused Origin never touches the store: a
    browser sends the session cookie on a cross-site handshake, and only the
    Origin tells a foreign page from the application's own. Exactly one Origin
    naming a host the application serves is admitted; there is no ``Referer``
    fallback and ``Sec-Fetch-Site`` does not decide. While ``cookie_secure`` is on, only an
    https Origin is admitted. For local development over plain http list
    ``localhost`` and ``127.0.0.1`` in ``allowed_hosts_exact`` and turn
    ``cookie_secure`` off for that environment.
    A client that is not a browser must send an allowed Origin too. The Origin
    keeps a foreign page from using a visitor's cookie; it is no credential.
    Then the session is decided exactly as ``current_user`` decides it for an
    HTTP request, renewal included.

    Nothing here commits, and a failing store raises rather than refusing: an
    exception never accepts the socket. The host runs a synchronous store in a
    worker, not in the receive loop, and finishes its transaction before
    ``accept`` and before waiting for a message: a transactional store holds
    the session's row until the transaction ends, which would block a logout.
    It closes a refused handshake with code 1008 before ``accept``; a real
    server answers the handshake with HTTP 403, and the browser receives no
    close frame. After success, ``session_id_from_request`` names the session
    on the same handshake.

    A socket outlives its session: a logout, a host's own revocation and
    back-channel logout delete the stored session and cannot signal an open
    socket. The host calls this again, in a fresh transaction, before protected
    work and on its own schedule while a stream runs, and on a refusal closes
    the socket and stops the work. A successful re-check renews the session
    like a request, up to the absolute cap of ``SessionLifetime``, which bounds
    a socket's life.

    The session is read in exactly one ``stores.sessions()`` entry of the handle installed on the
    serving application, opened after the Origin check and closed before this function returns.

    A host may wrap this function in its own dependency: FastAPI resolves an
    ``HTTPConnection`` parameter on a WebSocket route as well as on an HTTP one.
    """
    opening = installed_web_auth(connection.app).sessions
    origin_refusal = _origin_refusal(connection)
    if origin_refusal is not None:
        return origin_refusal
    with opening() as opened:
        return _admitted_websocket(connection, opened)


def _admitted_websocket(
    connection: HTTPConnection,
    sessions: SessionRenewalStore,
) -> ports.AuthenticatedUser | ConnectionRefusal:
    resolved = _resolve_session(connection, sessions)
    if not isinstance(resolved, ConnectionRefusal):
        set_sub(connection.scope, resolved.id)
    return resolved


def _origin_refusal(connection: HTTPConnection) -> ConnectionRefusal | None:
    verdict = origin_verdict(connection.headers, web_auth_config(connection))
    if verdict is OriginVerdict.ABSENT:
        return ConnectionRefusal.MISSING_ORIGIN
    if verdict is OriginVerdict.FOREIGN:
        return ConnectionRefusal.FOREIGN_ORIGIN
    return None


def _unauthenticated(
    request: Request,
    detail: str,
    login_redirect: LoginRedirect | None,
) -> HTTPException:
    """The refusal for a missing or dead session: a 401, or a login redirect.

    A browser navigation is one whose ``Accept`` header rates ``text/html``
    above ``application/json``, by q-value negotiation; every other request —
    an API call, a fetch — keeps the 401 even when the host named a
    ``login_redirect``, because it cannot follow one. On a person path of the bearer
    gate the 401 carries the ``Bearer`` challenge.
    """
    if login_redirect is not None and prefers_html(request):
        query = urlencode({login_redirect.redirect_query_param: _asked_for_address(request)})
        return HTTPException(302, headers={"Location": f"{login_redirect.path}?{query}"})
    return unauthenticated_without_redirect(request, detail)


def _asked_for_address(request: Request) -> str:
    """The raw path and query the guarded request named, safe to echo back.

    An address that is not a path of this app collapses to ``/`` before it is
    ever carried in a redirect.
    """
    return same_app_path(request, requested_address(request)) or "/"


class ConnectionRefusal(Enum):
    """Why a connection is refused, as a stable value a host can log or branch on.

    The session members are the one taxonomy of why no live session was
    found; the HTTP dependencies answer them with their own responses, so a
    refusal reads the same on both channels. The origin members are decided
    by ``authenticate_websocket`` alone. ``admit_session`` returns only
    ``SESSION_ENDED_OR_EXPIRED``.

    The session gate answers a navigation with the 302 to ``SessionGate.login_redirect``
    when the host named one, and every other request with the 401 each session
    member names; ``current_user`` and ``admin_user`` answer the 401 alone.
    """

    NO_SESSION = "no-session"
    """The session cookie is missing, empty or too long; 401 ``Authentication required``."""
    INVALID_SESSION = "invalid-session"
    """The cookie is forged or present more than once; 401 ``Invalid session``.

    A sibling subdomain can set a second cookie of the same name, so a request
    carrying two is refused rather than resolved to either.
    """
    SESSION_ENDED_OR_EXPIRED = "session-ended-or-expired"
    """The store does not know the session, its stored expiry is outside the
    session lifetime, or ``touch`` answers ``False``; 401 ``Session expired``."""
    MISSING_ORIGIN = "missing-origin"
    """The handshake carries no ``Origin`` header."""
    FOREIGN_ORIGIN = "foreign-origin"
    """The ``Origin`` is empty, repeated, ``null``, unparsable or not an allowed host."""


def session_id_from_request(connection: HTTPConnection, config: WebAuthConfig) -> str | None:
    """The session identifier the connection's one signed session cookie names.

    ``None`` when the cookie is missing, longer than
    ``webauth.cookies.MAX_SESSION_COOKIE_CHARS`` even when correctly signed,
    forged, or present more than once: a sibling subdomain can set a second cookie of the same
    name, and choosing either would let it decide whose account the connection
    runs in. ``None`` too on a request the bearer gate admitted: the token decides
    there and the cookie names no session. A host that reads the session cookie itself
    calls this instead of ``request.cookies``.
    """
    if is_bearer_admitted(connection):
        return None
    reading = read_session_cookie(connection, config)
    return None if isinstance(reading, ConnectionRefusal) else reading


def read_session_cookie(
    connection: HTTPConnection,
    config: WebAuthConfig,
) -> str | ConnectionRefusal:
    values = cookie_values(connection, config.session_cookie_name)
    if len(values) > 1:
        return ConnectionRefusal.INVALID_SESSION
    if not values or not values[0] or len(values[0]) > MAX_SESSION_COOKIE_CHARS:
        return ConnectionRefusal.NO_SESSION
    session_id = verify_session_cookie(values[0], config.signing_key)
    return ConnectionRefusal.INVALID_SESSION if session_id is None else session_id


def _http_refusal(
    request: Request,
    refusal: ConnectionRefusal,
    login_redirect: LoginRedirect | None,
) -> HTTPException:
    detail = _HTTP_DETAIL_OF_SESSION_REFUSAL[refusal]
    return _unauthenticated(request, detail, login_redirect)


def refusal_response(
    request: Request,
    refusal: ConnectionRefusal,
    login_redirect: LoginRedirect | None,
) -> Response:
    """``_http_refusal`` as the response FastAPI's default handler builds from it.

    For a caller that runs outside the exception handlers: a middleware.
    """
    exc = _http_refusal(request, refusal, login_redirect)
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)


_HTTP_DETAIL_OF_SESSION_REFUSAL: Final = {
    ConnectionRefusal.NO_SESSION: AUTHENTICATION_REQUIRED_DETAIL,
    ConnectionRefusal.INVALID_SESSION: _INVALID_SESSION_DETAIL,
    ConnectionRefusal.SESSION_ENDED_OR_EXPIRED: _SESSION_EXPIRED_DETAIL,
}


def _as_instant(stored: datetime) -> datetime:
    """The stored datetime pinned to the fixed offset it names, naive read as UTC.

    A zone with a clock change would subtract two instants by wall time; a
    fixed offset subtracts by the instants themselves, and unlike
    ``astimezone`` it cannot overflow at the calendar's edge.
    """
    offset = stored.utcoffset()
    if offset is None:
        return stored.replace(tzinfo=UTC)
    return stored.replace(tzinfo=timezone(offset))


def whole_second_now(config: WebAuthConfig) -> datetime:
    return datetime.fromtimestamp(int(config.wall_clock()), UTC)


def renewed_expiry(
    lifetime: SessionLifetime,
    *,
    now: datetime,
    created_at: datetime,
) -> datetime:
    idle = timedelta(seconds=lifetime.idle_seconds)
    remaining_cap = timedelta(seconds=lifetime.absolute_max_age_seconds) - (now - created_at)
    return now + min(idle, remaining_cap)


def is_admitted(
    lifetime: SessionLifetime,
    record: ports.SessionRecord,
    now: datetime,
) -> bool:
    created_at = _as_instant(record.created_at)
    expires_at = _as_instant(record.expires_at)
    return (
        created_at <= now + _EXPIRY_TOLERANCE
        and now <= expires_at
        and expires_at - now <= timedelta(seconds=lifetime.idle_seconds) + _EXPIRY_TOLERANCE
        and expires_at - created_at <= timedelta(seconds=lifetime.absolute_max_age_seconds)
    )


def admit_session_with_language(
    session_id: str,
    *,
    sessions: SessionRenewalStore,
    config: WebAuthConfig,
) -> tuple[ports.AuthenticatedUser, str | None] | ConnectionRefusal:
    """Admit ``session_id`` and return the account with the session row's ``account_language``."""
    record = sessions.load(session_id)
    now = whole_second_now(config)
    if record is None or not is_admitted(config.session_lifetime, record, now):
        return ConnectionRefusal.SESSION_ENDED_OR_EXPIRED

    renewed = sessions.touch(
        session_id,
        expires_at=renewed_expiry(
            config.session_lifetime,
            now=now,
            created_at=_as_instant(record.created_at),
        ),
    )
    if type(renewed) is not bool:
        raise TypeError(
            f"SessionRenewalStore.touch must return a bool, not {type(renewed).__name__}",
        )
    if not renewed:
        return ConnectionRefusal.SESSION_ENDED_OR_EXPIRED

    return (
        ports.AuthenticatedUser(
            id=record.user.id,
            username=record.user.username,
            role=record.user.role,
            agent=None,
        ),
        record.account_language,
    )


def admit_session(
    session_id: str,
    *,
    sessions: SessionRenewalStore,
    config: WebAuthConfig,
) -> ports.AuthenticatedUser | ConnectionRefusal:
    """Decide whether a session id speaks for an account, and renew it if so.

    For a host that reads the id itself, without a request or a cookie. It
    checks no ``Origin``: a host that admits a socket with it instead of
    ``authenticate_websocket`` applies that function's Origin rule first.
    Returns the account, or ``ConnectionRefusal.SESSION_ENDED_OR_EXPIRED`` for
    an unknown id, a session outside its lifetime, or one the store no longer
    holds; a refused session is not renewed. Sets no cookie. A failing store,
    or a ``touch`` that answers anything but a ``bool``, raises. Nothing here
    commits: the host finishes its transaction right after the call. It takes no
    connection and sets no ``sub`` on the request line: a host calls logline's
    ``set_sub`` itself, or admits the socket through ``authenticate_websocket``.

    The clock is ``config.wall_clock`` read once, as whole seconds. A stored
    session is admitted only when ``created_at <= now + 60 s`` and
    ``now <= expires_at <= min(now + idle + 60 s, created_at + cap)``, with
    ``idle`` and ``cap`` from ``WebAuthConfig.session_lifetime``: the 60 seconds
    tolerate clock skew on the idle window and on ``created_at``, and none on the
    cap. An admitted session is renewed to ``min(now + idle, created_at + cap)``,
    so it never outlives its cap.
    """
    admitted = admit_session_with_language(session_id, sessions=sessions, config=config)
    return admitted if isinstance(admitted, ConnectionRefusal) else admitted[0]


def _account_language_of_session_id(
    session_id: str,
    *,
    sessions: SessionRenewalStore,
    config: WebAuthConfig,
) -> str | None:
    record = sessions.load(session_id)
    if record is None or not is_admitted(config.session_lifetime, record, whole_second_now(config)):
        return None
    return record.account_language


def account_language_of_session(
    connection: HTTPConnection,
    *,
    sessions: SessionRenewalStore,
    config: WebAuthConfig,
) -> str | None:
    """The account's language tag of the session the connection's cookie names, as the issuer
    gave it at that session's sign-in, uninterpreted.

    ``None`` when ``session_id_from_request`` answers ``None``, when the store holds no such
    row, when the row is outside its lifetime by the rule ``admit_session`` applies, and when
    the row holds none. It only calls ``load``: it never renews a session, refuses a request
    or sets a cookie, so a public page may call it without sliding a session's expiry. A
    failing store raises.
    """
    session_id = session_id_from_request(connection, config)
    if session_id is None:
        return None
    return _account_language_of_session_id(session_id, sessions=sessions, config=config)


def request_language(connection: HTTPConnection) -> str:
    """The app's offered language for this connection, from the installed ``WebAuth`` handle.

    Resolves the account's language tag, then the connection's ``Accept-Language`` header lines
    joined with commas, then ``languages.default``, through ``webauth.languages.resolve_language``.
    Behind the session gate on a gated or optional path, reads the account's language from the
    gate's recorded admission without opening ``stores.sessions`` again. On a public path, on an
    app without a session gate, or on a WebSocket handshake, opens ``stores.sessions`` only when
    the connection carries a validly signed session cookie (and never on a bearer-admitted
    request), reading with ``load`` alone so no session expiry slides. A failing store raises;
    ``RuntimeError`` is raised when no ``WebAuth`` is installed or ``WebAuthSettings.languages``
    was not given.

    Usable directly as ``Depends(request_language)``, as ``PageShell.load(..., language_of=...)``
    and as ``SignInPages(..., ui_language=...)``.
    """
    installed = installed_web_auth(connection.app)
    if installed.languages is None:
        raise RuntimeError(
            "This application calls request_language without configured languages: "
            "pass languages=AppLanguages(...) in WebAuthSettings.",
        )
    accept_language = ",".join(connection.headers.getlist("accept-language")) or None
    return resolve_language(
        installed.languages,
        account_tag=_request_account_language(connection, installed),
        accept_language=accept_language,
    )


def _request_account_language(
    connection: HTTPConnection,
    installed: InstalledWebAuth,
) -> str | None:
    if is_bearer_admitted(connection):
        return None
    decided = gate_admission(connection)
    if decided is not None and decided.admission is not None:
        return decided.account_language
    reading = read_session_cookie(connection, installed.config)
    if isinstance(reading, ConnectionRefusal):
        return None
    with installed.sessions() as sessions:
        return _account_language_of_session_id(reading, sessions=sessions, config=installed.config)


def _resolve_session(
    connection: HTTPConnection,
    sessions: SessionRenewalStore,
) -> ports.AuthenticatedUser | ConnectionRefusal:
    """The one decision whom a connection's session cookie speaks for.

    Cookie and signature are read here; ``admit_session`` decides the rest.
    HTTP and WebSocket both ask here and translate the refusal into their own
    answer.
    """
    config = web_auth_config(connection)
    session_id = read_session_cookie(connection, config)
    if isinstance(session_id, ConnectionRefusal):
        return session_id
    return admit_session(session_id, sessions=sessions, config=config)


_GATE_ADMISSION_SCOPE_KEY: Final = "webauth.session_gate"


@dataclass(frozen=True)
class GateAdmission:
    """What the session gate decided for one request, and what it was decided from.

    ``admission`` is the account on a gated or optional path with a live
    session, the refusal on an optional path without one, and ``None`` on a
    public path, where the gate asked no store. ``account_language`` is the
    admitted session row's ``account_language`` tag, or ``None``.
    """

    config: WebAuthConfig
    cookie_reading: str | ConnectionRefusal
    admission: ports.AuthenticatedUser | ConnectionRefusal | None
    account_language: str | None = None


def record_gate_admission(connection: HTTPConnection, record: GateAdmission) -> None:
    connection.scope[_GATE_ADMISSION_SCOPE_KEY] = record


def gate_admission(connection: HTTPConnection) -> GateAdmission | None:
    """The gate's decision, only when it was made for this very request.

    Same configuration instance and a session cookie that reads as the one
    admitted; anything else, a value other code wrote included, is no decision.
    """
    record = connection.scope.get(_GATE_ADMISSION_SCOPE_KEY)
    if type(record) is not GateAdmission:
        return None
    if record.config is not web_auth_config(connection):
        return None
    if record.cookie_reading != read_session_cookie(connection, record.config):
        return None
    return record


def _gate_or_own_admission(
    connection: HTTPConnection,
    sessions: SessionRenewalStore,
) -> ports.AuthenticatedUser | ConnectionRefusal:
    person = admitted_token_person(connection)
    if person is not None:
        return person
    decided = gate_admission(connection)
    if decided is None or decided.admission is None:
        return _resolve_session(connection, sessions)
    return decided.admission
