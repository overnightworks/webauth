"""Shared arrangement for the webauth suites."""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from threading import get_ident
from typing import TYPE_CHECKING, Any

from fastapi import Depends, FastAPI, Request, WebSocket
from fastapi.testclient import TestClient
from httpx import Headers as HttpxHeaders
from httpx import Response as HttpxResponse
from pydantic import SecretStr
from starlette.concurrency import run_in_threadpool
from starlette.requests import HTTPConnection
from starlette.websockets import WebSocketDisconnect

from tests.support.account_arrangement import FakeUser
from tests.support.gated_stack_arrangement import install_the_gated_stack
from tests.support.session_store_arrangement import (
    FakeSessionRecord,
    SessionRecordsInMemory,
    SessionsRecordingTheirTransaction,
)
from tests.support.web_auth_config_arrangement import (
    ALLOWED_ORIGIN,
    HTTPS_TEST_SERVER,
    SESSION_COOKIE_NAME,
    SESSION_ID,
    a_web_auth_config,
)
from webauth.config import (
    WebAuthConfig,
    web_auth_config,
)
from webauth.cookies import sign_session_id
from webauth.dependencies import (
    ConnectionRefusal,
    LoginRedirect,
    admin_user,
    authenticate_websocket,
    current_user,
    session_id_from_request,
)
from webauth.middleware import (
    SessionGate,
    admitted_user,
)
from webauth.policies import (
    PathRules,
    PublicRule,
    RateLimitBudget,
    RateLimitPolicy,
)
from webauth.ports import (
    AccountEvent,
    AuthenticatedUser,
    RateLimitBackend,
)
from webauth.rate_limit import SingleProcessRateLimitBackend

CLIENT_ADDRESS = "testclient"
ADMIN_ROLE = "admin"
FIXED_INSTANT = datetime(2030, 1, 1, 12, tzinfo=UTC)
FIXED_WALL_CLOCK = FIXED_INSTANT.timestamp


if TYPE_CHECKING:
    from starlette.testclient import WebSocketTestSession

    from webauth.ports import SessionTransaction
    from webauth.web_auth import WebAuth


def a_web_auth_config_that_counts(**overrides: Any) -> WebAuthConfig:
    """A complete configuration over the single-process backend, so a budget a test spends is
    counted and refuses."""
    return a_web_auth_config(**{"rate_limits": SingleProcessRateLimitBackend(), **overrides})


API_PATH = "/api/thing"
RATE_LIMITED_PATH = API_PATH
BULK_PATH = "/bulk/thing"
DEFAULT_BUDGET_NAME = "api"
BULK_BUDGET_NAME = "bulk"
DEFAULT_RATE_WINDOW_SECONDS = 60


def a_policy_rate_limited_client(
    rate_limits: RateLimitBackend,
    policy: RateLimitPolicy,
    *,
    paths: tuple[str, ...] = (API_PATH,),
    **config_overrides: Any,
) -> TestClient:
    """A client whose requests spend from ``policy`` over ``rate_limits``.

    Every path in ``paths`` answers 200 when the limiter lets it through; a
    keyword replaces the configuration field it names.
    """
    app = FastAPI()
    for path in paths:
        app.add_api_route(path, lambda: {"status": "ok"}, methods=["GET"])
    install_the_gated_stack(
        app,
        config=a_web_auth_config(rate_limits=rate_limits, **config_overrides),
        sessions=SessionRecordsInMemory().in_transaction,
        rate_limit=policy,
    )
    return TestClient(app, base_url=HTTPS_TEST_SERVER)


def a_rate_limited_client(
    rate_limits: RateLimitBackend,
    *,
    max_requests: int,
    window_seconds: int = DEFAULT_RATE_WINDOW_SECONDS,
    **config_overrides: Any,
) -> TestClient:
    """A client whose every request spends the one default budget of ``rate_limits``."""
    policy = RateLimitPolicy(
        default=RateLimitBudget(DEFAULT_BUDGET_NAME, max_requests, window_seconds),
    )
    return a_policy_rate_limited_client(rate_limits, policy, **config_overrides)


@dataclass
class RecordingAuditSink:
    account_events: list[AccountEvent] = field(default_factory=list)

    def account_event(self, event: AccountEvent) -> None:
        self.account_events.append(event)


WEBSOCKET_PATH = "/ws"
WEBSOCKET_ADMITTED_PATH = "/ws-admitted"
ADMITTED_READER_PATH = "/health"
OPEN_PATHS = (ADMITTED_READER_PATH, "/login", "/hooks/x", "/static/x.css", "/optional")
ALL_DEPENDENCIES_PATH = "/all"
LOGIN_REDIRECT = LoginRedirect(path="/login", redirect_query_param="next")
WEBSOCKET_DEPENDENCY_PATH = "/ws-dependency"
POLICY_VIOLATION_CLOSE_CODE = 1008


@dataclass
class AuthApp:
    """A minimal application serving the routes the dependencies protect."""

    client: TestClient
    sessions: SessionRecordsInMemory
    websocket_outcomes: list[AuthenticatedUser | ConnectionRefusal]
    signing_key: bytes
    app: FastAPI
    config: WebAuthConfig
    route_runs: list[str]
    route_threads: list[int]
    web_auth: WebAuth
    resource_persons: list[AuthenticatedUser] = field(default_factory=list)

    def get(
        self, path: str, *, cookie: str | None = None, accept: str | None = None
    ) -> HttpxResponse:
        headers = {} if cookie is None else {"cookie": f"{SESSION_COOKIE_NAME}={cookie}"}
        if accept is not None:
            headers["accept"] = accept
        return self.client.get(path, headers=headers, follow_redirects=False)

    def connect(
        self,
        path: str = WEBSOCKET_PATH,
        *,
        cookie: str | None = None,
        origin: str | None = ALLOWED_ORIGIN,
        headers: Sequence[tuple[str, str]] = (),
    ) -> WebSocketTestSession:
        """A WebSocket handshake; ``cookie`` and ``origin`` are left out when ``None``."""
        sent = list(headers)
        if cookie is not None:
            sent.append(("cookie", f"{self.config.session_cookie_name}={cookie}"))
        if origin is not None:
            sent.append(("origin", origin))
        return self.client.websocket_connect(path, headers=HttpxHeaders(sent))

    def signed_cookie(self, session_id: str = SESSION_ID) -> str:
        return sign_session_id(session_id, self.signing_key)


def seeded_session(
    sessions: SessionRecordsInMemory,
    hold: AbstractContextManager[None],
    user_id: str,
    now: datetime,
    expires_at: datetime,
    refresh_token: SecretStr | None = None,
    session_id: str | None = None,
) -> FakeSessionRecord:
    """A stored session of ``user_id``, created the way a host does: under its write lock,
    under ``session_id`` or a fresh one."""
    with hold:
        return sessions.create(
            user_id,
            session_id=session_id or f"session-{uuid.uuid4().hex}",
            now=now,
            expires_at=expires_at,
            refresh_token=refresh_token,
            id_token=None,
            account_language=None,
        )


def a_session(
    *,
    age: timedelta = timedelta(minutes=5),
    remaining: timedelta = timedelta(minutes=30),
    user: FakeUser | None = None,
    now: datetime | None = None,
    account_language: str | None = None,
) -> FakeSessionRecord:
    now = now or datetime.now(UTC)
    return FakeSessionRecord(
        id=SESSION_ID,
        user=user or FakeUser(),
        created_at=now - age,
        expires_at=now + remaining,
        account_language=account_language,
    )


def _add_websocket_routes(
    app: FastAPI,
    outcomes: list[AuthenticatedUser | ConnectionRefusal],
) -> None:
    """The host recipe: authenticate in a worker and a finished transaction, then accept.

    ``WEBSOCKET_PATH`` answers every message by authenticating again;
    ``WEBSOCKET_DEPENDENCY_PATH`` wraps the helper in a dependency.
    """

    def authenticate(connection: HTTPConnection) -> AuthenticatedUser | ConnectionRefusal:
        outcome = authenticate_websocket(connection)
        outcomes.append(outcome)
        return outcome

    @app.websocket(WEBSOCKET_PATH)
    async def watched(websocket: WebSocket) -> None:
        outcome = await run_in_threadpool(authenticate, websocket)
        if isinstance(outcome, ConnectionRefusal):
            await websocket.close(code=POLICY_VIOLATION_CLOSE_CODE)
            return
        await websocket.accept()
        session_id = session_id_from_request(websocket, web_auth_config(websocket))
        await websocket.send_json({"username": outcome.username, "session_id": session_id})
        try:
            while True:
                await websocket.receive_text()
                outcome = await run_in_threadpool(authenticate, websocket)
                if isinstance(outcome, ConnectionRefusal):
                    await websocket.close(code=POLICY_VIOLATION_CLOSE_CODE)
                    return
                await websocket.send_json({"username": outcome.username})
        except WebSocketDisconnect:
            return

    @app.websocket(WEBSOCKET_ADMITTED_PATH)
    async def reading_admission(websocket: WebSocket) -> None:
        admitted_user(websocket)
        await websocket.accept()
        await websocket.close()

    @app.websocket(WEBSOCKET_DEPENDENCY_PATH)
    async def through_a_dependency(
        websocket: WebSocket,
        outcome: AuthenticatedUser | ConnectionRefusal = Depends(authenticate),
    ) -> None:
        if isinstance(outcome, ConnectionRefusal):
            await websocket.close(code=POLICY_VIOLATION_CLOSE_CODE)
            return
        await websocket.accept()
        await websocket.send_json({"username": outcome.username})
        await websocket.close()


def add_username_route(app: FastAPI, path: str, *, admin: bool = False) -> None:
    """Mount ``GET path`` answering ``{"username": ...}`` for the signed-in (or admin) user."""
    dependency = admin_user if admin else current_user

    def answer(user: AuthenticatedUser = Depends(dependency)) -> dict[str, str]:
        return {"username": user.username}

    app.add_api_route(path, answer, methods=["GET"])


def _add_session_routes(auth: AuthApp) -> None:
    app, sessions = auth.app, auth.sessions
    route_runs, route_threads = auth.route_runs, auth.route_threads

    @app.get("/me")
    def me(request: Request, user: AuthenticatedUser = Depends(current_user)) -> dict[str, str]:
        route_runs.append(request.url.path)
        return {"username": user.username, "role": user.role}

    @app.get(ALL_DEPENDENCIES_PATH)
    def all_dependencies(
        user: AuthenticatedUser = Depends(current_user),
        admin: AuthenticatedUser = Depends(admin_user),
    ) -> dict[str, str]:
        return {"username": user.username, "admin": admin.username}

    async def reading_admission(request: Request) -> dict[str, str | None]:
        route_runs.append(request.url.path)
        route_threads.append(get_ident())
        if isinstance(sessions, SessionsRecordingTheirTransaction):
            sessions.events.append(("route", get_ident()))
        user = admitted_user(request)
        return {"username": None if user is None else user.username}

    for path in OPEN_PATHS:
        app.add_api_route(path, reading_admission, methods=["GET", "POST", "HEAD", "OPTIONS"])

    add_username_route(app, "/admin", admin=True)


def _an_auth_app_over(
    app: FastAPI,
    sessions: SessionRecordsInMemory,
    config: WebAuthConfig,
    web_auth: WebAuth,
    raise_server_exceptions: bool,
) -> AuthApp:
    return AuthApp(
        client=TestClient(
            app,
            base_url=HTTPS_TEST_SERVER,
            cookies={},
            raise_server_exceptions=raise_server_exceptions,
        ),
        sessions=sessions,
        websocket_outcomes=[],
        signing_key=config.signing_key,
        app=app,
        config=config,
        route_runs=[],
        route_threads=[],
        web_auth=web_auth,
    )


def an_auth_app(
    record: FakeSessionRecord | None,
    *,
    login_redirect: LoginRedirect | None = None,
    sessions: SessionRecordsInMemory | None = None,
    config: WebAuthConfig | None = None,
    gate: bool = False,
    public: tuple[PublicRule, ...] = (),
    optional: PathRules | None = None,
    session_transaction: SessionTransaction | None = None,
    root_path: str = "",
    raise_server_exceptions: bool = True,
    stack_policies: Mapping[str, Any] | None = None,
    **config_overrides: Any,
) -> AuthApp:
    """An application serving one protected, one admin, one session-id route.

    It also serves the WebSocket routes of ``_add_websocket_routes`` and, at ``OPEN_PATHS``, a
    route that reads ``admitted_user``. A keyword replaces the configuration field it names;
    ``config`` is an existing instance instead (no overrides then). The composition call installs
    the library's stack with ``stores.sessions`` as ``session_transaction`` or else the store's
    ``in_transaction``; ``gate`` adds a ``SessionGate`` over
    ``public`` and ``optional``; ``stack_policies`` names the other arguments of
    ``install_the_gated_stack``.
    """
    config = config or a_web_auth_config_that_counts(**config_overrides)
    if sessions is None:
        sessions = SessionRecordsInMemory(record)
    app = FastAPI(root_path=root_path)
    session_gate = (
        SessionGate(
            login_redirect=login_redirect,
            public=public,
            optional=optional or PathRules(),
        )
        if gate
        else None
    )
    web_auth = install_the_gated_stack(
        app,
        config=config,
        sessions=session_transaction or sessions.in_transaction,
        session_gate=session_gate,
        **(stack_policies or {}),
    )
    auth = _an_auth_app_over(app, sessions, config, web_auth, raise_server_exceptions)
    _add_session_routes(auth)
    _add_websocket_routes(app, auth.websocket_outcomes)
    return auth


def a_seeded_auth_app() -> AuthApp:
    """An auth app seeded with one active session."""
    return an_auth_app(a_session())
