"""``request_language`` resolves a connection's offered language without a second store read.

Behind the session gate on a gated or optional path it reads ``GateAdmission.account_language``
recorded during the gate's single session transaction; on a public path, an ungated app or a
WebSocket handshake it opens ``stores.sessions`` only when a validly signed session cookie is
present (never on an anonymous or bearer-admitted request) and calls ``load`` alone.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from fastapi import Depends, FastAPI, Request, WebSocket
from fastapi.testclient import TestClient

from tests.support.gate_arrangement import (
    A_TOKEN,
    MACHINE_PREFIX,
    ScopeRelay,
    a_bearer_app,
    bearing,
    relayed,
)
from tests.support.oidc_arrangement import FakeClock
from tests.support.session_gate_arrangement import a_gated_app, a_plain_app, ask, counted, signed_in
from tests.support.session_store_arrangement import (
    SessionRecordsInMemory,
    SessionsRecordingTheirTransaction,
    SessionsThatMustNotBeAsked,
)
from tests.support.webauth_arrangement import (
    ALLOWED_ORIGIN,
    FIXED_INSTANT,
    HTTPS_TEST_SERVER,
    SESSION_IDLE_SECONDS,
    AuthApp,
    a_session,
    a_web_auth_config,
)
from webauth.dependencies import ConnectionRefusal, request_language
from webauth.dependencies._session_readers import GateAdmission
from webauth.languages import AppLanguages
from webauth.policies import PathRules, PublicRule
from webauth.ports import StoreUnavailableError

LANGUAGES = AppLanguages(offered=("en", "de", "fr"), default="en")
GATED_PATH = "/gated-language"
OPTIONAL_PATH = "/optional-language"
PUBLIC_PATH = "/public-language"
DEPENDS_PATH = "/depends-language"
WEBSOCKET_LANGUAGE_PATH = "/ws-language"


def _add_language_routes(auth: AuthApp) -> AuthApp:
    @auth.app.get(GATED_PATH)
    def gated_language(request: Request) -> dict[str, str]:
        return {"language": request_language(request)}

    @auth.app.get(OPTIONAL_PATH)
    def optional_language(request: Request) -> dict[str, str]:
        return {"language": request_language(request)}

    @auth.app.get(PUBLIC_PATH)
    def public_language(request: Request) -> dict[str, str]:
        return {"language": request_language(request)}

    @auth.app.get(DEPENDS_PATH)
    def depends_language(language: str = Depends(request_language)) -> dict[str, str]:
        return {"language": language}

    @auth.app.websocket(WEBSOCKET_LANGUAGE_PATH)
    async def websocket_language(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.send_json({"language": request_language(websocket)})
        await websocket.close()

    return auth


def _a_gated_language_app(
    *,
    account_language: str | None = "de-CH",
    sessions: SessionRecordsInMemory | None = None,
    languages: AppLanguages | None = LANGUAGES,
    clock: FakeClock | None = None,
    remaining: timedelta = timedelta(minutes=30),
    gate: bool = True,
) -> tuple[AuthApp, SessionRecordsInMemory]:
    now = FIXED_INSTANT
    record = a_session(now=now, remaining=remaining, account_language=account_language)
    store = sessions if sessions is not None else SessionsRecordingTheirTransaction(record)
    stack_policies: dict[str, Any] = {} if languages is None else {"languages": languages}
    wall_clock = clock if clock is not None else FIXED_INSTANT.timestamp
    if gate:
        auth = a_gated_app(
            record,
            sessions=store,
            public=(PublicRule(PathRules(exact=frozenset({PUBLIC_PATH}))),),
            optional=PathRules(exact=frozenset({OPTIONAL_PATH})),
            stack_policies=stack_policies,
            wall_clock=wall_clock,
        )
    else:
        auth = a_plain_app(
            record,
            sessions=store,
            stack_policies=stack_policies,
            wall_clock=wall_clock,
        )
    return _add_language_routes(auth), store


@pytest.mark.parametrize("path", [GATED_PATH, OPTIONAL_PATH, DEPENDS_PATH])
@pytest.mark.parametrize(
    ("account_language", "accept_language", "expected"),
    [
        pytest.param("de-CH", "fr", "de", id="account-language-beats-header"),
        pytest.param(None, "fr", "fr", id="no-account-language-uses-header"),
        pytest.param(None, None, "en", id="no-account-language-or-header-uses-default"),
        pytest.param("ja", "fr", "fr", id="unsupported-account-language-uses-header"),
        pytest.param("ja", None, "en", id="unsupported-account-language-falls-back-to-default"),
        pytest.param("pt_BR", "fr", "fr", id="malformed-account-language-uses-header"),
    ],
)
def test_gated_and_optional_authenticated_requests_reuse_gate_admission_with_zero_extra_reads(
    path: str,
    account_language: str | None,
    accept_language: str | None,
    expected: str,
) -> None:
    """LANGUAGE-28, LANGUAGE-29: authenticated gated and optional routes resolve from
    `GateAdmission.account_language` without opening a second store transaction."""
    auth, store = _a_gated_language_app(account_language=account_language)
    assert isinstance(store, SessionsRecordingTheirTransaction)
    headers = {} if accept_language is None else {"accept-language": accept_language}

    response = ask(auth, path, cookie=signed_in(auth), headers=headers)

    assert (response.status_code, response.json()) == (200, {"language": expected})
    assert (
        counted(store, "open"),
        counted(store, "load"),
        counted(store, "touch"),
    ) == (1, 1, 1)


@pytest.mark.parametrize(
    ("cookie_kind", "expected_opens", "expected_loads"),
    [
        pytest.param("absent", 0, 0, id="no-cookie"),
        pytest.param("forged", 0, 0, id="forged-cookie"),
        pytest.param("expired", 1, 1, id="expired-session-decided-once-by-gate"),
    ],
)
def test_optional_unauthenticated_requests_open_no_extra_transaction(
    cookie_kind: str,
    expected_opens: int,
    expected_loads: int,
) -> None:
    """LANGUAGE-29: an optional route the gate already refused does not query the store again."""
    remaining = timedelta(seconds=-5) if cookie_kind == "expired" else timedelta(minutes=30)
    auth, store = _a_gated_language_app(account_language="de", remaining=remaining)
    assert isinstance(store, SessionsRecordingTheirTransaction)
    cookie = (
        None
        if cookie_kind == "absent"
        else f"{auth.config.session_cookie_name}=forged.value"
        if cookie_kind == "forged"
        else signed_in(auth)
    )

    response = ask(auth, OPTIONAL_PATH, cookie=cookie, headers={"accept-language": "fr"})

    assert (response.status_code, response.json()) == (200, {"language": "fr"})
    assert (
        counted(store, "open"),
        counted(store, "load"),
        counted(store, "touch"),
    ) == (expected_opens, expected_loads, 0)


@pytest.mark.parametrize(
    ("cookie_kind", "accept_language", "expected"),
    [
        pytest.param("absent", "fr", "fr", id="anonymous-uses-header"),
        pytest.param("absent", None, "en", id="anonymous-uses-default"),
        pytest.param("forged", "de", "de", id="forged-cookie-uses-header"),
    ],
)
def test_public_anonymous_or_forged_cookie_requests_never_touch_the_store(
    cookie_kind: str,
    accept_language: str | None,
    expected: str,
) -> None:
    """LANGUAGE-30: a public route without a validly signed cookie opens zero store transactions."""
    auth, store = _a_gated_language_app()
    assert isinstance(store, SessionsRecordingTheirTransaction)
    cookie = None if cookie_kind == "absent" else f"{auth.config.session_cookie_name}=forged.value"
    headers = {} if accept_language is None else {"accept-language": accept_language}

    response = ask(auth, PUBLIC_PATH, cookie=cookie, headers=headers)

    assert (response.status_code, response.json()) == (200, {"language": expected})
    assert (counted(store, "open"), counted(store, "load"), counted(store, "touch")) == (0, 0, 0)


def test_public_route_with_live_cookie_loads_account_language_without_renewing_session() -> None:
    """LANGUAGE-30: a public route carrying a live session cookie calls `load` once and never
    `touch`, so session expiry does not slide."""
    clock = FakeClock(FIXED_INSTANT.timestamp())
    auth, store = _a_gated_language_app(account_language="de-CH", clock=clock)
    assert isinstance(store, SessionsRecordingTheirTransaction)
    expiry_before = store.stored_record.expires_at
    clock.now += SESSION_IDLE_SECONDS / 2

    response = ask(auth, PUBLIC_PATH, cookie=signed_in(auth), headers={"accept-language": "fr"})

    assert (response.status_code, response.json()) == (200, {"language": "de"})
    assert (counted(store, "open"), counted(store, "load"), counted(store, "touch")) == (1, 1, 0)
    assert store.stored_record.expires_at == expiry_before


def test_public_route_with_expired_session_falls_back_to_accept_language() -> None:
    """LANGUAGE-30: an expired session on a public route falls back to `Accept-Language`."""
    auth, store = _a_gated_language_app(account_language="de", remaining=timedelta(seconds=-5))
    assert isinstance(store, SessionsRecordingTheirTransaction)

    response = ask(auth, PUBLIC_PATH, cookie=signed_in(auth), headers={"accept-language": "fr"})

    assert (response.status_code, response.json()) == (200, {"language": "fr"})
    assert (counted(store, "open"), counted(store, "load"), counted(store, "touch")) == (1, 1, 0)


def test_public_route_propagates_store_unavailable_as_503() -> None:
    """LANGUAGE-31: a `StoreUnavailableError` propagates to the stack's 503 outage answer and
    never silently falls back to `Accept-Language`."""
    auth, store = _a_gated_language_app(account_language="de")
    store.load_failure = StoreUnavailableError("database down")

    response = ask(auth, PUBLIC_PATH, cookie=signed_in(auth), headers={"accept-language": "fr"})

    assert response.status_code == 503
    assert "retry-after" in response.headers


def test_multiple_accept_language_header_lines_are_joined_with_commas() -> None:
    """LANGUAGE-28: repeated `Accept-Language` header lines join with commas (RFC 9110 §5.3)."""
    auth, _store = _a_gated_language_app(sessions=SessionsThatMustNotBeAsked())

    response = auth.client.get(
        PUBLIC_PATH,
        headers=[("accept-language", "fr;q=0.5"), ("accept-language", "de;q=0.9")],
    )

    assert (response.status_code, response.json()) == (200, {"language": "de"})


def test_bearer_admitted_request_ignores_session_cookie_and_opens_no_store() -> None:
    """LANGUAGE-30: a request admitted by its bearer token reads no session even with a cookie."""
    bearer_app = a_bearer_app(policies={"languages": LANGUAGES})
    bearer_app.auth.sessions.stored_record.account_language = "de"

    @bearer_app.auth.app.get(f"{MACHINE_PREFIX}request-language")
    def machine_request_language(request: Request) -> dict[str, str]:
        return {"language": request_language(request)}

    response = bearer_app.ask(
        f"{MACHINE_PREFIX}request-language",
        authorization=bearing(A_TOKEN),
        cookie=True,
        headers={"accept-language": "fr"},
    )

    assert (response.status_code, response.json()) == (200, {"language": "fr"})


def test_ungated_app_and_websocket_resolve_language_from_session_or_header() -> None:
    """LANGUAGE-30: without a session gate (and on WebSocket handshakes), a valid cookie reads
    once without renewal and an anonymous connection opens zero transactions."""
    auth, store = _a_gated_language_app(account_language="de", gate=False)
    assert isinstance(store, SessionsRecordingTheirTransaction)

    anonymous = ask(auth, GATED_PATH, headers={"accept-language": "fr"})
    assert (anonymous.status_code, anonymous.json()) == (200, {"language": "fr"})
    assert counted(store, "open") == 0

    signed = ask(auth, GATED_PATH, cookie=signed_in(auth), headers={"accept-language": "fr"})
    assert (signed.status_code, signed.json()) == (200, {"language": "de"})
    assert (counted(store, "open"), counted(store, "load"), counted(store, "touch")) == (1, 1, 0)

    store.events.clear()
    with auth.connect(
        WEBSOCKET_LANGUAGE_PATH,
        cookie=auth.signed_cookie(),
        origin=ALLOWED_ORIGIN,
        headers=[("accept-language", "fr")],
    ) as ws:
        assert ws.receive_json() == {"language": "de"}
    assert (counted(store, "open"), counted(store, "load"), counted(store, "touch")) == (1, 1, 0)


def test_replayed_gate_admission_for_another_config_is_ignored() -> None:
    """LANGUAGE-29: a replayed `GateAdmission` from another config is never trusted."""
    first, _first_store = _a_gated_language_app(account_language="de")
    first_relay: ScopeRelay = relayed(first)
    assert ask(first, GATED_PATH, cookie=signed_in(first)).json() == {"language": "de"}
    control, _control_store = _a_gated_language_app(account_language=None, gate=False)
    control_relay = relayed(control)
    ask(control, GATED_PATH)
    gate_entries = {
        key: value for key, value in first_relay.added.items() if key not in control_relay.added
    }

    other, other_store = _a_gated_language_app(account_language=None, gate=False)
    other_relay = relayed(other)
    other_relay.replay = gate_entries

    response = ask(other, GATED_PATH, headers={"accept-language": "fr"})

    assert (response.status_code, response.json()) == (200, {"language": "fr"})
    assert isinstance(other_store, SessionsRecordingTheirTransaction)
    assert counted(other_store, "open") == 0


def test_request_language_raises_runtime_error_when_languages_were_not_configured() -> None:
    """LANGUAGE-28: calling `request_language` on an app built without `WebAuthSettings.languages`
    fails loud with `RuntimeError`."""
    auth, _store = _a_gated_language_app(languages=None, gate=False)

    with pytest.raises(RuntimeError, match="WebAuthSettings"):
        ask(auth, GATED_PATH)


def test_request_language_raises_runtime_error_without_installed_web_auth() -> None:
    """LANGUAGE-28: calling `request_language` on an app without `WebAuth.install` fails loud."""
    app = FastAPI()

    @app.get("/lang")
    def lang(request: Request) -> dict[str, str]:
        return {"language": request_language(request)}

    client = TestClient(app, base_url=HTTPS_TEST_SERVER)
    with pytest.raises(RuntimeError, match="install"):
        client.get("/lang")


def test_gate_admission_defaults_account_language_to_none() -> None:
    """Existing three-argument callers of `GateAdmission` remain valid."""
    config = a_web_auth_config()
    admission = GateAdmission(config, ConnectionRefusal.NO_SESSION, None)

    assert admission.account_language is None
