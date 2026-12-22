"""The readers of the session row, ``request_language`` and ``request_theme``, answer without a
second store read.

Behind the session gate on a gated or optional path they read the ``GateAdmission.choices``
recorded during the gate's single session transaction; on a public path, an ungated app or a
WebSocket they open ``stores.sessions`` only when a validly signed session cookie is present (never
on an anonymous or bearer-admitted request) and call ``load`` alone. A case both readers share runs
once for each; the others are ``request_language``'s own.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

import pytest
from fastapi import Depends, FastAPI, Request, WebSocket
from fastapi.testclient import TestClient
from starlette.requests import HTTPConnection

from tests.support.gate_arrangement import (
    A_TOKEN,
    MACHINE_PREFIX,
    ScopeRelay,
    a_bearer_app,
    bearing,
    relayed,
)
from tests.support.log_records import (
    STORE_OUTAGE_FAILED_EVENT,
    STORE_OUTAGE_RECOVERED_EVENT,
    lines_of,
)
from tests.support.oidc_arrangement import FakeClock
from tests.support.session_gate_arrangement import a_gated_app, a_plain_app, ask, counted, signed_in
from tests.support.session_store_arrangement import (
    FakeSessionRecord,
    SessionsRecordingTheirTransaction,
)
from tests.support.web_auth_config_arrangement import (
    ALLOWED_ORIGIN,
    HTTPS_TEST_SERVER,
    SESSION_IDLE_SECONDS,
)
from tests.support.webauth_arrangement import (
    FIXED_INSTANT,
    AuthApp,
    a_session,
)
from webauth.dependencies import request_language, request_theme
from webauth.languages import AppLanguages
from webauth.policies import PathRules, PublicRule
from webauth.ports import AccountTheme, SessionRecordStore, StoreUnavailableError

pytestmark = pytest.mark.integration

LANGUAGES = AppLanguages(offered=("en", "de", "fr"), default="en")
GATED_PATH = "/gated-row"
OPTIONAL_PATH = "/optional-row"
PUBLIC_PATH = "/public-row"
DEPENDS_PATH = "/depends-row"
WEBSOCKET_ROW_PATH = "/ws-row"
WEBSOCKET_HANDSHAKE_PATH = "/ws-handshake-row"


@dataclass(frozen=True)
class RowReader:
    """One reader of the session row: what it answers for the row ``_a_gated_app`` seeds by
    default, and what it answers without a row value to a request preferring French."""

    read: Callable[[HTTPConnection], str | None]
    answer: str
    fallback: str | None


LANGUAGE = RowReader(request_language, answer="de", fallback="fr")
THEME = RowReader(request_theme, answer="dark", fallback=None)
BOTH_READERS = [pytest.param(LANGUAGE, id="language"), pytest.param(THEME, id="theme")]


def _add_reader_routes(auth: AuthApp, read: Callable[[HTTPConnection], str | None]) -> AuthApp:
    """Routes that answer ``read`` of their connection."""

    @auth.app.get(GATED_PATH)
    def gated(request: Request) -> dict[str, str | None]:
        return {"answer": read(request)}

    @auth.app.get(OPTIONAL_PATH)
    def optional(request: Request) -> dict[str, str | None]:
        return {"answer": read(request)}

    @auth.app.get(PUBLIC_PATH)
    def public(request: Request) -> dict[str, str | None]:
        return {"answer": read(request)}

    @auth.app.get(DEPENDS_PATH)
    def depends(answer: str | None = Depends(read)) -> dict[str, str | None]:
        return {"answer": answer}

    @auth.app.websocket(WEBSOCKET_ROW_PATH)
    async def accepted_websocket(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.send_json({"answer": read(websocket)})
        await websocket.close()

    @auth.app.websocket(WEBSOCKET_HANDSHAKE_PATH)
    async def websocket_handshake(websocket: WebSocket) -> None:
        answer = read(websocket)
        await websocket.accept()
        await websocket.send_json({"answer": answer})
        await websocket.close()

    return auth


class SessionsExpiringTheirRecords(SessionsRecordingTheirTransaction):
    """A store whose loaded rows lose their language and theme when the transaction ends, as a row
    object that its session expires does."""

    def __init__(self, record: FakeSessionRecord) -> None:
        super().__init__(record)
        self._handed_out: list[FakeSessionRecord] = []

    def load(self, session_id: str) -> FakeSessionRecord | None:
        stored = super().load(session_id)
        if stored is None:
            return None
        self._handed_out.append(replace(stored))
        return self._handed_out[-1]

    def in_transaction(self) -> AbstractContextManager[SessionRecordStore]:
        return self._expiring(super().in_transaction())

    @contextmanager
    def _expiring(
        self, transaction: AbstractContextManager[SessionRecordStore]
    ) -> Iterator[SessionRecordStore]:
        with transaction as store:
            yield store
        for record in self._handed_out:
            record.account_language = None
            record.account_theme = None


def _a_gated_app(
    read: Callable[[HTTPConnection], str | None] = request_language,
    *,
    account_language: str | None = "de-CH",
    account_theme: AccountTheme | None = AccountTheme.DARK,
    languages: AppLanguages | None = LANGUAGES,
    clock: FakeClock | None = None,
    remaining: timedelta = timedelta(minutes=30),
    gate: bool = True,
    store_type: Callable[[FakeSessionRecord], SessionsRecordingTheirTransaction] = (
        SessionsRecordingTheirTransaction
    ),
    now: datetime = FIXED_INSTANT,
) -> tuple[AuthApp, SessionsRecordingTheirTransaction]:
    record = a_session(now=now, remaining=remaining, account_language=account_language)
    record.account_theme = account_theme
    store = store_type(record)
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
    return _add_reader_routes(auth, read), store


@pytest.mark.parametrize("path", [GATED_PATH, OPTIONAL_PATH, DEPENDS_PATH])
@pytest.mark.parametrize(
    ("read", "row", "accept_language", "expected"),
    [
        pytest.param(request_language, {}, "fr", "de", id="account-language-beats-header"),
        pytest.param(
            request_language,
            {"account_language": None},
            "fr",
            "fr",
            id="no-account-language-uses-header",
        ),
        pytest.param(
            request_language,
            {"account_language": None},
            None,
            "en",
            id="no-account-language-or-header-uses-default",
        ),
        pytest.param(
            request_language,
            {"account_language": "ja"},
            "fr",
            "fr",
            id="unsupported-account-language-uses-header",
        ),
        pytest.param(
            request_language,
            {"account_language": "ja"},
            None,
            "en",
            id="unsupported-account-language-falls-back-to-default",
        ),
        pytest.param(
            request_language,
            {"account_language": "pt_BR"},
            "fr",
            "fr",
            id="malformed-account-language-uses-header",
        ),
        pytest.param(request_theme, {}, None, "dark", id="theme-dark"),
        pytest.param(
            request_theme, {"account_theme": AccountTheme.LIGHT}, None, "light", id="theme-light"
        ),
        pytest.param(request_theme, {"account_theme": None}, None, None, id="no-theme"),
    ],
)
def test_gated_and_optional_authenticated_requests_reuse_gate_admission_with_zero_extra_reads(
    path: str,
    read: Callable[[HTTPConnection], str | None],
    row: dict[str, Any],
    accept_language: str | None,
    expected: str | None,
) -> None:
    """LANGUAGE-28, LANGUAGE-29, THEME-06: authenticated gated and optional routes resolve from
    `GateAdmission.choices` without opening a second store transaction."""
    auth, store = _a_gated_app(read, **row)
    headers = {} if accept_language is None else {"accept-language": accept_language}

    response = ask(auth, path, cookie=signed_in(auth), headers=headers)

    assert (response.status_code, response.json()) == (200, {"answer": expected})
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
@pytest.mark.parametrize("reader", BOTH_READERS)
def test_optional_unauthenticated_requests_open_no_extra_transaction(
    reader: RowReader,
    cookie_kind: str,
    expected_opens: int,
    expected_loads: int,
) -> None:
    """LANGUAGE-29, THEME-06: an optional route the gate already refused does not query the store
    again."""
    remaining = timedelta(seconds=-5) if cookie_kind == "expired" else timedelta(minutes=30)
    auth, store = _a_gated_app(reader.read, remaining=remaining)
    cookie = (
        None
        if cookie_kind == "absent"
        else f"{auth.config.session_cookie_name}=forged.value"
        if cookie_kind == "forged"
        else signed_in(auth)
    )

    response = ask(auth, OPTIONAL_PATH, cookie=cookie, headers={"accept-language": "fr"})

    assert (response.status_code, response.json()) == (200, {"answer": reader.fallback})
    assert (
        counted(store, "open"),
        counted(store, "load"),
        counted(store, "touch"),
    ) == (expected_opens, expected_loads, 0)


@pytest.mark.parametrize(
    ("read", "cookie_kind", "accept_language", "expected"),
    [
        pytest.param(request_language, "absent", "fr", "fr", id="anonymous-uses-header"),
        pytest.param(request_language, "absent", None, "en", id="anonymous-uses-default"),
        pytest.param(request_language, "forged", "de", "de", id="forged-cookie-uses-header"),
        pytest.param(request_theme, "absent", None, None, id="anonymous-has-no-theme"),
        pytest.param(request_theme, "forged", None, None, id="forged-cookie-has-no-theme"),
    ],
)
def test_public_anonymous_or_forged_cookie_requests_never_touch_the_store(
    read: Callable[[HTTPConnection], str | None],
    cookie_kind: str,
    accept_language: str | None,
    expected: str | None,
) -> None:
    """LANGUAGE-30, THEME-07: a public route without a validly signed cookie opens zero store
    transactions."""
    auth, store = _a_gated_app(read)
    cookie = None if cookie_kind == "absent" else f"{auth.config.session_cookie_name}=forged.value"
    headers = {} if accept_language is None else {"accept-language": accept_language}

    response = ask(auth, PUBLIC_PATH, cookie=cookie, headers=headers)

    assert (response.status_code, response.json()) == (200, {"answer": expected})
    assert (counted(store, "open"), counted(store, "load"), counted(store, "touch")) == (0, 0, 0)


@pytest.mark.parametrize("reader", BOTH_READERS)
def test_public_route_with_live_cookie_reads_the_row_without_renewing_session(
    reader: RowReader,
) -> None:
    """LANGUAGE-30, THEME-07: a public route carrying a live session cookie calls `load` once and
    never `touch`, so session expiry does not slide."""
    clock = FakeClock(FIXED_INSTANT.timestamp())
    auth, store = _a_gated_app(reader.read, clock=clock)
    expiry_before = store.stored_record.expires_at
    clock.now += SESSION_IDLE_SECONDS / 2

    response = ask(auth, PUBLIC_PATH, cookie=signed_in(auth), headers={"accept-language": "fr"})

    assert (response.status_code, response.json()) == (200, {"answer": reader.answer})
    assert (counted(store, "open"), counted(store, "load"), counted(store, "touch")) == (1, 1, 0)
    assert store.stored_record.expires_at == expiry_before


@pytest.mark.parametrize("reader", BOTH_READERS)
def test_a_public_route_reads_the_row_while_the_transaction_is_open(reader: RowReader) -> None:
    """LANGUAGE-30, THEME-07: a row object that ends with its transaction is read inside it."""
    auth, _store = _a_gated_app(reader.read, store_type=SessionsExpiringTheirRecords)

    response = ask(auth, PUBLIC_PATH, cookie=signed_in(auth), headers={"accept-language": "fr"})

    assert (response.status_code, response.json()) == (200, {"answer": reader.answer})


@pytest.mark.parametrize("reader", BOTH_READERS)
def test_public_route_with_expired_session_reads_nothing_of_its_row(reader: RowReader) -> None:
    """LANGUAGE-30, THEME-08: an expired session on a public route counts as no row value."""
    auth, store = _a_gated_app(reader.read, remaining=timedelta(seconds=-5))

    response = ask(auth, PUBLIC_PATH, cookie=signed_in(auth), headers={"accept-language": "fr"})

    assert (response.status_code, response.json()) == (200, {"answer": reader.fallback})
    assert (counted(store, "open"), counted(store, "load"), counted(store, "touch")) == (1, 1, 0)


@pytest.mark.parametrize(
    ("row", "row_deleted"),
    [
        pytest.param(
            {"account_language": None, "account_theme": None}, False, id="a row holding nothing"
        ),
        pytest.param({}, True, id="a row the store no longer holds"),
    ],
)
@pytest.mark.parametrize("reader", BOTH_READERS)
def test_public_route_reads_nothing_from_a_row_without_a_value_or_a_missing_row(
    reader: RowReader,
    row: dict[str, Any],
    row_deleted: bool,
) -> None:
    """LANGUAGE-30, THEME-08: a missing row, or one that holds no value, counts as none."""
    auth, store = _a_gated_app(reader.read, **row)
    cookie = signed_in(auth)
    if row_deleted:
        store.delete_for_user(store.stored_record.user.id)

    response = ask(auth, PUBLIC_PATH, cookie=cookie, headers={"accept-language": "fr"})

    assert (response.status_code, response.json()) == (200, {"answer": reader.fallback})


def _outage_events(caplog: pytest.LogCaptureFixture) -> list[str]:
    records = lines_of(caplog, STORE_OUTAGE_FAILED_EVENT, STORE_OUTAGE_RECOVERED_EVENT)
    return [record.getMessage() for record in records]


def _read_on_http(auth: AuthApp, path: str) -> str | None:
    response = ask(auth, path, cookie=signed_in(auth), headers={"accept-language": "fr"})
    assert response.status_code == 200
    return response.json()["answer"]


def _read_over_websocket(auth: AuthApp, path: str) -> str | None:
    with auth.connect(
        path,
        cookie=auth.signed_cookie(),
        origin=ALLOWED_ORIGIN,
        headers=[("accept-language", "fr")],
    ) as ws:
        return ws.receive_json()["answer"]


@pytest.mark.parametrize(
    ("gate", "path", "read"),
    [
        pytest.param(True, PUBLIC_PATH, _read_on_http, id="public-path"),
        pytest.param(False, GATED_PATH, _read_on_http, id="ungated-app"),
        pytest.param(
            False, WEBSOCKET_HANDSHAKE_PATH, _read_over_websocket, id="websocket-handshake"
        ),
        pytest.param(False, WEBSOCKET_ROW_PATH, _read_over_websocket, id="accepted-websocket"),
    ],
)
@pytest.mark.parametrize("reader", BOTH_READERS)
def test_a_session_store_outage_reads_as_no_row_value_and_is_reported_once_it_recovers(
    reader: RowReader,
    gate: bool,
    path: str,
    read: Callable[[AuthApp, str], str | None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """LANGUAGE-31, THEME-08: where a reader reads the store itself, an outage counts as no row
    value and is reported by the failed and recovered lines of the session store."""
    auth, store = _a_gated_app(reader.read, gate=gate)
    caplog.set_level(logging.INFO)

    store.load_failure = StoreUnavailableError("database down")
    during = read(auth, path)
    after_outage = _outage_events(caplog)
    store.load_failure = None
    after = read(auth, path)

    assert (during, after_outage) == (reader.fallback, [STORE_OUTAGE_FAILED_EVENT])
    assert (after, _outage_events(caplog)) == (
        reader.answer,
        [STORE_OUTAGE_FAILED_EVENT, STORE_OUTAGE_RECOVERED_EVENT],
    )


def test_multiple_accept_language_header_lines_are_joined_with_commas() -> None:
    """LANGUAGE-28: repeated `Accept-Language` header lines join with commas (RFC 9110 §5.3)."""
    auth, _store = _a_gated_app()

    response = auth.client.get(
        PUBLIC_PATH,
        headers=[("accept-language", "fr;q=0.5"), ("accept-language", "de;q=0.9")],
    )

    assert (response.status_code, response.json()) == (200, {"answer": "de"})


@pytest.mark.parametrize("reader", BOTH_READERS)
def test_bearer_admitted_request_ignores_session_cookie_and_opens_no_store(
    reader: RowReader,
) -> None:
    """LANGUAGE-30, THEME-08: a request admitted by its bearer token reads no session even with a
    cookie."""
    bearer_app = a_bearer_app(policies={"languages": LANGUAGES})
    bearer_app.auth.sessions.stored_record.account_language = "de"
    bearer_app.auth.sessions.stored_record.account_theme = AccountTheme.DARK

    @bearer_app.auth.app.get(f"{MACHINE_PREFIX}row")
    def machine_row(request: Request) -> dict[str, str | None]:
        return {"answer": reader.read(request)}

    response = bearer_app.ask(
        f"{MACHINE_PREFIX}row",
        authorization=bearing(A_TOKEN),
        cookie=True,
        headers={"accept-language": "fr"},
    )

    assert (response.status_code, response.json()) == (200, {"answer": reader.fallback})


@pytest.mark.parametrize("reader", BOTH_READERS)
def test_ungated_app_and_websocket_read_the_row_of_a_valid_cookie(reader: RowReader) -> None:
    """LANGUAGE-30, THEME-07: without a session gate (and on a WebSocket), a valid cookie reads
    once without renewal and an anonymous connection opens zero transactions."""
    auth, store = _a_gated_app(reader.read, gate=False)

    anonymous = ask(auth, GATED_PATH, headers={"accept-language": "fr"})
    assert (anonymous.status_code, anonymous.json()) == (200, {"answer": reader.fallback})
    assert counted(store, "open") == 0

    signed = ask(auth, GATED_PATH, cookie=signed_in(auth), headers={"accept-language": "fr"})
    assert (signed.status_code, signed.json()) == (200, {"answer": reader.answer})
    assert (counted(store, "open"), counted(store, "load"), counted(store, "touch")) == (1, 1, 0)

    store.events.clear()
    with auth.connect(
        WEBSOCKET_ROW_PATH,
        cookie=auth.signed_cookie(),
        origin=ALLOWED_ORIGIN,
        headers=[("accept-language", "fr")],
    ) as ws:
        assert ws.receive_json() == {"answer": reader.answer}
    assert (counted(store, "open"), counted(store, "load"), counted(store, "touch")) == (1, 1, 0)


@pytest.mark.parametrize("reader", BOTH_READERS)
def test_replayed_gate_admission_for_another_config_is_ignored(reader: RowReader) -> None:
    """LANGUAGE-29, THEME-06: a replayed `GateAdmission` from another config is never trusted."""
    first, _first_store = _a_gated_app(reader.read)
    first_relay: ScopeRelay = relayed(first)
    assert ask(first, GATED_PATH, cookie=signed_in(first)).json() == {"answer": reader.answer}
    control, _control_store = _a_gated_app(reader.read, gate=False)
    control_relay = relayed(control)
    ask(control, GATED_PATH)
    gate_entries = {
        key: value for key, value in first_relay.added.items() if key not in control_relay.added
    }

    other, other_store = _a_gated_app(reader.read, gate=False)
    other_relay = relayed(other)
    other_relay.replay = gate_entries

    response = ask(other, GATED_PATH, headers={"accept-language": "fr"})

    assert (response.status_code, response.json()) == (200, {"answer": reader.fallback})
    assert counted(other_store, "open") == 0


def test_request_language_raises_runtime_error_when_languages_were_not_configured() -> None:
    """LANGUAGE-28: calling `request_language` on an app built without `WebAuthSettings.languages`
    fails loud with `RuntimeError`."""
    auth, _store = _a_gated_app(languages=None, gate=False)

    with pytest.raises(RuntimeError, match="WebAuthSettings"):
        ask(auth, GATED_PATH)


@pytest.mark.parametrize("reader", BOTH_READERS)
def test_a_reader_raises_runtime_error_without_installed_web_auth(reader: RowReader) -> None:
    """LANGUAGE-28, THEME-05: calling a reader on an app without `WebAuth.install` fails loud."""
    app = FastAPI()

    @app.get("/row")
    def row(request: Request) -> dict[str, str | None]:
        return {"answer": reader.read(request)}

    client = TestClient(app, base_url=HTTPS_TEST_SERVER)
    with pytest.raises(RuntimeError, match="install"):
        client.get("/row")
