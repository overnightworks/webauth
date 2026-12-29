"""STACK-16 to STACK-23 and LOG-08: a store that cannot be reached answers 503 and logs one
outage, at every entry; a store that fails otherwise stays a loud 500."""

from __future__ import annotations

import logging
from contextlib import contextmanager, nullcontext, suppress
from threading import Barrier, Thread
from typing import TYPE_CHECKING

import pytest
from fastapi import FastAPI
from starlette.middleware import Middleware
from starlette.responses import StreamingResponse

from tests.support.current_groups_arrangement import BOTH_READS, an_arrangement
from tests.support.gate_arrangement import bearing
from tests.support.log_records import (
    STORE_OUTAGE_FAILED_EVENT,
    STORE_OUTAGE_RECOVERED_EVENT,
    fields_of,
    lines_of,
)
from tests.support.oidc_login_host import (
    BACKCHANNEL_LOGOUT_PATH,
    CALLBACK_PATH,
    LOGOUT_PATH,
    SAME_ORIGIN_FORM,
    START_PATH,
    SUBJECT,
    is_cleared,
    set_cookies,
)
from tests.support.people_arrangement import SignInFailingItsFirstEntry
from tests.support.web_auth_host_arrangement import (
    A_MEMBER,
    ME_PATH,
    ComposedHost,
    HostWorld,
    a_client_of,
    a_composed_host,
    a_composition,
    a_host_world,
    a_member_token,
    a_resource_and_person_paths,
    a_signed_in_world,
    forwarded_by_the_proxy,
    the_routes_of,
)
from tests.support.webauth_arrangement import (
    ALLOWED_ORIGIN,
    API_PATH,
    WEBSOCKET_PATH,
)
from webauth import WebAuthError
from webauth.middleware import SessionGate
from webauth.policies import PathRules
from webauth.ports import StoreUnavailableError
from webauth.web_auth import WebAuth, WebAuthStores

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Iterator

    from httpx2 import Response as Httpx2Response
    from starlette.types import ASGIApp, Receive, Scope, Send

    from webauth.ports import SessionRenewalStore, SessionTransaction, SignInTransaction

pytestmark = pytest.mark.integration

SECRET = "hunter2-session-token"
STREAM_PATH = "/stream-then-fail"
OWN_STORE_PATH = "/own-store"


def a_store_outage() -> StoreUnavailableError:
    return StoreUnavailableError(f"cannot reach the store holding {SECRET}")


def a_store_bug() -> Exception:
    return RuntimeError(f"the statement failed for {SECRET}")


class _ASessionStoreFailure(WebAuthError):
    """A store failure that is no outage."""


def a_session_store_error() -> Exception:
    return _ASessionStoreFailure(f"the database failed for {SECRET}")


def _routes_with_a_person_path_and_host_stores(
    world: HostWorld,
) -> Callable[[FastAPI, WebAuth], None]:
    def add(app: FastAPI, auth: WebAuth) -> None:
        the_routes_of(world)(app, auth)

        @app.get(OWN_STORE_PATH)
        def own_store() -> None:
            raise a_store_outage()

        @app.get(STREAM_PATH)
        def stream_then_fail() -> StreamingResponse:
            def chunks() -> Iterator[bytes]:
                yield b"first"
                raise a_store_outage()

            return StreamingResponse(chunks())

    return add


class _CannotReachItsStore:
    """A host middleware whose own store is down."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            raise a_store_outage()
        await self._app(scope, receive, send)


class _HostTransaction:
    """The host's session transaction, which can swallow a ``StoreUnavailableError`` at its exit."""

    def __init__(self, transaction: SessionTransaction) -> None:
        self._transaction = transaction
        self.swallowing = False

    @contextmanager
    def __call__(self) -> Generator[SessionRenewalStore]:
        with (
            suppress(StoreUnavailableError) if self.swallowing else nullcontext(),
            self._transaction() as store,
        ):
            yield store


def a_host(
    world: HostWorld,
    *,
    gate: SessionGate | None = None,
    sign_in: SignInTransaction | None = None,
    sessions: SessionTransaction | None = None,
    inside: tuple[Middleware, ...] = (),
    outside: tuple[Middleware, ...] = (),
) -> ComposedHost:
    stores = WebAuthStores(
        sign_in=sign_in or world.sign_in, sessions=sessions or world.sessions.in_transaction
    )
    return a_composed_host(
        world,
        a_composition(world, gate=gate, stores=stores, inside=inside, outside=outside),
        routes=_routes_with_a_person_path_and_host_stores(world),
        bearer_of=a_resource_and_person_paths(),
    )


def the_host_driven(host: ComposedHost, *, raising: bool) -> ComposedHost:
    """The same host under a browser that raises what the app lets escape, so an answer built from
    a traceback shows as a failure of the test."""
    return ComposedHost(
        host.world, host.auth, host.app, a_client_of(host.app, raise_server_exceptions=raising)
    )


def the_gate() -> SessionGate:
    return SessionGate(login_redirect=None, public=())


def the_optional_gate() -> SessionGate:
    return SessionGate(
        login_redirect=None, public=(), optional=PathRules(exact=frozenset({API_PATH}))
    )


def a_gated_path(failure: Exception, *, raising: bool) -> tuple[HostWorld, Httpx2Response]:
    world = a_signed_in_world()
    host = the_host_driven(a_host(world, gate=the_gate()), raising=raising)
    world.sessions.load_failure = failure
    return world, host.client.get(
        API_PATH, headers={**forwarded_by_the_proxy(), **world.signed_cookie()}
    )


def an_optional_session_path(
    failure: Exception, *, raising: bool
) -> tuple[HostWorld, Httpx2Response]:
    world = a_signed_in_world()
    host = the_host_driven(a_host(world, gate=the_optional_gate()), raising=raising)
    world.sessions.load_failure = failure
    return world, host.client.get(
        API_PATH, headers={**forwarded_by_the_proxy(), **world.signed_cookie()}
    )


def current_user_in_a_host_route(
    failure: Exception, *, raising: bool
) -> tuple[HostWorld, Httpx2Response]:
    world = a_signed_in_world()
    host = the_host_driven(a_host(world), raising=raising)
    world.sessions.load_failure = failure
    return world, host.client.get(
        ME_PATH, headers={**forwarded_by_the_proxy(), **world.signed_cookie()}
    )


def a_bearer_person_path(failure: Exception, *, raising: bool) -> tuple[HostWorld, Httpx2Response]:
    world = a_signed_in_world()
    host = the_host_driven(a_host(world, gate=the_gate()), raising=raising)
    world.sign_in.entry_failure = failure
    token = bearing(a_member_token(world))[0]
    return world, host.client.get(
        API_PATH, headers={**forwarded_by_the_proxy(), "authorization": token}
    )


def a_sign_in_callback(failure: Exception, *, raising: bool) -> tuple[HostWorld, Httpx2Response]:
    world = a_host_world(A_MEMBER)
    host = the_host_driven(a_host(world), raising=raising)
    started = host.client.get(START_PATH, headers=forwarded_by_the_proxy())
    query = world.sign_in_at_issuer(started.headers["location"])
    world.sign_in.entry_failure = failure
    return world, host.client.get(f"{CALLBACK_PATH}?{query}", headers=forwarded_by_the_proxy())


def a_logout(failure: Exception, *, raising: bool) -> tuple[HostWorld, Httpx2Response]:
    world = a_signed_in_world()
    host = the_host_driven(a_host(world), raising=raising)
    world.sign_in.entry_failure = failure
    headers = {**SAME_ORIGIN_FORM, **forwarded_by_the_proxy(), **world.signed_cookie()}
    return world, host.client.post(LOGOUT_PATH, headers=headers)


def a_back_channel_logout(failure: Exception, *, raising: bool) -> tuple[HostWorld, Httpx2Response]:
    world = a_signed_in_world()
    host = the_host_driven(a_host(world), raising=raising)
    world.sign_in.entry_failure = failure
    token = world.issuer.logout_token(SUBJECT)
    return world, host.client.post(
        BACKCHANNEL_LOGOUT_PATH, data={"logout_token": token}, headers=forwarded_by_the_proxy()
    )


ENTRIES = [
    pytest.param(a_gated_path, 503, 500, id="session-gated-path"),
    pytest.param(an_optional_session_path, 503, 500, id="optional-session-path"),
    pytest.param(current_user_in_a_host_route, 503, 500, id="current-user-in-a-host-route"),
    pytest.param(a_bearer_person_path, 503, 500, id="bearer-person-path"),
    pytest.param(a_sign_in_callback, 503, 500, id="sign-in-callback"),
    pytest.param(a_logout, 503, 500, id="logout"),
    pytest.param(a_back_channel_logout, 400, 400, id="back-channel-logout"),
]


@pytest.mark.parametrize(("entry", "outage_status", "_bug_status"), ENTRIES)
def test_stack_16_a_store_outage_answers_503_with_retry_after_and_no_trace_of_the_failure(
    entry: Callable[..., tuple[HostWorld, Httpx2Response]],
    outage_status: int,
    _bug_status: int,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """STACK-16, STACK-17, STACK-18, STACK-20, STACK-22."""
    world, response = entry(a_store_outage(), raising=True)

    assert response.status_code == outage_status
    assert SECRET not in response.text
    assert world.routes_ran == []
    assert [name for name in set_cookies(response) if not is_cleared(response, name)] == []
    assert [record.getMessage() for record in caplog.records if record.exc_info] == []
    if outage_status == 503:
        assert response.headers["retry-after"] == "5"
        assert response.json() == {"detail": "Store unavailable"}
    else:
        assert response.content == b""


@pytest.mark.parametrize(("entry", "_outage_status", "bug_status"), ENTRIES)
def test_stack_21_a_store_bug_stays_a_loud_failure(
    entry: Callable[..., tuple[HostWorld, Httpx2Response]],
    _outage_status: int,
    bug_status: int,
) -> None:
    """STACK-21."""
    world, response = entry(a_store_bug(), raising=False)

    assert response.status_code == bug_status
    if bug_status == 400:
        assert response.content == b""
    assert "retry-after" not in response.headers
    assert SECRET not in response.text
    assert world.routes_ran == []


def test_stack_19_the_callback_clears_the_pending_login_cookie_it_consumed() -> None:
    """STACK-19."""
    world = a_host_world(A_MEMBER)
    host = a_host(world)
    started = host.client.get(START_PATH, headers=forwarded_by_the_proxy())
    [pending_cookie] = host.client.cookies
    query = world.sign_in_at_issuer(started.headers["location"])
    world.sign_in.entry_failure = a_store_outage()

    response = host.client.get(f"{CALLBACK_PATH}?{query}", headers=forwarded_by_the_proxy())

    assert (response.status_code, is_cleared(response, pending_cookie)) == (503, True)


def test_stack_19_the_logout_clears_no_session_cookie_so_it_can_be_retried() -> None:
    """STACK-19."""
    world, response = a_logout(a_store_outage(), raising=True)

    assert (response.status_code, set_cookies(response)) == (503, {})
    assert world.sessions.record is not None


def test_stack_16_a_host_route_that_cannot_reach_its_own_store_answers_503() -> None:
    """STACK-16, STACK-18."""
    host = the_host_driven(a_host(a_signed_in_world()), raising=True)

    response = host.client.get(OWN_STORE_PATH, headers=forwarded_by_the_proxy())

    assert (response.status_code, response.json()) == (
        503,
        {"detail": "Store unavailable"},
    )


def test_stack_17_an_outage_after_the_response_started_is_not_answered_twice() -> None:
    """STACK-17."""
    host = the_host_driven(a_host(a_signed_in_world()), raising=True)

    with pytest.raises(StoreUnavailableError):
        host.client.get(STREAM_PATH, headers=forwarded_by_the_proxy())


def test_log_08_an_outage_logs_one_failed_and_one_recovered_line_with_the_refused_count(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """LOG-08."""
    world = a_signed_in_world()
    host = the_host_driven(a_host(world), raising=True)
    headers = {**forwarded_by_the_proxy(), **world.signed_cookie()}
    caplog.set_level(logging.INFO)
    world.sessions.load_failure = a_store_outage()
    refused = [host.client.get(ME_PATH, headers=headers) for _ in range(3)]
    host.client.get(API_PATH, headers=forwarded_by_the_proxy())
    lines_during_the_outage = lines_of(
        caplog, STORE_OUTAGE_FAILED_EVENT, STORE_OUTAGE_RECOVERED_EVENT
    )

    world.sessions.load_failure = None
    recovered = host.client.get(ME_PATH, headers=headers)
    lines = lines_of(caplog, STORE_OUTAGE_FAILED_EVENT, STORE_OUTAGE_RECOVERED_EVENT)

    assert [response.status_code for response in refused] == [503, 503, 503]
    assert [(record.levelname, record.getMessage()) for record in lines_during_the_outage] == [
        ("ERROR", STORE_OUTAGE_FAILED_EVENT)
    ]
    assert recovered.status_code == 200
    failed_line, recovered_line = lines
    assert fields_of(failed_line) == {"error_type": "StoreUnavailableError"}
    assert failed_line.exc_info is None
    assert (recovered_line.levelname, recovered_line.getMessage(), fields_of(recovered_line)) == (
        "INFO",
        STORE_OUTAGE_RECOVERED_EVENT,
        {"refused_count": 3},
    )
    assert SECRET not in caplog.text


def _lines_of(caplog: pytest.LogCaptureFixture) -> list[tuple[str, dict[str, object]]]:
    return [
        (record.getMessage(), fields_of(record))
        for record in lines_of(caplog, STORE_OUTAGE_FAILED_EVENT, STORE_OUTAGE_RECOVERED_EVENT)
    ]


def test_log_08_an_answer_without_an_outage_logs_nothing(caplog: pytest.LogCaptureFixture) -> None:
    """LOG-08."""
    world = a_signed_in_world()
    host = the_host_driven(a_host(world), raising=True)
    caplog.set_level(logging.INFO)

    answered = host.client.get(
        ME_PATH, headers={**forwarded_by_the_proxy(), **world.signed_cookie()}
    )

    assert answered.status_code == 200
    assert _lines_of(caplog) == []


def test_log_08_a_second_outage_after_a_recovery_logs_failed_and_recovered_again(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """LOG-08."""
    world = a_signed_in_world()
    host = the_host_driven(a_host(world), raising=True)
    headers = {**forwarded_by_the_proxy(), **world.signed_cookie()}
    caplog.set_level(logging.INFO)

    for failing in (True, False, True, False):
        world.sessions.load_failure = a_store_outage() if failing else None
        host.client.get(ME_PATH, headers=headers)

    assert _lines_of(caplog) == [
        (STORE_OUTAGE_FAILED_EVENT, {"error_type": "StoreUnavailableError"}),
        (STORE_OUTAGE_RECOVERED_EVENT, {"refused_count": 1}),
        (STORE_OUTAGE_FAILED_EVENT, {"error_type": "StoreUnavailableError"}),
        (STORE_OUTAGE_RECOVERED_EVENT, {"refused_count": 1}),
    ]


def test_log_08_concurrent_requests_refused_by_the_store_open_one_outage_and_all_count(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """LOG-08."""
    world = a_signed_in_world()
    host = the_host_driven(a_host(world), raising=True)
    headers = {**forwarded_by_the_proxy(), **world.signed_cookie()}
    caplog.set_level(logging.INFO)
    workers = 8
    reach_the_store_together = Barrier(workers, timeout=10)
    # anyio 4.0 imports its asyncio backend on first use without a lock, so concurrent first
    # requests of a process can see it half imported; one request beforehand loads it.
    assert host.client.get(ME_PATH, headers=headers).status_code == 200

    world.sessions.before_load = reach_the_store_together.wait
    world.sessions.load_failure = a_store_outage()
    answers: list[int] = []

    def request() -> None:
        answers.append(host.client.get(ME_PATH, headers=headers).status_code)

    threads = [Thread(target=request) for _ in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    world.sessions.before_load = None
    world.sessions.load_failure = None
    host.client.get(ME_PATH, headers=headers)

    assert answers == [503] * workers
    assert _lines_of(caplog) == [
        (STORE_OUTAGE_FAILED_EVENT, {"error_type": "StoreUnavailableError"}),
        (STORE_OUTAGE_RECOVERED_EVENT, {"refused_count": workers}),
    ]


def test_log_08_the_failed_line_names_the_class_of_the_cause_when_there_is_one(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """LOG-08."""
    world = a_signed_in_world()
    host = the_host_driven(a_host(world), raising=True)
    caplog.set_level(logging.INFO)
    failure = a_store_outage()
    failure.__cause__ = ConnectionRefusedError(SECRET)
    world.sessions.load_failure = failure

    host.client.get(ME_PATH, headers={**forwarded_by_the_proxy(), **world.signed_cookie()})

    assert _lines_of(caplog) == [
        (STORE_OUTAGE_FAILED_EVENT, {"error_type": "ConnectionRefusedError"})
    ]
    assert SECRET not in caplog.text


@pytest.mark.parametrize(
    "failure",
    [a_store_bug, a_session_store_error],
    ids=["a-bug", "a-session-store-error"],
)
def test_log_08_a_failure_that_is_no_outage_opens_none_and_stays_a_500(
    failure: Callable[[], Exception], caplog: pytest.LogCaptureFixture
) -> None:
    """LOG-08."""
    world = a_signed_in_world()
    host = the_host_driven(a_host(world), raising=False)
    caplog.set_level(logging.INFO)
    world.sessions.load_failure = failure()

    response = host.client.get(
        ME_PATH, headers={**forwarded_by_the_proxy(), **world.signed_cookie()}
    )

    assert response.status_code == 500
    assert _lines_of(caplog) == []


@pytest.mark.parametrize(
    ("opened_first", "lines_at_the_end"),
    [
        pytest.param(False, [], id="no-outage-open"),
        pytest.param(
            True,
            [
                (STORE_OUTAGE_FAILED_EVENT, {"error_type": "StoreUnavailableError"}),
                (STORE_OUTAGE_RECOVERED_EVENT, {"refused_count": 1}),
            ],
            id="an-outage-open",
        ),
    ],
)
def test_log_08_an_outage_the_exit_of_the_host_suppresses_opens_none_and_closes_none(
    opened_first: bool,
    lines_at_the_end: list[tuple[str, dict[str, object]]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """LOG-08."""
    world = a_signed_in_world()
    host_transaction = _HostTransaction(world.sessions.in_transaction)
    host = the_host_driven(a_host(world, sessions=host_transaction), raising=False)
    headers = {**forwarded_by_the_proxy(), **world.signed_cookie()}
    caplog.set_level(logging.INFO)
    world.sessions.load_failure = a_store_outage()
    if opened_first:
        host.client.get(ME_PATH, headers=headers)
    lines_before = _lines_of(caplog)

    host_transaction.swallowing = True
    suppressed = host.client.get(ME_PATH, headers=headers)
    lines_after_the_suppressed_exit = _lines_of(caplog)
    host_transaction.swallowing = False
    world.sessions.load_failure = None
    host.client.get(ME_PATH, headers=headers)

    assert suppressed.status_code != 503
    assert lines_after_the_suppressed_exit == lines_before
    assert _lines_of(caplog) == lines_at_the_end


def test_log_08_each_handle_keeps_its_own_outage(caplog: pytest.LogCaptureFixture) -> None:
    """LOG-08."""
    first_world, second_world = a_signed_in_world(), a_signed_in_world()
    first = the_host_driven(a_host(first_world), raising=True)
    second = the_host_driven(a_host(second_world), raising=True)
    caplog.set_level(logging.INFO)
    first_world.sessions.load_failure = a_store_outage()
    first.client.get(ME_PATH, headers={**forwarded_by_the_proxy(), **first_world.signed_cookie()})

    second.client.get(ME_PATH, headers={**forwarded_by_the_proxy(), **second_world.signed_cookie()})
    lines_after_the_second_answer = _lines_of(caplog)
    first_world.sessions.load_failure = None
    first.client.get(ME_PATH, headers={**forwarded_by_the_proxy(), **first_world.signed_cookie()})

    assert [name for name, _fields in lines_after_the_second_answer] == [STORE_OUTAGE_FAILED_EVENT]
    assert _lines_of(caplog) == [
        (STORE_OUTAGE_FAILED_EVENT, {"error_type": "StoreUnavailableError"}),
        (STORE_OUTAGE_RECOVERED_EVENT, {"refused_count": 1}),
    ]


@pytest.mark.parametrize(
    "entry",
    [a_bearer_person_path, a_sign_in_callback, a_logout, a_back_channel_logout],
    ids=["bearer-person-path", "sign-in-callback", "logout", "back-channel-logout"],
)
def test_log_08_an_outage_at_the_entry_of_a_transaction_opens_one(
    entry: Callable[..., tuple[HostWorld, Httpx2Response]], caplog: pytest.LogCaptureFixture
) -> None:
    """LOG-08."""
    caplog.set_level(logging.INFO)

    entry(a_store_outage(), raising=True)

    assert [name for name, _fields in _lines_of(caplog)] == [STORE_OUTAGE_FAILED_EVENT]


def test_log_08_a_failing_bug_does_not_end_an_outage(caplog: pytest.LogCaptureFixture) -> None:
    """LOG-08."""
    world = a_signed_in_world()
    host = the_host_driven(a_host(world), raising=False)
    headers = {**forwarded_by_the_proxy(), **world.signed_cookie()}
    caplog.set_level(logging.INFO)
    world.sessions.load_failure = a_store_outage()
    host.client.get(ME_PATH, headers=headers)
    world.sessions.load_failure = a_store_bug()

    bug = host.client.get(ME_PATH, headers=headers)
    lines_after_the_bug = _lines_of(caplog)
    world.sessions.load_failure = None
    host.client.get(ME_PATH, headers=headers)

    assert bug.status_code == 500
    assert [name for name, _fields in lines_after_the_bug] == [STORE_OUTAGE_FAILED_EVENT]
    assert _lines_of(caplog)[1] == (STORE_OUTAGE_RECOVERED_EVENT, {"refused_count": 1})


@pytest.mark.parametrize("where", ["body", "exit"])
def test_log_08_an_outage_in_the_body_or_at_the_exit_of_a_transaction_opens_one(
    where: str, caplog: pytest.LogCaptureFixture
) -> None:
    """LOG-08."""
    world = a_signed_in_world()
    host = the_host_driven(a_host(world), raising=True)
    caplog.set_level(logging.INFO)
    if where == "body":
        world.sessions.load_failure = a_store_outage()
    else:
        world.sessions.commit_failure = a_store_outage()

    response = host.client.get(
        ME_PATH, headers={**forwarded_by_the_proxy(), **world.signed_cookie()}
    )

    assert response.status_code == 503
    assert [name for name, _fields in _lines_of(caplog)] == [STORE_OUTAGE_FAILED_EVENT]


def test_log_08_a_clean_sign_in_transaction_ends_an_outage_the_session_gate_opened(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """LOG-08."""
    world = a_signed_in_world()
    host = the_host_driven(a_host(world), raising=True)
    caplog.set_level(logging.INFO)
    world.sessions.load_failure = a_store_outage()
    host.client.get(ME_PATH, headers={**forwarded_by_the_proxy(), **world.signed_cookie()})
    world.sessions.load_failure = None

    started = host.client.get(START_PATH, headers=forwarded_by_the_proxy())
    query = world.sign_in_at_issuer(started.headers["location"])
    callback = host.client.get(f"{CALLBACK_PATH}?{query}", headers=forwarded_by_the_proxy())

    assert callback.status_code == 303
    assert [name for name, _fields in _lines_of(caplog)] == [
        STORE_OUTAGE_FAILED_EVENT,
        STORE_OUTAGE_RECOVERED_EVENT,
    ]


def test_stack_18_a_host_inside_entry_that_cannot_reach_its_store_answers_503() -> None:
    """STACK-18."""
    world = a_signed_in_world()
    host = the_host_driven(a_host(world, inside=(Middleware(_CannotReachItsStore),)), raising=True)

    response = host.client.get(API_PATH, headers=forwarded_by_the_proxy())

    assert (response.status_code, response.headers.get("retry-after")) == (503, "5")
    assert world.routes_ran == []


@pytest.mark.parametrize(("entry", "_outage_status", "_bug_status"), ENTRIES)
def test_stack_21_a_store_bug_reaches_the_server_with_its_traceback(
    entry: Callable[..., tuple[HostWorld, Httpx2Response]],
    _outage_status: int,
    _bug_status: int,
) -> None:
    """STACK-21."""
    store_bug = a_store_bug()

    with pytest.raises(RuntimeError, match="the statement failed"):
        entry(store_bug, raising=True)


def test_stack_22_a_callback_that_failed_is_not_replayed_and_a_retry_signs_nobody_in() -> None:
    """STACK-22."""
    world = a_host_world(A_MEMBER)
    host = a_host(world, sign_in=SignInFailingItsFirstEntry(world.sign_in, a_store_outage()))
    started = host.client.get(START_PATH, headers=forwarded_by_the_proxy())
    callback = f"{CALLBACK_PATH}?{world.sign_in_at_issuer(started.headers['location'])}"

    failed = host.client.get(callback, headers=forwarded_by_the_proxy())

    assert (failed.status_code, world.sessions.record) == (503, None)

    retried = host.client.get(callback, headers=forwarded_by_the_proxy())

    assert (retried.status_code, world.sessions.record) == (403, None)


def test_stack_23_a_websocket_handshake_raises_the_outage_to_the_host() -> None:
    """STACK-23."""
    world = a_signed_in_world()
    host = a_host(world)
    world.sessions.load_failure = a_store_outage()
    handshake = {**forwarded_by_the_proxy(), **world.signed_cookie(), "origin": ALLOWED_ORIGIN}

    with (
        pytest.raises(StoreUnavailableError),
        host.client.websocket_connect(WEBSOCKET_PATH, headers=handshake),
    ):
        pass


def test_stack_23_an_outside_entry_that_cannot_reach_its_store_gets_no_503() -> None:
    """STACK-23."""
    world = a_signed_in_world()
    outside = (Middleware(_CannotReachItsStore),)
    host = the_host_driven(a_host(world, outside=outside), raising=True)

    with pytest.raises(StoreUnavailableError):
        host.client.get(API_PATH, headers=forwarded_by_the_proxy())


@BOTH_READS
def test_stack_23_a_background_read_raises_the_outage_to_its_caller(
    read: Callable[..., object],
) -> None:
    """STACK-23."""
    arrangement = an_arrangement()
    arrangement.sessions.load_failure = a_store_outage()

    with pytest.raises(StoreUnavailableError):
        read(arrangement, arrangement.sessions.in_transaction)
