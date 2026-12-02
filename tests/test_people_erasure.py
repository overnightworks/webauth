"""The people routes: the erasure of one person (PEOPLE-07 to PEOPLE-11, PEOPLE-H4 to PEOPLE-H6).

Each test names the PEOPLE rule of `docs/host-contract.md` it proves. The wire shapes are
platform's `docs/people.md`.
"""

from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import PurePosixPath
from threading import RLock, get_ident
from typing import TYPE_CHECKING, Any

import anyio
import anyio.from_thread
import anyio.lowlevel
import pytest
from fastapi import Request, Response

from tests.support.gate_arrangement import assert_answers_no_store
from tests.support.log_records import fields_of
from tests.support.oidc_login_host import LOGIN_GROUP
from tests.support.people_arrangement import (
    OPERATOR_SUBJECT,
    PERSON,
    HoldingsInMemory,
    HoldingsOneErasureAtATime,
    PeopleHost,
    SignInFailingItsFirstEntry,
    a_people_host,
    a_people_host_in_process,
    a_people_host_over,
    a_world_with_two_sessions_of_the_person,
    an_admin_token,
    erase_path,
)
from tests.support.postgres_arrangement import PostgresHost, a_stored_session
from tests.support.web_auth_host_arrangement import (
    a_host_world,
    the_routes_of_with_a_catch_all,
)
from tests.support.webauth_arrangement import RecordingAuditSink
from webauth.ports import (
    AccountKind,
    ErasureIncomplete,
    KindCount,
    Leftover,
    OthersAction,
    OthersCount,
    PersonCounts,
    StoreUnavailableError,
)
from webauth.single_process_stores import SingleProcessStores

if TYPE_CHECKING:
    from collections.abc import Callable

    from anyio import CancelScope

    from tests.support.web_auth_host_arrangement import HostWorld

UNKNOWN_SUBJECT = "a-subject-no-account-has"
WAIT_SECONDS = 10
SONGS = PersonCounts(
    kinds=(KindCount("song", 3),),
    affects_others=(OthersCount("playlist_entry", 2, OthersAction.DELETE),),
)
SONGS_ON_THE_WIRE = {
    "kinds": [{"kind": "song", "count": 3}],
    "affects_others": [{"kind": "playlist_entry", "count": 2, "action": "delete"}],
}


def _an_erasure_body(
    sessions: int, *, dry_run: bool, subject: str = PERSON.id, **more: object
) -> dict[str, object]:
    """The body platform's contract gives, over `SONGS`, with `sessions` under the first kind."""
    return {
        "people_erasure": 1,
        "app": "lab",
        "subject": subject,
        "dry_run": dry_run,
        "kinds": [{"kind": "session", "count": sessions}, *SONGS_ON_THE_WIRE["kinds"]],
        "affects_others": SONGS_ON_THE_WIRE["affects_others"],
        **more,
    }


def _a_host_holding_songs(world: HostWorld | None = None) -> PeopleHost:
    return a_people_host(
        world or a_world_with_two_sessions_of_the_person(), HoldingsInMemory(counts=SONGS)
    )


def _sessions_of_the_person(host: PeopleHost) -> int:
    return len(host.world.sessions.sessions_of(PERSON.id))


def test_people_08_a_dry_run_counts_the_person_and_changes_nothing() -> None:
    """PEOPLE-08: it counts the sessions and asks `census`, and never enters `stop_work`."""
    host = _a_host_holding_songs()

    response = host.erasing(PERSON.id, "dry_run=true")

    assert response.status_code == 200
    assert response.json() == _an_erasure_body(2, dry_run=True)
    assert_answers_no_store(response)
    assert host.holdings.call_names == ["census"]
    assert _sessions_of_the_person(host) == 2


def test_people_08_a_dry_run_lists_running_work_as_a_kind_and_never_answers_409() -> None:
    """PEOPLE-08: running work is a kind of `census`, and a dry run never waits for it."""
    holdings = HoldingsInMemory(
        counts=PersonCounts(kinds=(KindCount("render", 1),), affects_others=())
    )
    holdings.busy = (KindCount("render", 1),)
    host = a_people_host(a_world_with_two_sessions_of_the_person(), holdings)

    response = host.erasing(PERSON.id, "dry_run=true")

    assert response.status_code == 200
    assert [kind["kind"] for kind in response.json()["kinds"]] == ["session", "render"]
    assert holdings.call_names == ["census"]


def test_people_08_the_session_read_and_census_run_in_one_worker_thread_after_the_entry() -> None:
    """PEOPLE-08, PEOPLE-H9: one worker call, and a host that takes its own sign-in lock in
    `census` is not nested in the frame's entry."""
    world = a_world_with_two_sessions_of_the_person()
    holdings = HoldingsInMemory()

    def the_hosts_own_entry() -> None:
        with world.sign_in():
            pass

    holdings.before["census"] = the_hosts_own_entry
    host = a_people_host(world, holdings)

    response = host.erasing(PERSON.id, "dry_run=true")

    (census_thread,) = [thread for name, thread in holdings.calls if name == "census"]
    read_threads = {thread for name, thread in world.sessions.events if name == "summaries"}
    assert response.status_code == 200
    assert read_threads == {census_thread}


@pytest.mark.parametrize("query", ["", "dry_run=false"], ids=["dry-run-absent", "dry-run-false"])
def test_people_09_a_real_erasure_ends_the_sessions_before_the_host_erases(query: str) -> None:
    """PEOPLE-07, PEOPLE-09, PEOPLE-10: `stop_work`, the session end, `erase`, the block lifted;
    the body counts the sessions first and has no `leftover`."""
    world = a_world_with_two_sessions_of_the_person()
    holdings = HoldingsInMemory(counts=SONGS)
    sessions_seen_by_erase: list[int] = []
    holdings.before["erase"] = lambda: sessions_seen_by_erase.append(
        len(world.sessions.sessions_of(PERSON.id))
    )
    host = a_people_host(world, holdings)

    response = host.erasing(PERSON.id, query)

    assert response.status_code == 200
    assert response.json() == _an_erasure_body(2, dry_run=False)
    assert_answers_no_store(response)
    assert holdings.call_names == ["stop_work", "erase", "release"]
    assert sessions_seen_by_erase == [0]
    assert holdings.blocking == 0


def test_people_10_an_unknown_subject_is_erased_to_zeros_and_no_account_is_created() -> None:
    """PEOPLE-03, PEOPLE-10, PEOPLE-H1: no session is counted and the lookup creates nothing."""
    world = a_host_world(PERSON)
    host = a_people_host(world)

    response = host.erasing(UNKNOWN_SUBJECT)

    assert response.status_code == 200
    assert response.json() == {
        "people_erasure": 1,
        "app": "lab",
        "subject": UNKNOWN_SUBJECT,
        "dry_run": False,
        "kinds": [{"kind": "session", "count": 0}],
        "affects_others": [],
    }
    assert [world.accounts.get(subject) for subject in (UNKNOWN_SUBJECT, OPERATOR_SUBJECT)] == [
        None,
        None,
    ]


def test_people_10_a_dry_run_after_a_complete_erasure_reads_zero() -> None:
    """PEOPLE-10, PEOPLE-H2: the repeat finds nothing that still names the person."""
    host = _a_host_holding_songs()
    host.erasing(PERSON.id)

    response = host.erasing(PERSON.id, "dry_run=true")

    assert response.json() == {
        "people_erasure": 1,
        "app": "lab",
        "subject": PERSON.id,
        "dry_run": True,
        "kinds": [{"kind": "session", "count": 0}],
        "affects_others": [],
    }


@pytest.mark.parametrize(
    "query",
    [
        "dry_run=maybe",
        "dry_run=1",
        "dry_run=True",
        "dry_run=",
        "dry_run=true&dry_run=true",
        "dry_run=true&dry_run=false",
    ],
)
def test_people_07_a_dry_run_that_is_not_exactly_true_or_false_answers_422_and_calls_nothing(
    query: str,
) -> None:
    """PEOPLE-07: no host method is called and the sessions stay."""
    host = _a_host_holding_songs()

    response = host.erasing(PERSON.id, query)

    assert response.status_code == 422
    assert_answers_no_store(response)
    assert host.holdings.calls == []
    assert _sessions_of_the_person(host) == 2


def test_people_07_a_caller_the_gate_refuses_is_answered_before_the_dry_run_is_read() -> None:
    """PEOPLE-03, PEOPLE-07: a valid token of a non-admin answers 403, not 422."""
    host = _a_host_holding_songs()
    token = an_admin_token(host.world, groups=[str(LOGIN_GROUP)])

    response = host.erasing(
        PERSON.id, "dry_run=maybe", headers={"authorization": f"Bearer {token}"}
    )

    assert response.status_code == 403
    assert host.holdings.calls == []


def test_people_03_the_erase_route_admits_no_caller_without_a_token() -> None:
    """PEOPLE-03: no token answers 401 `no-store`, and nothing is called or ended."""
    host = _a_host_holding_songs()

    response = host.erasing(PERSON.id, headers={})

    assert response.status_code == 401
    assert_answers_no_store(response)
    assert host.holdings.calls == []
    assert _sessions_of_the_person(host) == 2


def test_people_01_an_earlier_catch_all_route_does_not_shadow_the_erase_route() -> None:
    """PEOPLE-01: the erase route answers ahead of every route the host registered before."""
    world = a_world_with_two_sessions_of_the_person()
    host = a_people_host(world, routes=the_routes_of_with_a_catch_all(world))

    response = host.erasing(PERSON.id, "dry_run=true")

    assert response.json()["people_erasure"] == 1


def test_people_01_the_erase_route_answers_delete_only() -> None:
    """PEOPLE-01: a `GET` of the person's path answers 405 and calls nothing."""
    host = _a_host_holding_songs()
    headers = {"authorization": f"Bearer {an_admin_token(host.world)}"}

    response = host.composed.client.get(erase_path(PERSON.id), headers=headers)

    assert response.status_code == 405
    assert host.holdings.calls == []


LEFTOVER = Leftover("song_file", 2, PurePosixPath("people/internal-id/songs"))


@pytest.mark.parametrize(
    ("leftover", "on_the_wire"),
    [
        pytest.param(
            (LEFTOVER,),
            [{"kind": "song_file", "count": 2, "path": "people/internal-id/songs"}],
            id="a-leftover-it-names",
        ),
        pytest.param((), [], id="a-leftover-it-cannot-name"),
    ],
)
def test_people_10_an_incomplete_erasure_answers_500_with_the_body_and_the_leftover(
    leftover: tuple[Leftover, ...], on_the_wire: list[dict[str, object]]
) -> None:
    """PEOPLE-10: the same body plus `leftover`, which is `[]` when nothing is named."""
    host = _a_host_holding_songs()
    host.holdings.outcome = ErasureIncomplete(SONGS, leftover)

    response = host.erasing(PERSON.id)

    assert response.status_code == 500
    assert response.json() == _an_erasure_body(2, dry_run=False, leftover=on_the_wire)
    assert_answers_no_store(response)
    assert host.holdings.blocking == 0


def test_people_10_a_repeat_after_an_incomplete_erasure_finishes_it() -> None:
    """PEOPLE-10: the repeat answers 200 without a `leftover` key."""
    host = _a_host_holding_songs()
    host.holdings.outcome = ErasureIncomplete(SONGS, (LEFTOVER,))
    host.erasing(PERSON.id)
    host.holdings.outcome = None

    response = host.erasing(PERSON.id)

    assert response.status_code == 200
    assert "leftover" not in response.json()


def test_people_09_busy_work_answers_409_with_retry_after_and_changes_nothing() -> None:
    """PEOPLE-09: the 409 names the busy kinds, the sessions stay, `erase` is not called and the
    block is lifted."""
    host = _a_host_holding_songs()
    host.holdings.busy = (KindCount("render", 2),)

    response = host.erasing(PERSON.id)

    assert response.status_code == 409
    assert response.headers["retry-after"] == "60"
    assert response.json() == {
        "people_erasure": 1,
        "app": "lab",
        "subject": PERSON.id,
        "busy": [{"kind": "render", "count": 2}],
    }
    assert_answers_no_store(response)
    assert host.holdings.call_names == ["stop_work", "release"]
    assert host.holdings.blocking == 0
    assert _sessions_of_the_person(host) == 2


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(RuntimeError("boom"), id="a-failure"),
        pytest.param(StoreUnavailableError("down"), id="a-store-lost-after-the-block-began"),
    ],
)
def test_people_11_a_failing_session_step_answers_the_plain_500_and_a_repeat_completes(
    failure: Exception,
) -> None:
    """PEOPLE-11: `erase` is not called, the block is lifted, and since work was blocked the
    answer is never the 503 that promises nothing changed."""
    host = _a_host_holding_songs()
    host.world.sign_in.entry_failure = failure

    response = host.erasing(PERSON.id)

    assert response.status_code == 500
    assert_answers_no_store(response)
    assert host.holdings.call_names == ["stop_work", "release"]
    assert host.holdings.blocking == 0
    host.world.sign_in.entry_failure = None
    assert host.erasing(PERSON.id).status_code == 200
    assert _sessions_of_the_person(host) == 0


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(RuntimeError("boom"), id="a-failure"),
        pytest.param(StoreUnavailableError("down"), id="a-store-lost-mid-erasure"),
    ],
)
def test_people_11_a_failing_erase_answers_the_plain_500_leaves_the_sessions_ended_and_a_repeat_completes(  # noqa: E501
    failure: Exception,
) -> None:
    """PEOPLE-11: the block is lifted, and a store lost mid-erasure answers 500, never 503."""
    host = _a_host_holding_songs()
    host.holdings.failures["erase"] = failure

    response = host.erasing(PERSON.id)

    assert response.status_code == 500
    assert_answers_no_store(response)
    assert host.holdings.blocking == 0
    assert _sessions_of_the_person(host) == 0
    del host.holdings.failures["erase"]
    assert host.erasing(PERSON.id).json() == _an_erasure_body(0, dry_run=False)


@pytest.mark.parametrize(
    ("failure", "status"),
    [
        pytest.param(RuntimeError("boom"), 500, id="a-failure-is-the-plain-500"),
        pytest.param(StoreUnavailableError("down"), 503, id="a-store-lost-before-any-block-is-503"),
    ],
)
def test_people_11_a_stop_work_that_fails_on_entry_ends_and_erases_nothing(
    failure: Exception, status: int
) -> None:
    """PEOPLE-11, PEOPLE-H4: the 503 is answered only while no work was blocked."""
    host = _a_host_holding_songs()
    host.holdings.failures["stop_work"] = failure

    response = host.erasing(PERSON.id)

    assert response.status_code == status
    assert_answers_no_store(response)
    assert host.holdings.call_names == ["stop_work"]
    assert _sessions_of_the_person(host) == 2


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(RuntimeError("boom"), id="a-failure"),
        pytest.param(StoreUnavailableError("down"), id="a-store-lost-while-lifting-the-block"),
    ],
)
def test_people_11_a_stop_work_exit_that_fails_after_a_complete_erasure_answers_the_plain_500(
    failure: Exception,
) -> None:
    """PEOPLE-11: nothing is left, so a dry run reads zero."""
    host = _a_host_holding_songs()
    host.holdings.failures["release"] = failure

    response = host.erasing(PERSON.id)

    assert response.status_code == 500
    assert_answers_no_store(response)
    assert host.holdings.call_names == ["stop_work", "erase", "release"]
    del host.holdings.failures["release"]
    assert host.erasing(PERSON.id, "dry_run=true").json()["kinds"] == [
        {"kind": "session", "count": 0}
    ]


@pytest.mark.parametrize(
    ("failure", "status"),
    [
        pytest.param(RuntimeError("boom"), 500, id="a-failure"),
        pytest.param(StoreUnavailableError("down"), 503, id="a-store-lost"),
    ],
)
def test_people_11_a_census_that_fails_in_a_dry_run_changes_nothing(
    failure: Exception, status: int
) -> None:
    """PEOPLE-11, PEOPLE-08: a dry run changes nothing, so a store lost there is the 503."""
    host = _a_host_holding_songs()
    host.holdings.failures["census"] = failure

    response = host.erasing(PERSON.id, "dry_run=true")

    assert response.status_code == status
    assert_answers_no_store(response)
    assert _sessions_of_the_person(host) == 2


@pytest.mark.parametrize(
    ("query", "prepare", "fields"),
    [
        pytest.param(
            "dry_run=true", None, {"dry_run": True, "outcome": "ok", "sessions": 2}, id="dry-run"
        ),
        pytest.param("", None, {"dry_run": False, "outcome": "ok", "sessions": 2}, id="erased"),
        pytest.param(
            "",
            lambda holdings: setattr(holdings, "busy", (KindCount("render", 1),)),
            {"dry_run": False, "outcome": "refused"},
            id="busy",
        ),
        pytest.param(
            "",
            lambda holdings: setattr(holdings, "outcome", ErasureIncomplete(SONGS, ())),
            {"dry_run": False, "outcome": "failed"},
            id="incomplete",
        ),
        pytest.param(
            "",
            lambda holdings: holdings.failures.update(erase=RuntimeError("boom")),
            {"dry_run": False, "outcome": "failed", "error_type": "RuntimeError"},
            id="raised",
        ),
    ],
)
def test_people_13_each_erasure_writes_one_line_that_names_neither_subject_nor_caller(
    query: str,
    prepare: Callable[[HoldingsInMemory], object] | None,
    fields: dict[str, object],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """PEOPLE-13."""
    host = _a_host_holding_songs()
    if prepare is not None:
        prepare(host.holdings)
    caplog.set_level(logging.INFO)

    host.erasing(PERSON.id, query)

    lines = [record for record in caplog.records if record.name == "webauth.people"]
    assert [line.getMessage() for line in lines] == ["people_erasure.ended"]
    written = fields_of(lines[0])
    assert {name: written[name] for name in fields} == fields
    assert not [
        value
        for value in map(str, written.values())
        if PERSON.id in value or OPERATOR_SUBJECT in value or PERSON.username in value
    ]


def test_people_09_the_block_the_session_end_and_the_erase_share_one_thread() -> None:
    """PEOPLE-09, PEOPLE-H4: a thread-bound lock taken in `stop_work` is re-entered in `erase` and
    released at the exit, which would raise or block on another thread; the call runs off the
    event loop."""
    world = a_world_with_two_sessions_of_the_person()
    holdings = HoldingsInMemory()
    block = RLock()

    def reenter() -> None:
        assert block.acquire(blocking=False), "erase runs on another thread than stop_work"
        block.release()

    holdings.before.update({"stop_work": block.acquire, "erase": reenter, "release": block.release})
    host = a_people_host(world, holdings)
    event_loop_threads: list[int] = []

    @host.composed.app.middleware("http")
    async def note_the_event_loop_thread(request: Request, call_next: Any) -> Response:
        event_loop_threads.append(get_ident())
        return await call_next(request)

    response = host.erasing(PERSON.id)

    (session_end_thread,) = {
        thread for name, thread in world.sessions.events if name == "delete_for_user"
    }
    assert response.status_code == 200
    assert {thread for _name, thread in holdings.calls} == {session_end_thread}
    assert session_end_thread not in event_loop_threads


async def _erase_cancelled_when(
    host: PeopleHost, signal: threading.Event, *, then: Callable[[], object]
) -> bool:
    """Erase `PERSON` and cancel the request as soon as the host sets `signal`; `then` runs right
    after the cancel is requested. Whether the cancel was requested is answered."""
    headers = {"authorization": f"Bearer {an_admin_token(host.world)}"}

    async def cancel_on_the_signal(request: CancelScope) -> None:
        await anyio.to_thread.run_sync(signal.wait, WAIT_SECONDS)
        request.cancel()
        then()

    request = anyio.CancelScope()
    async with host.async_client() as client, anyio.create_task_group() as group:
        with request:
            group.start_soon(cancel_on_the_signal, request)
            await client.delete(erase_path(PERSON.id), headers=headers)
    return request.cancel_called


@pytest.mark.anyio
async def test_people_09_a_request_cancelled_while_stop_work_waits_still_erases_and_lifts() -> None:
    """PEOPLE-09, PEOPLE-H4: the call runs to its end, `erase` and the exit included."""
    host = _a_host_holding_songs()
    waiting = threading.Event()
    go_on = threading.Event()

    def wait_for_the_cancellation() -> None:
        waiting.set()
        go_on.wait(WAIT_SECONDS)

    host.holdings.before["stop_work"] = wait_for_the_cancellation

    cancel_was_requested = await _erase_cancelled_when(host, waiting, then=go_on.set)

    assert cancel_was_requested
    assert host.holdings.call_names == ["stop_work", "erase", "release"]
    assert host.holdings.blocking == 0
    assert _sessions_of_the_person(host) == 0


@pytest.mark.anyio
async def test_people_09_an_erase_that_awaits_through_the_event_loop_is_not_cancelled() -> None:
    """PEOPLE-09: a task `erase` starts with `anyio.from_thread.run` and that is in flight when the
    request is cancelled runs under the shield, so the awaited call finishes."""
    host = _a_host_holding_songs()
    awaited: list[str] = []
    in_flight = threading.Event()
    cancel_requested = anyio.Event()

    async def an_awaited_call() -> None:
        in_flight.set()
        await cancel_requested.wait()
        await anyio.lowlevel.checkpoint()
        awaited.append("finished")

    host.holdings.before["erase"] = lambda: anyio.from_thread.run(an_awaited_call)

    cancel_was_requested = await _erase_cancelled_when(host, in_flight, then=cancel_requested.set)

    assert cancel_was_requested
    assert awaited == ["finished"]
    assert host.holdings.call_names == ["stop_work", "erase", "release"]
    assert host.holdings.blocking == 0


def test_people_09_two_erasures_at_once_answer_200_and_409_and_a_dry_run_reads_zero() -> None:
    """PEOPLE-09, PEOPLE-H4: the second erasure meanwhile is busy, never a frame 500."""
    holdings = HoldingsOneErasureAtATime()
    holdings.counts = SONGS
    first_is_erasing = threading.Event()
    second_has_answered = threading.Event()

    def hold_the_first_erasure() -> None:
        first_is_erasing.set()
        second_has_answered.wait(WAIT_SECONDS)

    holdings.before["erase"] = hold_the_first_erasure
    host = a_people_host(a_world_with_two_sessions_of_the_person(), holdings)

    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(host.erasing, PERSON.id)
        assert first_is_erasing.wait(WAIT_SECONDS)
        second = host.erasing(PERSON.id)
        second_has_answered.set()
        first_answer = first.result(timeout=WAIT_SECONDS)

    assert (first_answer.status_code, second.status_code) == (200, 409)
    assert host.erasing(PERSON.id, "dry_run=true").json()["kinds"] == [
        {"kind": "session", "count": 0}
    ]


@pytest.mark.parametrize(
    "record",
    [
        pytest.param(lambda: KindCount("session", 1), id="a-kind-count-of-webauths-session-word"),
        pytest.param(lambda: KindCount("Song", 1), id="a-kind-that-is-not-lowercase"),
        pytest.param(lambda: KindCount("song", -1), id="a-negative-count"),
        pytest.param(lambda: KindCount("song", True), id="a-count-that-is-a-bool"),  # noqa: FBT003
        pytest.param(
            lambda: OthersCount("Playlist", 1, OthersAction.END), id="an-others-kind-not-lowercase"
        ),
        pytest.param(
            lambda: Leftover("file", 1, PurePosixPath("/data/people")), id="an-absolute-leftover"
        ),
        pytest.param(
            lambda: Leftover("file", 1, PurePosixPath("people/../other")),
            id="a-leftover-path-with-dot-dot",
        ),
        pytest.param(lambda: Leftover("file", 1, "people/x"), id="a-leftover-path-that-is-a-str"),  # type: ignore[arg-type]
    ],
)
def test_people_12_a_record_that_breaks_a_host_rule_is_refused_at_construction(
    record: Callable[[], object],
) -> None:
    """PEOPLE-12, PEOPLE-H5: the host's own tests fail before an irreversible erasure runs."""
    with pytest.raises(ValueError, match=r"\w"):
        record()


def _a_late_session_then_the_account_delete_in_process(stores: SingleProcessStores) -> None:
    with stores.transaction() as entry:
        a_stored_session(entry.sessions, PERSON.id)
    stores.accounts.delete(PERSON.id)


def test_people_h5_a_session_that_arises_after_the_session_step_does_not_outlive_the_account() -> (
    None
):
    """PEOPLE-H5: the single-process account store's `delete` removes it with the account."""
    stores = SingleProcessStores(audit=RecordingAuditSink())
    stores.accounts.create_for_subject(PERSON.id, PERSON.username, "user", AccountKind.PERSON)
    holdings = HoldingsInMemory()
    holdings.before["erase"] = lambda: _a_late_session_then_the_account_delete_in_process(stores)
    host = a_people_host_in_process(stores, holdings)

    response = host.erasing(PERSON.id)

    assert response.status_code == 200
    assert stores.sessions.summaries_for_user(PERSON.id) == ()


def test_people_h5_a_session_that_arises_after_the_session_step_does_not_outlive_the_account_in_postgres(  # noqa: E501
    host: PostgresHost,
) -> None:
    """PEOPLE-H5, PGSTORE-01: the host's account delete cascades to the late session."""
    host.accounts.create_for_subject(PERSON.id, PERSON.username, "user", AccountKind.PERSON)
    holdings = HoldingsInMemory()

    def a_late_session_then_the_account_delete() -> None:
        with host.transaction() as entry:
            a_stored_session(entry.sessions, PERSON.id)
        host.delete_account(PERSON.id)

    holdings.before["erase"] = a_late_session_then_the_account_delete
    people = a_people_host_over(host, holdings)

    response = people.erasing(PERSON.id)

    assert response.status_code == 200
    assert host.sessions.summaries_for_user(PERSON.id) == ()


def test_people_09_a_person_is_counted_and_erased_from_a_real_postgres_and_no_other_person(
    host: PostgresHost,
) -> None:
    """PEOPLE-08, PEOPLE-09, PEOPLE-10: a dry run keeps the sessions, the erasure ends the
    person's before `erase` and leaves another person's, and a second dry run reads zero."""
    host.accounts.create_for_subject(PERSON.id, PERSON.username, "user", AccountKind.PERSON)
    host.accounts.create_for_subject("other", "olga", "user", AccountKind.PERSON)
    for subject in (PERSON.id, PERSON.id, "other"):
        a_stored_session(host.sessions, subject)
    holdings = HoldingsInMemory(counts=SONGS)
    seen_by_erase: list[int] = []
    holdings.before["erase"] = lambda: seen_by_erase.append(
        len(host.sessions.summaries_for_user(PERSON.id))
    )
    people = a_people_host_over(host, holdings)

    dry_run = people.erasing(PERSON.id, "dry_run=true")
    kept = len(host.sessions.summaries_for_user(PERSON.id))
    erased = people.erasing(PERSON.id)
    again = people.erasing(PERSON.id, "dry_run=true")

    assert dry_run.json() == _an_erasure_body(2, dry_run=True)
    assert kept == 2
    assert erased.json() == _an_erasure_body(2, dry_run=False)
    assert seen_by_erase == [0]
    assert len(host.sessions.summaries_for_user("other")) == 1
    assert again.json()["kinds"][0] == {"kind": "session", "count": 0}


def test_people_11_a_session_step_that_fails_in_postgres_erases_nothing_and_a_repeat_completes(
    host: PostgresHost,
) -> None:
    """PEOPLE-11: the failed entry ends no session and `erase` is not called."""
    host.accounts.create_for_subject(PERSON.id, PERSON.username, "user", AccountKind.PERSON)
    a_stored_session(host.sessions, PERSON.id)
    holdings = HoldingsInMemory(counts=SONGS)
    people = a_people_host_over(
        host, holdings, sign_in=SignInFailingItsFirstEntry(host.transaction, RuntimeError("boom"))
    )

    failed = people.erasing(PERSON.id)
    kept = len(host.sessions.summaries_for_user(PERSON.id))
    repeated = people.erasing(PERSON.id)

    assert failed.status_code == 500
    assert kept == 1
    assert holdings.call_names == ["stop_work", "release", "stop_work", "erase", "release"]
    assert repeated.status_code == 200
    assert host.sessions.summaries_for_user(PERSON.id) == ()
