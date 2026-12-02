"""A host that mounts the people routes: its holdings, its admin token and the export it answers."""

from __future__ import annotations

import io
import json
import zipfile
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import Lock, get_ident
from typing import TYPE_CHECKING, Any

import httpx
from fastapi import FastAPI

from tests.support.account_arrangement import FakeUser
from tests.support.gate_arrangement import a_bearer_gate
from tests.support.oidc_login_host import ADMIN_GROUP, NOW
from tests.support.postgres_arrangement import (
    HostStoredKeyTransaction,
    PostgresHost,
    a_stored_session,
)
from tests.support.request_line_arrangement import TRUSTED_PEER
from tests.support.web_auth_host_arrangement import (
    ComposedHost,
    Composition,
    HostWorld,
    a_composed_host,
    a_composition,
    a_host_world,
    a_member_token,
)
from tests.support.webauth_arrangement import HTTPS_TEST_SERVER
from webauth.people import install_people_routes
from webauth.ports import ErasureIncomplete, HeldExport, KindCount, PersonCounts
from webauth.single_process_stores import SingleProcessStores
from webauth.web_auth import WebAuthStores

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from contextlib import AbstractContextManager

    from fastapi import Request
    from fastapi import Response as AppResponse
    from httpx import Response

    from webauth.middleware import BearerGate
    from webauth.ports import SignInStores, SignInTransaction
    from webauth.web_auth import WebAuth

PERSON = FakeUser(id="3f6c2a7e-0b1d-4e55-8a31-9c2d7e5b4a10", username="paula.person")
OPERATOR_SUBJECT = "0c1e7d52-6b34-4f08-9d12-5a8f3b7c1e66"


def export_path(subject: str) -> str:
    return f"/api/admin/people/{subject}/export"


def erase_path(subject: str, query: str = "") -> str:
    return f"/api/admin/people/{subject}" + (f"?{query}" if query else "")


class HoldingsInMemory:
    """A host's `PersonHoldings`: it holds `held` to export and `counts` to erase, and records
    each call with the thread it ran on.

    `failures` and `before` are keyed by the call that reaches them (`export`, `census`,
    `stop_work`, `erase`, and `release` for `stop_work`'s exit): the hook runs first, as a host
    that takes its own lock there does, then the failure is raised. `busy` is what `stop_work`
    yields; `blocking` counts the blocks that stand. A complete `erase` answers `counts` and
    leaves none; `outcome` answers instead, and an `ErasureIncomplete` leaves them."""

    def __init__(
        self, held: HeldExport | None = None, *, counts: PersonCounts | None = None
    ) -> None:
        self.held = held or HeldExport(data={}, withheld=())
        self.counts = counts or PersonCounts(kinds=(), affects_others=())
        self.busy: tuple[KindCount, ...] = ()
        self.outcome: PersonCounts | ErasureIncomplete | None = None
        self.failures: dict[str, Exception] = {}
        self.before: dict[str, Callable[[], object]] = {}
        self.blocking = 0
        self.exported: list[str] = []
        self.calls: list[tuple[str, int]] = []

    @property
    def threads(self) -> list[int]:
        return [thread for name, thread in self.calls if name == "export"]

    @property
    def call_names(self) -> list[str]:
        return [name for name, _thread in self.calls]

    def enter_the_sign_in_of(self, world: HostWorld, *, in_call: str) -> None:
        """As a host does that takes its own sign-in lock in `in_call`: enter and leave the
        world's sign-in transaction, which refuses to be entered from inside its own block."""

        def the_hosts_own_entry() -> None:
            with world.sign_in():
                pass

        self.before[in_call] = the_hosts_own_entry

    def export(self, subject: str) -> HeldExport:
        self.exported.append(subject)
        self._reach("export")
        return self.held

    def census(self, subject: str) -> PersonCounts:  # noqa: ARG002 - one person's holdings
        self._reach("census")
        return self.counts

    @contextmanager
    def stop_work(self, subject: str) -> Iterator[tuple[KindCount, ...]]:  # noqa: ARG002
        self._reach("stop_work")
        self.blocking += 1
        try:
            yield self.busy
        finally:
            self.blocking -= 1
            self._reach("release")

    def erase(self, subject: str) -> PersonCounts | ErasureIncomplete:  # noqa: ARG002
        self._reach("erase")
        outcome = self.outcome or self.counts
        if not isinstance(outcome, ErasureIncomplete):
            self.counts = PersonCounts(kinds=(), affects_others=())
        return outcome

    def _reach(self, name: str) -> None:
        self.calls.append((name, get_ident()))
        if name in self.before:
            self.before[name]()
        if name in self.failures:
            raise self.failures[name]


class HoldingsOneErasureAtATime(HoldingsInMemory):
    """Holdings whose `stop_work` blocks one person's erasure at a time, as a host with one lock
    does: a second erasure meanwhile yields the kind `erasure` as busy and blocks nothing."""

    def __init__(self) -> None:
        super().__init__()
        self._erasing = Lock()

    @contextmanager
    def stop_work(self, subject: str) -> Iterator[tuple[KindCount, ...]]:
        if not self._erasing.acquire(blocking=False):
            yield (KindCount("erasure", 1),)
            return
        try:
            with super().stop_work(subject) as busy:
                yield busy
        finally:
            self._erasing.release()


@dataclass
class PeopleHost:
    """A composed host with the people routes mounted, and what stands behind it."""

    composed: ComposedHost
    holdings: HoldingsInMemory

    @property
    def world(self) -> HostWorld:
        return self.composed.world

    def exporting(self, subject: str, *, headers: dict[str, str] | None = None) -> Response:
        """`GET` the export of `subject` as the operator holds an admin token for it, unless
        `headers` say otherwise."""
        if headers is None:
            headers = {"authorization": f"Bearer {an_admin_token(self.world)}"}
        return self.composed.client.get(export_path(subject), headers=headers)

    def noting_the_event_loop_threads(self) -> list[int]:
        """Record the thread of the event loop on each request from now on, in the list answered."""
        event_loop_threads: list[int] = []

        @self.composed.app.middleware("http")
        async def note_the_event_loop_thread(request: Request, call_next: Any) -> AppResponse:
            event_loop_threads.append(get_ident())
            return await call_next(request)

        return event_loop_threads

    def async_client(self) -> httpx.AsyncClient:
        """A client that drives the app in the caller's event loop, so a test can cancel a
        request."""
        transport = httpx.ASGITransport(app=self.composed.app, client=(TRUSTED_PEER, 55000))
        return httpx.AsyncClient(transport=transport, base_url=HTTPS_TEST_SERVER)

    def erasing(
        self, subject: str, query: str = "", *, headers: dict[str, str] | None = None
    ) -> Response:
        """`DELETE` the person `subject` with the raw `query` string, as the operator holds an
        admin token for it, unless `headers` say otherwise."""
        if headers is None:
            headers = {"authorization": f"Bearer {an_admin_token(self.world)}"}
        return self.composed.client.delete(erase_path(subject, query), headers=headers)


def an_admin_token(world: HostWorld, *, header: dict[str, Any] | None = None, **claims: Any) -> str:
    """The access token Keycloak signs for hal acting on the app's behalf as an admin of the app;
    `claims` and `header` are `a_member_token`'s."""
    return a_member_token(
        world,
        subject=OPERATOR_SUBJECT,
        header=header,
        **{"groups": [str(ADMIN_GROUP)], **claims},
    )


MACHINE_GATE = a_bearer_gate()


def an_installed_host(
    world: HostWorld,
    composition: Composition | None = None,
    *,
    bearer: BearerGate | None = MACHINE_GATE,
    routes: Callable[[FastAPI, WebAuth], None] | None = None,
) -> ComposedHost:
    """A host with `auth.install` done and no people routes yet. Its gate selects `/api/admin/`
    as machine paths, unless `bearer` says otherwise (`None` installs none)."""
    return a_composed_host(
        world,
        composition,
        routes=routes,
        bearer_of=None if bearer is None else lambda _auth: bearer,
    )


def a_people_host(
    world: HostWorld | None = None,
    holdings: HoldingsInMemory | None = None,
    composition: Composition | None = None,
    *,
    routes: Callable[[FastAPI, WebAuth], None] | None = None,
) -> PeopleHost:
    """An installed host with the people routes mounted over `holdings`."""
    world = world or a_host_world(PERSON)
    holdings = holdings or HoldingsInMemory()
    composed = an_installed_host(world, composition, routes=routes)
    install_people_routes(composed.app, holdings=holdings)
    return PeopleHost(composed, holdings)


def a_people_host_over(
    postgres: PostgresHost,
    holdings: HoldingsInMemory | None = None,
    *,
    sign_in: SignInTransaction | None = None,
) -> PeopleHost:
    """A people host whose session stores are the `postgres` extra's, over the host's database,
    and whose sign-in entries are `sign_in` unless it is `None`."""
    world = a_host_world()
    stores = WebAuthStores(
        sign_in=sign_in or postgres.transaction,
        sessions=HostStoredKeyTransaction(postgres.engine, postgres.tables),
    )
    return a_people_host(world, holdings, a_composition(world, stores=stores))


def a_people_host_in_process(
    stores: SingleProcessStores, holdings: HoldingsInMemory | None = None
) -> PeopleHost:
    """A people host whose stores are the single-process ones."""
    world = a_host_world()
    web_auth_stores = WebAuthStores(
        sign_in=stores.transaction, sessions=lambda: nullcontext(stores.sessions)
    )
    return a_people_host(world, holdings, a_composition(world, stores=web_auth_stores))


@dataclass
class SignInFailingItsFirstEntry:
    """A `SignInTransaction` whose first entry raises `failure`; every later one is `inner`'s."""

    inner: SignInTransaction
    failure: Exception
    failed: bool = False

    def __call__(self) -> AbstractContextManager[SignInStores]:
        if not self.failed:
            self.failed = True
            raise self.failure
        return self.inner()


def a_world_with_two_sessions_of_the_person() -> HostWorld:
    """`PERSON` with a session of 30 minutes ago that holds a refresh token and one of two hours
    ago that holds both tokens."""
    world = a_host_world(PERSON)
    a_stored_session_of(world, PERSON, started_minutes_ago=30, refresh_token=True, language="en")
    a_stored_session_of(
        world, PERSON, started_minutes_ago=120, refresh_token=True, id_token=True, language="de"
    )
    return world


def a_stored_session_of(
    world: HostWorld,
    user: FakeUser,
    *,
    started_minutes_ago: int,
    refresh_token: bool = False,
    id_token: bool = False,
    language: str | None = None,
) -> None:
    """Store a session of `user` the way a sign-in does, within the host's sign-in entry."""
    started = datetime.fromtimestamp(NOW, UTC) - timedelta(minutes=started_minutes_ago)
    with world.sign_in() as stores:
        a_stored_session(
            stores.sessions,
            user.id,
            now=started,
            expires_at=started + timedelta(hours=8),
            session_id=f"session-{started_minutes_ago}-{refresh_token}-{id_token}",
            refresh_token="refresh-secret" if refresh_token else None,  # noqa: S106
            id_token="identity-secret" if id_token else None,  # noqa: S106
            account_language=language,
        )


@dataclass(frozen=True)
class Exported:
    """The ZIP an export answered, unpacked."""

    members: list[str]
    document: dict[str, Any]


def unpacked(response: Response) -> Exported:
    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        members = archive.namelist()
        document = json.loads(archive.read("export.json"))
    return Exported(members, document)
