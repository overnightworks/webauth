"""A host that mounts the people routes: its holdings, its admin token and the export it answers."""

from __future__ import annotations

import io
import json
import zipfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath
from threading import Lock, get_ident
from typing import TYPE_CHECKING, Any

import httpx2
from fastapi import FastAPI

from tests.support.account_arrangement import FakeUser
from tests.support.admission_arrangement import (
    ADMIN_GROUP,
)
from tests.support.gate_arrangement import a_bearer_gate
from tests.support.oidc_login_host import (
    NOW,
)
from tests.support.postgres_arrangement import (
    HostSessionTransaction,
    PostgresHost,
    a_stored_session,
)
from tests.support.request_line_arrangement import TRUSTED_PEER
from tests.support.web_auth_config_arrangement import (
    HTTPS_TEST_SERVER,
)
from tests.support.web_auth_host_arrangement import (
    ComposedHost,
    Composition,
    HostWorld,
    a_composed_host,
    a_composition,
    a_host_world,
    a_member_token,
)
from webauth.ports import (
    AccountTheme,
    ErasureIncomplete,
    HeldExport,
    HeldFile,
    KindCount,
    PersonCounts,
)
from webauth.postgres import PostgresSessionStore
from webauth.web_auth import WebAuthStores

if TYPE_CHECKING:
    from collections.abc import Callable, Generator
    from contextlib import AbstractContextManager

    from fastapi import Request
    from fastapi import Response as AppResponse
    from httpx2 import Response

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
        self.held = held or HeldExport(data={}, files=(), withheld=())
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

    def census(self, subject: str) -> PersonCounts:
        self._reach("census")
        return self.counts

    @contextmanager
    def stop_work(self, subject: str) -> Generator[tuple[KindCount, ...]]:
        self._reach("stop_work")
        self.blocking += 1
        try:
            yield self.busy
        finally:
            self.blocking -= 1
            self._reach("release")

    def erase(self, subject: str) -> PersonCounts | ErasureIncomplete:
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
    def stop_work(self, subject: str) -> Generator[tuple[KindCount, ...]]:
        if not self._erasing.acquire(blocking=False):
            yield (KindCount("erasure", 1),)
            return
        try:
            with super().stop_work(subject) as busy:
                yield busy
        finally:
            self._erasing.release()


@dataclass
class FileOnTheHost:
    """One file a host keeps, behind the `open` of its `HeldFile`, and what is done with it.

    `journal` takes one entry per open, read and close, with the thread it ran on; files that share
    a journal show their order. A `read_failure` is raised where `content` ends."""

    content: bytes = b""
    path: str = "kept-file"
    declared: int | None = None
    open_failure: Exception | None = None
    read_failure: Exception | None = None
    journal: list[tuple[str, str, int]] = field(default_factory=list[tuple[str, str, int]])

    @contextmanager
    def open(self) -> Generator[io.Reader[bytes]]:
        self.note("open")
        if self.open_failure is not None:
            raise self.open_failure
        try:
            yield _Reading(self, io.BytesIO(self.content))
        finally:
            self.note("close")

    def held(self, kind: str = "video") -> HeldFile:
        size = len(self.content) if self.declared is None else self.declared
        return HeldFile(PurePosixPath(self.path), kind, size, self.open)

    def note(self, event: str) -> None:
        self.journal.append((event, self.path, get_ident()))


@dataclass
class _Reading:
    file: FileOnTheHost
    content: io.BytesIO

    def read(self, size: int = -1, /) -> bytes:
        self.file.note("read")
        block = self.content.read(size)
        if not block and self.file.read_failure is not None:
            raise self.file.read_failure
        return block


def holdings_of(*files: FileOnTheHost) -> HoldingsInMemory:
    """Holdings whose export hands over `files`, in that order."""
    return HoldingsInMemory(
        HeldExport(data={}, files=tuple(file.held() for file in files), withheld=())
    )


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

    def async_client(self) -> httpx2.AsyncClient:
        """A client that drives the app in the caller's event loop, so a test can cancel a
        request."""
        transport = httpx2.ASGITransport(app=self.composed.app, client=(TRUSTED_PEER, 55000))
        return httpx2.AsyncClient(transport=transport, base_url=HTTPS_TEST_SERVER)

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


def a_people_host(
    world: HostWorld | None = None,
    holdings: HoldingsInMemory | None = None,
    composition: Composition | None = None,
    *,
    routes: Callable[[FastAPI, WebAuth], None] | None = None,
) -> PeopleHost:
    """A host whose `auth.install` hands `holdings` as `people` with `MACHINE_GATE`, which selects
    `/api/admin/` as machine paths."""
    world = world or a_host_world(PERSON)
    holdings = holdings or HoldingsInMemory()
    composed = a_composed_host(
        world, composition, routes=routes, bearer_of=lambda _auth: MACHINE_GATE, people=holdings
    )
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
        sessions=HostSessionTransaction(postgres.engine, postgres.tables, PostgresSessionStore),
    )
    return a_people_host(world, holdings, a_composition(world, stores=stores))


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
    a_stored_session_of(
        world,
        PERSON,
        started_minutes_ago=30,
        refresh_token=True,
        language="en",
        theme=AccountTheme.DARK,
    )
    a_stored_session_of(
        world,
        PERSON,
        started_minutes_ago=120,
        refresh_token=True,
        id_token=True,
        language="de",
        theme=AccountTheme.LIGHT,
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
    theme: AccountTheme | None = None,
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
            account_theme=theme,
        )


@dataclass(frozen=True)
class Exported:
    """The ZIP an export answered, unpacked."""

    members: list[str]
    document: dict[str, Any]
    files: dict[str, bytes]


def unpacked(response: Response) -> Exported:
    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        members = archive.namelist()
        document = json.loads(archive.read("export.json"))
        files = {name: archive.read(name) for name in members if name != "export.json"}
    return Exported(members, document, files)
