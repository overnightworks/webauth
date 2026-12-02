"""A host that mounts the people routes: its holdings, its admin token and the export it answers."""

from __future__ import annotations

import io
import json
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import get_ident
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI
from pydantic import SecretStr

from tests.support.account_arrangement import FakeUser
from tests.support.gate_arrangement import a_bearer_gate
from tests.support.oidc_arrangement import an_access_token_claims
from tests.support.oidc_login_host import ADMIN_GROUP, BOUND_ISSUER, CLIENT_ID, NOW
from tests.support.postgres_arrangement import HostStoredKeyTransaction, PostgresHost
from tests.support.web_auth_host_arrangement import (
    ComposedHost,
    Composition,
    HostWorld,
    a_client_of,
    a_composition,
    a_host_world,
    the_routes_of,
)
from webauth.people import install_people_routes
from webauth.ports import HeldExport
from webauth.web_auth import WebAuthStores

if TYPE_CHECKING:
    from collections.abc import Callable

    from httpx import Response

    from webauth.middleware import BearerGate
    from webauth.web_auth import WebAuth

PERSON = FakeUser(id="3f6c2a7e-0b1d-4e55-8a31-9c2d7e5b4a10", username="paula.person")
OPERATOR_SUBJECT = "0c1e7d52-6b34-4f08-9d12-5a8f3b7c1e66"


def export_path(subject: str) -> str:
    return f"/api/admin/people/{subject}/export"


class HoldingsInMemory:
    """A host's `PersonHoldings`: it answers `held`, and records who asked and on which thread.

    `failure` is raised by `export`; `before_export` runs first, as a host that takes its own
    lock there does."""

    def __init__(self, held: HeldExport | None = None) -> None:
        self.held = held or HeldExport(data={}, withheld=())
        self.failure: Exception | None = None
        self.before_export: Callable[[], object] = lambda: None
        self.exported: list[str] = []
        self.threads: list[int] = []

    def export(self, subject: str) -> HeldExport:
        self.exported.append(subject)
        self.threads.append(get_ident())
        self.before_export()
        if self.failure is not None:
            raise self.failure
        return self.held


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


def an_admin_token(
    world: HostWorld,
    *,
    header: dict[str, Any] | None = None,
    **claims: Any,
) -> str:
    """The access token Keycloak signs for hal acting on the app's behalf as an admin of the app;
    `claims` change or, with `ABSENT`, remove members, `header` those of the header."""
    token_claims = an_access_token_claims(
        issuer=BOUND_ISSUER,
        client_id=CLIENT_ID,
        subject=OPERATOR_SUBJECT,
        now=NOW,
        claims={"groups": [str(ADMIN_GROUP)], **claims},
    )
    token_header = {"typ": "at+jwt", **(header or {})}
    return world.issuer.sign(token_claims, header=token_header)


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
    auth = (composition or a_composition(world)).build()
    app = FastAPI()
    (routes or the_routes_of(world))(app, auth)
    auth.install(app, bearer=bearer)
    return ComposedHost(world, auth, app, a_client_of(app))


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
    postgres: PostgresHost, holdings: HoldingsInMemory | None = None
) -> PeopleHost:
    """A people host whose session stores are the `postgres` extra's, over the host's database."""
    world = a_host_world()
    stores = WebAuthStores(
        sign_in=postgres.transaction,
        sessions=HostStoredKeyTransaction(postgres.engine, postgres.tables),
    )
    return a_people_host(world, holdings, a_composition(world, stores=stores))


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
        stores.sessions.create(
            user.id,
            session_id=f"session-{started_minutes_ago}-{refresh_token}-{id_token}",
            now=started,
            expires_at=started + timedelta(hours=8),
            refresh_token=SecretStr("refresh-secret") if refresh_token else None,
            id_token=SecretStr("identity-secret") if id_token else None,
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
