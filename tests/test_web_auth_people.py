"""The people routes: the export of one person (PEOPLE-01 to PEOPLE-06, PEOPLE-12, PEOPLE-13).

Each test names the PEOPLE rule of `docs/host-contract.md` it proves.
"""

from __future__ import annotations

import logging
import math
import re
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta, timezone
from decimal import Decimal
from enum import Enum, StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING, Any
from uuid import UUID

import pytest

from tests.support.account_arrangement import FakeUser
from tests.support.admission_arrangement import (
    ADMISSION,
    LOGIN_GROUP,
)
from tests.support.gate_arrangement import (
    HAL_ONLY,
    REALM,
    REALM_INSUFFICIENT_SCOPE,
    REALM_INVALID_REQUEST,
    REALM_INVALID_TOKEN,
    a_bearer_gate,
    assert_answers_no_store,
)
from tests.support.log_records import fields_of, lines_of
from tests.support.oidc_login_host import (
    LEGACY_ADMIN,
    NOW,
)
from tests.support.people_arrangement import (
    MACHINE_GATE,
    OPERATOR_SUBJECT,
    PERSON,
    HoldingsInMemory,
    PeopleHost,
    a_people_host,
    a_people_host_over,
    a_stored_session_of,
    a_world_with_two_sessions_of_the_person,
    an_admin_token,
    export_path,
    unpacked,
)
from tests.support.postgres_arrangement import PostgresHost, a_stored_session
from tests.support.setting_refusal import assert_refused_naming
from tests.support.web_auth_host_arrangement import (
    a_composed_host,
    a_composition,
    a_host_world,
    an_oidc_sign_in,
    the_app_as_it_stands,
    the_routes_of_with_a_catch_all,
)
from tests.support.web_auth_host_arrangement import (
    a_stored_session as a_stored_session_of_the_host,
)
from webauth.admission import EverySubject, GroupPath
from webauth.middleware import BearerGate, PersonPaths
from webauth.people import PEOPLE_PATH_PREFIX
from webauth.policies import CacheControlRule, PathRules, PathShape, SecurityHeadersPolicy
from webauth.ports import (
    AccountKind,
    HeldExport,
    StoreUnavailableError,
    Withheld,
    WithheldReason,
)
from webauth.testing import ABSENT

if TYPE_CHECKING:
    from collections.abc import Callable

    from httpx2 import Response

    from tests.support.web_auth_host_arrangement import Composition, HostWorld

pytestmark = pytest.mark.integration

UNKNOWN_SUBJECT = "a-subject-no-account-has"


def an_exported_session(
    started: str, expires: str, *, language: str | None, theme: str | None
) -> dict[str, str | None]:
    """One entry of the export's `sessions`, whose two instants are times of the export's day."""
    return {
        "started_at": f"2027-01-15T{started}:00Z",
        "expires_at": f"2027-01-15T{expires}:00Z",
        "account_language": language,
        "account_theme": theme,
    }


def test_people_05_without_files_the_zip_holds_export_json_alone_naming_app_and_person() -> None:
    """PEOPLE-04, PEOPLE-05: the app is the login group's name, the sessions come oldest first,
    each with its own language and theme."""
    world = a_world_with_two_sessions_of_the_person()
    a_stored_session_of(world, PERSON, started_minutes_ago=10)
    host = a_people_host(
        world,
        HoldingsInMemory(
            HeldExport(
                data={"account": {"name": "Paula"}},
                files=(),
                withheld=(Withheld("resume_token", 2, WithheldReason.SECRET),),
            )
        ),
    )

    response = host.exporting(PERSON.id)

    exported = unpacked(response)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/zip"
    assert exported.members == ["export.json"]
    assert exported.document == {
        "people_export": 1,
        "app": "lab",
        "subject": PERSON.id,
        "exported_at": "2027-01-15T08:00:00Z",
        "data": {
            "account": {"name": "Paula"},
            "sessions": [
                an_exported_session("06:00", "14:00", language="de", theme="light"),
                an_exported_session("07:30", "15:30", language="en", theme="dark"),
                an_exported_session("07:50", "15:50", language=None, theme=None),
            ],
        },
        "files": [],
        "withheld": [
            {"kind": "resume_token", "count": 2, "reason": "secret"},
            {"kind": "session_id", "count": 3, "reason": "secret"},
            {"kind": "refresh_token", "count": 2, "reason": "secret"},
            {"kind": "id_token", "count": 1, "reason": "secret"},
        ],
    }
    assert "refresh-secret" not in response.text
    assert "identity-secret" not in response.text
    assert "session-" not in response.text


@pytest.mark.parametrize(
    ("with_refresh_token", "with_id_token", "withheld"),
    [
        pytest.param(False, False, {"session_id": 2}, id="sessions-without-tokens"),
        pytest.param(True, False, {"session_id": 2, "refresh_token": 1}, id="one-refresh-token"),
        pytest.param(False, True, {"session_id": 2, "id_token": 1}, id="one-id-token"),
        pytest.param(
            True, True, {"session_id": 2, "refresh_token": 1, "id_token": 1}, id="both-tokens"
        ),
    ],
)
def test_people_05_each_withheld_secret_counts_the_sessions_that_hold_one(
    with_refresh_token: bool, with_id_token: bool, withheld: dict[str, int]
) -> None:
    """PEOPLE-05: a kind is listed only when its count is above zero."""
    world = a_host_world(PERSON)
    a_stored_session_of(world, PERSON, started_minutes_ago=10)
    a_stored_session_of(
        world,
        PERSON,
        started_minutes_ago=20,
        refresh_token=with_refresh_token,
        id_token=with_id_token,
    )

    exported = unpacked(a_people_host(world).exporting(PERSON.id))

    assert {entry["kind"]: entry["count"] for entry in exported.document["withheld"]} == withheld
    assert {entry["reason"] for entry in exported.document["withheld"]} == {"secret"}


def test_people_05_a_person_without_sessions_has_no_sessions_key_and_no_session_secrets() -> None:
    """PEOPLE-05."""
    held = HeldExport(
        data={"note": "kept"}, files=(), withheld=(Withheld("audit", 1, WithheldReason.OTHERS),)
    )
    host = a_people_host(holdings=HoldingsInMemory(held))

    exported = unpacked(host.exporting(PERSON.id))

    assert exported.document["data"] == {"note": "kept"}
    assert exported.document["withheld"] == [{"kind": "audit", "count": 1, "reason": "others"}]


def test_people_05_an_unknown_subject_gets_empties_and_no_account() -> None:
    """PEOPLE-03, PEOPLE-05: a lookup never creates an account, neither the caller's nor the
    subject's."""
    world = a_host_world(PERSON)
    host = a_people_host(world)

    response = host.exporting(UNKNOWN_SUBJECT)

    document = unpacked(response).document
    assert response.status_code == 200
    assert (document["subject"], document["data"], document["files"], document["withheld"]) == (
        UNKNOWN_SUBJECT,
        {},
        [],
        [],
    )
    assert host.holdings.exported == [UNKNOWN_SUBJECT]
    assert [world.accounts.get(subject) for subject in (UNKNOWN_SUBJECT, OPERATOR_SUBJECT)] == [
        None,
        None,
    ]


def test_people_04_the_subject_reaches_the_host_and_the_sessions_unchanged() -> None:
    """PEOPLE-04: the path segment is the `sub`, compared exactly."""
    subject = "Zoë Müller+1"
    world = a_host_world(FakeUser(id=subject, username="zoe"))
    a_stored_session_of(world, FakeUser(id=subject, username="zoe"), started_minutes_ago=5)
    host = a_people_host(world)

    document = unpacked(host.exporting(subject)).document

    assert host.holdings.exported == [subject]
    assert (document["subject"], len(document["data"]["sessions"])) == (subject, 1)


def test_people_05_the_export_time_is_the_wall_clock_in_whole_seconds_utc() -> None:
    """PEOPLE-05."""
    world = a_host_world(PERSON)
    world.wall_clock.now = NOW + 0.9

    exported_at = unpacked(a_people_host(world).exporting(PERSON.id)).document["exported_at"]

    assert exported_at == "2027-01-15T08:00:00Z"


def test_people_05_the_host_is_asked_after_the_frame_left_its_sign_in_entry() -> None:
    """PEOPLE-05: a host that takes its own sign-in lock in `export` is not nested in
    the frame's entry."""
    world = a_host_world(PERSON)
    holdings = HoldingsInMemory()

    holdings.enter_the_sign_in_of(world, in_call="export")

    response = a_people_host(world, holdings).exporting(PERSON.id)

    assert response.status_code == 200


def test_people_06_values_inside_data_are_written_as_the_contract_says() -> None:
    """PEOPLE-06: a datetime in RFC 3339 UTC with `Z` and its microseconds when not zero, any
    mapping as an object in its order, a list or tuple as an array."""

    class Mood(StrEnum):
        CALM = "calm"

    held = HeldExport(
        data={
            "joined": datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC),
            "seen": datetime(2026, 1, 2, 5, 4, 5, 123456, tzinfo=timezone(timedelta(hours=2))),
            "zebra": MappingProxyType({"b": (1, 2.5), "a": [True, None]}),
            "mood": Mood.CALM,
            "alpha": "ä",
        },
        files=(),
        withheld=(),
    )
    host = a_people_host(holdings=HoldingsInMemory(held))

    data = unpacked(host.exporting(PERSON.id)).document["data"]

    assert data == {
        "joined": "2026-01-02T03:04:05Z",
        "seen": "2026-01-02T03:04:05.123456Z",
        "zebra": {"b": [1, 2.5], "a": [True, None]},
        "mood": "calm",
        "alpha": "ä",
    }
    assert list(data) == ["joined", "seen", "zebra", "mood", "alpha"]
    assert list(data["zebra"]) == ["b", "a"]


class _Plain(Enum):
    ONE = 1


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(b"bytes", id="bytes"),
        pytest.param(bytearray(b"bytes"), id="bytearray"),
        pytest.param({1, 2}, id="set"),
        pytest.param(frozenset({1}), id="frozenset"),
        pytest.param(UUID(int=7), id="uuid"),
        pytest.param(Decimal("1.5"), id="decimal"),
        pytest.param(_Plain.ONE, id="plain-enum"),
        pytest.param(date(2026, 1, 2), id="date-without-time"),
        pytest.param(datetime(2026, 1, 2, 3, 4, 5), id="naive-datetime"),
        pytest.param(math.nan, id="nan"),
        pytest.param(math.inf, id="infinity"),
        pytest.param({1: "one"}, id="key-that-is-no-str"),
        pytest.param([{"deep": [b"bytes"]}], id="bytes-inside-a-list-inside-a-mapping"),
        pytest.param(object(), id="any-object"),
    ],
)
def test_people_06_a_held_export_refuses_a_value_the_export_cannot_carry(value: object) -> None:
    """PEOPLE-06: refused at construction, so a host's own tests fail before an export runs."""
    with pytest.raises(ValueError, match=r"HeldExport\.data"):
        HeldExport(data={"field": value}, files=(), withheld=())


@pytest.mark.parametrize(
    "kind",
    [
        pytest.param("Upper", id="not-lowercase"),
        pytest.param("with space", id="space"),
        pytest.param("", id="empty"),
        pytest.param("1st", id="starts-with-a-digit"),
        pytest.param("session_id", id="webauth-word-session-id"),
        pytest.param("refresh_token", id="webauth-word-refresh-token"),
        pytest.param("id_token", id="webauth-word-id-token"),
    ],
)
def test_people_12_a_withheld_kind_that_is_no_host_word_is_refused(kind: str) -> None:
    """PEOPLE-12: lowercase words, and none that webauth writes itself."""
    with pytest.raises(ValueError, match=r"Withheld\.kind"):
        Withheld(kind, 1, WithheldReason.SECRET)


@pytest.mark.parametrize("count", [-1, True], ids=repr)
def test_people_12_a_withheld_count_is_a_whole_number_from_zero_up(count: int) -> None:
    """PEOPLE-12."""
    with pytest.raises(ValueError, match=r"Withheld\.count"):
        Withheld("audit", count, WithheldReason.OTHERS)


def test_people_12_a_held_export_may_not_hold_the_sessions_key() -> None:
    """PEOPLE-12: webauth writes the `sessions` key itself."""
    with pytest.raises(ValueError, match=r"HeldExport\.data"):
        HeldExport(data={"sessions": []}, files=(), withheld=())


def _a_header_for(**claims: Any) -> Callable[[HostWorld], dict[str, str]]:
    def header(world: HostWorld) -> dict[str, str]:
        return {"authorization": f"Bearer {an_admin_token(world, **claims)}"}

    return header


def _a_header_for_a_token_of_typ(typ: str) -> Callable[[HostWorld], dict[str, str]]:
    def header(world: HostWorld) -> dict[str, str]:
        return {"authorization": f"Bearer {an_admin_token(world, header={'typ': typ})}"}

    return header


def _no_header(_world: HostWorld) -> dict[str, str]:
    return {}


def _two_credentials(_world: HostWorld) -> dict[str, str]:
    return {"authorization": "Bearer one two"}


@pytest.mark.parametrize(
    ("headers_of", "status", "challenge"),
    [
        pytest.param(_no_header, 401, REALM, id="no-token"),
        pytest.param(_two_credentials, 401, REALM_INVALID_REQUEST, id="malformed-authorization"),
        pytest.param(_a_header_for_a_token_of_typ("JWT"), 401, REALM_INVALID_TOKEN, id="wrong-typ"),
        pytest.param(_a_header_for(aud="account"), 401, REALM_INVALID_TOKEN, id="wrong-audience"),
        pytest.param(_a_header_for(azp="stranger"), 401, REALM_INVALID_TOKEN, id="wrong-azp"),
        pytest.param(_a_header_for(exp=NOW - 3600), 401, REALM_INVALID_TOKEN, id="expired-token"),
        pytest.param(
            _a_header_for(groups=[str(LOGIN_GROUP)]),
            403,
            REALM_INSUFFICIENT_SCOPE,
            id="valid-token-of-a-non-admin",
        ),
        pytest.param(
            _a_header_for(groups=ABSENT),
            403,
            REALM_INSUFFICIENT_SCOPE,
            id="valid-token-without-groups",
        ),
    ],
)
def test_people_03_the_bearer_gate_refuses_every_caller_it_does_not_admit(
    headers_of: Callable[[HostWorld], dict[str, str]], status: int, challenge: str
) -> None:
    """PEOPLE-03: the checks of every machine path, answered `no-store`, and no host call."""
    world = a_host_world(PERSON)
    host = a_people_host(world)

    response = host.exporting(PERSON.id, headers=headers_of(world))

    assert response.status_code == status
    assert response.headers.get("www-authenticate") == challenge
    assert_answers_no_store(response)
    assert host.holdings.exported == []


def test_people_03_a_signed_in_admins_cookie_decides_nothing() -> None:
    """PEOPLE-03: an admin session cookie without a token is refused."""
    world = a_host_world(
        PERSON, LEGACY_ADMIN, stored_session=a_stored_session_of_the_host(LEGACY_ADMIN)
    )
    host = a_people_host(world)

    response = host.exporting(PERSON.id, headers=world.signed_cookie())

    assert response.status_code == 401
    assert host.holdings.exported == []


def test_people_01_an_earlier_catch_all_route_does_not_shadow_the_export() -> None:
    """PEOPLE-01: the routes answer ahead of every route the host registered before."""
    world = a_host_world(PERSON)
    host = a_people_host(world, routes=the_routes_of_with_a_catch_all(world))

    response = host.exporting(PERSON.id)

    assert response.headers["content-type"] == "application/zip"


def _exporting_the_person(host: PeopleHost) -> Response:
    return host.exporting(PERSON.id)


def _erasing_the_person(host: PeopleHost) -> Response:
    return host.erasing(PERSON.id)


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param(_exporting_the_person, id="export"),
        pytest.param(_erasing_the_person, id="erasure"),
    ],
)
def test_people_14_a_host_cache_rule_for_the_people_paths_does_not_replace_no_store(
    answer: Callable[[PeopleHost], Response],
) -> None:
    """PEOPLE-14: every answer is `no-store` whatever the host's `cache_control_rules` say."""
    world = a_host_world(PERSON)
    composition = a_composition(world)
    host_policy = SecurityHeadersPolicy(
        content_security_policy=composition.settings.security_headers.content_security_policy,
        cache_control_rules=(
            CacheControlRule(PathRules(prefixes=(PEOPLE_PATH_PREFIX,)), "public, max-age=3600"),
        ),
    )
    settings = replace(composition.settings, security_headers=host_policy)
    host = a_people_host(world, composition=replace(composition, settings=settings))

    response = answer(host)

    assert_answers_no_store(response)


def test_people_01_head_on_the_export_route_answers_405_without_a_body_and_asks_no_host() -> None:
    """PEOPLE-01: the route answers `GET` only."""
    host = a_people_host()
    headers = {"authorization": f"Bearer {an_admin_token(host.world)}"}

    response = host.composed.client.head(export_path(PERSON.id), headers=headers)

    assert (response.status_code, response.content) == (405, b"")
    assert host.holdings.exported == []


def test_people_05_a_sessions_read_that_cannot_reach_its_store_answers_503() -> None:
    """PEOPLE-05: the 503 of an unreachable store comes before the host is asked."""
    world = a_host_world(PERSON)
    world.sign_in.entry_failure = StoreUnavailableError("down")
    host = a_people_host(world)

    response = host.exporting(PERSON.id)

    assert response.status_code == 503
    assert "retry-after" in response.headers
    assert_answers_no_store(response)
    assert host.holdings.exported == []


@pytest.mark.parametrize(
    ("failure", "status", "body", "retry_after"),
    [
        pytest.param(
            RuntimeError("boom"),
            500,
            "Internal Server Error",
            None,
            id="a-failure-is-the-plain-500",
        ),
        pytest.param(
            StoreUnavailableError("down"),
            503,
            '{"detail":"Store unavailable"}',
            "5",
            id="an-unreachable-store-is-503-naming-no-store",
        ),
    ],
)
def test_people_05_a_host_export_that_raises_answers_no_zip_and_no_export_body(
    failure: Exception, status: int, body: str, retry_after: str | None
) -> None:
    """PEOPLE-05, PEOPLE-03, STACK-16: the answer is `no-store` and carries no ZIP."""
    host = a_people_host(holdings=_failing_with(failure))

    response = host.exporting(PERSON.id)

    answered = (response.status_code, response.text, response.headers.get("retry-after"))
    assert answered == (status, body, retry_after)
    assert response.headers["content-type"] != "application/zip"
    assert_answers_no_store(response)


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(b"bytes", id="bytes"),
        pytest.param(math.nan, id="nan"),
        pytest.param({1: "one"}, id="key-that-is-no-str"),
    ],
)
def test_people_06_a_value_that_slips_past_the_held_export_answers_the_plain_500_and_no_zip(
    value: object, caplog: pytest.LogCaptureFixture
) -> None:
    """PEOPLE-06: the writer is strict as well."""
    data: dict[str, Any] = {}
    host = a_people_host(holdings=HoldingsInMemory(HeldExport(data=data, files=(), withheld=())))
    data["slipped"] = value
    caplog.set_level(logging.INFO)

    response = host.exporting(PERSON.id)

    assert response.status_code == 500
    assert response.headers["content-type"] != "application/zip"
    assert_answers_no_store(response)
    (line,) = lines_of(caplog, "people_export.ended")
    assert fields_of(line)["outcome"] == "failed"


def test_people_05_the_sessions_read_and_the_host_export_run_in_one_worker_thread() -> None:
    """PEOPLE-05: one worker call, so a blocking host `export` never holds the event loop."""
    world = a_world_with_two_sessions_of_the_person()
    host = a_people_host(world)
    event_loop_threads = host.noting_the_event_loop_threads()

    host.exporting(PERSON.id)

    (export_thread,) = host.holdings.threads
    read_threads = {thread for name, thread in world.sessions.events if name == "summaries"}
    assert read_threads == {export_thread}
    assert event_loop_threads
    assert export_thread not in event_loop_threads


def _failing_with(failure: Exception) -> HoldingsInMemory:
    holdings = HoldingsInMemory()
    holdings.failures["export"] = failure
    return holdings


@pytest.mark.parametrize(
    ("failure", "fields"),
    [
        pytest.param(None, {"outcome": "ok", "sessions": 2, "withheld": 3}, id="exported"),
        pytest.param(
            RuntimeError("boom"),
            {"outcome": "failed", "error_type": "RuntimeError"},
            id="failed",
        ),
        pytest.param(
            StoreUnavailableError("down"),
            {"outcome": "failed", "error_type": "StoreUnavailableError"},
            id="store-unavailable",
        ),
    ],
)
def test_people_13_the_export_writes_one_line_that_names_neither_subject_nor_caller(
    failure: Exception | None, fields: dict[str, object], caplog: pytest.LogCaptureFixture
) -> None:
    """PEOPLE-13."""
    world = a_world_with_two_sessions_of_the_person()
    holdings = HoldingsInMemory() if failure is None else _failing_with(failure)
    host = a_people_host(world, holdings)
    caplog.set_level(logging.INFO)

    host.exporting(PERSON.id)

    (line,) = lines_of(caplog, "people_export.ended")
    written = fields_of(line)
    assert {name: written[name] for name in fields} == fields
    assert not [
        value
        for value in map(str, written.values())
        if PERSON.id in value or OPERATOR_SUBJECT in value or PERSON.username in value
    ]


def _a_composition_with(**changes: object) -> Callable[[HostWorld], Composition]:
    def composition_of(world: HostWorld) -> Composition:
        return a_composition(world, **changes)

    return composition_of


def _a_composition_with_groups(
    login_group: GroupPath | EverySubject, admin_group: GroupPath
) -> Callable[[HostWorld], Composition]:
    def composition_of(world: HostWorld) -> Composition:
        groups = replace(ADMISSION, login_group=login_group, admin_group=admin_group)
        return a_composition(world, oidc=an_oidc_sign_in(world, groups=groups))

    return composition_of


@pytest.mark.parametrize(
    ("composition_of", "bearer", "setting"),
    [
        pytest.param(_a_composition_with(), None, "bearer.machine_paths", id="no-bearer-gate"),
        pytest.param(
            _a_composition_with(),
            BearerGate(person_paths=PersonPaths(PathRules(prefixes=("/api/",)), HAL_ONLY)),
            "bearer.machine_paths",
            id="a-gate-with-person-paths-only",
        ),
        pytest.param(
            _a_composition_with(),
            a_bearer_gate(paths=PathRules(prefixes=("/api/admin/other/",))),
            "bearer.machine_paths",
            id="machine-paths-elsewhere",
        ),
        pytest.param(
            _a_composition_with(),
            a_bearer_gate(paths=PathRules(shapes=(PathShape(PEOPLE_PATH_PREFIX, "/export"),))),
            "bearer.machine_paths",
            id="machine-paths-that-select-only-the-export",
        ),
        pytest.param(
            _a_composition_with_groups(
                EverySubject.OF_THE_BOUND_ISSUER, GroupPath("/apps/x/admin")
            ),
            MACHINE_GATE,
            "oidc.groups.login_group",
            id="every-subject-has-no-app-name",
        ),
        pytest.param(
            _a_composition_with_groups(
                GroupPath("/apps/lab/team"), GroupPath("/apps/lab/team/admin")
            ),
            MACHINE_GATE,
            "oidc.groups.login_group",
            id="a-login-group-below-the-app",
        ),
        pytest.param(
            _a_composition_with_groups(GroupPath("/teams/lab"), GroupPath("/teams/lab/admin")),
            MACHINE_GATE,
            "oidc.groups.login_group",
            id="a-login-group-outside-apps",
        ),
    ],
)
def test_people_02_a_composition_it_cannot_serve_is_refused_before_the_app_changes(
    composition_of: Callable[[HostWorld], Composition], bearer: BearerGate | None, setting: str
) -> None:
    """PEOPLE-02, COMPOSE-28: `WebAuthSettingError` names the setting, never a value."""
    world = a_host_world(PERSON)
    composed = a_composed_host(world, composition_of(world), installed=False)
    before = the_app_as_it_stands(composed.app)

    assert_refused_naming(
        setting,
        lambda: composed.auth.install(composed.app, bearer=bearer, people=HoldingsInMemory()),
    )
    assert the_app_as_it_stands(composed.app) == before


def test_people_02_a_host_that_passes_no_people_serves_neither_route() -> None:
    """PEOPLE-02: `people=None` installs no people route, so an admitted admin gets 404."""
    world = a_host_world(PERSON)
    composed = a_composed_host(world, bearer_of=lambda _auth: MACHINE_GATE)
    host = PeopleHost(composed, HoldingsInMemory())

    assert host.exporting(PERSON.id).status_code == 404
    assert host.erasing(PERSON.id).status_code == 404


def test_people_05_the_sessions_of_a_person_come_from_the_postgres_store(
    host: PostgresHost,
) -> None:
    """PEOPLE-05, PGSTORE-12: oldest first, with the flags and no id or token, from a real
    Postgres; another person's sessions stay out."""
    host.accounts.create_for_subject(PERSON.id, PERSON.username, "user", AccountKind.PERSON)
    host.accounts.create_for_subject("other", "olga", "user", AccountKind.PERSON)
    started = datetime.fromtimestamp(NOW, UTC)
    a_stored_session(host.sessions, PERSON.id, now=started - timedelta(minutes=10))
    a_stored_session(host.sessions, PERSON.id, now=started - timedelta(minutes=50))
    a_stored_session(host.sessions, "other", now=started - timedelta(minutes=5))
    people = a_people_host_over(host)

    response = people.exporting(PERSON.id)

    document = unpacked(response).document
    assert [session["started_at"] for session in document["data"]["sessions"]] == [
        "2027-01-15T07:10:00Z",
        "2027-01-15T07:50:00Z",
    ]
    assert {entry["kind"]: entry["count"] for entry in document["withheld"]} == {
        "session_id": 2,
        "refresh_token": 2,
        "id_token": 2,
    }
    assert "refresh-secret" not in response.text


def test_people_02_a_machine_pattern_that_matches_only_the_probe_leaves_the_route_closed() -> None:
    """PEOPLE-02: the probe is one subject; a request the gate does not select as machine
    answers 500 at `bearer_caller`, and no host code runs."""
    probe_pattern = re.compile(f"{re.escape(PEOPLE_PATH_PREFIX)}subject(/export)?")
    only_the_probe = PathRules(patterns=(probe_pattern,))
    world = a_host_world(PERSON)
    holdings = HoldingsInMemory()
    composed = a_composed_host(
        world,
        bearer_of=lambda _auth: a_bearer_gate(paths=only_the_probe),
        people=holdings,
    )

    response = PeopleHost(composed, holdings).exporting(PERSON.id)

    assert response.status_code == 500
    assert holdings.exported == []
