"""The people routes: platform's export and erasure of one person's data, answered from what
webauth and the host hold.

The host mounts them with ``install_people_routes(app, holdings=...)`` after ``auth.install``.
The only caller is the access token the bearer gate admitted on a machine path. webauth writes the
routes, the ZIP and its ``export.json``, both erasure bodies and the person's sessions; the host's
``PersonHoldings`` supplies the rest. Platform's ``docs/people.md`` owns every shape on the wire.
"""

from __future__ import annotations

import io
import json
import logging
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from http import HTTPStatus
from typing import TYPE_CHECKING, Final

import anyio
from fastapi import Depends, Request, Response
from fastapi.responses import JSONResponse
from logline import StepTimer

from webauth._export_json import export_json_of
from webauth._installed import installed_web_auth
from webauth._route_order import answer_ahead_of_the_routes_of_the_host
from webauth._setting_error import WebAuthSettingError
from webauth._worker import on_worker
from webauth.admission import GroupPath
from webauth.middleware.bearer_gate import bearer_caller
from webauth.ports import (
    SESSION_KIND,
    SESSIONS_DATA_KEY,
    ErasureIncomplete,
    SessionSecretKind,
    StoreUnavailableError,
    WithheldReason,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from fastapi import FastAPI

    from webauth._installed import InstalledWebAuth
    from webauth.policies import PathRules
    from webauth.ports import (
        ExportValue,
        HeldExport,
        KindCount,
        PersonCounts,
        PersonHoldings,
        SessionSummary,
    )

__all__ = ["install_people_routes"]

_log = logging.getLogger(__name__)

_PEOPLE_PATH_PREFIX: Final = "/api/admin/people/"
_EXPORT_PATH: Final = _PEOPLE_PATH_PREFIX + "{subject}/export"
_ERASE_PATH: Final = _PEOPLE_PATH_PREFIX + "{subject}"
_PROBED_SUBJECT: Final = "subject"
_APPS_GROUP_SEGMENT: Final = "apps"
_MOUNTED_STATE_ATTRIBUTE: Final = "webauth_people_mounted"
_EXPORT_VERSION: Final = 1
_ERASURE_VERSION: Final = 1
_DRY_RUN_PARAMETER: Final = "dry_run"
_DRY_RUN_VALUES: Final = {"true": True, "false": False}
_BUSY_RETRY_AFTER_SECONDS: Final = 60
_DRY_RUN_REFUSAL: Final = {"detail": "dry_run must be given once, as exactly true or false"}
_EXPORT_MEMBER: Final = "export.json"
_ARCHIVE_MEMBER_MODE: Final = 0o600


@dataclass(frozen=True)
class _ExportedPerson:
    archive: bytes
    sessions: int
    withheld: int


@dataclass(frozen=True)
class _Erasure:
    """What one call to the erase route answers, and the totals its log line carries."""

    status: HTTPStatus
    body: dict[str, object]
    totals: dict[str, int]


class _StoreLostAfterWorkWasBlocked(Exception):  # noqa: N818 - it answers the plain 500
    """A ``StoreUnavailableError`` after ``stop_work`` has blocked work: not the 503, which
    promises that nothing changed."""


def install_people_routes(app: FastAPI, *, holdings: PersonHoldings) -> None:
    """Register both people routes, the export and the erasure, on ``app``, answering ahead of
    every route the host added before.

    Call it once, after ``auth.install(app, bearer=...)``, with a host whose ``BearerGate`` selects
    the people paths as machine paths. Each route admits only the caller the gate admitted there
    (``bearer_caller``), so a host cannot mount one without its check. The app's name is the
    ``<name>`` of the login group ``/apps/<name>``. Everything is refused before the app changes:
    ``RuntimeError`` for an app without an installed ``WebAuth`` and for a second call;
    ``WebAuthSettingError`` for a handle built with ``oidc=None`` (naming ``oidc``), for installed
    machine paths that do not select both routes (``bearer.machine_paths``) and for a login group
    that is not ``/apps/<name>`` (``oidc.groups.login_group``).
    """
    installed = installed_web_auth(app)
    if getattr(app.state, _MOUNTED_STATE_ATTRIBUTE, False):
        raise RuntimeError("The people routes are mounted on this app already.")
    app_name = _app_name_of(installed)
    _require_machine_paths_that_select_both_routes(installed.machine_paths)
    routes_of_the_host = len(app.router.routes)

    async def export(subject: str) -> Response:
        return await _answer_export(installed, holdings, app_name, subject)

    async def erase(request: Request, subject: str) -> Response:
        return await _answer_erasure(installed, holdings, app_name, subject, request)

    for path, endpoint, method in ((_EXPORT_PATH, export, "GET"), (_ERASE_PATH, erase, "DELETE")):
        app.add_api_route(
            path,
            endpoint,
            methods=[method],
            dependencies=[Depends(bearer_caller)],
            include_in_schema=False,
        )
    answer_ahead_of_the_routes_of_the_host(app, routes_of_the_host)
    setattr(app.state, _MOUNTED_STATE_ATTRIBUTE, True)


def _app_name_of(installed: InstalledWebAuth) -> str:
    login_group = installed.login_group
    if login_group is None:
        raise WebAuthSettingError(
            "oidc", "must be an OidcSignIn: the people routes need its groups"
        )
    if not isinstance(login_group, GroupPath):
        raise WebAuthSettingError("oidc.groups.login_group", "must be a group path /apps/<name>")
    segments = login_group.path.split("/")[1:]
    if len(segments) != 2 or segments[0] != _APPS_GROUP_SEGMENT:
        raise WebAuthSettingError("oidc.groups.login_group", "must be a group path /apps/<name>")
    return segments[1]


def _require_machine_paths_that_select_both_routes(machine_paths: PathRules | None) -> None:
    probes = (path.replace("{subject}", _PROBED_SUBJECT) for path in (_EXPORT_PATH, _ERASE_PATH))
    if machine_paths is None or not all(machine_paths.matches(probe) for probe in probes):
        raise WebAuthSettingError(
            "bearer.machine_paths",
            f"must select both people routes, the paths below {_PEOPLE_PATH_PREFIX}",
        )


async def _answer_export(
    installed: InstalledWebAuth, holdings: PersonHoldings, app_name: str, subject: str
) -> Response:
    async with StepTimer("people_export.ended", _log) as step:
        exported = await on_worker(lambda: _export_of(installed, holdings, app_name, subject))
        step.add(
            sessions=exported.sessions,
            withheld=exported.withheld,
            archive_bytes=len(exported.archive),
        )
    return Response(exported.archive, media_type="application/zip")


def _export_of(
    installed: InstalledWebAuth, holdings: PersonHoldings, app_name: str, subject: str
) -> _ExportedPerson:
    """Read the sessions in one sign-in entry, then ask the host, after the entry has exited."""
    with installed.sign_in() as stores:
        sessions = stores.sessions.summaries_for_user(subject)
    held = holdings.export(subject)
    exported_at = datetime.fromtimestamp(int(installed.config.wall_clock()), UTC)
    withheld = [*_withheld_entries(held), *_session_secrets_withheld(sessions)]
    document = {
        "people_export": _EXPORT_VERSION,
        "app": app_name,
        "subject": subject,
        "exported_at": export_json_of("exported_at", exported_at),
        "data": export_json_of("the export data", _data_with(held, sessions)),
        "files": [],
        "withheld": withheld,
    }
    return _ExportedPerson(_archive_of(document, exported_at), len(sessions), len(withheld))


def _data_with(held: HeldExport, sessions: Sequence[SessionSummary]) -> Mapping[str, ExportValue]:
    if not sessions:
        return held.data
    return {
        **held.data,
        SESSIONS_DATA_KEY: [
            {
                "started_at": session.started_at,
                "expires_at": session.expires_at,
                "account_language": session.account_language,
            }
            for session in sessions
        ],
    }


def _withheld_entry(kind: str, count: int, reason: WithheldReason) -> dict[str, object]:
    return {"kind": kind, "count": count, "reason": reason.value}


def _withheld_entries(held: HeldExport) -> list[dict[str, object]]:
    return [_withheld_entry(entry.kind, entry.count, entry.reason) for entry in held.withheld]


def _session_secrets_withheld(sessions: Sequence[SessionSummary]) -> list[dict[str, object]]:
    counts = {
        SessionSecretKind.SESSION_ID: len(sessions),
        SessionSecretKind.REFRESH_TOKEN: sum(session.holds_refresh_token for session in sessions),
        SessionSecretKind.ID_TOKEN: sum(session.holds_id_token for session in sessions),
    }
    return [
        _withheld_entry(kind.value, count, WithheldReason.SECRET)
        for kind, count in counts.items()
        if count > 0
    ]


def _archive_of(document: Mapping[str, object], exported_at: datetime) -> bytes:
    member = zipfile.ZipInfo(_EXPORT_MEMBER, date_time=exported_at.timetuple()[:6])
    member.external_attr = _ARCHIVE_MEMBER_MODE << 16
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zip_file:
        zip_file.writestr(
            member,
            json.dumps(document, allow_nan=False, ensure_ascii=False).encode(),
            compress_type=zipfile.ZIP_DEFLATED,
        )
    return archive.getvalue()


def _dry_run_in(request: Request) -> bool | None:
    """The request's ``dry_run``: ``False`` when absent, else its one ``true`` or ``false``;
    ``None`` for any other value, an empty or a repeated one."""
    values = request.query_params.getlist(_DRY_RUN_PARAMETER)
    if not values:
        return False
    if len(values) == 1:
        return _DRY_RUN_VALUES.get(values[0])
    return None


async def _answer_erasure(
    installed: InstalledWebAuth,
    holdings: PersonHoldings,
    app_name: str,
    subject: str,
    request: Request,
) -> Response:
    async with StepTimer("people_erasure.ended", _log) as step:
        dry_run = _dry_run_in(request)
        if dry_run is None:
            step.refuse("dry_run")
            return JSONResponse(_DRY_RUN_REFUSAL, status_code=HTTPStatus.UNPROCESSABLE_ENTITY)
        step.add(dry_run=dry_run)
        if dry_run:
            erasure = await on_worker(lambda: _count_of(installed, holdings, app_name, subject))
        else:
            # A cancelled request must not interrupt the erasure, nor a task the host's `erase`
            # starts with `anyio.from_thread.run`, which belongs to the request's own scope.
            # A shielded scope with no deadline; `CancelScope` itself would type as swallowing
            # exceptions.
            with anyio.fail_after(None, shield=True):
                erasure = await on_worker(lambda: _erase(installed, holdings, app_name, subject))
        step.add(**erasure.totals)
        if erasure.status == HTTPStatus.CONFLICT:
            step.refuse("busy")
        elif erasure.status == HTTPStatus.INTERNAL_SERVER_ERROR:
            step.fail("leftover")
    headers = (
        {"Retry-After": str(_BUSY_RETRY_AFTER_SECONDS)}
        if erasure.status == HTTPStatus.CONFLICT
        else None
    )
    return JSONResponse(erasure.body, status_code=erasure.status, headers=headers)


def _count_of(
    installed: InstalledWebAuth, holdings: PersonHoldings, app_name: str, subject: str
) -> _Erasure:
    """Read the sessions in one sign-in entry, then ask the host, after the entry has exited."""
    with installed.sign_in() as stores:
        sessions = len(stores.sessions.summaries_for_user(subject))
    return _counted(
        HTTPStatus.OK,
        app_name,
        subject,
        dry_run=True,
        sessions=sessions,
        counts=holdings.census(subject),
    )


def _erase(
    installed: InstalledWebAuth, holdings: PersonHoldings, app_name: str, subject: str
) -> _Erasure:
    """Enter ``stop_work``; when no work is busy, end the sessions in one sign-in entry and call
    ``erase`` after the entry has exited; build the answer before the block lifts."""
    blocked = False
    try:
        with holdings.stop_work(subject) as busy:
            blocked = True
            if busy:
                return _Erasure(
                    HTTPStatus.CONFLICT,
                    _erasure_body(app_name, subject, busy=_kind_counts(busy)),
                    {"busy": sum(kind.count for kind in busy)},
                )
            with installed.sign_in() as stores:
                ended = stores.sessions.delete_for_user(subject)
            return _erased(app_name, subject, ended, holdings.erase(subject))
    except StoreUnavailableError as lost:
        if not blocked:
            raise
        raise _StoreLostAfterWorkWasBlocked from lost


def _erased(
    app_name: str, subject: str, sessions: int, outcome: PersonCounts | ErasureIncomplete
) -> _Erasure:
    if not isinstance(outcome, ErasureIncomplete):
        return _counted(
            HTTPStatus.OK, app_name, subject, dry_run=False, sessions=sessions, counts=outcome
        )
    counted = _counted(
        HTTPStatus.INTERNAL_SERVER_ERROR,
        app_name,
        subject,
        dry_run=False,
        sessions=sessions,
        counts=outcome.counts,
    )
    leftover = [
        {"kind": item.kind, "count": item.count, "path": item.path.as_posix()}
        for item in outcome.leftover
    ]
    return _Erasure(
        counted.status,
        {**counted.body, "leftover": leftover},
        {**counted.totals, "leftovers": len(leftover)},
    )


def _counted(
    status: HTTPStatus,
    app_name: str,
    subject: str,
    *,
    dry_run: bool,
    sessions: int,
    counts: PersonCounts,
) -> _Erasure:
    body = _erasure_body(
        app_name,
        subject,
        dry_run=dry_run,
        kinds=[{"kind": SESSION_KIND, "count": sessions}, *_kind_counts(counts.kinds)],
        affects_others=[
            {"kind": item.kind, "count": item.count, "action": item.action.value}
            for item in counts.affects_others
        ],
    )
    totals = {
        "sessions": sessions,
        "items": sum(kind.count for kind in counts.kinds),
        "others": sum(item.count for item in counts.affects_others),
    }
    return _Erasure(status, body, totals)


def _erasure_body(app_name: str, subject: str, **keys: object) -> dict[str, object]:
    return {"people_erasure": _ERASURE_VERSION, "app": app_name, "subject": subject, **keys}


def _kind_counts(kinds: Sequence[KindCount]) -> list[dict[str, object]]:
    return [{"kind": kind.kind, "count": kind.count} for kind in kinds]
