"""The people routes: platform's export and erasure of one person's data, answered from what
webauth and the host hold.

``WebAuth.install`` adds them for the host's ``people`` holdings. The only caller is the access
token the bearer gate admitted on a machine path. webauth writes the routes, the ZIP and its
``export.json``, both erasure bodies and the person's sessions; the host's ``PersonHoldings``
supplies the rest. Platform's ``docs/people.md`` owns every shape on the wire.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from http import HTTPStatus
from typing import TYPE_CHECKING, Final

import anyio
from fastapi import Depends, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from logline import StepTimer
from starlette.requests import ClientDisconnect

from webauth._export_json import export_json_of
from webauth._route_order import answer_ahead_of_the_routes_of_the_host
from webauth._setting_error import WebAuthSettingError
from webauth._worker import on_worker
from webauth.admission import GroupPath
from webauth.middleware.bearer_gate import bearer_caller
from webauth.people import PEOPLE_PATH_PREFIX
from webauth.people._archive import archive_chunks, member_path
from webauth.ports import (
    SESSION_KIND,
    SESSIONS_DATA_KEY,
    ErasureIncomplete,
    SessionSecretKind,
    StoreUnavailableError,
    WithheldReason,
)

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable, Generator, Sequence

    from fastapi import FastAPI
    from starlette.types import Receive, Scope, Send

    from webauth._installed import InstalledWebAuth
    from webauth.admission import EverySubject
    from webauth.policies import PathRules
    from webauth.ports import (
        HeldExport,
        HeldFile,
        KindCount,
        PersonCounts,
        PersonHoldings,
        SessionSummary,
    )

__all__ = ["PeopleRoutes", "people_routes_of"]

_log = logging.getLogger(__name__)

_EXPORT_PATH: Final = PEOPLE_PATH_PREFIX + "{subject}/export"
_ERASE_PATH: Final = PEOPLE_PATH_PREFIX + "{subject}"
_PROBED_SUBJECT: Final = "subject"
_APPS_GROUP_SEGMENT: Final = "apps"
_EXPORT_VERSION: Final = 1
_ERASURE_VERSION: Final = 1
_DRY_RUN_PARAMETER: Final = "dry_run"
_DRY_RUN_VALUES: Final = {"true": True, "false": False}
_BUSY_RETRY_AFTER_SECONDS: Final = 60
_DRY_RUN_REFUSAL: Final = {"detail": "dry_run must be given once, as exactly true or false"}


@dataclass(frozen=True)
class _ExportedPerson:
    """What one export holds before its first byte leaves: the finished ``export.json``, the
    host's files still unopened, and the counts of its log line."""

    export_json: bytes
    files: tuple[HeldFile, ...]
    exported_at: datetime
    sessions: int
    withheld: int


@dataclass(frozen=True)
class _Erasure:
    """What one call to the erase route answers, and the totals its log line carries."""

    status: HTTPStatus
    body: dict[str, object]
    totals: dict[str, int]


class _StoreLostAfterWorkWasBlocked(Exception):
    """A ``StoreUnavailableError`` after ``stop_work`` has blocked work: not the 503, which
    promises that nothing changed."""


@dataclass(frozen=True)
class PeopleRoutes:
    """The two people routes over the host's ``holdings``, for the app ``app_name``."""

    holdings: PersonHoldings
    app_name: str

    def add_to(self, app: FastAPI, installed: InstalledWebAuth) -> None:
        """Register both routes on ``app``, answering ahead of every route standing on it, the
        sign-in routes' own among them.

        Each route admits only the caller the gate admitted there (``bearer_caller``), so a host
        cannot mount one without its check.
        """
        holdings, app_name = self.holdings, self.app_name
        routes_before = len(app.router.routes)

        async def export(subject: str) -> Response:
            return _ExportDownload(lambda: _export_of(installed, holdings, app_name, subject))

        async def erase(request: Request, subject: str) -> Response:
            return await _answer_erasure(installed, holdings, app_name, subject, request)

        for path, endpoint, method in (
            (_EXPORT_PATH, export, "GET"),
            (_ERASE_PATH, erase, "DELETE"),
        ):
            app.add_api_route(
                path,
                endpoint,
                methods=[method],
                dependencies=[Depends(bearer_caller)],
                include_in_schema=False,
            )
        answer_ahead_of_the_routes_of_the_host(app, routes_before)


def people_routes_of(
    holdings: PersonHoldings,
    *,
    machine_paths: PathRules | None,
    login_group: GroupPath | EverySubject,
) -> PeopleRoutes:
    """The routes over ``holdings`` for the app named by the login group ``/apps/<name>``, once
    the machine paths select both routes; ``WebAuthSettingError`` otherwise."""
    _require_machine_paths_that_select_both_routes(machine_paths)
    segments = login_group.path.split("/")[1:] if isinstance(login_group, GroupPath) else []
    if len(segments) != 2 or segments[0] != _APPS_GROUP_SEGMENT:
        raise WebAuthSettingError("oidc.groups.login_group", "must be a group path /apps/<name>")
    return PeopleRoutes(holdings, segments[1])


def _require_machine_paths_that_select_both_routes(machine_paths: PathRules | None) -> None:
    probes = (path.replace("{subject}", _PROBED_SUBJECT) for path in (_EXPORT_PATH, _ERASE_PATH))
    if machine_paths is None or not all(machine_paths.matches(probe) for probe in probes):
        raise WebAuthSettingError(
            "bearer.machine_paths",
            f"must select both people routes, the paths below {PEOPLE_PATH_PREFIX}",
        )


class _ExportDownload(StreamingResponse):
    """The export's answer, which streams the ZIP once ``prepare`` has answered, and writes the
    download's one line when it ends, however it ends.

    What fails in ``prepare`` leaves before the response has started, so it still decides the
    status. Each chunk of the ZIP is made in a worker call of its own, so no thread waits for a
    slow caller.
    """

    def __init__(self, prepare: Callable[[], _ExportedPerson]) -> None:
        super().__init__(self._chunks_from_workers(), media_type="application/zip")
        self._prepare = prepare
        self._chunks: Generator[bytes]
        self._archive_bytes = 0
        self._failure_of_a_chunk: Exception | None = None
        self._sent_whole = False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async with StepTimer("people_export.ended", _log) as step:
            exported = await on_worker(self._prepare)
            step.add(sessions=exported.sessions, withheld=exported.withheld)
            self._chunks = archive_chunks(
                exported.export_json, exported.files, exported.exported_at
            )
            try:
                await self._stream_and_close(scope, receive, send)
            except ClientDisconnect:
                # Starlette makes this of every `OSError`, a failed read of a file among them.
                if self._failure_of_a_chunk is not None:
                    raise self._failure_of_a_chunk from self._failure_of_a_chunk.__cause__
                step.end_cancelled()
                raise
            # A caller who leaves can also end the stream without a raise.
            if self._sent_whole:
                step.add(archive_bytes=self._archive_bytes)
            else:
                step.end_cancelled()

    async def stream_response(self, send: Send) -> None:
        await super().stream_response(send)
        self._sent_whole = True

    async def _stream_and_close(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            # The response closes no iterator, and a suspended one holds the host's file open.
            with anyio.fail_after(None, shield=True):
                await on_worker(self._chunks.close)

    async def _chunks_from_workers(self) -> AsyncIterator[bytes]:
        while True:
            try:
                chunk = await on_worker(lambda: next(self._chunks, None))
            except Exception as failure:
                self._failure_of_a_chunk = failure
                raise
            if chunk is None:
                return
            self._archive_bytes += len(chunk)
            yield chunk


def _export_of(
    installed: InstalledWebAuth, holdings: PersonHoldings, app_name: str, subject: str
) -> _ExportedPerson:
    """Read the sessions in one sign-in entry, then ask the host, after the entry has exited."""
    with installed.sign_in() as stores:
        sessions = stores.sessions.summaries_for_user(subject)
    held = holdings.export(subject)
    exported_at = datetime.fromtimestamp(int(installed.config.wall_clock()), UTC)
    files = [
        {"path": member_path(file), "kind": file.kind, "bytes": file.bytes} for file in held.files
    ]
    withheld = [*_withheld_entries(held), *_session_secrets_withheld(sessions)]
    document = {
        "people_export": _EXPORT_VERSION,
        "app": app_name,
        "subject": subject,
        "exported_at": export_json_of("exported_at", exported_at),
        "data": export_json_of("the export data", _data_with(held, sessions)),
        "files": files,
        "withheld": withheld,
    }
    export_json = json.dumps(document, allow_nan=False, ensure_ascii=False).encode()
    return _ExportedPerson(export_json, held.files, exported_at, len(sessions), len(withheld))


def _data_with(held: HeldExport, sessions: Sequence[SessionSummary]) -> Mapping[str, object]:
    if not sessions:
        return held.data
    return {
        **held.data,
        SESSIONS_DATA_KEY: [
            {
                "started_at": session.started_at,
                "expires_at": session.expires_at,
                "account_language": session.account_language,
                "account_theme": session.account_theme,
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
