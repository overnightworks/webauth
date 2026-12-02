"""The people routes: platform's export of one person's data, answered from what webauth and the
host hold.

The host mounts them with ``install_people_routes(app, holdings=...)`` after ``auth.install``.
The only caller is the access token the bearer gate admitted on a machine path. webauth writes the
route, the ZIP and its ``export.json`` and the person's sessions; the host's ``PersonHoldings``
supplies the rest. Platform's ``docs/people.md`` owns every shape on the wire.
"""

from __future__ import annotations

import io
import json
import logging
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Final

from fastapi import Depends, Response
from logline import StepTimer

from webauth._route_order import answer_ahead_of_the_routes_of_the_host
from webauth._worker import on_worker
from webauth.admission import GroupPath
from webauth.config import WebAuthSettingError, _installed_web_auth
from webauth.middleware.bearer_gate import bearer_caller
from webauth.ports import SESSIONS_DATA_KEY, SessionSecretKind, WithheldReason

if TYPE_CHECKING:
    from collections.abc import Sequence

    from fastapi import FastAPI

    from webauth.config import _InstalledWebAuth
    from webauth.policies import PathRules
    from webauth.ports import ExportValue, HeldExport, PersonHoldings, SessionSummary

__all__ = ["install_people_routes"]

_log = logging.getLogger(__name__)

_PEOPLE_PATH_PREFIX: Final = "/api/admin/people/"
_EXPORT_PATH: Final = _PEOPLE_PATH_PREFIX + "{subject}/export"
_ERASE_PATH: Final = _PEOPLE_PATH_PREFIX + "{subject}"
_PROBED_SUBJECT: Final = "subject"
_APPS_GROUP_SEGMENT: Final = "apps"
_MOUNTED_STATE_ATTRIBUTE: Final = "webauth_people_mounted"
_EXPORT_VERSION: Final = 1
_EXPORT_MEMBER: Final = "export.json"
_ARCHIVE_MEMBER_MODE: Final = 0o600


@dataclass(frozen=True)
class _ExportedPerson:
    archive: bytes
    sessions: int
    withheld: int


def install_people_routes(app: FastAPI, *, holdings: PersonHoldings) -> None:
    """Register the export route of platform's people routes on ``app``, answering ahead of every
    route the host added before.

    Call it once, after ``auth.install(app, bearer=...)``, with a host whose ``BearerGate`` selects
    the people paths as machine paths. Each route admits only the caller the gate admitted there
    (``bearer_caller``), so a host cannot mount one without its check. The app's name is the
    ``<name>`` of the login group ``/apps/<name>``. Everything is refused before the app changes:
    ``RuntimeError`` for an app without an installed ``WebAuth`` and for a second call;
    ``WebAuthSettingError`` for a handle built with ``oidc=None`` (naming ``oidc``), for installed
    machine paths that do not select both routes (``bearer.machine_paths``) and for a login group
    that is not ``/apps/<name>`` (``oidc.groups.login_group``).
    """
    installed = _installed_web_auth(app)
    if getattr(app.state, _MOUNTED_STATE_ATTRIBUTE, False):
        raise RuntimeError("The people routes are mounted on this app already.")
    app_name = _app_name_of(installed)
    _require_machine_paths_that_select_both_routes(installed.machine_paths)
    routes_of_the_host = len(app.router.routes)

    async def export(subject: str) -> Response:
        return await _answer_export(installed, holdings, app_name, subject)

    app.add_api_route(
        _EXPORT_PATH,
        export,
        methods=["GET"],
        dependencies=[Depends(bearer_caller)],
        include_in_schema=False,
    )
    answer_ahead_of_the_routes_of_the_host(app, routes_of_the_host)
    setattr(app.state, _MOUNTED_STATE_ATTRIBUTE, True)


def _app_name_of(installed: _InstalledWebAuth) -> str:
    login_group = installed.login_group
    if login_group is None:
        raise WebAuthSettingError("oidc must be an OidcSignIn: the people routes need its groups")
    if not isinstance(login_group, GroupPath):
        raise WebAuthSettingError("oidc.groups.login_group must be a group path /apps/<name>")
    segments = login_group.path.split("/")[1:]
    if len(segments) != 2 or segments[0] != _APPS_GROUP_SEGMENT:
        raise WebAuthSettingError("oidc.groups.login_group must be a group path /apps/<name>")
    return segments[1]


def _require_machine_paths_that_select_both_routes(machine_paths: PathRules | None) -> None:
    probes = (path.replace("{subject}", _PROBED_SUBJECT) for path in (_EXPORT_PATH, _ERASE_PATH))
    if machine_paths is None or not all(machine_paths.matches(probe) for probe in probes):
        raise WebAuthSettingError(
            "bearer.machine_paths must select both people routes, "
            f"the paths below {_PEOPLE_PATH_PREFIX}",
        )


async def _answer_export(
    installed: _InstalledWebAuth, holdings: PersonHoldings, app_name: str, subject: str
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
    installed: _InstalledWebAuth, holdings: PersonHoldings, app_name: str, subject: str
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
        "exported_at": _rfc3339(exported_at),
        "data": _writable(_data_with(held, sessions)),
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


def _rfc3339(instant: datetime) -> str:
    """The instant in UTC with ``Z``; its sub-second part is written when it is not zero. An
    instant without an offset is read as UTC, as a stored session's is."""
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=UTC)
    return instant.astimezone(UTC).isoformat().removesuffix("+00:00") + "Z"


def _writable(value: ExportValue) -> object:
    """The value as plain JSON types; anything outside ``ExportValue`` raises ``TypeError``."""
    match value:
        case bool() | int() | float() | str() | None:
            return value
        case datetime():
            return _rfc3339(value)
        case Mapping():
            return {key: _writable(item) for key, item in value.items()}
        case list() | tuple():
            return [_writable(item) for item in value]
        case _:
            raise TypeError(f"{type(value).__name__} is not an export value")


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
