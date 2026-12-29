"""The host's files in the people export: they ride under `files/`, streamed, and a download that
breaks off never ends as a complete one.

The host is `test_web_auth_people`'s."""

from __future__ import annotations

import io
import logging
import zipfile
from dataclasses import replace
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any

import anyio
import httpx2
import pytest
from starlette.requests import ClientDisconnect

from tests.support.asgi_arrangement import (
    SPEC_WITH_CONCURRENT_READER,
    SPEC_WITHOUT_CONCURRENT_READER,
    an_http_scope,
    body_of,
    completed,
    drive,
)
from tests.support.log_records import fields_of, lines_of
from tests.support.people_arrangement import (
    OPERATOR_SUBJECT,
    PERSON,
    FileOnTheHost,
    HoldingsInMemory,
    PeopleHost,
    a_people_host,
    an_admin_token,
    export_path,
    holdings_of,
    unpacked,
)
from tests.support.request_line_arrangement import TRUSTED_PEER
from tests.support.web_auth_config_arrangement import HTTPS_TEST_SERVER
from webauth.ports import HeldExport, HeldFile, StoreUnavailableError

if TYPE_CHECKING:
    from collections.abc import Callable

    from starlette.types import Message, Scope

pytestmark = pytest.mark.integration

SUBJECT_HOLDING_FILES_ONLY = "a-subject-webauth-holds-nothing-of"
MEBIBYTE = 1 << 20


def _a_large_content() -> bytes:
    return bytes(range(256)) * (3 * 4096) + b"tail"


def _an_error_with_a_cause() -> OSError:
    error = OSError("lost")
    error.__cause__ = KeyError("root")
    return error


def _an_export_scope(host: PeopleHost, *, spec_version: str) -> Scope:
    headers = [
        (b"host", httpx2.URL(HTTPS_TEST_SERVER).host.encode()),
        (b"authorization", f"Bearer {an_admin_token(host.world)}".encode()),
    ]
    return an_http_scope(
        host.composed.app,
        export_path(PERSON.id),
        headers=headers,
        spec_version=spec_version,
        client=(TRUSTED_PEER, 55000),
    )


def _the_export_line(
    caplog: pytest.LogCaptureFixture, files: list[FileOnTheHost], *, subject: str = PERSON.id
) -> dict[str, object]:
    """The export's one line, which names neither a file, the exported `subject` nor the caller."""
    (line,) = lines_of(caplog, "people_export.ended")
    written = fields_of(line)
    unnamed = [subject, PERSON.username, OPERATOR_SUBJECT, *(file.path for file in files)]
    assert not [
        value for value in map(str, written.values()) if any(name in value for name in unnamed)
    ]
    return written


def _events(files: list[FileOnTheHost]) -> list[tuple[str, str]]:
    return [(event, path) for event, path, _thread in files[0].journal if event != "read"]


def _sharing_a_journal(*files: FileOnTheHost) -> list[FileOnTheHost]:
    """`files` with one new journal, so a case's files start empty in every run."""
    journal: list[tuple[str, str, int]] = []
    return [replace(file, journal=journal) for file in files]


@pytest.mark.parametrize(
    "files",
    [
        pytest.param([FileOnTheHost(b"a picture")], id="one-file"),
        pytest.param(
            [
                FileOnTheHost(b"second by name", path="b-clip"),
                FileOnTheHost(b"in a folder", path="a/c.d_e-f"),
                FileOnTheHost(b"first by name", path="0-clip"),
            ],
            id="three-files-in-the-hosts-order",
        ),
        pytest.param([FileOnTheHost(b"")], id="an-empty-file"),
        pytest.param([FileOnTheHost(_a_large_content())], id="a-file-of-several-blocks"),
    ],
)
def test_people_05_the_hosts_files_ride_under_files_and_export_json_is_the_last_member(
    files: list[FileOnTheHost], caplog: pytest.LogCaptureFixture
) -> None:
    """PEOPLE-05, PEOPLE-13, PEOPLE-15: byte for byte, listed in the host's order, one reader at a
    time, for a subject webauth holds nothing of."""
    files = _sharing_a_journal(*files)
    host = a_people_host(holdings=holdings_of(*files))
    caplog.set_level(logging.INFO)

    response = host.exporting(SUBJECT_HOLDING_FILES_ONLY)

    exported = unpacked(response)
    names = [f"files/{file.path}" for file in files]
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/zip"
    assert "content-length" not in response.headers
    assert exported.members == [*names, "export.json"]
    assert exported.files == {name: file.content for name, file in zip(names, files, strict=True)}
    assert exported.document["files"] == [
        {"path": name, "kind": "video", "bytes": len(file.content)}
        for name, file in zip(names, files, strict=True)
    ]
    assert _events(files) == [(event, file.path) for file in files for event in ("open", "close")]
    line = _the_export_line(caplog, files, subject=SUBJECT_HOLDING_FILES_ONLY)
    assert (line["outcome"], line["archive_bytes"]) == ("ok", len(response.content))


def test_people_05_a_large_file_leaves_in_blocks_smaller_than_the_file() -> None:
    """PEOPLE-05: no file is held whole in memory."""
    host = a_people_host(holdings=holdings_of(FileOnTheHost(_a_large_content())))

    sent, raised = anyio.run(
        lambda: drive(
            host.composed.app,
            _an_export_scope(host, spec_version=SPEC_WITH_CONCURRENT_READER),
            body_chunks=(b"",),
        )
    )

    assert raised is None
    assert completed(sent)
    chunks = [message["body"] for message in sent if message["type"] == "http.response.body"]
    assert max(map(len, chunks)) < 2 * MEBIBYTE
    with zipfile.ZipFile(io.BytesIO(body_of(sent))) as archive:
        assert archive.testzip() is None


def test_people_15_a_file_is_opened_read_and_closed_off_the_event_loop() -> None:
    """PEOPLE-15."""
    file = FileOnTheHost(_a_large_content())
    host = a_people_host(holdings=holdings_of(file))
    event_loop_threads = host.noting_the_event_loop_threads()

    host.exporting(PERSON.id)

    assert event_loop_threads
    assert not {thread for _event, _path, thread in file.journal} & set(event_loop_threads)


@pytest.mark.parametrize(
    ("files", "failure", "cause"),
    [
        pytest.param(
            [FileOnTheHost(b"never read", open_failure=OSError("gone"))],
            OSError,
            type(None),
            id="fails-on-open",
        ),
        pytest.param(
            [FileOnTheHost(_a_large_content(), read_failure=_an_error_with_a_cause())],
            OSError,
            KeyError,
            id="fails-mid-file",
        ),
        pytest.param(
            [
                FileOnTheHost(_a_large_content(), path="first"),
                FileOnTheHost(b"half", path="second", read_failure=RuntimeError("lost")),
                FileOnTheHost(b"never opened", path="third"),
            ],
            RuntimeError,
            type(None),
            id="fails-in-the-second-file",
        ),
        pytest.param(
            [FileOnTheHost(b"short", declared=6)],
            ValueError,
            type(None),
            id="gives-fewer-bytes-than-declared",
        ),
        pytest.param(
            [FileOnTheHost(_a_large_content(), declared=MEBIBYTE)],
            ValueError,
            type(None),
            id="gives-more-bytes-than-declared",
        ),
        pytest.param(
            [FileOnTheHost(b"half", read_failure=StoreUnavailableError("down"))],
            StoreUnavailableError,
            type(None),
            id="loses-its-store-mid-stream",
        ),
    ],
)
@pytest.mark.parametrize(
    "spec_version", [SPEC_WITH_CONCURRENT_READER, SPEC_WITHOUT_CONCURRENT_READER]
)
def test_people_05_a_file_that_fails_breaks_the_download_off(
    files: list[FileOnTheHost],
    failure: type[Exception],
    cause: type,
    spec_version: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """PEOPLE-05, PEOPLE-13: no proper end, no `export.json`, no directory, the reader closed, the
    line `failed` and the error raised with its cause, whichever way the server reports a caller who
    left."""
    files = _sharing_a_journal(*files)
    host = a_people_host(holdings=holdings_of(*files))
    caplog.set_level(logging.INFO)

    sent, raised = anyio.run(
        lambda: drive(
            host.composed.app,
            _an_export_scope(host, spec_version=spec_version),
            body_chunks=(b"",),
        )
    )

    assert raised is not None
    assert (type(raised), type(raised.__cause__)) == (failure, cause)
    assert not completed(sent)
    assert b"export.json" not in body_of(sent)
    with pytest.raises(zipfile.BadZipFile):
        zipfile.ZipFile(io.BytesIO(body_of(sent)))
    opened = [path for event, path, _thread in files[0].journal if event == "open"]
    closed = [path for event, path, _thread in files[0].journal if event == "close"]
    assert closed == [file.path for file in files if file.path in opened and not file.open_failure]
    assert "third" not in opened
    line = _the_export_line(caplog, files)
    assert (line["outcome"], line["error_type"]) == ("failed", failure.__name__)
    assert "archive_bytes" not in line


async def _leave_mid_file(host: PeopleHost, *, spec_version: str) -> BaseException | None:
    """Export `PERSON` and leave after the first body chunk, as a server of `spec_version` reports
    it: an `http.disconnect` to receive, or an `OSError` from the send. The raise is answered."""
    left = anyio.Event()
    requests: list[Message] = [{"type": "http.request", "body": b"", "more_body": False}]

    async def receive() -> Message:
        if requests:
            return requests.pop()
        await left.wait()
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        if message["type"] != "http.response.body":
            return
        if spec_version == SPEC_WITHOUT_CONCURRENT_READER:
            raise OSError("the caller left")
        left.set()
        await anyio.sleep_forever()

    scope = _an_export_scope(host, spec_version=spec_version)
    with anyio.fail_after(5):
        try:
            await host.composed.app(scope, receive, send)
        except ClientDisconnect as error:
            return error
    return None


@pytest.mark.parametrize(
    ("spec_version", "raised"),
    [
        pytest.param(SPEC_WITH_CONCURRENT_READER, type(None), id="a-disconnect-to-receive"),
        pytest.param(SPEC_WITHOUT_CONCURRENT_READER, ClientDisconnect, id="a-send-that-fails"),
    ],
)
def test_people_13_a_caller_who_leaves_mid_file_is_cancelled_and_the_reader_closed(
    spec_version: str, raised: type, caplog: pytest.LogCaptureFixture
) -> None:
    """PEOPLE-13: the line never says `ok`, and the next export answers."""
    first, second = _sharing_a_journal(
        FileOnTheHost(_a_large_content(), path="first"), FileOnTheHost(b"b", path="second")
    )
    host = a_people_host(holdings=holdings_of(first, second))
    caplog.set_level(logging.INFO)

    error = anyio.run(lambda: _leave_mid_file(host, spec_version=spec_version))

    assert type(error) is raised
    assert _events([first]) == [("open", "first"), ("close", "first")]
    line = _the_export_line(caplog, [first, second])
    assert line["outcome"] == "cancelled"
    assert "archive_bytes" not in line
    assert unpacked(host.exporting(PERSON.id)).members[-1] == "export.json"


def test_people_06_a_value_that_slips_in_beside_a_file_answers_500_and_opens_no_file() -> None:
    """PEOPLE-05, PEOPLE-06: no byte of the ZIP leaves before `export.json` is whole."""
    file = FileOnTheHost(b"a picture")
    data: dict[str, Any] = {}
    host = a_people_host(
        holdings=HoldingsInMemory(HeldExport(data=data, files=(file.held(),), withheld=()))
    )
    data["slipped"] = b"bytes"

    response = host.exporting(PERSON.id)

    assert response.status_code == 500
    assert response.headers["content-type"] != "application/zip"
    assert file.journal == []


def test_people_03_a_refused_caller_reaches_no_file() -> None:
    """PEOPLE-03."""
    file = FileOnTheHost(b"a picture")
    host = a_people_host(holdings=holdings_of(file))

    response = host.exporting(PERSON.id, headers={})

    assert response.status_code == 401
    assert host.holdings.exported == []
    assert file.journal == []


def _a_held_file(path: str = "3f2a", kind: str = "video", size: Any = 1) -> HeldFile:
    return HeldFile(PurePosixPath(path), kind, size, FileOnTheHost().open)


def _a_held_export_of(*paths: str) -> HeldExport:
    return HeldExport(data={}, files=tuple(map(_a_held_file, paths)), withheld=())


@pytest.mark.parametrize(
    ("make", "field"),
    [
        pytest.param(lambda: _a_held_file(""), "HeldFile.path", id="an-empty-path"),
        pytest.param(lambda: _a_held_file("/etc/x"), "HeldFile.path", id="an-absolute-path"),
        pytest.param(lambda: _a_held_file("a/../x"), "HeldFile.path", id="a-parent-step"),
        pytest.param(lambda: _a_held_file("a\\x"), "HeldFile.path", id="a-backslash"),
        pytest.param(lambda: _a_held_file("Clip"), "HeldFile.path", id="an-uppercase-letter"),
        pytest.param(lambda: _a_held_file("my clip"), "HeldFile.path", id="a-space"),
        pytest.param(lambda: _a_held_file("a/.clip"), "HeldFile.path", id="a-leading-dot"),
        pytest.param(lambda: _a_held_file("clip\n"), "HeldFile.path", id="a-control-character"),
        pytest.param(lambda: _a_held_file("cl\u00e4p"), "HeldFile.path", id="a-non-ascii-letter"),
        pytest.param(lambda: _a_held_file(kind="Vid eo"), "HeldFile.kind", id="a-kind-no-word"),
        pytest.param(lambda: _a_held_file(size=-1), "HeldFile.bytes", id="a-negative-size"),
        pytest.param(lambda: _a_held_file(size=True), "HeldFile.bytes", id="a-bool-size"),
        pytest.param(
            lambda: _a_held_export_of("clip", "clip"), "HeldExport.files", id="one-path-twice"
        ),
        pytest.param(
            lambda: _a_held_export_of("clip/b/c", "clip"),
            "HeldExport.files",
            id="a-file-that-is-a-folder-of-another",
        ),
    ],
)
def test_people_12_a_held_file_or_export_that_could_not_be_written_is_refused(
    make: Callable[[], object], field: str
) -> None:
    """PEOPLE-12: the error names the field and never the path."""
    with pytest.raises(ValueError, match=field.replace(".", r"\.")) as refused:
        make()

    assert "clip" not in str(refused.value).lower()
