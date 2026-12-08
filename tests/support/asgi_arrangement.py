"""ASGI scopes, and a drive of an app over them, over no adapter."""

from __future__ import annotations

import enum
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, Final

import anyio

if TYPE_CHECKING:
    from fastapi import FastAPI
    from starlette.types import ASGIApp, Message, Scope

SPEC_WITH_CONCURRENT_READER = "2.3"
SPEC_WITHOUT_CONCURRENT_READER = "2.4"
DRIVE_DEADLINE_SECONDS: Final = 5


class StartSend(enum.Enum):
    """How the server takes the response start; the suspended modes need a concurrent
    reader of the body (ASGI spec before 2.4), because the excess arrives while the start
    is still in its send. HELD_PAST_THE_DEADLINE holds the start in its send for longer than
    the drive deadline and only then records it, so a send left unbounded shows as a start."""

    PLAIN = enum.auto()
    SUSPENDED_BEFORE_ACCEPTING = enum.auto()
    SUSPENDED_AFTER_ACCEPTING = enum.auto()
    HELD_PAST_THE_DEADLINE = enum.auto()


async def no_receive() -> Message:
    return {"type": "http.disconnect"}


def an_http_scope(
    app: FastAPI | None = None,
    path: str = "/boom",
    *,
    method: str = "GET",
    headers: Iterable[tuple[bytes, bytes]] = (),
    spec_version: str | None = None,
    raw_path: bytes | None = None,
    root_path: str = "",
    scheme: str = "https",
    client: tuple[str, int] | None = ("203.0.113.7", 1234),
    server: object = ("testserver", 443),
) -> Scope:
    """The scope a server hands the app; `client` and `server` take `None` or any form the case
    needs (a unix socket's server is a path and `None`, and it has no client)."""
    asgi = {"version": "3.0"}
    if spec_version is not None:
        asgi["spec_version"] = spec_version
    return {
        "type": "http",
        "asgi": asgi,
        "http_version": "1.1",
        "method": method,
        "scheme": scheme,
        "path": path,
        "raw_path": path.encode() if raw_path is None else raw_path,
        "query_string": b"",
        "headers": list(headers),
        "client": client,
        "server": server,
        "root_path": root_path,
        **({} if app is None else {"app": app}),
    }


def as_a_websocket_scope(scope: Scope) -> Scope:
    """`scope`, an http one, as the websocket scope of the same connection."""
    http_only = {"method", "http_version"}
    return {
        **{key: value for key, value in scope.items() if key not in http_only},
        "type": "websocket",
        "scheme": {"http": "ws", "https": "wss"}[scope["scheme"]],
    }


async def drive(
    app: ASGIApp,
    scope: Scope,
    *,
    body_chunks: Sequence[bytes] | None = None,
    start_send: StartSend = StartSend.PLAIN,
) -> tuple[list[Message], BaseException | None]:
    sent: list[Message] = []
    start_entered, excess_handed, response_complete = anyio.Event(), anyio.Event(), anyio.Event()
    pending = list(body_chunks or ())

    async def receive() -> Message:
        if body_chunks is None:
            return await no_receive()
        if pending:
            if start_send is not StartSend.PLAIN:
                await start_entered.wait()
            chunk = pending.pop(0)
            if not pending:
                excess_handed.set()
            return {"type": "http.request", "body": chunk, "more_body": bool(pending)}
        await response_complete.wait()
        return await no_receive()

    async def record(message: Message) -> None:
        is_start = message["type"] == "http.response.start"
        if is_start and start_send is not StartSend.PLAIN:
            start_entered.set()
            if start_send is StartSend.HELD_PAST_THE_DEADLINE:
                await anyio.sleep(DRIVE_DEADLINE_SECONDS)
            if start_send is StartSend.SUSPENDED_BEFORE_ACCEPTING:
                await _until_excess_is_handled(excess_handed)
        sent.append(message)
        if completed([message]):
            response_complete.set()
        if is_start and start_send is StartSend.SUSPENDED_AFTER_ACCEPTING:
            await _until_excess_is_handled(excess_handed)

    raised: BaseException | None = None
    with anyio.fail_after(DRIVE_DEADLINE_SECONDS):
        try:
            await app(scope, receive, record)
        except Exception as error:
            raised = error
    return sent, raised


async def _until_excess_is_handled(excess_handed: anyio.Event) -> None:
    await excess_handed.wait()
    await anyio.wait_all_tasks_blocked()


def starts(messages: list[Message]) -> list[Message]:
    return [message for message in messages if message["type"] == "http.response.start"]


def completed(messages: list[Message]) -> bool:
    return any(
        message["type"] == "http.response.body" and not message.get("more_body", False)
        for message in messages
    )


def body_of(messages: list[Message]) -> bytes:
    return b"".join(
        message.get("body", b"") for message in messages if message["type"] == "http.response.body"
    )
