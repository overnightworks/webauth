"""The real HTTPS endpoints, served from loopback under a certificate of a throwaway authority,
and the loopback ports that accept nothing, answer nothing or are closed."""

from __future__ import annotations

import contextlib
import gzip
import json
import socket
import ssl
import threading
import time
import urllib.parse
from collections.abc import Callable, Generator, Mapping
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, cast

import pytest
import trustme

from tests.support.oidc_arrangement import served_key_set
from tests.support.provider_metadata import (
    METADATA_LIMIT_BYTES,
    a_json_object_of_bytes,
    a_provider_metadata,
)

SILENT_HOLD_SECONDS = 10
"""How long `/silent` keeps a request unanswered unless the test releases it."""
DRIP_INTERVAL_SECONDS = 0.2
"""How long `/dripping-head` and `/dripping-body` wait between two bytes."""
SERVED_TOKEN_ANSWER = json.dumps(
    {"access_token": "served-access-token", "id_token": "served.id.token", "token_type": "Bearer"}
).encode()
REFUSED_TOKEN_ANSWER = json.dumps({"error": "invalid_grant"}).encode()
_OVERSIZED_ANSWER_BYTES = 2 * (64 * 1024)


@dataclass(frozen=True)
class ReceivedRequest:
    """One request as the server read it: `headers` lower-cased, `header_lines` as they arrived."""

    method: str
    path: str
    headers: Mapping[str, str]
    body: bytes
    header_lines: tuple[tuple[str, str], ...] = ()


@dataclass
class LoopbackHttpsServer:
    """Answers by path, whatever the method or query: `/token` a token answer,
    `/token-refused` a 400 `invalid_grant`, `/token-unauthorized` the same body as a 401,
    `/token-created` the token answer as a 201, `/token-failing` an empty 500,
    `/token-failing-past-limit` a 500 one byte past `64 * 1024`, `/token-at-limit`
    and `/token-past-limit` a body of `64 * 1024` and one byte more, `/token-reflecting` a
    token answer whose header block carries the request body as a malformed line, `/moved` a
    302, `/moved-stalling` a 302
    whose body never arrives until released, `/missing` a 404,
    `/oversized` a body past every size limit, `/.well-known/openid-configuration` the
    discovery document of this server as its own issuer, `/metadata-at-limit` and
    `/metadata-past-limit` a valid JSON object of `METADATA_LIMIT_BYTES` and
    one byte more, `/compressed` the key set
    gzipped, `/silent` nothing until released, `/dripping-status`,
    `/dripping-head` and `/dripping-body` a 200 whose status line, header
    block or body arrives one byte every `DRIP_INTERVAL_SECONDS` until
    released, hung up on or `SILENT_HOLD_SECONDS` have passed, any path ending
    in `/account` as `account` says, and any other path the key set.
    """

    base_url: str
    received: list[ReceivedRequest]
    silent_request_arrived: threading.Event
    release_silent_request: threading.Event
    account: AccountAnswers

    @property
    def requested_paths(self) -> list[str]:
        return [request.path for request in self.received]


def account_representation(**members: object) -> dict[str, object]:
    """The account as the issuer's account interface answers it: its person's names and
    attributes, and metadata that offers `theme` for editing. `members` replace members."""
    return {
        "username": "ada",
        "firstName": "Ada",
        "attributes": {"locale": ["de"]},
        "userProfileMetadata": {"attributes": [{"name": "theme", "readOnly": False}]},
    } | members


@dataclass
class AccountAnswers:
    """What a GET and a POST of a path ending in `/account` answer."""

    read: Route
    write: Route


class _RecordingServer(HTTPServer):
    """The state the handler shares with the test: what arrived and the hold on `/silent`."""

    def __init__(self, handler: type[BaseHTTPRequestHandler]) -> None:
        super().__init__(("127.0.0.1", 0), handler)
        self.received: list[ReceivedRequest] = []
        self.silent_request_arrived = threading.Event()
        self.release_silent_request = threading.Event()
        self.account = AccountAnswers(
            read=answering(200, json.dumps(account_representation()).encode()),
            write=answering(204, b""),
        )


class _LoopbackHandler(BaseHTTPRequestHandler):
    @property
    def recording(self) -> _RecordingServer:
        return cast("_RecordingServer", self.server)

    def do_GET(self) -> None:
        self._receive(b"")

    def do_POST(self) -> None:
        self._receive(self.rfile.read(int(self.headers.get("Content-Length", "0"))))

    def _receive(self, body: bytes) -> None:
        headers = {name.lower(): value for name, value in self.headers.items()}
        header_lines = tuple((name, value) for name, value in self.headers.items())
        self.recording.received.append(
            ReceivedRequest(self.command, self.path, headers, body, header_lines)
        )
        route = urllib.parse.urlsplit(self.path).path
        if route.endswith("/account"):
            account = self.recording.account
            (account.read if self.command == "GET" else account.write)(self, body)
        else:
            _ROUTES.get(route, _serve_the_key_set)(self, body)

    def answer(self, status: int, body: bytes, content_encoding: str | None = None) -> None:
        headers = {"Content-Length": str(len(body))}
        if content_encoding is not None:
            headers["Content-Encoding"] = content_encoding
        self.send_head(status, headers)
        # The client may hang up once it read its limit.
        with contextlib.suppress(OSError):
            self.wfile.write(body)

    def send_head(self, status: int, headers: dict[str, str]) -> None:
        # The client may already have hung up, refusing the certificate or
        # the answer.
        with contextlib.suppress(OSError):
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        del format, args


type Route = Callable[[_LoopbackHandler, bytes], None]


def answering(status: int, body: bytes) -> Route:
    return lambda handler, _body: handler.answer(status, body)


def route_of(path: str) -> Route:
    """How the server answers `path`, to answer another path the same way."""
    return _ROUTES[path]


def after(act: Callable[[], object], route: Route) -> Route:
    """`route`, answered once `act` has run."""

    def act_then_answer(handler: _LoopbackHandler, body: bytes) -> None:
        act()
        route(handler, body)

    return act_then_answer


def then_no_further_connection(route: Route) -> Route:
    """`route`, answered by a server that has stopped listening, so the next connection to it
    is refused."""

    def stop_listening_then_answer(handler: _LoopbackHandler, body: bytes) -> None:
        handler.recording.socket.close()
        route(handler, body)

    return stop_listening_then_answer


def _serve_the_key_set(handler: _LoopbackHandler, _body: bytes) -> None:
    handler.answer(200, served_key_set())


def _serve_compressed(handler: _LoopbackHandler, _body: bytes) -> None:
    handler.answer(200, gzip.compress(served_key_set()), content_encoding="gzip")


def _serve_discovery_document(handler: _LoopbackHandler, _body: bytes) -> None:
    issuer = f"https://127.0.0.1:{handler.recording.server_port}"
    handler.answer(200, a_provider_metadata(issuer))


def _stay_silent(handler: _LoopbackHandler, _body: bytes) -> None:
    handler.recording.silent_request_arrived.set()
    handler.recording.release_silent_request.wait(timeout=SILENT_HOLD_SECONDS)


def _redirect(handler: _LoopbackHandler, _body: bytes) -> None:
    handler.send_head(302, {"Location": "/certs", "Content-Length": "0"})


def _redirect_and_stall(handler: _LoopbackHandler, _body: bytes) -> None:
    handler.send_head(302, {"Location": "/certs", "Content-Length": "1"})
    handler.recording.release_silent_request.wait(timeout=SILENT_HOLD_SECONDS)


def _dripping(head: bytes) -> Route:
    def drip(handler: _LoopbackHandler, _body: bytes) -> None:
        # Dripping ends with an OSError once the client hangs up, and after
        # SILENT_HOLD_SECONDS at the latest, so a client that never hangs
        # up fails its test instead of holding it for hours.
        release = handler.recording.release_silent_request
        dripping_ends = time.monotonic() + SILENT_HOLD_SECONDS
        with contextlib.suppress(OSError):
            handler.wfile.write(head)
            while time.monotonic() < dripping_ends and not release.wait(DRIP_INTERVAL_SECONDS):
                handler.wfile.write(b"x")

    return drip


def _reflect_in_a_malformed_header(handler: _LoopbackHandler, body: bytes) -> None:
    handler.wfile.write(
        b"HTTP/1.0 200 OK\r\n"
        + body
        + f"\r\nContent-Length: {len(SERVED_TOKEN_ANSWER)}\r\n\r\n".encode()
        + SERVED_TOKEN_ANSWER
    )


_ROUTES: dict[str, Route] = {
    "/oversized": answering(200, b" " * _OVERSIZED_ANSWER_BYTES),
    "/metadata-at-limit": answering(200, a_json_object_of_bytes(METADATA_LIMIT_BYTES)),
    "/metadata-past-limit": answering(200, a_json_object_of_bytes(METADATA_LIMIT_BYTES + 1)),
    "/token": answering(200, SERVED_TOKEN_ANSWER),
    "/token-refused": answering(400, REFUSED_TOKEN_ANSWER),
    "/token-created": answering(201, SERVED_TOKEN_ANSWER),
    "/token-unauthorized": answering(401, REFUSED_TOKEN_ANSWER),
    "/token-failing": answering(500, b""),
    "/token-failing-past-limit": answering(500, b" " * (64 * 1024 + 1)),
    "/token-at-limit": answering(200, b" " * 64 * 1024),
    "/token-past-limit": answering(200, b" " * (64 * 1024 + 1)),
    "/missing": answering(404, b""),
    "/silent": _stay_silent,
    "/moved": _redirect,
    "/moved-stalling": _redirect_and_stall,
    "/dripping-status": _dripping(b"HTTP/1.1 200 "),
    "/dripping-head": _dripping(b"HTTP/1.1 200 OK\r\nX-Dripping: "),
    "/dripping-body": _dripping(b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n"),
    "/.well-known/openid-configuration": _serve_discovery_document,
    "/compressed": _serve_compressed,
    "/token-reflecting": _reflect_in_a_malformed_header,
}


@contextlib.contextmanager
def loopback_https_server(
    directory: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[LoopbackHttpsServer]:
    """Serves until the block ends, under a certificate written to `directory`
    that `SSL_CERT_FILE` makes the system trust; a test unsets it to see the
    certificate refused."""
    authority = trustme.CA()
    certificate_path, chain_path = directory / "ca.pem", directory / "server.pem"
    authority.cert_pem.write_to_path(certificate_path)
    authority.issue_cert("127.0.0.1").private_key_and_cert_chain_pem.write_to_path(chain_path)
    monkeypatch.setenv("SSL_CERT_FILE", str(certificate_path))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(chain_path)
    server = _RecordingServer(_LoopbackHandler)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    serving = threading.Thread(target=server.serve_forever, daemon=True)
    serving.start()
    try:
        yield LoopbackHttpsServer(
            f"https://127.0.0.1:{server.server_port}",
            server.received,
            server.silent_request_arrived,
            server.release_silent_request,
            server.account,
        )
    finally:
        server.release_silent_request.set()
        server.shutdown()
        server.server_close()
        serving.join(timeout=10)


@contextlib.contextmanager
def closed_loopback_port() -> Generator[int]:
    """A loopback port bound by nobody listening on it, for as long as the block lasts."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        yield probe.getsockname()[1]


@contextlib.contextmanager
def unanswering_loopback_port() -> Generator[int]:
    """A loopback port whose connections the kernel accepts but nobody ever
    answers, so a TLS handshake waits on it, for as long as the block lasts."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        yield listener.getsockname()[1]


@contextlib.contextmanager
def unconnectable_loopback_port() -> Generator[int]:
    """A loopback port whose accept queue is full, so the kernel drops every
    further connection attempt and connecting waits, for as long as the block
    lasts."""
    with socket.socket() as listener, socket.socket() as queued:
        listener.bind(("127.0.0.1", 0))
        listener.listen(0)
        queued.connect(listener.getsockname())
        yield listener.getsockname()[1]
