"""Outbound HTTPS to an issuer, over urllib3."""

from __future__ import annotations

import contextlib
import json
import logging
import ssl
import time
import urllib.parse
from collections.abc import Buffer, Callable, Generator, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from http import HTTPStatus
from pathlib import Path
from typing import TYPE_CHECKING

import urllib3
from logline import StepTimer
from pydantic import SecretStr
from urllib3.util import create_urllib3_context

from webauth._validation import HTTPS_URL_WORDING, is_https_url
from webauth.issuer_exchange import ExchangeFailure, KeySetFetchError, ProviderMetadataFetchError
from webauth.issuer_exchange._exchange import MAX_KEY_SET_BYTES, DocumentFetchError

if TYPE_CHECKING:
    from pydantic import JsonValue

_DOCUMENT_FETCH_TIMEOUT_SECONDS = 5
_DOCUMENT_FETCH_DEADLINE_SECONDS = 10
_MAX_PROVIDER_METADATA_BYTES = 64 * 1024
_JSON_MEDIA_TYPE = "application/json"

__all__ = [
    "fetch_key_set_over_https",
    "fetch_provider_metadata_over_https",
]

_log = logging.getLogger(__name__)

_REFUSED_STATUS_REASON = "status-not-accepted"
_exchanging: ContextVar[bool] = ContextVar("webauth_https_exchanging", default=False)


def log_reason(failure: ExchangeFailure) -> str:
    """The code a `.ended` line carries for `failure`: its name in lower case with hyphens."""
    return failure.name.lower().replace("_", "-")


class HttpsExchangeError(Exception):
    """An HTTPS exchange that brought back no usable answer; its message is
    the `failure`'s."""

    def __init__(self, failure: ExchangeFailure) -> None:
        super().__init__(failure.value)
        self.failure = failure


@dataclass(frozen=True)
class _HttpsAnswer:
    status: int
    body: bytes = field(repr=False)
    exceeds_limit: bool


@dataclass(frozen=True)
class _UnreadAnswer:
    """An answer judged by its status alone, whose body was never read."""

    status: int


def fetch_key_set_over_https(
    url: str,
    *,
    timeout_seconds: float = _DOCUMENT_FETCH_TIMEOUT_SECONDS,
    deadline_seconds: float = _DOCUMENT_FETCH_DEADLINE_SECONDS,
) -> bytes:
    """The production `KeySetFetch`. At most one byte past `MAX_KEY_SET_BYTES`
    is read, so the verifier refuses an oversized answer without buffering it.
    A compressed answer reaches the verifier still compressed and fails as
    invalid JSON.

    `timeout_seconds` bounds connecting and each read on its own;
    `deadline_seconds` bounds the TLS handshake and the answer together, not
    the fetch in total, so an origin that trickles bytes within each read
    timeout is cut off. Connecting, which urllib3 bounds
    by the connect timeout once per resolved address, and the host name lookup,
    which the resolver offers no way to bound, run outside the deadline. Every
    failure fails closed. A `timeout_seconds` or `deadline_seconds` of zero
    or less raises `ValueError`."""
    return _fetch_document(
        url,
        _KEY_SET,
        StepTimer("key_set_fetch.ended", _log),
        timeout_seconds=timeout_seconds,
        deadline_seconds=deadline_seconds,
    ).body


def fetch_provider_metadata_over_https(
    url: str,
    *,
    timeout_seconds: float = _DOCUMENT_FETCH_TIMEOUT_SECONDS,
    deadline_seconds: float = _DOCUMENT_FETCH_DEADLINE_SECONDS,
) -> bytes:
    """The production `ProviderMetadataFetch`: the document at `url`, whole, under
    the bounds of `fetch_key_set_over_https`. A document past
    `_MAX_PROVIDER_METADATA_BYTES` is refused as `TOO_LARGE`, valid JSON
    included, since the caller parses what it gets and a bound the caller
    had to check would be one it could forget. Every failure fails closed,
    and raises `ProviderMetadataFetchError`."""
    return _fetch_document(
        url,
        _PROVIDER_METADATA,
        StepTimer("provider_metadata_fetch.ended", _log),
        timeout_seconds=timeout_seconds,
        deadline_seconds=deadline_seconds,
    ).body


@dataclass(frozen=True)
class _FetchedDocument:
    """What differs between the documents fetched by GET."""

    name: str
    error_type: type[DocumentFetchError]
    max_body_bytes: int
    failure_is_handled: bool
    refuses_oversize: bool


_KEY_SET = _FetchedDocument(
    "key set",
    KeySetFetchError,
    MAX_KEY_SET_BYTES,
    failure_is_handled=True,
    refuses_oversize=False,
)
_PROVIDER_METADATA = _FetchedDocument(
    "provider metadata",
    ProviderMetadataFetchError,
    _MAX_PROVIDER_METADATA_BYTES,
    failure_is_handled=False,
    refuses_oversize=True,
)


def _fetch_document(
    url: str,
    document: _FetchedDocument,
    step: StepTimer,
    *,
    timeout_seconds: float,
    deadline_seconds: float,
) -> _HttpsAnswer:
    if not is_https_url(url):
        raise document.error_type(
            f"refusing to fetch the {document.name}: not {HTTPS_URL_WORDING}",
            ExchangeFailure.NOT_AN_HTTPS_URL,
        )
    try:
        answer = _exchange(
            step,
            "GET",
            url,
            accepted_status=HTTPStatus.OK,
            failure_is_handled=document.failure_is_handled,
            reads_body=_is_ok_status,
            timeout_seconds=timeout_seconds,
            deadline_seconds=deadline_seconds,
            max_body_bytes=document.max_body_bytes,
        )
    except HttpsExchangeError as refusal:
        if refusal.failure is ExchangeFailure.TIMED_OUT:
            reason = refusal.failure.value
        else:
            reason = "the origin could not be reached, or the TLS handshake or HTTP exchange failed"
        failed = document.error_type(
            f"fetching the {document.name} failed: {reason}", refusal.failure
        )
    else:
        if isinstance(answer, _UnreadAnswer):
            raise document.error_type(
                f"the {document.name} origin answered {answer.status}, not 200"
            )
        if document.refuses_oversize and answer.exceeds_limit:
            raise document.error_type(
                f"fetching the {document.name} failed: {ExchangeFailure.TOO_LARGE}",
                ExchangeFailure.TOO_LARGE,
            )
        return answer
    # Raised outside the handler so not even the exchange error is its context.
    raise failed


def post_form_over_https(
    url: str,
    form: Mapping[str, str],
    *,
    authorization: SecretStr,
    max_body_bytes: int,
    timeout_seconds: float,
    deadline_seconds: float,
) -> _HttpsAnswer:
    """POSTs `form` URL-encoded, sending `authorization` as the whole
    `Authorization` header and asking for JSON, and answers the status and
    body of any answer that is not a redirect.

    Raises `HttpsExchangeError` for a URL that is not well-formed https, an
    origin that cannot be reached, a failed TLS handshake, a timeout or the
    total `deadline_seconds` passing, a broken exchange, a redirect, and a
    body past `max_body_bytes`. A `timeout_seconds` or `deadline_seconds` of
    zero or less raises `ValueError`."""
    _require_https(url)
    answer = _exchange(
        StepTimer("token_request.ended", _log),
        "POST",
        url,
        accepted_status=HTTPStatus.OK,
        failure_is_handled=False,
        reads_body=_is_no_redirect,
        timeout_seconds=timeout_seconds,
        deadline_seconds=deadline_seconds,
        max_body_bytes=max_body_bytes,
        headers={
            "Authorization": authorization.get_secret_value(),
            "Accept": _JSON_MEDIA_TYPE,
            "Content-Type": "application/x-www-form-urlencoded",
        },
        body=urllib.parse.urlencode(form),
    )
    if isinstance(answer, _UnreadAnswer):
        raise HttpsExchangeError(ExchangeFailure.REDIRECTED)
    if answer.exceeds_limit:
        raise HttpsExchangeError(ExchangeFailure.TOO_LARGE)
    return answer


def get_account_over_https(
    url: str,
    *,
    bearer: SecretStr,
    max_body_bytes: int,
    timeout_seconds: float,
    deadline_seconds: float,
) -> _HttpsAnswer:
    """GETs the account at `url` as the person the access token `bearer` names,
    asking for JSON. A 200 answers with its body; any other status, a
    redirect included, answers with an empty one, its body never read.

    Raises `HttpsExchangeError` for a URL that is not well-formed https, an
    origin that cannot be reached, a failed TLS handshake, a timeout or the
    total `deadline_seconds` passing, a broken exchange, and a body past
    `max_body_bytes`. A `timeout_seconds` or `deadline_seconds` of zero or
    less raises `ValueError`."""
    _require_https(url)
    answer = _exchange(
        StepTimer("account_read.ended", _log),
        "GET",
        url,
        accepted_status=HTTPStatus.OK,
        failure_is_handled=False,
        reads_body=_is_ok_status,
        timeout_seconds=timeout_seconds,
        deadline_seconds=deadline_seconds,
        max_body_bytes=max_body_bytes,
        headers=_headers_of_a_person(bearer),
    )
    if isinstance(answer, _UnreadAnswer):
        return _HttpsAnswer(answer.status, b"", exceeds_limit=False)
    if answer.exceeds_limit:
        raise HttpsExchangeError(ExchangeFailure.TOO_LARGE)
    return answer


def post_account_over_https(
    url: str,
    document: Mapping[str, JsonValue],
    *,
    bearer: SecretStr,
    timeout_seconds: float,
    deadline_seconds: float,
) -> int:
    """POSTs `document` as JSON to the account at `url` as the person the access
    token `bearer` names, and answers the status, a redirect's included. 204
    is the one accepted status, and no body of any answer is read.

    Raises `HttpsExchangeError` as `get_account_over_https` does, but never
    for a body's size."""
    _require_https(url)
    return _exchange(
        StepTimer("account_write.ended", _log),
        "POST",
        url,
        accepted_status=HTTPStatus.NO_CONTENT,
        failure_is_handled=False,
        reads_body=_reads_no_body,
        timeout_seconds=timeout_seconds,
        deadline_seconds=deadline_seconds,
        max_body_bytes=0,
        headers=_headers_of_a_person(bearer) | {"Content-Type": _JSON_MEDIA_TYPE},
        body=json.dumps(document),
    ).status


def _require_https(url: str) -> None:
    if not is_https_url(url):
        raise HttpsExchangeError(ExchangeFailure.NOT_AN_HTTPS_URL)


def _headers_of_a_person(bearer: SecretStr) -> dict[str, str]:
    return {"Authorization": f"Bearer {bearer.get_secret_value()}", "Accept": _JSON_MEDIA_TYPE}


def _is_ok_status(status: int) -> bool:
    return status == HTTPStatus.OK


def _is_no_redirect(status: int) -> bool:
    """Any status but a redirect, which is never followed."""
    return not HTTPStatus.MULTIPLE_CHOICES <= status < HTTPStatus.BAD_REQUEST


def _reads_no_body(status: int) -> bool:
    del status
    return False


def _failure_of(error: Exception, deadline: _Deadline) -> ExchangeFailure:
    """What a transport error means for the exchange; a passed deadline makes it a timeout
    whatever urllib3 made of the error."""
    if deadline.has_passed():
        return ExchangeFailure.TIMED_OUT
    if isinstance(error, urllib3.exceptions.SSLError):
        return ExchangeFailure.TLS_FAILED
    # Before TimeoutError, which urllib3 makes its base class.
    if isinstance(error, urllib3.exceptions.NewConnectionError):
        return ExchangeFailure.UNREACHABLE
    if isinstance(error, urllib3.exceptions.TimeoutError):
        return ExchangeFailure.TIMED_OUT
    return ExchangeFailure.BROKEN_OFF


def _read_answer(
    response: urllib3.BaseHTTPResponse,
    step: StepTimer,
    accepted_status: HTTPStatus,
    reads_body: Callable[[int], bool],
    max_body_bytes: int,
) -> _HttpsAnswer | _UnreadAnswer:
    """The response, its step refused for a status other than `accepted_status`, and its body,
    where `reads_body` says so for the status, read at most one byte past the limit; the
    response is closed either way."""
    try:
        step.add(status=response.status)
        if response.status != accepted_status:
            step.refuse(_REFUSED_STATUS_REASON)
        if not reads_body(response.status):
            return _UnreadAnswer(response.status)
        read = response.read(max_body_bytes + 1)
        answer = _HttpsAnswer(response.status, read, exceeds_limit=len(read) > max_body_bytes)
        if answer.exceeds_limit:
            step.fail(log_reason(ExchangeFailure.TOO_LARGE))
        return answer
    finally:
        response.close()


def _require_positive_bounds(timeout_seconds: float, deadline_seconds: float) -> None:
    """Refuses a bound of zero or less, since every exchange would then time out at once."""
    if timeout_seconds <= 0:
        raise ValueError(f"timeout_seconds must be positive, not {timeout_seconds}")
    if deadline_seconds <= 0:
        raise ValueError(f"deadline_seconds must be positive, not {deadline_seconds}")


def _exchange(
    step: StepTimer,
    method: str,
    url: str,
    *,
    accepted_status: HTTPStatus,
    failure_is_handled: bool,
    reads_body: Callable[[int], bool],
    timeout_seconds: float,
    deadline_seconds: float,
    max_body_bytes: int,
    headers: Mapping[str, str] | None = None,
    body: str | None = None,
) -> _HttpsAnswer | _UnreadAnswer:
    """One request under the bounded posture. A status other than
    `accepted_status` refuses the step, so the line ends `refused` unless the
    exchange then fails. The answer's body is read, at most one byte past
    `max_body_bytes` of it, only for a status the caller `reads_body` of; any
    other status comes back as `_UnreadAnswer`, so an answer the caller judges
    by its status alone never waits for its body.

    A `timeout_seconds` or `deadline_seconds` of zero or less raises
    `ValueError`, since every exchange would then time out at once.

    Once `deadline_seconds` have passed, the next read, write or handshake
    step raises a timeout, and the exchange fails as
    `TIMED_OUT` whatever error urllib3 made of it."""
    _require_positive_bounds(timeout_seconds, deadline_seconds)
    deadline = _Deadline.after(deadline_seconds)
    # Only an error leaves the timer's block without a return; a transport error sets `failure`.
    failure = ExchangeFailure.BROKEN_OFF
    try:
        with step:
            if failure_is_handled:
                step.handled()
            try:
                with _unlogged_pool_under(deadline, timeout_seconds) as pool:
                    response = pool.request(
                        method,
                        url,
                        headers=headers,
                        body=body,
                        redirect=False,
                        preload_content=False,
                        decode_content=False,
                    )
                    return _read_answer(response, step, accepted_status, reads_body, max_body_bytes)
            except urllib3.exceptions.HTTPError as error:
                failure = _failure_of(error, deadline)
                step.fail(log_reason(failure))
                # The timer writes the error's class name, never its message, as `error_type`.
                raise
    except urllib3.exceptions.HTTPError:
        pass
    # Raised outside the handler so urllib3's error is not even its context.
    raise HttpsExchangeError(failure)


@dataclass(frozen=True)
class _Deadline:
    expires_at: float

    @classmethod
    def after(cls, seconds: float) -> _Deadline:
        return cls(time.monotonic() + seconds)

    def has_passed(self) -> bool:
        return time.monotonic() >= self.expires_at

    def bound(self, timeout: float | None) -> float:
        """`timeout` shortened to what is left of the deadline; raises the
        socket timeout once nothing is left, since a timeout of zero would
        make the socket non-blocking instead."""
        remaining = self.expires_at - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("the deadline of the exchange has passed")
        return remaining if timeout is None else min(timeout, remaining)


def _tls_context_under(deadline: _Deadline) -> ssl.SSLContext:
    """urllib3's own default context, whose sockets bound every blocking TLS
    step by `deadline`.

    A socket timeout bounds one blocking step, and an origin that drips one
    byte per step never trips it; shortening the timeout before every step to
    what is left of the deadline bounds them all together. The TLS socket is
    where every step after connecting passes through Python, so that is where
    the deadline sits."""

    class SocketUnderDeadline(ssl.SSLSocket):
        def do_handshake(self, block: bool = False) -> None:
            self.settimeout(deadline.bound(self.gettimeout()))
            super().do_handshake(block)

        def recv_into(self, buffer: Buffer, nbytes: int | None = None, flags: int = 0) -> int:
            self.settimeout(deadline.bound(self.gettimeout()))
            return super().recv_into(buffer, nbytes, flags)

        def send(self, data: Buffer, flags: int = 0) -> int:
            self.settimeout(deadline.bound(self.gettimeout()))
            return super().send(data, flags)

    # urllib3 loads the system's trusted certificates only into a context it
    # makes itself, so this one loads them as urllib3 would.
    context = create_urllib3_context()
    context.load_default_certs()
    context.sslsocket_class = SocketUnderDeadline
    return context


@contextlib.contextmanager
def _unlogged_pool_under(
    deadline: _Deadline, timeout_seconds: float
) -> Generator[urllib3.PoolManager]:
    """A pool that retries nothing and bounds its TLS steps by `deadline`; urllib3 logs
    nothing while the block is open."""
    exchanging = _exchanging.set(True)
    try:
        with urllib3.PoolManager(
            timeout=urllib3.Timeout(connect=timeout_seconds, read=timeout_seconds),
            retries=False,
            ssl_context=_tls_context_under(deadline),
        ) as pool:
            yield pool
    finally:
        _exchanging.reset(exchanging)


def _outside_an_exchange(record: logging.LogRecord) -> bool:
    del record
    return not _exchanging.get()


def _quiet_urllib3_during_exchanges() -> None:
    # A logger's filter sees only the records logged on that logger, not on
    # its children, and urllib3 loads some modules only when first used, so
    # the logger of every urllib3 module, loaded or not, gets it now.
    for module_name in _urllib3_module_names():
        logging.getLogger(module_name).addFilter(_outside_an_exchange)


def _urllib3_module_names() -> Iterator[str]:
    """Read from the installed package's files, so no module is imported;
    each is its logger's name, since urllib3 logs only on `__name__`."""
    package = Path(urllib3.__file__).parent
    for source in package.rglob("*.py"):
        module = source.relative_to(package.parent).with_suffix("")
        yield ".".join(module.parent.parts if module.name == "__init__" else module.parts)


_quiet_urllib3_during_exchanges()
