"""The one `.ended` line each HTTPS exchange writes, read from a loopback TLS server.

`post_token_request_over_https`, `fetch_key_set_over_https`,
`fetch_provider_metadata_over_https` and the account's read and write run through
`webauth.https_client`; their scenarios
read the line's level, outcome, status and reason, and that the URL's query secret never
reaches the log.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable

import pytest
from pydantic import SecretStr

from tests.support.log_records import fields_of, lines_of
from tests.support.loopback_arrangement import (
    REFUSED_TOKEN_ANSWER,
    SERVED_TOKEN_ANSWER,
    LoopbackHttpsServer,
    route_of,
)
from tests.support.token_request_canaries import (
    CANARY_URL_QUERY,
    a_canary_token_request,
    assert_no_canary_in,
    post_canary_token_form,
)
from webauth.https_client import fetch_key_set_over_https, fetch_provider_metadata_over_https
from webauth.https_client._client import (
    HttpsExchangeError,
    get_account_over_https,
    log_reason,
    post_account_over_https,
)
from webauth.issuer_exchange import ExchangeFailure, KeySetFetchError, ProviderMetadataFetchError
from webauth.oidc_transport import post_token_request_over_https

pytestmark = [pytest.mark.usefixtures("every_log_record"), pytest.mark.integration]


def _ended_lines(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return lines_of(
        caplog,
        "key_set_fetch.ended",
        "provider_metadata_fetch.ended",
        "token_request.ended",
        "account_read.ended",
        "account_write.ended",
    )


_PERSON_TOKEN = "person-access-token-canary"


def _read_the_account(url: str) -> object:
    return get_account_over_https(
        url,
        bearer=SecretStr(_PERSON_TOKEN),
        max_body_bytes=64 * 1024,
        timeout_seconds=1,
        deadline_seconds=2,
    )


def _write_the_account(url: str) -> object:
    return post_account_over_https(
        url,
        {"firstName": "Ada"},
        bearer=SecretStr(_PERSON_TOKEN),
        timeout_seconds=1,
        deadline_seconds=2,
    )


def _fields_besides_the_duration(line: logging.LogRecord) -> dict[str, object]:
    fields = fields_of(line)
    assert isinstance(fields.pop("duration_ms"), int | float)
    assert _is_span_id_or_none(fields.pop("span_id"))
    assert _is_span_id_or_none(fields.pop("parent_span_id"))
    return fields


def _is_span_id_or_none(value: object) -> bool:
    if value is None:
        return True
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{16}", value) is not None


def test_a_token_request_writes_one_ended_line_with_the_status(
    token_server: LoopbackHttpsServer, caplog: pytest.LogCaptureFixture
) -> None:
    """LOG-05: the token request's one line carries its duration, outcome and status."""
    post_token_request_over_https(
        a_canary_token_request(f"{token_server.base_url}/token?{CANARY_URL_QUERY}")
    )

    [line] = _ended_lines(caplog)
    assert (line.levelno, line.getMessage()) == (logging.INFO, "token_request.ended")
    assert _fields_besides_the_duration(line) == {"outcome": "ok", "status": 200}
    assert_no_canary_in(caplog.text)


@pytest.mark.parametrize(
    ("path", "status", "body"),
    [
        pytest.param("/token-created", 201, SERVED_TOKEN_ANSWER, id="201"),
        pytest.param("/token-refused", 400, REFUSED_TOKEN_ANSWER, id="400"),
        pytest.param("/token-unauthorized", 401, REFUSED_TOKEN_ANSWER, id="401"),
        pytest.param("/token-failing", 500, b"", id="500"),
    ],
)
def test_a_token_request_answered_with_another_status_ends_refused_and_hands_the_answer_on(
    token_server: LoopbackHttpsServer,
    caplog: pytest.LogCaptureFixture,
    path: str,
    status: int,
    body: bytes,
) -> None:
    """LOG-05, LOG-12: the token request accepts 200 alone, and the caller still reads the
    refusal."""
    answer = post_token_request_over_https(
        a_canary_token_request(f"{token_server.base_url}{path}?{CANARY_URL_QUERY}")
    )

    assert (answer.status, answer.body) == (status, body)
    [line] = _ended_lines(caplog)
    assert (line.levelno, line.getMessage()) == (logging.INFO, "token_request.ended")
    assert _fields_besides_the_duration(line) == {
        "outcome": "refused",
        "reason": "status-not-accepted",
        "status": status,
    }
    assert_no_canary_in(caplog.text)


def test_a_key_set_fetch_writes_one_ended_line_with_the_status(
    token_server: LoopbackHttpsServer, caplog: pytest.LogCaptureFixture
) -> None:
    """LOG-05: the key-set fetch's one line carries its duration, outcome and status."""
    fetch_key_set_over_https(f"{token_server.base_url}/certs")

    [line] = _ended_lines(caplog)
    assert (line.levelno, line.getMessage()) == (logging.INFO, "key_set_fetch.ended")
    assert _fields_besides_the_duration(line) == {"outcome": "ok", "status": 200}


def test_a_provider_metadata_fetch_writes_one_ended_line_with_the_status(
    token_server: LoopbackHttpsServer, caplog: pytest.LogCaptureFixture
) -> None:
    """LOG-05: the provider metadata fetch's one line carries its duration, outcome and status."""
    fetch_provider_metadata_over_https(f"{token_server.base_url}/certs?{CANARY_URL_QUERY}")

    [line] = _ended_lines(caplog)
    assert (line.levelno, line.getMessage()) == (logging.INFO, "provider_metadata_fetch.ended")
    assert _fields_besides_the_duration(line) == {"outcome": "ok", "status": 200}
    assert_no_canary_in(caplog.text)


@pytest.mark.parametrize(
    ("event", "exchange", "error"),
    [
        pytest.param(
            "key_set_fetch.ended", fetch_key_set_over_https, KeySetFetchError, id="key-set"
        ),
        pytest.param(
            "token_request.ended", post_canary_token_form, HttpsExchangeError, id="token-request"
        ),
    ],
)
def test_a_redirected_exchange_ends_refused_with_that_status(
    token_server: LoopbackHttpsServer,
    caplog: pytest.LogCaptureFixture,
    event: str,
    exchange: Callable[..., object],
    error: type[Exception],
) -> None:
    """LOG-05, LOG-12: a redirect is no accepted status, and no answer of it is handed on."""
    with pytest.raises(error):
        exchange(f"{token_server.base_url}/moved")

    [line] = _ended_lines(caplog)
    assert (line.levelno, line.getMessage()) == (logging.INFO, event)
    assert _fields_besides_the_duration(line) == {
        "outcome": "refused",
        "reason": "status-not-accepted",
        "status": 302,
    }


@pytest.mark.parametrize(
    ("event", "exchange", "level"),
    [
        pytest.param(
            "key_set_fetch.ended", fetch_key_set_over_https, logging.WARNING, id="key-set"
        ),
        pytest.param(
            "provider_metadata_fetch.ended",
            fetch_provider_metadata_over_https,
            logging.ERROR,
            id="provider-metadata",
        ),
        pytest.param(
            "token_request.ended", post_canary_token_form, logging.ERROR, id="token-request"
        ),
        pytest.param("account_read.ended", _read_the_account, logging.ERROR, id="account-read"),
        pytest.param("account_write.ended", _write_the_account, logging.ERROR, id="account-write"),
    ],
)
def test_an_unreachable_origin_ends_failed_with_a_reason_and_the_error_class_only(
    closed_port: int,
    caplog: pytest.LogCaptureFixture,
    event: str,
    exchange: Callable[..., object],
    level: int,
) -> None:
    """LOG-05, LOG-13: an unreachable origin ends one failed line with its reason and error class
    alone, an account call's an ERROR."""
    with pytest.raises((KeySetFetchError, ProviderMetadataFetchError, HttpsExchangeError)):
        exchange(f"https://127.0.0.1:{closed_port}/path?{CANARY_URL_QUERY}")

    [line] = _ended_lines(caplog)
    assert (line.levelno, line.getMessage()) == (level, event)
    assert _fields_besides_the_duration(line) == {
        "outcome": "failed",
        "reason": "unreachable",
        "error_type": "NewConnectionError",
    }
    assert line.exc_info is None
    assert_no_canary_in(caplog.text)


@pytest.mark.parametrize("failure", list(ExchangeFailure), ids=lambda failure: failure.name)
def test_every_exchange_failure_has_a_hyphenated_lower_case_log_reason(
    failure: ExchangeFailure,
) -> None:
    assert re.fullmatch(r"[a-z]+(-[a-z]+)*", log_reason(failure))


@pytest.mark.parametrize(
    ("path", "status"),
    [
        pytest.param("/oversized", 200, id="far"),
        pytest.param("/token-past-limit", 200, id="one-byte"),
        pytest.param("/token-failing-past-limit", 500, id="refused-status"),
    ],
)
def test_a_token_answer_past_the_size_limit_ends_failed_as_too_large(
    token_server: LoopbackHttpsServer,
    caplog: pytest.LogCaptureFixture,
    path: str,
    status: int,
) -> None:
    """LOG-05, LOG-12: an answer past the size limit fails as too large, whatever its status,
    and is not handed on."""
    with pytest.raises(HttpsExchangeError):
        post_canary_token_form(f"{token_server.base_url}{path}")

    [line] = _ended_lines(caplog)
    assert (line.levelno, line.getMessage()) == (logging.ERROR, "token_request.ended")
    assert _fields_besides_the_duration(line) == {
        "outcome": "failed",
        "reason": "too-large",
        "status": status,
    }


def test_a_provider_metadata_document_past_the_size_limit_ends_failed_as_too_large(
    token_server: LoopbackHttpsServer, caplog: pytest.LogCaptureFixture
) -> None:
    """LOG-05: a valid JSON document the fetch then refuses for its size is no `ok` line."""
    with pytest.raises(ProviderMetadataFetchError):
        fetch_provider_metadata_over_https(f"{token_server.base_url}/metadata-past-limit")

    [line] = _ended_lines(caplog)
    assert (line.levelno, line.getMessage()) == (logging.ERROR, "provider_metadata_fetch.ended")
    assert _fields_besides_the_duration(line) == {
        "outcome": "failed",
        "reason": "too-large",
        "status": 200,
    }


@pytest.mark.parametrize(
    ("event", "fetch", "error"),
    [
        pytest.param(
            "key_set_fetch.ended", fetch_key_set_over_https, KeySetFetchError, id="key-set"
        ),
        pytest.param(
            "provider_metadata_fetch.ended",
            fetch_provider_metadata_over_https,
            ProviderMetadataFetchError,
            id="provider-metadata",
        ),
    ],
)
def test_a_document_fetch_answered_with_another_status_ends_refused_with_that_status(
    token_server: LoopbackHttpsServer,
    caplog: pytest.LogCaptureFixture,
    event: str,
    fetch: Callable[[str], bytes],
    error: type[Exception],
) -> None:
    """LOG-05, LOG-12: each document fetch accepts 200 alone."""
    with pytest.raises(error):
        fetch(f"{token_server.base_url}/missing")

    [line] = _ended_lines(caplog)
    assert (line.levelno, line.getMessage()) == (logging.INFO, event)
    assert _fields_besides_the_duration(line) == {
        "outcome": "refused",
        "reason": "status-not-accepted",
        "status": 404,
    }


@pytest.mark.parametrize(
    ("event", "exchange", "status"),
    [
        pytest.param("account_read.ended", _read_the_account, 200, id="read"),
        pytest.param("account_write.ended", _write_the_account, 204, id="write"),
    ],
)
def test_an_account_call_writes_one_ended_line_with_the_status(
    token_server: LoopbackHttpsServer,
    caplog: pytest.LogCaptureFixture,
    event: str,
    exchange: Callable[[str], object],
    status: int,
) -> None:
    """LOG-13: each account call's one line carries its duration, outcome and status."""
    exchange(f"{token_server.base_url}/realms/workshop/account?{CANARY_URL_QUERY}")

    [line] = _ended_lines(caplog)
    assert (line.levelno, line.getMessage()) == (logging.INFO, event)
    assert _fields_besides_the_duration(line) == {"outcome": "ok", "status": status}
    assert_no_canary_in(caplog.text)
    assert _PERSON_TOKEN not in caplog.text


@pytest.mark.parametrize(
    ("event", "exchange", "path", "status"),
    [
        pytest.param("account_read.ended", _read_the_account, "/token-created", 201, id="read 201"),
        pytest.param("account_write.ended", _write_the_account, "/token", 200, id="write 200"),
        pytest.param("account_write.ended", _write_the_account, "/missing", 404, id="write 404"),
    ],
)
def test_an_account_call_answered_with_another_status_ends_refused_with_that_status(
    token_server: LoopbackHttpsServer,
    caplog: pytest.LogCaptureFixture,
    event: str,
    exchange: Callable[[str], object],
    path: str,
    status: int,
) -> None:
    """LOG-12: the account read accepts 200 alone and the account write 204 alone."""
    token_server.account.read = token_server.account.write = route_of(path)

    exchange(f"{token_server.base_url}/account")

    [line] = _ended_lines(caplog)
    assert (line.levelno, line.getMessage()) == (logging.INFO, event)
    assert _fields_besides_the_duration(line) == {
        "outcome": "refused",
        "reason": "status-not-accepted",
        "status": status,
    }


@pytest.mark.parametrize("exchange", [_read_the_account, _write_the_account], ids=["read", "write"])
def test_a_failed_account_call_keeps_the_request_out_of_its_error_and_the_token_out_of_the_log(
    closed_port: int,
    caplog: pytest.LogCaptureFixture,
    exchange: Callable[[str], object],
) -> None:
    """LOG-13: a failed account call's error holds neither the URL nor the token, and its line not
    the token."""
    with pytest.raises(HttpsExchangeError) as failure:
        exchange(f"https://127.0.0.1:{closed_port}/account?{CANARY_URL_QUERY}")

    assert failure.value.__context__ is None
    assert _PERSON_TOKEN not in f"{failure.value!r} {caplog.text}"
    assert_no_canary_in(repr(failure.value))


@pytest.mark.parametrize("exchange", [_read_the_account, _write_the_account], ids=["read", "write"])
def test_an_account_call_goes_over_https_only(exchange: Callable[[str], object]) -> None:
    with pytest.raises(HttpsExchangeError) as failure:
        exchange("http://login.example.org/realms/workshop/account")

    assert failure.value.failure is ExchangeFailure.NOT_AN_HTTPS_URL
