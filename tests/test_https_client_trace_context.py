"""The trace context an issuer call carries, driven against a loopback TLS server."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from logline.testing import captured, configured
from pydantic import SecretStr

from tests.support.loopback_arrangement import LoopbackHttpsServer
from tests.support.token_request_canaries import a_canary_token_request
from tests.support.trace_context import (
    PROPAGATOR_FAILURE_MESSAGE,
    TRACEPARENT,
    TRACESTATE,
    a_raising_global_propagator,
    inside_a_trace,
)
from webauth.https_client import fetch_key_set_over_https
from webauth.https_client._client import (
    HttpsExchangeError,
    get_account_over_https,
    post_account_over_https,
)
from webauth.issuer_exchange import ExchangeFailure, KeySetFetchError
from webauth.oidc import TokenEndpointError
from webauth.oidc_transport import post_token_request_over_https

pytestmark = pytest.mark.integration


def _fetching_the_key_set(server: LoopbackHttpsServer) -> object:
    return fetch_key_set_over_https(f"{server.base_url}/certs")


def _posting_a_token_request(server: LoopbackHttpsServer) -> object:
    return post_token_request_over_https(a_canary_token_request(f"{server.base_url}/token"))


def _reading_the_account(server: LoopbackHttpsServer) -> object:
    return get_account_over_https(
        f"{server.base_url}/account",
        bearer=SecretStr("person-access-token"),
        max_body_bytes=64 * 1024,
        timeout_seconds=1,
        deadline_seconds=2,
    )


def _writing_the_account(server: LoopbackHttpsServer) -> object:
    return post_account_over_https(
        f"{server.base_url}/account",
        {},
        bearer=SecretStr("person-access-token"),
        timeout_seconds=1,
        deadline_seconds=2,
    )


_ISSUER_CALLS = [
    pytest.param(_fetching_the_key_set, id="key-set-fetch"),
    pytest.param(_posting_a_token_request, id="token-post"),
    pytest.param(_reading_the_account, id="account-read"),
    pytest.param(_writing_the_account, id="account-write"),
]


@pytest.mark.parametrize("call", _ISSUER_CALLS)
@pytest.mark.parametrize("tracestate", [None, TRACESTATE])
def test_an_issuer_call_inside_a_trace_carries_traceparent_and_tracestate_only_when_present(
    call: Callable[[LoopbackHttpsServer], object],
    tracestate: str | None,
    token_server: LoopbackHttpsServer,
) -> None:
    """TRACE-01: inside a trace the call carries `traceparent`, and `tracestate` if present."""
    with configured("webauth-test"), inside_a_trace(tracestate=tracestate):
        call(token_server)

    [received] = token_server.received
    version, trace_id, _span_the_call_runs_in, flags = received.headers["traceparent"].split("-")
    expected_version, expected_trace_id, _caller_span, expected_flags = TRACEPARENT.split("-")
    assert (version, trace_id, flags) == (expected_version, expected_trace_id, expected_flags)
    assert received.headers.get("tracestate") == tracestate


@pytest.mark.parametrize("call", _ISSUER_CALLS)
def test_an_issuer_call_outside_a_trace_sends_the_request_it_sent_before_propagation(
    call: Callable[[LoopbackHttpsServer], object], token_server: LoopbackHttpsServer
) -> None:
    """TRACE-01: outside a trace the call is the request it was before."""
    call(token_server)
    with configured("webauth-test"):
        call(token_server)

    [without_propagation, with_propagation] = token_server.received
    assert with_propagation.headers == without_propagation.headers
    assert with_propagation.body == without_propagation.body


@pytest.mark.parametrize("call", _ISSUER_CALLS)
def test_a_propagator_that_raises_fails_the_call_without_its_message_in_any_log_line(
    call: Callable[[LoopbackHttpsServer], object],
    token_server: LoopbackHttpsServer,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """LOG-05, DISCOVERY-19: the propagator's exception escapes the call, its line is `failed`
    with the class as `error_type`, and no log line carries its message."""
    with captured("webauth-test") as stream, a_raising_global_propagator(), inside_a_trace():
        with pytest.raises(RuntimeError):
            call(token_server)

    [ended] = [line for line in stream.all() if str(line["event"]).endswith(".ended")]
    assert (ended["outcome"], ended["error_type"]) == ("failed", "RuntimeError")
    assert "reason" not in ended
    assert PROPAGATOR_FAILURE_MESSAGE not in stream.text() + capsys.readouterr().err


@pytest.mark.parametrize("call", _ISSUER_CALLS)
def test_a_propagator_that_raises_an_os_error_fails_the_call_like_a_transport_error(
    call: Callable[[LoopbackHttpsServer], object],
    token_server: LoopbackHttpsServer,
) -> None:
    """LOG-05, DISCOVERY-19: an `OSError` the propagator raises breaks the exchange off, and its
    line is `failed` with that reason."""
    with captured("webauth-test") as stream, a_raising_global_propagator(OSError), inside_a_trace():
        with pytest.raises((KeySetFetchError, TokenEndpointError, HttpsExchangeError)) as refused:
            call(token_server)

    [ended] = [line for line in stream.all() if str(line["event"]).endswith(".ended")]
    assert refused.value.failure is ExchangeFailure.BROKEN_OFF
    assert (ended["outcome"], ended["reason"]) == ("failed", "broken-off")
