"""The key-set cache, the refresh cooldown, parallel unknown kids and refused configuration."""

from __future__ import annotations

import logging
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager
from typing import Any

import pytest

from tests.support.jwt_issuer import (
    KEY_SET_TTL_SECONDS,
    IssuerScenario,
)
from tests.support.log_records import fields_of
from tests.support.oidc_arrangement import (
    REALM_ISSUER,
    a_relying_party,
    an_access_token,
    key_set_document,
    public_jwk,
    rs256,
    rsa_key,
    served_key_set,
    weak_public_jwk,
)
from tests.support.service_caller_arrangement import a_check, a_person_token, a_workload_token
from webauth.https_client import KeySetFetchError, fetch_key_set_over_https
from webauth.jwt_verification import RejectionReason
from webauth.jwt_verification._verifier import Rejected
from webauth.oidc import OidcRefusal
from webauth.policies import AuthorizedParties
from webauth.service_callers import CallerRefusal

# Canary whose recognisable text is the point
_URL_SECRET = "s3cr3t-in-the-url"  # noqa: S105
_SECRET_BEARING_JWKS_URL = f"https://login.example.org/certs/{_URL_SECRET}?signature={_URL_SECRET}"


@pytest.mark.parametrize(
    ("response", "logged_cause"),
    [
        pytest.param(b"[]", "not-json", id="invalid-key-set"),
        pytest.param(
            key_set_document(
                public_jwk(rsa_key("current"), _URL_SECRET),
                public_jwk(rsa_key("other"), _URL_SECRET),
            ),
            "duplicate-key-id",
            id="key-set-repeating-a-kid",
        ),
        pytest.param(
            key_set_document(weak_public_jwk(_URL_SECRET)),
            "key-too-short",
            id="key-set-with-a-weak-key",
        ),
    ],
)
def test_a_failed_refresh_is_logged_by_its_cause_code_alone(
    issuer: IssuerScenario,
    caplog: pytest.LogCaptureFixture,
    response: bytes,
    logged_cause: str,
) -> None:
    """LOG-03: a refresh that fetched an invalid key set is one `key_set_refresh.failed` event
    with its cause code, no error class and none of its text."""
    verifier = issuer.verifier_with(jwks_url=_SECRET_BEARING_JWKS_URL)
    issuer.serve(response)

    with caplog.at_level(logging.WARNING, logger="webauth.jwt_verification._verifier"):
        verifier.verify(issuer.token())

    [warning] = caplog.records
    assert warning.getMessage() == "key_set_refresh.failed"
    assert fields_of(warning) == {"reason": logged_cause}
    assert REALM_ISSUER not in str(vars(warning))
    assert _URL_SECRET not in str(vars(warning))


@pytest.mark.usefixtures("every_log_record")
def test_an_unreachable_key_set_origin_logs_the_fetch_and_no_refresh_failure(
    issuer: IssuerScenario, closed_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    """LOG-03: the fetch's own `.ended` line is the one record of a failed fetch."""
    verifier = issuer.verifier_with(
        jwks_url=f"https://127.0.0.1:{closed_port}/certs",
        fetch_key_set=fetch_key_set_over_https,
    )

    refused = verifier.verify(issuer.token())

    assert refused == Rejected(RejectionReason.KEY_SET_UNAVAILABLE)
    assert [record.getMessage() for record in caplog.records] == ["key_set_fetch.ended"]


def test_the_key_set_is_cached_on_the_monotonic_clock_until_its_ttl(
    issuer: IssuerScenario,
) -> None:
    issuer.verifier.verify(issuer.token())
    issuer.serve(served_key_set("other"))

    issuer.monotonic_clock.now += KEY_SET_TTL_SECONDS - 1
    cached = issuer.verifier.verify(issuer.token())
    issuer.monotonic_clock.now += 1
    refetched = issuer.verifier.verify(issuer.token())

    assert cached == issuer.verified()
    assert refetched == Rejected(RejectionReason.UNKNOWN_KEY_ID)


def test_an_unknown_kid_refreshes_at_most_once_per_cooldown(issuer: IssuerScenario) -> None:
    issuer.verifier.verify(issuer.token())
    issuer.after_cooldown()
    unknown = issuer.token(header={"kid": "rotated-key"})

    for _ in range(3):
        issuer.verifier.verify(unknown)
    fetches_within_cooldown = len(issuer.endpoint.fetched_urls)
    issuer.after_cooldown()
    issuer.verifier.verify(unknown)

    assert fetches_within_cooldown == 2
    assert len(issuer.endpoint.fetched_urls) == 3


def test_a_rotated_key_verifies_once_its_unknown_kid_refreshed_the_key_set(
    issuer: IssuerScenario,
) -> None:
    issuer.verifier.verify(issuer.token())
    issuer.serve(
        key_set_document(
            public_jwk(rsa_key("current"), "current-key"),
            public_jwk(rsa_key("other"), "rotated-key"),
        )
    )
    issuer.after_cooldown()

    rotated = issuer.token(header={"kid": "rotated-key"}, sign=rs256(rsa_key("other")))

    assert issuer.verifier.verify(rotated) == issuer.verified()


def test_parallel_unknown_kids_share_one_fetch_and_each_fails_closed(
    issuer: IssuerScenario,
) -> None:
    issuer.verifier.verify(issuer.token())
    issuer.after_cooldown()
    fetch_started, release_fetch = threading.Event(), threading.Event()

    def hold_the_fetch() -> None:
        fetch_started.set()
        assert release_fetch.wait(timeout=10)

    issuer.endpoint.before_answer = hold_the_fetch
    unknown = issuer.token(header={"kid": "rotated-key"})
    with ThreadPoolExecutor(max_workers=8) as pool:
        refreshing = pool.submit(issuer.verifier.verify, unknown)
        assert fetch_started.wait(timeout=10)
        while_refreshing = [
            outcome.result(timeout=10)
            for outcome in [pool.submit(issuer.verifier.verify, unknown) for _ in range(7)]
        ]
        release_fetch.set()
        outcomes = [refreshing.result(timeout=10), *while_refreshing]

    assert outcomes == [Rejected(RejectionReason.UNKNOWN_KEY_ID)] * 8
    assert len(issuer.endpoint.fetched_urls) == 2


@pytest.mark.parametrize(
    ("changes", "refused"),
    [
        pytest.param({"issuer": ""}, "issuer", id="empty-issuer"),
        pytest.param(
            {"issuer": [REALM_ISSUER, "https://other.example.org"]}, "issuer", id="issuer-list"
        ),
        pytest.param({"audiences": []}, "audiences", id="no-audience"),
        pytest.param({"audiences": [""]}, "audiences", id="empty-audience"),
        pytest.param({"audiences": "notes-app"}, "audiences", id="audience-as-one-string"),
        pytest.param({"jwks_url": "http://login.example.org/certs"}, "https", id="http-key-set"),
        pytest.param({"jwks_url": None}, "https", id="key-set-url-not-a-string"),
        pytest.param({"jwks_url": "https:///certs"}, "https", id="key-set-without-host"),
        pytest.param({"jwks_url": "https://["}, "https", id="unparseable-key-set-url"),
        pytest.param(
            {"jwks_url": "https://login.example.org:99999/certs"},
            "https",
            id="key-set-url-with-bad-port",
        ),
        pytest.param(
            {"jwks_url": "https://login.example.org:abc/certs"},
            "https",
            id="key-set-url-with-non-numeric-port",
        ),
        pytest.param(
            {"jwks_url": "https://operator:password@login.example.org/certs"},
            "https",
            id="key-set-url-with-credentials",
        ),
        pytest.param(
            {"jwks_url": "https://login.exa\nmple.org/certs"},
            "https",
            id="key-set-url-with-a-control-character",
        ),
        pytest.param({"leeway_seconds": -1}, "from 0 up", id="negative-leeway"),
        pytest.param({"leeway_seconds": 1.5}, "whole", id="fractional-leeway"),
        pytest.param({"leeway_seconds": True}, "whole", id="boolean-leeway"),
    ],
)
def test_a_verifier_refuses_a_configuration_it_cannot_verify_against(
    issuer: IssuerScenario, changes: dict[str, Any], refused: str
) -> None:
    with pytest.raises(ValueError, match=refused):
        issuer.verifier_with(**changes)


def test_a_refused_key_set_url_is_not_repeated_in_the_configuration_error(
    issuer: IssuerScenario,
) -> None:
    with pytest.raises(ValueError) as refusal:
        issuer.verifier_with(jwks_url=f"https://operator:{_URL_SECRET}@login.example.org/certs")

    assert _URL_SECRET not in "".join(traceback.format_exception(refusal.value))


_WHILE_WAITING_SECONDS = 0.3


@contextmanager
def _held_fetch(issuer: IssuerScenario) -> Iterator[tuple[threading.Event, threading.Event]]:
    fetch_started, release_fetch = threading.Event(), threading.Event()

    def hold_the_fetch() -> None:
        fetch_started.set()
        assert release_fetch.wait(timeout=10)

    issuer.endpoint.before_answer = hold_the_fetch
    try:
        yield fetch_started, release_fetch
    finally:
        release_fetch.set()


@pytest.mark.parametrize("waiters", [1, 8], ids=["one-waiter", "eight-waiters"])
def test_cold_callers_wait_for_the_running_refresh_and_share_its_fetch(
    issuer: IssuerScenario, waiters: int
) -> None:
    """CALLER-34: callers finding no current key set wait for the one refresh."""
    with _held_fetch(issuer) as (fetch_started, release_fetch):
        with ThreadPoolExecutor(max_workers=waiters + 1) as pool:
            refreshing = pool.submit(issuer.verifier.verify, issuer.token())
            assert fetch_started.wait(timeout=10)
            waiting = [pool.submit(issuer.verifier.verify, issuer.token()) for _ in range(waiters)]
            done, _ = wait(waiting, timeout=_WHILE_WAITING_SECONDS)
            assert not done
            release_fetch.set()
            outcomes = [refreshing.result(timeout=10), *(w.result(timeout=10) for w in waiting)]

    assert outcomes == [issuer.verified()] * (waiters + 1)
    assert len(issuer.endpoint.fetched_urls) == 1


def test_callers_wait_for_the_refresh_of_an_expired_key_set(issuer: IssuerScenario) -> None:
    """CALLER-34: the wait also opens when the key set is past its TTL."""
    issuer.verifier.verify(issuer.token())
    issuer.monotonic_clock.now += KEY_SET_TTL_SECONDS
    with _held_fetch(issuer) as (fetch_started, release_fetch):
        with ThreadPoolExecutor(max_workers=2) as pool:
            refreshing = pool.submit(issuer.verifier.verify, issuer.token())
            assert fetch_started.wait(timeout=10)
            waiting = pool.submit(issuer.verifier.verify, issuer.token())
            done, _ = wait([waiting], timeout=_WHILE_WAITING_SECONDS)
            assert not done
            release_fetch.set()
            outcomes = [refreshing.result(timeout=10), waiting.result(timeout=10)]

    assert outcomes == [issuer.verified()] * 2
    assert len(issuer.endpoint.fetched_urls) == 2


def test_callers_waiting_for_a_failing_refresh_are_refused_after_one_fetch(
    issuer: IssuerScenario,
) -> None:
    """CALLER-34: a refresh that fails leaves the waiter refused KEY_SET_UNAVAILABLE."""
    issuer.serve(KeySetFetchError("answered 503"))
    with _held_fetch(issuer) as (fetch_started, release_fetch):
        with ThreadPoolExecutor(max_workers=2) as pool:
            refreshing = pool.submit(issuer.verifier.verify, issuer.token())
            assert fetch_started.wait(timeout=10)
            waiting = pool.submit(issuer.verifier.verify, issuer.token())
            done, _ = wait([waiting], timeout=_WHILE_WAITING_SECONDS)
            assert not done
            release_fetch.set()
            outcomes = [refreshing.result(timeout=10), waiting.result(timeout=10)]

    assert outcomes == [Rejected(RejectionReason.KEY_SET_UNAVAILABLE)] * 2
    assert len(issuer.endpoint.fetched_urls) == 1


def test_a_caller_does_not_wait_once_the_last_refresh_failed(issuer: IssuerScenario) -> None:
    """CALLER-34: after a failed refresh a caller is refused at once instead of waiting."""
    issuer.serve(KeySetFetchError("answered 503"))
    issuer.verifier.verify(issuer.token())
    issuer.after_cooldown()
    issuer.serve(served_key_set("current"))
    with _held_fetch(issuer) as (fetch_started, release_fetch):
        with ThreadPoolExecutor(max_workers=2) as pool:
            refreshing = pool.submit(issuer.verifier.verify, issuer.token())
            assert fetch_started.wait(timeout=10)
            refused_at_once = pool.submit(issuer.verifier.verify, issuer.token()).result(timeout=10)
            release_fetch.set()
            refreshing.result(timeout=10)

    assert refused_at_once == Rejected(RejectionReason.KEY_SET_UNAVAILABLE)


def _relying_party_admits(issuer: IssuerScenario) -> Callable[[], bool]:
    relying_party = a_relying_party(
        fetch_key_set=issuer.endpoint,
        wall_clock=issuer.wall_clock,
        monotonic_clock=issuer.monotonic_clock,
    )
    parties = AuthorizedParties(frozenset({"hal"}))
    return lambda: (
        not isinstance(
            relying_party.verify_access_token(an_access_token(), authorized_parties=parties),
            OidcRefusal,
        )
    )


def _service_caller_check_admits(issuer: IssuerScenario) -> Callable[[], bool]:
    check = a_check(fetch_key_set=issuer.endpoint, monotonic_clock=issuer.monotonic_clock)
    return lambda: (
        not isinstance(check.person_caller(a_workload_token(), a_person_token()), CallerRefusal)
    )


@pytest.mark.parametrize(
    "admits_for",
    [_relying_party_admits, _service_caller_check_admits],
    ids=["relying-party", "service-caller-check"],
)
def test_the_production_callers_wait_for_the_running_refresh(
    issuer: IssuerScenario, admits_for: Callable[[IssuerScenario], Callable[[], bool]]
) -> None:
    """CALLER-34: a relying party and a service caller check wait for the running refresh."""
    admits = admits_for(issuer)
    with _held_fetch(issuer) as (fetch_started, release_fetch):
        with ThreadPoolExecutor(max_workers=2) as pool:
            refreshing = pool.submit(admits)
            assert fetch_started.wait(timeout=10)
            waiting = pool.submit(admits)
            done, _ = wait([waiting], timeout=_WHILE_WAITING_SECONDS)
            assert not done
            release_fetch.set()
            outcomes = [refreshing.result(timeout=10), waiting.result(timeout=10)]

    assert outcomes == [True, True]


def test_a_wait_ends_with_a_refusal_once_the_bound_passed(
    issuer: IssuerScenario,
) -> None:
    """CALLER-34: a refresh that outlasts KEY_SET_REFRESH_WAIT_SECONDS refuses the waiter."""
    bound = 0.5
    verifier = issuer.verifier_with(refresh_wait_seconds=bound)
    with _held_fetch(issuer) as (fetch_started, release_fetch):
        with ThreadPoolExecutor(max_workers=2) as pool:
            refreshing = pool.submit(verifier.verify, issuer.token())
            assert fetch_started.wait(timeout=10)
            started = time.monotonic()
            waiting = pool.submit(verifier.verify, issuer.token())
            assert waiting.result(timeout=10) == Rejected(RejectionReason.KEY_SET_UNAVAILABLE)
            assert time.monotonic() - started >= bound
            release_fetch.set()
            refreshing.result(timeout=10)


def test_a_forged_token_is_refused_by_its_signature_after_the_wait(
    issuer: IssuerScenario,
) -> None:
    """CALLER-34: waiting for the key set admits no token it does not verify."""
    forged = issuer.token(sign=rs256(rsa_key("other")))
    with _held_fetch(issuer) as (fetch_started, release_fetch):
        with ThreadPoolExecutor(max_workers=2) as pool:
            refreshing = pool.submit(issuer.verifier.verify, issuer.token())
            assert fetch_started.wait(timeout=10)
            waiting = pool.submit(issuer.verifier.verify, forged)
            done, _ = wait([waiting], timeout=_WHILE_WAITING_SECONDS)
            assert not done
            release_fetch.set()
            refreshing.result(timeout=10)
            outcome = waiting.result(timeout=10)

    assert outcome == Rejected(RejectionReason.INVALID_SIGNATURE)
