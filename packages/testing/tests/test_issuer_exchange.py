"""The fake issuer's token-exchange grant and its log of the access tokens it issued."""

from __future__ import annotations

from typing import Any

import pytest
from webauth_testing import ABSENT, FakeIssuer

from tests.support.exchange_arrangement import ACCESS_TOKEN_TYPE
from tests.support.fake_issuer_scenario import (
    LIFETIME_SECONDS,
    Scenario,
    a_request,
    assert_refused,
    members_of,
)
from tests.support.oidc_arrangement import APP_CLIENT_ID, REALM_ISSUER

pytestmark = pytest.mark.integration


def test_the_exchange_answers_a_new_access_token_of_the_access_token_type_with_its_lifetime(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-38: the exchange of an access token the fake issued answers 200 with the four
    members webauth reads."""
    subject_token = scenario.signed_in_access_token()

    answer = scenario.exchange(subject_token)

    members = members_of(answer)
    assert (answer.status, set(members)) == (
        200,
        {"access_token", "issued_token_type", "token_type", "expires_in"},
    )
    assert (members["issued_token_type"], members["token_type"], members["expires_in"]) == (
        ACCESS_TOKEN_TYPE,
        "Bearer",
        LIFETIME_SECONDS,
    )
    assert members["access_token"] != subject_token


def test_an_exchanged_access_token_is_a_subject_token_in_turn(scenario: Scenario) -> None:
    """FAKEISSUER-38: every access token the fake issued is one it exchanges."""
    exchanged = members_of(scenario.exchange(scenario.signed_in_access_token()))["access_token"]

    assert scenario.exchange(exchanged).status == 200


@pytest.mark.parametrize(
    ("members", "member", "expected"),
    [
        pytest.param({"expires_in": 60}, "expires_in", 60, id="lifetime-replaced"),
        pytest.param({"expires_in": ABSENT}, "expires_in", ABSENT, id="lifetime-removed"),
        pytest.param({"access_token": "fixed"}, "access_token", "fixed", id="token-replaced"),
        pytest.param({"extra": 1}, "extra", 1, id="member-added"),
    ],
)
def test_exchange_answer_members_add_replace_or_remove_a_member_of_the_answer(
    scenario: Scenario, members: dict[str, object], member: str, expected: object
) -> None:
    """FAKEISSUER-39: the members of the exchange's 200 answer, and `ABSENT` removes one."""
    subject_token = scenario.signed_in_access_token()
    scenario.issuer.exchange_answer_members = members

    answered = members_of(scenario.exchange(subject_token))

    assert answered.get(member, ABSENT) == expected


def test_a_client_not_enabled_for_standard_token_exchange_is_refused(scenario: Scenario) -> None:
    """FAKEISSUER-40: while `standard_token_exchange_enabled` is false, a subject token the fake
    issued is refused 400 `invalid_request` with an `error_description`."""
    subject_token = scenario.signed_in_access_token()
    scenario.issuer.standard_token_exchange_enabled = False

    assert_refused(scenario.exchange(subject_token), 400, "invalid_request")


@pytest.mark.parametrize(
    "subject_token",
    [
        pytest.param("never-issued", id="unknown"),
        pytest.param("", id="empty"),
    ],
)
def test_a_subject_token_the_fake_did_not_issue_is_refused(
    scenario: Scenario, subject_token: str
) -> None:
    """FAKEISSUER-41: 400 `invalid_request` with an `error_description`, and no token is issued."""
    assert_refused(scenario.exchange(subject_token), 400, "invalid_request")
    assert scenario.issuer.issued_access_tokens == []


def test_a_resource_token_the_host_signed_through_the_fake_is_exchanged_and_not_logged(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-38, FAKEISSUER-43: a JWT `FakeIssuer.sign` signed with the issuer's `iss`,
    unexpired by the fake's clock, answers 200, and `issued_access_tokens` lists only the answered
    token."""
    answer = scenario.exchange(scenario.resource_token())

    assert answer.status == 200
    assert scenario.issuer.issued_access_tokens == [members_of(answer)["access_token"]]


@pytest.mark.parametrize(
    "claim_changes",
    [
        pytest.param({"exp": ABSENT}, id="without-an-expiry"),
        pytest.param({"exp": 0}, id="expiry-zero"),
    ],
)
def test_a_signed_token_without_an_expiry_is_exchanged(
    scenario: Scenario, claim_changes: dict[str, Any]
) -> None:
    """FAKEISSUER-44: a token the fake signed with no `exp`, or `exp` 0 as Keycloak reads it, never
    expires."""
    assert scenario.exchange(scenario.resource_token(claim_changes)).status == 200


@pytest.mark.parametrize(
    ("seconds_past_expiry", "status"),
    [
        pytest.param(0, 200, id="at-the-expiry"),
        pytest.param(1, 400, id="after-the-expiry"),
    ],
)
def test_a_signed_token_is_exchanged_until_the_fakes_clock_passes_its_expiry(
    scenario: Scenario, seconds_past_expiry: int, status: int
) -> None:
    """FAKEISSUER-43, FAKEISSUER-41: a JWT the fake signed is known at its `exp` and unknown once
    the fake's clock is past it."""
    token = scenario.resource_token()
    scenario.clock.now += LIFETIME_SECONDS + seconds_past_expiry

    assert scenario.exchange(token).status == status


@pytest.mark.parametrize(
    ("signer", "claim_changes"),
    [
        pytest.param(
            FakeIssuer(issuer=REALM_ISSUER, client_id=APP_CLIENT_ID), {}, id="signed-by-another-key"
        ),
        pytest.param(None, {"iss": "https://other.example.org"}, id="another-issuer"),
        pytest.param(None, {"exp": "soon"}, id="non-numeric-expiry"),
    ],
)
def test_a_signed_token_of_another_key_or_issuer_is_refused(
    scenario: Scenario, signer: FakeIssuer | None, claim_changes: dict[str, Any]
) -> None:
    """FAKEISSUER-41: a JWT that does not verify against the fake's key and issuer, or whose
    `exp` is no number, is unknown."""
    token = scenario.resource_token(claim_changes, signer=signer)

    assert_refused(scenario.exchange(token), 400, "invalid_request")


def test_issued_access_tokens_lists_the_access_token_of_every_answer_in_order(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-42: a code answer's, a workload answer's and an exchange answer's, in order."""
    from_code = scenario.signed_in_access_token()
    from_workload = members_of(
        scenario.issuer.post_token_request(a_request(grant_type="client_credentials"))
    )["access_token"]
    from_exchange = members_of(scenario.exchange(from_code))["access_token"]

    assert scenario.issuer.issued_access_tokens == [from_code, from_workload, from_exchange]
