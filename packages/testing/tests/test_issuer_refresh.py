"""The fake issuer's refresh grant, driven through webauth's relying party and its builders."""

from __future__ import annotations

from contextlib import nullcontext

import jwt

from tests.support.current_groups_arrangement import GROUPS, an_arrangement
from tests.support.fake_issuer_scenario import (
    LIFETIME_SECONDS,
    OTHER_SUBJECT,
    SUBJECT,
    Scenario,
    claims_of,
    members_of,
    published_key_id,
)
from tests.support.oidc_arrangement import APP_CLIENT_ID, REALM_ISSUER


def test_the_default_refresh_id_token_holds_in_the_relying_partys_current_groups() -> None:
    """FAKEISSUER-23: the refresh answer's ID token is one `current_groups` accepts, and answers
    the subject's groups."""
    arrangement = an_arrangement()

    outcome = arrangement.current_groups(lambda: nullcontext(arrangement.sessions))

    assert outcome == tuple(GROUPS)


def test_a_refresh_answers_an_id_token_for_the_subject_of_the_token_it_presents(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-22: two subjects with distinct refresh tokens are each answered their own."""
    first = scenario.signed_in(SUBJECT, {"groups": ["/a"]})
    second = scenario.signed_in(OTHER_SUBJECT, {"groups": ["/b"]})

    claims = [scenario.refreshed_id_token_of(first), scenario.refreshed_id_token_of(second)]

    assert [(each["sub"], each["groups"]) for each in claims] == [
        (SUBJECT, ["/a"]),
        (OTHER_SUBJECT, ["/b"]),
    ]


def test_the_refreshed_id_token_holds_the_claims_as_they_stand_at_the_grant(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-24: a test changes a subject's claims between two grants."""
    identity = scenario.signed_in(claims={"groups": ["/a"]})

    before = scenario.refreshed_id_token_of(identity)
    scenario.issuer.subject_claims[SUBJECT]["groups"] = ["/changed"]
    after = scenario.refreshed_id_token_of(identity)

    assert (before["groups"], after["groups"]) == (["/a"], ["/changed"])


def test_the_refreshed_id_token_has_no_nonce_and_is_signed_after_the_hook_at_the_clock(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-23: `iss`, `aud`, `sub`, `iat` at the clock's reading after `before_exchange`
    and `exp` 300 seconds later, with no `nonce`, under the header of FAKEISSUER-18."""
    identity = scenario.signed_in()
    scenario.issuer.before_exchange = lambda _request: setattr(scenario.clock, "now", 1_900_000_000)

    claims = scenario.refreshed_id_token_of(identity)

    assert jwt.get_unverified_header(scenario.issuer.issued_id_tokens[-1]) == {
        "alg": "RS256",
        "kid": published_key_id(scenario.issuer),
        "typ": "JWT",
    }
    assert claims == {
        "iss": REALM_ISSUER,
        "aud": APP_CLIENT_ID,
        "sub": SUBJECT,
        "iat": 1_900_000_000,
        "exp": 1_900_000_000 + LIFETIME_SECONDS,
    }


def test_a_refresh_token_added_without_a_sign_in_answers_its_mapped_subject(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-22, FAKEISSUER-14: a token added to `refresh_tokens` answers its subject, whose
    `subject_claims` entry a test writes into."""
    scenario.issuer.refresh_tokens["seeded"] = OTHER_SUBJECT
    scenario.issuer.subject_claims[OTHER_SUBJECT]["groups"] = ["/seeded"]

    claims = claims_of(members_of(scenario.refresh("seeded"))["id_token"])

    assert (claims["sub"], claims["groups"]) == (OTHER_SUBJECT, ["/seeded"])


def test_a_refresh_token_belongs_to_the_subject_of_the_grant_not_to_the_answers_sub(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-22: claims that replace `sub` do not move the token to another subject."""
    identity = scenario.signed_in(claims={"sub": "another"})

    claims = scenario.refreshed_id_token_of(identity)

    assert identity.refresh_token is not None
    assert scenario.issuer.refresh_tokens[identity.refresh_token.get_secret_value()] == SUBJECT
    assert claims["sub"] == "another"


def test_the_refresh_grant_answers_the_members_of_a_refresh(scenario: Scenario) -> None:
    """FAKEISSUER-03: a new `access_token`, `token_type`, `refresh_token` and an `id_token`."""
    identity = scenario.signed_in()
    assert identity.refresh_token is not None
    sent = identity.refresh_token.get_secret_value()

    members = members_of(scenario.refresh(sent))

    assert set(members) == {"access_token", "token_type", "refresh_token", "id_token"}
    assert members["token_type"] == "Bearer"
    assert members["refresh_token"] != sent


def test_the_refresh_grant_accepts_every_issued_token_again_and_refuses_any_other(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-25: reuse is allowed; an unissued token is 400 `invalid_grant`."""
    identity = scenario.signed_in()
    assert identity.refresh_token is not None
    sent = identity.refresh_token.get_secret_value()

    answers = [scenario.refresh(sent), scenario.refresh(sent), scenario.refresh("never-issued")]

    assert [answer.status for answer in answers] == [200, 200, 400]
    assert members_of(answers[2])["error"] == "invalid_grant"
    assert members_of(answers[2])["error_description"]


def test_a_revoking_issuer_accepts_each_refresh_token_once(scenario: Scenario) -> None:
    """FAKEISSUER-33: revoking refresh tokens: the second use of a token is 400 `invalid_grant`;
    the token the first use answered is accepted."""
    scenario.issuer.revoke_refresh_tokens = True
    identity = scenario.signed_in()
    assert identity.refresh_token is not None
    sent = identity.refresh_token.get_secret_value()

    first = scenario.refresh(sent)
    second = scenario.refresh(sent)
    renewed = scenario.refresh(members_of(first)["refresh_token"])

    assert [answer.status for answer in (first, second, renewed)] == [200, 400, 200]
    assert members_of(second)["error"] == "invalid_grant"
    assert members_of(second)["error_description"]


def test_a_revoked_and_an_unissued_refresh_token_are_refused_with_different_descriptions(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-36: the description of a used token is not the one of an unknown token."""
    scenario.issuer.revoke_refresh_tokens = True
    identity = scenario.signed_in()
    assert identity.refresh_token is not None
    sent = identity.refresh_token.get_secret_value()
    scenario.refresh(sent)

    used = members_of(scenario.refresh(sent))
    unknown = members_of(scenario.refresh("never-issued"))

    assert used["error_description"] != unknown["error_description"]


def test_ending_the_sso_session_forgets_the_refresh_tokens_issued_so_far(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-26: `end_sso_session()` makes every earlier token `invalid_grant`; one issued
    after it is accepted."""
    identity = scenario.signed_in()
    assert identity.refresh_token is not None
    earlier = identity.refresh_token.get_secret_value()

    scenario.issuer.end_sso_session()
    later = scenario.signed_in()
    assert later.refresh_token is not None

    assert scenario.refresh(earlier).status == 400
    assert scenario.refresh(later.refresh_token.get_secret_value()).status == 200


def test_ending_the_sso_session_forgets_the_used_refresh_tokens_too(scenario: Scenario) -> None:
    """FAKEISSUER-36: after `end_sso_session()` a used token is answered as an unknown one."""
    scenario.issuer.revoke_refresh_tokens = True
    identity = scenario.signed_in()
    assert identity.refresh_token is not None
    used = identity.refresh_token.get_secret_value()
    scenario.refresh(used)

    scenario.issuer.end_sso_session()

    assert (
        members_of(scenario.refresh(used))["error_description"]
        == members_of(scenario.refresh("never-issued"))["error_description"]
    )
