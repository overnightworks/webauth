"""Verifying an access token the issuer signed for the app: the token profile.

The relying party is the real `OidcRelyingParty`; the key-set endpoint and the
clocks are fakes, so each refusal is observed offline with real RS256 tokens.
"""

from __future__ import annotations

from typing import Any

import pytest
from webauth_testing import ABSENT

from tests.support.gate_arrangement import AGENT_GROUP, RESOURCE_URL
from tests.support.oidc_arrangement import (
    ACCESS_TOKEN_LEEWAY_SECONDS,
    ACCESS_TOKEN_LIFETIME_SECONDS,
    ACCESS_TOKEN_NOW,
    APP_CLIENT_ID,
    OPERATOR_SUBJECT,
    REALM_ISSUER,
    REALM_JWKS_URL,
    FakeClock,
    FakeKeySetEndpoint,
    a_realm_client_config,
    a_relying_party,
    an_access_token,
    served_key_set,
)
from tests.support.setting_refusal import assert_refused_naming
from webauth.https_client import KeySetFetchError
from webauth.jwt_verification import KEY_SET_REFRESH_WAIT_SECONDS, RejectionReason
from webauth.jwt_verification._verifier import JwtVerifier
from webauth.oidc import (
    OidcRefusal,
    OidcRefusalReason,
    VerifiedAccessToken,
)
from webauth.policies import AuthorizedParties

HAL = AuthorizedParties(frozenset({"hal"}))
EXPIRY = ACCESS_TOKEN_NOW + ACCESS_TOKEN_LIFETIME_SECONDS
OTHER_APP = "another-app"


def a_key_set() -> FakeKeySetEndpoint:
    return FakeKeySetEndpoint(served_key_set())


def verified(
    token: str,
    *,
    key_sets: FakeKeySetEndpoint | None = None,
    clock: FakeClock | None = None,
    parties: AuthorizedParties = HAL,
) -> VerifiedAccessToken | OidcRefusal:
    relying_party = a_relying_party(fetch_key_set=key_sets or a_key_set(), wall_clock=clock)
    return relying_party.verify_access_token(token, authorized_parties=parties)


def rejected(reason: RejectionReason) -> OidcRefusal:
    return OidcRefusal(OidcRefusalReason.ACCESS_TOKEN_REJECTED, token_rejection=reason)


INVALID_CLAIM = OidcRefusal(OidcRefusalReason.INVALID_ACCESS_CLAIM)
NOT_AN_AUTHORIZED_PARTY = OidcRefusal(OidcRefusalReason.AUTHORIZED_PARTY_MISMATCH)


def test_a_perfect_access_token_yields_its_subject_and_groups() -> None:
    assert verified(an_access_token()) == VerifiedAccessToken(
        subject=OPERATOR_SUBJECT,
        groups=("/apps/x/admin",),
    )


def test_the_relying_party_names_its_issuer() -> None:
    assert a_relying_party().issuer == REALM_ISSUER


@pytest.mark.parametrize(
    "media_type",
    ["at+jwt", "application/at+jwt", "at+JWT", "APPLICATION/AT+JWT"],
)
def test_an_access_token_type_is_compared_as_a_media_type(media_type: str) -> None:
    outcome = verified(an_access_token(header={"typ": media_type}))

    assert isinstance(outcome, VerifiedAccessToken)


@pytest.mark.parametrize(
    "typ",
    [
        pytest.param("JWT", id="jwt"),
        pytest.param(ABSENT, id="absent"),
        pytest.param(["at+jwt"], id="an-array"),
        pytest.param("logout+jwt", id="a-logout-token"),
    ],
)
def test_a_token_of_another_type_is_refused_before_any_key_set_is_fetched(typ: Any) -> None:
    key_sets = a_key_set()

    outcome = verified(an_access_token(header={"typ": typ}), key_sets=key_sets)

    assert (outcome, key_sets.fetched_urls) == (rejected(RejectionReason.INVALID_TOKEN_TYPE), [])


@pytest.mark.parametrize(
    ("header", "refusal"),
    [
        pytest.param({}, None, id="rs256-at-jwt"),
        pytest.param({"typ": "JWT"}, rejected(RejectionReason.INVALID_TOKEN_TYPE), id="jwt-type"),
        pytest.param(
            {"alg": "none"}, rejected(RejectionReason.UNSUPPORTED_ALGORITHM), id="alg-none"
        ),
        pytest.param(
            {"alg": "HS256"}, rejected(RejectionReason.UNSUPPORTED_ALGORITHM), id="alg-hs256"
        ),
        pytest.param(
            {"alg": "RS512"}, rejected(RejectionReason.UNSUPPORTED_ALGORITHM), id="alg-rs512"
        ),
    ],
)
def test_only_an_rs256_at_jwt_passes(header: dict[str, Any], refusal: OidcRefusal | None) -> None:
    """MACHINE-07: a token passes only as an RS256 `at+jwt`."""
    outcome = verified(an_access_token(header=header))

    if refusal is None:
        assert isinstance(outcome, VerifiedAccessToken)
    else:
        assert outcome == refusal


def a_jwt_verifier() -> JwtVerifier:
    return JwtVerifier(
        issuer=REALM_ISSUER,
        audiences=[APP_CLIENT_ID],
        jwks_url=REALM_JWKS_URL,
        leeway_seconds=ACCESS_TOKEN_LEEWAY_SECONDS,
        fetch_key_set=a_key_set(),
        wall_clock=FakeClock(float(ACCESS_TOKEN_NOW)),
        monotonic_clock=FakeClock(5_000.0),
        refresh_wait_seconds=KEY_SET_REFRESH_WAIT_SECONDS,
    )


@pytest.mark.parametrize(
    "keywords",
    [
        pytest.param({"expected_media_types": "at+jwt"}, id="a-bare-string"),
        pytest.param({"expected_media_types": frozenset({"AT+JWT"})}, id="not-lowercase"),
        pytest.param(
            {"expected_media_types": frozenset({"at+jwt"}), "expected_type": "at+jwt"},
            id="both-keywords",
        ),
    ],
)
def test_the_verifier_refuses_media_types_it_cannot_compare(keywords: dict[str, Any]) -> None:
    verifier = a_jwt_verifier()
    token = an_access_token()

    with pytest.raises(ValueError):
        verifier.verify(token, **keywords)


@pytest.mark.parametrize(
    ("claims", "refusal"),
    [
        pytest.param(
            {"aud": OTHER_APP},
            rejected(RejectionReason.INVALID_AUDIENCE),
            id="another-client-only",
        ),
        pytest.param({"aud": ABSENT}, rejected(RejectionReason.INVALID_CLAIM), id="no-audience"),
        pytest.param({"aud": [APP_CLIENT_ID, OTHER_APP]}, INVALID_CLAIM, id="own-and-another-app"),
        pytest.param({"aud": [APP_CLIENT_ID, "account"]}, INVALID_CLAIM, id="own-and-account"),
        pytest.param(
            {"aud": [RESOURCE_URL, APP_CLIENT_ID, OTHER_APP]},
            INVALID_CLAIM,
            id="url-own-and-another",
        ),
        pytest.param(
            {"aud": [RESOURCE_URL, OTHER_APP]},
            rejected(RejectionReason.INVALID_AUDIENCE),
            id="url-and-another-app",
        ),
    ],
)
def test_the_audience_must_be_the_app_alone(
    claims: dict[str, Any],
    refusal: OidcRefusal,
) -> None:
    """MACHINE-09: a token passes only if its only `aud` is the app's client."""
    assert verified(an_access_token(claims=claims)) == refusal


def test_a_singleton_audience_array_of_the_app_is_accepted() -> None:
    outcome = verified(an_access_token(claims={"aud": [APP_CLIENT_ID]}))

    assert isinstance(outcome, VerifiedAccessToken)


@pytest.mark.parametrize(
    "authorized_party",
    [
        pytest.param(ABSENT, id="absent"),
        pytest.param(["hal"], id="a-list"),
        pytest.param("another-client", id="another-client"),
        pytest.param("h", id="a-fragment-of-an-allowed-client"),
    ],
)
def test_an_authorized_party_the_host_did_not_allow_is_refused(authorized_party: Any) -> None:
    """MACHINE-10: a token passes only if its `azp` is a party the host allowed."""
    outcome = verified(an_access_token(claims={"azp": authorized_party}))

    assert outcome == NOT_AN_AUTHORIZED_PARTY


@pytest.mark.parametrize(
    "client_ids",
    [
        pytest.param("hal", id="a-string"),
        pytest.param(frozenset(), id="empty"),
        pytest.param({"hal"}, id="a-mutable-set"),
        pytest.param(frozenset({""}), id="an-empty-client-id"),
    ],
)
def test_authorized_parties_refuse_what_is_not_a_set_of_client_ids(client_ids: Any) -> None:
    """TOKEN-27, COMPOSE-32: `AuthorizedParties` refuses an empty set, so none admits anybody."""
    assert_refused_naming("client_ids", lambda: AuthorizedParties(client_ids))


@pytest.mark.parametrize("parties", ["hal", frozenset({"hal"})], ids=["string", "frozenset"])
def test_verifying_with_anything_but_authorized_parties_raises_before_any_fetch(
    parties: Any,
) -> None:
    key_sets = a_key_set()
    token = an_access_token()

    with pytest.raises(TypeError):
        verified(token, key_sets=key_sets, parties=parties)

    assert key_sets.fetched_urls == []


@pytest.mark.parametrize(
    "claims",
    [
        pytest.param({"sub": ABSENT}, id="subject-absent"),
        pytest.param({"groups": "/apps/x/admin"}, id="groups-a-string"),
        pytest.param({"groups": ["/apps/x/admin", 7]}, id="groups-holding-an-int"),
    ],
)
def test_a_token_whose_subject_or_groups_are_unusable_is_an_invalid_claim(
    claims: dict[str, Any],
) -> None:
    assert verified(an_access_token(claims=claims)) == INVALID_CLAIM


@pytest.mark.parametrize(
    ("claims", "expected"),
    [
        pytest.param({"preferred_username": "lena"}, "lena", id="present"),
        pytest.param({}, None, id="absent"),
        pytest.param({"preferred_username": 7}, None, id="not-a-string"),
    ],
)
def test_the_preferred_username_of_an_access_token_is_read_or_none(
    claims: dict[str, object],
    expected: str | None,
) -> None:
    outcome = verified(an_access_token(claims=claims))

    assert outcome == VerifiedAccessToken(
        subject=OPERATOR_SUBJECT,
        groups=("/apps/x/admin",),
        preferred_username=expected,
    )


def test_a_token_without_groups_is_accepted_with_none() -> None:
    outcome = verified(an_access_token(claims={"groups": ABSENT}))

    assert outcome == VerifiedAccessToken(subject=OPERATOR_SUBJECT, groups=())


def test_a_token_of_another_issuer_signed_with_the_right_key_is_refused() -> None:
    """MACHINE-08: a token passes only from the app's issuer."""
    outcome = verified(an_access_token(issuer="https://login.example.org/realms/elsewhere"))

    assert outcome == rejected(RejectionReason.INVALID_ISSUER)


@pytest.mark.parametrize(
    ("seconds_past_expiry", "expected"),
    [
        pytest.param(ACCESS_TOKEN_LEEWAY_SECONDS - 1, None, id="one-second-inside-the-leeway"),
        pytest.param(
            ACCESS_TOKEN_LEEWAY_SECONDS,
            RejectionReason.EXPIRED,
            id="at-expiry-plus-leeway",
        ),
    ],
)
def test_an_expired_token_is_admitted_until_expiry_plus_leeway(
    seconds_past_expiry: int,
    expected: RejectionReason | None,
) -> None:
    outcome = verified(an_access_token(), clock=FakeClock(float(EXPIRY + seconds_past_expiry)))

    if expected is None:
        assert isinstance(outcome, VerifiedAccessToken)
    else:
        assert outcome == rejected(expected)


@pytest.mark.parametrize(
    ("claims", "reason"),
    [
        pytest.param(
            {"iat": ACCESS_TOKEN_NOW + ACCESS_TOKEN_LEEWAY_SECONDS + 1},
            RejectionReason.ISSUED_IN_FUTURE,
            id="issued-in-the-future",
        ),
        pytest.param(
            {"nbf": ACCESS_TOKEN_NOW + ACCESS_TOKEN_LEEWAY_SECONDS + 1},
            RejectionReason.NOT_YET_VALID,
            id="not-yet-valid",
        ),
    ],
)
def test_a_token_dated_ahead_of_the_leeway_is_refused(
    claims: dict[str, Any],
    reason: RejectionReason,
) -> None:
    assert verified(an_access_token(claims=claims)) == rejected(reason)


def test_a_token_that_is_expired_and_of_a_foreign_audience_is_refused_as_rejected() -> None:
    token = an_access_token(claims={"aud": OTHER_APP})

    outcome = verified(token, clock=FakeClock(float(EXPIRY + 10 * ACCESS_TOKEN_LEEWAY_SECONDS)))

    assert isinstance(outcome, OidcRefusal)
    assert outcome.reason is OidcRefusalReason.ACCESS_TOKEN_REJECTED


def test_an_unavailable_key_set_refuses_the_token() -> None:
    key_sets = FakeKeySetEndpoint(KeySetFetchError("the issuer is down"))

    outcome = verified(an_access_token(), key_sets=key_sets)

    assert outcome == rejected(RejectionReason.KEY_SET_UNAVAILABLE)


def resource_verified(
    token: str,
    *,
    scope: str = "mcp:tools",
    admits_client_audience: bool = False,
    client_id: str = APP_CLIENT_ID,
) -> VerifiedAccessToken | OidcRefusal:
    relying_party = a_relying_party(
        config=a_realm_client_config(client_id=client_id), fetch_key_set=a_key_set()
    )
    verifier = relying_party.resource_token_verifier(
        resource_url=RESOURCE_URL,
        scope=scope,
        authorized_parties=HAL,
        agent_group=AGENT_GROUP,
        admits_client_audience=admits_client_audience,
    )
    return verifier(token)


def test_a_resource_token_yields_its_subject_and_groups_when_it_holds_the_scope() -> None:
    token = an_access_token(claims={"aud": RESOURCE_URL, "scope": "openid mcp:tools"})

    assert resource_verified(token) == VerifiedAccessToken(
        subject=OPERATOR_SUBJECT,
        groups=("/apps/x/admin",),
        preferred_username=None,
    )


@pytest.mark.parametrize(
    ("audience", "refusal"),
    [
        (APP_CLIENT_ID, rejected(RejectionReason.INVALID_AUDIENCE)),
        ([RESOURCE_URL, APP_CLIENT_ID], OidcRefusal(OidcRefusalReason.INVALID_ACCESS_CLAIM)),
    ],
    ids=["the-app-alone", "two-audiences"],
)
def test_a_resource_token_must_name_the_resource_as_its_only_audience(
    audience: Any,
    refusal: OidcRefusal,
) -> None:
    token = an_access_token(claims={"aud": audience, "scope": "mcp:tools"})

    assert resource_verified(token) == refusal


ADMITTED_FOR_THE_RESOURCE = VerifiedAccessToken(
    subject=OPERATOR_SUBJECT,
    groups=("/apps/x/admin",),
    preferred_username=None,
)


@pytest.mark.parametrize(
    ("audience", "admits_client_audience", "outcome"),
    [
        ([RESOURCE_URL, APP_CLIENT_ID], True, ADMITTED_FOR_THE_RESOURCE),
        ([APP_CLIENT_ID, RESOURCE_URL], True, ADMITTED_FOR_THE_RESOURCE),
        (RESOURCE_URL, True, ADMITTED_FOR_THE_RESOURCE),
        ([APP_CLIENT_ID, RESOURCE_URL], False, INVALID_CLAIM),
        ([RESOURCE_URL, APP_CLIENT_ID, OTHER_APP], False, INVALID_CLAIM),
        ([RESOURCE_URL, APP_CLIENT_ID, OTHER_APP], True, INVALID_CLAIM),
        ([RESOURCE_URL, OTHER_APP], True, INVALID_CLAIM),
        ([APP_CLIENT_ID, APP_CLIENT_ID], True, rejected(RejectionReason.INVALID_AUDIENCE)),
        ([RESOURCE_URL, RESOURCE_URL], True, INVALID_CLAIM),
        (APP_CLIENT_ID, True, rejected(RejectionReason.INVALID_AUDIENCE)),
    ],
    ids=[
        "pair-url-first-admitted",
        "pair-client-first-admitted",
        "url-alone-admitted",
        "reversed-pair-without-the-flag",
        "pair-and-a-third-without-the-flag",
        "pair-and-a-third",
        "url-and-another-app",
        "client-id-twice",
        "url-twice",
        "client-id-alone",
    ],
)
def test_a_resource_admits_the_client_beside_its_url_only_with_the_flag(
    audience: Any,
    admits_client_audience: bool,
    outcome: VerifiedAccessToken | OidcRefusal,
) -> None:
    """RESOURCE-18, RESOURCE-84, RESOURCE-86: with the flag a token whose audiences are the
    `url`, or exactly the `url` and the app's client id in either order, passes; a repeated
    value, a third audience and the client id alone do not; without the flag only the `url`
    alone passes."""
    token = an_access_token(claims={"aud": audience, "scope": "mcp:tools"})

    assert resource_verified(token, admits_client_audience=admits_client_audience) == outcome


@pytest.mark.parametrize(
    ("claims", "outcome"),
    [
        ({"azp": "stranger"}, OidcRefusal(OidcRefusalReason.AUTHORIZED_PARTY_MISMATCH)),
        ({"scope": "mcp:other"}, OidcRefusal(OidcRefusalReason.INSUFFICIENT_SCOPE)),
        ({"groups": ["/agents"]}, INVALID_CLAIM),
    ],
    ids=["unlisted-party", "other-scope", "agent-without-its-claims"],
)
def test_the_pair_keeps_every_other_check_of_the_resource(
    claims: dict[str, object],
    outcome: OidcRefusal,
) -> None:
    """RESOURCE-18: a token with the url and the client id is decided by the party, the scope
    and the agent claims as a token with the url alone."""
    token = an_access_token(
        claims={"aud": [RESOURCE_URL, APP_CLIENT_ID], "scope": "mcp:tools", **claims}
    )

    assert resource_verified(token, admits_client_audience=True) == outcome


def test_a_repeated_audience_stays_refused_when_the_client_id_is_the_resource_url() -> None:
    """RESOURCE-86: a client id equal to the `url` does not turn a repeated audience into the
    admitted pair."""
    token = an_access_token(claims={"aud": [RESOURCE_URL, RESOURCE_URL], "scope": "mcp:tools"})

    outcome = resource_verified(token, admits_client_audience=True, client_id=RESOURCE_URL)

    assert outcome == INVALID_CLAIM


def test_a_resource_token_is_refused_by_the_app_verifier() -> None:
    token = an_access_token(claims={"aud": RESOURCE_URL, "scope": "mcp:tools"})

    assert isinstance(verified(token), OidcRefusal)


@pytest.mark.parametrize("scope", [ABSENT, "mcp:other", "mcp:tools-more", ["mcp:tools"], 7])
def test_a_resource_token_without_the_scope_is_an_insufficient_scope(scope: Any) -> None:
    token = an_access_token(claims={"aud": RESOURCE_URL, "scope": scope})

    assert resource_verified(token) == OidcRefusal(OidcRefusalReason.INSUFFICIENT_SCOPE)


@pytest.mark.parametrize(
    ("claims", "reason"),
    [
        ({"azp": "stranger"}, OidcRefusalReason.AUTHORIZED_PARTY_MISMATCH),
        ({"aud": [RESOURCE_URL, APP_CLIENT_ID]}, OidcRefusalReason.INVALID_ACCESS_CLAIM),
    ],
    ids=["unlisted-party", "two-audiences"],
)
def test_the_scope_is_read_only_after_the_profile_holds(
    claims: dict[str, Any],
    reason: OidcRefusalReason,
) -> None:
    token = an_access_token(claims={"aud": RESOURCE_URL, "scope": ABSENT, **claims})

    assert resource_verified(token) == OidcRefusal(reason)


@pytest.mark.parametrize("parties", ["hal", frozenset({"hal"})], ids=["string", "frozenset"])
def test_a_resource_verifier_for_anything_but_authorized_parties_raises(parties: Any) -> None:
    relying_party = a_relying_party()

    with pytest.raises(TypeError, match="authorized_parties"):
        relying_party.resource_token_verifier(
            resource_url=RESOURCE_URL,
            scope="mcp:tools",
            authorized_parties=parties,
            agent_group=AGENT_GROUP,
        )


@pytest.mark.parametrize(
    "agent_group",
    [
        pytest.param("/agents", id="a plain str, well formed"),
        pytest.param(None, id="none"),
        pytest.param(7, id="an int"),
    ],
)
def test_a_resource_verifier_for_an_agent_group_that_is_not_a_group_path_raises(
    agent_group: Any,
) -> None:
    relying_party = a_relying_party()

    with pytest.raises(TypeError, match="agent_group must be a GroupPath"):
        relying_party.resource_token_verifier(
            resource_url=RESOURCE_URL,
            scope="mcp:tools",
            authorized_parties=HAL,
            agent_group=agent_group,
        )
