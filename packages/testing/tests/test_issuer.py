"""The fake issuer, driven through webauth's relying party and its builders."""

from __future__ import annotations

import base64
import json
import urllib.parse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from typing import Any

import jwt
import pytest
from pydantic import SecretStr
from webauth_testing import ABSENT, FakeIssuer

from tests.support.current_groups_arrangement import GROUPS, an_arrangement
from tests.support.oidc_arrangement import (
    ACCESS_TOKEN_NOW,
    APP_CLIENT_ID,
    BACKCHANNEL_LOGOUT_EVENT,
    GRANT_DEADLINE_SECONDS,
    REALM_ISSUER,
    TOKEN_ENDPOINT,
    FakeClock,
    GrantHeldUntilReleased,
    a_relying_party,
    an_access_token_claims,
)
from webauth.cookies import PendingLogin
from webauth.https_client import ExchangeFailure, KeySetFetchError
from webauth.oidc import (
    OidcIdentity,
    OidcRefusal,
    OidcRelyingParty,
    TokenEndpointAnswer,
    TokenEndpointError,
    TokenRequest,
    VerifiedAccessToken,
    VerifiedLogout,
)
from webauth.policies import AuthorizedParties

SUBJECT = "subject-a"
OTHER_SUBJECT = "subject-b"
LIFETIME_SECONDS = 300


def a_request(**form: str) -> TokenRequest:
    return TokenRequest(url=TOKEN_ENDPOINT, form=form, authorization=SecretStr("Basic x"))


def claims_of(token: str) -> dict[str, Any]:
    return jwt.decode(token, options={"verify_signature": False})


def published_key_id(issuer: FakeIssuer) -> str:
    [key] = json.loads(issuer.fetch_key_set(""))["keys"]
    return key["kid"]


def members_of(answer: TokenEndpointAnswer) -> dict[str, Any]:
    return json.loads(answer.body)


class Scenario:
    """A fake issuer, the clock it signs on and a relying party that calls only the fake."""

    def __init__(self) -> None:
        self.clock = FakeClock(float(ACCESS_TOKEN_NOW))
        self.issuer = FakeIssuer(issuer=REALM_ISSUER, client_id=APP_CLIENT_ID, clock=self.clock)
        self.relying_party: OidcRelyingParty = a_relying_party(
            post_token_request=self.issuer.post_token_request,
            fetch_key_set=self.issuer.fetch_key_set,
            wall_clock=self.clock,
        )

    def start_login(self) -> tuple[PendingLogin, str]:
        started = self.relying_party.begin_login(ui_locales=None)
        return started.pending, started.url

    def signed_in(
        self, subject: str = SUBJECT, claims: dict[str, object] | None = None
    ) -> OidcIdentity:
        pending, url = self.start_login()
        query = self.issuer.authorize(url, subject=subject, claims=claims)
        identity = self.relying_party.complete_login(pending, query)
        assert isinstance(identity, OidcIdentity)
        return identity

    def code_request(self, claims: dict[str, object] | None = None) -> TokenRequest:
        """The code exchange of a login that signed in at the issuer and not yet exchanged."""
        pending, url = self.start_login()
        query = self.issuer.authorize(url, subject=SUBJECT, claims=claims)
        [code] = urllib.parse.parse_qs(query)["code"]
        return a_request(
            grant_type="authorization_code", code=code, code_verifier=pending.code_verifier
        )

    def refresh(self, refresh_token: str) -> TokenEndpointAnswer:
        return self.issuer.post_token_request(
            a_request(grant_type="refresh_token", refresh_token=refresh_token)
        )

    def refreshed_id_token_of(self, identity: OidcIdentity) -> dict[str, Any]:
        """The claims of the ID token that refreshing the identity's refresh token answers."""
        assert identity.refresh_token is not None
        answer = self.refresh(identity.refresh_token.get_secret_value())
        return claims_of(members_of(answer)["id_token"])


@pytest.fixture
def scenario() -> Scenario:
    return Scenario()


def test_authorize_answers_the_callback_query_of_the_login_the_url_starts(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-02: `code`, `state` and `iss` of the login that URL starts."""
    _, url = scenario.start_login()

    query = urllib.parse.parse_qs(scenario.issuer.authorize(url, subject=SUBJECT))

    assert set(query) == {"code", "state", "iss"}
    assert query["state"] == urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["state"]
    assert query["iss"] == [REALM_ISSUER]


def test_a_sign_in_completes_through_the_relying_party_with_no_https_call(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-01, FAKEISSUER-12: `IssuerCalls` completes a sign-in."""
    identity = scenario.signed_in(claims={"groups": ["/apps/notes"], "preferred_username": "lena"})

    assert (identity.subject, identity.groups, identity.preferred_username) == (
        SUBJECT,
        ("/apps/notes",),
        "lena",
    )
    assert scenario.issuer.key_set_fetches
    assert [request.form["grant_type"] for request in scenario.issuer.requests] == [
        "authorization_code"
    ]


@pytest.mark.parametrize(
    ("signer", "holds"),
    [
        pytest.param(lambda scenario: scenario.issuer, True, id="its-own-token"),
        pytest.param(
            lambda scenario: FakeIssuer(
                issuer=REALM_ISSUER, client_id=APP_CLIENT_ID, clock=scenario.clock
            ),
            False,
            id="a-second-issuers-token-under-the-same-key-id",
        ),
    ],
)
def test_a_token_of_a_second_issuer_names_the_published_key_and_does_not_verify(
    scenario: Scenario, signer: Callable[[Scenario], FakeIssuer], holds: bool
) -> None:
    """FAKEISSUER-13: every issuer signs under one key id; only the key set's own key verifies."""
    token = signer(scenario).logout_token(SUBJECT)

    outcome = scenario.relying_party.verify_logout_token(token)

    assert jwt.get_unverified_header(token)["kid"] == published_key_id(scenario.issuer)

    if holds:
        assert outcome == VerifiedLogout(SUBJECT)
    else:
        assert isinstance(outcome, OidcRefusal)


def test_the_key_set_is_answered_whatever_the_url_and_publishes_the_key_the_tokens_name(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-12: the key set that publishes the public half answers every URL."""
    first = scenario.issuer.fetch_key_set("https://one.example/certs")
    second = scenario.issuer.fetch_key_set("https://two.example/certs")
    token = scenario.issuer.sign({"sub": SUBJECT})

    assert first == second
    assert [key["kid"] for key in json.loads(first)["keys"]] == [
        jwt.get_unverified_header(token)["kid"]
    ]


@pytest.mark.parametrize(
    ("second_claims", "groups"),
    [
        pytest.param(None, ("/a",), id="without-claims-the-subject-keeps-them"),
        pytest.param({"preferred_username": "x"}, (), id="claims-replace-the-ones-held"),
    ],
)
def test_the_claims_of_a_sign_in_replace_the_subjects_or_are_kept(
    scenario: Scenario, second_claims: dict[str, object] | None, groups: tuple[str, ...]
) -> None:
    """FAKEISSUER-15: `claims` replace the ones a subject holds; without them it keeps them."""
    scenario.signed_in(claims={"groups": ["/a"]})

    identity = scenario.signed_in(claims=second_claims)

    assert identity.groups == groups


def test_a_subject_holds_no_claims_at_first(scenario: Scenario) -> None:
    """FAKEISSUER-15: a subject who signs in without claims holds none."""
    identity = scenario.signed_in()

    assert (identity.groups, identity.preferred_username) == ((), None)
    assert scenario.issuer.subject_claims[SUBJECT] == {}


@pytest.mark.parametrize(
    ("claims", "expected"),
    [
        pytest.param({"locale": "de"}, {"locale": "de"}, id="a-claim-is-added"),
        pytest.param(
            {"aud": "elsewhere"}, {"aud": "elsewhere"}, id="a-protocol-member-is-replaced"
        ),
        pytest.param({"nonce": "mine"}, {"nonce": "mine"}, id="the-nonce-is-replaced"),
    ],
)
def test_the_subjects_claims_add_members_to_the_id_token_or_replace_its_own(
    scenario: Scenario, claims: dict[str, object], expected: dict[str, object]
) -> None:
    """FAKEISSUER-19: the subject's claims add members to the ID token or replace its own."""
    answer = scenario.issuer.post_token_request(scenario.code_request(claims))

    carried = claims_of(members_of(answer)["id_token"])
    assert {name: carried[name] for name in expected} == expected


def test_the_id_token_carries_the_login_nonce_the_clock_and_the_issuers_header(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-18: `iss`, `aud`, `sub`, the URL's `nonce`, `iat` and `exp` under the header
    `alg` RS256, the issuer's key id and `typ` JWT."""
    pending, url = scenario.start_login()
    [code] = urllib.parse.parse_qs(scenario.issuer.authorize(url, subject=SUBJECT))["code"]
    [nonce] = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["nonce"]

    answer = scenario.issuer.post_token_request(
        a_request(grant_type="authorization_code", code=code, code_verifier=pending.code_verifier)
    )

    id_token = members_of(answer)["id_token"]
    assert claims_of(id_token) == {
        "iss": REALM_ISSUER,
        "aud": APP_CLIENT_ID,
        "sub": SUBJECT,
        "nonce": nonce,
        "iat": ACCESS_TOKEN_NOW,
        "exp": ACCESS_TOKEN_NOW + LIFETIME_SECONDS,
    }
    assert jwt.get_unverified_header(id_token) == {
        "alg": "RS256",
        "kid": published_key_id(scenario.issuer),
        "typ": "JWT",
    }


def test_an_absent_claim_removes_the_member_from_the_id_token(scenario: Scenario) -> None:
    """FAKEISSUER-19: `ABSENT` removes a member."""
    answer = scenario.issuer.post_token_request(scenario.code_request({"sub": ABSENT}))

    assert "sub" not in claims_of(members_of(answer)["id_token"])


def test_the_code_exchange_answers_the_members_of_a_sign_in_and_no_other(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-17: `id_token`, `access_token`, `token_type` and `refresh_token`, the tokens
    opaque."""
    members = members_of(scenario.issuer.post_token_request(scenario.code_request()))

    assert set(members) == {"id_token", "access_token", "token_type", "refresh_token"}
    assert members["token_type"] == "Bearer"
    assert [members["access_token"].count("."), members["refresh_token"].count(".")] == [0, 0]


def test_every_token_the_issuer_answers_is_distinct_from_the_others(scenario: Scenario) -> None:
    """FAKEISSUER-21: an access or refresh token differs from every other one issued."""
    identity = scenario.signed_in()
    assert identity.refresh_token is not None
    refreshed = members_of(scenario.refresh(identity.refresh_token.get_secret_value()))
    workload = members_of(
        scenario.issuer.post_token_request(a_request(grant_type="client_credentials"))
    )
    first = members_of(scenario.issuer.post_token_request(scenario.code_request()))

    tokens = [
        identity.refresh_token.get_secret_value(),
        *(
            members[name]
            for members in (refreshed, workload, first)
            for name in members
            if name.endswith("_token") and name != "id_token"
        ),
    ]

    assert len(set(tokens)) == len(tokens)


def _an_unknown_code(_scenario: Scenario, request: TokenRequest) -> TokenRequest:
    return a_request(**{**request.form, "code": "never-issued"})


def _a_used_code(scenario: Scenario, request: TokenRequest) -> TokenRequest:
    scenario.issuer.post_token_request(request)
    return request


def _an_unproven_code(_scenario: Scenario, request: TokenRequest) -> TokenRequest:
    return a_request(**{**request.form, "code_verifier": "another-verifier"})


def test_a_code_whose_verifier_failed_is_consumed(scenario: Scenario) -> None:
    """FAKEISSUER-32: the right verifier answers 400 `invalid_grant` after a wrong one."""
    request = scenario.code_request()
    scenario.issuer.post_token_request(a_request(**{**request.form, "code_verifier": "wrong"}))

    answer = scenario.issuer.post_token_request(request)

    assert (answer.status, members_of(answer)) == (400, {"error": "invalid_grant"})


@pytest.mark.parametrize(
    "spoil",
    [
        pytest.param(_an_unknown_code, id="an-unknown-code"),
        pytest.param(_a_used_code, id="a-used-code"),
        pytest.param(_an_unproven_code, id="a-code-without-its-verifier"),
    ],
)
def test_a_code_is_answered_once_and_only_to_its_verifier(
    scenario: Scenario, spoil: Callable[[Scenario, TokenRequest], TokenRequest]
) -> None:
    """FAKEISSUER-16: an unknown, used or unproven code is 400 `invalid_grant`."""
    answer = scenario.issuer.post_token_request(spoil(scenario, scenario.code_request()))

    assert (answer.status, members_of(answer)) == (400, {"error": "invalid_grant"})


def test_issued_id_tokens_lists_the_id_token_of_every_answer_in_order(scenario: Scenario) -> None:
    """FAKEISSUER-20: a code answer's and a refresh answer's ID tokens, in order."""
    identity = scenario.signed_in()
    assert identity.refresh_token is not None
    refreshed = members_of(scenario.refresh(identity.refresh_token.get_secret_value()))

    assert scenario.issuer.issued_id_tokens == [identity.id_token, refreshed["id_token"]]


@pytest.mark.parametrize(
    ("members", "listed"),
    [
        pytest.param({"id_token": "fixed"}, ["fixed"], id="a-replaced-id-token-is-listed"),
        pytest.param({"id_token": ABSENT}, [], id="an-answer-without-an-id-token-lists-none"),
    ],
)
def test_issued_id_tokens_lists_the_id_token_the_answer_carried(
    scenario: Scenario, members: dict[str, object], listed: list[str]
) -> None:
    """FAKEISSUER-20: the string the answer carried, not the one the fake signed."""
    scenario.issuer.code_answer_members = members

    scenario.issuer.post_token_request(scenario.code_request())

    assert scenario.issuer.issued_id_tokens == listed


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
    assert members_of(answers[2]) == {"error": "invalid_grant"}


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
    assert members_of(second) == {"error": "invalid_grant"}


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


def test_two_workload_calls_within_the_lifetime_post_once(scenario: Scenario) -> None:
    """FAKEISSUER-04: the answer carries `expires_in` 300, so webauth keeps the token."""
    first = scenario.relying_party.workload_access_token(scopes=("svc",))
    second = scenario.relying_party.workload_access_token(scopes=("svc",))

    assert len(scenario.issuer.requests) == 1
    assert first == second


def test_the_workload_grant_answers_an_access_token_with_its_lifetime_and_no_refresh_token(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-04"""
    answer = scenario.issuer.post_token_request(a_request(grant_type="client_credentials"))

    members = members_of(answer)

    assert (answer.status, set(members), members["expires_in"]) == (
        200,
        {"access_token", "token_type", "expires_in"},
        LIFETIME_SECONDS,
    )


@pytest.mark.parametrize(
    ("form", "service_accounts_enabled", "error"),
    [
        pytest.param(
            {"grant_type": "client_credentials"},
            False,
            "unauthorized_client",
            id="no-service-account",
        ),
        pytest.param(
            {"grant_type": "password"}, True, "unsupported_grant_type", id="another-grant"
        ),
    ],
)
def test_the_token_endpoint_refuses_a_grant_it_does_not_serve(
    scenario: Scenario, form: dict[str, str], service_accounts_enabled: bool, error: str
) -> None:
    """FAKEISSUER-27: `unauthorized_client` while service accounts are off, and
    `unsupported_grant_type` for any other grant."""
    scenario.issuer.service_accounts_enabled = service_accounts_enabled

    answer = scenario.issuer.post_token_request(a_request(**form))

    assert (answer.status, members_of(answer)) == (400, {"error": error})


@pytest.mark.parametrize(
    ("grant", "members", "member", "expected"),
    [
        pytest.param(
            "code", {"access_token": "fixed"}, "access_token", "fixed", id="code-replaced"
        ),
        pytest.param("code", {"extra": 1}, "extra", 1, id="code-added"),
        pytest.param("code", {"refresh_token": ABSENT}, "refresh_token", ABSENT, id="code-removed"),
        pytest.param("code", {"id_token": ABSENT}, "id_token", ABSENT, id="code-no-id-token"),
        pytest.param("refresh", {"id_token": "fixed"}, "id_token", "fixed", id="refresh-replaced"),
        pytest.param("refresh", {"id_token": ABSENT}, "id_token", ABSENT, id="refresh-no-id-token"),
        pytest.param(
            "refresh", {"refresh_token": ABSENT}, "refresh_token", ABSENT, id="refresh-no-token"
        ),
        pytest.param("workload", {"expires_in": 60}, "expires_in", 60, id="workload-replaced"),
        pytest.param(
            "workload", {"expires_in": ABSENT}, "expires_in", ABSENT, id="workload-removed"
        ),
    ],
)
def test_answer_members_add_replace_or_remove_a_member_of_each_grants_answer(
    scenario: Scenario, grant: str, members: dict[str, object], member: str, expected: object
) -> None:
    """FAKEISSUER-05: the members of each grant's 200 answer, and `ABSENT` removes one."""
    signed_in = scenario.signed_in()
    assert signed_in.refresh_token is not None
    sent = signed_in.refresh_token.get_secret_value()
    setattr(scenario.issuer, f"{grant}_answer_members", members)
    requests = {
        "code": lambda: scenario.code_request(),
        "refresh": lambda: a_request(grant_type="refresh_token", refresh_token=sent),
        "workload": lambda: a_request(grant_type="client_credentials"),
    }

    answered = members_of(scenario.issuer.post_token_request(requests[grant]()))

    assert answered.get(member, ABSENT) == expected


def test_requests_and_key_set_fetches_are_recorded_as_each_call_arrives_also_while_down(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-28, FAKEISSUER-06: both logs hold every call in order, down or not."""
    refused = a_request(grant_type="client_credentials")
    answered = a_request(grant_type="password")
    scenario.issuer.token_endpoint_down = True
    scenario.issuer.key_set_down = True

    with pytest.raises(TokenEndpointError):
        scenario.issuer.post_token_request(refused)
    with pytest.raises(KeySetFetchError):
        scenario.issuer.fetch_key_set("https://keys.example/one")
    scenario.issuer.token_endpoint_down = False
    scenario.issuer.key_set_down = False
    scenario.issuer.post_token_request(answered)
    scenario.issuer.fetch_key_set("https://keys.example/two")

    assert scenario.issuer.requests == [refused, answered]
    assert scenario.issuer.key_set_fetches == [
        "https://keys.example/one",
        "https://keys.example/two",
    ]


def test_a_hook_sees_each_request_before_its_grant_is_answered(scenario: Scenario) -> None:
    """FAKEISSUER-29: `before_exchange` receives the `TokenRequest`, and nothing is answered yet."""
    identity = scenario.signed_in()
    assert identity.refresh_token is not None
    seen: list[tuple[TokenRequest, int]] = []
    scenario.issuer.before_exchange = lambda request: seen.append(
        (request, len(scenario.issuer.issued_id_tokens))
    )

    scenario.refresh(identity.refresh_token.get_secret_value())

    [(request, issued_before)] = seen
    assert request.form["grant_type"] == "refresh_token"
    assert (issued_before, len(scenario.issuer.issued_id_tokens)) == (1, 2)


def test_a_hook_holds_one_grant_type_while_another_is_answered(scenario: Scenario) -> None:
    """FAKEISSUER-29: a hook holds one grant type, for example only `refresh_token`."""
    identity = scenario.signed_in()
    assert identity.refresh_token is not None
    held = GrantHeldUntilReleased(GRANT_DEADLINE_SECONDS)
    scenario.issuer.before_exchange = lambda request: (
        held(request) if request.form["grant_type"] == "refresh_token" else None
    )

    with ThreadPoolExecutor(max_workers=1) as pool:
        refresh = pool.submit(scenario.refresh, identity.refresh_token.get_secret_value())
        held.wait_until_reached()
        workload = scenario.issuer.post_token_request(a_request(grant_type="client_credentials"))
        held.release()
        refreshed = refresh.result(GRANT_DEADLINE_SECONDS)

    assert (workload.status, refreshed.status) == (200, 200)


@pytest.mark.parametrize(
    ("switch", "call", "failure"),
    [
        pytest.param(
            "token_endpoint_down",
            lambda issuer: issuer.post_token_request(a_request(grant_type="client_credentials")),
            TokenEndpointError,
            id="token-endpoint",
        ),
        pytest.param(
            "key_set_down",
            lambda issuer: issuer.fetch_key_set("https://keys.example/certs"),
            KeySetFetchError,
            id="key-set",
        ),
    ],
)
def test_a_down_endpoint_raises_the_error_the_https_call_raises(
    scenario: Scenario, switch: str, call: Callable[[FakeIssuer], object], failure: type[Exception]
) -> None:
    """FAKEISSUER-06: unreachable, as the HTTPS calls raise it."""
    setattr(scenario.issuer, switch, True)

    with pytest.raises(failure) as raised:
        call(scenario.issuer)

    assert getattr(raised.value, "failure", None) is ExchangeFailure.UNREACHABLE


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        pytest.param(None, {"alg": "RS256", "typ": "JWT"}, id="the-default-header"),
        pytest.param(
            {"typ": "at+jwt"}, {"alg": "RS256", "typ": "at+jwt"}, id="a-member-is-replaced"
        ),
        pytest.param(
            {"padding": "p"}, {"alg": "RS256", "typ": "JWT", "padding": "p"}, id="a-member-is-added"
        ),
        pytest.param({"typ": ABSENT}, {"alg": "RS256"}, id="a-member-is-removed"),
        pytest.param(
            {"alg": "HS256"}, {"alg": "HS256", "typ": "JWT"}, id="the-algorithm-is-replaced"
        ),
    ],
)
def test_sign_signs_any_claims_under_the_key_with_the_header_changed(
    scenario: Scenario, header: dict[str, object] | None, expected: dict[str, object]
) -> None:
    """FAKEISSUER-07: the header's `alg`, key id and `typ`; `header` adds, replaces or removes."""
    token = scenario.issuer.sign({"sub": SUBJECT}, header=header)

    carried = jwt.get_unverified_header(token)
    assert {name: value for name, value in carried.items() if name != "kid"} == expected
    assert carried["kid"] == published_key_id(scenario.issuer)
    assert claims_of(token) == {"sub": SUBJECT}


def test_a_signed_token_verifies_against_the_published_key(scenario: Scenario) -> None:
    """FAKEISSUER-07: the signature is the issuer's key's, the one its key set publishes."""
    token = scenario.issuer.sign({"sub": SUBJECT})
    [published] = json.loads(scenario.issuer.fetch_key_set(""))["keys"]

    verified = jwt.decode(
        token,
        key=jwt.PyJWK(published).key,
        algorithms=["RS256"],
        options={"verify_exp": False, "verify_aud": False},
    )

    assert verified == {"sub": SUBJECT}


def test_sign_shapes_an_access_token_the_relying_party_accepts(scenario: Scenario) -> None:
    """FAKEISSUER-31: a test signs an access token itself, with the header it shapes."""
    claims = an_access_token_claims(subject=SUBJECT)
    token = scenario.issuer.sign(claims, header={"typ": "at+jwt"})

    verified = scenario.relying_party.verify_access_token(
        token, authorized_parties=AuthorizedParties(frozenset({str(claims["azp"])}))
    )

    assert isinstance(verified, VerifiedAccessToken)
    assert verified.subject == SUBJECT


def test_the_logout_token_is_a_back_channel_logout_token_for_the_client(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-10: signed with the issuer's key, which the relying party verifies, under `typ`
    `logout+jwt`. FAKEISSUER-30: the claims, `exp` 60 seconds after `iat`, neither `sid` nor
    `nonce`."""
    token = scenario.issuer.logout_token(SUBJECT)

    claims = claims_of(token)
    assert jwt.get_unverified_header(token)["typ"] == "logout+jwt"
    assert claims == {
        "iss": REALM_ISSUER,
        "aud": APP_CLIENT_ID,
        "sub": SUBJECT,
        "iat": ACCESS_TOKEN_NOW,
        "exp": ACCESS_TOKEN_NOW + 60,
        "jti": claims["jti"],
        "events": {BACKCHANNEL_LOGOUT_EVENT: {}},
    }
    assert scenario.relying_party.verify_logout_token(token) == VerifiedLogout(SUBJECT)


def test_logout_token_claims_add_replace_or_remove_the_tokens_own(scenario: Scenario) -> None:
    """FAKEISSUER-34, FAKEISSUER-10: the logout token's `claims` add members, replace its own or,
    as `ABSENT`, remove one."""
    token = scenario.issuer.logout_token(
        SUBJECT, claims={"sid": "session-1", "aud": "another-client", "iat": 7, "jti": ABSENT}
    )

    claims = claims_of(token)
    assert (claims["sid"], claims["aud"], claims["iat"]) == ("session-1", "another-client", 7)
    assert "jti" not in claims
    assert claims["sub"] == SUBJECT


def test_every_logout_token_carries_a_fresh_jti(scenario: Scenario) -> None:
    """FAKEISSUER-30: a fresh `jti`."""
    tokens = [scenario.issuer.logout_token(SUBJECT) for _ in range(2)]

    assert claims_of(tokens[0])["jti"] != claims_of(tokens[1])["jti"]


_SECRET = "s3cr:t+ %"
_INVALID_CLIENT = {"error": "invalid_client"}


def _basic(client_id: str, secret: str, *, form_encoded: bool = True) -> SecretStr:
    if form_encoded:
        client_id, secret = urllib.parse.quote_plus(client_id), urllib.parse.quote_plus(secret)
    credentials = f"{client_id}:{secret}"
    return SecretStr(f"Basic {base64.b64encode(credentials.encode()).decode()}")


@pytest.mark.parametrize(
    ("authorization", "status", "answered_members"),
    [
        pytest.param(_basic(APP_CLIENT_ID, _SECRET), 200, None, id="the-clients-secret"),
        pytest.param(
            SecretStr(_basic(APP_CLIENT_ID, _SECRET).get_secret_value().replace("Basic", "basic")),
            200,
            None,
            id="a-lower-case-scheme",
        ),
        pytest.param(
            _basic(APP_CLIENT_ID, _SECRET, form_encoded=False),
            401,
            _INVALID_CLIENT,
            id="a-secret-that-is-not-form-urlencoded",
        ),
        pytest.param(_basic(APP_CLIENT_ID, "another"), 401, _INVALID_CLIENT, id="another-secret"),
        pytest.param(_basic("another-client", _SECRET), 401, _INVALID_CLIENT, id="another-client"),
        pytest.param(SecretStr(f"Bearer {_SECRET}"), 401, _INVALID_CLIENT, id="another-scheme"),
        pytest.param(SecretStr("Basic not base64!"), 401, _INVALID_CLIENT, id="a-malformed-header"),
    ],
)
def test_a_client_secret_is_checked_before_any_grant_and_after_the_request_is_recorded(
    authorization: SecretStr, status: int, answered_members: dict[str, str] | None
) -> None:
    """FAKEISSUER-35, FAKEISSUER-01: a set `client_secret` makes any other HTTP Basic credential,
    form-urlencoded per RFC 6749 section 2.3.1, 401 `invalid_client`."""
    issuer = FakeIssuer(issuer=REALM_ISSUER, client_id=APP_CLIENT_ID, client_secret=_SECRET)
    request = TokenRequest(
        url=TOKEN_ENDPOINT, form={"grant_type": "client_credentials"}, authorization=authorization
    )

    answer = issuer.post_token_request(request)

    assert issuer.requests == [request]
    assert answer.status == status
    assert answered_members is None or members_of(answer) == answered_members


def test_without_a_client_secret_no_credentials_are_checked(scenario: Scenario) -> None:
    """With `client_secret` `None` the fake checks no credentials."""
    answer = scenario.issuer.post_token_request(
        TokenRequest(
            url=TOKEN_ENDPOINT,
            form={"grant_type": "client_credentials"},
            authorization=SecretStr("anything"),
        )
    )

    assert answer.status == 200
