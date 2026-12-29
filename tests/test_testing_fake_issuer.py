"""The fake issuer, driven through webauth's relying party and its builders."""

from __future__ import annotations

import base64
import json
import urllib.parse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

import jwt
import pytest
from pydantic import SecretStr

from tests.support.fake_issuer_scenario import (
    LIFETIME_SECONDS,
    SUBJECT,
    Scenario,
    a_request,
    assert_refused,
    claims_of,
    members_of,
    published_key_id,
)
from tests.support.oidc_arrangement import (
    ACCESS_TOKEN_NOW,
    APP_CLIENT_ID,
    BACKCHANNEL_LOGOUT_EVENT,
    GRANT_DEADLINE_SECONDS,
    REALM_ISSUER,
    TOKEN_ENDPOINT,
    GrantHeldUntilReleased,
    an_access_token_claims,
)
from tests.support.typed_lambda import LambdaTypedAs
from webauth.issuer_exchange import ExchangeFailure, KeySetFetchError, ProviderMetadataFetchError
from webauth.oidc import (
    OidcRefusal,
    TokenEndpointAnswer,
    TokenEndpointError,
    TokenRequest,
    VerifiedAccessToken,
    VerifiedLogout,
)
from webauth.policies import AuthorizedParties
from webauth.testing import ABSENT, FakeIssuer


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


_signing = LambdaTypedAs[Callable[[Scenario], FakeIssuer]]()


@pytest.mark.parametrize(
    ("signer", "holds"),
    [
        pytest.param(_signing(lambda scenario: scenario.issuer), True, id="its-own-token"),
        pytest.param(
            _signing(
                lambda scenario: FakeIssuer(
                    issuer=REALM_ISSUER, client_id=APP_CLIENT_ID, clock=scenario.clock
                )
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
    refresh_token = scenario.signed_in_refresh_token()
    refreshed = members_of(scenario.refresh(refresh_token))
    workload = members_of(
        scenario.issuer.post_token_request(a_request(grant_type="client_credentials"))
    )
    first = members_of(scenario.issuer.post_token_request(scenario.code_request()))

    tokens = [
        refresh_token,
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
    return a_request(**{**request.form, "code_verifier": "a" * 43})


def _a_code_with_a_malformed_verifier(_scenario: Scenario, request: TokenRequest) -> TokenRequest:
    return a_request(**{**request.form, "code_verifier": "wrong"})


def _a_code_without_a_verifier(_scenario: Scenario, request: TokenRequest) -> TokenRequest:
    return a_request(**{k: v for k, v in request.form.items() if k != "code_verifier"})


def test_a_code_whose_verifier_failed_is_consumed(scenario: Scenario) -> None:
    """FAKEISSUER-32: the right verifier answers 400 `invalid_grant` after a wrong one."""
    request = scenario.code_request()
    scenario.issuer.post_token_request(a_request(**{**request.form, "code_verifier": "wrong"}))

    answer = scenario.issuer.post_token_request(request)

    assert_refused(answer, 400, "invalid_grant")


@pytest.mark.parametrize(
    "spoil",
    [
        pytest.param(_an_unknown_code, id="an-unknown-code"),
        pytest.param(_a_used_code, id="a-used-code"),
        pytest.param(_an_unproven_code, id="a-well-formed-verifier-of-another-challenge"),
        pytest.param(_a_code_with_a_malformed_verifier, id="a-malformed-verifier"),
        pytest.param(_a_code_without_a_verifier, id="no-verifier"),
    ],
)
def test_a_code_is_answered_once_and_only_to_its_verifier(
    scenario: Scenario, spoil: Callable[[Scenario, TokenRequest], TokenRequest]
) -> None:
    """FAKEISSUER-16 and FAKEISSUER-36: an unknown, used or unproven code, a malformed verifier
    and a missing one are each 400 `invalid_grant` with an `error_description`."""
    answer = scenario.issuer.post_token_request(spoil(scenario, scenario.code_request()))

    assert_refused(answer, 400, "invalid_grant")


def _description_of_verifier(scenario: Scenario, verifier: str | None) -> str:
    form = dict(scenario.code_request().form)
    form.pop("code_verifier")
    if verifier is not None:
        form["code_verifier"] = verifier
    answer = scenario.issuer.post_token_request(a_request(**form))
    assert_refused(answer, 400, "invalid_grant")
    return members_of(answer)["error_description"]


@pytest.mark.parametrize(
    ("verifier", "other_verifier"),
    [
        pytest.param("a" * 43, "wrong", id="well-formed-against-malformed"),
        pytest.param("wrong", None, id="malformed-against-missing"),
        pytest.param(None, "a" * 43, id="missing-against-well-formed"),
    ],
)
def test_the_verifier_kinds_are_refused_with_different_descriptions(
    scenario: Scenario, verifier: str | None, other_verifier: str | None
) -> None:
    """FAKEISSUER-36: Keycloak answers a different `error_description` for a well-formed verifier
    that fails the challenge, a malformed one and a missing one."""
    assert _description_of_verifier(scenario, verifier) != _description_of_verifier(
        scenario, other_verifier
    )


def test_issued_id_tokens_lists_the_id_token_of_every_answer_in_order(scenario: Scenario) -> None:
    """FAKEISSUER-20: a code answer's and a refresh answer's ID tokens, in order."""
    identity = scenario.signed_in()
    assert identity.refresh_token is not None
    refreshed = members_of(scenario.refresh(identity.refresh_token.get_secret_value()))

    assert scenario.issuer.issued_id_tokens == [identity.id_token, refreshed["id_token"]]


@pytest.mark.parametrize(
    ("member", "listing"),
    [
        pytest.param("id_token", "issued_id_tokens", id="id-token"),
        pytest.param("access_token", "issued_access_tokens", id="access-token"),
    ],
)
@pytest.mark.parametrize(
    ("replacement", "listed"),
    [
        pytest.param("fixed", ["fixed"], id="a-replaced-token-is-listed"),
        pytest.param(ABSENT, [], id="an-answer-without-a-token-lists-none"),
    ],
)
def test_issued_tokens_list_the_string_the_answer_carried(
    scenario: Scenario, member: str, listing: str, replacement: object, listed: list[str]
) -> None:
    """FAKEISSUER-20, FAKEISSUER-42: the string the answer carried, not the one the fake made."""
    scenario.issuer.code_answer_members = {member: replacement}

    scenario.issuer.post_token_request(scenario.code_request())

    assert getattr(scenario.issuer, listing) == listed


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
    ("form", "service_accounts_enabled", "status", "error"),
    [
        pytest.param(
            {"grant_type": "client_credentials"},
            False,
            401,
            "unauthorized_client",
            id="no-service-account",
        ),
        pytest.param(
            {"grant_type": "password"},
            True,
            400,
            "unsupported_grant_type",
            id="another-grant",
        ),
    ],
)
def test_the_token_endpoint_refuses_a_grant_it_does_not_serve(
    scenario: Scenario,
    form: dict[str, str],
    service_accounts_enabled: bool,
    status: int,
    error: str,
) -> None:
    """FAKEISSUER-27 and FAKEISSUER-36: 401 `unauthorized_client` while service accounts are off,
    400 `unsupported_grant_type` for any other grant, each with an `error_description`."""
    scenario.issuer.service_accounts_enabled = service_accounts_enabled

    answer = scenario.issuer.post_token_request(a_request(**form))

    assert_refused(answer, status, error)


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


def test_provider_metadata_fetches_are_recorded_in_order_also_while_down(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-28: every discovery URL is recorded in order, down or not."""
    scenario.issuer.provider_metadata_down = True
    with pytest.raises(ProviderMetadataFetchError):
        scenario.issuer.fetch_provider_metadata("https://issuer.example/one")
    scenario.issuer.provider_metadata_down = False
    scenario.issuer.fetch_provider_metadata("https://issuer.example/two")

    assert scenario.issuer.provider_metadata_fetches == [
        "https://issuer.example/one",
        "https://issuer.example/two",
    ]


def test_a_hook_sees_each_request_before_its_grant_is_answered(scenario: Scenario) -> None:
    """FAKEISSUER-29: `before_exchange` receives the `TokenRequest`, and nothing is answered yet."""
    refresh_token = scenario.signed_in_refresh_token()
    seen: list[tuple[TokenRequest, int]] = []
    scenario.issuer.before_exchange = lambda request: seen.append(
        (request, len(scenario.issuer.issued_id_tokens))
    )

    scenario.refresh(refresh_token)

    [(request, issued_before)] = seen
    assert request.form["grant_type"] == "refresh_token"
    assert (issued_before, len(scenario.issuer.issued_id_tokens)) == (1, 2)


def test_a_hook_holds_one_grant_type_while_another_is_answered(scenario: Scenario) -> None:
    """FAKEISSUER-29: a hook holds one grant type, for example only `refresh_token`."""
    refresh_token = scenario.signed_in_refresh_token()
    held = GrantHeldUntilReleased(GRANT_DEADLINE_SECONDS)
    scenario.issuer.before_exchange = lambda request: (
        held(request) if request.form["grant_type"] == "refresh_token" else None
    )

    with ThreadPoolExecutor(max_workers=1) as pool:
        refresh = pool.submit(scenario.refresh, refresh_token)
        held.wait_until_reached()
        workload = scenario.issuer.post_token_request(a_request(grant_type="client_credentials"))
        held.release()
        refreshed = refresh.result(GRANT_DEADLINE_SECONDS)

    assert (workload.status, refreshed.status) == (200, 200)


_calling = LambdaTypedAs[Callable[[FakeIssuer], object]]()


@pytest.mark.parametrize(
    ("switch", "call", "failure"),
    [
        pytest.param(
            "token_endpoint_down",
            _calling(
                lambda issuer: issuer.post_token_request(a_request(grant_type="client_credentials"))
            ),
            TokenEndpointError,
            id="token-endpoint",
        ),
        pytest.param(
            "key_set_down",
            _calling(lambda issuer: issuer.fetch_key_set("https://keys.example/certs")),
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


def _basic(client_id: str, secret: str, *, form_encoded: bool = True) -> SecretStr:
    if form_encoded:
        client_id, secret = urllib.parse.quote_plus(client_id), urllib.parse.quote_plus(secret)
    credentials = f"{client_id}:{secret}"
    return SecretStr(f"Basic {base64.b64encode(credentials.encode()).decode()}")


def _answer_to_credential(
    authorization: SecretStr,
) -> tuple[FakeIssuer, TokenRequest, TokenEndpointAnswer]:
    issuer = FakeIssuer(issuer=REALM_ISSUER, client_id=APP_CLIENT_ID, client_secret=_SECRET)
    request = TokenRequest(
        url=TOKEN_ENDPOINT, form={"grant_type": "client_credentials"}, authorization=authorization
    )
    return issuer, request, issuer.post_token_request(request)


@pytest.mark.parametrize(
    "authorization",
    [
        pytest.param(_basic(APP_CLIENT_ID, _SECRET), id="the-clients-secret"),
        pytest.param(
            SecretStr(_basic(APP_CLIENT_ID, _SECRET).get_secret_value().replace("Basic", "basic")),
            id="a-lower-case-scheme",
        ),
    ],
)
def test_a_client_secret_admits_the_clients_credential_after_recording_the_request(
    authorization: SecretStr,
) -> None:
    """FAKEISSUER-35, FAKEISSUER-01: a set `client_secret` admits the client's own HTTP Basic
    credential, form-urlencoded per RFC 6749 section 2.3.1."""
    issuer, request, answer = _answer_to_credential(authorization)

    assert issuer.requests == [request]
    assert answer.status == 200


@pytest.mark.parametrize(
    ("authorization", "error"),
    [
        pytest.param(
            _basic(APP_CLIENT_ID, _SECRET, form_encoded=False),
            "unauthorized_client",
            id="a-secret-that-is-not-form-urlencoded",
        ),
        pytest.param(_basic(APP_CLIENT_ID, "another"), "unauthorized_client", id="another-secret"),
        pytest.param(_basic("another-client", _SECRET), "invalid_client", id="another-client"),
    ],
)
def test_a_client_secret_refuses_any_other_basic_credential(
    authorization: SecretStr, error: str
) -> None:
    """FAKEISSUER-35, FAKEISSUER-37, FAKEISSUER-36: 401 `unauthorized_client` for a wrong secret
    and `invalid_client` for an unknown client, each with an `error_description`."""
    issuer, request, answer = _answer_to_credential(authorization)

    assert issuer.requests == [request]
    assert_refused(answer, 401, error)


@pytest.mark.parametrize(
    "authorization",
    [
        pytest.param(SecretStr(f"Bearer {_SECRET}"), id="another-scheme"),
        pytest.param(SecretStr("Basic not base64!"), id="a-malformed-header"),
    ],
)
def test_a_header_that_is_no_basic_credential_gets_a_401_without_a_body(
    authorization: SecretStr,
) -> None:
    """FAKEISSUER-37: no HTTP Basic credential is a 401 with no body."""
    issuer, request, answer = _answer_to_credential(authorization)

    assert issuer.requests == [request]
    assert (answer.status, answer.body) == (401, b"")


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
