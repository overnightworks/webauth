"""Back-channel logout tokens through `OidcRelyingParty.verify_logout_token`.

A valid token of the bound issuer yields its subject; every other is refused with its reason.
"""

from __future__ import annotations

from typing import Any

import pytest
from webauth_testing import ABSENT

from tests.support.oidc_arrangement import (
    ACCESS_TOKEN_LEEWAY_SECONDS,
    ACCESS_TOKEN_NOW,
    APP_CLIENT_ID,
    BACKCHANNEL_LOGOUT_EVENT,
    REALM_ISSUER,
    FakeTokenEndpoint,
    a_logout_token,
)
from tests.support.oidc_relying_party import (
    OTHER_REALM,
    SUBJECT,
    LoginScenario,
)
from webauth.jwt_verification import RejectionReason
from webauth.oidc import (
    OidcRefusal,
    OidcRefusalReason,
    OidcRelyingParty,
    VerifiedLogout,
)

pytestmark = pytest.mark.integration


def _logout_token(
    claims: dict[str, Any] | None = None,
    header: dict[str, Any] | None = None,
    key_name: str = "current",
) -> str:
    return a_logout_token(
        issuer=REALM_ISSUER,
        audience=APP_CLIENT_ID,
        subject=SUBJECT,
        now=ACCESS_TOKEN_NOW,
        key_name=key_name,
        claims=claims,
        header=header,
    )


_EVENT = BACKCHANNEL_LOGOUT_EVENT
_MAX_LOGOUT_AGE = 120 + ACCESS_TOKEN_LEEWAY_SECONDS


def _a_logout_relying_party() -> OidcRelyingParty:
    return LoginScenario(FakeTokenEndpoint()).relying_party


@pytest.mark.parametrize(
    ("claims", "header"),
    [
        pytest.param({}, {}, id="SIGNIN-73-the-token-as-keycloak-signs-it"),
        pytest.param({"sid": ABSENT}, {}, id="SIGNIN-75-a-subject-without-a-session-id"),
        pytest.param({"sid": 7}, {}, id="SIGNIN-75-a-session-id-of-any-type-is-never-read"),
        pytest.param({"aud": [APP_CLIENT_ID]}, {}, id="SIGNIN-74-a-singleton-audience-array"),
        pytest.param(
            {"events": {_EVENT: {"reason": "admin"}}}, {}, id="SIGNIN-76-an-events-object-with-data"
        ),
        pytest.param({"note": "other claims are ignored"}, {}, id="an-unknown-claim-is-ignored"),
        pytest.param(
            {"iat": ACCESS_TOKEN_NOW + ACCESS_TOKEN_LEEWAY_SECONDS},
            {},
            id="SIGNIN-78-issued-in-the-future-within-leeway",
        ),
        pytest.param(
            {"iat": ACCESS_TOKEN_NOW - _MAX_LOGOUT_AGE, "exp": ACCESS_TOKEN_NOW + 1},
            {},
            id="SIGNIN-78-issued-at-the-limit",
        ),
        pytest.param(
            {
                "exp": ACCESS_TOKEN_NOW + ACCESS_TOKEN_LEEWAY_SECONDS - 1,
                "iat": ACCESS_TOKEN_NOW - 100,
            },
            {},
            id="SIGNIN-78-one-second-before-the-deadline-plus-leeway",
        ),
    ],
)
def test_a_logout_token_of_the_bound_issuer_yields_its_subject(
    claims: dict[str, Any],
    header: dict[str, Any],
) -> None:
    """SIGNIN-73, SIGNIN-74, SIGNIN-75, SIGNIN-76, SIGNIN-78: a token of the bound issuer
    verifies by its `sub`, whatever else it carries."""
    outcome = _a_logout_relying_party().verify_logout_token(_logout_token(claims, header))

    assert outcome == VerifiedLogout(subject=SUBJECT)


def _rejected(reason: RejectionReason) -> OidcRefusal:
    return OidcRefusal(OidcRefusalReason.LOGOUT_TOKEN_REJECTED, token_rejection=reason)


_INVALID_LOGOUT_CLAIM = OidcRefusal(OidcRefusalReason.INVALID_LOGOUT_CLAIM)
_LOGOUT_REFUSALS = [
    pytest.param(
        _logout_token(key_name="forger"),
        _rejected(RejectionReason.INVALID_SIGNATURE),
        id="SIGNIN-73-forged-signature",
    ),
    pytest.param(
        _logout_token(header={"alg": "none"}),
        _rejected(RejectionReason.UNSUPPORTED_ALGORITHM),
        id="SIGNIN-73-alg-none",
    ),
    pytest.param(
        _logout_token(header={"alg": "HS256"}),
        _rejected(RejectionReason.UNSUPPORTED_ALGORITHM),
        id="SIGNIN-73-alg-hs256",
    ),
    pytest.param(
        _logout_token({"iss": OTHER_REALM}),
        _rejected(RejectionReason.INVALID_ISSUER),
        id="SIGNIN-73-wrong-issuer",
    ),
    pytest.param(
        _logout_token({"aud": "another-app"}),
        _rejected(RejectionReason.INVALID_AUDIENCE),
        id="SIGNIN-74-wrong-audience",
    ),
    pytest.param(
        _logout_token({"aud": [APP_CLIENT_ID, "another-app"]}),
        _INVALID_LOGOUT_CLAIM,
        id="SIGNIN-74-extra-audience",
    ),
    pytest.param(
        _logout_token({"events": ABSENT}), _INVALID_LOGOUT_CLAIM, id="SIGNIN-76-events-missing"
    ),
    pytest.param(_logout_token({"events": {}}), _INVALID_LOGOUT_CLAIM, id="SIGNIN-76-events-empty"),
    pytest.param(
        _logout_token({"events": {_EVENT: {}, "urn:other": {}}}),
        _INVALID_LOGOUT_CLAIM,
        id="SIGNIN-76-events-with-another-event",
    ),
    pytest.param(
        _logout_token({"events": {"urn:other": {}}}),
        _INVALID_LOGOUT_CLAIM,
        id="SIGNIN-76-events-of-another-event",
    ),
    pytest.param(
        _logout_token({"events": {_EVENT: None}}),
        _INVALID_LOGOUT_CLAIM,
        id="SIGNIN-76-event-value-null",
    ),
    pytest.param(
        _logout_token({"events": {_EVENT: []}}),
        _INVALID_LOGOUT_CLAIM,
        id="SIGNIN-76-event-value-array",
    ),
    pytest.param(
        _logout_token({"events": [_EVENT]}), _INVALID_LOGOUT_CLAIM, id="SIGNIN-76-events-an-array"
    ),
    pytest.param(
        _logout_token({"nonce": "n-0S6_WzA2Mj"}), _INVALID_LOGOUT_CLAIM, id="SIGNIN-77-nonce"
    ),
    pytest.param(_logout_token({"nonce": None}), _INVALID_LOGOUT_CLAIM, id="SIGNIN-77-nonce-null"),
    pytest.param(_logout_token({"sub": ABSENT}), _INVALID_LOGOUT_CLAIM, id="SIGNIN-75-sid-only"),
    pytest.param(
        _logout_token({"sub": ""}),
        _rejected(RejectionReason.INVALID_CLAIM),
        id="SIGNIN-75-sub-empty",
    ),
    pytest.param(
        _logout_token({"sub": 7}),
        _rejected(RejectionReason.INVALID_CLAIM),
        id="SIGNIN-75-sub-not-a-string",
    ),
    pytest.param(
        _logout_token({"exp": ABSENT}),
        _rejected(RejectionReason.INVALID_CLAIM),
        id="SIGNIN-78-exp-missing",
    ),
    pytest.param(
        _logout_token({"exp": "soon"}),
        _rejected(RejectionReason.INVALID_CLAIM),
        id="SIGNIN-78-exp-malformed",
    ),
    pytest.param(
        _logout_token(
            {"exp": ACCESS_TOKEN_NOW - ACCESS_TOKEN_LEEWAY_SECONDS, "iat": ACCESS_TOKEN_NOW - 100}
        ),
        _rejected(RejectionReason.EXPIRED),
        id="SIGNIN-78-exp-at-the-deadline",
    ),
    pytest.param(
        _logout_token({"exp": ACCESS_TOKEN_NOW - 10}),
        _INVALID_LOGOUT_CLAIM,
        id="SIGNIN-78-exp-equal-to-iat",
    ),
    pytest.param(
        _logout_token({"exp": ACCESS_TOKEN_NOW - 11}),
        _INVALID_LOGOUT_CLAIM,
        id="SIGNIN-78-exp-before-iat",
    ),
    pytest.param(
        _logout_token({"iat": ABSENT}),
        _rejected(RejectionReason.INVALID_CLAIM),
        id="SIGNIN-78-iat-missing",
    ),
    pytest.param(
        _logout_token({"iat": "now"}),
        _rejected(RejectionReason.INVALID_CLAIM),
        id="SIGNIN-78-iat-malformed",
    ),
    pytest.param(
        _logout_token({"iat": float(ACCESS_TOKEN_NOW - 10)}),
        _rejected(RejectionReason.INVALID_CLAIM),
        id="SIGNIN-78-iat-not-an-integer",
    ),
    pytest.param(
        _logout_token({"iat": ACCESS_TOKEN_NOW + ACCESS_TOKEN_LEEWAY_SECONDS + 1}),
        _rejected(RejectionReason.ISSUED_IN_FUTURE),
        id="SIGNIN-78-iat-past-the-leeway",
    ),
    pytest.param(
        _logout_token({"iat": ACCESS_TOKEN_NOW - _MAX_LOGOUT_AGE - 1, "exp": ACCESS_TOKEN_NOW + 1}),
        _INVALID_LOGOUT_CLAIM,
        id="SIGNIN-78-iat-past-the-age-limit",
    ),
    pytest.param(
        _logout_token(header={"typ": ABSENT}),
        _rejected(RejectionReason.INVALID_TOKEN_TYPE),
        id="SIGNIN-73-typ-missing",
    ),
    pytest.param(
        _logout_token(header={"typ": "JWT"}),
        _rejected(RejectionReason.INVALID_TOKEN_TYPE),
        id="SIGNIN-73-typ-jwt",
    ),
    pytest.param(
        _logout_token(header={"typ": ["logout+jwt"]}),
        _rejected(RejectionReason.INVALID_TOKEN_TYPE),
        id="SIGNIN-73-typ-not-a-string",
    ),
    pytest.param(
        "not.a.token", _rejected(RejectionReason.MALFORMED_TOKEN), id="SIGNIN-73-malformed"
    ),
]


@pytest.mark.parametrize(("logout_token", "refusal"), _LOGOUT_REFUSALS)
def test_a_logout_token_that_does_not_hold_is_refused_with_its_reason(
    logout_token: str,
    refusal: OidcRefusal,
) -> None:
    """SIGNIN-73, SIGNIN-74, SIGNIN-75, SIGNIN-76, SIGNIN-77, SIGNIN-78:
    a token that lacks one of them is refused with its reason."""
    assert _a_logout_relying_party().verify_logout_token(logout_token) == refusal


def test_an_id_token_is_not_a_logout_token() -> None:
    login = LoginScenario(FakeTokenEndpoint())
    pending = login.relying_party.begin_login(ui_locales=None).pending

    outcome = login.relying_party.verify_logout_token(login.id_token(pending, {}))

    assert outcome == _rejected(RejectionReason.INVALID_TOKEN_TYPE)
