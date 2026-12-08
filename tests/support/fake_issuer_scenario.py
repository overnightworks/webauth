"""A fake issuer, the clock it signs on and a relying party that calls only the fake."""

from __future__ import annotations

import json
import urllib.parse
from typing import Any

import jwt
from pydantic import SecretStr

from tests.support.exchange_arrangement import ACCESS_TOKEN_TYPE
from tests.support.oidc_arrangement import (
    ACCESS_TOKEN_NOW,
    APP_CLIENT_ID,
    REALM_ISSUER,
    TOKEN_ENDPOINT,
    FakeClock,
    a_relying_party,
    an_access_token_claims,
)
from webauth.cookies import PendingLogin
from webauth.oidc import OidcIdentity, OidcRelyingParty, TokenEndpointAnswer, TokenRequest
from webauth.testing import FakeIssuer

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


def assert_refused(answer: TokenEndpointAnswer, status: int, error: str) -> None:
    """The answer refuses with ``status`` and ``error`` and says why in an ``error_description``."""
    members = members_of(answer)
    assert (answer.status, members["error"]) == (status, error)
    assert members["error_description"]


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

    def signed_in_refresh_token(self) -> str:
        """The refresh token the issuer issued to a person who signed in."""
        refresh_token = self.signed_in().refresh_token
        assert refresh_token is not None
        return refresh_token.get_secret_value()

    def code_request(self, claims: dict[str, object] | None = None) -> TokenRequest:
        """The code exchange of a login that signed in at the issuer and not yet exchanged."""
        pending, url = self.start_login()
        query = self.issuer.authorize(url, subject=SUBJECT, claims=claims)
        [code] = urllib.parse.parse_qs(query)["code"]
        return a_request(
            grant_type="authorization_code", code=code, code_verifier=pending.code_verifier
        )

    def signed_in_access_token(self) -> str:
        """The access token the issuer answered to a person who signed in."""
        return members_of(self.issuer.post_token_request(self.code_request()))["access_token"]

    def resource_token(
        self, claim_changes: dict[str, Any] | None = None, *, signer: FakeIssuer | None = None
    ) -> str:
        """A JWT access token a host signs through `signer` (default the fake) at the fake's
        clock, as a resource's bearer gate takes it; `claim_changes` replace its claims."""
        claims = an_access_token_claims(claims=claim_changes)
        return (signer or self.issuer).sign(claims, header={"typ": "at+jwt"})

    def exchange(self, subject_token: str) -> TokenEndpointAnswer:
        """The token exchange of `subject_token` for an access token, as webauth posts it."""
        return self.issuer.post_token_request(
            a_request(
                grant_type="urn:ietf:params:oauth:grant-type:token-exchange",
                subject_token=subject_token,
                subject_token_type=ACCESS_TOKEN_TYPE,
                requested_token_type=ACCESS_TOKEN_TYPE,
            )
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
