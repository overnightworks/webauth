"""The fake issuer's discovery document and the answers a browser test plays for the issuer."""

from __future__ import annotations

import json
import urllib.parse

import pytest
from pydantic import SecretStr
from webauth_testing import FakeIssuer

from tests.support.fake_issuer_scenario import SUBJECT, Scenario
from tests.support.oidc_arrangement import (
    ACCESS_TOKEN_LEEWAY_SECONDS,
    APP_CLIENT_ID,
    POST_LOGOUT_REDIRECT_URI,
    REALM_ISSUER,
    REDIRECT_URI,
    LogoutPage,
    a_relying_party,
)
from tests.support.oidc_login_host import (
    SAME_ORIGIN_FORM,
    after_signing_in,
    an_oidc_host,
    post_logout,
)
from webauth.issuer_exchange import ExchangeFailure, ProviderMetadataFetchError
from webauth.oidc import (
    IdpErrorCode,
    OidcClientConfig,
    OidcIdentity,
    OidcRefusal,
    OidcRefusalReason,
    discover_oidc_client_config,
)

pytestmark = pytest.mark.integration


def _discovered(issuer: FakeIssuer) -> OidcClientConfig:
    return discover_oidc_client_config(
        REALM_ISSUER,
        fetch_provider_metadata=issuer.fetch_provider_metadata,
        client_id=APP_CLIENT_ID,
        client_secret=SecretStr("a-secret"),
        redirect_uri=REDIRECT_URI,
        post_logout_redirect_uri=POST_LOGOUT_REDIRECT_URI,
        leeway_seconds=ACCESS_TOKEN_LEEWAY_SECONDS,
    )


def test_the_discovery_document_makes_a_client_configuration_a_sign_in_completes_with(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-08: the endpoints under the issuer's `protocol/openid-connect/`, `S256` and
    the `iss` parameter, read by `discover_oidc_client_config`."""
    config = _discovered(scenario.issuer)
    relying_party = a_relying_party(
        config=config,
        post_token_request=scenario.issuer.post_token_request,
        fetch_key_set=scenario.issuer.fetch_key_set,
        wall_clock=scenario.clock,
    )

    started = relying_party.begin_login(ui_locales=None)
    query = scenario.issuer.authorize(started.url, subject=SUBJECT)
    outcome = relying_party.complete_login(started.pending, query)

    document = json.loads(scenario.issuer.fetch_provider_metadata(REALM_ISSUER))
    endpoints_root = f"{REALM_ISSUER}/protocol/openid-connect/"
    assert started.url.startswith(endpoints_root)
    assert config.token_endpoint.startswith(endpoints_root)
    assert config.jwks_url.startswith(endpoints_root)
    assert config.end_session_endpoint.startswith(endpoints_root)
    assert "S256" in document["code_challenge_methods_supported"]
    assert config.authorization_response_iss_parameter_supported
    assert isinstance(outcome, OidcIdentity)


def test_the_discovery_document_is_unreachable_while_the_issuer_holds_it_down(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-08: `provider_metadata_down` raises `ProviderMetadataFetchError`."""
    scenario.issuer.provider_metadata_down = True

    with pytest.raises(ProviderMetadataFetchError) as raised:
        _discovered(scenario.issuer)

    assert raised.value.failure is ExchangeFailure.UNREACHABLE


def test_a_refused_authorization_answers_access_denied_with_the_logins_state_and_issuer(
    scenario: Scenario,
) -> None:
    """FAKEISSUER-09: `error` `access_denied`, `state` and `iss`; the relying party refuses it."""
    pending, url = scenario.start_login()

    query = scenario.issuer.refuse_authorization(url)
    outcome = scenario.relying_party.complete_login(pending, query)

    assert urllib.parse.parse_qs(query) == {
        "error": ["access_denied"],
        "state": [pending.state],
        "iss": [REALM_ISSUER],
    }
    assert outcome == OidcRefusal(
        OidcRefusalReason.AUTHORIZATION_DENIED, idp_error=IdpErrorCode.ACCESS_DENIED
    )


def test_end_session_ends_the_session_and_answers_the_posted_redirect() -> None:
    """FAKEISSUER-11: the logout page's form ends the session as `end_sso_session()` does and
    answers the form's `post_logout_redirect_uri`."""
    host = after_signing_in(an_oidc_host())
    assert host.issuer.refresh_tokens
    form = LogoutPage(post_logout(host, SAME_ORIGIN_FORM).text).hidden_fields

    redirect = host.issuer.end_session({name: value or "" for name, value in form.items() if name})

    assert redirect == form["post_logout_redirect_uri"]
    assert host.issuer.refresh_tokens == {}
