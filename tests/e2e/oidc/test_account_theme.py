"""A person's light or dark choice, written through the step and `webauth.keycloak` against the
platform's Keycloak and realm.

The run starts only where `--platform` names the platform checkout at the commit
`platform_sha.txt` pins; every other run skips this module. CI's `keycloak` job runs it.

Each test signs a person in without a browser, by a direct access grant at a client whose scopes
are the ones the realm lists for an app. The adapter reaches Keycloak through the TLS front of
`shim.py` under `localhost`, never under the public name, which would reach a live Keycloak.
"""

from __future__ import annotations

import base64
import contextlib
import json
import secrets
import time
import urllib.parse
from collections.abc import Callable, Generator
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from pydantic import SecretStr

from tests.support.account_arrangement import FakeUser
from tests.support.oidc_arrangement import a_realm_client_config
from tests.support.session_store_arrangement import FakeSessionRecord, SessionRecordsInMemory
from tests.support.web_auth_config_arrangement import SESSION_IDLE_SECONDS
from tests.support.webauth_arrangement import a_web_auth_config_that_counts
from webauth.https_client import fetch_key_set_over_https
from webauth.keycloak import KeycloakAccountThemeWriter
from webauth.oidc import OidcClientConfig, OidcRelyingParty
from webauth.oidc_login import AccessTokenRefusal, fresh_access_token
from webauth.oidc_login._steps import AccountThemeOutcome, set_account_theme
from webauth.oidc_transport import post_token_request_over_https
from webauth.ports import AccountTheme, AccountThemeWriteOutcome

if TYPE_CHECKING:
    from stack import Admin

CLIENT_ID = "k-account-theme"
# The app client whose scopes and settings the test's client takes over.
APP_CLIENT_OF_THE_REALM = "skat"
SESSION_ID = "session-of-the-account-theme-proof"
CHOICES = [None, AccountTheme.LIGHT, AccountTheme.DARK]
CHOICE_IDS = ["none", "light", "dark"]
OTHER_ATTRIBUTES = {
    "locale": ["de"],
    "agent_owner": ["an-owner-only-an-administrator-reads"],
    "share_with_agents": ["yes"],
}


@dataclass(frozen=True)
class HeldRealm:
    fresh_admin: Callable[[], Admin]
    realm: str
    issuer: str
    client_secret: str


@pytest.fixture(scope="module")
def held_realm(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> Generator[HeldRealm]:
    """The platform's Keycloak with its realm, behind a TLS front on `localhost` this process
    trusts, and one client of it that signs a person in without a browser."""
    platform = request.config.getoption("--platform", default=None)
    if not platform:
        pytest.skip("--platform names no platform checkout, so no Keycloak is held")
    request.getfixturevalue("proof_modules")
    from certificates import issue_throwaway_tls
    from realm import IDP_HOST, REALM
    from shim import TlsShim
    from stack import HeldStack, require_pinned_clean_platform

    checkout = Path(platform).resolve()
    require_pinned_clean_platform(checkout)
    scratch = tmp_path_factory.mktemp("hold")
    tls = issue_throwaway_tls(tmp_path_factory.mktemp("tls"), "shim", ["localhost"])
    with HeldStack(checkout, scratch) as stack, pytest.MonkeyPatch.context() as patch:
        edge_port = urllib.parse.urlsplit(stack.edge_url).port
        assert edge_port is not None
        with TlsShim(tls, edge_port, IDP_HOST) as shim:
            patch.setenv("SSL_CERT_FILE", str(tls.ca_certificate))
            client_secret = secrets.token_urlsafe(24)
            _create_the_client(stack.admin(), REALM, client_secret)
            yield HeldRealm(
                stack.admin, REALM, f"https://localhost:{shim.port}/realms/{REALM}", client_secret
            )


def _create_the_client(admin: Admin, realm: str, client_secret: str) -> None:
    [app] = admin.get(f"/{realm}/clients?clientId={APP_CLIENT_OF_THE_REALM}")
    taken_over = {
        name: app[name]
        for name in ("defaultClientScopes", "optionalClientScopes", "fullScopeAllowed")
    }
    admin.create(
        f"/{realm}/clients",
        taken_over
        | {
            "clientId": CLIENT_ID,
            "enabled": True,
            "publicClient": False,
            "clientAuthenticatorType": "client-secret",
            "secret": client_secret,
            "standardFlowEnabled": False,
            "directAccessGrantsEnabled": True,
            "attributes": {
                name: app["attributes"][name]
                for name in ("standard.token.exchange.enabled", "use.refresh.tokens")
            },
        },
    )


@dataclass
class Person:
    """A person of the held realm with names, e-mail, language and the attributes only an
    administrator reads."""

    held: HeldRealm
    path: str
    username: str
    password: str

    def representation(self) -> dict[str, Any]:
        """The account as an administrator reads it."""
        return self.held.fresh_admin().get(self.path)

    def attributes(self) -> dict[str, list[str]]:
        return self.representation().get("attributes", {})

    def holds(self, choice: AccountTheme | None) -> None:
        theme = {} if choice is None else {"theme": [choice.value]}
        self.held.fresh_admin().put(
            self.path, self.representation() | {"attributes": OTHER_ATTRIBUTES | theme}
        )


@pytest.fixture
def person(held_realm: HeldRealm) -> Person:
    from realm import create_user

    username = f"k-{secrets.token_hex(6)}"
    password = secrets.token_urlsafe(24)
    admin = held_realm.fresh_admin()
    user_id = create_user(admin, username, password, ())
    created = Person(held_realm, f"/{held_realm.realm}/users/{user_id}", username, password)
    created.holds(None)
    return created


def _sign_in(person: Person) -> str:
    """The refresh token of a direct access grant, which asks for no scope but `openid`."""
    import httpx2

    held = person.held
    answer = httpx2.post(
        f"{held.issuer}/protocol/openid-connect/token",
        auth=(CLIENT_ID, held.client_secret),
        data={
            "grant_type": "password",
            "username": person.username,
            "password": person.password,
            "scope": "openid",
        },
    )
    answer.raise_for_status()
    return str(answer.json()["refresh_token"])


class RecordingWriter:
    """The adapter, keeping the access token each write was handed."""

    def __init__(self, writer: KeycloakAccountThemeWriter) -> None:
        self._writer = writer
        self.tokens: list[str] = []

    @property
    def scope(self) -> str:
        return self._writer.scope

    def write(
        self, access_token: SecretStr, *, account_theme: AccountTheme | None
    ) -> AccountThemeWriteOutcome:
        self.tokens.append(access_token.get_secret_value())
        return self._writer.write(access_token, account_theme=account_theme)


@dataclass
class SignedIn:
    """One session of a person, over an in-memory store, and the app's relying party."""

    person: Person
    sessions: SessionRecordsInMemory
    relying_party: OidcRelyingParty
    writer: RecordingWriter

    def set_theme(self, choice: AccountTheme | None) -> AccountThemeOutcome:
        return set_account_theme(
            self.relying_party,
            self.writer,
            SESSION_ID,
            account_theme=choice,
            session_transaction=self.sessions.in_transaction,
            config=a_web_auth_config_that_counts(wall_clock=time.time),
        )

    def ordinary_access_token(self) -> SecretStr:
        token = fresh_access_token(
            self.relying_party,
            SESSION_ID,
            session_transaction=lambda: nullcontext(self.sessions),
            config=a_web_auth_config_that_counts(wall_clock=time.time),
        )
        assert not isinstance(token, AccessTokenRefusal)
        return token


@pytest.fixture
def signed_in(person: Person) -> SignedIn:
    held = person.held
    config = _client_config(held)
    now = datetime.fromtimestamp(time.time(), UTC)
    record = FakeSessionRecord(
        id=SESSION_ID,
        user=FakeUser(),
        created_at=now,
        expires_at=now + timedelta(seconds=SESSION_IDLE_SECONDS),
        refresh_token=SecretStr(_sign_in(person)),
    )
    relying_party = OidcRelyingParty(
        config,
        post_token_request=post_token_request_over_https,
        fetch_key_set=fetch_key_set_over_https,
        wall_clock=time.time,
        monotonic_clock=time.monotonic,
    )
    return SignedIn(
        person,
        SessionRecordsInMemory(record),
        relying_party,
        RecordingWriter(KeycloakAccountThemeWriter(config)),
    )


def _client_config(held: HeldRealm) -> OidcClientConfig:
    endpoints = f"{held.issuer}/protocol/openid-connect"
    return a_realm_client_config(
        issuer=held.issuer,
        authorization_endpoint=f"{endpoints}/auth",
        token_endpoint=f"{endpoints}/token",
        jwks_url=f"{endpoints}/certs",
        end_session_endpoint=f"{endpoints}/logout",
        client_id=CLIENT_ID,
        client_secret=SecretStr(held.client_secret),
        scopes=("openid",),
    )


def _scopes_of(access_token: str) -> set[str]:
    payload = access_token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    return set(claims["scope"].split())


@pytest.mark.parametrize("choice", CHOICES, ids=["remove", "set light", "set dark"])
@pytest.mark.parametrize("held_before", CHOICES, ids=CHOICE_IDS)
def test_the_account_and_the_row_hold_the_choice(
    signed_in: SignedIn, held_before: AccountTheme | None, choice: AccountTheme | None
) -> None:
    """THEME-12, THEME-13: set, change and remove, read back by an administrator."""
    signed_in.person.holds(held_before)
    signed_in.sessions.stored_record.account_theme = held_before

    outcome = signed_in.set_theme(choice)

    assert outcome is AccountThemeOutcome.STORED
    expected = None if choice is None else [choice.value]
    assert signed_in.person.attributes().get("theme") == expected
    assert signed_in.sessions.stored_record.account_theme == choice


def test_every_other_field_of_the_account_reads_back_equal(signed_in: SignedIn) -> None:
    """THEME-13: the names, the e-mail, the language and the administrator's attributes stay."""
    before = signed_in.person.representation()
    assert before["attributes"].keys() >= OTHER_ATTRIBUTES.keys()

    signed_in.set_theme(AccountTheme.DARK)
    with_theme = signed_in.person.representation()
    signed_in.set_theme(None)

    assert with_theme == before | {"attributes": before["attributes"] | {"theme": ["dark"]}}
    assert signed_in.person.representation() == before


def test_the_write_gets_an_exchanged_token_that_alone_may_change_the_account(
    signed_in: SignedIn,
) -> None:
    """THEME-10, THEME-14: the writer's token is the exchanged one, the session's own is
    refused, and the row holds neither."""
    ordinary = signed_in.ordinary_access_token()
    writer = KeycloakAccountThemeWriter(_client_config(signed_in.person.held))

    refused = writer.write(ordinary, account_theme=AccountTheme.DARK)
    stored = signed_in.set_theme(AccountTheme.DARK)

    assert refused is AccountThemeWriteOutcome.ISSUER_REFUSED
    assert stored is AccountThemeOutcome.STORED
    [exchanged] = signed_in.writer.tokens
    assert writer.scope in _scopes_of(exchanged)
    assert writer.scope not in _scopes_of(ordinary.get_secret_value())
    record = signed_in.sessions.stored_record
    assert record.refresh_token is not None
    assert record.refresh_token.get_secret_value() != exchanged
    assert record.id_token is None


@contextlib.contextmanager
def _a_profile_without_theme(held: HeldRealm) -> Generator[None]:
    """The held realm's user profile offers no `theme` for as long as the block runs."""
    path = f"/{held.realm}/users/profile"
    profile = held.fresh_admin().get(path)
    others = [attribute for attribute in profile["attributes"] if attribute["name"] != "theme"]
    try:
        held.fresh_admin().put(path, profile | {"attributes": others})
        yield
    finally:
        held.fresh_admin().put(path, profile)


@pytest.mark.parametrize("choice", [AccountTheme.DARK, None], ids=["set", "remove"])
def test_a_realm_that_does_not_offer_theme_is_refused_and_nothing_is_written(
    signed_in: SignedIn, choice: AccountTheme | None
) -> None:
    """THEME-12: where the realm does not offer `theme`, the write is refused."""
    signed_in.person.holds(AccountTheme.LIGHT)
    signed_in.sessions.stored_record.account_theme = AccountTheme.LIGHT
    before = signed_in.person.representation()

    with _a_profile_without_theme(signed_in.person.held):
        outcome = signed_in.set_theme(choice)

    assert outcome is AccountThemeOutcome.ISSUER_REFUSED
    assert signed_in.sessions.stored_record.account_theme is AccountTheme.LIGHT
    assert signed_in.person.representation() == before
