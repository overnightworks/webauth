"""Builders for tokens, key sets and the issuer endpoints a relying party talks to.

The keys, signed tokens and key-set documents here are what an issuer
publishes; the fakes stand in for the injected clock, key-set fetch and token
POST, so the verifier and the relying party run offline and deterministically.
`tests.support.loopback_arrangement` holds the real counterpart of both
endpoints, a TLS server on loopback for the production HTTPS transport.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field, fields, is_dataclass, replace
from functools import cache
from html.parser import HTMLParser
from typing import Any, NoReturn, Protocol, TypeIs

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from jwt.algorithms import RSAAlgorithm
from pydantic import SecretStr

from tests.support.provider_metadata import a_provider_metadata
from webauth.jwt_verification import KeySetFetch, MonotonicClock
from webauth.oidc import (
    OidcClientConfig,
    OidcRelyingParty,
    TokenEndpointAnswer,
    TokenRequest,
    TokenRequestPost,
)
from webauth.ports import WallClock
from webauth.testing import ABSENT, FakeIssuer


@cache
def rsa_key(name: str) -> rsa.RSAPrivateKey:
    """One generated key per name for the whole session: RSA generation is the
    slow part, and a key is immutable scenario data."""
    del name
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def segment(value: dict[str, Any] | str) -> str:
    """A base64url segment of a JSON object, or of raw JSON text when the
    scenario needs bytes `json.dumps` cannot produce (duplicate members)."""
    text = value if isinstance(value, str) else json.dumps(value)
    return base64.urlsafe_b64encode(text.encode()).rstrip(b"=").decode()


def a_fake_id_token(label: str) -> str:
    """A compact-JWS-shaped string that no issuer signed and no verifier would accept."""
    return f"{segment({'typ': 'JWT'})}.{segment({'sub': label})}.{segment(label)}"


def a_token_of_length(length: int, make: Callable[[str, str], str]) -> str:
    """The token ``make(header_padding, claim_padding)`` builds with exactly ``length``
    characters. Base64url cannot spell some payload lengths, so the header's padding is the
    second knob."""
    for header_padding in ("", "h", "hh"):
        shortest = len(make(header_padding, ""))
        estimate = (length - shortest) * 3 // 4
        for claim_padding in range(estimate - 12, estimate + 1):
            token = make(header_padding, "/" + "p" * claim_padding)
            if len(token) == length:
                return token
    raise AssertionError(f"no token of {length} characters")


def rs256(key: rsa.RSAPrivateKey) -> Callable[[bytes], bytes]:
    return lambda signing_input: key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())


def jws(
    header: dict[str, Any] | str,
    claims: dict[str, Any] | str,
    sign: Callable[[bytes], bytes],
) -> str:
    signing_input = f"{segment(header)}.{segment(claims)}"
    signature = base64.urlsafe_b64encode(sign(signing_input.encode())).rstrip(b"=").decode()
    return f"{signing_input}.{signature}"


ISSUED_REFRESH_TOKEN = "refresh-token-rt-1"  # noqa: S105
ISSUED_ACCESS_TOKEN_CANARY = "access-token-canary-never-stored"  # noqa: S105


def changed(base: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for name, value in changes.items():
        if value is ABSENT:
            result.pop(name, None)
        else:
            result[name] = value
    return result


def public_jwk(key: rsa.RSAPrivateKey, key_id: str, **changes: Any) -> dict[str, Any]:
    jwk = RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    return changed({**jwk, "kid": key_id, "alg": "RS256", "use": "sig"}, changes)


def weak_public_jwk(key_id: str) -> dict[str, Any]:
    """A 1024-bit RSA public key, static so that no weak key is ever generated."""
    return {
        "kty": "RSA",
        "n": (
            "otF29DKe2dz_RcReQ7qYAQuuKBU5DOolwjQ3rIHi6r6tLI0SXGN1SK4ip_n6LyuyIUHI0tm2Zpi_Gq1WjFJ-7"
            "zFUPaf6HlY8znnZKEkycPyM5fnFZWx6FQmvi8JVHUKaKgtcF3UB4VPm5LRbva8cQPVTlzkf0WQ2UrjK1P9Rb2M"
        ),
        "e": "AQAB",
        "kid": key_id,
        "alg": "RS256",
        "use": "sig",
    }


def key_set_document(*jwks: object) -> bytes:
    return json.dumps({"keys": list(jwks)}).encode()


def served_key_set(key_name: str = "current") -> bytes:
    return key_set_document(public_jwk(rsa_key(key_name), f"{key_name}-key"))


BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"


def a_logout_token(
    *,
    issuer: str,
    audience: str,
    subject: str,
    now: int,
    key_id: str = "current-key",
    key_name: str = "current",
    claims: dict[str, Any] | None = None,
    header: dict[str, Any] | None = None,
) -> str:
    """A back-channel Logout Token as Keycloak signs it, issued ten seconds
    before `now`; `claims` and `header` change or, with `ABSENT`, remove members."""
    token_claims = {
        "iss": issuer,
        "aud": audience,
        "sub": subject,
        "iat": now - 10,
        "exp": now + 50,
        "jti": "logout-token-1",
        "sid": "4c2a9f0e-session",
        "events": {BACKCHANNEL_LOGOUT_EVENT: dict[str, str]()},
    }
    token_header = {"alg": "RS256", "kid": key_id, "typ": "logout+jwt"}
    return jws(
        changed(token_header, header or {}),
        changed(token_claims, claims or {}),
        rs256(rsa_key(key_name)),
    )


@dataclass
class FakeClock:
    now: float
    step: float = 0.0

    def __call__(self) -> float:
        reading = self.now
        self.now += self.step
        return reading


@dataclass
class FakeKeySetEndpoint:
    """Answers each fetch with `response`: a document, or the error to raise.
    It stands in for any injected document fetch, the key set's and the provider
    metadata's alike."""

    response: bytes | Exception
    fetched_urls: list[str] = field(default_factory=list[str])
    before_answer: Callable[[], None] = lambda: None

    def __call__(self, url: str) -> bytes:
        self.fetched_urls.append(url)
        self.before_answer()
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


@dataclass
class FakeTokenEndpoint:
    """Answers each token request with `answer`, or raises it when it is an
    error, and keeps every request it received."""

    answer: TokenEndpointAnswer | Exception = field(
        default_factory=lambda: TokenEndpointAnswer(500, b"")
    )
    requests: list[TokenRequest] = field(default_factory=list[TokenRequest])

    def __call__(self, request: TokenRequest) -> TokenEndpointAnswer:
        self.requests.append(request)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


REALM_ISSUER = "https://login.example.org/realms/workshop"
REALM_DISCOVERY = json.loads(a_provider_metadata(REALM_ISSUER))
REALM_JWKS_URL = REALM_DISCOVERY["jwks_uri"]
APP_CLIENT_ID = "notes-app"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105
# Canary whose recognisable text is the point
CLIENT_SECRET = "client-s3cr3t-value"  # noqa: S105
AUTHORIZATION_ENDPOINT = REALM_DISCOVERY["authorization_endpoint"]
TOKEN_ENDPOINT = REALM_DISCOVERY["token_endpoint"]
END_SESSION_ENDPOINT = REALM_DISCOVERY["end_session_endpoint"]
REDIRECT_URI = "https://notes.example.org/auth/callback"
POST_LOGOUT_REDIRECT_URI = "https://notes.example.org/"
OPERATOR_SUBJECT = "operator-account-1"
ACCESS_TOKEN_LEEWAY_SECONDS = 30
ACCESS_TOKEN_NOW = 1_800_000_000
ACCESS_TOKEN_LIFETIME_SECONDS = 300


def an_access_token_claims(
    *,
    issuer: str = REALM_ISSUER,
    client_id: str = APP_CLIENT_ID,
    subject: str = OPERATOR_SUBJECT,
    now: int = ACCESS_TOKEN_NOW,
    claims: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The claims of an access token as Keycloak signs it for hal acting on `client_id`'s behalf:
    living 300 seconds, with `azp` hal and the app's admin group; `claims` change or, with
    `ABSENT`, remove members."""
    token_claims = {
        "iss": issuer,
        "aud": client_id,
        "sub": subject,
        "azp": "hal",
        "iat": now,
        "exp": now + ACCESS_TOKEN_LIFETIME_SECONDS,
        "jti": "access-token-1",
        "groups": ["/apps/x/admin"],
    }
    return changed(token_claims, claims or {})


def an_access_token(
    *,
    key_id: str = "current-key",
    key_name: str = "current",
    header: dict[str, Any] | None = None,
    **claim_arguments: Any,
) -> str:
    """An `at+jwt` access token signed by `rsa_key(key_name)`; `header` changes or, with
    `ABSENT`, removes members of its header. The other arguments are `an_access_token_claims`'s."""
    token_header = {"alg": "RS256", "kid": key_id, "typ": "at+jwt"}
    return jws(
        changed(token_header, header or {}),
        an_access_token_claims(**claim_arguments),
        rs256(rsa_key(key_name)),
    )


def a_realm_client_config(**changes: Any) -> OidcClientConfig:
    """The configuration of `APP_CLIENT_ID` at `REALM_ISSUER`; `changes` replace its fields."""
    realm_client = OidcClientConfig(
        issuer=REALM_ISSUER,
        authorization_endpoint=AUTHORIZATION_ENDPOINT,
        token_endpoint=TOKEN_ENDPOINT,
        jwks_url=REALM_JWKS_URL,
        end_session_endpoint=END_SESSION_ENDPOINT,
        client_id=APP_CLIENT_ID,
        client_secret=SecretStr(CLIENT_SECRET),
        redirect_uri=REDIRECT_URI,
        post_logout_redirect_uri=POST_LOGOUT_REDIRECT_URI,
        scopes=("openid", "profile"),
        leeway_seconds=ACCESS_TOKEN_LEEWAY_SECONDS,
    )
    return replace(realm_client, **changes)


ISSUED_SUBJECT = "7335d417-61da-459d-899c-0a01c76a2f94"
ID_TOKEN_LIFETIME_SECONDS = 300


def an_id_token_claims(
    now: int,
    *,
    issuer: str = REALM_ISSUER,
    audience: str = APP_CLIENT_ID,
    subject: str = ISSUED_SUBJECT,
    **members: Any,
) -> dict[str, Any]:
    """The claims an issuer signs into a token at `now`: living 300 seconds, issued
    10 seconds ago; `members` (nonce, sid, groups, ...) are what the caller's scenario adds."""
    return {
        "iss": issuer,
        "aud": audience,
        "sub": subject,
        "exp": now + ID_TOKEN_LIFETIME_SECONDS,
        "iat": now - 10,
        **members,
    }


def a_key_set_endpoint(key_name: str = "current") -> FakeKeySetEndpoint:
    """An endpoint publishing the public half of `rsa_key(key_name)` as `<key_name>-key`."""
    return FakeKeySetEndpoint(served_key_set(key_name))


def post_no_token_request(request: TokenRequest) -> NoReturn:
    """The token endpoint of an app or relying party whose scenario makes no token request."""
    raise AssertionError(f"a token request was posted to {request.url}")


def a_relying_party(
    *,
    config: OidcClientConfig | None = None,
    post_token_request: TokenRequestPost | None = None,
    fetch_key_set: KeySetFetch | None = None,
    wall_clock: WallClock | None = None,
    monotonic_clock: MonotonicClock | None = None,
) -> OidcRelyingParty:
    """The relying party of `config` (default: `APP_CLIENT_ID` at `REALM_ISSUER`),
    publishing the "current" key by default, that makes no token request unless the
    caller passes a poster."""
    return OidcRelyingParty(
        config or a_realm_client_config(client_secret=SecretStr(secrets.token_urlsafe(16))),
        post_token_request=post_token_request or post_no_token_request,
        fetch_key_set=fetch_key_set or a_key_set_endpoint(),
        wall_clock=wall_clock or FakeClock(float(ACCESS_TOKEN_NOW)),
        monotonic_clock=monotonic_clock or FakeClock(5_000.0),
    )


def token_endpoint_answer(status: int, document: dict[str, Any] | bytes) -> TokenEndpointAnswer:
    body = document if isinstance(document, bytes) else json.dumps(document).encode()
    return TokenEndpointAnswer(status, body)


GRANT_DEADLINE_SECONDS = 10.0


class GrantHeldUntilReleased:
    """A ``FakeIssuer.before_exchange`` that stops the grant on a worker thread until the test
    releases it, so a test acts while the grant is in flight and sleeps nowhere."""

    def __init__(self, deadline_seconds: float) -> None:
        self._deadline_seconds = deadline_seconds
        self._reached = threading.Event()
        self._released = threading.Event()

    def __call__(self, _request: TokenRequest) -> None:
        self._reached.set()
        if not self._released.wait(self._deadline_seconds):
            raise TimeoutError("the held grant was never released")

    def wait_until_reached(self) -> None:
        """Blocks the calling thread until a grant is held; call it off the event loop."""
        if not self._reached.wait(self._deadline_seconds):
            raise TimeoutError("no grant reached the issuer")

    def release(self) -> None:
        self._released.set()


def a_fake_issuer(
    *,
    subject: str = ISSUED_SUBJECT,
    issuer: str = REALM_ISSUER,
    client_id: str = APP_CLIENT_ID,
    clock: Callable[[], float] = time.time,
) -> FakeIssuer:
    """A `FakeIssuer` of webauth's scenario: the code exchange answers the canary access token
    and the refresh token `ISSUED_REFRESH_TOKEN`, which already belongs to `subject`, so an
    arrangement that seeds a session without a sign-in can refresh it."""
    fake = FakeIssuer(issuer=issuer, client_id=client_id, clock=clock)
    fake.code_answer_members = {
        "refresh_token": ISSUED_REFRESH_TOKEN,
        "access_token": ISSUED_ACCESS_TOKEN_CANARY,
    }
    fake.refresh_tokens[ISSUED_REFRESH_TOKEN] = subject
    return fake


def s256_code_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def is_mapping(value: object) -> TypeIs[Mapping[object, object]]:
    """Whether ``value`` is a mapping; nothing is said of its members."""
    return isinstance(value, Mapping)


def _is_collection(
    value: object,
) -> TypeIs[list[object] | tuple[object, ...] | set[object] | frozenset[object]]:
    return isinstance(value, list | tuple | set | frozenset)


def leaf_texts(
    subject: object,
    path: tuple[str, ...] = (),
) -> Iterator[tuple[tuple[str, ...], str]]:
    """Every leaf a value holds as text with its field path, a secret unwrapped."""
    if isinstance(subject, SecretStr):
        yield path, subject.get_secret_value()
    elif is_dataclass(subject) and not isinstance(subject, type):
        for member in fields(subject):
            yield from leaf_texts(getattr(subject, member.name), (*path, member.name))
    elif is_mapping(subject):
        for key, member in subject.items():
            yield from leaf_texts(key, path)
            yield from leaf_texts(member, (*path, str(key)))
    elif _is_collection(subject):
        for index, member in enumerate(subject):
            yield from leaf_texts(member, (*path, str(index)))
    else:
        yield path, str(subject)


class HoldsRefreshToken(Protocol):
    @property
    def refresh_token(self) -> SecretStr | None: ...


def assert_holds_only_the_refresh_token(subject: HoldsRefreshToken) -> None:
    """The issued refresh token is in the `refresh_token` field alone, the access token nowhere."""
    leaves = list(leaf_texts(subject))
    assert not [path for path, text in leaves if ISSUED_ACCESS_TOKEN_CANARY in text]
    assert [path for path, text in leaves if ISSUED_REFRESH_TOKEN in text] == [("refresh_token",)]
    assert subject.refresh_token is not None
    assert subject.refresh_token.get_secret_value() == ISSUED_REFRESH_TOKEN


class LogoutPage(HTMLParser):
    """The logout answer as a browser parses it."""

    def __init__(self, markup: str) -> None:
        super().__init__()
        self.elements: list[tuple[str, dict[str, str | None]]] = []
        self.texts: dict[str, str] = {}
        self.feed(markup)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append((tag, dict(attrs)))

    def handle_data(self, data: str) -> None:
        tag = self.elements[-1][0]
        self.texts[tag] = self.texts.get(tag, "") + data

    def attributes_of(self, tag: str) -> list[dict[str, str | None]]:
        return [attributes for name, attributes in self.elements if name == tag]

    @property
    def hidden_fields(self) -> dict[str | None, str | None]:
        return {field["name"]: field["value"] for field in self.attributes_of("input")}

    @property
    def script_source(self) -> str:
        """The CSP source that admits exactly the page's one inline script."""
        digest = hashlib.sha256(self.texts["script"].encode()).digest()
        return f"'sha256-{base64.b64encode(digest).decode()}'"
