"""The fake issuer: an OpenID Connect issuer's key set and token endpoint, in process."""

from __future__ import annotations

import base64
import hashlib
import itertools
import json
import re
import secrets
import threading
import time
import urllib.parse
from collections import defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from jwt.algorithms import RSAAlgorithm

from webauth.issuer_exchange import ExchangeFailure, KeySetFetchError, ProviderMetadataFetchError
from webauth.oidc import TokenEndpointAnswer, TokenEndpointError, TokenRequest

__all__ = ["ABSENT", "FakeIssuer"]

ABSENT: Final = object()
"""As a member's value it removes that member."""

_KEY_ID = "webauth-testing-key"
_OPENID_CONNECT_PATH = "/protocol/openid-connect"
_ID_TOKEN_LIFETIME_SECONDS = 300
_ACCESS_TOKEN_LIFETIME_SECONDS = 300
_LOGOUT_TOKEN_LIFETIME_SECONDS = 60
# The error_description of each refusal, as Keycloak 26.8.2 answers it.
# AuthorizationCodeGrantType.process: an unknown or used code.
_CODE_NOT_VALID = "Code not valid"
# PkceUtils.verifyCodeVerifier: a well-formed verifier that does not prove the code challenge.
_PKCE_VERIFIER_MISMATCH = "PKCE verification failed: Code mismatch"
# PkceUtils.verifyCodeVerifier: a verifier that is no 43 to 128 character unreserved string.
_PKCE_VERIFIER_MALFORMED = "PKCE verification failed: Invalid code verifier"
# PkceUtils.checkParamsForPkceEnforcedClient: no verifier for a code with a challenge.
_PKCE_VERIFIER_MISSING = "PKCE code verifier not specified"
_PKCE_VERIFIER_FORMAT = re.compile(r"[A-Za-z0-9._~-]{43,128}")
# TokenManager.validateTokenReuse: the replay of a refresh token already used once, with the
# use count past the realm's reuse limit of 0.
_REUSED_REFRESH_DESCRIPTION = "Maximum allowed refresh token reuse exceeded"
# TokenManager.verifyRefreshToken: a refresh token that is no token Keycloak issued.
_UNKNOWN_REFRESH_DESCRIPTION = "Invalid refresh token"
# ClientCredentialsGrantType.process: a client without service accounts answers 401, not 400.
_NO_SERVICE_ACCOUNT_DESCRIPTION = "Client not enabled to retrieve service account"
# AuthenticationProcessor.handleClientAuthException (unknown client, `invalid_client`) and
# ClientIdAndSecretAuthenticator.reportFailedAuth (wrong secret, `unauthorized_client`).
_CLIENT_AUTHENTICATION_DESCRIPTION = "Invalid client or Invalid client credentials"
# ClientIdAndSecretAuthenticator.authenticateClient: an Authorization header that is no HTTP
# Basic credential, with no client_id in the form, is a challenge without a body.
_NOT_BASIC_CHALLENGE = TokenEndpointAnswer(401, b"")
# TokenEndpoint.newUnsupportedGrantTypeException.
_UNSUPPORTED_GRANT_TYPE = "Unsupported grant_type"
# StandardTokenExchangeProvider.supports, reported by TokenExchangeGrantType.process as a 400.
_EXCHANGE_NOT_ENABLED_DESCRIPTION = (
    "Standard token exchange is not enabled for the requested client"
)
# StandardTokenExchangeProvider.processSubjectToken: a subject token that does not verify.
_SUBJECT_TOKEN_INVALID_DESCRIPTION = "Invalid token"  # noqa: S105 - error description
# RFC 8693 section 3: the access-token type, the token type of a subject and of an answer.
_ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105 - token type
# An identifier fixed by OpenID Connect Back-Channel Logout 1.0 section 2.4, never fetched.
_BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"  # NOSONAR(S5332)


@dataclass(frozen=True)
class _IssuedCode:
    subject: str
    nonce: str
    code_challenge: str


def _changed(base: Mapping[str, object], changes: Mapping[str, object]) -> dict[str, object]:
    merged = {**base, **changes}
    return {name: value for name, value in merged.items() if value is not ABSENT}


def _segment(value: Mapping[str, object]) -> str:
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()


def _s256_code_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _answer(status: int, members: Mapping[str, object]) -> TokenEndpointAnswer:
    return TokenEndpointAnswer(status, json.dumps(members).encode())


def _refusal(error: str, error_description: str, *, status: int = 400) -> TokenEndpointAnswer:
    return _answer(status, {"error": error, "error_description": error_description})


def _client_authentication_refusal(error: str) -> TokenEndpointAnswer:
    return _refusal(error, _CLIENT_AUTHENTICATION_DESCRIPTION, status=401)


class FakeIssuer:
    """An issuer's discovery document, key set, token endpoint, refused authorization and
    end-session answer, with the person who signs in at it.

    The issuer has an RS256 key of its own, generated at construction, and signs every
    token with it. Its answers read the injected `clock`, so a host passes the clock its
    relying party runs on.
    """

    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        client_secret: str | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._issuer = issuer
        self._client_id = client_id
        self._client_secret = client_secret
        self._clock = clock
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._key_set = json.dumps({"keys": [self._public_jwk()]}).encode()
        self._codes: dict[str, _IssuedCode] = {}
        self._codes_lock = threading.Lock()
        self._serial = itertools.count(1)
        self.requests: list[TokenRequest] = []
        self.key_set_fetches: list[str] = []
        self.provider_metadata_fetches: list[str] = []
        self.issued_id_tokens: list[str] = []
        self.issued_access_tokens: list[str] = []
        self.refresh_tokens: dict[str, str] = {}
        self._spent_refresh_tokens: set[str] = set()
        self.subject_claims: dict[str, dict[str, object]] = defaultdict(dict)
        self.code_answer_members: dict[str, object] = {}
        self.refresh_answer_members: dict[str, object] = {}
        self.workload_answer_members: dict[str, object] = {}
        self.exchange_answer_members: dict[str, object] = {}
        self.service_accounts_enabled = True
        self.standard_token_exchange_enabled = True
        self.token_endpoint_down = False
        self.key_set_down = False
        self.provider_metadata_down = False
        self.revoke_refresh_tokens = False
        self.before_exchange: Callable[[TokenRequest], object] = lambda _request: None

    def _public_jwk(self) -> dict[str, object]:
        jwk = RSAAlgorithm.to_jwk(self._key.public_key(), as_dict=True)
        return {**jwk, "kid": _KEY_ID, "alg": "RS256", "use": "sig"}

    def _opaque_token(self, kind: str) -> str:
        return f"{kind}-{next(self._serial)}"

    def fetch_key_set(self, url: str) -> bytes:
        self.key_set_fetches.append(url)
        if self.key_set_down:
            raise KeySetFetchError(ExchangeFailure.UNREACHABLE.value, ExchangeFailure.UNREACHABLE)
        return self._key_set

    def fetch_provider_metadata(self, url: str) -> bytes:
        self.provider_metadata_fetches.append(url)
        if self.provider_metadata_down:
            raise ProviderMetadataFetchError(
                ExchangeFailure.UNREACHABLE.value, ExchangeFailure.UNREACHABLE
            )
        endpoints = f"{self._issuer}{_OPENID_CONNECT_PATH}"
        return json.dumps(
            {
                "issuer": self._issuer,
                "authorization_endpoint": f"{endpoints}/auth",
                "token_endpoint": f"{endpoints}/token",
                "jwks_uri": f"{endpoints}/certs",
                "end_session_endpoint": f"{endpoints}/logout",
                "code_challenge_methods_supported": ["plain", "S256"],
                "authorization_response_iss_parameter_supported": True,
            }
        ).encode()

    def sign(
        self, claims: Mapping[str, object], *, header: Mapping[str, object] | None = None
    ) -> str:
        token_header = _changed({"alg": "RS256", "kid": _KEY_ID, "typ": "JWT"}, header or {})
        signing_input = f"{_segment(token_header)}.{_segment(claims)}"
        signature = self._key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{signing_input}.{base64.urlsafe_b64encode(signature).rstrip(b'=').decode()}"

    def authorize(
        self,
        authorization_url: str,
        *,
        subject: str,
        claims: Mapping[str, object] | None = None,
    ) -> str:
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(authorization_url).query)
        if claims is not None:
            self.subject_claims[subject] = dict(claims)
        code = secrets.token_urlsafe(32)
        with self._codes_lock:
            self._codes[code] = _IssuedCode(subject, query["nonce"][0], query["code_challenge"][0])
        return urllib.parse.urlencode(
            {"state": query["state"][0], "code": code, "iss": self._issuer}
        )

    def refuse_authorization(self, authorization_url: str) -> str:
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(authorization_url).query)
        return urllib.parse.urlencode(
            {"error": "access_denied", "state": query["state"][0], "iss": self._issuer}
        )

    def end_session(self, form: Mapping[str, str]) -> str:
        self.end_sso_session()
        return form["post_logout_redirect_uri"]

    def end_sso_session(self) -> None:
        self.refresh_tokens.clear()
        self._spent_refresh_tokens.clear()

    def logout_token(self, subject: str, *, claims: Mapping[str, object] | None = None) -> str:
        issued_at = int(self._clock())
        protocol_claims: dict[str, object] = {
            "iss": self._issuer,
            "aud": self._client_id,
            "sub": subject,
            "iat": issued_at,
            "exp": issued_at + _LOGOUT_TOKEN_LIFETIME_SECONDS,
            "jti": secrets.token_urlsafe(12),
            "events": {_BACKCHANNEL_LOGOUT_EVENT: {}},
        }
        return self.sign(_changed(protocol_claims, claims or {}), header={"typ": "logout+jwt"})

    def post_token_request(self, request: TokenRequest) -> TokenEndpointAnswer:
        self.requests.append(request)
        if self.token_endpoint_down:
            raise TokenEndpointError(ExchangeFailure.UNREACHABLE.value, ExchangeFailure.UNREACHABLE)
        if (refusal := self._client_refusal(request)) is not None:
            return refusal
        self.before_exchange(request)
        match request.form["grant_type"]:
            case "authorization_code":
                return self._exchanged_code(request)
            case "refresh_token":
                return self._refreshed(request)
            case "client_credentials":
                return self._workload()
            case "urn:ietf:params:oauth:grant-type:token-exchange":
                return self._token_exchange(request)
            case _:
                return _refusal("unsupported_grant_type", _UNSUPPORTED_GRANT_TYPE)

    def _client_refusal(self, request: TokenRequest) -> TokenEndpointAnswer | None:
        if self._client_secret is None:
            return None
        scheme, _, credentials = request.authorization.get_secret_value().partition(" ")
        if scheme.lower() != "basic":
            return _NOT_BASIC_CHALLENGE
        try:
            decoded = base64.b64decode(credentials, validate=True).decode()
        except ValueError:
            return _NOT_BASIC_CHALLENGE
        sent_id, _, sent_secret = decoded.partition(":")
        sent_id, sent_secret = (
            urllib.parse.unquote_plus(sent_id),
            urllib.parse.unquote_plus(sent_secret),
        )
        if sent_id != self._client_id:
            return _client_authentication_refusal("invalid_client")
        if sent_secret != self._client_secret:
            return _client_authentication_refusal("unauthorized_client")
        return None

    def _id_token(self, subject: str, **protocol_members: object) -> str:
        issued_at = int(self._clock())
        protocol_claims = {
            "iss": self._issuer,
            "aud": self._client_id,
            "sub": subject,
            **protocol_members,
            "iat": issued_at,
            "exp": issued_at + _ID_TOKEN_LIFETIME_SECONDS,
        }
        return self.sign(_changed(protocol_claims, self.subject_claims.get(subject, {})))

    def _answered_members(
        self, members: Mapping[str, object], answer_members: Mapping[str, object]
    ) -> dict[str, object]:
        """The members of a 200 answer with the test's changes, its access token logged."""
        answered = _changed(members, answer_members)
        if isinstance(access_token := answered.get("access_token"), str):
            self.issued_access_tokens.append(access_token)
        return answered

    def _answer_of_a_grant_that_issues_tokens(
        self, subject: str, id_token: str, answer_members: Mapping[str, object]
    ) -> TokenEndpointAnswer:
        members = self._answered_members(
            {
                "id_token": id_token,
                "access_token": self._opaque_token("access-token"),
                "token_type": "Bearer",
                "refresh_token": self._opaque_token("refresh-token"),
            },
            answer_members,
        )
        answered_id_token, answered_refresh_token = (
            members.get("id_token"),
            members.get("refresh_token"),
        )
        if isinstance(answered_id_token, str):
            self.issued_id_tokens.append(answered_id_token)
        if isinstance(answered_refresh_token, str):
            self.refresh_tokens[answered_refresh_token] = subject
        return _answer(200, members)

    def _exchanged_code(self, request: TokenRequest) -> TokenEndpointAnswer:
        with self._codes_lock:
            issued = self._codes.pop(request.form.get("code", ""), None)
        verifier = request.form.get("code_verifier")
        if issued is None:
            return _refusal("invalid_grant", _CODE_NOT_VALID)
        if verifier is None:
            return _refusal("invalid_grant", _PKCE_VERIFIER_MISSING)
        if _PKCE_VERIFIER_FORMAT.fullmatch(verifier) is None:
            return _refusal("invalid_grant", _PKCE_VERIFIER_MALFORMED)
        if _s256_code_challenge(verifier) != issued.code_challenge:
            return _refusal("invalid_grant", _PKCE_VERIFIER_MISMATCH)
        return self._answer_of_a_grant_that_issues_tokens(
            issued.subject,
            self._id_token(issued.subject, nonce=issued.nonce),
            self.code_answer_members,
        )

    def _refreshed(self, request: TokenRequest) -> TokenEndpointAnswer:
        presented = request.form.get("refresh_token", "")
        subject = (
            self.refresh_tokens.pop(presented, None)
            if self.revoke_refresh_tokens
            else self.refresh_tokens.get(presented)
        )
        if subject is None:
            return _refusal(
                "invalid_grant",
                _REUSED_REFRESH_DESCRIPTION
                if presented in self._spent_refresh_tokens
                else _UNKNOWN_REFRESH_DESCRIPTION,
            )
        if self.revoke_refresh_tokens:
            self._spent_refresh_tokens.add(presented)
        return self._answer_of_a_grant_that_issues_tokens(
            subject, self._id_token(subject), self.refresh_answer_members
        )

    def _workload(self) -> TokenEndpointAnswer:
        if not self.service_accounts_enabled:
            return _refusal("unauthorized_client", _NO_SERVICE_ACCOUNT_DESCRIPTION, status=401)
        return _answer(
            200, self._answered_members(self._bearer_members(), self.workload_answer_members)
        )

    def _bearer_members(self) -> dict[str, object]:
        return {
            "access_token": self._opaque_token("access-token"),
            "token_type": "Bearer",
            "expires_in": _ACCESS_TOKEN_LIFETIME_SECONDS,
        }

    def _is_subject_token(self, token: str | None) -> bool:
        if token in self.issued_access_tokens:
            return True
        try:
            claims = jwt.decode(
                token or "",
                self._key.public_key(),
                algorithms=["RS256"],
                issuer=self._issuer,
                options={
                    "verify_exp": False,
                    "verify_aud": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                },
            )
        except jwt.InvalidTokenError:
            return False
        expires_at = claims.get("exp")
        if expires_at is None or expires_at == 0:
            return True
        if isinstance(expires_at, bool) or not isinstance(expires_at, int | float):
            return False
        return expires_at >= self._clock()

    def _token_exchange(self, request: TokenRequest) -> TokenEndpointAnswer:
        if not self.standard_token_exchange_enabled:
            return _refusal("invalid_request", _EXCHANGE_NOT_ENABLED_DESCRIPTION)
        if not self._is_subject_token(request.form.get("subject_token")):
            return _refusal("invalid_request", _SUBJECT_TOKEN_INVALID_DESCRIPTION)
        members = {**self._bearer_members(), "issued_token_type": _ACCESS_TOKEN_TYPE}
        return _answer(200, self._answered_members(members, self.exchange_answer_members))
