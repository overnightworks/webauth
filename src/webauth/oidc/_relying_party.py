"""OpenID Connect login against one issuer: the authorization-code flow with PKCE.

`begin_login` answers the URL a browser is sent to and the `PendingLogin` that must
come back with it; `complete_login` answers a verified `OidcIdentity` or an
`OidcRefusal` naming why the login does not stand. The relying party also verifies the
issuer's back-channel logout token.

The callback is judged in a fixed order. Its state comes first, so a forged
callback is refused as such even when it also reports an error; then the
pending login's age; then the RFC 9207 `iss` parameter, which must equal the
issuer when present and be present when the configuration says the issuer
sends it; only then the IdP's own `error`, of which nothing but a short error code
is carried — never its `error_description`, which is text the IdP's caller
controls. The code is exchanged with the PKCE verifier over the injected
`TokenRequestPost`, the client authenticating with HTTP Basic. The ID token
is verified by a `JwtVerifier` of `webauth.jwt_verification` whose one
accepted audience is the client ID; its nonce and authorized party are
checked here, as OpenID Connect Core asks of the relying party. A refresh
token in the answer must be RFC 6749 Appendix A.17's `1*VSCHAR`, or the login
is refused as `TOKEN_ENDPOINT_FAILED`; the access token is not read.

Token grants other than the code exchange (`renew_access`, `workload_access_token` and
the bearer gate's token exchange) belong to `TokenGrants`, and the judgement of an
access token to `webauth.oidc._access_tokens`; the relying party builds their
verifiers and shares its one key-set cache with them.

The state, nonce and verifier are each `PENDING_SECRET_BYTES` random bytes,
and the received state and nonce are compared in constant time. A pending
login is stamped with the wall clock when it begins and stands for
`PENDING_LOGIN_MAX_AGE_SECONDS`; one older than that, or dated in the future,
is refused before its code is exchanged. The client secret enters only through
`OidcClientConfig`; it, the code and the verifier stay out of every repr and
message this module writes.
"""

from __future__ import annotations

import hmac
import secrets
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pydantic import SecretStr

from webauth._end_session_page import EndSessionForm
from webauth._validation import is_utf8
from webauth.admission import GroupPath
from webauth.cookies import PendingLogin
from webauth.cookies._signed import PENDING_SECRET_BYTES
from webauth.jwt_verification import (
    KEY_SET_REFRESH_WAIT_SECONDS,
    KeySetFetch,
    MonotonicClock,
)
from webauth.jwt_verification._verifier import (
    JwtVerifier,
    KeySetCache,
    Rejected,
    VerifiedClaims,
)
from webauth.oidc._access_tokens import (
    VerifiedAccessToken,
    group_paths,
    names_another_audience,
    verify_access_token,
    verify_resource_token,
)
from webauth.oidc._authorization_url import authorization_url
from webauth.oidc._client_config import OidcClientConfig
from webauth.oidc._grants import ExchangedAccess, RenewedAccess, TokenGrants
from webauth.oidc._locale_claim import account_language_claim
from webauth.oidc._theme_claim import account_theme_claim
from webauth.oidc._token_endpoint import (
    OidcRefusal,
    OidcRefusalReason,
    RefusalError,
    TokenRequestPost,
    idp_error_code,
    issued_refresh_token,
    raw_id_token_of,
)
from webauth.policies import AuthorizedParties

if TYPE_CHECKING:
    from webauth.ports import AccountTheme, WallClock

__all__ = [
    "PENDING_LOGIN_MAX_AGE_SECONDS",
    "AuthorizationRequest",
    "OidcIdentity",
    "OidcRelyingParty",
    "RefreshedGroups",
    "RelyingPartySteps",
    "VerifiedLogout",
    "callback_state",
    "names_another_audience",
]

_MAX_AUTHORIZATION_CODE_CHARS = 2048
PENDING_LOGIN_MAX_AGE_SECONDS = 600
_LOGOUT_TOKEN_MAX_AGE_SECONDS = 120

_LOGOUT_TOKEN_TYPE = "logout+jwt"  # noqa: S105 - token type not a credential
# An identifier fixed by OpenID Connect Back-Channel Logout 1.0 section 2.4, never fetched.
_BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"  # NOSONAR(S5332)


@dataclass(frozen=True)
class AuthorizationRequest:
    url: str
    pending: PendingLogin


@dataclass(frozen=True)
class OidcIdentity:
    """The person the issuer vouched for. `groups` are the issuer's full group
    paths, uninterpreted; `session_id` is the issuer's `sid`; `id_token` is the
    verified ID token as received, which only ever goes back to the issuer as
    the logout hint; `refresh_token` is the one the code exchange issued, or
    `None` when the issuer gave none; `account_language` is the `locale` claim, or `None`, and
    `account_theme` the `theme` claim, or `None`. The exchange's access token is never kept."""

    subject: str
    issuer: str
    groups: tuple[str, ...]
    session_id: str | None
    preferred_username: str | None
    id_token: str = field(repr=False)
    refresh_token: SecretStr | None
    account_language: str | None
    account_theme: AccountTheme | None


@dataclass(frozen=True)
class RefreshedGroups:
    """The rotation of a refresh grant, kept apart from what its ID token yielded."""

    refresh_token: SecretStr | None
    groups: tuple[str, ...] | OidcRefusal


@dataclass(frozen=True)
class VerifiedLogout:
    """A Logout Token that held: the issuer's `subject` whose sessions end."""

    subject: str


class _IssuerClient:
    """One client at one issuer: its configuration, its grants, the issuer's key set, and the
    judgement of an ID token. `OidcRelyingParty` and `RelyingPartySteps` are its two faces."""

    def __init__(
        self,
        config: OidcClientConfig,
        *,
        grants: TokenGrants,
        key_set_cache: KeySetCache,
        wall_clock: WallClock,
    ) -> None:
        self._config = config
        self._grants = grants
        self._key_set_cache = key_set_cache
        self._wall_clock = wall_clock
        self._jwt_verifier = self._verifier_for(config.client_id)

    def _verifier_for(self, audience: str) -> JwtVerifier:
        return JwtVerifier(
            issuer=self._config.issuer,
            audiences=[audience],
            key_set_cache=self._key_set_cache,
            leeway_seconds=self._config.leeway_seconds,
            wall_clock=self._wall_clock,
        )

    def _verified_id_token(self, id_token: str) -> VerifiedClaims:
        outcome = self._jwt_verifier.verify(id_token)
        if isinstance(outcome, Rejected):
            raise RefusalError(
                OidcRefusal(OidcRefusalReason.ID_TOKEN_REJECTED, token_rejection=outcome.reason)
            )
        return outcome

    def _is_authorized_party(self, id_token: VerifiedClaims) -> bool:
        """OpenID Connect Core 3.1.3.7: a token for several audiences must
        name this client as its `azp`, and any `azp` it names must be this
        client. The verifier already holds the client among the audiences."""
        if "azp" in id_token.claims:
            return id_token.claims["azp"] == self._config.client_id
        return len(id_token.audiences) == 1


class OidcRelyingParty(_IssuerClient):
    """Logs people in at one issuer for one client."""

    def __init__(
        self,
        config: OidcClientConfig,
        *,
        post_token_request: TokenRequestPost,
        fetch_key_set: KeySetFetch,
        wall_clock: WallClock,
        monotonic_clock: MonotonicClock,
    ) -> None:
        super().__init__(
            config,
            grants=TokenGrants(
                config,
                post_token_request=post_token_request,
                wall_clock=wall_clock,
                monotonic_clock=monotonic_clock,
            ),
            key_set_cache=KeySetCache(
                jwks_url=config.jwks_url,
                fetch_key_set=fetch_key_set,
                monotonic_clock=monotonic_clock,
                refresh_wait_seconds=KEY_SET_REFRESH_WAIT_SECONDS,
            ),
            wall_clock=wall_clock,
        )

    @property
    def issuer(self) -> str:
        return self._config.issuer

    def begin_login(self, *, ui_locales: str | None) -> AuthorizationRequest:
        """The authorization URL to send the browser to, and the `PendingLogin`
        (state, nonce, PKCE verifier and `issued_at`, the wall-clock second it
        began) the host keeps until the callback returns.

        `ui_locales` is the language tag the host names for the issuer's pages, sent as the
        `ui_locales` parameter of OpenID Connect Core section 3.1.2.1 and not kept in the
        `PendingLogin`; `None` sends none. A string that is not a language tag in shape
        raises `ValueError`."""
        pending = PendingLogin(
            state=secrets.token_urlsafe(PENDING_SECRET_BYTES),
            nonce=secrets.token_urlsafe(PENDING_SECRET_BYTES),
            code_verifier=secrets.token_urlsafe(PENDING_SECRET_BYTES),
            issued_at=int(self._wall_clock()),
        )
        return AuthorizationRequest(
            url=authorization_url(self._config, pending, ui_locales=ui_locales),
            pending=pending,
        )

    def complete_login(
        self, pending: PendingLogin, callback_query: str
    ) -> OidcIdentity | OidcRefusal:
        """The identity the callback `callback_query` (its raw query string)
        proves for `pending`, or the refusal naming why it does not.

        A callback without `iss` is `ISSUER_MISMATCH` when the configuration says the
        issuer sends it, an error response included. A `code` longer than
        `_MAX_AUTHORIZATION_CODE_CHARS` is `MALFORMED_CALLBACK`. The ID token must
        name this client as its `azp` when it is for several audiences, and any `azp`
        it names must be this client. A refresh token in the answer that is `null` or
        outside `1*VSCHAR` is `TOKEN_ENDPOINT_FAILED`. A token answer that names a member
        twice keeps its last value."""
        try:
            return self._identity(pending, callback_query)
        except RefusalError as refusal:
            return refusal.refusal

    def _identity(self, pending: PendingLogin, callback_query: str) -> OidcIdentity:
        code = self._authorization_code(pending, _callback_parameters(callback_query))
        raw_id_token, refresh_token = self._grants.exchanged_tokens(pending, code)
        id_token = self._verified_id_token(raw_id_token)
        if not _is_same_secret(id_token.claims.get("nonce"), pending.nonce):
            raise RefusalError(OidcRefusal(OidcRefusalReason.NONCE_MISMATCH))
        if not self._is_authorized_party(id_token):
            raise RefusalError(OidcRefusal(OidcRefusalReason.AUTHORIZED_PARTY_MISMATCH))
        return _identity_of(id_token, raw_id_token, refresh_token)

    def _authorization_code(self, pending: PendingLogin, callback: Mapping[str, str]) -> str:
        if not _is_same_secret(callback.get("state"), pending.state):
            raise RefusalError(OidcRefusal(OidcRefusalReason.STATE_MISMATCH))
        if not self._is_unexpired(pending):
            raise RefusalError(OidcRefusal(OidcRefusalReason.PENDING_LOGIN_EXPIRED))
        if not self._is_from_the_issuer(callback):
            raise RefusalError(OidcRefusal(OidcRefusalReason.ISSUER_MISMATCH))
        if "error" in callback:
            raise RefusalError(
                OidcRefusal(
                    OidcRefusalReason.AUTHORIZATION_DENIED,
                    idp_error=idp_error_code(callback["error"]),
                )
            )
        code = callback.get("code")
        if not code or len(code) > _MAX_AUTHORIZATION_CODE_CHARS:
            raise RefusalError(OidcRefusal(OidcRefusalReason.MALFORMED_CALLBACK))
        return code

    def _is_from_the_issuer(self, callback: Mapping[str, str]) -> bool:
        if "iss" not in callback:
            return self._config.authorization_response_iss_parameter_supported is False
        return callback["iss"] == self._config.issuer

    def _is_unexpired(self, pending: PendingLogin) -> bool:
        age_seconds = self._wall_clock() - pending.issued_at
        return 0 <= age_seconds <= PENDING_LOGIN_MAX_AGE_SECONDS

    def renew_access(self, refresh_token: SecretStr) -> RenewedAccess | OidcRefusal:
        """Posts `refresh_token` as a `refresh_token` grant, so each call is one
        POST and a fresh access token.

        A refresh token outside `1*VSCHAR` reaches no request. The issuer's
        `error` is carried as `idp_error`: `invalid_grant` for a refresh token it
        no longer accepts."""
        return self._grants.renew_access(refresh_token)

    def workload_access_token(self, *, scopes: tuple[str, ...]) -> SecretStr | OidcRefusal:
        """The client's own access token, from a `client_credentials` grant for
        `scopes`, the scope tokens of the service the token is for.

        `scopes` is a non-empty tuple of RFC 6749 scope tokens, none trimmed;
        anything else raises `ValueError` and posts nothing. The realm must
        give the client a service account holding the role the receiver
        demands; an issuer `error` such as `unauthorized_client` (no service
        account) or `invalid_scope` (not assigned) is carried as `idp_error`.

        A token is kept for `scopes` exactly as given, and handed out again until the
        injected monotonic clock, read before its post, has advanced its `expires_in`
        less a margin. At most one grant per `scopes` is in flight across threads; callers
        that arrive meanwhile share its outcome, a refusal or a raised error included.
        Neither is kept, nor is an answer without a whole `expires_in` of at least 1, with one no
        longer than the margin, or with one too large for a float deadline."""
        return self._grants.workload_access_token(scopes)

    def verify_logout_token(self, logout_token: str) -> VerifiedLogout | OidcRefusal:
        """The subject whose sessions end, or the refusal.

        Stricter than the Back-Channel Logout profile asks: `iat` must be an
        integer and no more than the leeway in the future, `events` must hold
        the logout event and no other key, that event's member an object, `sub`
        non-empty (a token naming only a `sid` is refused) and `nonce` absent,
        even as `null`. An RS256 `logout+jwt` of the configured issuer whose one
        audience is the client ID, issued no more than 120 seconds plus the leeway
        ago, expiring after its `iat` and checked before its `exp` plus the leeway.
        The token, its claims and its `sid` are never returned, so no session id is
        stored. There is no replay store: the age bound is what limits a copy, which
        ends the subject's sessions again until it ages out, and a person who signed
        in again in that time is signed out once more."""
        outcome = self._jwt_verifier.verify(logout_token, expected_type=_LOGOUT_TOKEN_TYPE)
        if isinstance(outcome, Rejected):
            return OidcRefusal(
                OidcRefusalReason.LOGOUT_TOKEN_REJECTED, token_rejection=outcome.reason
            )
        if not self._is_logout_profile(outcome) or outcome.subject is None:
            return OidcRefusal(OidcRefusalReason.INVALID_LOGOUT_CLAIM)
        return VerifiedLogout(subject=outcome.subject)

    def verify_access_token(
        self,
        access_token: str,
        *,
        authorized_parties: AuthorizedParties,
    ) -> VerifiedAccessToken | OidcRefusal:
        """The subject and groups of an access token presented to this app, or the refusal.

        Stricter than RFC 9068 section 4: an RS256 `at+jwt` whose only audience is the
        client ID and whose `azp` is one `authorized_parties` admits, with a `sub`
        and `groups` absent or a list of strings. `client_id`,
        `jti` and `scope` are not read."""
        return verify_access_token(
            self._jwt_verifier,
            access_token,
            authorized_parties,
            client_id=self._config.client_id,
        )

    def resource_token_verifier(
        self,
        *,
        resource_url: str,
        scope: str,
        authorized_parties: AuthorizedParties,
        agent_group: GroupPath,
        admits_client_audience: bool = False,
    ) -> Callable[[str], VerifiedAccessToken | OidcRefusal]:
        """A check of an access token presented to the resource at `resource_url`.

        The check shares the relying party's key set. The token's only
        audience is `resource_url` and its `azp` one `authorized_parties` admits,
        unless its `groups` list holds `agent_group.path` as one element (not a path below it):
        then any `azp` passes, and the token must carry `agent_owner`, a non-empty string,
        and `agent_name`, a printable string of 1 to 64 characters, which become
        `VerifiedAccessToken.agent`; anything else is `INVALID_ACCESS_CLAIM`, decided before
        the scope. Its `scope` claim, a string of space-separated tokens, must include
        `scope` exactly, or the refusal is `INSUFFICIENT_SCOPE`. The realm alone decides
        which clients can mint a token for `resource_url`. With `admits_client_audience`
        the audiences may also be exactly `resource_url` and this client's ID, in either
        order."""
        jwt_verifier = self._verifier_for(resource_url)

        def verify(access_token: str) -> VerifiedAccessToken | OidcRefusal:
            return verify_resource_token(
                jwt_verifier,
                access_token,
                authorized_parties,
                client_id=self._config.client_id,
                resource_url=resource_url,
                scope=scope,
                agent_group=agent_group,
                admits_client_audience=admits_client_audience,
            )

        return verify

    def _is_logout_profile(self, token: VerifiedClaims) -> bool:
        age_seconds = self._wall_clock() - token.issued_at
        return (
            token.audiences == (self._config.client_id,)
            and age_seconds <= _LOGOUT_TOKEN_MAX_AGE_SECONDS + self._config.leeway_seconds
            and token.expires_at > token.issued_at
            and "nonce" not in token.claims
            and _is_backchannel_logout_events(token.claims.get("events"))
        )


class RelyingPartySteps(_IssuerClient):
    """What the library's own steps ask of a host's relying party and a host is not offered.

    It holds that relying party's own grants and key set, so both use one key-set cache."""

    def __init__(self, relying_party: OidcRelyingParty) -> None:
        super().__init__(
            relying_party._config,
            grants=relying_party._grants,
            key_set_cache=relying_party._key_set_cache,
            wall_clock=relying_party._wall_clock,
        )

    def end_session_form(self, *, id_token_hint: SecretStr | None) -> EndSessionForm:
        return EndSessionForm(
            end_session_endpoint=self._config.end_session_endpoint,
            client_id=self._config.client_id,
            post_logout_redirect_uri=self._config.post_logout_redirect_uri,
            id_token_hint=id_token_hint,
        )

    def refreshed_groups(
        self, refresh_token: SecretStr, *, subject: str
    ) -> RefreshedGroups | OidcRefusal:
        """The groups of the ID token a refresh grant answers, and its rotated refresh token.

        Only the issuer's refusal of the grant itself is an `OidcRefusal` here; an ID token
        that does not hold is carried in `groups`, so the caller still stores the rotation.
        The new ID token must carry `subject`, no `nonce` key at all (section 12.2 says it
        SHOULD NOT, section 2 requires a present one to be verified, and nothing is kept to
        verify it against), and an `iat` within the leeway of the grant's start
        (OpenID Connect Core 1.0)."""
        started_at = int(self._wall_clock())
        try:
            document = self._grants.refresh_answer(refresh_token.get_secret_value())
            rotated = issued_refresh_token(document)
        except RefusalError as refusal:
            return refusal.refusal
        try:
            groups = self._refreshed_id_token_groups(document, subject, started_at)
        except RefusalError as refusal:
            groups = refusal.refusal
        return RefreshedGroups(rotated, groups)

    def _refreshed_id_token_groups(
        self, document: Mapping[str, object], subject: str, started_at: int
    ) -> tuple[str, ...]:
        id_token = self._verified_id_token(raw_id_token_of(document))
        if "nonce" in id_token.claims:
            raise RefusalError(OidcRefusal(OidcRefusalReason.NONCE_MISMATCH))
        if not self._is_authorized_party(id_token):
            raise RefusalError(OidcRefusal(OidcRefusalReason.AUTHORIZED_PARTY_MISMATCH))
        if id_token.subject != subject:
            raise RefusalError(OidcRefusal(OidcRefusalReason.SUBJECT_MISMATCH))
        if id_token.issued_at + self._config.leeway_seconds < started_at:
            raise RefusalError(OidcRefusal(OidcRefusalReason.STALE_ID_TOKEN))
        groups = group_paths(id_token.claims)
        if groups is None:
            raise RefusalError(OidcRefusal(OidcRefusalReason.INVALID_IDENTITY_CLAIM))
        return groups

    def token_exchange(
        self, subject_token: str, scopes: tuple[str, ...]
    ) -> ExchangedAccess | OidcRefusal:
        return self._grants.token_exchange(subject_token, scopes)


def callback_state(callback_query: str) -> str | OidcRefusal:
    """The state a callback query names once, non-empty and decodable, or the
    refusal `complete_login` answers for a query that names no such state.

    The state is read on its own, so a callback whose rest is malformed still
    names the pending login it ends; `complete_login` then refuses it."""
    states = [
        value
        for name, value in urllib.parse.parse_qsl(
            callback_query, keep_blank_values=True, errors="surrogateescape"
        )
        if name == "state"
    ]
    if len(states) == 1 and states[0] and is_utf8(states[0]):
        return states[0]
    try:
        _callback_parameters(callback_query)
    except RefusalError as refusal:
        return refusal.refusal
    return OidcRefusal(OidcRefusalReason.STATE_MISMATCH)


def _is_backchannel_logout_events(events: object) -> bool:
    return (
        isinstance(events, dict)
        and events.keys() == {_BACKCHANNEL_LOGOUT_EVENT}
        and isinstance(events[_BACKCHANNEL_LOGOUT_EVENT], dict)
    )


def _is_same_secret(received: object, expected: str) -> bool:
    if not expected or not isinstance(received, str) or not is_utf8(received):
        return False
    return hmac.compare_digest(received.encode(), expected.encode())


def _callback_parameters(callback_query: str) -> Mapping[str, str]:
    """The callback's parameters, each named once. A repeated name is refused
    rather than resolved, so no reader of the query can pick another value.
    A query that does not encode as UTF-8 is refused before parsing, since
    the parser lets a character through that was never percent-encoded."""
    try:
        callback_query.encode()
        pairs = urllib.parse.parse_qsl(
            callback_query, keep_blank_values=True, strict_parsing=True, errors="strict"
        )
    except ValueError as error:
        raise RefusalError(OidcRefusal(OidcRefusalReason.MALFORMED_CALLBACK)) from error
    parameters = dict(pairs)
    if len(parameters) != len(pairs):
        raise RefusalError(OidcRefusal(OidcRefusalReason.MALFORMED_CALLBACK))
    return parameters


def _identity_of(
    id_token: VerifiedClaims, raw_id_token: str, refresh_token: SecretStr | None
) -> OidcIdentity:
    groups = group_paths(id_token.claims)
    if id_token.subject is None or groups is None:
        raise RefusalError(OidcRefusal(OidcRefusalReason.INVALID_IDENTITY_CLAIM))
    return OidcIdentity(
        subject=id_token.subject,
        issuer=id_token.issuer,
        groups=groups,
        session_id=_optional_string_claim(id_token.claims, "sid"),
        preferred_username=_optional_string_claim(id_token.claims, "preferred_username"),
        id_token=raw_id_token,
        refresh_token=refresh_token,
        account_language=account_language_claim(id_token.claims),
        account_theme=account_theme_claim(id_token.claims),
    )


def _optional_string_claim(claims: Mapping[str, object], name: str) -> str | None:
    value = claims.get(name)
    if value is not None and not isinstance(value, str):
        raise RefusalError(OidcRefusal(OidcRefusalReason.INVALID_IDENTITY_CLAIM))
    return value
