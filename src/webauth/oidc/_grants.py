"""The client's token-endpoint grants at one issuer.

`TokenGrants` authenticates the client with HTTP Basic (RFC 6749 section 2.3.1) and
posts each grant over the injected `TokenRequestPost`: the authorization-code exchange
with its PKCE verifier, `renew_access` (a refresh grant), `workload_access_token` (a
`client_credentials` grant for the host's scopes) and the token exchange (RFC 8693, of
an access token a resource admitted or a refresh grant answered). `renew_access` and the
exchange keep nothing and lock nothing, so each call is a fresh token.
`workload_access_token` reuses the client's
own token per scope tuple until a margin before its `expires_in` on the injected
monotonic clock, with one grant in flight per tuple across threads; a refusal, a raised
error and an answer without a usable lifetime are shared with the callers waiting on
that grant and then forgotten. The issuer's answer must be a Bearer token (`token_type`
compared in ASCII case-insensitively) whose `access_token` has RFC 6750's `b64token`
shape; anything else is `TOKEN_ENDPOINT_FAILED`, and so is a sent or received refresh
token outside `1*VSCHAR`, except that the token exchange never reads a `refresh_token`.
The status handling is the code exchange's, so an issuer's `error` is
`TOKEN_REQUEST_REFUSED`; the token exchange also reads it from a 403. No token is
decoded: judging its claims belongs to whoever receives it.
"""

from __future__ import annotations

import base64
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from http import HTTPStatus
from types import MappingProxyType
from typing import TYPE_CHECKING

from pydantic import SecretStr

from webauth._validation import is_scope_token_tuple
from webauth.cookies import PendingLogin
from webauth.jwt_verification import MonotonicClock
from webauth.oidc._client_config import OidcClientConfig
from webauth.oidc._token_endpoint import (
    ACCESS_TOKEN_TYPE,
    EXCHANGE_ERROR_STATUSES,
    TOKEN_ERROR_STATUSES,
    TOKEN_EXCHANGE_GRANT,
    OidcRefusal,
    OidcRefusalReason,
    RefusalError,
    TokenEndpointError,
    TokenRequest,
    TokenRequestPost,
    bearer_access_token,
    exchanged_lifetime_seconds,
    idp_error_code,
    is_refresh_token,
    issued_refresh_token,
    lifetime_seconds,
    raw_id_token_of,
    token_answer_document,
)
from webauth.oidc._workload_token_reuse import WorkloadTokenReuse

if TYPE_CHECKING:
    from webauth.ports import WallClock

__all__ = ["ExchangedAccess", "RenewedAccess", "TokenGrants"]


@dataclass(frozen=True)
class RenewedAccess:
    """What a refresh grant yields: the new access token, and the refresh token
    the issuer rotated to, or `None` when it kept the one sent (RFC 6749
    section 6)."""

    access_token: SecretStr
    refresh_token: SecretStr | None


@dataclass(frozen=True)
class ExchangedAccess:
    """What a token exchange yields: the access token and the whole wall-clock second it
    expires at."""

    access_token: SecretStr
    expires_at: int


class TokenGrants:
    """The grants one client posts to its issuer's token endpoint."""

    def __init__(
        self,
        config: OidcClientConfig,
        *,
        post_token_request: TokenRequestPost,
        wall_clock: WallClock,
        monotonic_clock: MonotonicClock,
    ) -> None:
        self._config = config
        self._post_token_request = post_token_request
        self._wall_clock = wall_clock
        self._client_authorization = _basic_authorization(config.client_id, config.client_secret)
        self._workload_tokens = WorkloadTokenReuse(
            self._workload_grant, monotonic_clock=monotonic_clock
        )

    def exchanged_tokens(self, pending: PendingLogin, code: str) -> tuple[str, SecretStr | None]:
        request = self._grant_request(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self._config.redirect_uri,
                "code_verifier": pending.code_verifier,
            }
        )
        document = self._token_answer(request)
        return raw_id_token_of(document), issued_refresh_token(document)

    def renew_access(self, refresh_token: SecretStr) -> RenewedAccess | OidcRefusal:
        try:
            return self._renewed_access(refresh_token.get_secret_value())
        except RefusalError as refusal:
            return refusal.refusal

    def _renewed_access(self, refresh_token: str) -> RenewedAccess:
        document = self.refresh_answer(refresh_token)
        return RenewedAccess(bearer_access_token(document), issued_refresh_token(document))

    def refresh_answer(self, refresh_token: str) -> Mapping[str, object]:
        if not is_refresh_token(refresh_token):
            raise RefusalError(OidcRefusal(OidcRefusalReason.TOKEN_ENDPOINT_FAILED))
        return self._token_answer(
            self._grant_request({"grant_type": "refresh_token", "refresh_token": refresh_token})
        )

    def workload_access_token(self, scopes: tuple[str, ...]) -> SecretStr | OidcRefusal:
        _require_scopes(scopes)
        return self._workload_tokens.token(scopes)

    def _workload_grant(
        self, scopes: tuple[str, ...]
    ) -> tuple[SecretStr, int | None] | OidcRefusal:
        """The grant's token and the lifetime its answer states, or its refusal."""
        try:
            document = self._token_answer(
                self._grant_request({"grant_type": "client_credentials", "scope": " ".join(scopes)})
            )
            return bearer_access_token(document), lifetime_seconds(document)
        except RefusalError as refusal:
            return refusal.refusal

    def token_exchange(
        self, subject_token: str, scopes: tuple[str, ...]
    ) -> ExchangedAccess | OidcRefusal:
        """The access token an RFC 8693 exchange of `subject_token` for `scopes` yields.

        `scopes` is judged as `workload_access_token` judges it. The grant names no audience and
        no resource; the answer's `expires_in` counts from the wall clock read before the post,
        and its refresh token and scope are not read. An issuer's `error` is carried also from
        a 403."""
        _require_scopes(scopes)
        started_at = int(self._wall_clock())
        try:
            document = self._token_answer(
                self._grant_request(
                    {
                        "grant_type": TOKEN_EXCHANGE_GRANT,
                        "subject_token": subject_token,
                        "subject_token_type": ACCESS_TOKEN_TYPE,
                        "requested_token_type": ACCESS_TOKEN_TYPE,
                        "scope": " ".join(scopes),
                    }
                ),
                error_statuses=EXCHANGE_ERROR_STATUSES,
            )
            return ExchangedAccess(
                bearer_access_token(document), started_at + exchanged_lifetime_seconds(document)
            )
        except RefusalError as refusal:
            return refusal.refusal

    def _grant_request(self, form: Mapping[str, str]) -> TokenRequest:
        return TokenRequest(
            url=self._config.token_endpoint,
            form=MappingProxyType(dict(form)),
            authorization=self._client_authorization,
        )

    def _token_answer(
        self,
        request: TokenRequest,
        *,
        error_statuses: frozenset[HTTPStatus] = TOKEN_ERROR_STATUSES,
    ) -> Mapping[str, object]:
        try:
            answer = self._post_token_request(request)
        except TokenEndpointError as error:
            raise RefusalError(OidcRefusal(OidcRefusalReason.TOKEN_ENDPOINT_FAILED)) from error
        document = token_answer_document(answer.body)
        if answer.status == HTTPStatus.OK:
            return document
        if answer.status in error_statuses and isinstance(error := document.get("error"), str):
            raise RefusalError(
                OidcRefusal(
                    OidcRefusalReason.TOKEN_REQUEST_REFUSED,
                    idp_error=idp_error_code(error),
                )
            )
        raise RefusalError(OidcRefusal(OidcRefusalReason.TOKEN_ENDPOINT_FAILED))


def _require_scopes(scopes: object) -> None:
    if not scopes or not is_scope_token_tuple(scopes):
        raise ValueError("scopes must be a non-empty tuple of RFC 6749 scope tokens")


def _basic_authorization(client_id: str, client_secret: SecretStr) -> SecretStr:
    """RFC 6749 section 2.3.1: both parts form-encoded before Basic encoding."""
    credentials = ":".join(
        urllib.parse.quote_plus(part) for part in (client_id, client_secret.get_secret_value())
    )
    return SecretStr(f"Basic {base64.b64encode(credentials.encode()).decode()}")
