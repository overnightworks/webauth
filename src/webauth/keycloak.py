"""A person's light or dark choice, written through Keycloak's account interface.

Keycloak answers 204 to a write of an attribute the realm does not declare and ignores it, so a
success answer alone does not say the choice is stored. The writer therefore reads the account
first, whose metadata says whether the person may edit `theme`, and writes only where it says
so. The write sends the account back as read with `theme` alone changed, since the account
interface removes what a write leaves out.

The account address is derived from the configured issuer: no discovery document names it, and
the person's token therefore goes only to its own issuer.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from http import HTTPStatus
from typing import TYPE_CHECKING

from webauth._setting_error import WebAuthSettingError
from webauth._validation import json_object
from webauth.https_client._client import (
    HttpsExchangeError,
    get_account_over_https,
    post_account_over_https,
)
from webauth.ports import AccountThemeWriteOutcome

if TYPE_CHECKING:
    from pydantic import JsonValue, SecretStr

    from webauth.oidc import OidcClientConfig
    from webauth.ports import AccountTheme

__all__ = ["KeycloakAccountThemeWriter"]

# The names platform's realm and webauth agree on.
_WRITE_SCOPE = "account-theme"
_THEME_ATTRIBUTE = "theme"
_MAX_ACCOUNT_BYTES = 64 * 1024
_REQUEST_TIMEOUT_SECONDS = 5
_EXCHANGE_DEADLINE_SECONDS = 10


class KeycloakAccountThemeWriter:
    """The `webauth.ports.AccountThemeWriter` for the Keycloak realm that signs people in.

    Built from the client's `OidcClientConfig`, whose `scopes` must not hold the write's scope:
    a sign-in that asks for it puts the right to change the account into every ordinary token of
    its session. The read and the write are each bounded as the other calls to the issuer are;
    `timeout_seconds` and `deadline_seconds` mean what they mean for
    `post_token_request_over_https`."""

    def __init__(
        self,
        config: OidcClientConfig,
        *,
        timeout_seconds: float = _REQUEST_TIMEOUT_SECONDS,
        deadline_seconds: float = _EXCHANGE_DEADLINE_SECONDS,
    ) -> None:
        if _WRITE_SCOPE in config.scopes:
            raise WebAuthSettingError(
                "scopes",
                f"must not hold {_WRITE_SCOPE}, or every ordinary token may change the account",
            )
        self._account_url = f"{config.issuer}/account"
        self._timeout_seconds = timeout_seconds
        self._deadline_seconds = deadline_seconds

    @property
    def scope(self) -> str:
        return _WRITE_SCOPE

    def write(
        self, access_token: SecretStr, *, account_theme: AccountTheme | None
    ) -> AccountThemeWriteOutcome:
        account = self._read(access_token)
        if isinstance(account, AccountThemeWriteOutcome):
            return account
        if not account.offers_the_theme_for_editing():
            return AccountThemeWriteOutcome.ISSUER_REFUSED
        return self._post(access_token, account.with_theme(account_theme))

    def _read(self, access_token: SecretStr) -> _Account | AccountThemeWriteOutcome:
        try:
            answer = get_account_over_https(
                self._account_url,
                bearer=access_token,
                max_body_bytes=_MAX_ACCOUNT_BYTES,
                timeout_seconds=self._timeout_seconds,
                deadline_seconds=self._deadline_seconds,
            )
        except HttpsExchangeError:
            return AccountThemeWriteOutcome.ISSUER_UNAVAILABLE
        if answer.status != HTTPStatus.OK:
            if _is_client_error(answer.status):
                return AccountThemeWriteOutcome.ISSUER_REFUSED
            return AccountThemeWriteOutcome.ISSUER_UNAVAILABLE
        account = _account_in(answer.body)
        return AccountThemeWriteOutcome.ISSUER_UNAVAILABLE if account is None else account

    def _post(
        self, access_token: SecretStr, document: Mapping[str, JsonValue]
    ) -> AccountThemeWriteOutcome:
        try:
            status = post_account_over_https(
                self._account_url,
                document,
                bearer=access_token,
                timeout_seconds=self._timeout_seconds,
                deadline_seconds=self._deadline_seconds,
            )
        except HttpsExchangeError:
            return AccountThemeWriteOutcome.NOT_CONFIRMED
        if status == HTTPStatus.NO_CONTENT:
            return AccountThemeWriteOutcome.STORED
        if _is_client_error(status):
            return AccountThemeWriteOutcome.ISSUER_REFUSED
        return AccountThemeWriteOutcome.NOT_CONFIRMED


@dataclass(frozen=True)
class _Account:
    """The account as the account interface answered it."""

    document: Mapping[str, JsonValue]
    attributes: Mapping[str, JsonValue]

    def offers_the_theme_for_editing(self) -> bool:
        metadata = self.document.get("userProfileMetadata")
        offered = metadata.get("attributes") if isinstance(metadata, dict) else None
        return isinstance(offered, list) and any(
            isinstance(attribute, dict)
            and attribute.get("name") == _THEME_ATTRIBUTE
            and attribute.get("readOnly") is False
            for attribute in offered
        )

    def with_theme(self, account_theme: AccountTheme | None) -> Mapping[str, JsonValue]:
        """The account to write: as read, with `theme` set, or removed for `None`."""
        attributes = dict(self.attributes)
        attributes.pop(_THEME_ATTRIBUTE, None)
        if account_theme is not None:
            attributes[_THEME_ATTRIBUTE] = [account_theme.value]
        return {**self.document, "attributes": attributes}


def _account_in(body: bytes) -> _Account | None:
    document = json_object(body)
    if document is None:
        return None
    attributes = document.get("attributes", {})
    return _Account(document, attributes) if isinstance(attributes, dict) else None


def _is_client_error(status: int) -> bool:
    return HTTPStatus.BAD_REQUEST <= status < HTTPStatus.INTERNAL_SERVER_ERROR
