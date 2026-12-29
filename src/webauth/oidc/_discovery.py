"""The client configuration of one registration, read once from the issuer's metadata document."""

from __future__ import annotations

from collections.abc import Callable

from pydantic import JsonValue, SecretStr

from webauth import WebAuthError
from webauth._setting_error import WebAuthSettingError
from webauth._validation import json_object
from webauth.oidc._authorization_url import CODE_CHALLENGE_METHOD
from webauth.oidc._client_config import OPENID_SCOPE, OidcClientConfig, require_endpoint_url

__all__ = ["OidcDiscoveryError", "ProviderMetadataFetch", "discover_oidc_client_config"]

ProviderMetadataFetch = Callable[[str], bytes]
"""Fetches the document at the URL whole, raising on any failure; an oversized
answer is the fetch's refusal."""

_ISS_SUPPORT_MEMBER = "authorization_response_iss_parameter_supported"
_WELL_KNOWN_PATH = "/.well-known/openid-configuration"
_ENDPOINT_MEMBERS = {
    "authorization_endpoint": "authorization_endpoint",
    "token_endpoint": "token_endpoint",
    "jwks_uri": "jwks_url",
    "end_session_endpoint": "end_session_endpoint",
}
_MEMBER_OF_ENDPOINT_FIELD = {field_name: member for member, field_name in _ENDPOINT_MEMBERS.items()}


class OidcDiscoveryError(WebAuthError):
    """The issuer's metadata document cannot make a client configuration. The message
    names the member at fault and never repeats the document's value."""


def discover_oidc_client_config(
    issuer: str,
    *,
    fetch_provider_metadata: ProviderMetadataFetch,
    client_id: str,
    client_secret: SecretStr,
    redirect_uri: str,
    post_logout_redirect_uri: str,
    scopes: tuple[str, ...] = (OPENID_SCOPE,),
    leeway_seconds: int,
) -> OidcClientConfig:
    """The `OidcClientConfig` of one client at `issuer`, its four endpoints read from
    the issuer's OpenID Connect Discovery 1.0 document.

    A host calls it once at startup and fails to start when it raises: the document
    decides where the client secret, the code and the PKCE verifier are sent, so
    nothing is read at login time and nothing is refreshed. The document is read at
    `issuer` with one trailing `/` removed (section 4.1); its `issuer` must equal
    `issuer` exactly (section 4.3). It also says whether the issuer sends `iss` in
    every authorization response (RFC 9207 section 2.3): a missing member means it
    does not. If it lists `code_challenge_methods_supported`,
    that list must hold `S256`, the one method the library sends.

    Raises the `WebAuthSettingError` of `OidcClientConfig` for an issuer it refuses
    before any fetch, the fetch's own error when the document cannot be fetched,
    `OidcDiscoveryError` when the document is not a JSON object, lacks or misstates a
    member, or holds an endpoint the configuration refuses, and the same
    `WebAuthSettingError` for any other argument it refuses, only after the document
    is read."""
    require_endpoint_url("issuer", issuer)
    metadata = json_object(fetch_provider_metadata(f"{issuer.removesuffix('/')}{_WELL_KNOWN_PATH}"))
    if metadata is None:
        raise OidcDiscoveryError("the metadata document is not a JSON object")
    if metadata.get("issuer") != issuer:
        raise OidcDiscoveryError("the metadata document's issuer is not the configured issuer")
    _require_pkce_method(metadata)
    endpoints = {
        field_name: _string_member(metadata, member)
        for member, field_name in _ENDPOINT_MEMBERS.items()
    }
    iss_parameter_supported = _iss_parameter_supported(metadata)
    try:
        return OidcClientConfig(
            issuer=issuer,
            **endpoints,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            post_logout_redirect_uri=post_logout_redirect_uri,
            scopes=scopes,
            leeway_seconds=leeway_seconds,
            authorization_response_iss_parameter_supported=iss_parameter_supported,
        )
    except WebAuthSettingError as refusal:
        member = _MEMBER_OF_ENDPOINT_FIELD.get(refusal.field)
        if member is None:
            raise
        raise OidcDiscoveryError(f"the metadata document's {member} {refusal.rule}") from None


def _string_member(metadata: dict[str, JsonValue], member: str) -> str:
    value = metadata.get(member)
    if not isinstance(value, str):
        raise OidcDiscoveryError(f"the metadata document's {member} is missing or not a string")
    return value


def _iss_parameter_supported(metadata: dict[str, JsonValue]) -> bool:
    supported = metadata.get(_ISS_SUPPORT_MEMBER, False)
    if not isinstance(supported, bool):
        raise OidcDiscoveryError(f"the metadata document's {_ISS_SUPPORT_MEMBER} is not a boolean")
    return supported


def _require_pkce_method(metadata: dict[str, JsonValue]) -> None:
    member = "code_challenge_methods_supported"
    if member not in metadata:
        return
    methods = metadata[member]
    if not isinstance(methods, list) or CODE_CHALLENGE_METHOD not in methods:
        raise OidcDiscoveryError(
            f"the metadata document's {member} does not list {CODE_CHALLENGE_METHOD}"
        )
