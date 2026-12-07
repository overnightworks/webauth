"""The proof host's client configuration: explicit endpoints, or the issuer's discovery document."""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING
from urllib.parse import urlsplit, urlunsplit

from pydantic import SecretStr

from webauth.https_client import fetch_provider_metadata_over_https
from webauth.oidc import OidcClientConfig, discover_oidc_client_config

if TYPE_CHECKING:
    from host_app import HostSettings

    from webauth.oidc import ProviderMetadataFetch
    from webauth.web_auth import IssuerCalls


def provider_metadata_fetch_through_the_shim(settings: HostSettings) -> ProviderMetadataFetch:
    """The production fetch, at the host of ``settings.token_endpoint``: a shim that forwards
    under the public host, which the host process cannot resolve."""
    return lambda url: fetch_provider_metadata_over_https(_through_the_shim(settings, url))


def _through_the_shim(settings: HostSettings, url: str) -> str:
    shim = urlsplit(settings.token_endpoint).netloc
    return urlunsplit(urlsplit(url)._replace(netloc=shim))


def client_config(
    settings: HostSettings,
    redirect_uri: str,
    post_logout_redirect_uri: str,
    *,
    issuer_calls: IssuerCalls,
    scopes: tuple[str, ...],
    leeway_seconds: int,
) -> OidcClientConfig:
    if settings.discovers_client_config:
        return _discovered(
            settings,
            redirect_uri,
            post_logout_redirect_uri,
            issuer_calls=issuer_calls,
            scopes=scopes,
            leeway_seconds=leeway_seconds,
        )
    return OidcClientConfig(
        issuer=settings.issuer,
        authorization_endpoint=settings.authorization_endpoint,
        token_endpoint=settings.token_endpoint,
        jwks_url=settings.jwks_url,
        end_session_endpoint=settings.end_session_endpoint,
        client_id=settings.client_id,
        client_secret=SecretStr(settings.client_secret),
        redirect_uri=redirect_uri,
        post_logout_redirect_uri=post_logout_redirect_uri,
        scopes=scopes,
        leeway_seconds=leeway_seconds,
    )


def _discovered(
    settings: HostSettings,
    redirect_uri: str,
    post_logout_redirect_uri: str,
    *,
    issuer_calls: IssuerCalls,
    scopes: tuple[str, ...],
    leeway_seconds: int,
) -> OidcClientConfig:
    """The four endpoints are the issuer's document's. The host process cannot resolve the
    issuer's public name, so it reads the document through ``issuer_calls``, and calls the token
    and key-set endpoints, at the host of ``settings.token_endpoint``, a shim that forwards under
    the public host."""
    discovered = discover_oidc_client_config(
        settings.issuer,
        fetch_provider_metadata=issuer_calls.fetch_provider_metadata,
        client_id=settings.client_id,
        client_secret=SecretStr(settings.client_secret),
        redirect_uri=redirect_uri,
        post_logout_redirect_uri=post_logout_redirect_uri,
        scopes=scopes,
        leeway_seconds=leeway_seconds,
    )
    return dataclasses.replace(
        discovered,
        token_endpoint=_through_the_shim(settings, discovered.token_endpoint),
        jwks_url=_through_the_shim(settings, discovered.jwks_url),
    )
