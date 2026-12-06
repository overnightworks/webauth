"""OpenID Connect login against one issuer; the public names of `webauth.oidc`."""

from __future__ import annotations

from webauth.oidc._access_tokens import VerifiedAccessToken
from webauth.oidc._client_config import OidcClientConfig
from webauth.oidc._discovery import (
    OidcDiscoveryError,
    ProviderMetadataFetch,
    discover_oidc_client_config,
)
from webauth.oidc._grants import ExchangedAccess, RenewedAccess
from webauth.oidc._relying_party import (
    PENDING_LOGIN_MAX_AGE_SECONDS,
    AuthorizationRequest,
    OidcIdentity,
    OidcRelyingParty,
    VerifiedLogout,
)
from webauth.oidc._token_endpoint import (
    IdpErrorCode,
    OidcRefusal,
    OidcRefusalReason,
    TokenEndpointAnswer,
    TokenEndpointError,
    TokenRequest,
    TokenRequestPost,
)

__all__ = [
    "PENDING_LOGIN_MAX_AGE_SECONDS",
    "AuthorizationRequest",
    "ExchangedAccess",
    "IdpErrorCode",
    "OidcClientConfig",
    "OidcDiscoveryError",
    "OidcIdentity",
    "OidcRefusal",
    "OidcRefusalReason",
    "OidcRelyingParty",
    "ProviderMetadataFetch",
    "RenewedAccess",
    "TokenEndpointAnswer",
    "TokenEndpointError",
    "TokenRequest",
    "TokenRequestPost",
    "VerifiedAccessToken",
    "VerifiedLogout",
    "discover_oidc_client_config",
]
