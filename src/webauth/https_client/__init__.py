"""Outbound HTTPS to an issuer: the key-set and provider-metadata fetches and the
token-endpoint form POST.

This module is the one owner of urllib3, and every request it sends holds the
same bounded posture: HTTPS only, under the system's trusted certificates
(`SSL_CERT_FILE` included); a connect and a read timeout per operation, and a
total deadline over the TLS handshake, the status, the headers and the body
together, so an origin that drips its answer cannot hold the caller;
no retry; no redirect followed; no content decoding; and at most one byte past
the operation's size limit read from the answer. The deadline counts from the
start of the call; connecting, which urllib3 bounds by the connect timeout once
per resolved address, and the host name lookup, which the resolver offers no way
to bound, run outside it, and the time they take comes off the handshake's and
the answer's share. The trace context a request carries is logline's: once the host calls
`logline.configure`, every outgoing `http.client` request, which urllib3 sends through, carries it.

No error this module raises carries any part of the URL, the request or
urllib3's error, and none chains urllib3's error, since its message may quote
the whole URL: a URL may hold a secret in its credentials, path or query, and
a token request carries the client secret, the code and the PKCE verifier.
For the same reason urllib3 logs nothing during an exchange: its records
quote the URL, and a malformed answer's header text, which the origin can
fill with what it was sent.

`fetch_key_set_over_https` is the production `KeySetFetch` of
`webauth.jwt_verification` and `fetch_provider_metadata_over_https` the production
`ProviderMetadataFetch` of `webauth.oidc`; the private `post_form_over_https` is the transport
under the production `TokenRequestPost`, which `webauth.oidc_transport` fits to that port.
"""

from __future__ import annotations

from webauth.https_client._client import (
    ExchangeFailure,
    KeySetFetchError,
    ProviderMetadataFetchError,
    fetch_key_set_over_https,
    fetch_provider_metadata_over_https,
    https_url_rule,
    is_https_url,
)

__all__ = [
    "ExchangeFailure",
    "KeySetFetchError",
    "ProviderMetadataFetchError",
    "fetch_key_set_over_https",
    "fetch_provider_metadata_over_https",
    "https_url_rule",
    "is_https_url",
]
