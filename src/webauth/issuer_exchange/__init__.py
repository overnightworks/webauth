"""What an exchange with an issuer's documents raises.

`KeySetFetchError` and `ProviderMetadataFetchError` are what the production fetches of
`webauth.https_client` raise and what a host's own fetch may raise; `failure` names
why with an `ExchangeFailure` when the exchange itself failed. The verifier and the relying
party, which send nothing themselves, and `webauth.testing` share these names without
importing the HTTPS client that raises them.
"""

from __future__ import annotations

from webauth.issuer_exchange._exchange import (
    ExchangeFailure,
    KeySetFetchError,
    ProviderMetadataFetchError,
)

__all__ = [
    "ExchangeFailure",
    "KeySetFetchError",
    "ProviderMetadataFetchError",
]
