"""Which peers may name a client, and the client identity that follows from it."""

from __future__ import annotations

from webauth.proxies._trust import TrustedProxies, client_address, request_is_https

__all__ = [
    "TrustedProxies",
    "client_address",
    "request_is_https",
]
