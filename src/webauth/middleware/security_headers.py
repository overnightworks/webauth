"""Security headers -- CSP, HSTS, and the cacheability of a response."""

from __future__ import annotations

from typing import Final

__all__ = [
    "CONTENT_TYPE_OPTIONS",
    "FRAME_OPTIONS",
    "REFERRER_POLICY",
    "STRICT_TRANSPORT_SECURITY",
]

CONTENT_TYPE_OPTIONS: Final = "nosniff"
FRAME_OPTIONS: Final = "DENY"
REFERRER_POLICY: Final = "strict-origin-when-cross-origin"
STRICT_TRANSPORT_SECURITY: Final = "max-age=31536000; includeSubDomains"
