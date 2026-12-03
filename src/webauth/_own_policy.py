"""The values the answers that carry their own security policy share.

The header an answer carries to keep its own Content-Security-Policy and Cache-Control is shared by
the page that sets it and the security-headers middleware that drops it; `NO_STORE` is the
Cache-Control value those answers and the sessions set, and `inline_text_hash` the source that
admits an inline script or style under a Content-Security-Policy.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Final

__all__ = ["NO_STORE", "OWN_POLICY_HEADER", "OWN_POLICY_HEADER_VALUE", "inline_text_hash"]

OWN_POLICY_HEADER: Final = "webauth-own-policy"
OWN_POLICY_HEADER_VALUE: Final = "1"
NO_STORE: Final = "no-store"


def inline_text_hash(text: str) -> str:
    """The bare hash source (``sha256-<base64>``) that admits ``text`` as inline script or style."""
    return f"sha256-{base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()}"
