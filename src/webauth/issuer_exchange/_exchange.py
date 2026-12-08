"""What an issuer-document exchange raises, and how much it may bring back."""

from __future__ import annotations

from enum import StrEnum

from webauth import WebAuthError
from webauth._validation import HTTPS_URL_WORDING

__all__ = [
    "ExchangeFailure",
    "KeySetFetchError",
    "ProviderMetadataFetchError",
]

MAX_KEY_SET_BYTES = 64 * 1024


class DocumentFetchError(WebAuthError):
    """A document could not be fetched.

    `failure` names why when the exchange itself failed; it is `None` when the
    origin answered with a status other than 200."""

    def __init__(self, message: str, failure: ExchangeFailure | None = None) -> None:
        super().__init__(message)
        self.failure = failure


class KeySetFetchError(DocumentFetchError):
    """The key set could not be fetched: refused, timed out, redirected, or broken off."""


class ProviderMetadataFetchError(DocumentFetchError):
    """The provider metadata could not be fetched: refused, timed out, redirected,
    broken off, or past its size limit."""


class ExchangeFailure(StrEnum):
    """Why an HTTPS exchange brought back no usable answer, in words this
    module owns."""

    NOT_AN_HTTPS_URL = f"refusing the request: not {HTTPS_URL_WORDING}"
    UNREACHABLE = "the origin could not be reached"
    TLS_FAILED = "the TLS handshake with the origin failed or its certificate is not trusted"
    TIMED_OUT = "the origin did not answer within the timeout"
    BROKEN_OFF = "the HTTP exchange with the origin broke off"
    REDIRECTED = "the origin answered with a redirect, which is never followed"
    TOO_LARGE = "the origin's answer exceeds its size limit"
