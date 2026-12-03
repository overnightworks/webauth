"""Raw ASGI middleware: reject requests exceeding their body size budget."""

from __future__ import annotations

__all__ = [
    "RequestBodyTooLarge",
]


class RequestBodyTooLarge(Exception):
    """A streamed request body passed its limit.

    The body-size middleware answers 413 when the response has not started and
    raises this to the server when it has. It is deliberately not a
    `WebAuthError`: it travels out of the host's route back to the middleware, and
    a host's catch-all for `WebAuthError` must not answer before the middleware does.
    """
