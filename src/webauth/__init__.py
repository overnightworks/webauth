"""OpenID Connect login for FastAPI applications, with sessions, CSRF and rate limits.

Owns sessions the store decides on every request, HMAC-signed cookies, CSRF, admin
checks over the stored roles "admin" and "user", rate limits, and the audit events they
raise, all through the host ports in `webauth.ports`.
The user model, schema, transaction boundaries and HTTP
routes stay with the host application, and so does every response but the
library's own refusals and its 500. A host may take the answers of a SvelteKit static build
from `webauth.page_shell`.

The library persists nothing itself: its core holds no schema and no ORM, and the
`.importlinter` contracts confine SQLAlchemy to the optional `webauth.postgres`.
"""

__version__ = "0.47.0"

__all__ = ["WebAuthError", "__version__"]


class WebAuthError(Exception):
    """The common base of the operational exceptions the library's public API raises.

    ``RequestBodyTooLarge`` is not a ``WebAuthError`` on purpose, so a host's
    ``WebAuthError`` handler cannot answer in place of the 413.
    """
