"""The steps of signing a person in, and the issuer's logout, behind the sign-in routes.

``webauth.sign_in_routes`` serves the start, callback, logout and back-channel logout routes
over these private steps. The start step hands the browser the pending login in a signed
cookie of its own, one per login, so two tabs never overwrite each other. The
callback consumes exactly the cookie its state names and clears it on every
outcome; together with the issuer's one-time code, that makes a pending login
single-use. There is no server-side store, so this is not a replay store: a copy
of the cookie taken before the callback is stopped by the issuer refusing the
spent code, not by webauth.

The host's store is bound to one issuer — the ``issuer`` of its
``OidcClientConfig`` — and an account it provisions has the issuer's subject
as its ``id``. Moving to another issuer is therefore a migration of the
host's accounts, never a configuration change. This module builds on
``webauth.oidc``.

Admission runs inside the host's ``SignInTransaction`` and never commits: the host's
exit commits or rolls back, and a refusal writes nothing. Who gets in, and when a
change of group takes effect, is in ``docs/host-contract.md``, "What every app gets".

After the callback admits an account, ``webauth.sessions`` runs one ``SignInTransaction`` that
ends the session the request's cookie names, prunes the account to a cap, and creates its new
session, holding the login's refresh token and, when the host logs out, its ID token (the browser
keeps none), at the configured clock's instant, never committing; the cookie is issued only
after the transaction's exit returned.

The logout route's step ends the session the request's cookie names, if any, in one
``SignInTransaction`` entry and answers a page that posts the ID token hint to the issuer's
end-session endpoint, clearing the session cookie. It makes no outbound call and never
commits, so the person is signed out of the app even when the issuer is down, and a request
without a usable session still reaches the issuer. A forged, oversized or duplicated cookie
counts as missing: it ends no stored session, which leaves a duplicated cookie's session until
it expires, while the browser's own cookies are still cleared.

The step reads the login's ID token from the session row before it deletes the row and
passes it to the issuer as ``id_token_hint``, so the issuer ends its session without asking
the person to confirm. The hint is never decoded or verified here and is no credential;
without a row to read (ended, swept, pruned or stored before the host held ID tokens) the
issuer asks.

The back-channel logout route's step is the issuer's back-channel logout: it reads the
form body (one non-empty ``logout_token`` field, as the issuer posts it) and
verifies the Logout Token before entering the transaction, then, in one ``SignInTransaction``
entry, ends every session of the account the token's subject names, and records one
``BACKCHANNEL_LOGOUT`` event when a session ended. A subject without an account
is accepted and provisions nothing. It never commits, clears a cookie or calls the issuer;
a store or audit failure propagates so the host's transaction can roll back.

The production ``TokenRequestPost`` is ``webauth.oidc_transport``'s, not this
module's.
"""

from __future__ import annotations

from webauth.oidc_login._steps import (
    AccessTokenRefusal,
    AccessTokenRefusalReason,
    current_groups,
    fresh_access_token,
)

__all__ = [
    "AccessTokenRefusal",
    "AccessTokenRefusalReason",
    "current_groups",
    "fresh_access_token",
]
