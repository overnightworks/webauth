"""The start, callback, logout, back-channel logout and session-probe routes of signing in
through an OpenID Connect issuer.

``WebAuth.install`` registers the routes on the host's ``FastAPI`` app. The start, callback and
logout routes are synchronous and run in the threadpool; the back-channel route reads its body
on the event loop and then makes one worker-thread call. Configuration comes from the installed
``WebAuthConfig``, and the library adds no middleware. The callback writes one line for its
outcome, ``sign_in.refused`` or ``sign_in.completed``.

The callback exchanges the code and verifies the ID token outside any
transaction, decides admission without writing, and then enters one
``SignInTransaction`` for the account and the session. The session cookie is
issued only after that transaction's exit returned.

The logout route ends the session the request's cookie names, reading its ID token before
deleting the row, and answers a ``no-store`` HTML page, in the language and with the
button label of the host's ``logout_page_text`` (a ``LogoutPageText``, read from the
request: the page's ``<html lang>``, title and button), under its own Content-Security-Policy
that posts the client ID, the configured ``post_logout_redirect_uri`` and the ID token hint to
the end-session endpoint, submits itself and clears the session cookie. An expired row that
still stands is read too, and neither renewed nor admitted. The page needs no outbound call,
so the person is signed out of the app even when the issuer is down. A request without a
usable session, or whose row holds no ID token (stored before the host held them, or opened
with ``keeps_id_token=False``), still reaches the issuer, which asks the person once. The
session's stored refresh token goes to the issuer nowhere, and the security-headers
middleware leaves the page's policy and ``Cache-Control`` in place, so no host policy needs a
source for the issuer.

The logout route answers ``POST`` only, and the origin check protects it: it
runs on mutating methods alone, so the host never lists the path in
``CsrfPolicy.exempt``. A single-page app logs out by a top-level form ``POST`` to
the route. The route needs no ``current_user`` dependency, so a request without a
session still reaches the issuer. It enters one ``SignInTransaction``, only when the
request's cookie names a session, and never commits. A failure in the route, in the
transaction or in the host's callables answers the route's plain 500: no page is
sent and no cookie is cleared; a ``StoreUnavailableError`` answers 503 with ``Retry-After`` instead,
and is not raised. Under a host whose transaction rolls back, the session
stands and a retry ends it with its hint; under per-call persistence or an uncertain
commit, the row and its ID token may already be gone, and a retry still reaches the
issuer's end-session page, without the hint.

The back-channel route is the issuer's back-channel logout, registered for ``POST`` only. The
issuer posts one URL-encoded form with one non-empty ``logout_token`` when a person's session
at the issuer ends. The route answers in this order:

1. A declared ``Content-Length`` over the back-channel limit gets 413 from the body-size
   middleware the installer configures before the body is read.
2. The body is read outside every catch, so a streamed oversized body gets 413.
3. A request that is not one form with exactly one non-empty ``logout_token``, or whose token
   does not verify, gets an empty 400. The token is verified before the transaction, so a
   refusal enters none.
4. 200 only after a clean exit of the one ``SignInTransaction`` entry, in which a subject
   with an account loses every session in every browser and one ``BACKCHANNEL_LOGOUT`` event
   with ``actor_id=None`` is recorded when at least one session ended. A subject without an
   account is accepted and provisions nothing. The route clears no cookie and calls no
   issuer endpoint beyond the key fetch of verification.
5. Any exception in the verification, a store, the audit sink or the exit gets an empty 400 and
   is then re-raised, except a ``StoreUnavailableError``, which gets the 400 and is not re-raised.

The host's transaction rolls back when the block raises, also when the audit sink fails after
the deletion, and commits only for an accepted token. A per-call host keeps the sessions
ended before the failure and emits no event again.

The session probe at ``SignInPaths.session_path`` answers ``GET`` with an empty 204 once the
session gate admitted the request's cookie session, so a refusal (the gate's 401, or its 503 on
a store outage) never reaches it. It is mounted only on a host built with a session gate and with
``SignInPaths.session`` left ``True``, reads no bearer credential, and the gate never redirects
it.

The route is open to anyone who can reach it, and the token is its only control: the host lets
the issuer reach it over an internal network alone, never the public route (tunnel, CDN,
access proxy). Only the exact path is exempt from the origin check and the rate limit.
"""

from __future__ import annotations

from webauth._sign_in_paths import SignInPaths
from webauth.sign_in_routes._routes import LogoutPageText, RefusalPage, SignInRefusal

__all__ = [
    "LogoutPageText",
    "RefusalPage",
    "SignInPaths",
    "SignInRefusal",
]
