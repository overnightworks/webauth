"""The session a host opens after its own proof, and the sign-out that ends it.

For an app the operator ruled off the OpenID Connect provider, built with ``oidc=None``: the host
checks who someone is itself, then ``open_session`` gives the account a session and ``end_session``
takes it back. webauth runs no proof and stores no device binding. Both functions are synchronous
and enter the ``SignInTransaction`` of the installed ``WebAuth``; call them from a worker thread or
a plain ``def`` route, never on the event loop and never inside a transaction the host holds open
over the same stores, and from a state-changing route, never a GET. On a handle built with OpenID
Connect both raise ``RuntimeError``: such a host signs in through its callback and out through its
logout.

The OpenID Connect callback and logout route run the same private bodies, so the sequence of
opening and ending a session exists once. Nothing here commits: the host's transaction does.

`whole_second_at` is the instant the session gate reads for a clock's timestamp, so an adapter that
compares expiry against the clock reads it the same way.
"""

from __future__ import annotations

from webauth._session_admission import whole_second_at
from webauth.sessions._opener import end_session, new_session_id, open_session

__all__ = [
    "end_session",
    "new_session_id",
    "open_session",
    "whole_second_at",
]
