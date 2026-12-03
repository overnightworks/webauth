"""The accounts, sessions and sign-in transaction of a host that runs one worker.

Everything lives in the memory of this process: one worker only, and a restart
forgets every account and session. A host with more than one worker, or one that
must keep its sessions across a restart, implements the ports over its database.

`SingleProcessStores` builds the three adapters over one re-entrant guard and
one set of tables, so a session and its account are both there or both gone for
every reader. The library never imports this module; the host wires it.
"""

from __future__ import annotations

from webauth.single_process_stores._stores import (
    SingleProcessAccountStore,
    SingleProcessSessionStore,
    SingleProcessSignInTransaction,
    SingleProcessStores,
    StoredAccount,
    StoredSession,
)

__all__ = [
    "SingleProcessAccountStore",
    "SingleProcessSessionStore",
    "SingleProcessSignInTransaction",
    "SingleProcessStores",
    "StoredAccount",
    "StoredSession",
]
