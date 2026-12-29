"""The accounts, sessions and sign-in transaction of a host's tests, kept in one process's memory.

A restart forgets every account and session, and every entry copies both tables, so this serves
tests, not a deployment. `SingleProcessStores` builds the three adapters over one re-entrant guard
and one set of tables, so a session and its account are both there or both gone for every reader.
"""

from __future__ import annotations

import threading
from contextlib import AbstractContextManager, ExitStack
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

from webauth.ports import DeferredAudit, SessionSummary, SignInStores
from webauth.sessions import whole_second_at

if TYPE_CHECKING:
    from datetime import datetime
    from types import TracebackType

    from pydantic import SecretStr

    from webauth.ports import AccountKind, AccountTheme, AuditSink

__all__ = [
    "SingleProcessAccountStore",
    "SingleProcessSessionStore",
    "SingleProcessSignInTransaction",
    "SingleProcessStores",
    "StoredAccount",
    "StoredSession",
]


@dataclass(frozen=True)
class StoredAccount:
    id: str
    username: str
    role: str
    kind: AccountKind


@dataclass(frozen=True)
class StoredSession:
    id: str = field(repr=False)
    user: StoredAccount
    created_at: datetime
    expires_at: datetime
    refresh_token: SecretStr | None
    id_token: SecretStr | None = field(repr=False)
    account_language: str | None
    account_theme: AccountTheme | None


@dataclass(frozen=True)
class _SessionRow:
    id: str = field(repr=False)
    subject: str
    created_at: datetime
    expires_at: datetime
    refresh_token: SecretStr | None
    id_token: SecretStr | None = field(repr=False)
    account_language: str | None
    account_theme: AccountTheme | None


@dataclass(frozen=True)
class _Snapshot:
    accounts: dict[str, StoredAccount]
    rows: dict[str, _SessionRow]


class Tables:
    """The accounts and session rows of one process, and the guard every access takes."""

    def __init__(self) -> None:
        self.guard: threading.RLock = threading.RLock()
        self.accounts: dict[str, StoredAccount] = {}
        self.rows: dict[str, _SessionRow] = {}

    def snapshot(self) -> _Snapshot:
        with self.guard:
            return _Snapshot(accounts=dict(self.accounts), rows=dict(self.rows))

    def restore(self, snapshot: _Snapshot) -> None:
        with self.guard:
            self.accounts = dict(snapshot.accounts)
            self.rows = dict(snapshot.rows)

    def drop_expired(self, now: datetime) -> int:
        whole_seconds_now = whole_second_at(now.timestamp())
        expired = [
            session_id
            for session_id, row in self.rows.items()
            if row.expires_at < whole_seconds_now
        ]
        for session_id in expired:
            del self.rows[session_id]
        return len(expired)

    def sessions_of(self, subject: str, *, newest_first: bool = False) -> list[_SessionRow]:
        return sorted(
            (row for row in self.rows.values() if row.subject == subject),
            key=lambda row: row.created_at,
            reverse=newest_first,
        )

    def remove_sessions_of(self, subject: str) -> int:
        rows = self.sessions_of(subject)
        for row in rows:
            del self.rows[row.id]
        return len(rows)


def _joined(row: _SessionRow, user: StoredAccount) -> StoredSession:
    return StoredSession(
        id=row.id,
        user=user,
        created_at=row.created_at,
        expires_at=row.expires_at,
        refresh_token=row.refresh_token,
        id_token=row.id_token,
        account_language=row.account_language,
        account_theme=row.account_theme,
    )


class _TableAdapter:
    """An adapter over one set of tables, the one its host's other adapters read and write."""

    def __init__(self, tables: Tables) -> None:
        self._tables = tables


class _AccountBackedAdapter(_TableAdapter):
    """An adapter over the account store it is given and that store's tables."""

    def __init__(self, accounts: SingleProcessAccountStore) -> None:
        super().__init__(accounts._tables)
        self._accounts = accounts


class SingleProcessAccountStore(_TableAdapter):
    """Accounts keyed by the issuer's subject and compared exactly.

    `create_for_subject` never raises `UsernameTakenError`: the username is for
    display, and the trusted issuer decides who a subject is. It owns the tables
    that `SingleProcessSessionStore` and the transaction share with it.
    """

    def __init__(self) -> None:
        super().__init__(Tables())

    def get(self, user_id: str) -> StoredAccount | None:
        with self._tables.guard:
            return self._tables.accounts.get(user_id)

    def create_for_subject(
        self, subject: str, username: str, role: str, kind: AccountKind
    ) -> StoredAccount:
        account = StoredAccount(id=subject, username=username, role=role, kind=kind)
        with self._tables.guard:
            self._tables.accounts[subject] = account
        return account

    def set_role(self, user_id: str, role: str) -> StoredAccount:
        with self._tables.guard:
            current = self._tables.accounts[user_id]
            account = StoredAccount(
                id=current.id,
                username=current.username,
                role=role,
                kind=current.kind,
            )
            self._tables.accounts[user_id] = account
        return account

    def set_kind(self, user_id: str, kind: AccountKind) -> StoredAccount:
        with self._tables.guard:
            current = self._tables.accounts[user_id]
            account = StoredAccount(
                id=current.id,
                username=current.username,
                role=current.role,
                kind=kind,
            )
            self._tables.accounts[user_id] = account
        return account

    def remove(self, user_id: str) -> int:
        """Remove the account with every session of it and return how many sessions ended."""
        with self._tables.guard:
            self._tables.accounts.pop(user_id, None)
            return self._tables.remove_sessions_of(user_id)


class SingleProcessSessionStore(_AccountBackedAdapter):
    """Sessions; each record answers its account from the account store, as a join would.

    `load` returns an expired row as the port says; the gate decides expiry.
    It shares the tables of the account store it is given.
    """

    def create(
        self,
        user_id: str,
        *,
        session_id: str,
        now: datetime,
        expires_at: datetime,
        refresh_token: SecretStr | None,
        id_token: SecretStr | None,
        account_language: str | None,
        account_theme: AccountTheme | None,
    ) -> StoredSession:
        """Store the session under `session_id`, raising when a session holds it already, and
        drop every session expired at `now`."""
        row = _SessionRow(
            id=session_id,
            subject=user_id,
            created_at=now,
            expires_at=expires_at,
            refresh_token=refresh_token,
            id_token=id_token,
            account_language=account_language,
            account_theme=account_theme,
        )
        with self._tables.guard:
            user = self._tables.accounts[user_id]
            if session_id in self._tables.rows:
                raise ValueError("Session id is already stored")
            self._tables.drop_expired(now)
            self._tables.rows[row.id] = row
        return _joined(row, user)

    def load(self, session_id: str) -> StoredSession | None:
        with self._tables.guard:
            row = self._tables.rows.get(session_id)
            if row is None:
                return None
            return _joined(row, self._tables.accounts[row.subject])

    def touch(self, session_id: str, *, expires_at: datetime) -> bool:
        with self._tables.guard:
            row = self._tables.rows.get(session_id)
            if row is None:
                return False
            self._tables.rows[session_id] = replace(row, expires_at=expires_at)
            return True

    def replace_refresh_token(self, session_id: str, *, refresh_token: SecretStr) -> bool:
        with self._tables.guard:
            row = self._tables.rows.get(session_id)
            if row is None:
                return False
            self._tables.rows[session_id] = replace(row, refresh_token=refresh_token)
            return True

    def replace_account_theme(self, session_id: str, *, account_theme: AccountTheme | None) -> bool:
        with self._tables.guard:
            row = self._tables.rows.get(session_id)
            if row is None:
                return False
            self._tables.rows[session_id] = replace(row, account_theme=account_theme)
            return True

    def delete(self, session_id: str) -> None:
        with self._tables.guard:
            self._tables.rows.pop(session_id, None)

    def delete_for_user(self, user_id: str) -> int:
        """End every session of the account, keep the account, and return how many ended."""
        with self._tables.guard:
            return self._tables.remove_sessions_of(user_id)

    def prune_overflow(self, user_id: str, keep_newest: int) -> None:
        with self._tables.guard:
            for row in self._tables.sessions_of(user_id, newest_first=True)[keep_newest:]:
                del self._tables.rows[row.id]

    def delete_expired(self, now: datetime) -> int:
        """Remove the sessions expired at `now` and return how many went."""
        with self._tables.guard:
            return self._tables.drop_expired(now)

    def summaries_for_user(self, user_id: str) -> tuple[SessionSummary, ...]:
        """The account's sessions oldest first, equal `created_at` in one stable order."""
        with self._tables.guard:
            return tuple(
                SessionSummary(
                    started_at=row.created_at,
                    expires_at=row.expires_at,
                    account_language=row.account_language,
                    account_theme=row.account_theme,
                    holds_refresh_token=row.refresh_token is not None,
                    holds_id_token=row.id_token is not None,
                )
                for row in self._tables.sessions_of(user_id)
            )


class SingleProcessSignInTransaction(_AccountBackedAdapter):
    """One sign-in entry at a time; a block that raises leaves both stores as they were at entry.

    An entry holds the guard from its enter to its exit, so no other thread
    reads or writes either store in between and the rollback undoes only the
    entry's own writes. The audit events reach the sink as the block's last
    step, so a sink that fails rolls the entry back too. Each entry copies both
    tables, so its cost grows with the number of stored accounts and sessions.
    It takes the account store from the session store it is given, so both
    stores always share one set of tables.
    """

    def __init__(self, sessions: SingleProcessSessionStore, *, audit: AuditSink) -> None:
        super().__init__(sessions._accounts)
        self._sessions = sessions
        self._audit = audit

    def __call__(self) -> AbstractContextManager[SignInStores]:
        return _SignInEntry(self._tables, self._accounts, self._sessions, self._audit)


class _SignInEntry:
    """One entry into the transaction; it takes the guard on enter and gives it back on exit."""

    def __init__(
        self,
        tables: Tables,
        accounts: SingleProcessAccountStore,
        sessions: SingleProcessSessionStore,
        audit: AuditSink,
    ) -> None:
        self._tables = tables
        self._accounts = accounts
        self._sessions = sessions
        self._audit = audit
        self._deferred = DeferredAudit()
        self._held = ExitStack()
        self._snapshot: _Snapshot
        self._entered = False

    def __enter__(self) -> SignInStores:
        if self._entered:
            message = "A sign-in entry is entered once; ask the transaction for a new one"
            raise RuntimeError(message)
        self._entered = True
        self._held.enter_context(self._tables.guard)
        try:
            self._snapshot = self._tables.snapshot()
        except BaseException:
            self._held.close()
            raise
        return SignInStores(accounts=self._accounts, sessions=self._sessions, audit=self._deferred)

    def __exit__(
        self,
        exception_type: type[BaseException] | None,
        _exception: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        with self._held:
            if exception_type is not None:
                self._tables.restore(self._snapshot)
                return
            try:
                self._deferred.flush_to(self._audit)
            except BaseException:
                self._tables.restore(self._snapshot)
                raise


class SingleProcessStores:
    """The account store, the session store and the sign-in transaction over one set of tables.

    The host passes its own `AuditSink`; webauth ships none. Pass
    `transaction` to `WebAuth.build` as `stores.sign_in` and
    `lambda: nullcontext(stores.sessions)` as `stores.sessions`.
    """

    def __init__(self, *, audit: AuditSink) -> None:
        self.accounts: SingleProcessAccountStore = SingleProcessAccountStore()
        self.sessions: SingleProcessSessionStore = SingleProcessSessionStore(self.accounts)
        self.transaction: SingleProcessSignInTransaction = SingleProcessSignInTransaction(
            self.sessions, audit=audit
        )
