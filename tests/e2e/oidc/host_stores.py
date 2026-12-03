"""The durable state of the proof's host: the suite's in-memory stores, or, for the bearer phase,
the ``postgres`` extra's stores over a real database together with the people holdings.

Both answer the same questions of the host: its sign-in transaction, the session transactions of
its routes and of its background reads, and the counts the observer reports."""

from __future__ import annotations

import contextlib
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from typing import Any, Protocol

from sqlalchemy import Column, Integer, MetaData, Table, Text, delete, func, insert, select
from sqlalchemy.engine import Engine

from webauth.ports import (
    ErasureIncomplete,
    HeldExport,
    KindCount,
    PersonCounts,
    SessionRecordStore,
    SessionRenewalStore,
    SignInStores,
    SignInTransaction,
)
from webauth.postgres import PostgresSessionStore, database_errors_as_store_errors, stored_key

NOTES_KIND = "notes"
ACCOUNTS_KIND = "accounts"


class HostStores(Protocol):
    """What the host asks of its durable state."""

    sign_in: SignInTransaction

    def session_transaction(self) -> AbstractContextManager[SessionRecordStore]:
        """The entry of ``stores.sessions``, keyed by the raw session id."""
        ...

    def background_session_transaction(self) -> AbstractContextManager[SessionRenewalStore]:
        """The entry of the background reads, keyed by ``background_key``."""
        ...

    def background_key(self, session_id: str) -> str:
        """The key a background read finds the session by."""
        ...

    def refresh_token_of(self, session_id: str) -> str | None:
        """The refresh token the session stores now."""
        ...

    def counts(self) -> dict[str, Any]:
        """The accounts, privileged accounts, sessions, account events and notes held."""
        ...

    def close(self) -> None: ...


class InMemoryStores:
    """The suite's in-memory stores, one write lock around every sign-in."""

    def __init__(self, arrangement: Any) -> None:
        self._member_role = arrangement.accounts.MEMBER_ROLE
        self.lock = arrangement.accounts.WriteLockInMemory()
        self.accounts = arrangement.accounts.UsersInMemory(lock=self.lock)
        self.sessions = arrangement.sessions.SessionRecordsInMemory(
            users=self.accounts, lock=self.lock
        )
        self.audit = arrangement.webauth.RecordingAuditSink()
        self.sign_in: SignInTransaction = self._sign_in

    @contextmanager
    def _sign_in(self) -> Iterator[SignInStores]:
        with self.lock.hold(), self.sessions.transaction():
            yield SignInStores(self.accounts, self.sessions, self.audit)

    def session_transaction(self) -> AbstractContextManager[SessionRecordStore]:
        return self.sessions.in_transaction()

    def background_session_transaction(self) -> AbstractContextManager[SessionRenewalStore]:
        return self.sessions.in_transaction()

    def background_key(self, session_id: str) -> str:
        return session_id

    def refresh_token_of(self, session_id: str) -> str | None:
        record = self.sessions.load(session_id)
        if record is None or record.refresh_token is None:
            return None
        return record.refresh_token.get_secret_value()

    def counts(self) -> dict[str, Any]:
        return {
            "accounts": len(self.accounts.list()),
            "privileged_accounts": sum(
                user.role != self._member_role for user in self.accounts.list()
            ),
            "sessions": self.sessions.count_active(),
            "account_events": len(self.audit.account_events),
            "notes": 0,
        }

    def close(self) -> None:
        """Nothing is held outside memory."""


class PersonNotes:
    """The people holdings of the proof's host: one table of notes, and the person's account."""

    def __init__(self, engine: Engine, accounts: Table) -> None:
        self._engine = engine
        self._accounts = accounts
        metadata = MetaData()
        self.table = self._notes_table(metadata)
        metadata.create_all(engine)

    @staticmethod
    def _notes_table(metadata: MetaData) -> Table:
        return Table(
            NOTES_KIND,
            metadata,
            Column("id", Integer, primary_key=True, autoincrement=True),
            Column("subject", Text, nullable=False),
            Column("text", Text, nullable=False),
        )

    def add(self, subject: str, text: str) -> None:
        with self._engine.begin() as connection:
            connection.execute(insert(self.table).values(subject=subject, text=text))

    def export(self, subject: str) -> HeldExport:
        with self._engine.connect() as connection:
            texts = connection.execute(
                select(self.table.c.text).where(self.table.c.subject == subject).order_by("id")
            ).scalars()
            return HeldExport(data={NOTES_KIND: list(texts)}, withheld=())

    def census(self, subject: str) -> PersonCounts:
        notes = select(func.count()).select_from(self.table).where(self.table.c.subject == subject)
        accounts = (
            select(func.count()).select_from(self._accounts).where(self._accounts.c.id == subject)
        )
        with self._engine.connect() as connection:
            return self._counted(
                connection.execute(notes).scalar_one(), connection.execute(accounts).scalar_one()
            )

    @contextmanager
    def stop_work(self, subject: str) -> Iterator[tuple[KindCount, ...]]:  # noqa: ARG002
        """The host runs no work of its own for a person."""
        yield ()

    def erase(self, subject: str) -> PersonCounts | ErasureIncomplete:
        with self._engine.begin() as connection:
            notes = connection.execute(delete(self.table).where(self.table.c.subject == subject))
            accounts = connection.execute(
                delete(self._accounts).where(self._accounts.c.id == subject)
            )
        return self._counted(notes.rowcount, accounts.rowcount)

    @staticmethod
    def _counted(notes: int, accounts: int) -> PersonCounts:
        return PersonCounts(
            kinds=(KindCount(NOTES_KIND, notes), KindCount(ACCOUNTS_KIND, accounts)),
            affects_others=(),
        )


class PostgresStores:
    """The ``postgres`` extra's stores over a schema this world owns, and its notes."""

    def __init__(self, arrangement: Any, url: str) -> None:
        self._arrangement = arrangement.postgres
        self._schema = contextlib.ExitStack()
        location = self._schema.enter_context(self._arrangement.a_schema_of_its_own(url))
        self._host = self._arrangement.PostgresHost(location)
        self.sign_in: SignInTransaction = self._host.transaction
        self.notes = PersonNotes(self._host.engine, self._host.tables.accounts)
        self._member_role = arrangement.accounts.MEMBER_ROLE

    @contextmanager
    def session_transaction(self) -> Iterator[SessionRecordStore]:
        host = self._host
        with database_errors_as_store_errors(), host.engine.begin() as connection:
            yield PostgresSessionStore(
                connection,
                self._arrangement.PostgresAccountStore(connection, host.tables.accounts),
                host.tables.sessions,
            )

    def background_session_transaction(self) -> AbstractContextManager[SessionRenewalStore]:
        return self._arrangement.HostStoredKeyTransaction(self._host.engine, self._host.tables)()

    def background_key(self, session_id: str) -> str:
        return stored_key(session_id)

    def refresh_token_of(self, session_id: str) -> str | None:
        with self.session_transaction() as sessions:
            record = sessions.load(session_id)
        if record is None or record.refresh_token is None:
            return None
        return record.refresh_token.get_secret_value()

    def counts(self) -> dict[str, Any]:
        tables = self._host.tables
        with self._host.engine.connect() as connection:
            return {
                "accounts": self._host.count_rows(tables.accounts),
                "privileged_accounts": connection.execute(
                    select(func.count())
                    .select_from(tables.accounts)
                    .where(tables.accounts.c.role != self._member_role)
                ).scalar_one(),
                "sessions": self._host.count_rows(tables.sessions),
                "account_events": len(self._host.audit.account_events),
                "notes": self._host.count_rows(self.notes.table),
            }

    def close(self) -> None:
        self._host.close()
        self._schema.close()
