"""The adapters the store contract kit is proven with: one broken builder per check, and the
file-lock adapter beside its lockless twin for the cross-process check."""

from __future__ import annotations

import fcntl
import unicodedata
import uuid
from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path

from pydantic import SecretStr

from tests.support.account_arrangement import RecordingAuditSink, UsersInMemory
from tests.support.session_store_arrangement import SessionRecordsInMemory
from webauth.ports import (
    AccountKind,
    AccountTheme,
    SessionSummary,
    SignInStores,
    SignInTransaction,
    UsernameTakenError,
)
from webauth.testing.single_process_stores import (
    SingleProcessAccountStore,
    SingleProcessSessionStore,
    SingleProcessSignInTransaction,
    SingleProcessStores,
    StoredAccount,
    StoredSession,
)
from webauth.testing.store_contract import StoreAdapter

_UUID_LENGTH = 36
_SIGN_IN_SESSION_ID_LENGTH = 43


def a_single_process_adapter() -> StoreAdapter:
    """Passes every in-process check; its other-process transaction takes no lock, so it fails the
    cross-process check."""
    stores = SingleProcessStores(audit=RecordingAuditSink())
    return StoreAdapter(
        accounts=stores.accounts,
        sessions=stores.sessions,
        transaction=stores.transaction,
        transaction_in_another_process=LocklessTransactionFactory(),
    )


def an_adapter_over_the_suites_doubles() -> StoreAdapter:
    """The doubles most tests arrange through, without their write lock: with one, every call
    outside a held lock is refused by design."""
    users = UsersInMemory()
    sessions = SessionRecordsInMemory(users=users)

    @contextmanager
    def transaction() -> Generator[SignInStores]:
        yield SignInStores(users, sessions, RecordingAuditSink())

    return StoreAdapter(
        accounts=users,
        sessions=sessions,
        transaction=transaction,
        transaction_in_another_process=LocklessTransactionFactory(),
    )


def _adapter_over(
    accounts: SingleProcessAccountStore, sessions: SingleProcessSessionStore
) -> StoreAdapter:
    return StoreAdapter(
        accounts=accounts,
        sessions=sessions,
        transaction=SingleProcessSignInTransaction(sessions, audit=RecordingAuditSink()),
        transaction_in_another_process=LocklessTransactionFactory(),
    )


class MintsItsOwnSessionId(SingleProcessSessionStore):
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
        return super().create(
            user_id,
            session_id=f"minted-{uuid.uuid4().hex}",
            now=now,
            expires_at=expires_at,
            refresh_token=refresh_token,
            id_token=id_token,
            account_language=account_language,
            account_theme=account_theme,
        )


class OverwritesAStoredSession(SingleProcessSessionStore):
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
        self.delete(session_id)
        return super().create(
            user_id,
            session_id=session_id,
            now=now,
            expires_at=expires_at,
            refresh_token=refresh_token,
            id_token=id_token,
            account_language=account_language,
            account_theme=account_theme,
        )


class ChangesTheStoredRowThenRefuses(SingleProcessSessionStore):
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
        stored = super().load(session_id)
        if stored is not None:
            self.delete(session_id)
            super().create(
                stored.user.id,
                session_id=session_id,
                now=stored.created_at,
                expires_at=expires_at,
                refresh_token=stored.refresh_token,
                id_token=stored.id_token,
                account_language=stored.account_language,
                account_theme=stored.account_theme,
            )
            message = "the session id is taken"
            raise RuntimeError(message)
        return super().create(
            user_id,
            session_id=session_id,
            now=now,
            expires_at=expires_at,
            refresh_token=refresh_token,
            id_token=id_token,
            account_language=account_language,
            account_theme=account_theme,
        )


class LoadsDeletedSessions(SingleProcessSessionStore):
    def __init__(self, accounts: SingleProcessAccountStore) -> None:
        super().__init__(accounts)
        self._last_seen: dict[str, StoredSession] = {}

    def load(self, session_id: str) -> StoredSession | None:
        session = super().load(session_id)
        if session is not None:
            self._last_seen[session_id] = session
        return session or self._last_seen.get(session_id)


class PrunesTheNewest(SingleProcessSessionStore):
    def __init__(self, accounts: SingleProcessAccountStore) -> None:
        super().__init__(accounts)
        self._created: dict[str, list[tuple[datetime, str]]] = {}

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
        session = super().create(
            user_id,
            session_id=session_id,
            now=now,
            expires_at=expires_at,
            refresh_token=refresh_token,
            id_token=id_token,
            account_language=account_language,
            account_theme=account_theme,
        )
        self._created.setdefault(user_id, []).append((now, session_id))
        return session

    def prune_overflow(self, user_id: str, keep_newest: int) -> None:
        oldest_first = sorted(self._created.get(user_id, []))
        for _created_at, session_id in oldest_first[keep_newest:]:
            self.delete(session_id)


class CountsOneSessionTooMany(SingleProcessSessionStore):
    def delete_for_user(self, user_id: str) -> int:
        return super().delete_for_user(user_id) + 1


class RemovesTheAccountOnDeleteForUser(SingleProcessSessionStore):
    def delete_for_user(self, user_id: str) -> int:
        ended = super().delete_for_user(user_id)
        self._tables.accounts.pop(user_id, None)
        return ended


class SummarisesNewestFirst(SingleProcessSessionStore):
    def summaries_for_user(self, user_id: str) -> tuple[SessionSummary, ...]:
        return super().summaries_for_user(user_id)[::-1]


class SummarisesWithNaiveInstants(SingleProcessSessionStore):
    def summaries_for_user(self, user_id: str) -> tuple[SessionSummary, ...]:
        return tuple(
            replace(
                summary,
                started_at=summary.started_at.replace(tzinfo=None),
                expires_at=summary.expires_at.replace(tzinfo=None),
            )
            for summary in super().summaries_for_user(user_id)
        )


class MovesATouchedSessionAfterItsPeers(SingleProcessSessionStore):
    def touch(self, session_id: str, *, expires_at: datetime) -> bool:
        touched = super().touch(session_id, expires_at=expires_at)
        if touched:
            rows = self._tables.rows
            rows[session_id] = rows.pop(session_id)
        return touched


class AnswersTrueForAMissingSession(SingleProcessSessionStore):
    def touch(self, session_id: str, *, expires_at: datetime) -> bool:
        super().touch(session_id, expires_at=expires_at)
        return True

    def replace_refresh_token(self, session_id: str, *, refresh_token: SecretStr) -> bool:
        super().replace_refresh_token(session_id, refresh_token=refresh_token)
        return True


class ForgetsTheTheme(SingleProcessSessionStore):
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
        return super().create(
            user_id,
            session_id=session_id,
            now=now,
            expires_at=expires_at,
            refresh_token=refresh_token,
            id_token=id_token,
            account_language=account_language,
            account_theme=None,
        )


class SummarisesWithoutTheTheme(SingleProcessSessionStore):
    def summaries_for_user(self, user_id: str) -> tuple[SessionSummary, ...]:
        return tuple(
            replace(summary, account_theme=None) for summary in super().summaries_for_user(user_id)
        )


class RewritesTheThemeOfEverySession(SingleProcessSessionStore):
    def replace_account_theme(self, session_id: str, *, account_theme: AccountTheme | None) -> bool:
        session = self.load(session_id)
        if session is None:
            return False
        for stored_id in list(self._tables.rows):
            super().replace_account_theme(stored_id, account_theme=account_theme)
        return True


class AnswersTrueForAMissingThemeRewrite(SingleProcessSessionStore):
    def replace_account_theme(self, session_id: str, *, account_theme: AccountTheme | None) -> bool:
        super().replace_account_theme(session_id, account_theme=account_theme)
        return True


class KeepsAThemeItShouldRemove(SingleProcessSessionStore):
    def replace_account_theme(self, session_id: str, *, account_theme: AccountTheme | None) -> bool:
        if account_theme is None:
            return self.load(session_id) is not None
        return super().replace_account_theme(session_id, account_theme=account_theme)


class RenewsTheSessionWithTheTheme(SingleProcessSessionStore):
    def replace_account_theme(self, session_id: str, *, account_theme: AccountTheme | None) -> bool:
        session = self.load(session_id)
        if session is not None:
            self.touch(session_id, expires_at=session.expires_at + timedelta(minutes=1))
        return super().replace_account_theme(session_id, account_theme=account_theme)


class DropsTheRefreshTokenWithTheTheme(SingleProcessSessionStore):
    def replace_account_theme(self, session_id: str, *, account_theme: AccountTheme | None) -> bool:
        stored = super().replace_account_theme(session_id, account_theme=account_theme)
        if stored:
            rows = self._tables.rows
            rows[session_id] = replace(rows[session_id], refresh_token=None)
        return stored


class FoldsSubjects(SingleProcessAccountStore):
    def __init__(self) -> None:
        super().__init__()
        self._stored_as: dict[str, str] = {}

    def create_for_subject(
        self, subject: str, username: str, role: str, kind: AccountKind
    ) -> StoredAccount:
        self._stored_as[_folded(subject)] = subject
        return super().create_for_subject(subject, username, role, kind)

    def get(self, user_id: str) -> StoredAccount | None:
        return super().get(self._stored_as.get(_folded(user_id), user_id))


def _folded(subject: str) -> str:
    return unicodedata.normalize("NFKD", subject).casefold().rstrip()


class RefusesATakenUsername(SingleProcessAccountStore):
    def __init__(self) -> None:
        super().__init__()
        self._usernames: set[str] = set()

    def create_for_subject(
        self, subject: str, username: str, role: str, kind: AccountKind
    ) -> StoredAccount:
        if username in self._usernames:
            raise UsernameTakenError
        self._usernames.add(username)
        return super().create_for_subject(subject, username, role, kind)


class CreatesAMissingAccountOnWrite(SingleProcessAccountStore):
    def set_role(self, user_id: str, role: str) -> StoredAccount:
        if self.get(user_id) is None:
            self.create_for_subject(user_id, user_id, role, AccountKind.PERSON)
        return super().set_role(user_id, role)


class ForgetsARoleChange(SingleProcessAccountStore):
    def set_role(self, user_id: str, role: str) -> StoredAccount:
        current = super().set_role(user_id, role)
        super().set_role(user_id, "user")
        return current


class ReturnsTheOldKind(SingleProcessAccountStore):
    def set_kind(self, user_id: str, kind: AccountKind) -> StoredAccount:
        return replace(super().set_kind(user_id, kind), kind=AccountKind.PERSON)


class ForgetsAKindChange(SingleProcessAccountStore):
    def set_kind(self, user_id: str, kind: AccountKind) -> StoredAccount:
        current = super().set_kind(user_id, kind)
        super().set_kind(user_id, AccountKind.PERSON)
        return current


class ReturnsTheOldRole(SingleProcessAccountStore):
    def set_role(self, user_id: str, role: str) -> StoredAccount:
        return replace(super().set_role(user_id, role), role="user")


class ReturnsAnotherAccountsRole(SingleProcessAccountStore):
    def set_role(self, user_id: str, role: str) -> StoredAccount:
        return replace(super().set_role(user_id, role), id=f"other-{user_id}")


class ReturnsAnotherAccountsKind(SingleProcessAccountStore):
    def set_kind(self, user_id: str, kind: AccountKind) -> StoredAccount:
        return replace(super().set_kind(user_id, kind), id=f"other-{user_id}")


class RefusesARoleWebauthDoesNotWrite(SingleProcessAccountStore):
    def create_for_subject(
        self, subject: str, username: str, role: str, kind: AccountKind
    ) -> StoredAccount:
        if role not in {"admin", "user"}:
            raise ValueError(role)
        return super().create_for_subject(subject, username, role, kind)


class RefusesASubjectThatDoesNotFitAUuid(SingleProcessAccountStore):
    def create_for_subject(
        self, subject: str, username: str, role: str, kind: AccountKind
    ) -> StoredAccount:
        if len(subject) > _UUID_LENGTH:
            raise ValueError(subject)
        return super().create_for_subject(subject, username, role, kind)


class RefusesASessionIdThatDoesNotFitSignIns(SingleProcessSessionStore):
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
        if len(session_id) > _SIGN_IN_SESSION_ID_LENGTH:
            raise ValueError(session_id)
        return super().create(
            user_id,
            session_id=session_id,
            now=now,
            expires_at=expires_at,
            refresh_token=refresh_token,
            id_token=id_token,
            account_language=account_language,
            account_theme=account_theme,
        )


def an_adapter_with_columns_that_fit_only_webauths_ids() -> StoreAdapter:
    accounts = RefusesASubjectThatDoesNotFitAUuid()
    return _adapter_over(accounts, RefusesASessionIdThatDoesNotFitSignIns(accounts))


def with_sessions(
    sessions_class: Callable[[SingleProcessAccountStore], SingleProcessSessionStore],
) -> Callable[[], StoreAdapter]:
    def build() -> StoreAdapter:
        accounts = SingleProcessAccountStore()
        return _adapter_over(accounts, sessions_class(accounts))

    return build


def with_accounts(
    accounts_class: Callable[[], SingleProcessAccountStore],
) -> Callable[[], StoreAdapter]:
    def build() -> StoreAdapter:
        accounts = accounts_class()
        return _adapter_over(accounts, SingleProcessSessionStore(accounts))

    return build


@dataclass(frozen=True)
class FileLockedTransaction:
    """A sign-in transaction that holds an exclusive `flock` on a file for each entry, over the
    in-memory entry it wraps."""

    lock_path: Path
    inner: SignInTransaction

    def __call__(self) -> AbstractContextManager[SignInStores]:
        return _locked(self.lock_path, self.inner())


@contextmanager
def _locked(
    lock_path: Path, entry: AbstractContextManager[SignInStores]
) -> Generator[SignInStores]:
    with lock_path.open("a") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        with entry as stores:
            yield stores


@dataclass(frozen=True)
class FileLockedTransactionFactory:
    """Builds, in any process, the transaction that locks `lock_path`."""

    lock_path: Path

    def __call__(self) -> SignInTransaction:
        stores = SingleProcessStores(audit=RecordingAuditSink())
        return FileLockedTransaction(self.lock_path, stores.transaction)


@dataclass(frozen=True)
class LocklessTransactionFactory:
    """Builds, in any process, the transaction without the file lock: the twin of
    `FileLockedTransactionFactory`."""

    def __call__(self) -> SignInTransaction:
        return SingleProcessStores(audit=RecordingAuditSink()).transaction


def a_file_locked_adapter(lock_path: Path) -> StoreAdapter:
    stores = SingleProcessStores(audit=RecordingAuditSink())
    return StoreAdapter(
        accounts=stores.accounts,
        sessions=stores.sessions,
        transaction=FileLockedTransaction(lock_path, stores.transaction),
        transaction_in_another_process=FileLockedTransactionFactory(lock_path),
    )


@dataclass(frozen=True)
class FailsToBuild:
    """A factory whose transaction cannot be built in the other process."""

    def __call__(self) -> SignInTransaction:
        message = "the other process cannot build its transaction"
        raise RuntimeError(message)


@dataclass(frozen=True)
class _FailingEntry:
    def __call__(self) -> AbstractContextManager[SignInStores]:
        message = "the other process cannot enter"
        raise RuntimeError(message)


@dataclass(frozen=True)
class FailsToEnter:
    """A factory whose transaction fails when the other process enters it."""

    def __call__(self) -> SignInTransaction:
        return _FailingEntry()


def an_adapter_with_unique_usernames() -> StoreAdapter:
    return with_accounts(RefusesATakenUsername)()


def an_adapter_with_a_closed_role_type() -> StoreAdapter:
    return with_accounts(RefusesARoleWebauthDoesNotWrite)()


def a_session_adapter_that_changes_the_row_before_refusing() -> StoreAdapter:
    return with_sessions(ChangesTheStoredRowThenRefuses)()


@dataclass(frozen=True)
class FailsOnExit:
    """A factory whose locked transaction stores fine and raises when its entry exits."""

    lock_path: Path

    def __call__(self) -> SignInTransaction:
        return _FailingExit(FileLockedTransactionFactory(self.lock_path)())


@dataclass(frozen=True)
class _FailingExit:
    inner: SignInTransaction

    def __call__(self) -> AbstractContextManager[SignInStores]:
        return _raises_on_exit(self.inner())


@contextmanager
def _raises_on_exit(entry: AbstractContextManager[SignInStores]) -> Generator[SignInStores]:
    with entry as stores:
        yield stores
    message = "the other process cannot leave its entry"
    raise RuntimeError(message)


def an_adapter_with_other_process(
    factory: Callable[[], SignInTransaction], lock_path: Path
) -> StoreAdapter:
    base = a_file_locked_adapter(lock_path)
    return StoreAdapter(
        accounts=base.accounts,
        sessions=base.sessions,
        transaction=base.transaction,
        transaction_in_another_process=factory,
    )


BROKEN_ADAPTERS: dict[str, Callable[[], StoreAdapter]] = {
    "create_keeps_the_given_id": with_sessions(MintsItsOwnSessionId),
    "a_stored_id_is_refused_and_its_row_kept": with_sessions(OverwritesAStoredSession),
    "load_answers_none_for_unknown_and_deleted_ids": with_sessions(LoadsDeletedSessions),
    "prune_overflow_keeps_the_newest": with_sessions(PrunesTheNewest),
    "delete_for_user_returns_how_many_ended": with_sessions(CountsOneSessionTooMany),
    "delete_for_user_keeps_the_account": with_sessions(RemovesTheAccountOnDeleteForUser),
    "summaries_for_user_answer_oldest_first_without_id_or_token": with_sessions(
        SummarisesNewestFirst
    ),
    "summaries_for_user_answer_instants_with_a_time_zone": with_sessions(
        SummarisesWithNaiveInstants
    ),
    "summaries_for_user_keep_equal_instants_in_one_order": with_sessions(
        MovesATouchedSessionAfterItsPeers
    ),
    "touch_and_replace_refresh_token_answer_a_bool": with_sessions(AnswersTrueForAMissingSession),
    "create_keeps_the_account_theme": with_sessions(ForgetsTheTheme),
    "replace_account_theme_changes_only_that_rows_theme": with_sessions(
        RewritesTheThemeOfEverySession
    ),
    "get_compares_the_subject_exactly": with_accounts(FoldsSubjects),
    "a_write_on_a_missing_account_raises": with_accounts(CreatesAMissingAccountOnWrite),
    "set_role_returns_and_keeps_the_change": with_accounts(ForgetsARoleChange),
    "set_kind_returns_and_keeps_the_change": with_accounts(ReturnsTheOldKind),
    "sign_in_entries_serialise_across_processes": a_single_process_adapter,
}
