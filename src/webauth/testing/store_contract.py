"""Checks that prove a host's store adapters keep the duties of the ports in `webauth.ports`.

A host builds one `StoreAdapter` in its own fixture and runs every check of `STORE_CHECKS`
against it, for example by parametrizing its database test over the tuple. The module adds no
dependency beyond webauth's own, which includes pydantic's `SecretStr` that the ports take, and
needs no test framework: a check raises `AssertionError` when the adapter breaks a duty and returns
when it keeps it.

Each check mints its own random subjects, usernames and session ids, so checks run in parallel
against a shared database. The host owns the cleanup of the rows they leave. Every call takes its
times from the check, so the adapter needs no clock.

The cross-process check proves that two `SignInTransaction` entries exclude each other across
processes, which a host with several workers or pods needs and an in-process lock does not give. It
starts a second process with the `spawn` method, so that process inherits no connection or lock from
this one, and builds its transaction there from `StoreAdapter.transaction_in_another_process`. A
correct adapter always passes. A broken one is caught unless the second process is scheduled later
than the window this check holds its own entry open.

No check covers `SessionTransaction`.
"""

from __future__ import annotations

import multiprocessing
import unicodedata
import uuid
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import astuple, dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Final

from pydantic import SecretStr

from webauth.ports import (
    AccountKind,
    AccountTheme,
    SessionRecordStore,
    SessionSummary,
    SignInTransaction,
    SubjectUserStore,
)
from webauth.sessions import new_session_id

if TYPE_CHECKING:
    from multiprocessing.connection import Connection
    from multiprocessing.process import BaseProcess

__all__ = [
    "STORE_CHECKS",
    "StoreAdapter",
    "StoreCheck",
]

_WINDOW_SECONDS: Final = 0.5
"""How long the first entry stays open after the second process signals that it is about to enter.
The second process needs that long to reach its store call if nothing holds it back, and an adapter
that serialises it holds it back for the whole window."""

_OTHER_PROCESS_SECONDS: Final = 60.0
"""How long the check waits for the second process to start and, once the first entry has
exited, to finish its own entry; a spawned process imports the host's modules first."""

_ABOUT_TO_ENTER: Final = "about to enter"
_CALLED_THE_STORE: Final = "called the store"
_SESSION_LIFETIME: Final = timedelta(hours=1)
_IDENTITY_TOKEN: Final = SecretStr("identity")


@dataclass(frozen=True)
class StoreAdapter:
    """What the host supplies: its adapters over one database.

    ``transaction_in_another_process`` is any picklable callable without arguments that builds, in a
    process that shares nothing with this one, a ``SignInTransaction`` over the same database as
    ``transaction``, for example a frozen dataclass that carries the database location.
    """

    accounts: SubjectUserStore
    sessions: SessionRecordStore
    transaction: SignInTransaction
    transaction_in_another_process: Callable[[], SignInTransaction]


@dataclass(frozen=True)
class StoreCheck:
    """One duty of the ports and the function that proves it."""

    name: str
    run: Callable[[StoreAdapter], None]


def _require(condition: object, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _require_raises(call: Callable[[], object], message: str) -> None:
    try:
        call()
    except Exception:
        # The port requires a raise and leaves its type to the adapter.
        return
    raise AssertionError(message)


def _a_subject() -> str:
    return str(uuid.uuid4())


def _a_session_id() -> str:
    return new_session_id()


def _an_account(adapter: StoreAdapter) -> str:
    subject = _a_subject()
    adapter.accounts.create_for_subject(subject, subject, "user", AccountKind.PERSON)
    return subject


def _a_session(
    adapter: StoreAdapter,
    subject: str,
    *,
    session_id: str | None = None,
    now: datetime | None = None,
    refresh_token: SecretStr | None = None,
    id_token: SecretStr | None = _IDENTITY_TOKEN,
    account_language: str | None = "de",
    account_theme: AccountTheme | None = AccountTheme.DARK,
) -> str:
    created_at = datetime.now(UTC) if now is None else now
    stored_id = _a_session_id() if session_id is None else session_id
    adapter.sessions.create(
        subject,
        session_id=stored_id,
        now=created_at,
        expires_at=created_at + _SESSION_LIFETIME,
        refresh_token=refresh_token,
        id_token=id_token,
        account_language=account_language,
        account_theme=account_theme,
    )
    return stored_id


def _stored_fields(adapter: StoreAdapter, session_id: str) -> tuple[object, ...] | None:
    session = adapter.sessions.load(session_id)
    return (
        None
        if session is None
        else (
            session.id,
            session.user.id,
            session.created_at,
            session.expires_at,
            session.refresh_token,
            session.id_token,
            session.account_language,
            session.account_theme,
        )
    )


def _stored_ids(adapter: StoreAdapter, session_ids: list[str]) -> list[str]:
    return [session_id for session_id in session_ids if adapter.sessions.load(session_id)]


def _create_keeps_the_given_id(adapter: StoreAdapter) -> None:
    subject = _an_account(adapter)
    session_id = _a_session_id()

    created = adapter.sessions.create(
        subject,
        session_id=session_id,
        now=datetime.now(UTC),
        expires_at=datetime.now(UTC) + _SESSION_LIFETIME,
        refresh_token=None,
        id_token=None,
        account_language=None,
        account_theme=None,
    )

    loaded = adapter.sessions.load(session_id)
    _require(
        created.id == session_id, "create stored the session under another id than it was given"
    )
    _require(loaded is not None and loaded.id == session_id, "load did not find the created id")


def _a_stored_id_is_refused_and_its_row_kept(adapter: StoreAdapter) -> None:
    subject = _an_account(adapter)
    now = datetime.now(UTC)
    first = SecretStr(uuid.uuid4().hex)
    session_id = _a_session(adapter, subject, now=now, refresh_token=first)
    stored = _stored_fields(adapter, session_id)

    for second_now in (now, now + 2 * _SESSION_LIFETIME):
        _require_raises(
            lambda second_now=second_now: _a_session(
                adapter,
                subject,
                session_id=session_id,
                now=second_now,
                refresh_token=SecretStr(uuid.uuid4().hex),
            ),
            "create accepted an id the store already holds",
        )

    _require(
        stored is not None and _stored_fields(adapter, session_id) == stored,
        "a refused create changed the stored row",
    )


def _load_answers_none_for_unknown_and_deleted_ids(adapter: StoreAdapter) -> None:
    subject = _an_account(adapter)
    session_id = _a_session(adapter, subject)
    _require(adapter.sessions.load(_a_session_id()) is None, "load of an unknown id answered a row")

    _require(adapter.sessions.load(session_id) is not None, "load did not find a stored session")

    adapter.sessions.delete(session_id)

    _require(adapter.sessions.load(session_id) is None, "load of a deleted id answered a row")


def _prune_overflow_keeps_the_newest(adapter: StoreAdapter) -> None:
    subject = _an_account(adapter)
    other_subject = _an_account(adapter)
    base = datetime.now(UTC)
    created = [
        _a_session(adapter, subject, now=base + timedelta(minutes=minute))
        for minute in (3, 1, 4, 2)
    ]
    newest_first = [created[2], created[0], created[3], created[1]]
    other = _a_session(adapter, other_subject)

    adapter.sessions.prune_overflow(subject, 2)

    _require(
        _stored_ids(adapter, newest_first) == newest_first[:2],
        "prune_overflow did not keep the two newest sessions by created_at",
    )
    _require(
        adapter.sessions.load(other) is not None, "prune_overflow ended another account's session"
    )

    adapter.sessions.prune_overflow(subject, 0)

    _require(_stored_ids(adapter, newest_first) == [], "prune_overflow with 0 kept a session")


def _delete_for_user_returns_how_many_ended(adapter: StoreAdapter) -> None:
    subject = _an_account(adapter)
    sessions = [_a_session(adapter, subject) for _ in range(3)]
    other_subject = _an_account(adapter)

    ended = adapter.sessions.delete_for_user(subject)

    _require(
        _is_the_count(ended, len(sessions)),
        "delete_for_user did not return how many sessions ended",
    )
    _require(_stored_ids(adapter, sessions) == [], "delete_for_user left a session")
    _require(
        adapter.sessions.delete_for_user(other_subject) == 0,
        "delete_for_user did not return 0 for an account without sessions",
    )


def _is_the_count(answer: object, expected: int) -> bool:
    return isinstance(answer, int) and not isinstance(answer, bool) and answer == expected


def _delete_for_user_keeps_the_account(adapter: StoreAdapter) -> None:
    subject = _an_account(adapter)
    _a_session(adapter, subject)

    adapter.sessions.delete_for_user(subject)

    _require(adapter.accounts.get(subject) is not None, "delete_for_user removed the account")


def _summaries_for_user_answer_oldest_first_without_id_or_token(adapter: StoreAdapter) -> None:
    subject = _an_account(adapter)
    other_subject = _an_account(adapter)
    base = datetime.now(UTC)
    refresh_token = SecretStr(uuid.uuid4().hex)
    id_token = SecretStr(uuid.uuid4().hex)
    by_minute = {
        3: (refresh_token, id_token, "de", AccountTheme.DARK),
        1: (None, None, None, None),
        2: (refresh_token, None, "en", AccountTheme.LIGHT),
    }
    session_ids = [
        _a_session(
            adapter,
            subject,
            now=base + timedelta(minutes=minute),
            refresh_token=refresh,
            id_token=identity,
            account_language=language,
            account_theme=theme,
        )
        for minute, (refresh, identity, language, theme) in by_minute.items()
    ]
    _a_session(adapter, other_subject)

    summaries = adapter.sessions.summaries_for_user(subject)

    _require(
        summaries
        == tuple(
            SessionSummary(
                started_at=base + timedelta(minutes=minute),
                expires_at=base + timedelta(minutes=minute) + _SESSION_LIFETIME,
                account_language=language,
                account_theme=theme,
                holds_refresh_token=refresh is not None,
                holds_id_token=identity is not None,
            )
            for minute, (refresh, identity, language, theme) in sorted(by_minute.items())
        ),
        "summaries_for_user did not answer the sessions oldest first with their flags, language "
        "and theme",
    )
    _require_no_secret_in(
        summaries, {*session_ids, refresh_token.get_secret_value(), id_token.get_secret_value()}
    )
    _require_summaries_stay_with_their_account(adapter, subject, other_subject)


def _require_no_secret_in(summaries: tuple[object, ...], secrets: set[str]) -> None:
    _require(
        all(
            isinstance(summary, SessionSummary)
            and secrets.isdisjoint(str(field) for field in astuple(summary))
            for summary in summaries
        ),
        "summaries_for_user answered a session id or a token",
    )


def _require_summaries_stay_with_their_account(
    adapter: StoreAdapter, subject: str, other_subject: str
) -> None:
    _require(
        len(adapter.sessions.summaries_for_user(other_subject)) == 1,
        "summaries_for_user answered another account's sessions",
    )
    _require(
        adapter.sessions.summaries_for_user(_a_subject()) == (),
        "summaries_for_user did not answer () for an unknown account",
    )

    adapter.sessions.delete_for_user(subject)

    _require(
        adapter.sessions.summaries_for_user(subject) == (),
        "summaries_for_user answered a session after delete_for_user",
    )
    _require(
        len(adapter.sessions.summaries_for_user(other_subject)) == 1,
        "delete_for_user ended another account's session",
    )


def _summaries_for_user_answer_instants_with_a_time_zone(adapter: StoreAdapter) -> None:
    subject = _an_account(adapter)
    _a_session(adapter, subject)

    (summary,) = adapter.sessions.summaries_for_user(subject)

    _require(
        summary.started_at.utcoffset() is not None and summary.expires_at.utcoffset() is not None,
        "summaries_for_user answered an instant without a time zone",
    )


def _summaries_for_user_keep_equal_instants_in_one_order(adapter: StoreAdapter) -> None:
    subject = _an_account(adapter)
    created_at = datetime.now(UTC)
    session_of = {
        language: _a_session(adapter, subject, now=created_at, account_language=language)
        for language in ("de", "en", "fr", "it")
    }

    first = adapter.sessions.summaries_for_user(subject)
    _require(len(first) == len(session_of), "summaries_for_user did not answer every session")

    oldest_language = first[0].account_language or ""
    _require(oldest_language in session_of, "summaries_for_user lost the account language")

    # A later expiry rewrites an indexed column, which moves the row in a table's storage order.
    adapter.sessions.touch(
        session_of[oldest_language],
        expires_at=first[0].expires_at + _SESSION_LIFETIME,
    )

    _require(
        [summary.account_language for summary in adapter.sessions.summaries_for_user(subject)]
        == [summary.account_language for summary in first],
        "summaries_for_user changed the order of sessions created at one instant after a touch",
    )


def _touch_and_replace_refresh_token_answer_a_bool(adapter: StoreAdapter) -> None:
    subject = _an_account(adapter)
    session_id = _a_session(adapter, subject)
    later = datetime.now(UTC) + 2 * _SESSION_LIFETIME
    missing = _a_session_id()

    _require(
        adapter.sessions.touch(session_id, expires_at=later) is True, "touch did not answer True"
    )
    _require(
        adapter.sessions.replace_refresh_token(session_id, refresh_token=SecretStr("rotated"))
        is True,
        "replace_refresh_token did not answer True",
    )
    _require(
        adapter.sessions.touch(missing, expires_at=later) is False, "touch did not answer False"
    )
    _require(
        adapter.sessions.replace_refresh_token(missing, refresh_token=SecretStr("rotated"))
        is False,
        "replace_refresh_token did not answer False",
    )
    _require(adapter.sessions.load(missing) is None, "a write on a missing session created a row")


def _create_keeps_the_account_theme(adapter: StoreAdapter) -> None:
    subject = _an_account(adapter)

    for theme in (*AccountTheme, None):
        loaded = adapter.sessions.load(_a_session(adapter, subject, account_theme=theme))

        _require(
            loaded is not None and loaded.account_theme is theme,
            "load did not answer the AccountTheme or None that create was given",
        )


def _replace_account_theme_changes_only_that_rows_theme(adapter: StoreAdapter) -> None:
    subject = _an_account(adapter)
    session_id = _a_session(
        adapter, subject, account_theme=None, refresh_token=SecretStr(uuid.uuid4().hex)
    )
    other = _a_session(adapter, subject, account_theme=None)
    stored = _stored_fields(adapter, session_id)
    other_stored = _stored_fields(adapter, other)

    for theme in (AccountTheme.DARK, AccountTheme.LIGHT, None):
        _require(
            adapter.sessions.replace_account_theme(session_id, account_theme=theme) is True,
            "replace_account_theme did not answer True",
        )
        _require(
            stored is not None and _stored_fields(adapter, session_id) == (*stored[:-1], theme),
            "replace_account_theme did not store the theme and keep every other field",
        )
        _require(
            _stored_fields(adapter, other) == other_stored,
            "replace_account_theme changed another session of the account",
        )

    missing = _a_session_id()
    _require(
        adapter.sessions.replace_account_theme(missing, account_theme=AccountTheme.DARK) is False,
        "replace_account_theme did not answer False",
    )
    _require(adapter.sessions.load(missing) is None, "a write on a missing session created a row")


def _get_compares_the_subject_exactly(adapter: StoreAdapter) -> None:
    subject = f"é{uuid.uuid4().hex}"
    adapter.accounts.create_for_subject(subject, subject, "user", AccountKind.PERSON)
    folded = {
        "case": subject.upper(),
        "trailing space": f"{subject} ",
        "accent": subject.replace("é", "e"),
        "unicode normalization": unicodedata.normalize("NFD", subject),
    }

    _require(adapter.accounts.get(subject) is not None, "get did not find the exact subject")
    for kind, asked in folded.items():
        _require(adapter.accounts.get(asked) is None, f"get folded the subject ({kind})")


def _set_role_returns_and_keeps_the_change(adapter: StoreAdapter) -> None:
    subject = _an_account(adapter)

    changed = adapter.accounts.set_role(subject, "admin")

    _require(
        changed.id == subject and changed.role == "admin",
        "set_role did not return the same account with the asked role",
    )
    stored = adapter.accounts.get(subject)
    _require(
        stored is not None and stored.role == "admin",
        "get did not see the role change",
    )


def _set_kind_returns_and_keeps_the_change(adapter: StoreAdapter) -> None:
    subject = _an_account(adapter)

    changed = adapter.accounts.set_kind(subject, AccountKind.AGENT)

    _require(
        changed.id == subject and changed.kind == AccountKind.AGENT,
        "set_kind did not return the same account with the asked kind",
    )
    stored = adapter.accounts.get(subject)
    _require(
        stored is not None and stored.kind == AccountKind.AGENT,
        "get did not see the kind change",
    )


def _a_write_on_a_missing_account_raises(adapter: StoreAdapter) -> None:
    missing = _a_subject()
    session_id = _a_session_id()
    now = datetime.now(UTC)

    _require_raises(lambda: adapter.accounts.set_role(missing, "admin"), "set_role did not raise")
    _require_raises(
        lambda: adapter.accounts.set_kind(missing, AccountKind.AGENT), "set_kind did not raise"
    )
    _require_raises(
        lambda: adapter.sessions.create(
            missing,
            session_id=session_id,
            now=now,
            expires_at=now + _SESSION_LIFETIME,
            refresh_token=None,
            id_token=None,
            account_language=None,
            account_theme=None,
        ),
        "create for a missing account did not raise",
    )
    _require(adapter.accounts.get(missing) is None, "a write on a missing account created it")


def _enter_in_the_other_process(
    build_transaction: Callable[[], SignInTransaction], subject: str, messages: Connection
) -> None:
    transaction = build_transaction()
    messages.send(_ABOUT_TO_ENTER)
    with transaction() as stores:
        stores.accounts.get(subject)
        messages.send(_CALLED_THE_STORE)


def _heard(messages: Connection, within_seconds: float) -> str | None:
    try:
        return str(messages.recv()) if messages.poll(within_seconds) else None
    except EOFError:
        return None


def _end(process: BaseProcess) -> None:
    process.terminate()
    process.join()
    process.close()


def _sign_in_entries_serialise_across_processes(adapter: StoreAdapter) -> None:
    subject = _a_subject()
    context = multiprocessing.get_context("spawn")
    messages, other_end = context.Pipe(duplex=False)
    other = context.Process(
        target=_enter_in_the_other_process,
        args=(adapter.transaction_in_another_process, subject, other_end),
    )
    with ExitStack() as cleanup:
        cleanup.callback(messages.close)
        cleanup.callback(other_end.close)
        with adapter.transaction() as stores:
            stores.accounts.get(subject)
            other.start()
            # Registered once the process exists: a start that fails, for example on a factory
            # that cannot be pickled, must surface as itself.
            cleanup.callback(_end, other)
            other_end.close()
            _require(
                _heard(messages, _OTHER_PROCESS_SECONDS) == _ABOUT_TO_ENTER,
                "the second process did not reach its entry",
            )
            served_while_held = _heard(messages, _WINDOW_SECONDS) == _CALLED_THE_STORE
        _require(
            not served_while_held,
            "a second process made a store call inside its entry while the first entry was open",
        )
        _require(
            _heard(messages, _OTHER_PROCESS_SECONDS) == _CALLED_THE_STORE,
            "the second process did not complete its entry after the first entry exited",
        )
        other.join(timeout=_OTHER_PROCESS_SECONDS)
        _require(
            other.exitcode == 0,
            "the second process did not leave its entry cleanly after the first entry exited",
        )


STORE_CHECKS: Final = (
    StoreCheck("create_keeps_the_given_id", _create_keeps_the_given_id),
    StoreCheck("a_stored_id_is_refused_and_its_row_kept", _a_stored_id_is_refused_and_its_row_kept),
    StoreCheck(
        "load_answers_none_for_unknown_and_deleted_ids",
        _load_answers_none_for_unknown_and_deleted_ids,
    ),
    StoreCheck("prune_overflow_keeps_the_newest", _prune_overflow_keeps_the_newest),
    StoreCheck("delete_for_user_returns_how_many_ended", _delete_for_user_returns_how_many_ended),
    StoreCheck("delete_for_user_keeps_the_account", _delete_for_user_keeps_the_account),
    StoreCheck(
        "summaries_for_user_answer_oldest_first_without_id_or_token",
        _summaries_for_user_answer_oldest_first_without_id_or_token,
    ),
    StoreCheck(
        "summaries_for_user_answer_instants_with_a_time_zone",
        _summaries_for_user_answer_instants_with_a_time_zone,
    ),
    StoreCheck(
        "summaries_for_user_keep_equal_instants_in_one_order",
        _summaries_for_user_keep_equal_instants_in_one_order,
    ),
    StoreCheck(
        "touch_and_replace_refresh_token_answer_a_bool",
        _touch_and_replace_refresh_token_answer_a_bool,
    ),
    StoreCheck("create_keeps_the_account_theme", _create_keeps_the_account_theme),
    StoreCheck(
        "replace_account_theme_changes_only_that_rows_theme",
        _replace_account_theme_changes_only_that_rows_theme,
    ),
    StoreCheck("get_compares_the_subject_exactly", _get_compares_the_subject_exactly),
    StoreCheck("set_role_returns_and_keeps_the_change", _set_role_returns_and_keeps_the_change),
    StoreCheck("set_kind_returns_and_keeps_the_change", _set_kind_returns_and_keeps_the_change),
    StoreCheck("a_write_on_a_missing_account_raises", _a_write_on_a_missing_account_raises),
    StoreCheck(
        "sign_in_entries_serialise_across_processes",
        _sign_in_entries_serialise_across_processes,
    ),
)
