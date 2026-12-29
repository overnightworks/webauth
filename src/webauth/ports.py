"""What the host supplies: its users, sessions, audit, and rate limiter.

Each port is a Protocol the application implements over the persistence it
already owns, so the library needs no schema and no ORM of its own. The
library commits nothing: a store either applies each of its calls at once or
writes into a transaction the host opens and commits, and `SessionTransaction`
is that transaction when the host hands it to the library.
`SessionGrantTransaction` is the narrower one `current_groups` and
`fresh_access_token` ask for, which every `SessionTransaction` is.
`AccountThemeWriter` writes a person's theme to their account at the issuer;
`webauth.keycloak` implements it.
`SignInTransaction` is the serialized one the library's sign-in routes, the
bearer gate's person paths and the resource's entry point enter. A store, or a
transaction's entry or exit, raises `StoreUnavailableError` when it cannot reach its backing
store; its text names no statement, parameter, id, token or subject; every other failure stays
as it is. Whether a request that fails
leaves the auth machinery's writes behind is the host's: a transaction that rolls back on an
exception leaves none, a store that applies each call keeps them, and the rate-limit budget counts
attempts either way.
Behind the session gate, the session renewal is durable before the route runs,
so a route that fails afterwards leaves it in place.

It also holds the records the library hands out and the clock type the host
supplies, so a module that needs only those need not import the FastAPI-bound
`dependencies`. It also holds `DeferredAudit`, which an adapter's sign-in entry
hands its block so the events reach the host's sink only after a clean exit.
"""

from __future__ import annotations

import io
import re
from collections.abc import Callable, Container, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime
from enum import Enum, StrEnum
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Final, Protocol

from webauth import WebAuthError
from webauth._export_json import export_json_of
from webauth._validation import non_negative_whole_number_rule

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pydantic import SecretStr

__all__ = [
    "MAX_ACCOUNT_LANGUAGE_CHARS",
    "SESSIONS_DATA_KEY",
    "SESSION_KIND",
    "AccountEvent",
    "AccountEventKind",
    "AccountKind",
    "AccountTheme",
    "AccountThemeWriteOutcome",
    "AccountThemeWriter",
    "AgentFacts",
    "AuditSink",
    "AuthenticatedUser",
    "BearerCaller",
    "DeferredAudit",
    "ErasureIncomplete",
    "ExportValue",
    "FileReader",
    "HeldExport",
    "HeldFile",
    "KindCount",
    "Leftover",
    "OthersAction",
    "OthersCount",
    "PersonCounts",
    "PersonHoldings",
    "RateLimitBackend",
    "SessionGrantStore",
    "SessionGrantTransaction",
    "SessionRecord",
    "SessionRecordStore",
    "SessionRenewalStore",
    "SessionSecretKind",
    "SessionSummary",
    "SessionTransaction",
    "SignInStores",
    "SignInTransaction",
    "StoreUnavailableError",
    "SubjectUserStore",
    "UserRecord",
    "UsernameTakenError",
    "WallClock",
    "Withheld",
    "WithheldReason",
]

MAX_ACCOUNT_LANGUAGE_CHARS: Final = 35
"""The longest account language tag webauth keeps, the length RFC 5646 section 4.4.1 asks every
implementation to support. A host's column takes at least this many characters."""

WallClock = Callable[[], float]
"""Seconds since the epoch. The library reads it once per session decision, as
whole seconds. A reading within the session cap plus 60 seconds of the end of
year 9999 makes the decision raise, so no session is admitted."""


class AccountKind(StrEnum):
    """What an account is: the names a host stores as its kind."""

    PERSON = "person"
    AGENT = "agent"


class AccountTheme(StrEnum):
    """A person's choice of light or dark, which lives with their account at the issuer. No
    choice is ``None``."""

    LIGHT = "light"
    DARK = "dark"

    @classmethod
    def read(cls, value: object) -> AccountTheme | None:
        """The choice whose text is exactly ``value``, else ``None``."""
        return next((choice for choice in cls if choice.value == value), None)


class AccountThemeWriteOutcome(StrEnum):
    """How a write of a person's theme to their account at the issuer ended."""

    STORED = "stored"
    """The account holds the choice."""
    ISSUER_UNAVAILABLE = "issuer-unavailable"
    """Nothing was written, for a reason a repeat may get past: the issuer was unreachable, too
    slow or answered something unusable."""
    ISSUER_REFUSED = "issuer-refused"
    """Nothing was written and a repeat does not help: the issuer refused the token or the
    write, or the account does not offer the choice."""
    NOT_CONFIRMED = "not-confirmed"
    """The write was attempted and no answer confirms or refuses it: the account may have
    changed, and a repeat sets it."""


class AccountThemeWriter(Protocol):
    """Writes a person's theme to their account at the issuer."""

    @property
    def scope(self) -> str:
        """The one scope token (RFC 6749) the access token of ``write`` must be issued for."""
        ...

    def write(
        self, access_token: SecretStr, *, account_theme: AccountTheme | None
    ) -> AccountThemeWriteOutcome:
        """Set the theme on the account of the person ``access_token`` names, ``None`` removing
        the choice, and answer how that ended.

        The token goes to the issuer that made it and nowhere else, and is neither stored nor
        logged."""
        ...


@dataclass(frozen=True)
class AgentFacts:
    """What an agent's token says about itself at a protected resource: the subject of its
    owner and its own name."""

    owner: str
    name: str


@dataclass(frozen=True)
class AuthenticatedUser:
    """The account behind the current request.

    ``agent`` is set only for a request a protected resource admitted on an agent's token;
    every construction decides it. ``kind`` follows it: ``AGENT`` with facts, ``PERSON``
    without, whatever kind the account stores.
    """

    id: str
    username: str
    role: str
    agent: AgentFacts | None

    @property
    def kind(self) -> AccountKind:
        return AccountKind.PERSON if self.agent is None else AccountKind.AGENT


@dataclass(frozen=True)
class BearerCaller:
    """The machine behind a request the bearer gate admitted on a machine path: the token's ``sub``.

    No account, no role and no token: the host owns what the subject may do.
    """

    subject: str


class UserRecord(Protocol):
    """The account fields the auth machinery reads."""

    @property
    def id(self) -> str: ...

    @property
    def username(self) -> str: ...

    @property
    def role(self) -> str: ...

    @property
    def kind(self) -> AccountKind: ...


class SessionRecord(Protocol):
    """One stored session and the account it belongs to.

    ``created_at`` and ``expires_at`` are the stored instants the library's
    ``WebAuthConfig.session_lifetime`` is judged against. A timestamp without
    an offset is read as UTC.
    """

    @property
    def id(self) -> str: ...

    @property
    def user(self) -> UserRecord: ...

    @property
    def created_at(self) -> datetime: ...

    @property
    def expires_at(self) -> datetime: ...

    @property
    def refresh_token(self) -> SecretStr | None:
        """The refresh token the login's code exchange issued, or ``None`` when
        the issuer gave none, the row was stored before the host held refresh
        tokens, or the session is one ``open_session`` opened, which holds none."""
        ...

    @property
    def id_token(self) -> SecretStr | None:
        """The login's ID token, a secret of the session that goes back only to
        the issuer as the logout hint. It is part of the row and ends with it.
        The host writes it with ``get_secret_value()`` and returns it wrapped in
        ``SecretStr``; it is at most 8192 ASCII characters,
        the verifier's bound, so the column takes no less. ``None``
        for a row stored before the host held ID tokens, for a session
        the callback route opened for a host that keeps none (``keeps_id_token=False``), or for
        a session ``open_session`` opened."""
        ...

    @property
    def account_language(self) -> str | None:
        """The account's language tag as the issuer gave it at this session's sign-in, in at
        most ``MAX_ACCOUNT_LANGUAGE_CHARS`` printable characters, uninterpreted. No secret.
        ``None`` when the issuer gave none, the row was stored before the host held it, or the
        session is one ``open_session`` opened, which holds none."""
        ...

    @property
    def account_theme(self) -> AccountTheme | None:
        """The account's choice of light or dark as the issuer gave it at this session's
        sign-in, or as ``replace_account_theme`` rewrote it since. No secret. ``None`` when the
        account has no choice, the row was stored before the host held it, or the session is one
        ``open_session`` opened, which holds none."""
        ...


class SubjectUserStore(Protocol):
    """Accounts an identity provider vouches for, keyed by its subject.

    The host binds the store to one issuer, so an account's ``id`` is the
    issuer's ``sub`` and a back-channel logout names it directly.
    """

    def get(self, user_id: str) -> UserRecord | None:
        """The account whose ``id`` equals ``user_id`` character for character.

        The host must compare exactly here, with no case, accent or
        trailing-space folding, even where its id column's collation folds;
        comparing bytes does (a binary column or a NO PAD binary collation).
        """
        ...

    def create_for_subject(
        self, subject: str, username: str, role: str, kind: AccountKind
    ) -> UserRecord:
        """Add an account whose ``id`` is ``subject``, storing its ``kind``.

        Raises ``UsernameTakenError`` when the store enforces a unique username and
        ``username`` is taken; uniqueness is not required.
        """
        ...

    def set_role(self, user_id: str, role: str) -> UserRecord:
        """Change the role of the account whose ``id`` is ``user_id`` and return it.

        Runs in the caller's transaction and never commits. Raises when no
        account has ``user_id``: admission only calls it for an account it just
        read, so a missing row is the host's defect and the host rolls back.
        """
        ...

    def set_kind(self, user_id: str, kind: AccountKind) -> UserRecord:
        """Change the kind of the account whose ``id`` is ``user_id`` and return it.

        Runs in the caller's transaction and never commits. Raises when no
        account has ``user_id``, as ``set_role`` does.
        """
        ...


class UsernameTakenError(WebAuthError):
    """The store could not create an account because its username is taken."""


class StoreUnavailableError(WebAuthError):
    """A store, or a transaction's entry or exit, cannot reach its backing store.

    The library answers it with 503 and ``Retry-After`` and logs one outage, never a traceback
    per request. Its text names no statement, parameter, id, token or subject; chaining the
    driver's error with ``from`` is the host's choice, and the library logs only that error's
    class name. Every other failure of a store stays as it is and answers a loud 500.
    """


class SessionGrantStore(Protocol):
    """The host's sessions as a refresh grant reads them and stores its rotated token."""

    def load(self, session_id: str) -> SessionRecord | None:
        """The stored session, or ``None`` when the store holds none under this id.

        The id is the one the store finds a session by. For a request it is the cookie's: the
        library hands it the id as the cookie reader bounded it. A host that passes
        ``admit_session`` an id from elsewhere bounds the length first.

        The library asks no lock of ``load``: every later write updates only a row that still
        exists.
        """
        ...

    def replace_refresh_token(
        self,
        session_id: str,
        *,
        refresh_token: SecretStr,
    ) -> bool:
        """Replace the session's refresh token, and say whether the stored row now holds it.

        ``True``: the stored row holds the given token. ``False``: the row is
        gone and nothing was written. It only updates an existing row and never
        creates one, so a session deleted meanwhile stays deleted.
        Only ``True`` stores: any other answer is read as ``False``, so answer
        ``rowcount == 1``, not ``rowcount``. The ID token stays untouched: it is the login's own.
        """
        ...


class SessionRenewalStore(SessionGrantStore, Protocol):
    """The host's sessions as a request reads and renews them.

    The library caches no sessions: every admission costs one ``load`` and one
    ``touch``, so a session the host ended is refused on its next request. A
    request is admitted once, or twice when the session gate admitted it and a
    mounted application under another ``WebAuthConfig`` admits it again.
    """

    def touch(
        self,
        session_id: str,
        *,
        expires_at: datetime,
    ) -> bool:
        """Renew the session in place, and say whether a stored row was renewed.

        ``True``: the stored row was renewed. ``False``: the row is gone and
        nothing was written; the request is refused like an expired session.
        ``touch`` only updates an existing row and never creates one, so a
        session deleted meanwhile stays deleted. Only ``True`` renews: any other
        answer is read as ``False``, so answer ``rowcount == 1``, not ``rowcount``.

        The store writes the ``expires_at`` it is given and computes none of
        its own: the library alone applies ``WebAuthConfig.session_lifetime``.
        It leaves the refresh token, the ID token and the account's language and theme untouched.

        A ``delete`` that lands before ``touch`` updates the row refuses the
        request, and a renewal never brings a deleted session back. A ``delete``
        that lands after ``touch`` ends the session for every later request, not
        for the one already admitted.
        """
        ...

    def replace_account_theme(
        self,
        session_id: str,
        *,
        account_theme: AccountTheme | None,
    ) -> bool:
        """Replace the session's theme, and say whether the stored row now holds the value.

        ``True``: the stored row holds the given value, ``None`` for no choice. ``False``: the
        row is gone and nothing was written. It changes that one row and only its theme: the
        account's other sessions keep theirs. Like ``touch``, it only updates an existing row
        and never creates one, so answer ``rowcount == 1``, not ``rowcount``.
        """
        ...


@dataclass(frozen=True)
class SessionSummary:
    """What one stored session says about itself, with no session id and no token: the two
    instants, the account language it was created with, the theme the row holds, and whether it
    holds a refresh token and an ID token. Both instants carry a time zone."""

    started_at: datetime
    expires_at: datetime
    account_language: str | None
    account_theme: AccountTheme | None
    holds_refresh_token: bool
    holds_id_token: bool


class SessionRecordStore(SessionRenewalStore, Protocol):
    """The host's sessions, which the library creates and ends as well as renews.

    The library ends a session in these places only, by calling ``delete``,
    ``delete_for_user`` or ``prune_overflow``: the logout route and ``end_session``, the callback
    route and ``open_session`` (the session an incoming cookie replaced, and all but the newest
    ones under the cap), the back-channel logout route and the people routes' erasure, which ends
    every session of the person.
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
    ) -> SessionRecord:
        """Create the session under ``session_id`` and return it.

        The refresh token is part of the session row: whatever ends the row
        ends it, and no other row or table holds it. The host writes it with
        ``get_secret_value()``; the library bounds the value only by the 64 KiB
        token response, so the column takes no smaller length. The ID token is
        part of the row the same way, as ``SessionRecord.id_token`` says, and
        ``None`` when the host keeps none. ``account_language`` is part of the row as
        ``SessionRecord.account_language`` says, written here and by no other call.
        ``account_theme`` is part of the row as ``SessionRecord.account_theme`` says, written
        here and by ``replace_account_theme``.

        ``session_id`` is an opaque, cookie-safe string the library mints and the
        store keeps as given. The cookie signs the id alone, so a store that
        accepted an id it already holds would give every old signed cookie for
        that id the new session: the call raises when a session is stored under
        ``session_id`` and leaves that row unchanged.
        """
        ...

    def delete(self, session_id: str) -> None:
        """Drop the session. An id the store does not hold is a no-op, never an
        error: a logout names whatever the browser's cookie says."""
        ...

    def delete_for_user(self, user_id: str) -> int:
        """End every session of the account and return how many ended. The account
        stays: removing it is the host's own erasure."""
        ...

    def prune_overflow(self, user_id: str, keep_newest: int) -> None:
        """End all but the user's ``keep_newest`` newest sessions by ``created_at``.

        ``0`` keeps none.
        """
        ...

    def summaries_for_user(self, user_id: str) -> tuple[SessionSummary, ...]:
        """The account's stored sessions, oldest first by ``created_at``, as summaries whose two
        instants carry a time zone.

        Sessions created at the same instant come in one stable order, the same on every call
        while the rows stand. An expired row still stored is listed: the gate decides expiry,
        as it does for ``load``. ``()`` for an account without sessions, an unknown one, and
        right after ``delete_for_user``. The call reads and changes nothing.
        """
        ...


class SessionTransaction(Protocol):
    """The host's own transaction around the library's calls to its session store.

    Calling it, entering the context manager, the store calls inside the block
    and leaving it all run in one call on one worker thread, so a thread-bound
    connection is safe. Calls for concurrent requests run on several worker
    threads at once, so a store shared between calls is thread-safe.

    Leaving the block without an exception makes the writes made inside it
    durable. A store that commits each of its own calls meets this with
    ``lambda: nullcontext(store)``.

    The block yields the renewal half of the sessions, ``SessionRenewalStore``:
    a request reads and renews a session and never creates or ends one.

    An exception raised inside the block, by the store or by the library,
    passes through the context manager's exit, and what that exit rolls back is
    the host's decision: the library promises no rollback. That exception, like
    one the exit raises itself (a failing commit), reaches the caller.
    """

    def __call__(self) -> AbstractContextManager[SessionRenewalStore]: ...


class SessionGrantTransaction(Protocol):
    """``SessionTransaction``'s duties for a block that yields a ``SessionGrantStore``.

    Every ``SessionTransaction`` is one.
    """

    def __call__(self) -> AbstractContextManager[SessionGrantStore]: ...


@dataclass(frozen=True)
class SignInStores:
    """The stores one sign-in entry uses, not necessarily one database transaction."""

    accounts: SubjectUserStore
    sessions: SessionRecordStore
    audit: AuditSink


class SignInTransaction(Protocol):
    """The host's serialized context around one sign-in, entered by the callback, logout and
    back-channel logout routes and by ``open_session`` and ``end_session``, once per token request
    on the bearer gate's person paths, and once per admitted-group request at a ProtectedResource's
    entry point, where a token holding the resource's agent group also registers its account on the
    first request and has its kind set, and once per call of the people routes' export and dry run,
    which read the person's sessions in it, and once per real erasure, which ends them in it.

    Creating it, entering the context manager, every store call inside the block
    and leaving it all run on one worker thread, never on the event loop. Entries
    for concurrent requests run on several worker threads, so the context
    serializes every entry over the same stores until its exit returns, and
    against whatever else the host locks the same way. Inside one entry the
    library never nests a transaction, never takes a lock and never calls the
    issuer, so a lock that is not re-entrant works.

    Leaving the block without an exception makes the writes made inside it
    durable. An exception raised inside the block, by a store, by the audit sink
    or by the library, passes through the exit and escapes after the host's
    cleanup; what the exit rolls back is the host's decision, so a host whose
    stores apply each call keeps the account created, the sessions ended and the
    events recorded before the failure, and the next sign-in opens a new session
    and restores nothing. An exception the exit raises itself, such as a failing
    commit, reaches the route with an uncertain outcome.

    The records the stores return are read inside the block only. The audit sink
    is called inside the block only: a sink that writes outside the host's
    transaction keeps the events of a failed block.
    """

    def __call__(self) -> AbstractContextManager[SignInStores]: ...


class RateLimitBackend(Protocol):
    """A per-key request budget: one sliding window, counted as it is spent."""

    def is_allowed(self, key: str, *, limit: int, window_seconds: int) -> bool:
        """Whether ``key`` still fits ``limit`` events in the last ``window_seconds``.

        The caller owns the window and the limit, so the backend bakes in
        neither: each budget measures its own key, and a key is always checked
        with one window. The check counts the current event, so a caller told
        yes has already spent one of the budget. ``limit`` and
        ``window_seconds`` must be positive integers, excluding booleans, and
        the caller validates them before invoking the backend. A backend that
        cannot answer raises rather than guessing, and the caller fails the
        request closed.

        The middleware calls this from a worker thread so a slow check does
        not stall the event loop, and calls may run concurrently: an
        implementation must be thread-safe.
        """
        ...


class AccountEventKind(Enum):
    """What happened to an account; the fields beyond ``AccountEvent``'s common ones.

    ``USER_CREATED`` carries ``role``; ``ROLE_CHANGED`` carries ``previous_role``
    and ``role``; ``KIND_CHANGED`` carries ``account_kind`` and
    ``previous_account_kind``; ``BACKCHANNEL_LOGOUT`` carries none, and its
    ``subject_id`` is the account whose sessions the issuer ended.
    """

    USER_CREATED = "user_created"
    ROLE_CHANGED = "role_changed"
    KIND_CHANGED = "kind_changed"
    BACKCHANNEL_LOGOUT = "backchannel_logout"


@dataclass(frozen=True)
class AccountEvent:
    """An account operation without credentials, usernames, or session tokens."""

    kind: AccountEventKind
    actor_id: str | None
    subject_id: str
    role: str | None = None
    previous_role: str | None = None
    account_kind: AccountKind | None = None
    previous_account_kind: AccountKind | None = None


class AuditSink(Protocol):
    def account_event(self, event: AccountEvent) -> None:
        """Map an account operation to the host's audit, optionally doing nothing.

        On an admission event (``USER_CREATED``, ``ROLE_CHANGED`` or ``KIND_CHANGED``),
        ``actor_id=None`` means the issuer's groups decided, not a person. A
        ``BACKCHANNEL_LOGOUT`` also has ``actor_id=None``, with no group decision.
        """
        ...


class DeferredAudit:
    """An `AuditSink` that holds the events of a sign-in entry until its owner calls ``flush_to``
    with another sink; an owner that does so only on success reports none of a failed entry.

    ``sign_in_entry`` of ``webauth.postgres`` flushes its own at the block's end, before the host's
    commit. A host whose sink writes elsewhere passes one as that entry's ``audit`` and flushes it
    after its transaction has ended."""

    def __init__(self) -> None:
        self._events: list[AccountEvent] = []

    def account_event(self, event: AccountEvent) -> None:
        self._events.append(event)

    def flush_to(self, audit: AuditSink) -> None:
        for event in self._events:
            audit.account_event(event)


SESSIONS_DATA_KEY: Final = "sessions"
"""The key of an export's ``data`` under which webauth writes the person's sessions; the host's
``HeldExport.data`` holds none."""

SESSION_KIND: Final = "session"
"""The kind under which webauth counts the person's sessions in an erasure's body; the host's
``KindCount.kind`` is never this word."""


class SessionSecretKind(StrEnum):
    """The secrets of a person's sessions that webauth lists as withheld in an export; the host's
    ``Withheld.kind`` is none of them."""

    SESSION_ID = "session_id"
    REFRESH_TOKEN = "refresh_token"
    ID_TOKEN = "id_token"


type ExportValue = (
    str | int | float | bool | None | datetime | Sequence[ExportValue] | Mapping[str, ExportValue]
)
"""What an export's ``data`` may hold. A ``datetime`` carries a time zone. A ``Mapping`` has ``str``
keys, and only a list or a tuple counts as a sequence. A float is finite."""

_KIND_WORD: Final = re.compile(r"[a-z][a-z0-9_-]*")
_PATH_PART: Final = re.compile(r"[a-z0-9][a-z0-9._-]*")


def _require_count(field: str, value: object, *, unit: str) -> None:
    if (rule := non_negative_whole_number_rule(value, unit=unit)) is not None:
        raise ValueError(f"{field} {rule}")


def _require_kind_word(field: str, kind: str, *, reserved: Container[str] = ()) -> None:
    if _KIND_WORD.fullmatch(kind) is None:
        raise ValueError(f"{field} must be a lowercase word, [a-z][a-z0-9_-]*")
    if kind in reserved:
        raise ValueError(f"{field} must not be a word webauth writes itself")


class WithheldReason(StrEnum):
    """Why an export leaves a kind out: it is a ``SECRET``, or it belongs to ``OTHERS``."""

    SECRET = "secret"
    OTHERS = "others"


@dataclass(frozen=True)
class Withheld:
    """A kind of data an export leaves out, with how many items it holds and why.

    ``kind`` is a lowercase word (``[a-z][a-z0-9_-]*``) that is none of ``SessionSecretKind``'s;
    ``count`` is a whole number from 0 up. ``ValueError`` at construction names the field.
    """

    kind: str
    count: int
    reason: WithheldReason

    def __post_init__(self) -> None:
        _require_kind_word("Withheld.kind", self.kind, reserved=SessionSecretKind)
        _require_count("Withheld.count", self.count, unit="items")


type FileReader = AbstractContextManager[io.Reader[bytes]]
"""An open file of the host, read in blocks and closed at the exit."""


@dataclass(frozen=True)
class HeldFile:
    """One file the host holds about a person, which an export carries under ``files/``.

    ``path`` lies below ``files/`` and every part of it matches ``[a-z0-9][a-z0-9._-]*``; a
    file's own title belongs in ``HeldExport.data``. ``kind`` is the app's own lowercase word
    (``[a-z][a-z0-9_-]*``) and ``bytes`` the size the host's row or listing states, a whole
    number from 0 up. ``ValueError`` at construction names the field, never its value.

    ``open`` is called after ``PersonHoldings.export`` has returned, at most once, on a worker
    thread, as are the reads and the close, not always the same one. It may be read for as long
    as the caller takes to download, so it holds no transaction, no lock and no database
    connection. A file that is gone by then raises. What ``open``, the read or the close raises
    names no path, key or subject, its cause included, because the server logs it with its
    traceback: a plain ``FileNotFoundError`` carries the path, so the host raises an error of its
    own ``from None``.
    """

    path: PurePosixPath
    kind: str
    bytes: int
    open: Callable[[], FileReader]

    def __post_init__(self) -> None:
        parts = self.path.parts
        if not parts or not all(_PATH_PART.fullmatch(part) for part in parts):
            raise ValueError(
                "HeldFile.path must be relative, each part [a-z0-9][a-z0-9._-]*, and not empty"
            )
        _require_kind_word("HeldFile.kind", self.kind)
        _require_count("HeldFile.bytes", self.bytes, unit="bytes")


@dataclass(frozen=True)
class HeldExport:
    """What the host holds about one person, as an export carries it.

    ``data`` is the app's own structure: ``ExportValue``s under ``str`` keys, none of them
    ``SESSIONS_DATA_KEY``. A value outside ``ExportValue`` is refused by value. ``files`` are the
    person's files, ``()`` for a host without files: no two have one path, and no path is a folder
    of another's. ``withheld`` lists what the host leaves out. ``ValueError`` at construction
    names the field and the type of a refused value, never the value.
    """

    data: Mapping[str, object]
    files: tuple[HeldFile, ...]
    withheld: tuple[Withheld, ...]

    def __post_init__(self) -> None:
        if SESSIONS_DATA_KEY in self.data:
            raise ValueError(f"HeldExport.data must not hold the key {SESSIONS_DATA_KEY!r}")
        export_json_of("HeldExport.data", self.data)
        paths = {file.path for file in self.files}
        if len(paths) != len(self.files):
            raise ValueError("HeldExport.files must not hold a path twice")
        if any(folder in paths for path in paths for folder in path.parents):
            raise ValueError("HeldExport.files must not hold a file that is a folder of another")


@dataclass(frozen=True)
class KindCount:
    """How many items of one kind the host holds about a person, or, in ``stop_work``'s answer,
    how many of that kind of work still run for the person.

    ``kind`` is a lowercase word (``[a-z][a-z0-9_-]*``) that is not ``SESSION_KIND``; ``count`` is
    a whole number from 0 up. ``ValueError`` at construction names the field.
    """

    kind: str
    count: int

    def __post_init__(self) -> None:
        _require_kind_word("KindCount.kind", self.kind, reserved=(SESSION_KIND,))
        _require_count("KindCount.count", self.count, unit="items")


class OthersAction(StrEnum):
    """What an erasure does to what other people keep: ``DELETE`` an object they lose, ``END`` an
    activity they take part in, or ``REDACT`` the person's part of a record they keep."""

    DELETE = "delete"
    END = "end"
    REDACT = "redact"


@dataclass(frozen=True)
class OthersCount:
    """How many items of one kind an erasure changes in what other people keep or take part in,
    and how. ``kind`` is a lowercase word and ``count`` a whole number from 0 up."""

    kind: str
    count: int
    action: OthersAction

    def __post_init__(self) -> None:
        _require_kind_word("OthersCount.kind", self.kind)
        _require_count("OthersCount.count", self.count, unit="items")


@dataclass(frozen=True)
class PersonCounts:
    """What the host holds about a person, or what an erasure removed, as counts: ``kinds`` of the
    person's own and ``affects_others`` for what the erasure changes for other people. Neither
    lists the person's sessions, which webauth counts itself."""

    kinds: tuple[KindCount, ...]
    affects_others: tuple[OthersCount, ...]


@dataclass(frozen=True)
class Leftover:
    """Data an erasure could not remove: its kind, how many items, and where it lies.

    ``path`` is relative to the host's data volume and holds no ``..``, and may name the person's
    internal id but never a name, an email or file content. ``ValueError`` at construction names
    the field.
    """

    kind: str
    count: int
    path: PurePosixPath

    def __post_init__(self) -> None:
        _require_kind_word("Leftover.kind", self.kind)
        _require_count("Leftover.count", self.count, unit="items")
        if self.path.is_absolute() or ".." in self.path.parts:
            raise ValueError("Leftover.path must be a relative PurePosixPath without '..'")


@dataclass(frozen=True)
class ErasureIncomplete:
    """What an erasure removed (``counts``) and what it left (``leftover``, empty when it can name
    nothing), answered by ``PersonHoldings.erase`` when a repeat is still needed."""

    counts: PersonCounts
    leftover: tuple[Leftover, ...]


class PersonHoldings(Protocol):
    """What the host holds about a person, which the people routes ask for.

    The frame calls each method on one of webauth's worker threads, after it has left its own
    ``SignInTransaction`` entry, so the host may take its own sign-in lock there. A host whose
    state is bound to the event loop reaches it with ``anyio.from_thread.run``. For an erasure,
    ``stop_work``'s enter, ``erase`` and ``stop_work``'s exit run in one call on one thread, so a
    thread-bound lock is safe, and a cancelled request does not interrupt the call. A
    ``StoreUnavailableError`` from ``export``, ``census`` or ``stop_work``'s enter answers 503,
    which promises that nothing changed; every later failure of an erasure answers the plain 500.
    """

    def export(self, subject: str) -> HeldExport:
        """Everything the host holds about ``subject``, the sessions webauth stores aside.

        ``subject`` is the person's ``sub``, compared exactly. A host that keeps files of the
        person hands each one as a ``HeldFile``, and lists one it leaves out in ``withheld``. A
        subject the host holds nothing of gives empty ``data``, no ``files`` and no ``withheld``,
        and creates no account. A subject whose account is gone but whose files remain is one the
        host still holds something of.
        """
        ...

    def census(self, subject: str) -> PersonCounts:
        """What ``erase`` would remove or change for ``subject``, running work included as a kind.

        It never waits and changes nothing. It counts only what still names the person, so a
        second call after a complete erasure reads zero, and a subject the host holds nothing of
        reads zero and creates no account.
        """
        ...

    def stop_work(self, subject: str) -> AbstractContextManager[tuple[KindCount, ...]]:
        """Block new work for ``subject``, cancel its queued and retrying work, wait at most 60
        seconds for the rest, and yield the kinds still running, or ``()`` when clear.

        The block lifts at the exit, also when the block raised. The cancellation may commit on
        its own, so the enter raises ``StoreUnavailableError`` only before it has blocked or
        cancelled anything, and any other error after that. It holds no ``SignInTransaction``
        entry and not the lock that transaction takes, because the frame enters one inside the
        block. A seat in a live activity is not busy: the person is taken out by ``erase``.
        """
        ...

    def erase(self, subject: str) -> PersonCounts | ErasureIncomplete:
        """Remove everything the host holds about ``subject``, the sessions webauth ended aside,
        and answer what it removed, or what it could not.

        Delete files before the rows that locate them, or keep them findable through a per-person
        directory, so a repeat finds everything. The order of everything else, the account
        included, is the host's. A session that arose after the frame ended the person's must not
        outlive the account: the account's delete cascades to it (PGSTORE-01), or fails on the
        foreign key of the late session, so that a repeat ends it. A subject the host holds nothing
        of answers zeros and creates no account. A raise leaves what the host's own transactions
        committed, and a repeat finishes the erasure.
        """
        ...
