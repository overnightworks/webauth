"""The OIDC host the login tests drive: a FastAPI host, a fake issuer and its stores."""

from __future__ import annotations

import enum
import json
import urllib.parse
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, fields, replace
from datetime import datetime
from typing import Any, cast

import anyio
import pytest
from fastapi import Depends, FastAPI, Request, Response
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from httpx import Response as HttpxResponse
from pydantic import SecretStr
from starlette.types import Message
from webauth_testing import ABSENT, FakeIssuer

from tests.support.account_arrangement import (
    FakeUser,
    UsersInMemory,
    WriteLockInMemory,
    require_held_lock,
)
from tests.support.gated_stack_arrangement import install_the_gated_stack
from tests.support.oidc_arrangement import (
    ISSUED_REFRESH_TOKEN,
    FakeClock,
    LogoutPage,
    a_fake_issuer,
    a_realm_client_config,
    an_issuer_called_through,
)
from tests.support.provider_metadata import a_provider_metadata
from tests.support.session_store_arrangement import FakeSessionRecord, SessionRecordsInMemory
from tests.support.webauth_arrangement import (
    ADMIN_ROLE,
    HTTPS_TEST_SERVER,
    RecordingAuditSink,
    a_web_auth_config,
    an_http_scope,
    drive,
)
from webauth.admission import AdmissionConfig, EverySubject, GroupPath, NoAdmins
from webauth.config import WebAuthConfig, web_auth_config
from webauth.cookies._signed import pending_login_cookie_name, pending_login_cookie_prefix
from webauth.dependencies import account_language_of_session, admin_user, current_user
from webauth.jwt_verification import KeySetFetch
from webauth.oidc import (
    OidcClientConfig,
    OidcRefusal,
    OidcRelyingParty,
)
from webauth.policies import (
    BodySizePolicy,
    RateLimitBudget,
    RateLimitPolicy,
)
from webauth.ports import (
    AccountKind,
    AuthenticatedUser,
    SessionRecord,
    SessionRecordStore,
    SessionSummary,
    SignInStores,
    SubjectUserStore,
    UsernameTakenError,
    UserRecord,
)
from webauth.sign_in_routes import (
    LogoutPageText,
    SignInPaths,
    SignInRefusal,
)
from webauth.web_auth import SignInPages

BOUND_ISSUER = "https://id.example/realms/lab"
LOGIN_GROUP = GroupPath("/apps/lab")
ADMIN_GROUP = GroupPath(f"{LOGIN_GROUP}/admin")
ADMISSION = AdmissionConfig(
    bound_issuer=BOUND_ISSUER,
    login_group=LOGIN_GROUP,
    admin_group=ADMIN_GROUP,
)
EVERYONE = replace(ADMISSION, login_group=EverySubject.OF_THE_BOUND_ISSUER)
NO_ADMINS = replace(ADMISSION, admin_group=NoAdmins.IN_THIS_APP)
EVERYONE_WITH_ADMIN_GROUP = replace(EVERYONE, admin_group=GroupPath("/apps/other/admin"))
SUBJECT = "5f0c2a1e-7d4b-4c55-9a51-2f8e3c6b1d90"
LEGACY_ADMIN = FakeUser(id=SUBJECT, username="lena.legacy", role=ADMIN_ROLE)


NOW = 1_800_000_000
CLIENT_ID = "lab-app <\"&'>"
START_PATH = "/login/oidc"
CALLBACK_PATH = "/auth/callback"
LOGOUT_PATH = "/logout"
LANGUAGE_PATH = "/language"
BOUND_DISCOVERY = json.loads(a_provider_metadata(BOUND_ISSUER))
END_SESSION_ENDPOINT = BOUND_DISCOVERY["end_session_endpoint"]
LOGOUT_BUTTON_LABEL = "Sign <out> & \"go'"
LOGOUT_LANGUAGE = "en-US"
LOGOUT_PAGE_TEXT = LogoutPageText(language=LOGOUT_LANGUAGE, button_label=LOGOUT_BUTTON_LABEL)
BACKCHANNEL_LOGOUT_PATH = "/auth/backchannel-logout"
SIGN_IN_PATHS = SignInPaths(
    start=START_PATH,
    callback=CALLBACK_PATH,
    logout=LOGOUT_PATH,
    backchannel_logout=BACKCHANNEL_LOGOUT_PATH,
)
BACKCHANNEL_LOGOUT_MAX_BODY_BYTES = 32 * 1024
DEFAULT_MAX_BODY_BYTES = 1024


def a_client_config() -> OidcClientConfig:
    return a_realm_client_config(
        issuer=BOUND_ISSUER,
        authorization_endpoint=BOUND_DISCOVERY["authorization_endpoint"],
        token_endpoint=BOUND_DISCOVERY["token_endpoint"],
        jwks_url=BOUND_DISCOVERY["jwks_uri"],
        end_session_endpoint=END_SESSION_ENDPOINT,
        client_id=CLIENT_ID,
        client_secret=SecretStr("client-secret"),
        redirect_uri=f"{HTTPS_TEST_SERVER}{CALLBACK_PATH}",
        post_logout_redirect_uri=f"{HTTPS_TEST_SERVER}/",
        scopes=("openid",),
    )


class TransactionKind(enum.Enum):
    """What the host's ``SignInTransaction`` does when its block fails."""

    PER_CALL = "serializes only: every store call stands whatever happens later"
    ROLLING_BACK = "restores accounts, sessions and audit events when the block or its exit fails"


class UsersWithCaseInsensitiveUsernames(UsersInMemory):
    """A store whose unique index ignores case."""

    def create_for_subject(
        self, subject: str, username: str, role: str, kind: AccountKind
    ) -> FakeUser:
        if any(user.username.casefold() == username.casefold() for user in self.list()):
            raise UsernameTakenError("Username is already taken")
        return super().create_for_subject(subject, username, role, kind)


class UsersWithoutUniqueUsernames(UsersInMemory):
    """A store with no unique index on the username."""

    def create_for_subject(
        self, subject: str, username: str, role: str, kind: AccountKind
    ) -> FakeUser:
        require_held_lock(self._lock)
        user = FakeUser(id=subject, username=username, role=role, kind=kind)
        self._users[subject] = user
        return user


class UsersWithSnapshots(UsersInMemory):
    """Accounts that can be put back as they were."""

    def snapshot(self) -> Callable[[], None]:
        users, usernames = dict(self._users), dict(self._usernames)
        stored = [(user, user.role, user.kind) for user in users.values()]

        def restore() -> None:
            self._users, self._usernames = dict(users), dict(usernames)
            for user, role, kind in stored:
                user.role = role
                user.kind = kind

        return restore


class UsersWithSnapshotsAndNoUniqueUsernames(UsersWithSnapshots, UsersWithoutUniqueUsernames):
    """Accounts that can be put back as they were, in a store with no unique username index."""


class UsersWithSnapshotsAndCaseInsensitiveUsernames(
    UsersWithSnapshots, UsersWithCaseInsensitiveUsernames
):
    """Accounts that can be put back as they were, in a store whose unique index ignores case."""


class _WindowClosedError(AssertionError):
    """A record was used after the transaction's exit."""


class _Window:
    def __init__(self) -> None:
        self.open = True

    def require_open(self, name: str) -> None:
        if not self.open:
            raise _WindowClosedError(f"{name} used after the sign-in transaction's exit")


class _GuardedUser(UserRecord):
    """An account record that fails once its window closed."""

    def __init__(self, wrapped: UserRecord, window: _Window) -> None:
        self._wrapped = wrapped
        self._window = window

    @property
    def id(self) -> str:
        self._window.require_open("id")
        return self._wrapped.id

    @property
    def username(self) -> str:
        self._window.require_open("username")
        return self._wrapped.username

    @property
    def role(self) -> str:
        self._window.require_open("role")
        return self._wrapped.role

    @property
    def kind(self) -> AccountKind:
        self._window.require_open("kind")
        return self._wrapped.kind


class _GuardedAccounts(SubjectUserStore):
    """The accounts, handing out records that fail once the window closed."""

    def __init__(self, wrapped: SubjectUserStore, window: _Window) -> None:
        self._wrapped = wrapped
        self._window = window

    def get(self, user_id: str) -> UserRecord | None:
        self._window.require_open("get")
        user = self._wrapped.get(user_id)
        return None if user is None else _GuardedUser(user, self._window)

    def create_for_subject(
        self, subject: str, username: str, role: str, kind: AccountKind
    ) -> UserRecord:
        self._window.require_open("create_for_subject")
        return _GuardedUser(
            self._wrapped.create_for_subject(subject, username, role, kind), self._window
        )

    def set_role(self, user_id: str, role: str) -> UserRecord:
        self._window.require_open("set_role")
        return _GuardedUser(self._wrapped.set_role(user_id, role), self._window)

    def set_kind(self, user_id: str, kind: AccountKind) -> UserRecord:
        self._window.require_open("set_kind")
        return _GuardedUser(self._wrapped.set_kind(user_id, kind), self._window)


class _GuardedSession(SessionRecord):
    """A session record that fails once its window closed."""

    def __init__(self, wrapped: SessionRecord, window: _Window) -> None:
        self._wrapped = wrapped
        self._window = window

    @property
    def id(self) -> str:
        self._window.require_open("id")
        return self._wrapped.id

    @property
    def user(self) -> UserRecord:
        self._window.require_open("user")
        return _GuardedUser(self._wrapped.user, self._window)

    @property
    def created_at(self) -> datetime:
        self._window.require_open("created_at")
        return self._wrapped.created_at

    @property
    def expires_at(self) -> datetime:
        self._window.require_open("expires_at")
        return self._wrapped.expires_at

    @property
    def refresh_token(self) -> SecretStr | None:
        self._window.require_open("refresh_token")
        return self._wrapped.refresh_token

    @property
    def id_token(self) -> SecretStr | None:
        self._window.require_open("id_token")
        return self._wrapped.id_token

    @property
    def account_language(self) -> str | None:
        self._window.require_open("account_language")
        return self._wrapped.account_language


_SUMMARY_FIELDS = frozenset(field.name for field in fields(SessionSummary))


class _GuardedSessionSummary(SessionSummary):
    """A session summary whose fields fail to read once its window closed."""

    def __init__(self, wrapped: SessionSummary, window: _Window) -> None:
        super().__init__(
            started_at=wrapped.started_at,
            expires_at=wrapped.expires_at,
            account_language=wrapped.account_language,
            holds_refresh_token=wrapped.holds_refresh_token,
            holds_id_token=wrapped.holds_id_token,
        )
        self._window = window

    def __getattribute__(self, name: str) -> object:
        if name in _SUMMARY_FIELDS:
            self._window.require_open(name)
        return super().__getattribute__(name)


class _GuardedSessions(SessionRecordStore):
    """The sessions, handing out records that fail once the window closed."""

    def __init__(self, wrapped: SessionRecordStore, window: _Window) -> None:
        self._wrapped = wrapped
        self._window = window

    def load(self, session_id: str) -> SessionRecord | None:
        self._window.require_open("load")
        record = self._wrapped.load(session_id)
        return None if record is None else _GuardedSession(record, self._window)

    def touch(self, session_id: str, *, expires_at: datetime) -> bool:
        self._window.require_open("touch")
        return self._wrapped.touch(session_id, expires_at=expires_at)

    def replace_refresh_token(self, session_id: str, *, refresh_token: SecretStr) -> bool:
        self._window.require_open("replace_refresh_token")
        return self._wrapped.replace_refresh_token(session_id, refresh_token=refresh_token)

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
    ) -> SessionRecord:
        self._window.require_open("create")
        return _GuardedSession(
            self._wrapped.create(
                user_id,
                session_id=session_id,
                now=now,
                expires_at=expires_at,
                refresh_token=refresh_token,
                id_token=id_token,
                account_language=account_language,
            ),
            self._window,
        )

    def delete(self, session_id: str) -> None:
        self._window.require_open("delete")
        self._wrapped.delete(session_id)

    def delete_for_user(self, user_id: str) -> int:
        self._window.require_open("delete_for_user")
        return self._wrapped.delete_for_user(user_id)

    def prune_overflow(self, user_id: str, keep_newest: int) -> None:
        self._window.require_open("prune_overflow")
        self._wrapped.prune_overflow(user_id, keep_newest)

    def summaries_for_user(self, user_id: str) -> tuple[SessionSummary, ...]:
        self._window.require_open("summaries_for_user")
        return tuple(
            _GuardedSessionSummary(summary, self._window)
            for summary in self._wrapped.summaries_for_user(user_id)
        )


class RecordingSignInTransaction:
    """The host's ``SignInTransaction`` over the host's stores and its one lock.

    It counts its entries and refuses to be entered again from inside its own block.
    ``strict`` hands the route stores whose records fail once the block is left.
    ``exit_failure`` is raised after a clean block, as an exit that fails to commit;
    ``entry_failure`` is raised when the transaction is entered."""

    def __init__(
        self,
        kind: TransactionKind,
        *,
        accounts: UsersWithSnapshots,
        sessions: SessionRecordsInMemory,
        audit: RecordingAuditSink,
        lock: WriteLockInMemory,
        strict: bool,
    ) -> None:
        self.kind = kind
        self.entries = 0
        self.exit_failure: Exception | None = None
        self.entry_failure: Exception | None = None
        self.cleanup_failure: Exception | None = None
        self._accounts = accounts
        self._sessions = sessions
        self._audit = audit
        self._lock = lock
        self._strict = strict
        self._open = 0

    def __call__(self) -> AbstractContextManager[SignInStores]:
        if self.entry_failure is not None:
            raise self.entry_failure
        return self._entered()

    @contextmanager
    def _entered(self) -> Iterator[SignInStores]:
        with self._lock.hold():
            if self._open:
                raise AssertionError("the sign-in transaction was entered from inside its block")
            self.entries += 1
            self._open += 1
            window = _Window()
            try:
                with self._failing_as_the_kind_does():
                    yield self._stores(window)
                    if self.exit_failure is not None:
                        raise self.exit_failure
            except BaseException:
                if self.cleanup_failure is not None:
                    raise self.cleanup_failure from None
                raise
            finally:
                window.open = False
                self._open -= 1

    @contextmanager
    def _failing_as_the_kind_does(self) -> Iterator[None]:
        if self.kind is TransactionKind.PER_CALL:
            yield
            return
        restore_accounts = self._accounts.snapshot()
        events = list(self._audit.account_events)
        try:
            with self._sessions.transaction():
                yield
        except BaseException:
            restore_accounts()
            self._audit.account_events[:] = events
            raise

    def _stores(self, window: _Window) -> SignInStores:
        if not self._strict:
            return SignInStores(self._accounts, self._sessions, self._audit)
        return SignInStores(
            _GuardedAccounts(self._accounts, window),
            _GuardedSessions(self._sessions, window),
            self._audit,
        )


class StoreDown(Exception):
    pass


def failing(owner: object, name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Make ``owner.name`` raise ``StoreDown`` until the monkeypatch is undone."""

    def down(*_arguments: object, **_keywords: object) -> None:
        raise StoreDown

    monkeypatch.setattr(owner, name, down)


def _the_refusal_as_json(_request: Request, refusal: SignInRefusal) -> Response:
    cause = refusal.cause
    reason = cause.reason.value if isinstance(cause, OidcRefusal) else cause.value
    return JSONResponse({"refusal": reason}, status_code=403)


@dataclass
class OidcHost:
    """A host application and the browser that visits it."""

    client: TestClient
    issuer: FakeIssuer
    wall_clock: FakeClock
    accounts: UsersWithSnapshots
    sessions: SessionRecordsInMemory
    audit: RecordingAuditSink
    config: WebAuthConfig
    lock: WriteLockInMemory
    relying_party: OidcRelyingParty
    transaction: RecordingSignInTransaction
    refusals: list[SignInRefusal]
    answer_refusals: Callable[[Request, SignInRefusal], Response] = _the_refusal_as_json
    """What the host's refusal hook answers; a test replaces it."""

    @property
    def app(self) -> FastAPI:
        """The host application behind `client`."""
        return cast("FastAPI", self.client.app)

    @property
    def issued_id_tokens(self) -> list[str]:
        return self.issuer.issued_id_tokens

    def start(self, *, return_to: str | None = None) -> str:
        """Visit the start route; answer the authorization URL it redirects the browser to."""
        params = {} if return_to is None else {"next": return_to}
        return self.client.get(START_PATH, params=params).headers["location"]

    def drive_start(self) -> tuple[list[Message], BaseException | None]:
        """Visit the start route below the test client: the ASGI messages it sent and the
        exception it raised, if any."""
        scope = an_http_scope(self.app, START_PATH, headers=[(b"host", b"testserver")])
        messages, raised = anyio.run(lambda: drive(self.app, scope, body_chunks=[]))
        return messages, raised

    def sign_in_at_issuer(self, *, return_to: str | None = None) -> str:
        """Start a login and sign in at the issuer as `SUBJECT`, who holds the host's claims
        as they stand in the issuer; answer the callback query."""
        return self.issuer.authorize(self.start(return_to=return_to), subject=SUBJECT)

    def callback(self, query: str, *, cookie: str | None = None) -> HttpxResponse:
        """Return to the callback route, with the browser's cookies or only ``cookie``."""
        if cookie is not None:
            self.client.cookies.clear()
        headers = {} if cookie is None else {"cookie": cookie}
        return self.client.get(f"{CALLBACK_PATH}?{query}", headers=headers)

    def account_language(self) -> str | None:
        """What the host's page route answers from the browser's session cookie."""
        return self.client.get(LANGUAGE_PATH).json()["language"]

    def pending_cookie_names(self) -> set[str]:
        prefix = pending_login_cookie_prefix(secure=self.config.cookie_secure)
        return {name for name in self.client.cookies if name.startswith(prefix)}

    def pending_cookie_name(self, query: str) -> str:
        [state] = urllib.parse.parse_qs(query)["state"]
        return pending_login_cookie_name(state, secure=self.config.cookie_secure)

    def pending_cookie(self, query: str) -> str:
        """The ``name=value`` the browser holds for the login of ``query``."""
        name = self.pending_cookie_name(query)
        return f"{name}={self.client.cookies[name]}"


def an_issuer_for_a_host(
    clock: Callable[[], float], groups_claim: object, locale_claim: object = ABSENT
) -> FakeIssuer:
    """The fake issuer of a host bound to `BOUND_ISSUER`, where `SUBJECT` signs in holding the
    claims of a person: a username, `groups_claim` and `locale_claim`."""
    issuer = a_fake_issuer(subject=SUBJECT, issuer=BOUND_ISSUER, client_id=CLIENT_ID, clock=clock)
    issuer.subject_claims[SUBJECT] = {
        "preferred_username": "lena",
        "groups": groups_claim,
        "locale": locale_claim,
    }
    return issuer


def _add_the_signed_in_routes(app: FastAPI, sessions: SessionRecordsInMemory) -> None:
    @app.get("/admin")
    def admin(user: AuthenticatedUser = Depends(admin_user)) -> dict[str, str]:
        return {"username": user.username}

    @app.get("/me")
    def me(user: AuthenticatedUser = Depends(current_user)) -> dict[str, str]:
        return {"username": user.username}

    @app.get(LANGUAGE_PATH)
    def language(request: Request) -> dict[str, str | None]:
        return {
            "language": account_language_of_session(
                request, sessions=sessions, config=web_auth_config(request)
            )
        }


@dataclass(frozen=True)
class _HostStores:
    """The host's accounts, sessions, audit and sign-in transaction over one write lock."""

    lock: WriteLockInMemory
    accounts: UsersWithSnapshots
    sessions: SessionRecordsInMemory
    audit: RecordingAuditSink
    transaction: RecordingSignInTransaction


def _the_stores_of_a_host(
    users: tuple[FakeUser, ...],
    stored_session: FakeSessionRecord | None,
    transaction_kind: TransactionKind,
    strict_records: bool,
    account_store: type[UsersWithSnapshots],
) -> _HostStores:
    lock = WriteLockInMemory()
    accounts = account_store(*users, lock=lock)
    sessions = SessionRecordsInMemory(stored_session, users=accounts, lock=lock)
    audit = RecordingAuditSink()
    transaction = RecordingSignInTransaction(
        transaction_kind,
        accounts=accounts,
        sessions=sessions,
        audit=audit,
        lock=lock,
        strict=strict_records,
    )
    return _HostStores(lock, accounts, sessions, audit, transaction)


def _a_client_of(app: FastAPI, root_path: str) -> TestClient:
    return TestClient(
        app,
        base_url=HTTPS_TEST_SERVER,
        cookies={},
        root_path=root_path,
        follow_redirects=False,
        raise_server_exceptions=False,
    )


def _a_host_app(sessions: SessionRecordsInMemory) -> FastAPI:
    app = FastAPI()
    _add_the_signed_in_routes(app, sessions)
    return app


def _the_rate_limit_of_a_host(address_budget: int | None) -> RateLimitPolicy | None:
    return (
        None
        if address_budget is None
        else RateLimitPolicy(default=RateLimitBudget("host", address_budget, 60))
    )


def _pages_recording_refusals(
    holder: list[OidcHost],
    logout_page_text: Callable[[Request], LogoutPageText],
    ui_language: Callable[[Request], str | None],
) -> SignInPages:
    def refused(request: Request, refusal: SignInRefusal) -> Response:
        holder[0].refusals.append(refusal)
        return holder[0].answer_refusals(request, refusal)

    return SignInPages(refused=refused, logout_page_text=logout_page_text, ui_language=ui_language)


def _the_host_over(
    stores: _HostStores,
    client: TestClient,
    issuer: FakeIssuer,
    wall_clock: FakeClock,
    config: WebAuthConfig,
    relying_party: OidcRelyingParty,
) -> OidcHost:
    return OidcHost(
        client=client,
        issuer=issuer,
        wall_clock=wall_clock,
        config=config,
        relying_party=relying_party,
        refusals=[],
        lock=stores.lock,
        accounts=stores.accounts,
        sessions=stores.sessions,
        audit=stores.audit,
        transaction=stores.transaction,
    )


def an_oidc_host(
    *users: FakeUser,
    groups_claim: object = (str(LOGIN_GROUP),),
    locale_claim: object = ABSENT,
    address_budget: int | None = None,
    max_sessions: int | None = None,
    root_path: str = "",
    transaction_kind: TransactionKind = TransactionKind.PER_CALL,
    strict_records: bool = False,
    behind_base_http_middleware: bool = False,
    stored_session: FakeSessionRecord | None = None,
    keeps_id_token: bool = True,
    admission: AdmissionConfig = ADMISSION,
    account_store: type[UsersWithSnapshots] = UsersWithSnapshots,
    logout_page_text: Callable[[Request], LogoutPageText] = lambda _request: LOGOUT_PAGE_TEXT,
    ui_language: Callable[[Request], str | None] = lambda _request: None,
    fetch_key_set: KeySetFetch | None = None,
    **config_overrides: object,
) -> OidcHost:
    wall_clock = FakeClock(float(NOW))
    config = a_web_auth_config(**{"wall_clock": wall_clock, **config_overrides})
    stores = _the_stores_of_a_host(
        users, stored_session, transaction_kind, strict_records, account_store
    )
    issuer = an_issuer_for_a_host(config.wall_clock, groups_claim, locale_claim)
    app = _a_host_app(stores.sessions)
    holder: list[OidcHost] = []
    auth = install_the_gated_stack(
        app,
        config=config,
        sessions=stores.sessions.in_transaction,
        sign_in=stores.transaction,
        sign_in_paths=SIGN_IN_PATHS,
        keeps_id_token=keeps_id_token,
        max_sessions=max_sessions,
        client=a_client_config(),
        groups=admission,
        pages=_pages_recording_refusals(holder, logout_page_text, ui_language),
        body_size=BodySizePolicy(default_max_bytes=DEFAULT_MAX_BODY_BYTES),
        rate_limit=_the_rate_limit_of_a_host(address_budget),
        issuer_calls=an_issuer_called_through(
            issuer.post_token_request, fetch_key_set or issuer.fetch_key_set
        ),
    )
    if behind_base_http_middleware:
        app.middleware("http")(_pass_through)
    holder.append(
        _the_host_over(
            stores, _a_client_of(app, root_path), issuer, wall_clock, config, auth.relying_party
        )
    )
    return holder[0]


async def _pass_through(request: Request, call_next: Callable[[Request], Any]) -> Response:
    return await call_next(request)


def set_cookies(response: HttpxResponse) -> dict[str, set[str]]:
    """Each cookie the response sets or clears, by name, with its attributes
    lower-cased and without the clock-dependent ``Expires``."""
    cookies: dict[str, set[str]] = {}
    for header, value in response.headers.multi_items():
        if header == "set-cookie":
            pair, *attributes = value.split("; ")
            cookies[pair.partition("=")[0]] = {
                attribute.lower()
                for attribute in attributes
                if not attribute.lower().startswith("expires=")
            }
    return cookies


def is_cleared(response: HttpxResponse, name: str) -> bool:
    return "max-age=0" in set_cookies(response).get(name, set())


SAME_ORIGIN_FORM = {
    "origin": HTTPS_TEST_SERVER,
    "sec-fetch-site": "same-origin",
    "content-type": "application/x-www-form-urlencoded",
}


def after_signing_in(host: OidcHost) -> OidcHost:
    host.callback(host.sign_in_at_issuer())
    assert stored_refresh_tokens(host) == [ISSUED_REFRESH_TOKEN]
    return host


def post_logout(host: OidcHost, headers: dict[str, str]) -> HttpxResponse:
    return host.client.post(LOGOUT_PATH, headers=headers, follow_redirects=False)


def hint_of(response: HttpxResponse) -> str | None:
    return LogoutPage(response.text).hidden_fields.get("id_token_hint")


OTHER_SUBJECT = "0b6f1d7e-3c8a-4e0b-8d52-6a1f9e4c7b23"


def stored_refresh_tokens(host: OidcHost) -> list[str]:
    return [
        record.refresh_token.get_secret_value()
        for record in host.sessions.list_active()
        if record.refresh_token is not None
    ]


def stored_id_tokens(host: OidcHost) -> list[str]:
    return [
        record.id_token.get_secret_value()
        for record in host.sessions.list_active()
        if record.id_token is not None
    ]
