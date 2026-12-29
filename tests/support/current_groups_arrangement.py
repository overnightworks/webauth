"""The arrangement of the ``current_groups`` tests: a live session and an issuer whose refresh
grant answers a signed ID token, over both shapes of ``SessionTransaction``: a host transaction
(``in_transaction``) and a store that commits every statement (``nullcontext``)."""

from __future__ import annotations

import inspect
from contextlib import nullcontext
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from operator import attrgetter
from typing import TYPE_CHECKING, Any

import pytest
from pydantic import SecretStr
from starlette.requests import HTTPConnection

from tests.support.account_arrangement import FakeUser
from tests.support.oidc_arrangement import (
    ISSUED_REFRESH_TOKEN,
    FakeClock,
    a_fake_issuer,
    a_realm_client_config,
    changed,
    segment,
)
from tests.support.oidc_relying_party import a_relying_party_for
from tests.support.session_store_arrangement import FakeSessionRecord, SessionRecordsInMemory
from tests.support.web_auth_config_arrangement import (
    SESSION_IDLE_SECONDS,
    session_cookie_header,
)
from tests.support.webauth_arrangement import (
    FIXED_INSTANT,
    a_web_auth_config_that_counts,
)
from webauth.cookies import sign_session_id
from webauth.oidc import OidcRefusalReason, OidcRelyingParty
from webauth.oidc_login import (
    AccessTokenRefusal,
    AccessTokenRefusalReason,
    current_groups,
    fresh_access_token,
)
from webauth.session_groups import SessionGroups
from webauth.testing import ABSENT, FakeIssuer

if TYPE_CHECKING:
    from collections.abc import Callable

    from webauth.config import WebAuthConfig
    from webauth.ports import SessionGrantTransaction

SESSION_ID = "session-under-test"
SESSION_SUBJECT = FakeUser().id
NONCE = "nonce-of-the-login"
LEEWAY = a_realm_client_config().leeway_seconds
GROUPS = ["/apps/notes", "/apps/notes/billing"]


def _in_transaction(sessions: SessionRecordsInMemory) -> SessionGrantTransaction:
    return sessions.in_transaction


def _as_it_stands(sessions: SessionRecordsInMemory) -> SessionGrantTransaction:
    return lambda: nullcontext(sessions)


SHAPES = pytest.mark.parametrize(
    "provider_of",
    [
        pytest.param(_in_transaction, id="transaction"),
        pytest.param(_as_it_stands, id="nullcontext"),
    ],
)
ROTATIONS = pytest.mark.parametrize(
    "rotation",
    [
        pytest.param({}, id="rotated"),
        pytest.param({"refresh_token": ISSUED_REFRESH_TOKEN}, id="echoed"),
        pytest.param({"refresh_token": ABSENT}, id="omitted"),
    ],
)
SESSION_ENDED = AccessTokenRefusal(AccessTokenRefusalReason.SESSION_ENDED)
SIGN_IN_AGAIN = AccessTokenRefusal(AccessTokenRefusalReason.SIGN_IN_AGAIN)


def a_websocket_connection(headers: list[tuple[bytes, bytes]]) -> HTTPConnection:
    return HTTPConnection({"type": "websocket", "headers": headers, "query_string": b""})


def a_stored_id_token(**claims: Any) -> SecretStr:
    """What the login stored: a token the call never reads."""
    payload = changed({"sub": "user-1", "nonce": NONCE, "exp": 1}, claims)
    return SecretStr(f"{segment({'typ': 'JWT'})}.{segment(payload)}.signature")


STORED_ID_TOKEN = a_stored_id_token()


def _caller_module() -> str:
    """The module that called the function calling this one."""
    return inspect.stack(context=0)[2].frame.f_globals["__name__"]


class _RecordThatForbidsReadingItsIdToken(FakeSessionRecord):
    """A record whose ID token the library must not read; the test store's own copies may."""

    def __getattribute__(self, name: str) -> object:
        if name == "id_token" and _caller_module().startswith("webauth."):
            raise AssertionError("current_groups read the stored ID token")
        return super().__getattribute__(name)


def unreadable_id_token_of(record: FakeSessionRecord) -> SessionRecordsInMemory:
    return SessionRecordsInMemory(
        _RecordThatForbidsReadingItsIdToken(
            id=record.id,
            user=record.user,
            created_at=record.created_at,
            expires_at=record.expires_at,
            refresh_token=record.refresh_token,
        )
    )


@dataclass
class Arrangement:
    """A live session at ``FIXED_INSTANT`` holding ``rt-1`` and a stored ID token, and the
    issuer whose refresh grant answers a signed ID token of the session's subject, holding
    ``GROUPS``."""

    issuer: FakeIssuer
    sessions: SessionRecordsInMemory
    clock: FakeClock
    config: WebAuthConfig
    relying_party: OidcRelyingParty
    answered_tokens: list[str] = field(default_factory=list[str])

    def answer_with_access_token(self) -> None:
        token = "access-token-of-the-scenario"
        self.issuer.refresh_answer_members["access_token"] = token
        self.answered_tokens.append(token)

    def answer_with_claims(self, **claim_changes: Any) -> None:
        """Change the claims of the ID tokens the session's subject is answered from now on;
        `ABSENT` removes a member."""
        self.issuer.subject_claims[SESSION_SUBJECT] |= claim_changes

    def current_groups(
        self,
        provider: SessionGrantTransaction,
        session_id: str = SESSION_ID,
    ) -> tuple[str, ...] | AccessTokenRefusal:
        return current_groups(
            self.relying_party,
            session_id,
            session_transaction=provider,
            config=self.config,
        )

    def fresh_access_token(
        self,
        provider: SessionGrantTransaction,
        session_id: str = SESSION_ID,
    ) -> SecretStr | AccessTokenRefusal:
        return fresh_access_token(
            self.relying_party,
            session_id,
            session_transaction=provider,
            config=self.config,
        )

    def session_groups(self) -> SessionGroups:
        return SessionGroups(
            self.relying_party,
            lambda: nullcontext(self.sessions),
            self.config,
        )

    def connection_of_the_session(self) -> HTTPConnection:
        cookie = sign_session_id(SESSION_ID, self.config.signing_key)
        return a_websocket_connection([(b"cookie", session_cookie_header(cookie).encode())])

    @property
    def stored_refresh_token(self) -> str | None:
        record = self.sessions.load(SESSION_ID)
        if record is None or record.refresh_token is None:
            return None
        return record.refresh_token.get_secret_value()

    @property
    def requests_made(self) -> int:
        return len(self.issuer.requests)


def an_arrangement(
    sessions_of: Callable[[FakeSessionRecord], SessionRecordsInMemory] = SessionRecordsInMemory,
    *,
    refresh_token: str | None = ISSUED_REFRESH_TOKEN,
    id_token: SecretStr | None = STORED_ID_TOKEN,
    leeway_seconds: int = LEEWAY,
    clock_now: float = FIXED_INSTANT.timestamp(),
) -> Arrangement:
    clock = FakeClock(clock_now)
    issuer = a_fake_issuer(subject=SESSION_SUBJECT, clock=clock)
    issuer.subject_claims[SESSION_SUBJECT] = {"groups": list(GROUPS)}
    config = a_web_auth_config_that_counts(wall_clock=clock)
    now = datetime.fromtimestamp(clock.now, UTC)
    record = FakeSessionRecord(
        id=SESSION_ID,
        user=FakeUser(),
        created_at=now - timedelta(minutes=5),
        expires_at=now + timedelta(seconds=SESSION_IDLE_SECONDS),
        refresh_token=None if refresh_token is None else SecretStr(refresh_token),
        id_token=id_token,
    )
    relying_party = a_relying_party_for(
        issuer.post_token_request,
        a_realm_client_config(leeway_seconds=leeway_seconds),
        clock,
        fetch_key_set=issuer.fetch_key_set,
    )
    return Arrangement(issuer, sessions_of(record), clock, config, relying_party)


BOTH_READS = pytest.mark.parametrize(
    "read",
    [Arrangement.current_groups, Arrangement.fresh_access_token],
    ids=attrgetter("__name__"),
)


def the_answer_of(read: Callable[..., object], arrangement: Arrangement) -> object:
    """What `read` answers for the standing session of `arrangement`, once
    `answer_with_access_token` has named the token of its grant."""
    if read is Arrangement.current_groups:
        return tuple(GROUPS)
    return SecretStr(arrangement.answered_tokens[-1])


def an_issuer_reason(outcome: object) -> OidcRefusalReason | None:
    assert isinstance(outcome, AccessTokenRefusal), outcome
    assert outcome.reason is AccessTokenRefusalReason.ISSUER_UNAVAILABLE
    assert outcome.issuer_refusal is not None
    return outcome.issuer_refusal.reason
