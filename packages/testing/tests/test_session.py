"""The signed-in session kit writes the row the callback writes and a cookie the gate admits."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from datetime import timedelta
from typing import cast

from pydantic import SecretStr
from webauth_testing import SignedInSession, session_cookies, signed_in_session

from tests.support.account_arrangement import FakeUser
from tests.support.oidc_login_host import SUBJECT, OidcHost, an_oidc_host
from tests.support.session_store_arrangement import FakeSessionRecord
from tests.support.webauth_arrangement import SESSION_IDLE_SECONDS
from webauth.ports import AuditSink, SignInStores, SubjectUserStore

ACCOUNT = FakeUser(id="account-1", username="lena")


class _StoreThatFailsTheTest:
    def __init__(self, label: str) -> None:
        self._label = label

    def __getattr__(self, name: str) -> object:
        raise AssertionError(f"the kit called {self._label}.{name}")


def _transaction_without_accounts(host: OidcHost) -> AbstractContextManager[SignInStores]:
    @contextmanager
    def entered() -> Iterator[SignInStores]:
        with host.lock.hold():
            accounts = cast("SubjectUserStore", _StoreThatFailsTheTest("accounts"))
            audit = cast("AuditSink", _StoreThatFailsTheTest("audit"))
            yield SignInStores(accounts, host.sessions, audit)

    return entered()


def _row(host: OidcHost, session: SignedInSession) -> FakeSessionRecord:
    row = host.sessions.load(session.session_id)
    assert row is not None
    return row


def _whoami(host: OidcHost, session: SignedInSession) -> int:
    return host.client.get("/me", headers={"cookie": session.cookie_header}).status_code


def test_the_kit_row_matches_the_callbacks_at_one_clock() -> None:
    """LIFETIME-02, TESTSESSION-02: the id, creation and expiry match what the callback writes."""
    host = an_oidc_host()
    host.wall_clock.now += 0.5
    host.callback(host.sign_in_at_issuer())
    [from_callback] = host.sessions.list_active()

    kit = signed_in_session(host.transaction, host.config, SUBJECT)

    from_kit = _row(host, kit)
    assert (from_kit.created_at, from_kit.expires_at) == (
        from_callback.created_at,
        from_callback.expires_at,
    )
    assert len(kit.session_id) == len(from_callback.id)
    assert kit.session_id != from_callback.id


def test_the_gate_renews_a_session_opened_in_the_same_second_to_the_expiry_it_opened_with() -> None:
    """LIFETIME-02: the gate's renewal and the opening share one expiry rule."""
    host = an_oidc_host(ACCOUNT)
    host.wall_clock.now += 0.5
    kit = signed_in_session(host.transaction, host.config, ACCOUNT.id)
    opened_with = _row(host, kit).expires_at

    assert _whoami(host, kit) == 200

    assert _row(host, kit).expires_at == opened_with


def test_the_cookie_is_admitted_as_the_account_until_the_idle_period_passes() -> None:
    """TESTSESSION-01: the session is admitted as the account, then refused when idle."""
    host = an_oidc_host(ACCOUNT)
    kit = signed_in_session(host.transaction, host.config, ACCOUNT.id)

    admitted = host.client.get("/me", headers={"cookie": kit.cookie_header})
    host.wall_clock.now += SESSION_IDLE_SECONDS + 1

    assert (admitted.status_code, admitted.json()) == (200, {"username": ACCOUNT.username})
    assert _whoami(host, kit) == 401


def test_the_session_holds_its_ids_and_the_cookies_the_browser_sends_back() -> None:
    """TESTSESSION-03: the session holds its ids, its cookies and their Cookie header."""
    host = an_oidc_host(ACCOUNT)

    kit = signed_in_session(host.transaction, host.config, ACCOUNT.id)

    [name] = kit.cookies
    assert (kit.account_id, kit.cookie_header) == (ACCOUNT.id, f"{name}={kit.cookies[name]}")
    assert kit.cookies == session_cookies(kit.session_id, host.config)


def test_the_session_is_opened_inside_one_entry_of_the_transaction() -> None:
    """TESTSESSION-01: pruning and creating happen inside one entry of the host's transaction."""
    host = an_oidc_host(ACCOUNT)

    signed_in_session(host.transaction, host.config, ACCOUNT.id, max_sessions=2)

    assert host.transaction.entries == 1


def test_the_account_keeps_at_most_max_sessions() -> None:
    """TESTSESSION-02: under max_sessions=2 a third session leaves the newest two."""
    host = an_oidc_host(ACCOUNT)
    opened = []
    for _ in range(3):
        host.wall_clock.now += 1
        opened.append(signed_in_session(host.transaction, host.config, ACCOUNT.id, max_sessions=2))

    assert {record.id for record in host.sessions.list_active()} == {
        opened[1].session_id,
        opened[2].session_id,
    }


def test_the_row_keeps_what_the_caller_names() -> None:
    """TESTSESSION-01: the tokens and the language go to the row."""
    host = an_oidc_host(ACCOUNT)

    kit = signed_in_session(
        host.transaction,
        host.config,
        ACCOUNT.id,
        refresh_token=SecretStr("refresh"),
        id_token=SecretStr("identity"),
        account_language="de",
    )

    row = _row(host, kit)
    assert (row.refresh_token, row.id_token, row.account_language) == (
        SecretStr("refresh"),
        SecretStr("identity"),
        "de",
    )
    assert row.expires_at - row.created_at == timedelta(seconds=SESSION_IDLE_SECONDS)


def test_a_transaction_whose_accounts_fail_on_any_call_still_works() -> None:
    """TESTSESSION-04: the kit never reads or writes the accounts or the audit."""
    host = an_oidc_host(ACCOUNT)

    kit = signed_in_session(lambda: _transaction_without_accounts(host), host.config, ACCOUNT.id)

    assert _whoami(host, kit) == 200


def test_a_cookie_for_a_missing_row_is_refused_by_the_gate() -> None:
    """TESTSESSION-05: session_cookies signs a session id alone, and the gate refuses it."""
    host = an_oidc_host(ACCOUNT)
    cookies = session_cookies("a" * 43, host.config)

    refused = host.client.get(
        "/me", headers={"cookie": SignedInSession("a" * 43, ACCOUNT.id, cookies).cookie_header}
    )

    assert refused.status_code == 401
