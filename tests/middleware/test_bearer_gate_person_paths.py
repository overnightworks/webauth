"""The bearer gate's person paths: a token on the host's API paths is the account behind it.

The app is the real stack over `an_auth_app`, once behind the session gate (SG) and once
without one (NG); the token is a real RS256 `at+jwt`; the sign-in transaction is the host's
`RecordingSignInTransaction`, per-call (PC) or rolling back (RB).
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import replace
from typing import Any

import pytest
from fastapi import Depends, FastAPI, Request
from httpx import Response
from webauth_testing import ABSENT

from tests.support.account_arrangement import MEMBER_ROLE, FakeUser
from tests.support.gate_arrangement import (
    ADMISSION,
    EXPORT_PATH,
    MACHINE_AS_PERSON_PATH,
    MACHINE_SESSION_PATH,
    PERSON_ADMIN_ME_PATH,
    PERSON_ADMITTED_ME_PATH,
    PERSON_CALLER_PATH,
    PERSON_INSUFFICIENT_SCOPE,
    PERSON_INVALID_REQUEST,
    PERSON_INVALID_TOKEN,
    PERSON_ME_PATH,
    PERSON_PREFIX,
    PERSON_REALM,
    REALM_INSUFFICIENT_SCOPE,
    REALM_INVALID_TOKEN,
    RESOURCE_URL,
    a_key_set_answering,
    a_resource,
    a_token,
    bearing,
    relayed,
)
from tests.support.oidc_arrangement import APP_CLIENT_ID, OPERATOR_SUBJECT
from tests.support.oidc_login_host import (
    RecordingSignInTransaction,
    StoreDown,
    TransactionKind,
    failing,
)
from tests.support.person_paths_arrangement import (
    ADMIN_READERS,
    ADMIN_TOKEN,
    BOTH_HOSTS,
    BOTH_TRANSACTIONS,
    LENA_TOKEN,
    MEMBER_TOKEN,
    OPTIONAL_PATH,
    OUTSIDER_TOKEN,
    UNGATED_ME_PATH,
    DisabledUser,
    a_lena,
    a_person_app,
    a_transaction_failing_to_be_created,
    a_transaction_failing_to_be_entered,
    ran,
    the_account,
    the_challenge,
)
from tests.support.webauth_arrangement import ADMIN_ROLE
from webauth.admission import NoAdmins
from webauth.dependencies import current_user
from webauth.https_client import KeySetFetchError
from webauth.middleware import admitted_user
from webauth.policies import (
    AuthorizedParties,
    PathRules,
    RateLimitBudget,
    RateLimitPolicy,
)
from webauth.ports import AccountEvent, AccountEventKind, AccountKind, AuthenticatedUser


@BOTH_HOSTS
def test_a_token_on_a_person_path_is_the_account_behind_its_subject(session_gate: bool) -> None:
    app = a_person_app(session_gate=session_gate, known_accounts=(a_lena(),))

    response = app.ask(PERSON_ME_PATH, authorization=bearing(MEMBER_TOKEN))

    assert (response.status_code, response.json()) == (
        200,
        {"id": OPERATOR_SUBJECT, "username": "lena", "role": MEMBER_ROLE, "session": None},
    )


@BOTH_TRANSACTIONS
def test_a_person_token_of_a_stored_account_marked_disabled_is_still_admitted(
    kind: TransactionKind,
) -> None:
    """APP-21: person-token admission reads no local active-user flag."""
    app = a_person_app(
        transaction_kind=kind,
        known_accounts=(DisabledUser(id=OPERATOR_SUBJECT, username="lena"),),
    )

    response = app.ask(PERSON_ME_PATH, authorization=bearing(MEMBER_TOKEN))

    assert (response.status_code, response.json()["username"]) == (200, "lena")


@BOTH_TRANSACTIONS
@pytest.mark.parametrize(
    ("token", "username"),
    [
        pytest.param(LENA_TOKEN, "lena", id="preferred-username"),
        pytest.param(ADMIN_TOKEN, OPERATOR_SUBJECT, id="subject-fallback"),
    ],
)
def test_the_first_token_of_a_new_subject_creates_its_account_as_a_sign_in_does(
    kind: TransactionKind,
    token: str,
    username: str,
) -> None:
    """TOKEN-16, TOKEN-19: a new subject's token creates its account of the kind `PERSON` as a
    sign-in does."""
    app = a_person_app(transaction_kind=kind)

    first = app.ask(PERSON_ME_PATH, authorization=bearing(token))
    second = app.ask(PERSON_ME_PATH, authorization=bearing(token))

    assert (first.status_code, first.json()["username"], second.json()["username"]) == (
        200,
        username,
        username,
    )
    assert app.audit is not None
    assert app.audit.account_events == [
        AccountEvent(
            kind=AccountEventKind.USER_CREATED,
            actor_id=None,
            subject_id=OPERATOR_SUBJECT,
            role=ADMIN_ROLE,
        ),
    ]
    assert the_account(app).username == username
    assert the_account(app).kind is AccountKind.PERSON


@BOTH_TRANSACTIONS
def test_a_new_ordinary_member_is_stored_and_audited_with_the_role_user_as_a_plain_str(
    kind: TransactionKind,
) -> None:
    app = a_person_app(transaction_kind=kind)

    app.ask(PERSON_ME_PATH, authorization=bearing(MEMBER_TOKEN))

    assert app.audit is not None
    [event] = app.audit.account_events
    assert (event.kind, event.role) == (AccountEventKind.USER_CREATED, MEMBER_ROLE)
    assert {type(event.role), type(the_account(app).role)} == {str}
    assert the_account(app).role == MEMBER_ROLE


@BOTH_TRANSACTIONS
def test_the_role_follows_the_tokens_groups_and_is_stored_as_at_sign_in(
    kind: TransactionKind,
) -> None:
    """TOKEN-16, TOKEN-20, TOKEN-21: a known subject keeps its account and follows the token."""
    app = a_person_app(transaction_kind=kind, known_accounts=(a_lena(),))

    def asked_with(token: str) -> str:
        return app.ask(PERSON_ME_PATH, authorization=bearing(token)).json()["role"]

    unchanged = asked_with(MEMBER_TOKEN)
    promoted = asked_with(ADMIN_TOKEN)
    promoted_again = asked_with(ADMIN_TOKEN)
    demoted = asked_with(MEMBER_TOKEN)

    assert (unchanged, promoted, promoted_again, demoted) == (
        MEMBER_ROLE,
        ADMIN_ROLE,
        ADMIN_ROLE,
        MEMBER_ROLE,
    )
    assert app.audit is not None
    assert app.audit.account_events == [
        AccountEvent(
            kind=AccountEventKind.ROLE_CHANGED,
            actor_id=None,
            subject_id=OPERATOR_SUBJECT,
            role=ADMIN_ROLE,
            previous_role=MEMBER_ROLE,
        ),
        AccountEvent(
            kind=AccountEventKind.ROLE_CHANGED,
            actor_id=None,
            subject_id=OPERATOR_SUBJECT,
            role=MEMBER_ROLE,
            previous_role=ADMIN_ROLE,
        ),
    ]
    assert (the_account(app).username, the_account(app).role) == ("lena", MEMBER_ROLE)


@BOTH_TRANSACTIONS
def test_the_roles_a_token_admission_stores_and_audits_are_plain_strings(
    kind: TransactionKind,
) -> None:
    """APP-10: a person-token admission stores admin and user as plain strings."""
    app = a_person_app(transaction_kind=kind, known_accounts=(a_lena(),))

    app.ask(PERSON_ME_PATH, authorization=bearing(ADMIN_TOKEN))

    assert app.audit is not None
    [event] = app.audit.account_events
    assert {type(event.role), type(event.previous_role), type(the_account(app).role)} == {str}


@BOTH_TRANSACTIONS
def test_where_the_app_has_no_admins_a_token_admission_demotes_a_stored_admin(
    kind: TransactionKind,
) -> None:
    """APP-12, TOKEN-05: a token admission demotes a stored admin where the app has no admins.

    The gate names person paths alone and serves them.
    """
    admin = FakeUser(id=OPERATOR_SUBJECT, username="lena", role=ADMIN_ROLE)
    app = a_person_app(
        paths=PathRules(),
        transaction_kind=kind,
        known_accounts=(admin,),
        admission=replace(ADMISSION, admin_group=NoAdmins.IN_THIS_APP),
    )

    response = app.ask(PERSON_ME_PATH, authorization=bearing(ADMIN_TOKEN))

    assert (response.status_code, response.json()["role"]) == (200, MEMBER_ROLE)
    assert app.audit is not None
    assert app.audit.account_events == [
        AccountEvent(
            kind=AccountEventKind.ROLE_CHANGED,
            actor_id=None,
            subject_id=OPERATOR_SUBJECT,
            role=MEMBER_ROLE,
            previous_role=ADMIN_ROLE,
        ),
    ]


@BOTH_HOSTS
def test_a_token_of_a_person_outside_the_app_is_refused_before_any_store_is_touched(
    session_gate: bool,
) -> None:
    """REFUSE-16, TOKEN-18: a valid token of a person outside the app is refused with 403."""
    app = a_person_app(session_gate=session_gate)

    response = app.ask(PERSON_ME_PATH, authorization=bearing(OUTSIDER_TOKEN))

    assert (response.status_code, response.json(), the_challenge(response)) == (
        403,
        {"detail": "No access"},
        PERSON_INSUFFICIENT_SCOPE,
    )
    assert isinstance(app.transaction, RecordingSignInTransaction)
    assert (app.transaction.entries, the_account(app), ran(app)) == (0, None, [])


@BOTH_TRANSACTIONS
def test_a_username_the_store_refuses_answers_403_login_failed_without_a_challenge(
    kind: TransactionKind,
) -> None:
    """APP-22, REFUSE-17: a person-token admission refuses a username the store refuses."""
    app = a_person_app(transaction_kind=kind)
    taken = a_token(preferred_username="alice")

    response = app.ask(PERSON_ME_PATH, authorization=bearing(taken))

    assert (response.status_code, response.json(), the_challenge(response)) == (
        403,
        {"detail": "Login failed"},
        None,
    )
    assert app.audit is not None
    assert (the_account(app), app.audit.account_events, ran(app)) == (None, [], [])


NO_BEARER_CREDENTIAL = [
    pytest.param({}, {}, id="none"),
    pytest.param({"authorization": ("Basic dXNlcjpwYXNz",)}, {}, id="basic"),
    pytest.param({"authorization": ("DPoP abc",)}, {}, id="dpop"),
    pytest.param({}, {"params": {"access_token": "throwaway"}}, id="query-only"),
]


@BOTH_HOSTS
@pytest.mark.parametrize(("credentials", "request_keywords"), NO_BEARER_CREDENTIAL)
def test_without_a_bearer_credential_a_person_path_is_decided_by_the_session(
    session_gate: bool,
    credentials: dict[str, Any],
    request_keywords: dict[str, Any],
) -> None:
    """TOKEN-14: a person path without a bearer credential is decided by the cookie."""
    app = a_person_app(session_gate=session_gate)

    refused = app.ask(PERSON_ME_PATH, **credentials, **request_keywords)
    admitted = app.ask(PERSON_ME_PATH, cookie=True, **credentials, **request_keywords)

    assert (refused.status_code, refused.json(), the_challenge(refused)) == (
        401,
        {"detail": "Authentication required"},
        PERSON_REALM,
    )
    assert (admitted.status_code, admitted.json()["username"]) == (200, "alice")
    assert isinstance(app.transaction, RecordingSignInTransaction)
    assert app.transaction.entries == 0


MALFORMED_OR_INVALID = [
    pytest.param(
        (f"Bearer {ADMIN_TOKEN}", f"Bearer {ADMIN_TOKEN}"),
        {},
        None,
        PERSON_INVALID_REQUEST,
        "Invalid request",
        id="two-lines",
    ),
    pytest.param(
        (f"Bearer {ADMIN_TOKEN} extra",),
        {},
        None,
        PERSON_INVALID_REQUEST,
        "Invalid request",
        id="two-credentials",
    ),
    pytest.param(
        (f"Bearer {ADMIN_TOKEN}",),
        {"params": {"access_token": "second"}},
        None,
        PERSON_INVALID_REQUEST,
        "Invalid request",
        id="a-second-method",
    ),
    pytest.param(
        ("Bearer",),
        {},
        None,
        PERSON_INVALID_REQUEST,
        "Invalid request",
        id="no-credential",
    ),
    pytest.param(
        ("=x",),
        {},
        None,
        PERSON_INVALID_REQUEST,
        "Invalid request",
        id="no-scheme",
    ),
    pytest.param(
        ("Bearer a$b",),
        {},
        None,
        PERSON_INVALID_TOKEN,
        "Invalid token",
        id="not-a-b64token",
    ),
    pytest.param(
        (f"Bearer {a_token(sub=ABSENT)}",),
        {},
        None,
        PERSON_INVALID_TOKEN,
        "Invalid token",
        id="no-subject",
    ),
    pytest.param(
        (f"Bearer {ADMIN_TOKEN}",),
        {},
        KeySetFetchError("down"),
        PERSON_INVALID_TOKEN,
        "Invalid token",
        id="key-set-down",
    ),
    pytest.param(
        (f"Bearer {a_token(aud='another-application')}",),
        {},
        None,
        PERSON_INVALID_TOKEN,
        "Invalid token",
        id="foreign-audience",
    ),
]


@pytest.mark.parametrize(
    ("authorization", "request_keywords", "key_set_failure", "challenge", "detail"),
    MALFORMED_OR_INVALID,
)
def test_a_person_path_refuses_a_malformed_or_invalid_token_with_a_challenge_without_realm(
    authorization: tuple[str, ...],
    request_keywords: dict[str, Any],
    key_set_failure: Exception | None,
    challenge: str,
    detail: str,
) -> None:
    """REFUSE-14, REFUSE-15: a malformed or invalid token on a person path answers as its row."""
    app = a_person_app(key_sets=a_key_set_answering(key_set_failure))

    response = app.ask(PERSON_ME_PATH, authorization=authorization, **request_keywords)

    assert (response.status_code, response.json(), the_challenge(response)) == (
        401,
        {"detail": detail},
        challenge,
    )
    assert isinstance(app.transaction, RecordingSignInTransaction)
    assert (app.transaction.entries, ran(app)) == (0, [])


@pytest.mark.parametrize(
    "audience",
    [[RESOURCE_URL, APP_CLIENT_ID], [APP_CLIENT_ID, RESOURCE_URL]],
    ids=["url-first", "client-first"],
)
@pytest.mark.parametrize(
    ("path", "invalid_token_challenge"),
    [
        pytest.param(EXPORT_PATH, REALM_INVALID_TOKEN, id="machine-path"),
        pytest.param(PERSON_ME_PATH, PERSON_INVALID_TOKEN, id="person-path"),
    ],
)
def test_a_path_refuses_the_url_and_client_pair_beside_a_resource_that_admits_it(
    audience: list[str], path: str, invalid_token_challenge: str
) -> None:
    """MACHINE-09, RESOURCE-86, RESOURCE-87: a token naming the resource's `url` and the app's
    client id is a 401 `invalid_token` on a machine or a person path of a gate whose resource
    admits the pair, and admits no one."""
    app = a_person_app(resource=replace(a_resource(), admits_client_audience=True))

    response = app.ask(path, authorization=bearing(a_token(aud=audience)))

    assert (response.status_code, the_challenge(response)) == (401, invalid_token_challenge)
    assert (the_account(app), ran(app)) == (None, [])


@pytest.mark.parametrize(
    ("claims", "admitted"),
    [
        pytest.param({}, True, id="hal"),
        pytest.param({"azp": "another-client"}, False, id="another-client"),
        pytest.param({"azp": ABSENT}, False, id="no-azp"),
    ],
)
def test_with_the_same_parties_on_both_kinds_they_admit_exactly_the_same_clients(
    claims: dict[str, Any],
    admitted: bool,
) -> None:
    app = a_person_app()
    token = bearing(a_token(**claims))

    machine = app.ask(EXPORT_PATH, authorization=token)
    person = app.ask(PERSON_ME_PATH, authorization=token)

    assert (machine.status_code == 200, person.status_code == 200) == (admitted, admitted)


@pytest.mark.parametrize(
    ("machine_parties", "person_parties", "machine_status", "person_status"),
    [
        pytest.param({"hal"}, {"another-client"}, 200, 401, id="listed-only-on-machine-paths"),
        pytest.param({"another-client"}, {"hal"}, 401, 200, id="listed-only-on-person-paths"),
        pytest.param({"hal"}, {"hal"}, 200, 200, id="listed-on-both"),
    ],
)
def test_a_party_listed_on_one_kind_of_path_is_refused_on_the_other(
    machine_parties: set[str],
    person_parties: set[str],
    machine_status: int,
    person_status: int,
) -> None:
    """TOKEN-26: each kind of path admits only the clients it names itself."""
    app = a_person_app(
        machine_parties=AuthorizedParties(frozenset(machine_parties)),
        person_parties=AuthorizedParties(frozenset(person_parties)),
    )
    token = bearing(a_token())

    machine = app.ask(EXPORT_PATH, authorization=token)
    person = app.ask(PERSON_ME_PATH, authorization=token)

    assert (machine.status_code, person.status_code) == (machine_status, person_status)


@BOTH_HOSTS
@pytest.mark.parametrize("method", ["POST", "DELETE"])
def test_a_token_post_on_a_person_path_needs_no_origin_and_no_cookie(
    session_gate: bool,
    method: str,
) -> None:
    """TOKEN-28: a verified token request needs no Origin and no cookie."""
    app = a_person_app(session_gate=session_gate)

    response = app.ask(PERSON_ME_PATH, method=method, authorization=bearing(MEMBER_TOKEN))

    assert (response.status_code, response.json()["id"]) == (200, OPERATOR_SUBJECT)


@BOTH_HOSTS
@pytest.mark.parametrize(
    ("path", "token", "role"),
    [
        pytest.param(PERSON_ME_PATH, MEMBER_TOKEN, MEMBER_ROLE, id="current_user"),
        pytest.param(PERSON_ADMIN_ME_PATH, ADMIN_TOKEN, ADMIN_ROLE, id="admin_user"),
    ],
)
def test_beside_a_token_the_cookie_decides_nothing_and_names_no_session(
    session_gate: bool,
    path: str,
    token: str,
    role: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TOKEN-30, TOKEN-31: a token request beside a cookie names no session and renews none."""
    app = a_person_app(session_gate=session_gate)
    failing(app.auth.sessions, "load", monkeypatch)
    failing(app.auth.sessions, "touch", monkeypatch)

    response = app.ask(path, authorization=bearing(token), cookie=True)

    assert (response.status_code, response.json()) == (
        200,
        {
            "id": OPERATOR_SUBJECT,
            "username": OPERATOR_SUBJECT,
            "role": role,
            "session": None,
        },
    )


def test_a_machine_admission_beside_a_cookie_names_no_session() -> None:
    app = a_person_app()

    response = app.ask(MACHINE_SESSION_PATH, authorization=bearing(ADMIN_TOKEN), cookie=True)

    assert (response.status_code, response.json()) == (200, {"session": None})


@ADMIN_READERS
def test_the_admin_readers_admit_an_admin_token_and_refuse_a_user_token_with_insufficient_scope(
    session_gate: bool,
    path: str,
) -> None:
    """REFUSE-18: an admin reader refuses a user token with 403 and insufficient_scope."""
    app = a_person_app(session_gate=session_gate)

    admitted = app.ask(path, authorization=bearing(ADMIN_TOKEN))
    refused = app.ask(path, authorization=bearing(MEMBER_TOKEN))

    assert (admitted.status_code, admitted.json()["role"]) == (200, ADMIN_ROLE)
    assert (refused.status_code, refused.json(), the_challenge(refused)) == (
        403,
        {"detail": "Admin access required"},
        PERSON_INSUFFICIENT_SCOPE,
    )


@BOTH_HOSTS
def test_admitted_user_returns_the_token_person(session_gate: bool) -> None:
    app = a_person_app(session_gate=session_gate)

    response = app.ask(PERSON_ADMITTED_ME_PATH, authorization=bearing(ADMIN_TOKEN))

    assert (response.status_code, response.json()) == (200, {"username": OPERATOR_SUBJECT})


class TestEachModeKeepsItsReader:
    def test_bearer_caller_raises_on_a_person_admission(self) -> None:
        app = a_person_app()

        response = app.ask(PERSON_CALLER_PATH, authorization=bearing(ADMIN_TOKEN))

        assert response.status_code == 500

    def test_current_user_raises_on_a_machine_admission(self) -> None:
        app = a_person_app()

        response = app.ask(MACHINE_AS_PERSON_PATH, authorization=bearing(ADMIN_TOKEN))

        assert response.status_code == 500


class TestAPathBothRulesSelectIsAMachinePath:
    def test_an_admin_token_is_a_caller_and_no_account_is_created(self) -> None:
        """MACHINE-27: an admin token on a path both kinds select is a bearer caller."""
        app = a_person_app()

        response = app.ask(EXPORT_PATH, authorization=bearing(ADMIN_TOKEN))

        assert (response.status_code, response.json()) == (200, {"subject": OPERATOR_SUBJECT})
        assert isinstance(app.transaction, RecordingSignInTransaction)
        assert (app.transaction.entries, the_account(app)) == (0, None)

    def test_a_user_token_is_refused_as_on_any_machine_path(self) -> None:
        """MACHINE-27: a user token on a path both kinds select is refused as on a machine path."""
        app = a_person_app()

        response = app.ask(EXPORT_PATH, authorization=bearing(MEMBER_TOKEN))

        assert (response.status_code, response.json(), the_challenge(response)) == (
            403,
            {"detail": "Admin access required"},
            REALM_INSUFFICIENT_SCOPE,
        )


class TestAFailingTransactionIsTheLibrary500:
    @pytest.mark.parametrize("entry", ["creating", "entering"])
    def test_a_failure_creating_or_entering_the_transaction_propagates_and_runs_no_route(
        self,
        entry: str,
    ) -> None:
        transaction = (
            a_transaction_failing_to_be_created
            if entry == "creating"
            else a_transaction_failing_to_be_entered
        )
        app = a_person_app(transaction=transaction)

        assert app.transaction is transaction
        response = app.ask(PERSON_ME_PATH, authorization=bearing(ADMIN_TOKEN))

        assert app.audit is not None
        assert (response.status_code, ran(app), the_account(app), app.audit.account_events) == (
            500,
            [],
            None,
            [],
        )

    @BOTH_TRANSACTIONS
    @pytest.mark.parametrize(
        ("broken", "kept_by_a_per_call_host"),
        [
            pytest.param("store", None, id="store"),
            pytest.param("audit-after-created", ADMIN_ROLE, id="audit-after-user-created"),
            pytest.param("audit-after-role-changed", ADMIN_ROLE, id="audit-after-role-changed"),
            pytest.param("exit", ADMIN_ROLE, id="exit"),
        ],
    )
    def test_a_failing_account_store_audit_or_exit_propagates_and_keeps_only_what_the_host_keeps(
        self,
        kind: TransactionKind,
        broken: str,
        kept_by_a_per_call_host: str | None,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """TOKEN-23, TOKEN-24: the library commits nothing; a failing store or exit is a 500."""
        promoted = broken == "audit-after-role-changed"
        app = a_person_app(transaction_kind=kind, known_accounts=(a_lena(),) if promoted else ())
        assert isinstance(app.transaction, RecordingSignInTransaction)
        assert app.accounts is not None
        assert app.audit is not None
        if broken == "store":
            failing(app.accounts, "get", monkeypatch)
        elif broken == "exit":
            app.transaction.exit_failure = StoreDown()
        else:
            failing(app.audit, "account_event", monkeypatch)

        response = app.ask(PERSON_ME_PATH, authorization=bearing(ADMIN_TOKEN))

        kept = (
            kept_by_a_per_call_host
            if kind is TransactionKind.PER_CALL
            else (MEMBER_ROLE if promoted else None)
        )
        account = the_account(app)
        assert (response.status_code, ran(app)) == (500, [])
        assert (None if account is None else account.role) == kept


@BOTH_TRANSACTIONS
def test_a_token_request_enters_one_sign_in_transaction_and_reads_no_record_after_its_exit(
    kind: TransactionKind,
) -> None:
    """TOKEN-17: a token request enters the host's sign-in transaction once."""
    app = a_person_app(transaction_kind=kind, strict_records=True, known_accounts=(a_lena(),))

    response = app.ask(PERSON_ME_PATH, authorization=bearing(MEMBER_TOKEN))

    assert isinstance(app.transaction, RecordingSignInTransaction)
    assert (response.status_code, app.transaction.entries) == (200, 1)


def test_no_person_admission_holds_the_token_or_its_digest_in_an_answer_or_a_log(
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = a_person_app()
    relay = relayed(app.auth)
    secrets = [ADMIN_TOKEN, hashlib.sha256(f"Bearer {ADMIN_TOKEN}".encode()).hexdigest()]
    caplog.set_level(logging.DEBUG)

    admitted = app.ask(PERSON_ME_PATH, authorization=bearing(ADMIN_TOKEN))
    refused = app.ask(PERSON_ME_PATH, authorization=bearing(f"{ADMIN_TOKEN}x"))

    shown = [
        *(f"{response.headers}{response.text}" for response in (admitted, refused)),
        caplog.text,
        repr({key: value for key, value in relay.added.items() if key != "webauth.bearer_gate"}),
    ]
    assert all(secret not in text for secret in secrets for text in shown)


@pytest.mark.parametrize(
    ("first", "second"),
    [
        pytest.param("token", "token", id="token-then-token"),
        pytest.param("token", "cookie", id="token-then-browser"),
        pytest.param("cookie", "token", id="browser-then-token"),
    ],
)
def test_a_token_request_on_a_person_path_spends_the_address_budget(
    first: str,
    second: str,
) -> None:
    """TOKEN-38: token and browser requests spend one per-address budget."""
    budget = RateLimitPolicy(default=RateLimitBudget("api", 1, 60))
    app = a_person_app(policies={"rate_limit": budget})

    def asked_by(credential: str) -> Response:
        if credential == "token":
            return app.ask(PERSON_ME_PATH, authorization=bearing(ADMIN_TOKEN))
        return app.ask(UNGATED_ME_PATH, cookie=True)

    asked_by(first)
    refused = asked_by(second)

    assert (refused.status_code, "retry-after" in refused.headers) == (429, True)


class TestAStrictReaderRefusesAPersonAdmissionMadeForAnotherPathOrHeader:
    @pytest.mark.parametrize(
        ("path", "with_header"),
        [
            pytest.param(UNGATED_ME_PATH, True, id="current_user-another-path"),
            pytest.param(UNGATED_ME_PATH, False, id="current_user-no-header"),
            pytest.param(OPTIONAL_PATH, True, id="admitted_user-another-path"),
            pytest.param(OPTIONAL_PATH, False, id="admitted_user-no-header"),
        ],
    )
    def test_a_planted_admission_is_read_by_no_session_reader(
        self,
        path: str,
        with_header: bool,
    ) -> None:
        app = a_person_app()
        relay = relayed(app.auth)
        app.ask(PERSON_ME_PATH, authorization=bearing(ADMIN_TOKEN))
        app.auth.route_runs.clear()
        relay.replay = dict(relay.added)

        response = app.ask(
            path,
            cookie=True,
            authorization=bearing(ADMIN_TOKEN) if with_header else (),
        )

        assert response.status_code == 500
        assert ran(app) == [] or ran(app) == [OPTIONAL_PATH]


class TestAPersonAdmissionIsNotHonouredByAnotherApplication:
    @pytest.mark.parametrize("route", ["current_user", "admitted_user"])
    def test_a_sub_app_below_a_person_path_raises_when_it_asks_for_the_account(
        self,
        route: str,
    ) -> None:
        app = a_person_app()
        inner = FastAPI()
        app.auth.app.mount(f"{PERSON_PREFIX}sub", inner)

        @inner.get("/current")
        def current(
            _user: AuthenticatedUser = Depends(current_user),
        ) -> dict[str, str]:
            return {"ran": "current_user"}

        @inner.get("/admitted")
        def admitted(request: Request) -> dict[str, str | None]:
            user = admitted_user(request)
            return {"ran": None if user is None else user.username}

        path = f"{PERSON_PREFIX}sub/{'current' if route == 'current_user' else 'admitted'}"
        response = app.ask(path, authorization=bearing(ADMIN_TOKEN))

        assert response.status_code == 500
