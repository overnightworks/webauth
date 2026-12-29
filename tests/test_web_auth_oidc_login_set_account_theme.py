"""Setting a person's light or dark choice: the grant, the exchange, the writer and the session
row."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from pydantic import SecretStr

from tests.support.account_arrangement import FakeUser
from tests.support.current_groups_arrangement import SESSION_ID, Arrangement, an_arrangement
from tests.support.oidc_arrangement import (
    ISSUED_REFRESH_TOKEN,
    a_realm_client_config,
    token_endpoint_answer,
)
from tests.support.oidc_relying_party import a_relying_party_for
from tests.support.session_store_arrangement import (
    SessionsFailingToReplaceThemeOnce,
    SessionsRecordingTheirTransaction,
)
from tests.support.web_auth_config_arrangement import SESSION_IDLE_SECONDS
from webauth.issuer_exchange import ExchangeFailure
from webauth.oidc import TokenEndpointError
from webauth.oidc_login._steps import AccountThemeOutcome, set_account_theme
from webauth.ports import AccountTheme, AccountThemeWriteOutcome

if TYPE_CHECKING:
    from collections.abc import Callable

    from tests.support.session_store_arrangement import SessionRecordsInMemory
    from webauth.oidc import TokenEndpointAnswer, TokenRequest

pytestmark = pytest.mark.integration

TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
CHOICES = pytest.mark.parametrize(
    "choice", [AccountTheme.LIGHT, AccountTheme.DARK, None], ids=["light", "dark", "no choice"]
)


class ThemeWriter:
    """A writer that answers `outcomes` in turn and `STORED` after them, keeping the account's
    choice as an issuer would that stored a write it did not confirm."""

    scope = "scope-the-writer-names"

    def __init__(self, *outcomes: AccountThemeWriteOutcome) -> None:
        self.outcomes = list(outcomes)
        self.writes: list[tuple[str, AccountTheme | None]] = []
        self.account_theme: AccountTheme | None = None
        self.while_writing: Callable[[], object] = lambda: None

    def write(
        self, access_token: SecretStr, *, account_theme: AccountTheme | None
    ) -> AccountThemeWriteOutcome:
        self.writes.append((access_token.get_secret_value(), account_theme))
        self.while_writing()
        outcome = self.outcomes.pop(0) if self.outcomes else AccountThemeWriteOutcome.STORED
        if outcome in (AccountThemeWriteOutcome.STORED, AccountThemeWriteOutcome.NOT_CONFIRMED):
            self.account_theme = account_theme
        return outcome


def set_theme(
    arrangement: Arrangement,
    writer: ThemeWriter,
    choice: AccountTheme | None = AccountTheme.DARK,
    *,
    session_id: str = SESSION_ID,
) -> AccountThemeOutcome:
    return set_account_theme(
        arrangement.relying_party,
        writer,
        session_id,
        account_theme=choice,
        session_transaction=arrangement.sessions.in_transaction,
        config=arrangement.config,
    )


def stored_theme(sessions: SessionRecordsInMemory) -> AccountTheme | None:
    return sessions.stored_record.account_theme


def answering_the_exchange(
    arrangement: Arrangement, answer: Callable[[], TokenEndpointAnswer]
) -> None:
    """Every token request but the exchange goes on to the fake issuer."""

    def post(request: TokenRequest) -> TokenEndpointAnswer:
        if request.form["grant_type"] == TOKEN_EXCHANGE_GRANT:
            return answer()
        return arrangement.issuer.post_token_request(request)

    arrangement.relying_party = a_relying_party_for(
        post,
        a_realm_client_config(),
        arrangement.clock,
        fetch_key_set=arrangement.issuer.fetch_key_set,
    )


def the_issuer_is_unreachable() -> TokenEndpointAnswer:
    raise TokenEndpointError("unreachable", ExchangeFailure.UNREACHABLE)


class TestAStoredChoice:
    @CHOICES
    def test_the_row_holds_the_choice_the_writer_stored(self, choice: AccountTheme | None) -> None:
        arrangement = an_arrangement()
        arrangement.sessions.stored_record.account_theme = AccountTheme.LIGHT
        writer = ThemeWriter()

        outcome = set_theme(arrangement, writer, choice)

        assert outcome is AccountThemeOutcome.STORED
        assert stored_theme(arrangement.sessions) == choice
        assert [written for _token, written in writer.writes] == [choice]
        assert arrangement.stored_refresh_token != ISSUED_REFRESH_TOKEN

    def test_only_this_sessions_row_changes(self) -> None:
        arrangement = an_arrangement()
        now = datetime.fromtimestamp(arrangement.clock.now, UTC)
        other = arrangement.sessions.create(
            FakeUser().id,
            session_id="another-session-of-the-person",
            now=now,
            expires_at=now + timedelta(seconds=SESSION_IDLE_SECONDS),
            refresh_token=SecretStr("refresh-token-of-the-other-session"),
            id_token=None,
            account_language=None,
            account_theme=AccountTheme.LIGHT,
        )
        before = replace(other)

        set_theme(arrangement, ThemeWriter())

        assert arrangement.sessions.load(other.id) == before

    def test_the_writer_gets_the_token_exchanged_for_its_scope_and_the_row_holds_none(
        self,
    ) -> None:
        arrangement = an_arrangement()
        arrangement.issuer.refresh_answer_members["access_token"] = "refreshed-access-token"
        arrangement.issuer.exchange_answer_members["access_token"] = "exchanged-access-token"
        arrangement.issuer.issued_access_tokens.append("refreshed-access-token")
        writer = ThemeWriter()

        set_theme(arrangement, writer)

        exchange = arrangement.issuer.requests[-1].form
        assert (exchange["subject_token"], exchange["scope"]) == (
            "refreshed-access-token",
            ThemeWriter.scope,
        )
        assert [token for token, _choice in writer.writes] == ["exchanged-access-token"]
        record = arrangement.sessions.stored_record
        tokens = (record.refresh_token, record.id_token)
        kept = {token.get_secret_value() for token in tokens if token}
        assert not kept & {"refreshed-access-token", "exchanged-access-token"}

    def test_no_transaction_is_open_during_a_call_to_the_issuer(self) -> None:
        arrangement = an_arrangement(SessionsRecordingTheirTransaction)
        sessions = arrangement.sessions
        assert isinstance(sessions, SessionsRecordingTheirTransaction)
        arrangement.issuer.before_exchange = sessions.a_grant_is_made
        writer = ThemeWriter()
        writer.while_writing = lambda: sessions.a_grant_is_made(None)

        set_theme(arrangement, writer)

        assert sessions.event_names == [
            "open",
            "load",
            "commit",
            "grant",
            "open",
            "load",
            "replace",
            "commit",
            "grant",
            "grant",
            "open",
            "replace_theme",
            "commit",
        ]


def _a_gone_session(_arrangement: Arrangement) -> str:
    return "no-such-session"


def _a_session_past_its_lifetime(arrangement: Arrangement) -> str:
    arrangement.clock.now += SESSION_IDLE_SECONDS + 1
    return SESSION_ID


def _a_session_ended_during_the_grant(arrangement: Arrangement) -> str:
    arrangement.issuer.before_exchange = lambda _request: arrangement.sessions.delete(SESSION_ID)
    return SESSION_ID


def _end_the_issuers_session(arrangement: Arrangement) -> None:
    arrangement.issuer.end_sso_session()


def _unreachable_at_the_grant(arrangement: Arrangement) -> None:
    arrangement.issuer.before_exchange = lambda _request: the_issuer_is_unreachable()


class TestASessionThatYieldsNoToken:
    @pytest.mark.parametrize(
        "end_it",
        [_a_gone_session, _a_session_past_its_lifetime, _a_session_ended_during_the_grant],
        ids=["gone", "past its lifetime", "ended during the grant"],
    )
    def test_an_ended_session_ends_the_call_and_the_writer_is_not_called(
        self, end_it: Callable[[Arrangement], str]
    ) -> None:
        arrangement = an_arrangement()
        session_id = end_it(arrangement)
        writer = ThemeWriter()

        outcome = set_theme(arrangement, writer, session_id=session_id)

        assert outcome is AccountThemeOutcome.SESSION_ENDED
        assert writer.writes == []

    def test_a_session_without_a_refresh_token_needs_a_new_sign_in(self) -> None:
        arrangement = an_arrangement(refresh_token=None)
        writer = ThemeWriter()

        outcome = set_theme(arrangement, writer)

        assert outcome is AccountThemeOutcome.SIGN_IN_AGAIN
        assert writer.writes == []

    @pytest.mark.parametrize(
        ("fail_the_grant", "expected"),
        [
            pytest.param(
                _end_the_issuers_session,
                AccountThemeOutcome.SIGN_IN_AGAIN,
                id="invalid_grant",
            ),
            pytest.param(
                _unreachable_at_the_grant,
                AccountThemeOutcome.ISSUER_UNAVAILABLE,
                id="unreachable",
            ),
        ],
    )
    def test_a_failed_refresh_grant_leaves_the_row_and_the_writer_alone(
        self,
        fail_the_grant: Callable[[Arrangement], object],
        expected: AccountThemeOutcome,
    ) -> None:
        arrangement = an_arrangement()
        fail_the_grant(arrangement)
        writer = ThemeWriter()

        outcome = set_theme(arrangement, writer)

        assert outcome is expected
        assert writer.writes == []
        assert stored_theme(arrangement.sessions) is None


def _refused_exchange(error: str) -> Callable[[Arrangement], None]:
    def arrange(arrangement: Arrangement) -> None:
        answering_the_exchange(arrangement, lambda: token_endpoint_answer(400, {"error": error}))

    return arrange


def _exchange_switched_off(arrangement: Arrangement) -> None:
    arrangement.issuer.standard_token_exchange_enabled = False


def _unreachable_at_the_exchange(arrangement: Arrangement) -> None:
    answering_the_exchange(arrangement, the_issuer_is_unreachable)


class TestAFailedExchange:
    @pytest.mark.parametrize(
        ("fail_the_exchange", "expected"),
        [
            pytest.param(
                _exchange_switched_off,
                AccountThemeOutcome.ISSUER_UNAVAILABLE,
                id="invalid_request",
            ),
            pytest.param(
                _refused_exchange("invalid_scope"),
                AccountThemeOutcome.ISSUER_REFUSED,
                id="invalid_scope",
            ),
            pytest.param(
                _refused_exchange("access_denied"),
                AccountThemeOutcome.ISSUER_REFUSED,
                id="access_denied",
            ),
            pytest.param(
                _unreachable_at_the_exchange,
                AccountThemeOutcome.ISSUER_UNAVAILABLE,
                id="unreachable",
            ),
        ],
    )
    def test_the_rotated_token_is_kept_and_neither_the_writer_nor_the_row_is_touched(
        self,
        fail_the_exchange: Callable[[Arrangement], None],
        expected: AccountThemeOutcome,
    ) -> None:
        arrangement = an_arrangement()
        fail_the_exchange(arrangement)
        writer = ThemeWriter()

        outcome = set_theme(arrangement, writer)

        assert outcome is expected
        assert writer.writes == []
        assert arrangement.stored_refresh_token != ISSUED_REFRESH_TOKEN
        assert stored_theme(arrangement.sessions) is None


UNSTORED_WRITES = pytest.mark.parametrize(
    ("written", "expected"),
    [
        pytest.param(
            AccountThemeWriteOutcome.ISSUER_UNAVAILABLE,
            AccountThemeOutcome.ISSUER_UNAVAILABLE,
            id="issuer unavailable",
        ),
        pytest.param(
            AccountThemeWriteOutcome.ISSUER_REFUSED,
            AccountThemeOutcome.ISSUER_REFUSED,
            id="issuer refused",
        ),
        pytest.param(
            AccountThemeWriteOutcome.NOT_CONFIRMED,
            AccountThemeOutcome.NOT_CONFIRMED,
            id="not confirmed",
        ),
    ],
)


class TestAWriteThatWasNotStored:
    @UNSTORED_WRITES
    def test_the_row_stays_and_the_rotated_token_is_kept_and_a_repeat_makes_both_agree(
        self, written: AccountThemeWriteOutcome, expected: AccountThemeOutcome
    ) -> None:
        arrangement = an_arrangement()
        writer = ThemeWriter(written)

        outcome = set_theme(arrangement, writer)

        assert outcome is expected
        assert stored_theme(arrangement.sessions) is None
        assert arrangement.stored_refresh_token != ISSUED_REFRESH_TOKEN

        assert set_theme(arrangement, writer) is AccountThemeOutcome.STORED
        assert stored_theme(arrangement.sessions) == writer.account_theme == AccountTheme.DARK

    def test_a_row_gone_at_the_rewrite_ends_the_session_and_none_is_created(self) -> None:
        arrangement = an_arrangement()
        writer = ThemeWriter()
        writer.while_writing = lambda: arrangement.sessions.delete(SESSION_ID)

        outcomes = [set_theme(arrangement, writer), set_theme(arrangement, writer)]

        assert outcomes == [AccountThemeOutcome.SESSION_ENDED] * 2
        assert arrangement.sessions.list_active() == []


def _fail_the_store(sessions: SessionRecordsInMemory, knob: str) -> None:
    setattr(sessions, knob, ConnectionError("session store down"))


def _raising_at_the_write(_writer: ThemeWriter) -> Arrangement:
    return an_arrangement(SessionsFailingToReplaceThemeOnce)


def _raising_at_the_exit_of_the_write(writer: ThemeWriter) -> Arrangement:
    arrangement = an_arrangement()
    writer.while_writing = lambda: _fail_the_store(arrangement.sessions, "commit_failure")
    return arrangement


class TestAStoreThatRaises:
    @pytest.mark.parametrize(
        "arranged",
        [_raising_at_the_write, _raising_at_the_exit_of_the_write],
        ids=["at the write", "at the exit"],
    )
    def test_a_raise_at_the_row_write_reaches_the_caller_and_a_repeat_completes_the_row(
        self, arranged: Callable[[ThemeWriter], Arrangement]
    ) -> None:
        writer = ThemeWriter()
        arrangement = arranged(writer)

        with pytest.raises(ConnectionError):
            set_theme(arrangement, writer)

        assert writer.account_theme is AccountTheme.DARK
        assert stored_theme(arrangement.sessions) is None
        writer.while_writing = lambda: None
        arrangement.sessions.commit_failure = None
        assert set_theme(arrangement, writer) is AccountThemeOutcome.STORED
        assert stored_theme(arrangement.sessions) is AccountTheme.DARK

    @pytest.mark.parametrize("entry", [1, 2], ids=["at the first entry", "at the second entry"])
    @pytest.mark.parametrize(
        "knob", ["load_failure", "commit_failure"], ids=["at the load", "at the exit"]
    )
    def test_a_raise_before_anything_is_written_reaches_the_caller_and_the_writer_is_not_called(
        self, entry: int, knob: str
    ) -> None:
        arrangement = an_arrangement()
        writer = ThemeWriter()
        if entry == 1:
            _fail_the_store(arrangement.sessions, knob)
        else:
            arrangement.issuer.before_exchange = lambda _request: _fail_the_store(
                arrangement.sessions, knob
            )

        with pytest.raises(ConnectionError):
            set_theme(arrangement, writer)

        assert writer.writes == []
        assert stored_theme(arrangement.sessions) is None
