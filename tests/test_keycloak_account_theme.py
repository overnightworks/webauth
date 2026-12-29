"""`KeycloakAccountThemeWriter` against a loopback TLS server standing for the account
interface: what it reads, what it writes, and how every failure ends."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import TYPE_CHECKING

import pytest
from pydantic import SecretStr

from tests.support.log_records import lines_of
from tests.support.loopback_arrangement import (
    account_representation,
    after,
    answering,
    route_of,
    then_no_further_connection,
)
from tests.support.oidc_arrangement import a_realm_client_config
from webauth.config import WebAuthSettingError
from webauth.keycloak import KeycloakAccountThemeWriter
from webauth.ports import AccountTheme, AccountThemeWriteOutcome

if TYPE_CHECKING:
    from tests.support.loopback_arrangement import LoopbackHttpsServer, Route

pytestmark = [pytest.mark.usefixtures("every_log_record"), pytest.mark.integration]

ISSUER_PATH = "/realms/workshop"
ACCOUNT_PATH = f"{ISSUER_PATH}/account"
EXCHANGED_TOKEN = "exchanged-access-token-canary"
UNAVAILABLE = AccountThemeWriteOutcome.ISSUER_UNAVAILABLE
REFUSED = AccountThemeWriteOutcome.ISSUER_REFUSED
NOT_CONFIRMED = AccountThemeWriteOutcome.NOT_CONFIRMED


def a_writer(issuer: str) -> KeycloakAccountThemeWriter:
    return KeycloakAccountThemeWriter(
        a_realm_client_config(issuer=issuer), timeout_seconds=0.5, deadline_seconds=1
    )


def write(
    server: LoopbackHttpsServer,
    choice: AccountTheme | None = AccountTheme.DARK,
    *,
    issuer_path: str = ISSUER_PATH,
) -> AccountThemeWriteOutcome:
    return a_writer(f"{server.base_url}{issuer_path}").write(
        SecretStr(EXCHANGED_TOKEN), account_theme=choice
    )


def serving_account(server: LoopbackHttpsServer, body: bytes) -> None:
    server.account.read = answering(200, body)


def methods_of(server: LoopbackHttpsServer) -> list[str]:
    return [request.method for request in server.received]


class TestTheRequests:
    def test_the_account_is_read_and_written_as_json_with_the_exchanged_token(
        self, token_server: LoopbackHttpsServer
    ) -> None:
        """THEME-09, THEME-10: the account is read and written under the configured issuer."""
        assert write(token_server) is AccountThemeWriteOutcome.STORED

        read, written = token_server.received
        assert [(request.method, request.path) for request in (read, written)] == [
            ("GET", ACCOUNT_PATH),
            ("POST", ACCOUNT_PATH),
        ]
        for request in (read, written):
            assert request.headers["authorization"] == f"Bearer {EXCHANGED_TOKEN}"
            assert request.headers["accept"] == "application/json"
        assert written.headers["content-type"] == "application/json"

    @pytest.mark.parametrize("held", [None, "light", "dark"], ids=["none", "light", "dark"])
    @pytest.mark.parametrize(
        "choice",
        [AccountTheme.LIGHT, AccountTheme.DARK, None],
        ids=["set light", "set dark", "remove"],
    )
    def test_the_write_changes_the_theme_alone_and_removes_it_for_no_choice(
        self,
        token_server: LoopbackHttpsServer,
        held: str | None,
        choice: AccountTheme | None,
    ) -> None:
        """THEME-13: the account goes back as read, with `theme` set or removed."""
        others: dict[str, list[str]] = {"locale": ["de"], "agent_owner": ["someone"]}
        themed = others if held is None else others | {"theme": [held]}
        read = account_representation(attributes=themed)
        serving_account(token_server, json.dumps(read).encode())

        write(token_server, choice)

        expected = others if choice is None else others | {"theme": [choice.value]}
        assert json.loads(token_server.received[-1].body) == account_representation(
            attributes=expected
        )

    def test_an_account_without_attributes_gets_the_theme_alone(
        self, token_server: LoopbackHttpsServer
    ) -> None:
        """THEME-13: an account that lists no attributes gets `theme` alone."""
        bare = account_representation()
        del bare["attributes"]
        serving_account(token_server, json.dumps(bare).encode())

        write(token_server, AccountTheme.LIGHT)

        assert json.loads(token_server.received[-1].body)["attributes"] == {"theme": ["light"]}


class TestAnAccountThatDoesNotOfferTheTheme:
    @pytest.mark.parametrize(
        "metadata",
        [
            {"attributes": [{"name": "locale", "readOnly": False}]},
            {"attributes": [{"name": "theme", "readOnly": True}]},
            {"attributes": [{"name": "theme"}]},
            {"attributes": ["theme"]},
            {"attributes": []},
            {},
            None,
        ],
        ids=[
            "not offered",
            "read-only",
            "editability unsaid",
            "no attribute entry",
            "no attributes",
            "no attribute list",
            "no metadata",
        ],
    )
    @pytest.mark.parametrize("choice", [AccountTheme.DARK, None], ids=["set", "remove"])
    def test_it_is_refused_and_nothing_is_written(
        self,
        token_server: LoopbackHttpsServer,
        metadata: object,
        choice: AccountTheme | None,
    ) -> None:
        """THEME-12: no write unless the account offers `theme` for editing."""
        serving_account(
            token_server,
            json.dumps(account_representation(userProfileMetadata=metadata)).encode(),
        )

        assert write(token_server, choice) is REFUSED
        assert methods_of(token_server) == ["GET"]


type Arrange = Callable[[LoopbackHttpsServer, pytest.MonkeyPatch], object]


def answer_the_read(route: Route) -> Arrange:
    def arrange(server: LoopbackHttpsServer, _monkeypatch: pytest.MonkeyPatch) -> None:
        server.account.read = route

    return arrange


def answer_the_write(route: Route) -> Arrange:
    def arrange(server: LoopbackHttpsServer, _monkeypatch: pytest.MonkeyPatch) -> None:
        server.account.write = route

    return arrange


def distrust_the_server_before_the_read(
    _server: LoopbackHttpsServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SSL_CERT_FILE")


def distrust_the_server_before_the_write(
    server: LoopbackHttpsServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    server.account.read = after(lambda: monkeypatch.delenv("SSL_CERT_FILE"), server.account.read)


def stop_listening_before_the_write(
    server: LoopbackHttpsServer, _monkeypatch: pytest.MonkeyPatch
) -> None:
    server.account.read = then_no_further_connection(server.account.read)


STATUS_ROUTES = {
    400: route_of("/token-refused"),
    401: route_of("/token-unauthorized"),
    403: answering(403, b""),
    404: route_of("/missing"),
}

READ_FAILURES = [
    *(
        pytest.param(answer_the_read(route), REFUSED, id=f"read {status}")
        for status, route in STATUS_ROUTES.items()
    ),
    pytest.param(answer_the_read(route_of("/token-failing")), UNAVAILABLE, id="read 500"),
    pytest.param(answer_the_read(route_of("/moved")), UNAVAILABLE, id="read redirected"),
    pytest.param(
        answer_the_read(
            answering(
                200,
                json.dumps(account_representation(attributes={"locale": ["x" * 70_000]})).encode(),
            )
        ),
        UNAVAILABLE,
        id="read oversized",
    ),
    pytest.param(answer_the_read(answering(200, b"not json")), UNAVAILABLE, id="read not JSON"),
    pytest.param(answer_the_read(answering(200, b"[]")), UNAVAILABLE, id="read no object"),
    pytest.param(
        answer_the_read(answering(200, b'{"attributes": []}')),
        UNAVAILABLE,
        id="read attributes no object",
    ),
    pytest.param(answer_the_read(route_of("/silent")), UNAVAILABLE, id="read unanswered"),
    pytest.param(distrust_the_server_before_the_read, UNAVAILABLE, id="read TLS failure"),
]

WRITE_FAILURES = [
    *(
        pytest.param(answer_the_write(route), REFUSED, id=f"write {status}")
        for status, route in STATUS_ROUTES.items()
    ),
    pytest.param(answer_the_write(route_of("/token-failing")), NOT_CONFIRMED, id="write 500"),
    pytest.param(answer_the_write(route_of("/token")), NOT_CONFIRMED, id="write 200"),
    pytest.param(answer_the_write(route_of("/moved")), NOT_CONFIRMED, id="write redirected"),
    pytest.param(answer_the_write(route_of("/oversized")), NOT_CONFIRMED, id="write oversized"),
    pytest.param(answer_the_write(route_of("/silent")), NOT_CONFIRMED, id="write unanswered"),
    pytest.param(stop_listening_before_the_write, NOT_CONFIRMED, id="write unreachable"),
    pytest.param(distrust_the_server_before_the_write, NOT_CONFIRMED, id="write TLS failure"),
]


class TestAFailedRead:
    @pytest.mark.parametrize(("arrange", "expected"), READ_FAILURES)
    def test_it_ends_as_its_own_outcome_and_nothing_is_written(
        self,
        token_server: LoopbackHttpsServer,
        monkeypatch: pytest.MonkeyPatch,
        arrange: Arrange,
        expected: AccountThemeWriteOutcome,
    ) -> None:
        """THEME-14: a 4xx at the read is refused, any other failure of it unavailable."""
        arrange(token_server, monkeypatch)

        assert write(token_server) is expected
        assert "POST" not in methods_of(token_server)
        assert {request.path for request in token_server.received} <= {ACCOUNT_PATH}

    def test_an_issuer_nobody_answers_is_unavailable(self, closed_port: int) -> None:
        """THEME-14: a connection that never stood at the read is unavailable."""
        writer = a_writer(f"https://127.0.0.1:{closed_port}{ISSUER_PATH}")

        assert writer.write(SecretStr(EXCHANGED_TOKEN), account_theme=None) is UNAVAILABLE


class TestAFailedWrite:
    @pytest.mark.parametrize(("arrange", "expected"), WRITE_FAILURES)
    def test_it_ends_as_its_own_outcome(
        self,
        token_server: LoopbackHttpsServer,
        monkeypatch: pytest.MonkeyPatch,
        arrange: Arrange,
        expected: AccountThemeWriteOutcome,
    ) -> None:
        """THEME-14: a 4xx at the write is refused, any other answer but 204 is not confirmed."""
        arrange(token_server, monkeypatch)

        assert write(token_server) is expected
        assert {request.path for request in token_server.received} <= {ACCOUNT_PATH}


class TestWhereTheTokenGoes:
    @pytest.mark.parametrize(
        "issuer_path", ["", ISSUER_PATH, f"{ISSUER_PATH}/"], ids=["bare", "realm", "slash"]
    )
    @pytest.mark.parametrize(("arrange", "expected"), [*READ_FAILURES, *WRITE_FAILURES])
    def test_a_failure_calls_only_under_the_issuer_and_logs_no_token(
        self,
        token_server: LoopbackHttpsServer,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        issuer_path: str,
        arrange: Arrange,
        expected: AccountThemeWriteOutcome,
    ) -> None:
        """THEME-10: the token goes only to the configured issuer and into no log line."""
        arrange(token_server, monkeypatch)

        assert write(token_server, issuer_path=issuer_path) is expected

        assert all(request.path.startswith(f"{issuer_path}/") for request in token_server.received)
        assert lines_of(caplog, "account_read.ended")
        assert EXCHANGED_TOKEN not in caplog.text

    def test_the_writer_keeps_nothing_of_the_token_it_wrote_with(
        self, token_server: LoopbackHttpsServer
    ) -> None:
        """THEME-10: after a write neither the writer nor what it holds shows the token."""
        writer = a_writer(f"{token_server.base_url}{ISSUER_PATH}")

        writer.write(SecretStr(EXCHANGED_TOKEN), account_theme=AccountTheme.DARK)

        assert EXCHANGED_TOKEN not in f"{writer!r} {vars(writer)!r}"


class TestTheClientConfiguration:
    def test_scopes_that_hold_the_writes_scope_are_refused(self) -> None:
        """THEME-11: a sign-in that asks for the write's scope is refused, named."""
        config = a_realm_client_config(scopes=("openid", "account-theme"))

        with pytest.raises(WebAuthSettingError) as refusal:
            KeycloakAccountThemeWriter(config)

        assert refusal.value.field == "scopes"

    def test_other_scopes_build_the_writer_of_its_scope(self) -> None:
        """THEME-10: the writer names `account-theme` as the scope its token needs."""
        assert KeycloakAccountThemeWriter(a_realm_client_config()).scope == "account-theme"
