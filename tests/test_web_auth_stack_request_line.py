"""What webauth puts on the request line that the composition call's front writes.

Each case runs the real stack the call installs, with logline's middleware outermost, and reads
the one `request.ended` line the request wrote.
"""

from __future__ import annotations

import json
import logging
from contextlib import suppress
from typing import TYPE_CHECKING

import pytest
from logline import REQUEST_EVENT, WEBSOCKET_EVENT
from logline.testing import captured
from starlette.websockets import WebSocketDisconnect

from tests.support.account_arrangement import FakeUser
from tests.support.agent_arrangement import an_agent_group_token
from tests.support.gate_arrangement import (
    EXPORT_PATH,
    PERSON_ADMITTED_ME_PATH,
    PERSON_ME_PATH,
    PERSON_PATHS,
    a_bearer_app,
    a_known_person,
    a_resource,
    a_token,
    an_interactive_agent_token,
    bearing,
)
from tests.support.log_records import WEBAUTH_LOGGER
from tests.support.oidc_arrangement import OPERATOR_SUBJECT
from tests.support.oidc_login_host import CALLBACK_PATH, SUBJECT, an_oidc_host
from tests.support.person_paths_arrangement import MEMBER_TOKEN, a_lena, a_person_app
from tests.support.request_line_arrangement import (
    FORWARDED_CLIENT,
    TRUSTED_PEER,
    a_client_behind_the_proxy,
)
from tests.support.session_gate_arrangement import (
    a_gated_app,
    a_plain_app,
    ask,
    signed_in,
)
from tests.support.web_auth_config_arrangement import (
    ALLOWED_ORIGIN,
    SESSION_ID,
)
from tests.support.web_auth_host_arrangement import an_unparseable_forward, forwarded_by_the_proxy
from tests.support.webauth_arrangement import (
    ADMITTED_READER_PATH,
    WEBSOCKET_PATH,
    a_session,
    an_auth_app,
)
from webauth.policies import PathRules, RateLimitPolicy

if TYPE_CHECKING:
    from collections.abc import Callable

    from tests.support.webauth_arrangement import (
        AuthApp,
    )
    from webauth.middleware import ProtectedResource

pytestmark = pytest.mark.integration

UNTRUSTED_PEER = "198.51.100.77"
EXEMPT_PATH = "/not-limited"


@pytest.mark.parametrize(
    ("guard", "path", "with_cookie", "status", "sub"),
    [
        pytest.param(
            a_gated_app, ADMITTED_READER_PATH, True, 200, "user-1", id="the-gate-admits-a-session"
        ),
        pytest.param(a_gated_app, "/me", False, 401, None, id="the-gate-refuses-no-session"),
        pytest.param(
            a_gated_app, "/me", True, 200, "user-1", id="the-gate-and-the-dependency-agree"
        ),
        pytest.param(a_plain_app, "/me", True, 200, "user-1", id="the-dependency-admits-a-session"),
        pytest.param(a_plain_app, "/me", False, 401, None, id="the-dependency-refuses-none"),
    ],
)
def test_the_request_line_has_the_account_its_session_guard_admitted_as_sub(
    guard: Callable[..., AuthApp],
    path: str,
    with_cookie: bool,
    status: int,
    sub: str | None,
) -> None:
    """LOG-06: the account the session gate admitted is the line's `sub`."""
    app = guard(a_session(user=FakeUser(id="user-1", username="alice")))

    with captured("webauth-tests") as stream:
        response = ask(app, path, cookie=signed_in(app) if with_cookie else None)
    lines = stream.events(REQUEST_EVENT)

    (line,) = lines
    assert (response.status_code, line["sub"]) == (status, sub)


@pytest.mark.parametrize(
    ("with_cookie", "origin", "sub"),
    [
        pytest.param(True, ALLOWED_ORIGIN, "user-1", id="an-admitted-handshake"),
        pytest.param(True, None, None, id="a-handshake-refused-for-its-origin"),
        pytest.param(False, ALLOWED_ORIGIN, None, id="a-handshake-refused-for-a-missing-session"),
    ],
)
def test_the_websocket_line_has_the_account_its_handshake_admitted_as_sub(
    with_cookie: bool,
    origin: str | None,
    sub: str | None,
) -> None:
    app = an_auth_app(a_session(user=FakeUser(id="user-1", username="alice")))

    with (
        captured("webauth-tests") as stream,
        app.client,
        suppress(WebSocketDisconnect),
        app.connect(
            WEBSOCKET_PATH, cookie=app.signed_cookie() if with_cookie else None, origin=origin
        ),
    ):
        pass
    lines = stream.events(WEBSOCKET_EVENT)

    (line,) = lines
    assert line["sub"] == sub


def test_a_refused_re_check_leaves_the_admitted_account_as_the_sub_of_the_websocket_line() -> None:
    app = an_auth_app(a_session(user=FakeUser(id="user-1", username="alice")))

    with (
        captured("webauth-tests") as stream,
        app.client,
        app.connect(WEBSOCKET_PATH, cookie=app.signed_cookie()) as socket,
    ):
        socket.receive_json()
        app.sessions.delete(SESSION_ID)
        socket.send_text("go on")
        with pytest.raises(WebSocketDisconnect):
            socket.receive_json()
    lines = stream.events(WEBSOCKET_EVENT)

    (line,) = lines
    assert line["sub"] == "user-1"


def test_a_token_on_a_person_path_is_the_sub_of_its_request_line() -> None:
    app = a_person_app(known_accounts=(a_lena(),))

    with captured("webauth-tests") as stream:
        response = app.ask(PERSON_ADMITTED_ME_PATH, authorization=bearing(MEMBER_TOKEN))
    lines = stream.events(REQUEST_EVENT)

    (line,) = lines
    assert (response.status_code, line["sub"]) == (200, OPERATOR_SUBJECT)


def test_a_machine_admitted_by_the_bearer_gate_has_no_sub() -> None:
    app = a_bearer_app()

    with captured("webauth-tests") as stream:
        response = app.ask(EXPORT_PATH, authorization=bearing(a_token()))
    lines = stream.events(REQUEST_EVENT)

    (line,) = lines
    assert (response.status_code, line["sub"]) == (200, None)


@pytest.mark.parametrize(
    ("token_of", "known_accounts"),
    [
        pytest.param(an_interactive_agent_token, (a_known_person(),), id="a-person"),
        pytest.param(an_agent_group_token, (), id="an-agent-account-the-resource-creates"),
    ],
)
def test_an_account_admitted_at_a_protected_resource_is_the_sub_of_its_request_line(
    token_of: Callable[[ProtectedResource], str],
    known_accounts: tuple[FakeUser, ...],
) -> None:
    resource = a_resource()
    app = a_bearer_app(paths=PathRules(), resource=resource, known_accounts=known_accounts)

    with captured("webauth-tests") as stream:
        response = app.ask(resource.entry_point, authorization=bearing(token_of(resource)))
    lines = stream.events(REQUEST_EVENT)

    (line,) = lines
    assert (response.status_code, line["sub"]) == (200, OPERATOR_SUBJECT)


@pytest.mark.parametrize(
    ("path", "token", "status"),
    [
        pytest.param(PERSON_ME_PATH, "not-a-token", 401, id="a-token-that-does-not-verify"),
        pytest.param(
            a_resource().entry_point,
            an_interactive_agent_token(a_resource()),
            403,
            id="a-subject-no-account-has-at-a-resource",
        ),
    ],
)
def test_a_token_the_bearer_gate_refuses_has_no_sub(
    path: str,
    token: str,
    status: int,
) -> None:
    app = a_bearer_app(person_paths=PERSON_PATHS, resource=a_resource())

    with captured("webauth-tests") as stream:
        response = app.ask(path, authorization=bearing(token))
    lines = stream.events(REQUEST_EVENT)

    (line,) = lines
    assert (response.status_code, line["sub"]) == (status, None)


def test_the_callback_that_signs_a_person_in_carries_the_person_on_its_own_line() -> None:
    host = an_oidc_host()
    query = host.sign_in_at_issuer()

    with captured("webauth-tests") as stream:
        response = host.callback(query)
    lines = stream.events(REQUEST_EVENT)

    (line,) = lines
    assert (response.status_code, line["route"], line["sub"]) == (303, CALLBACK_PATH, SUBJECT)


@pytest.mark.parametrize(
    ("peer", "expected"),
    [
        pytest.param(TRUSTED_PEER, FORWARDED_CLIENT, id="a-trusted-proxy-names-the-client"),
        pytest.param(UNTRUSTED_PEER, UNTRUSTED_PEER, id="an-untrusted-peer-names-itself"),
    ],
)
def test_the_client_address_webauth_resolves_is_the_ip_of_the_request_line(
    peer: str,
    expected: str,
) -> None:
    """LOG-06: the client address `TrustedProxies` resolves is the line's `ip`."""
    app = a_gated_app()

    with (
        captured("webauth-tests") as stream,
        a_client_behind_the_proxy(app.app, peer=peer) as client,
    ):
        client.get("/me", headers=forwarded_by_the_proxy())
    lines = stream.events(REQUEST_EVENT)

    (line,) = lines
    assert line["ip"] == expected


def test_a_path_the_rate_limit_exempts_still_carries_the_resolved_ip() -> None:
    exempt = RateLimitPolicy(exempt=PathRules(exact=frozenset({EXEMPT_PATH})))
    app = a_gated_app(stack_policies={"rate_limit": exempt})

    with captured("webauth-tests") as stream, a_client_behind_the_proxy(app.app) as client:
        client.get(EXEMPT_PATH, headers=forwarded_by_the_proxy())
    lines = stream.events(REQUEST_EVENT)

    (line,) = lines
    assert line["ip"] == FORWARDED_CLIENT


def test_a_malformed_forwarding_header_leaves_the_peer_as_the_ip() -> None:
    app = a_gated_app()

    with captured("webauth-tests") as stream, a_client_behind_the_proxy(app.app) as client:
        client.get("/me", headers=an_unparseable_forward())
    lines = stream.events(REQUEST_EVENT)

    (line,) = lines
    assert line["ip"] == TRUSTED_PEER


def test_a_malformed_forwarding_header_is_logged_as_ignored_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = a_gated_app()

    with (
        caplog.at_level(logging.WARNING, logger=WEBAUTH_LOGGER),
        a_client_behind_the_proxy(app.app) as client,
    ):
        client.get("/me", headers=an_unparseable_forward())

    assert [record.getMessage() for record in caplog.records] == ["forwarded_for.ignored"]


def test_a_request_line_holds_none_of_the_credentials_its_request_sent() -> None:
    session_app = a_gated_app()
    bearer_app = a_person_app(known_accounts=(a_lena(),))
    cookie = signed_in(session_app)

    with captured("webauth-tests") as stream:
        ask(session_app, "/me", cookie=cookie)
        bearer_app.ask(PERSON_ME_PATH, authorization=bearing(MEMBER_TOKEN))
    lines = stream.events(REQUEST_EVENT)

    written = [json.dumps(line) for line in lines]
    secrets = (MEMBER_TOKEN, cookie, session_app.signed_cookie(), SESSION_ID)
    assert (len(written), [s for s in secrets if any(s in line for line in written)]) == (2, [])
