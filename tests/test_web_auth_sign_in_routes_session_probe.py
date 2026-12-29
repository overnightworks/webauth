"""The session probe at `SignInPaths.session_path`, mounted unless `session` is `False`, driven
through `WebAuth.install` over a `FakeIssuer` world: the gate's own decision, answered without a
body."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

import pytest

from tests.support.gate_arrangement import HAL_ONLY, bearing
from tests.support.oidc_login_host import SESSION_PATH, SIGN_IN_PATHS, SUBJECT
from tests.support.security_headers_arrangement import A_CONTENT_SECURITY_POLICY
from tests.support.web_auth_host_arrangement import (
    A_MEMBER,
    ComposedHost,
    HostWorld,
    a_composed_host,
    a_composition,
    a_host_world,
    a_member_token,
    a_signed_in_world,
    an_oidc_sign_in,
    forwarded_by_the_proxy,
)
from tests.support.webauth_arrangement import (
    API_PATH,
)
from webauth.middleware import BearerGate, MachinePaths, PersonPaths, SessionGate
from webauth.policies import (
    CacheControlRule,
    PathRules,
    PublicRule,
    SecurityHeadersPolicy,
)
from webauth.ports import StoreUnavailableError
from webauth.sign_in_routes import SignInPaths

if TYPE_CHECKING:
    from collections.abc import Callable

    from httpx2 import Response as Httpx2Response

    from webauth.web_auth import WebAuth

pytestmark = pytest.mark.integration

JSON = {"accept": "application/json"}
HTML = {"accept": "text/html"}


def _a_host(
    world: HostWorld,
    *,
    sign_in_paths: SignInPaths = SIGN_IN_PATHS,
    gate: SessionGate | None = None,
    security_headers: SecurityHeadersPolicy | None = None,
    bearer_of: Callable[[WebAuth], BearerGate] | None = None,
) -> ComposedHost:
    """A host whose gate sends a browser to start, over `world`."""
    base = a_composition(world)
    settings = replace(
        base.settings,
        security_headers=security_headers or base.settings.security_headers,
    )
    return a_composed_host(
        world,
        a_composition(
            world,
            settings=settings,
            oidc=an_oidc_sign_in(world, sign_in_paths=sign_in_paths),
            gate=gate or SessionGate(login_redirect=sign_in_paths.login_redirect, public=()),
        ),
        bearer_of=bearer_of,
    )


def _probe(host: ComposedHost, headers: dict[str, str]) -> Httpx2Response:
    return host.client.get(SESSION_PATH, headers={**forwarded_by_the_proxy(), **headers})


def test_session_02_an_admitting_session_answers_204_with_no_body_and_no_redirect() -> None:
    """SESSION-02: GET at the session path answers 204 with no body for an admitting cookie."""
    world = a_signed_in_world()
    host = _a_host(world)

    answers = [_probe(host, {**world.signed_cookie(), **accept}) for accept in (JSON, HTML)]

    assert [(answer.status_code, answer.content) for answer in answers] == [(204, b"")] * 2
    assert all("location" not in answer.headers for answer in answers)


def _the_gates_own_refusal(host: ComposedHost, headers: dict[str, str]) -> Httpx2Response:
    return host.client.get(API_PATH, headers={**forwarded_by_the_proxy(), **JSON, **headers})


@pytest.mark.parametrize(
    "accept", [pytest.param(JSON, id="a fetch"), pytest.param(HTML, id="a page")]
)
def test_session_03_a_request_without_an_admitting_session_gets_the_gates_401_never_a_redirect(
    accept: dict[str, str],
) -> None:
    """SESSION-03: without an admitting session the probe answers the gate's REFUSE-04 401."""
    host = _a_host(a_host_world(A_MEMBER))

    answer = _probe(host, accept)

    gates = _the_gates_own_refusal(host, {})
    assert (answer.status_code, answer.json()) == (gates.status_code, gates.json())
    assert answer.status_code == 401
    assert "location" not in answer.headers


def test_session_03_a_store_outage_answers_503_with_retry_after() -> None:
    """SESSION-03: on a store outage the probe answers 503 with `Retry-After`."""
    world = a_signed_in_world()
    host = _a_host(world)
    world.sessions.load_failure = StoreUnavailableError("the store cannot be reached")

    answer = _probe(host, world.signed_cookie())

    assert (answer.status_code, "retry-after" in answer.headers) == (503, True)


@pytest.mark.parametrize(
    "gate",
    [
        pytest.param(SessionGate(login_redirect=None, public=()), id="a host with no rule"),
        pytest.param(
            SessionGate(login_redirect=None, public=(PublicRule(PathRules(prefixes=("/",))),)),
            id="a host whose public rule names every path",
        ),
        pytest.param(
            SessionGate(login_redirect=None, public=(), optional=PathRules(prefixes=("/",))),
            id="a host whose optional rule names every path",
        ),
    ],
)
def test_session_04_no_host_rule_opens_the_probe_to_a_signed_out_request(
    gate: SessionGate,
) -> None:
    """SESSION-04: the session path is a derived rule of the gate, which no host public or optional
    rule opens."""
    world = a_host_world(A_MEMBER)
    host = _a_host(world, gate=gate)

    assert _probe(host, JSON).status_code == 401


@pytest.mark.parametrize(
    "world",
    [
        pytest.param(a_signed_in_world, id="an admitting session"),
        pytest.param(lambda: a_host_world(A_MEMBER), id="no session"),
    ],
)
def test_session_04_the_probe_answers_no_store_ahead_of_the_hosts_cache_rules(
    world: Callable[[], HostWorld],
) -> None:
    """COMPOSE-05, SESSION-04: the session path carries `no-store`, ahead of a host's cache rule."""
    host_world = world()
    host = _a_host(
        host_world,
        security_headers=SecurityHeadersPolicy(
            content_security_policy=A_CONTENT_SECURITY_POLICY,
            cache_control_rules=(
                CacheControlRule(PathRules(prefixes=("/",)), "public, max-age=60"),
            ),
        ),
    )

    answer = _probe(host, host_world.signed_cookie())

    assert answer.headers["cache-control"] == "no-store"


def _person_paths_naming_every_path(_auth: WebAuth) -> BearerGate:
    return BearerGate(person_paths=PersonPaths(PathRules(prefixes=("/",)), HAL_ONLY))


def _machine_paths_naming_every_path(_auth: WebAuth) -> BearerGate:
    return BearerGate(machine_paths=MachinePaths(PathRules(prefixes=("/",)), HAL_ONLY))


@pytest.mark.parametrize(
    "bearer_of",
    [
        pytest.param(_person_paths_naming_every_path, id="person paths naming every path"),
        pytest.param(_machine_paths_naming_every_path, id="machine paths naming every path"),
    ],
)
def test_session_05_a_bearer_credential_decides_nothing_at_the_probe(
    bearer_of: Callable[[WebAuth], BearerGate],
) -> None:
    """SESSION-05: a valid token admits no one, and a bad token refuses no admitting cookie."""
    world = a_signed_in_world()
    host = _a_host(world, bearer_of=bearer_of)
    token = bearing(a_member_token(world, subject=SUBJECT))

    token_alone = _probe(host, {"authorization": token[0]})
    cookie_with_bad_token = _probe(host, {**world.signed_cookie(), "authorization": "Bearer x"})

    assert (token_alone.status_code, cookie_with_bad_token.status_code) == (401, 204)


def test_session_05_the_probe_renews_the_session_as_any_gated_get_does() -> None:
    """SESSION-05: the probe renews the session like a gated GET."""
    world = a_signed_in_world()
    host = _a_host(world)

    _probe(host, world.signed_cookie())
    probed = world.sessions.event_names.count("touch")
    world.sessions.events.clear()
    host.client.get(API_PATH, headers={**forwarded_by_the_proxy(), **world.signed_cookie()})

    assert probed == world.sessions.event_names.count("touch") == 1


@pytest.mark.parametrize(
    ("sign_in_paths", "gated"),
    [
        pytest.param(replace(SIGN_IN_PATHS, session=False), True, id="session switched off"),
        pytest.param(SIGN_IN_PATHS, False, id="no session gate"),
    ],
)
def test_session_01_a_host_without_the_session_switch_or_a_gate_mounts_no_probe(
    sign_in_paths: SignInPaths, *, gated: bool
) -> None:
    """COMPOSE-05, SESSION-01: a switched-off `session` mounts no probe, and so does a host
    without a session gate."""
    world = a_signed_in_world()
    composition = a_composition(world, oidc=an_oidc_sign_in(world, sign_in_paths=sign_in_paths))
    if gated:
        composition = replace(composition, gate=SessionGate(login_redirect=None, public=()))
    host = a_composed_host(world, composition)

    assert _probe(host, world.signed_cookie()).status_code == 404
