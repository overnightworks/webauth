"""The rules the installer derives from the sign-in paths for gate, budgets, cache and CSRF.

Each case drives a FastAPI host through a `TestClient` over a stateful fake issuer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from webauth_testing import FakeIssuer

from tests.support.gated_stack_arrangement import install_the_gated_stack
from tests.support.oidc_arrangement import a_fake_issuer
from tests.support.oidc_login_host import (
    BACKCHANNEL_LOGOUT_MAX_BODY_BYTES,
    BACKCHANNEL_LOGOUT_PATH,
    CALLBACK_PATH,
    LOGOUT_PATH,
    SAME_ORIGIN_FORM,
    SESSION_PATH,
    SIGN_IN_PATHS,
    START_PATH,
)
from tests.support.rate_limit_arrangement import CheckedBudget, RecordingRateLimitBackend
from tests.support.security_headers_arrangement import A_CONTENT_SECURITY_POLICY
from tests.support.session_store_arrangement import SessionRecordsInMemory
from tests.support.setting_refusal import assert_refused_naming
from tests.support.web_auth_host_arrangement import (
    a_composed_host,
    a_composition,
    a_signed_in_world,
    an_oidc_sign_in,
    forwarded_by_the_proxy,
)
from tests.support.webauth_arrangement import HTTPS_TEST_SERVER, a_web_auth_config
from webauth._sign_in_paths import named_sign_in_paths
from webauth.config import WebAuthSettingError
from webauth.middleware import SessionGate
from webauth.policies import (
    BodySizePolicy,
    BodySizeRule,
    CacheControlRule,
    PathRules,
    PublicRule,
    RateLimitBudget,
    RateLimitPolicy,
    RateLimitRule,
    SecurityHeadersPolicy,
)
from webauth.ports import RateLimitBackend
from webauth.sign_in_routes import (
    SignInPaths,
)
from webauth.web_auth import IssuerCalls

FORM_HEADER = {"content-type": SAME_ORIGIN_FORM["content-type"]}
HEADERS_POLICY = SecurityHeadersPolicy(content_security_policy=A_CONTENT_SECURITY_POLICY)
FOUR_KIB = 4 * 1024
SIGN_IN_BUDGET_NAME = "sign-in"


@dataclass
class GatedHost:
    client: TestClient
    issuer: FakeIssuer


def _a_gated_host(
    *,
    sign_in_paths: SignInPaths = SIGN_IN_PATHS,
    gated: bool = True,
    public: tuple[PublicRule, ...] = (),
    security_headers: SecurityHeadersPolicy = HEADERS_POLICY,
    body_size: BodySizePolicy | None = None,
    rate_limit: RateLimitPolicy | None = None,
    rate_limits: RateLimitBackend | None = None,
) -> GatedHost:
    """A host the installer wires from its sign-in paths and the policies it passes."""
    config = (
        a_web_auth_config() if rate_limits is None else a_web_auth_config(rate_limits=rate_limits)
    )
    sessions = SessionRecordsInMemory()
    issuer = a_fake_issuer()
    app = FastAPI()

    @app.get("/albums/{album_id}")
    def album(album_id: str) -> str:
        return album_id

    @app.post("/albums/{album_id}")
    def post_album(album_id: str) -> str:
        return album_id

    install_the_gated_stack(
        app,
        config=config,
        sessions=sessions.in_transaction,
        sign_in_paths=sign_in_paths,
        security_headers=security_headers,
        body_size=body_size,
        rate_limit=rate_limit,
        session_gate=SessionGate(login_redirect=sign_in_paths.login_redirect, public=public)
        if gated
        else None,
        issuer_calls=IssuerCalls(
            post_token_request=issuer.post_token_request, fetch_key_set=issuer.fetch_key_set
        ),
    )
    return GatedHost(
        TestClient(app, base_url=HTTPS_TEST_SERVER, follow_redirects=False),
        issuer,
    )


def _statuses_of_gets(host: GatedHost, path: str, count: int) -> list[int]:
    return [host.client.get(path).status_code for _ in range(count)]


def _backchannel_post(host: GatedHost, size: int = 0) -> int:
    body = b"logout_token=" + b"x" * max(size - len(b"logout_token="), 0)
    return host.client.post(BACKCHANNEL_LOGOUT_PATH, content=body, headers=FORM_HEADER).status_code


def test_the_default_sign_in_paths_are_the_fleets_five_paths() -> None:
    """PATHS-01: `SignInPaths()` names the fleet's start, callback, logout, back-channel logout
    and session-check paths, in the order the standard lists them."""
    contract = (Path(__file__).parents[1] / "docs" / "host-contract.md").read_text()
    standard = next(line for line in contract.splitlines() if line.startswith("- PATHS-01:"))
    standard_paths = re.findall(r"`(/[^`]*)`", standard)

    assert [path for _, path in named_sign_in_paths(SignInPaths())] == standard_paths


def test_the_oidc_block_of_a_composed_host_takes_the_default_sign_in_paths() -> None:
    """SIGNIN-64, PATHS-02: `OidcSignIn.sign_in_paths` defaults to `SignInPaths()`, so a covered
    host passes no path literal and serves its session probe at the default."""
    world = a_signed_in_world()
    host = a_composed_host(
        world, a_composition(world, gate=SessionGate(login_redirect=None, public=()))
    )

    answer = host.client.get(
        SESSION_PATH, headers={**forwarded_by_the_proxy(), **world.signed_cookie()}
    )

    assert (an_oidc_sign_in(world).sign_in_paths, answer.status_code) == (SignInPaths(), 204)


def test_a_signed_out_page_is_sent_to_start() -> None:
    """SIGNIN-09: `login_redirect` sends a signed-out page to the start path."""
    host = _a_gated_host()

    start = host.client.get(START_PATH)
    deep_link = host.client.get("/albums/42", headers={"accept": "text/html"})

    assert start.status_code == 303
    assert (deep_link.status_code, deep_link.headers["location"]) == (
        302,
        f"{START_PATH}?next=%2Falbums%2F42",
    )


def test_a_signed_out_logout_passes_the_gate_and_enters_no_transaction() -> None:
    host = _a_gated_host()

    response = host.client.post(LOGOUT_PATH, headers=SAME_ORIGIN_FORM)

    assert response.status_code == 200


@pytest.mark.parametrize(
    "host_cache_rules",
    [
        pytest.param((), id="no host cache rule"),
        pytest.param(
            (CacheControlRule(PathRules(prefixes=("/",)), "public, max-age=60"),),
            id="a host rule over every path",
        ),
    ],
)
def test_the_sign_in_paths_answer_no_store_ahead_of_the_hosts_cache_rules(
    host_cache_rules: tuple[CacheControlRule, ...],
) -> None:
    """SIGNIN-08: the installer marks the answers of all four routes `no-store`, first."""
    host = _a_gated_host(
        security_headers=SecurityHeadersPolicy(
            content_security_policy=A_CONTENT_SECURITY_POLICY,
            cache_control_rules=host_cache_rules,
        ),
    )

    answers = [
        host.client.get(START_PATH),
        host.client.get(CALLBACK_PATH),
        host.client.post(LOGOUT_PATH, headers=FORM_HEADER),
        host.client.post(BACKCHANNEL_LOGOUT_PATH, content=b"logout_token=x", headers=FORM_HEADER),
    ]

    assert answers[-2].status_code == 403
    assert answers[-1].status_code == 400
    assert [answer.headers["cache-control"] for answer in answers] == ["no-store"] * 4


def test_a_host_rule_keeps_deciding_the_paths_the_sign_in_paths_do_not_name() -> None:
    host = _a_gated_host(
        security_headers=SecurityHeadersPolicy(
            content_security_policy=A_CONTENT_SECURITY_POLICY,
            cache_control_rules=(
                CacheControlRule(PathRules(prefixes=("/",)), "public, max-age=60"),
            ),
        ),
    )

    assert host.client.get("/albums/1").headers["cache-control"] == "public, max-age=60"


def test_the_forty_first_sign_in_request_in_ten_minutes_is_refused_without_a_host_policy() -> None:
    """SIGNIN-66: the sign-in budget is 40 requests per 10 minutes when the host names none."""
    host = _a_gated_host()

    statuses = _statuses_of_gets(host, START_PATH, 41)

    assert statuses[-1] == 429
    assert 429 not in statuses[:-1]


def test_start_callback_and_logout_spend_one_sign_in_budget() -> None:
    """SIGNIN-04: start, callback and logout spend one sign-in budget."""
    host = _a_gated_host(
        rate_limit=RateLimitPolicy(sign_in=RateLimitBudget(SIGN_IN_BUDGET_NAME, 3, 60)),
    )

    statuses = [
        host.client.get(START_PATH).status_code,
        host.client.get(CALLBACK_PATH).status_code,
        host.client.post(LOGOUT_PATH, headers=SAME_ORIGIN_FORM).status_code,
        host.client.get(START_PATH).status_code,
    ]

    assert 429 not in statuses[:-1]
    assert statuses[-1] == 429


@pytest.mark.parametrize(
    "rate_limit",
    [
        pytest.param(None, id="no host rate policy"),
        pytest.param(
            RateLimitPolicy(exempt=PathRules(exact=frozenset({"/health"}))),
            id="a host policy that only adds an exemption",
        ),
    ],
)
def test_the_other_paths_spend_the_default_budget_of_600_per_minute(
    rate_limit: RateLimitPolicy | None,
) -> None:
    """STACK-05: the policy's default budget is 600 per 60 seconds unless the host names one."""
    host = _a_gated_host(rate_limit=rate_limit)

    statuses = _statuses_of_gets(host, "/albums/1", 601)

    assert statuses[-1] == 429
    assert 429 not in statuses[:-1]
    assert host.client.get(START_PATH).status_code == 303


@pytest.mark.parametrize(
    ("path", "budget"),
    [
        pytest.param(START_PATH, CheckedBudget(limit=40, window_seconds=600), id="SIGNIN-66"),
        pytest.param("/albums/1", CheckedBudget(limit=600, window_seconds=60), id="STACK-05"),
        pytest.param(SESSION_PATH, CheckedBudget(limit=600, window_seconds=60), id="SESSION-04"),
    ],
)
def test_a_request_is_checked_with_the_limit_and_window_its_contract_names(
    path: str, budget: CheckedBudget
) -> None:
    """SIGNIN-66: sign-in is 40 per 600 seconds; STACK-05: the default is 600 per 60 seconds, the
    session path's budget too (SESSION-04)."""
    recorder = RecordingRateLimitBackend()
    host = _a_gated_host(rate_limits=recorder)

    host.client.get(path)

    assert recorder.budgets_checked() == {budget}


def test_a_sign_in_path_in_the_host_exemption_spends_no_budget() -> None:
    """SIGNIN-69: a path in the host's exemption spends no budget, a sign-in path included."""
    host = _a_gated_host(
        rate_limit=RateLimitPolicy(
            sign_in=RateLimitBudget(SIGN_IN_BUDGET_NAME, 1, 60),
            exempt=PathRules(exact=frozenset({START_PATH})),
        ),
    )

    assert _statuses_of_gets(host, START_PATH, 3) == [303, 303, 303]


def test_head_and_options_on_a_sign_in_path_spend_the_sign_in_budget() -> None:
    """SIGNIN-70: the rate limit counts every method on a path."""
    host = _a_gated_host(
        rate_limit=RateLimitPolicy(sign_in=RateLimitBudget(SIGN_IN_BUDGET_NAME, 2, 60)),
    )

    host.client.head(START_PATH)
    host.client.options(START_PATH)

    assert host.client.get(START_PATH).status_code == 429


def test_a_sign_in_flood_does_not_spend_the_budget_of_the_other_paths() -> None:
    host = _a_gated_host()
    _statuses_of_gets(host, START_PATH, 41)

    assert host.client.get("/albums/1").status_code != 429


def test_a_host_rate_policy_decides_the_rest_and_the_sign_in_budget_comes_first() -> None:
    """SIGNIN-65: the sign-in budget is the first rate rule, ahead of the host's own."""
    host = _a_gated_host(
        rate_limit=RateLimitPolicy(
            default=RateLimitBudget("host", 2, 60),
            rules=(
                RateLimitRule(PathRules(prefixes=("/",)), RateLimitBudget("everything", 1, 60)),
            ),
        ),
    )

    assert _statuses_of_gets(host, START_PATH, 3) == [303, 303, 303]
    assert _statuses_of_gets(host, "/albums/1", 2)[-1] == 429


def test_a_host_sign_in_budget_applies_on_the_sign_in_paths() -> None:
    """SIGNIN-66: a host policy may set another sign-in budget."""
    host = _a_gated_host(
        rate_limit=RateLimitPolicy(
            default=RateLimitBudget("host", 1000, 60),
            sign_in=RateLimitBudget(SIGN_IN_BUDGET_NAME, 3, 60),
        ),
    )

    statuses = _statuses_of_gets(host, START_PATH, 4)

    assert statuses[-1] == 429
    assert 429 not in statuses[:-1]
    assert 429 not in _statuses_of_gets(host, "/albums/1", 4)


_DEFAULT_SIGN_IN_BUDGET = RateLimitPolicy(default=RateLimitBudget("host", 5, 60)).sign_in


@pytest.mark.parametrize(
    ("default", "rules", "field"),
    [
        pytest.param(
            RateLimitBudget(SIGN_IN_BUDGET_NAME, 5, 60), (), "default", id="as the default"
        ),
        pytest.param(
            RateLimitBudget("host", 5, 60),
            (
                RateLimitRule(
                    PathRules(prefixes=("/api/",)), RateLimitBudget(SIGN_IN_BUDGET_NAME, 5, 60)
                ),
            ),
            "rules",
            id="as a rule",
        ),
        pytest.param(
            _DEFAULT_SIGN_IN_BUDGET,
            (),
            "default",
            id="the default sign-in budget as the default",
        ),
        pytest.param(
            RateLimitBudget("host", 5, 60),
            (RateLimitRule(PathRules(prefixes=("/api/",)), _DEFAULT_SIGN_IN_BUDGET),),
            "rules",
            id="the default sign-in budget as a rule",
        ),
    ],
)
def test_a_host_budget_under_the_reserved_sign_in_name_fails_at_construction(
    default: RateLimitBudget,
    rules: tuple[RateLimitRule, ...],
    field: str,
) -> None:
    """SIGNIN-67: the name is reserved, and the refusal names the budget that carries it."""
    with pytest.raises(WebAuthSettingError) as refusal:
        RateLimitPolicy(default=default, rules=rules)

    assert refusal.value.field == field
    assert SIGN_IN_BUDGET_NAME not in str(refusal.value)


def test_a_host_rule_named_default_clashes_with_the_default_budget_the_host_left_out() -> None:
    """STACK-05, COMPOSE-37: a rule may not take the name of the default budget left out."""
    rule = RateLimitRule(PathRules(prefixes=("/api/",)), RateLimitBudget("default", 5, 60))

    assert_refused_naming("rules", lambda: RateLimitPolicy(rules=(rule,)), peer="default")


def test_the_back_channel_is_exempt_from_the_rate_limit_and_from_csrf() -> None:
    """SIGNIN-05, SIGNIN-06: the back-channel post spends no budget and needs no Origin."""
    host = _a_gated_host(
        rate_limit=RateLimitPolicy(
            default=RateLimitBudget("host", 1, 60),
            sign_in=RateLimitBudget(SIGN_IN_BUDGET_NAME, 1, 60),
        ),
    )

    statuses = [_backchannel_post(host) for _ in range(4)]

    assert statuses == [400] * 4
    assert host.client.get(START_PATH).status_code == 303


def test_logout_is_never_exempt_from_csrf_or_the_rate_limit() -> None:
    """SIGNIN-43, SIGNIN-44: logout is never exempt."""
    host = _a_gated_host(
        rate_limit=RateLimitPolicy(
            default=RateLimitBudget("host", 1000, 60),
            sign_in=RateLimitBudget(SIGN_IN_BUDGET_NAME, 1, 60),
        ),
    )

    without_origin = host.client.post(LOGOUT_PATH, headers=FORM_HEADER)
    first = host.client.post(LOGOUT_PATH, headers=SAME_ORIGIN_FORM)
    second = host.client.post(LOGOUT_PATH, headers=SAME_ORIGIN_FORM)

    assert (without_origin.status_code, first.status_code, second.status_code) == (403, 429, 429)


@pytest.mark.parametrize(
    "body_size",
    [
        pytest.param(None, id="no host body policy"),
        pytest.param(
            BodySizePolicy(
                default_max_bytes=1024,
                rules=(BodySizeRule(PathRules(prefixes=("/",)), 100, methods=frozenset({"POST"})),),
            ),
            id="a host rule over every path",
        ),
    ],
)
def test_the_back_channel_takes_a_32_kib_post_whatever_the_host_body_policy_says(
    body_size: BodySizePolicy | None,
) -> None:
    """SIGNIN-07: the back-channel rule of 32 KiB comes ahead of the host's rules."""
    host = _a_gated_host(body_size=body_size)

    assert _backchannel_post(host, BACKCHANNEL_LOGOUT_MAX_BODY_BYTES) == 400
    assert _backchannel_post(host, BACKCHANNEL_LOGOUT_MAX_BODY_BYTES + 1) == 413


@pytest.mark.parametrize(
    "body_size",
    [
        pytest.param(None, id="no host body policy"),
        pytest.param(
            BodySizePolicy(rules=(BodySizeRule(PathRules(exact=frozenset({"/upload"})), 100),)),
            id="a host policy with a rule and no default",
        ),
    ],
)
def test_a_body_over_4_kib_is_refused_unless_the_host_names_another_default(
    body_size: BodySizePolicy | None,
) -> None:
    """STACK-06: the policy's default body limit is 4 KiB unless the host names one."""
    host = _a_gated_host(body_size=body_size)

    at_the_limit = host.client.post("/albums/1", content=b"x" * FOUR_KIB, headers=SAME_ORIGIN_FORM)
    over = host.client.post("/albums/1", content=b"x" * (FOUR_KIB + 1), headers=SAME_ORIGIN_FORM)

    assert at_the_limit.status_code != 413
    assert over.status_code == 413


def test_a_host_body_policy_decides_the_paths_the_back_channel_rule_does_not_name() -> None:
    host = _a_gated_host(body_size=BodySizePolicy(default_max_bytes=1024))

    within = host.client.post("/albums/1", content=b"x" * 1024, headers=SAME_ORIGIN_FORM)
    over = host.client.post("/albums/1", content=b"x" * 1025, headers=SAME_ORIGIN_FORM)

    assert (within.status_code, over.status_code) == (401, 413)


@pytest.mark.parametrize(
    ("method", "path", "reaches_the_route"),
    [
        pytest.param("GET", START_PATH, True, id="get start"),
        pytest.param("POST", START_PATH, False, id="post start"),
        pytest.param("GET", CALLBACK_PATH, True, id="get callback"),
        pytest.param("POST", CALLBACK_PATH, False, id="post callback"),
        pytest.param("POST", LOGOUT_PATH, True, id="post logout"),
        pytest.param("GET", LOGOUT_PATH, False, id="get logout"),
        pytest.param("POST", BACKCHANNEL_LOGOUT_PATH, True, id="post back-channel"),
        pytest.param("GET", BACKCHANNEL_LOGOUT_PATH, False, id="get back-channel"),
    ],
)
def test_a_signed_out_browser_reaches_exactly_four_methods_of_the_sign_in_paths(
    method: str,
    path: str,
    *,
    reaches_the_route: bool,
) -> None:
    """SIGNIN-03: the installer opens `GET` of start and callback and `POST` of logout and
    back-channel to the session gate, and no other method."""
    host = _a_gated_host()

    response = host.client.request(method, path, headers=SAME_ORIGIN_FORM)

    assert (response.status_code == 401) is not reaches_the_route


def test_without_a_session_gate_a_signed_out_request_reaches_any_route() -> None:
    host = _a_gated_host(gated=False)

    assert host.client.get("/albums/1").status_code == 200


def test_sign_in_paths_with_none_for_logout_back_channel_and_session_derive_no_rule_for_them() -> (
    None
):
    """SIGNIN-68, PATHS-02: a route the paths leave out as `None` gets no rule."""
    paths = SignInPaths(logout=None, backchannel_logout=None, session=None)
    host = _a_gated_host(sign_in_paths=paths)
    host_with_public_rule = _a_gated_host(
        sign_in_paths=paths, public=(PublicRule(PathRules(prefixes=("/",))),)
    )

    forged_logout = host.client.post(LOGOUT_PATH, headers=FORM_HEADER)
    signed_out_logout = host.client.post(LOGOUT_PATH, headers=SAME_ORIGIN_FORM)
    forged_back_channel = host.client.post(BACKCHANNEL_LOGOUT_PATH, headers=FORM_HEADER)
    unserved_session = host_with_public_rule.client.get(SESSION_PATH)

    assert (
        forged_logout.status_code,
        signed_out_logout.status_code,
        forged_back_channel.status_code,
        unserved_session.status_code,
    ) == (403, 401, 403, 404)
    assert "cache-control" not in signed_out_logout.headers


@pytest.mark.parametrize(
    "derived_name",
    [
        "browser_paths",
        "backchannel",
        "backchannel_body_size_rule",
        "cache_control_rule",
        "public_rules",
    ],
)
def test_the_rules_the_installer_applies_are_no_attribute_of_the_sign_in_paths(
    derived_name: str,
) -> None:
    assert not hasattr(SIGN_IN_PATHS, derived_name)


_VALID_PATHS = {
    "start": "/login",
    "callback": "/callback",
    "logout": "/logout",
    "backchannel_logout": "/backchannel",
    "session": "/session",
}


@pytest.mark.parametrize(
    "override",
    [
        pytest.param({"start": "login"}, id="a relative start"),
        pytest.param({"callback": "callback"}, id="a relative callback"),
        pytest.param({"logout": "logout"}, id="a relative logout"),
        pytest.param({"backchannel_logout": "backchannel"}, id="a relative back-channel"),
        pytest.param({"session": "session"}, id="a relative session"),
        pytest.param({"session": "//evil.example/session"}, id="a session another host serves"),
        pytest.param({"session": "/a/../session"}, id="a dot segment in session"),
        pytest.param({"session": "/session?x=1"}, id="a query in session"),
        pytest.param({"session": "/session#top"}, id="a fragment in session"),
        pytest.param({"start": "//evil.example/login"}, id="a start another host serves"),
        pytest.param({"start": "/a/../login"}, id="a dot segment in start"),
        pytest.param({"callback": "/a/%2e%2e/callback"}, id="an encoded dot segment"),
        pytest.param({"logout": "/a/../logout"}, id="a dot segment in logout"),
        pytest.param({"backchannel_logout": "/a/../back"}, id="a dot segment in the back-channel"),
        pytest.param({"start": "/login?x=1"}, id="a query in start"),
        pytest.param({"callback": "/callback#top"}, id="a fragment in callback"),
        pytest.param({"logout": "/logout?x=1"}, id="a query in logout"),
        pytest.param({"backchannel_logout": "/back?x=1"}, id="a query in the back-channel"),
    ],
)
def test_a_path_that_is_not_an_absolute_distinct_path_of_this_app_is_refused_at_construction(
    override: dict[str, str],
) -> None:
    """SIGNIN-42, SESSION-01, COMPOSE-31: a path that is relative or has a dot segment, a query or
    a fragment is refused naming the faulty path."""
    ((field, path),) = override.items()

    assert_refused_naming(
        field,
        lambda: SignInPaths(**{**_VALID_PATHS, **override}),
        value=path if path.startswith("/") else None,
    )


@pytest.mark.parametrize(
    ("field", "peer"),
    [
        pytest.param("callback", "start", id="one path for start and callback"),
        pytest.param("logout", "start", id="one path for start and logout"),
        pytest.param("logout", "callback", id="one path for callback and logout"),
        pytest.param("backchannel_logout", "start", id="the back-channel equal to start"),
        pytest.param("backchannel_logout", "logout", id="the back-channel equal to logout"),
        pytest.param("backchannel_logout", "callback", id="the back-channel equal to callback"),
        pytest.param("session", "start", id="the session path equal to start"),
        pytest.param("session", "callback", id="the session path equal to callback"),
        pytest.param("session", "logout", id="the session path equal to logout"),
        pytest.param(
            "session", "backchannel_logout", id="the session path equal to the back-channel"
        ),
    ],
)
def test_a_path_equal_to_an_earlier_one_is_refused_naming_it_as_the_peer(
    field: str, peer: str
) -> None:
    """SIGNIN-42, SESSION-01, COMPOSE-25, COMPOSE-33: the later of two equal paths is the field and
    the earlier one the peer."""
    paths = {**_VALID_PATHS, field: _VALID_PATHS[peer]}

    refusal = assert_refused_naming(field, lambda: SignInPaths(**paths), peer=peer)

    assert (refusal.rule, str(refusal)) == ("must differ from", f"{field} must differ from {peer}")
