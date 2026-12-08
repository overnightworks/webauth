"""The request policies: what each one decides about a path, method, or budget."""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import replace
from functools import partial
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.support.gated_stack_arrangement import install_the_gated_stack
from tests.support.session_store_arrangement import SessionRecordsInMemory
from tests.support.setting_refusal import assert_refused_naming
from tests.support.web_auth_config_arrangement import (
    a_web_auth_config,
)
from webauth.policies import (
    BodySizePolicy,
    BodySizeRule,
    CacheControlRule,
    ContentSecurityPolicyRule,
    PathRules,
    PathShape,
    PublicRule,
    RateLimitBudget,
    RateLimitPolicy,
    RateLimitRule,
    SecurityHeadersPolicy,
)


def _a_budget(name: str, max_requests: int = 10) -> RateLimitBudget:
    return RateLimitBudget(name, max_requests=max_requests, window_seconds=60)


_DEFAULT = _a_budget("default")
_BULK = _a_budget("bulk")
_UPLOAD = _a_budget("upload")
_BULK_RULE = RateLimitRule(paths=PathRules(prefixes=("/bulk/",)), budget=_BULK)
_UPLOAD_RULE = RateLimitRule(paths=PathRules(prefixes=("/bulk/up",)), budget=_UPLOAD)


class TestPathRules:
    @pytest.mark.parametrize(
        ("path", "expected"),
        [
            pytest.param("/exactly/this", True, id="exact-match"),
            pytest.param("/by-prefix/anything", True, id="prefix-match"),
            pytest.param("/api/items/some-id/stream", True, id="shape-match"),
            pytest.param("/pattern/42", True, id="pattern-match"),
            pytest.param("/exactly/this/plus-more", False, id="exact-with-suffix-excluded"),
            pytest.param("/by-prefix", False, id="prefix-without-slash-excluded"),
            pytest.param("/api/items/some-id/streaming", False, id="shape-suffix-mismatch"),
            pytest.param("/pattern/not-a-number", False, id="pattern-mismatch"),
        ],
    )
    def test_selects_only_paths_named_by_one_of_the_four_rules(
        self,
        path: str,
        expected: bool,
    ) -> None:
        rules = PathRules(
            exact=frozenset({"/exactly/this"}),
            prefixes=("/by-prefix/",),
            shapes=(PathShape(starts_with="/api/items/", ends_with="/stream"),),
            patterns=(re.compile(r"^/pattern/\d+$"),),
        )

        assert rules.matches(path) is expected

    def test_a_rule_that_names_nothing_selects_nothing(self) -> None:
        assert PathRules().matches("/anything") is False

    def test_a_single_string_for_exact_is_refused(self) -> None:
        """COMPOSE-30"""
        assert_refused_naming(
            "exact",
            lambda: PathRules(exact="/hooks/stripe"),
            value="/hooks/stripe",
        )

    def test_a_list_of_paths_is_kept_as_it_was_given_when_the_list_later_changes(self) -> None:
        """COMPOSE-30"""
        exact = ["/hooks/stripe"]
        rules = PathRules(exact=exact)

        exact.append("/")

        assert rules.matches("/hooks/stripe") is True
        assert rules.matches("/") is False

    @pytest.mark.parametrize(("path", "expected"), [("/hooks/stripe", True), ("/", False)])
    def test_a_frozenset_of_one_path_selects_that_path_only(
        self,
        path: str,
        expected: bool,
    ) -> None:
        assert PathRules(exact=frozenset({"/hooks/stripe"})).matches(path) is expected


class TestRateLimitPolicy:
    def _policy(self) -> RateLimitPolicy:
        return RateLimitPolicy(
            default=_DEFAULT,
            rules=(
                _BULK_RULE,
                RateLimitRule(paths=PathRules(exact=frozenset({"/feed"})), budget=_UPLOAD),
            ),
            exempt=PathRules(prefixes=("/static/",)),
        )

    @pytest.mark.parametrize(
        ("path", "expected"),
        [
            ("/bulk/item", _BULK),
            ("/feed", _UPLOAD),
            ("/api/items", _DEFAULT),
            ("/nothing-serves-this", _DEFAULT),
            ("/", _DEFAULT),
        ],
    )
    def test_a_path_spends_from_the_first_matching_rule_else_the_default(
        self,
        path: str,
        expected: RateLimitBudget,
    ) -> None:
        assert self._policy().budget_for(path) == expected

    @pytest.mark.parametrize(
        ("rules", "expected"),
        [
            ((_BULK_RULE, _UPLOAD_RULE), _BULK),
            ((_UPLOAD_RULE, _BULK_RULE), _UPLOAD),
        ],
        ids=["bulk-first", "upload-first"],
    )
    def test_the_earlier_of_two_overlapping_rules_decides(
        self,
        rules: tuple[RateLimitRule, ...],
        expected: RateLimitBudget,
    ) -> None:
        policy = RateLimitPolicy(default=_DEFAULT, rules=rules)

        assert policy.budget_for("/bulk/upload") == expected

    def test_a_policy_without_rules_spends_every_path_from_the_default(self) -> None:
        policy = RateLimitPolicy(default=_DEFAULT)

        assert policy.budget_for("/bulk/item") == _DEFAULT
        assert policy.budget_for("/") == _DEFAULT

    @pytest.mark.parametrize(
        "name",
        [
            "",
            "API",
            "Media",
            "1a",
            "-a",
            "a:b",
            "a b",
            "a{b}",
            "a*",
            "a/b",
            "api\n",
            "ä",
        ],
    )
    def test_a_budget_name_outside_the_grammar_is_refused_without_showing_it(
        self, name: str
    ) -> None:
        """COMPOSE-30"""
        assert_refused_naming(
            "name",
            lambda: RateLimitBudget(name, max_requests=1, window_seconds=60),
            value=name or None,
        )

    @pytest.mark.parametrize("name", ["a", "api", "bulk-2", "up_load"])
    def test_a_budget_name_inside_the_grammar_is_accepted(self, name: str) -> None:
        assert RateLimitBudget(name, max_requests=1, window_seconds=60).name == name

    def test_a_budget_name_is_judged_before_its_numbers(self) -> None:
        """COMPOSE-30"""
        assert_refused_naming(
            "name", lambda: RateLimitBudget("API", max_requests=1, window_seconds=0)
        )

    @pytest.mark.parametrize("field", ["max_requests", "window_seconds"])
    @pytest.mark.parametrize(
        "value",
        [0, -1, True],
        ids=["zero", "negative", "bool"],
    )
    def test_a_budget_field_that_is_not_a_positive_whole_number_is_refused_and_named(
        self,
        field: str,
        value: int,
    ) -> None:
        """COMPOSE-30"""
        max_requests, window_seconds = (value, 60) if field == "max_requests" else (1, value)

        error = assert_refused_naming(
            field,
            lambda: RateLimitBudget(
                "api", max_requests=max_requests, window_seconds=window_seconds
            ),
        )

        assert "api" not in error.rule

    @pytest.mark.parametrize(("max_requests", "window_seconds"), [(1, 1), (300, 3600)])
    def test_a_budget_with_positive_whole_numbers_is_accepted(
        self,
        max_requests: int,
        window_seconds: int,
    ) -> None:
        budget = RateLimitBudget("api", max_requests, window_seconds)

        assert (budget.max_requests, budget.window_seconds) == (max_requests, window_seconds)

    @pytest.mark.parametrize(
        ("default", "rules", "field", "peer", "rule"),
        [
            (
                _DEFAULT,
                (
                    RateLimitRule(PathRules(), _UPLOAD),
                    RateLimitRule(PathRules(), _BULK),
                    RateLimitRule(PathRules(), _BULK),
                ),
                "rules",
                "rules",
                "must give entry 3 a name other than that of entry 2 of",
            ),
            (
                _DEFAULT,
                (
                    RateLimitRule(PathRules(), _UPLOAD),
                    RateLimitRule(PathRules(), _BULK),
                    RateLimitRule(PathRules(), _a_budget("other")),
                    RateLimitRule(PathRules(), _BULK),
                ),
                "rules",
                "rules",
                "must give entry 4 a name other than that of entry 2 of",
            ),
            (
                _a_budget("host"),
                (RateLimitRule(PathRules(), _a_budget("host", 99)),),
                "rules",
                "default",
                "must give entry 1 a name other than that of",
            ),
            (
                _a_budget("host"),
                (RateLimitRule(PathRules(), _a_budget("host")),),
                "rules",
                "default",
                "must give entry 1 a name other than that of",
            ),
            (
                _DEFAULT,
                (RateLimitRule(PathRules(), _a_budget("sign-in")),),
                "rules",
                "sign_in",
                "must give entry 1 a name other than that of",
            ),
            (
                _a_budget("sign-in"),
                (),
                "default",
                "sign_in",
                "must not carry the name of",
            ),
            (
                _a_budget("sign-in"),
                (
                    RateLimitRule(PathRules(), _UPLOAD),
                    RateLimitRule(PathRules(), _UPLOAD),
                ),
                "default",
                "sign_in",
                "must not carry the name of",
            ),
        ],
        ids=[
            "a-rule-repeating-the-rule-before-it",
            "a-rule-repeating-an-earlier-non-adjacent-rule",
            "rule-and-default",
            "equal-limits",
            "rule-and-sign-in",
            "default-and-sign-in",
            "default-and-sign-in-before-a-repeating-rule",
        ],
    )
    def test_a_repeated_budget_name_is_refused_naming_the_later_budget(
        self,
        default: RateLimitBudget,
        rules: tuple[RateLimitRule, ...],
        field: str,
        peer: str | None,
        rule: str,
    ) -> None:
        """COMPOSE-25, COMPOSE-30, COMPOSE-31, COMPOSE-37"""
        error = assert_refused_naming(
            field,
            lambda: RateLimitPolicy(default=default, rules=rules),
            peer=peer,
            value=default.name,
        )

        assert error.rule == rule


METHOD_RULES = [PublicRule, partial(BodySizeRule, max_bytes=1)]
A_PATH = PathRules(exact=frozenset({"/x"}))


@pytest.mark.parametrize("rule", METHOD_RULES)
class TestAMethodsField:
    @pytest.mark.parametrize("methods", ["POST", "XPOST"])
    def test_a_single_string_is_refused(self, rule: Callable[..., Any], methods: str) -> None:
        """COMPOSE-30"""
        assert_refused_naming("methods", lambda: rule(A_PATH, methods=methods), value=methods)

    @pytest.mark.parametrize(
        "methods",
        [frozenset({"post"}), frozenset({"GET", "Post"}), frozenset({""}), frozenset({"PO ST"})],
        ids=["lower-case", "mixed-case", "empty", "space"],
    )
    def test_a_method_that_is_not_an_upper_case_token_is_refused(
        self,
        rule: Callable[..., Any],
        methods: frozenset[str],
    ) -> None:
        """COMPOSE-30"""
        assert_refused_naming("methods", lambda: rule(A_PATH, methods=methods))

    @pytest.mark.parametrize(
        ("methods", "applies_to_get"),
        [(frozenset({"POST"}), False), (None, True)],
    )
    def test_a_frozenset_or_none_is_accepted_and_selects_its_methods(
        self,
        rule: Callable[..., Any],
        methods: frozenset[str] | None,
        applies_to_get: bool,
    ) -> None:
        accepted = rule(A_PATH, methods=methods)

        assert accepted.applies_to("/x", "POST") is True
        assert accepted.applies_to("/x", "GET") is applies_to_get

    def test_a_list_of_methods_is_kept_as_it_was_given_when_the_list_later_changes(
        self,
        rule: Callable[..., Any],
    ) -> None:
        """COMPOSE-30"""
        methods = ["POST"]
        accepted = rule(A_PATH, methods=methods)

        methods.append("GET")

        assert accepted.applies_to("/x", "POST") is True
        assert accepted.applies_to("/x", "GET") is False

    def test_a_lower_case_request_method_matches_no_selected_method(
        self,
        rule: Callable[..., Any],
    ) -> None:
        assert rule(A_PATH, methods=frozenset({"POST"})).applies_to("/x", "post") is False


class TestBodySizePolicy:
    def _policy(self) -> BodySizePolicy:
        return BodySizePolicy(
            default_max_bytes=1_000,
            rules=(
                BodySizeRule(
                    paths=PathRules(exact=frozenset({"/upload"})),
                    max_bytes=50_000,
                ),
                BodySizeRule(
                    paths=PathRules(exact=frozenset({"/cover"})),
                    max_bytes=9_000,
                    methods=frozenset({"POST"}),
                ),
            ),
        )

    @pytest.mark.parametrize(
        ("path", "method", "expected"),
        [
            ("/upload", "POST", 50_000),
            ("/cover", "POST", 9_000),
            ("/cover", "post", 1_000),
            ("/cover", "PUT", 1_000),
            ("/songs", "POST", 1_000),
            ("/upload", "", 50_000),
        ],
    )
    def test_a_route_gets_its_own_budget_and_every_other_the_default(
        self,
        path: str,
        method: str,
        expected: int,
    ) -> None:
        assert self._policy().max_bytes(path, method) == expected

    @pytest.mark.parametrize("seconds", [0, -1.5, math.nan, math.inf])
    def test_a_start_send_bound_that_is_not_a_positive_finite_number_is_refused(
        self,
        seconds: float,
    ) -> None:
        """COMPOSE-30"""
        assert_refused_naming(
            "start_send_seconds",
            lambda: BodySizePolicy(default_max_bytes=1_000, start_send_seconds=seconds),
        )


RAW_HEADER_VALUE_FIELDS = [
    "content_security_policy",
    "permissions_policy",
    "CacheControlRule.value",
    "ContentSecurityPolicyRule.value",
]


class TestSecurityHeadersPolicy:
    def test_the_first_matching_cache_rule_answers_the_path(self) -> None:
        policy = SecurityHeadersPolicy(
            content_security_policy="default-src 'none'",
            cache_control_rules=(
                CacheControlRule(
                    paths=PathRules(exact=frozenset({"/api/events"})),
                    value="no-cache, no-store",
                ),
                CacheControlRule(paths=PathRules(prefixes=("/api/",)), value="no-store"),
            ),
        )

        assert policy.cache_control("/api/events") == "no-cache, no-store"
        assert policy.cache_control("/api/songs") == "no-store"
        assert policy.cache_control("/about") is None

    @pytest.mark.parametrize(
        ("policy", "expected"),
        [
            pytest.param(
                SecurityHeadersPolicy(content_security_policy="default-src 'none'"),
                "camera=(), microphone=(), geolocation=(), display-capture=()",
                id="without-the-field",
            ),
            pytest.param(
                SecurityHeadersPolicy(
                    content_security_policy="default-src 'none'",
                    permissions_policy="camera=(), microphone=(self), geolocation=()",
                ),
                "camera=(), microphone=(self), geolocation=()",
                id="with-microphone-for-this-origin",
            ),
            pytest.param(
                SecurityHeadersPolicy("default-src 'none'", ()),
                "camera=(), microphone=(), geolocation=(), display-capture=()",
                id="two-positional-arguments",
            ),
        ],
    )
    def test_every_response_answers_the_policy_permissions(
        self,
        policy: SecurityHeadersPolicy,
        expected: str,
    ) -> None:
        """STACK-07: the default header turns off display-capture with the other features."""
        app = FastAPI()
        app.get("/")(lambda: {})
        install_the_gated_stack(
            app,
            config=a_web_auth_config(),
            sessions=SessionRecordsInMemory().in_transaction,
            security_headers=policy,
        )

        response = TestClient(app).get("/")

        assert response.headers["Permissions-Policy"] == expected

    @pytest.mark.parametrize("field", RAW_HEADER_VALUE_FIELDS)
    @pytest.mark.parametrize(
        "refused",
        [
            "camera=()\rX-Injected: 1",
            "camera=()\nX-Injected: 1",
            "camera=()\r\nX-Injected: 1",
            "camera=()\x00",
            "camera=()\x7f",
            "camera=()ä",
            " camera=()",
            "\tcamera=()",
            "camera=() ",
            "camera=()\t",
            "",
            " ",
        ],
    )
    def test_refuses_an_empty_edged_control_or_non_ascii_raw_header_value(
        self,
        field: str,
        refused: str,
    ) -> None:
        """COMPOSE-30"""
        assert_refused_naming(
            field.rpartition(".")[2],
            lambda: a_policy_with_raw_header_value(field, refused),
            value=refused.strip() or None,
        )

    @pytest.mark.parametrize("field", RAW_HEADER_VALUE_FIELDS)
    @pytest.mark.parametrize("value", ["camera=()\tmicrophone=()", "no-store, no-cache", "a"])
    def test_accepts_an_inner_space_or_tab_in_a_raw_header_value(
        self,
        field: str,
        value: str,
    ) -> None:
        policy = a_policy_with_raw_header_value(field, value)

        assert raw_header_value(policy, field) == value


def a_policy_with_raw_header_value(field: str, value: str) -> SecurityHeadersPolicy:
    if field == "CacheControlRule.value":
        rule = CacheControlRule(paths=PathRules(prefixes=("/",)), value=value)
        return SecurityHeadersPolicy("default-src 'none'", cache_control_rules=(rule,))
    if field == "ContentSecurityPolicyRule.value":
        csp_rule = ContentSecurityPolicyRule(paths=PathRules(prefixes=("/",)), value=value)
        return SecurityHeadersPolicy(
            "default-src 'none'",
            content_security_policy_rules=(csp_rule,),
        )
    policy = SecurityHeadersPolicy("default-src 'none'", permissions_policy="camera=()")
    return replace(policy, **{field: value})


def raw_header_value(policy: SecurityHeadersPolicy, field: str) -> str | None:
    if field == "CacheControlRule.value":
        return policy.cache_control("/")
    if field == "ContentSecurityPolicyRule.value":
        return policy.content_security_policy_for("/")
    return getattr(policy, field)
