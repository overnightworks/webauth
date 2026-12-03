"""The default Content-Security-Policy: what it admits and what it refuses."""

from __future__ import annotations

import pytest

from tests.support.setting_refusal import assert_refused_naming
from webauth.policies import CspDirective, default_content_security_policy

THE_DEFAULT_POLICY = (
    "default-src 'none'; "
    "base-uri 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "connect-src 'self'; "
    "img-src 'self' data: blob:; "
    "media-src 'self' blob:; "
    "font-src 'self'; "
    "manifest-src 'self'; "
    "worker-src 'self'; "
    "frame-src 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)
A_DIGEST = "abc123+/-_"
ALL_DIRECTIVES = list(CspDirective)


def directive_sources(policy: str, directive: CspDirective) -> str:
    (declaration,) = [d for d in policy.split("; ") if d.startswith(f"{directive} ")]
    return declaration.removeprefix(f"{directive} ")


def styled(sources: object) -> dict[str, object]:
    return {"added_sources": {CspDirective.STYLE_SRC: sources}}


class TestDefaultContentSecurityPolicy:
    @pytest.mark.parametrize(
        "sources",
        [
            pytest.param(["'nonce-AbC'", "'nonce-abc'"], id="nonces"),
            pytest.param(["https://cdn.example/A", "https://cdn.example/a"], id="host-paths"),
        ],
    )
    def test_sources_whose_case_carries_meaning_stay_apart(self, sources: list[str]) -> None:
        policy = default_content_security_policy(added_sources={CspDirective.SCRIPT_SRC: sources})

        assert set(sources) <= set(directive_sources(policy, CspDirective.SCRIPT_SRC).split(" "))

    @pytest.mark.parametrize(
        "arguments",
        [
            pytest.param({}, id="no-arguments"),
            pytest.param({"script_hashes": []}, id="empty-hashes"),
            pytest.param({"added_sources": None}, id="no-additions"),
        ],
    )
    def test_admits_this_origin_and_nothing_else(self, arguments: dict[str, object]) -> None:
        assert default_content_security_policy(**arguments) == THE_DEFAULT_POLICY  # type: ignore[arg-type]

    def test_holds_no_host_fact(self) -> None:
        assert "google" not in default_content_security_policy()
        assert "unsafe-inline" not in default_content_security_policy()

    @pytest.mark.parametrize(
        "script_hash",
        [
            pytest.param(f"sha256-{A_DIGEST}", id="base64"),
            pytest.param("sha256-ab_c-d", id="base64url"),
            pytest.param("sha512-abc=", id="one-padding"),
            pytest.param("sha384-abc==", id="two-paddings"),
            pytest.param("SHA384-abc==", id="mixed-case-prefix"),
        ],
    )
    def test_admits_a_named_inline_script_by_hash_as_spelled(self, script_hash: str) -> None:
        policy = default_content_security_policy(["sha256-one", script_hash])

        assert directive_sources(policy, CspDirective.SCRIPT_SRC) == (
            f"'self' 'sha256-one' '{script_hash}'"
        )

    @pytest.mark.parametrize(
        "script_hash",
        [
            pytest.param("sha256-a;b", id="semicolon"),
            pytest.param("sha256-a b", id="space"),
            pytest.param("sha256-a\tb", id="tab"),
            pytest.param("'sha256-abc'", id="quoted"),
            pytest.param("sha256-a'b", id="quote"),
            pytest.param("sha256-a\r\nb", id="crlf"),
            pytest.param("md5-abc", id="other-algorithm"),
            pytest.param("sha256-", id="empty-payload"),
            pytest.param("sha256-abc===", id="three-paddings"),
            pytest.param("sha256-ab!c", id="character-outside-the-alphabet"),
            pytest.param("sha256-äbc", id="non-ascii"),
            pytest.param("ſha256-abc", id="long-s-folds-to-s"),
            pytest.param("sha256-\u212a", id="kelvin-sign-in-payload"),
            pytest.param("", id="empty"),
        ],
    )
    def test_refuses_a_script_hash_outside_the_grammar_naming_its_entry(
        self, script_hash: str
    ) -> None:
        """COMPOSE-30, COMPOSE-31"""
        error = assert_refused_naming(
            "script_hashes",
            lambda: default_content_security_policy(["sha256-abc", script_hash]),
        )

        assert "entry 2" in error.rule

    def test_a_refused_script_hash_is_not_shown(self) -> None:
        """COMPOSE-30"""
        assert_refused_naming(
            "script_hashes",
            lambda: default_content_security_policy(["sha256-zz!probe"]),
            value="zz!probe",
        )

    def test_refuses_a_script_hash_that_would_add_a_directive(self) -> None:
        """COMPOSE-30"""
        assert_refused_naming(
            "script_hashes", lambda: default_content_security_policy(["x'; style-src *; '"])
        )

    @pytest.mark.parametrize(
        "source",
        [
            *(
                pytest.param(f"'{keyword}'", id=keyword)
                for keyword in (
                    "self",
                    "unsafe-inline",
                    "unsafe-eval",
                    "strict-dynamic",
                    "unsafe-hashes",
                    "report-sample",
                    "unsafe-allow-redirects",
                    "wasm-unsafe-eval",
                )
            ),
            pytest.param(f"'nonce-{A_DIGEST}'", id="nonce"),
            pytest.param("'NONCE-ab_c-d=='", id="mixed-case-nonce"),
            pytest.param("'SELF'", id="upper-case-keyword"),
            pytest.param("'trusted-types-eval'", id="keyword-outside-the-old-subset"),
            pytest.param("'none'", id="none"),
            pytest.param("'sha256-abc'", id="sha256"),
            pytest.param("'sha384-abc='", id="sha384-padded"),
            pytest.param("'sha512-abc=='", id="sha512-padded"),
            pytest.param("data:", id="data-scheme"),
            pytest.param("https:", id="https-scheme"),
            pytest.param("https://cdn.example.test", id="origin"),
            pytest.param("*.example.test", id="wildcard-subdomain"),
            pytest.param("*", id="wildcard-host"),
            pytest.param("example.test:8443/path", id="port-and-path"),
            pytest.param("https://example.test:*", id="wildcard-port"),
            pytest.param("example.test/a%20b", id="percent-escape"),
            pytest.param("example.test/", id="root-path"),
            pytest.param("example.test/a//b", id="empty-later-path-segment"),
            pytest.param("https://example.test.", id="trailing-dot-origin"),
            pytest.param("*.example.test.", id="trailing-dot-wildcard"),
            pytest.param("example.test.:8443/p", id="trailing-dot-port-and-path"),
        ],
    )
    def test_appends_a_valid_added_source_verbatim(self, source: str) -> None:
        policy = default_content_security_policy(
            added_sources={CspDirective.CONNECT_SRC: [source]},
        )

        assert directive_sources(policy, CspDirective.CONNECT_SRC).split(" ") == list(
            dict.fromkeys(["'self'", source]),
        )

    @pytest.mark.parametrize(
        "source",
        [
            pytest.param("", id="empty"),
            pytest.param("a b", id="space"),
            pytest.param("https://a.example *", id="two-sources"),
            pytest.param("a;b", id="semicolon"),
            pytest.param("a,b", id="comma"),
            pytest.param("x\r\n", id="crlf"),
            pytest.param("a\tb", id="tab"),
            pytest.param("a\x00b", id="nul"),
            pytest.param("a\x7fb", id="del"),
            pytest.param("https://例え.jp", id="non-ascii-host"),
            pytest.param("x; script-src *", id="injected-directive"),
        ],
    )
    @pytest.mark.parametrize("directive", ALL_DIRECTIVES)
    def test_refuses_an_added_source_that_is_not_one_ascii_token_naming_the_directive(
        self,
        directive: CspDirective,
        source: str,
    ) -> None:
        """COMPOSE-30, COMPOSE-31"""
        error = assert_refused_naming(
            "added_sources",
            lambda: default_content_security_policy(added_sources={directive: [source]}),
            value=source or None,
        )

        assert str(directive) in error.rule

    def test_adds_a_style_source_and_leaves_every_other_directive_alone(self) -> None:
        policy = default_content_security_policy(
            added_sources={CspDirective.STYLE_SRC: ["'unsafe-inline'"]},
        )

        assert policy == THE_DEFAULT_POLICY.replace(
            "style-src 'self'",
            "style-src 'self' 'unsafe-inline'",
        )

    def test_keeps_the_default_directive_order_whatever_the_mapping_order(self) -> None:
        policy = default_content_security_policy(
            added_sources={
                CspDirective.FONT_SRC: ["fonts.example.test"],
                CspDirective.STYLE_SRC: ["styles.example.test"],
            },
        )

        assert policy == (
            THE_DEFAULT_POLICY.replace(
                "style-src 'self'", "style-src 'self' styles.example.test"
            ).replace("font-src 'self'", "font-src 'self' fonts.example.test")
        )

    def test_a_framing_parent_replaces_none_in_frame_ancestors(self) -> None:
        policy = default_content_security_policy(
            added_sources={
                CspDirective.FRAME_ANCESTORS: ["'self'", "https://parent.example.test"],
            },
        )

        assert directive_sources(policy, CspDirective.FRAME_ANCESTORS) == (
            "'self' https://parent.example.test"
        )

    @pytest.mark.parametrize(
        ("added", "expected"),
        [
            pytest.param(
                ["https://skat.example.test"],
                "https://skat.example.test",
                id="one-origin",
            ),
            pytest.param(
                ["'self'", "https://a.example.test", "'self'"],
                "'self' https://a.example.test",
                id="order-kept-duplicates-once",
            ),
        ],
    )
    def test_a_framed_origin_replaces_none_in_frame_src(
        self,
        added: list[str],
        expected: str,
    ) -> None:
        policy = default_content_security_policy(
            added_sources={CspDirective.FRAME_SRC: added},
        )

        assert policy == THE_DEFAULT_POLICY.replace("frame-src 'none'", f"frame-src {expected}")

    def test_frame_src_and_frame_ancestors_each_replace_only_their_own_none(self) -> None:
        policy = default_content_security_policy(
            added_sources={
                CspDirective.FRAME_ANCESTORS: ["https://parent.example.test"],
                CspDirective.FRAME_SRC: ["https://child.example.test"],
            },
        )

        assert policy == THE_DEFAULT_POLICY.replace(
            "frame-src 'none'",
            "frame-src https://child.example.test",
        ).replace("frame-ancestors 'none'", "frame-ancestors https://parent.example.test")

    @pytest.mark.parametrize(
        ("added", "expected"),
        [
            (["https://id.example.test"], "'self' https://id.example.test"),
            (["https:"], "'self' https:"),
            (["'self'"], "'self'"),
        ],
    )
    def test_an_added_form_target_extends_self_in_form_action(
        self,
        added: list[str],
        expected: str,
    ) -> None:
        policy = default_content_security_policy(
            added_sources={CspDirective.FORM_ACTION: added},
        )

        assert policy == THE_DEFAULT_POLICY.replace("form-action 'self'", f"form-action {expected}")

    @pytest.mark.parametrize("directive", ALL_DIRECTIVES)
    def test_an_empty_addition_changes_nothing(self, directive: CspDirective) -> None:
        assert default_content_security_policy(added_sources={directive: []}) == THE_DEFAULT_POLICY

    @pytest.mark.parametrize(
        ("hashes", "added", "expected"),
        [
            pytest.param([], ["a.test", "a.test"], "'self' a.test", id="duplicate-addition"),
            pytest.param([], ["'self'", "a.test"], "'self' a.test", id="duplicate-of-default"),
            pytest.param(
                ["sha256-abc"],
                ["'sha256-abc'", "a.test"],
                "'self' 'sha256-abc' a.test",
                id="hash-given-twice",
            ),
        ],
    )
    def test_lists_a_source_once_at_its_first_position(
        self,
        hashes: list[str],
        added: list[str],
        expected: str,
    ) -> None:
        policy = default_content_security_policy(
            hashes,
            added_sources={CspDirective.SCRIPT_SRC: added},
        )

        assert directive_sources(policy, CspDirective.SCRIPT_SRC) == expected

    def test_refuses_a_plain_string_for_a_directive(self) -> None:
        with pytest.raises(TypeError, match="CspDirective") as refusal:
            default_content_security_policy(
                added_sources={"style-src": ["'unsafe-inline'"]},  # type: ignore[dict-item]
            )

        assert "style-src" not in str(refusal.value)

    @pytest.mark.parametrize(
        "kwargs, owner",
        [
            pytest.param(styled(b"x"), "style-src", id="bytes"),
            pytest.param(styled(b""), "style-src", id="empty-bytes"),
            pytest.param(styled(5), "style-src", id="not-a-sequence"),
            pytest.param(
                {"added_sources": {CspDirective.STYLE_SRC: bytearray()}},
                "style-src",
                id="empty-bytearray",
            ),
            pytest.param(
                {"added_sources": {CspDirective.STYLE_SRC: memoryview(b"")}},
                "style-src",
                id="empty-memoryview",
            ),
            pytest.param({"script_hashes": b""}, "script-src", id="hashes-empty-bytes"),
            pytest.param(
                {"added_sources": [(CspDirective.STYLE_SRC, [])]},
                "Mapping",
                id="not-a-mapping",
            ),
            pytest.param(styled([None]), "style-src", id="none-element"),
            pytest.param(styled([b"x"]), "style-src", id="bytes-element"),
            pytest.param({"script_hashes": [b"sha256-abc"]}, "script-src", id="bytes-hash"),
        ],
    )
    def test_refuses_a_wrong_type_with_a_type_error(
        self,
        kwargs: dict[str, object],
        owner: str,
    ) -> None:
        with pytest.raises(TypeError, match=owner):
            default_content_security_policy(**kwargs)  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "kwargs, owner",
        [
            pytest.param(styled("'unsafe-inline'"), "style-src", id="str"),
            pytest.param(styled(""), "style-src", id="empty-str"),
            pytest.param(
                {"added_sources": {CspDirective.FRAME_SRC: "https://a.example.test"}},
                "frame-src",
                id="frame-src-str",
            ),
            pytest.param({"script_hashes": "sha256-abc"}, "script-src", id="hashes-str"),
        ],
    )
    def test_refuses_one_string_naming_the_parameter(
        self,
        kwargs: dict[str, object],
        owner: str,
    ) -> None:
        """COMPOSE-30, COMPOSE-31"""
        error = assert_refused_naming(
            next(iter(kwargs)),
            lambda: default_content_security_policy(**kwargs),  # type: ignore[arg-type]
        )

        assert (owner in error.rule) is (next(iter(kwargs)) == "added_sources")

    def test_leaves_the_callers_mapping_and_lists_unchanged(self) -> None:
        hashes = ["sha256-abc"]
        styles = ["'unsafe-inline'", "'unsafe-inline'"]
        added = {CspDirective.STYLE_SRC: styles}

        default_content_security_policy(hashes, added_sources=added)

        assert (hashes, added) == (["sha256-abc"], {CspDirective.STYLE_SRC: styles})
        assert styles == ["'unsafe-inline'", "'unsafe-inline'"]
