"""The page shell's sign-in pages: what loading them refuses, how they answer, and the public rule.

Each case writes a build with ``a_page_build`` and drives a host that serves it, through the
real callback and the installed session gate where the contract names them.
"""

from __future__ import annotations

import hashlib
import re
from typing import TYPE_CHECKING

import pytest

from tests.support.oidc_login_host import CALLBACK_PATH, START_PATH, is_cleared, set_cookies
from tests.support.page_build_arrangement import (
    ABSOLUTE_FONT,
    ANNOUNCER_STYLE_HASH,
    ANOTHER_CHUNK,
    BOOT_SCRIPT_HASH,
    ICON,
    LANGUAGES,
    LOGIN_FAILED_PATH,
    NO_ACCESS_ADDRESS,
    NOT_A_MEMBER_PATH,
    PUBLIC_APP_PATHS,
    QUERIED_FONT,
    RELATIVE_FONT,
    SIGN_IN_PAGE_STEMS,
    SIGNED_OUT_ADDRESS,
    STYLESHEET,
    VERSION_FILE,
    a_client_of_the_shell,
    a_page_build,
    a_page_shell,
    a_shell_host,
    a_sign_in_page,
    removing,
    the_sign_in_addresses,
    write_in,
)
from tests.support.web_auth_host_arrangement import a_host_world, a_signed_in_world
from webauth.page_shell import PageBuildError, SignInPageAddresses
from webauth.policies import CacheControlRule, PathRules, SecurityHeadersPolicy

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

STYLESHEET_FILE = "_app/immutable/assets/login.css"
SIGN_IN_PAGE_FILES = [
    f"{tag}/{stem}.html" for tag in LANGUAGES.offered for stem in SIGN_IN_PAGE_STEMS
]


def _page_with(head: str, *, file: str = "de/login.html") -> Callable[[Path], None]:
    tag, _, name = file.partition("/")
    return lambda build: write_in(
        build, file, a_sign_in_page(tag, name.removesuffix(".html"), head=head)
    )


def _stylesheet_with(css: str) -> Callable[[Path], None]:
    return lambda build: write_in(build, STYLESHEET_FILE, css)


SIGN_IN_REFUSALS = [
    pytest.param(removing("de/login.html"), "de/login.html: cannot be read", id="no-page"),
    pytest.param(
        removing("en/no-access.html"),
        "en/no-access.html: cannot be read",
        id="no-page-in-a-language",
    ),
    pytest.param(
        lambda build: write_in(build, "de/login-failed.html", b"\xff"),
        "de/login-failed.html: is not UTF-8",
        id="not-utf-8",
    ),
    pytest.param(
        lambda build: write_in(build, "en/login.html", "<html>"),
        "en/login.html: needs one <html>",
        id="no-lang",
    ),
    pytest.param(_page_with("<script></script>"), "de/login.html: holds a <script>", id="script"),
    pytest.param(
        _page_with('<script src="/_app/start.js"></script>'),
        "holds a <script>",
        id="script-src",
    ),
    pytest.param(_page_with("<style></style>"), "holds a <style> element", id="style-element"),
    pytest.param(_page_with('<p style="color: red"></p>'), "style attribute", id="style-attribute"),
    pytest.param(
        _page_with(f'<img srcset="{ICON} 1x, {ICON} 2x">'),
        "names a _app/ file in a srcset",
        id="srcset",
    ),
    pytest.param(
        _page_with(f'<link rel="preload" imagesrcset="{ICON} 1x">'),
        "names a _app/ file in a srcset",
        id="imagesrcset",
    ),
    pytest.param(
        _page_with('<link rel="stylesheet" href="_app/immutable/assets/login.css">'),
        "no absolute path",
        id="relative-without-dot",
    ),
    pytest.param(
        _page_with('<link rel="stylesheet" href="../_app/immutable/assets/login.css">'),
        "no absolute path",
        id="relative-parent",
    ),
    pytest.param(
        _page_with('<img src="https://cdn.example/_app/immutable/assets/icon.png">'),
        "no absolute path",
        id="another-origin",
    ),
    pytest.param(
        _page_with('<link rel="stylesheet" href="/_app/immutable/assets/gone.css?v=1">'),
        "/_app/immutable/assets/gone.css",
        id="missing-file-named-with-a-query",
    ),
    pytest.param(
        _page_with('<img src="/_app/immutable/../version.json">'),
        "not a file of the build's _app/",
        id="dot-segment",
    ),
    pytest.param(
        _page_with('<img src="/_app/immutable/%2e%2e/version.json">'),
        "not a file of the build's _app/",
        id="encoded-dot-segment",
    ),
    pytest.param(
        _page_with('<img src="/_app/immutable/assets/icon.png%00">'),
        "not a file of the build's _app/",
        id="control-character",
    ),
    pytest.param(
        _stylesheet_with('@import "other.css";'),
        "login.css: imports '/_app/immutable/assets/other.css'",
        id="stylesheet-imports-a-file-below-app-by-a-relative-path",
    ),
    pytest.param(
        _stylesheet_with("@import url( '/_app/version.json?v=1' );"),
        "login.css: imports '/_app/version.json'",
        id="stylesheet-imports-a-file-below-app-by-url",
    ),
    pytest.param(
        _stylesheet_with("a { background: url(gone.woff2) }"),
        "/_app/immutable/assets/gone.woff2",
        id="stylesheet-names-a-missing-file",
    ),
    pytest.param(
        removing(STYLESHEET_FILE), "/_app/immutable/assets/login.css", id="stylesheet-missing"
    ),
    pytest.param(
        lambda build: write_in(build, STYLESHEET_FILE, b"\xff"),
        "login.css: is not UTF-8",
        id="stylesheet-not-utf-8",
    ),
]


@pytest.mark.parametrize(("break_the_build", "message"), SIGN_IN_REFUSALS)
def test_shell_01_load_sign_in_pages_refuses_a_page_it_cannot_serve_or_read_the_paths_of(
    tmp_path: Path, break_the_build: Callable[[Path], None], message: str
) -> None:
    """SHELL-01, SHELL-15, SHELL-16, SHELL-18, SHELL-19, SHELL-20"""
    build = a_page_build(tmp_path)
    shell = a_page_shell(build)
    break_the_build(build)

    with pytest.raises(PageBuildError, match=re.escape(message)):
        shell.load_sign_in_pages(the_sign_in_addresses())


def test_shell_01_a_build_with_no_sign_in_pages_still_loads_for_a_host_that_calls_nothing_more(
    tmp_path: Path,
) -> None:
    """SHELL-01"""
    build = a_page_build(tmp_path)
    for file in SIGN_IN_PAGE_FILES:
        (build / file).unlink()

    assert a_page_shell(build).script_hashes == (BOOT_SCRIPT_HASH,)


def test_shell_02_sign_in_pages_rewritten_after_load_change_no_answer(tmp_path: Path) -> None:
    """SHELL-02"""
    build = a_page_build(tmp_path)
    shell = a_page_shell(build)
    client = a_client_of_the_shell(shell, shell.load_sign_in_pages(the_sign_in_addresses()))
    before = client.get(SIGNED_OUT_ADDRESS).text

    write_in(build, "en/login.html", a_sign_in_page("en", "login", body="rewritten"))

    assert client.get(SIGNED_OUT_ADDRESS).text == before


KIND_PATHS = [
    pytest.param("/", id="shell"),
    pytest.param(SIGNED_OUT_ADDRESS, id="signed-out"),
    pytest.param(NO_ACCESS_ADDRESS, id="no-access"),
    pytest.param(LOGIN_FAILED_PATH, id="login-failed"),
]


@pytest.mark.parametrize("tag", LANGUAGES.offered)
@pytest.mark.parametrize("path", KIND_PATHS)
def test_shell_04_every_page_answer_carries_its_headers(
    tmp_path: Path, path: str, tag: str
) -> None:
    """SHELL-04"""
    shell = a_page_shell(a_page_build(tmp_path))
    client = a_client_of_the_shell(shell, shell.load_sign_in_pages(the_sign_in_addresses()))

    response = client.get(path, headers={"accept-language": tag})

    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert response.headers["content-language"] == tag
    assert response.headers["etag"] == f'"{hashlib.sha256(response.content).hexdigest()}"'
    assert response.headers["vary"] == "Accept-Language, Cookie"
    assert response.headers["cache-control"] == "no-cache"


@pytest.mark.parametrize("path", ["/", SIGNED_OUT_ADDRESS])
def test_shell_04_a_host_cache_rule_replaces_the_pages_cache_control(
    tmp_path: Path, path: str
) -> None:
    """SHELL-04"""
    world = a_signed_in_world()
    rule = CacheControlRule(PathRules(exact=frozenset({path})), "no-store")
    host = a_shell_host(
        world,
        a_page_build(tmp_path),
        headers_policy=lambda content_policy: SecurityHeadersPolicy(
            content_security_policy=content_policy, cache_control_rules=(rule,)
        ),
    ).host

    response = host.client.get(path, headers=world.signed_cookie())

    assert (response.status_code, response.headers["cache-control"]) == (200, "no-store")


@pytest.mark.parametrize("tag", LANGUAGES.offered)
@pytest.mark.parametrize(
    ("path", "stem"), [(SIGNED_OUT_ADDRESS, "login"), (NO_ACCESS_ADDRESS, "no-access")]
)
def test_shell_10_the_signed_out_and_no_access_pages_answer_200_in_the_deciders_language(
    tmp_path: Path, path: str, stem: str, tag: str
) -> None:
    """SHELL-10"""
    shell = a_page_shell(a_page_build(tmp_path))
    client = a_client_of_the_shell(shell, shell.load_sign_in_pages(the_sign_in_addresses()))

    response = client.get(path, headers={"accept-language": tag})

    assert response.status_code == 200
    assert f'<html lang="{tag}">' in response.text
    assert f"<p>{stem} in {tag}</p>" in response.text


@pytest.mark.parametrize("tag", LANGUAGES.offered)
def test_shell_11_a_refusal_of_a_non_member_is_a_see_other_to_the_no_access_address(
    tmp_path: Path, tag: str
) -> None:
    """SHELL-11"""
    world = a_host_world(groups_claim=("/apps/elsewhere",))
    host = a_shell_host(world, a_page_build(tmp_path)).host

    callback = host.sign_in({"accept-language": tag})

    assert (callback.status_code, callback.headers["location"], callback.content) == (
        303,
        NO_ACCESS_ADDRESS,
        b"",
    )
    assert any(is_cleared(callback, name) for name in set_cookies(callback) if "pending" in name)


@pytest.mark.parametrize("tag", LANGUAGES.offered)
def test_shell_11_any_other_refusal_answers_the_login_failed_page_under_no_store(
    tmp_path: Path, tag: str
) -> None:
    """SHELL-11"""
    world = a_host_world()
    host = a_shell_host(world, a_page_build(tmp_path)).host
    started = host.client.get(START_PATH)
    query = world.issuer.authorize(started.headers["location"])

    callback = host.client.get(
        f"{CALLBACK_PATH}?{query.replace('state=', 'state=x')}", headers={"accept-language": tag}
    )

    assert callback.status_code == 403
    assert f"<p>login-failed in {tag}</p>" in callback.text
    assert callback.headers["content-language"] == tag
    assert "no-store" in callback.headers["cache-control"]


def test_shell_11_refused_sends_a_non_member_to_no_access_and_every_other_cause_to_the_page(
    tmp_path: Path,
) -> None:
    """SHELL-11"""
    shell = a_page_shell(a_page_build(tmp_path))
    client = a_client_of_the_shell(shell, shell.load_sign_in_pages(the_sign_in_addresses()))

    not_a_member = client.get(NOT_A_MEMBER_PATH)
    failed = client.get(LOGIN_FAILED_PATH)

    assert (not_a_member.status_code, not_a_member.headers["location"]) == (303, NO_ACCESS_ADDRESS)
    assert failed.status_code == 403


SIGNED_OUT_ANSWERS = [
    pytest.param("GET", SIGNED_OUT_ADDRESS, 200, id="the-signed-out-page"),
    pytest.param("HEAD", SIGNED_OUT_ADDRESS, 200, id="the-signed-out-page-by-head"),
    pytest.param("GET", NO_ACCESS_ADDRESS, 200, id="the-no-access-page"),
    pytest.param("GET", STYLESHEET, 200, id="the-linked-stylesheet"),
    pytest.param("GET", ICON, 200, id="the-linked-icon"),
    pytest.param("GET", ABSOLUTE_FONT, 200, id="an-absolute-font"),
    pytest.param("GET", RELATIVE_FONT, 200, id="a-relative-font"),
    pytest.param("GET", f"{QUERIED_FONT}?v=3", 200, id="a-font-named-with-a-query"),
    pytest.param("GET", ANOTHER_CHUNK, 401, id="another-immutable-chunk"),
    pytest.param("GET", VERSION_FILE, 401, id="the-version-file"),
    pytest.param("GET", "/", 401, id="the-shell"),
    pytest.param("POST", SIGNED_OUT_ADDRESS, 403, id="a-post-to-the-signed-out-page"),
]


@pytest.mark.parametrize(("method", "path", "status"), SIGNED_OUT_ANSWERS)
def test_shell_12_a_signed_out_browser_reaches_exactly_what_the_sign_in_pages_name(
    tmp_path: Path, method: str, path: str, status: int
) -> None:
    """SHELL-12, SHELL-24, SHELL-25"""
    host = a_shell_host(a_host_world(), a_page_build(tmp_path)).host

    assert host.client.request(method, path).status_code == status


def test_shell_12_the_public_rule_names_get_and_head_on_the_pages_and_their_assets_only(
    tmp_path: Path,
) -> None:
    """SHELL-12"""
    shell = a_page_shell(a_page_build(tmp_path))
    rule = shell.load_sign_in_pages(the_sign_in_addresses()).public_rule

    opened = {
        path
        for path in (*PUBLIC_APP_PATHS, SIGNED_OUT_ADDRESS, NO_ACCESS_ADDRESS, ANOTHER_CHUNK, "/")
        if rule.applies_to(path, "GET")
    }

    assert opened == {*PUBLIC_APP_PATHS, SIGNED_OUT_ADDRESS, NO_ACCESS_ADDRESS}
    assert [rule.applies_to(SIGNED_OUT_ADDRESS, method) for method in ("HEAD", "POST", "PUT")] == [
        True,
        False,
        False,
    ]


def test_shell_12_a_url_that_leaves_app_names_nothing_of_the_build(tmp_path: Path) -> None:
    """SHELL-12, SHELL-25"""
    build = a_page_build(tmp_path)
    write_in(build, STYLESHEET_FILE, "a { background: url(../../../outside.png) }")

    rule = a_page_shell(build).load_sign_in_pages(the_sign_in_addresses()).public_rule

    assert not rule.applies_to("/outside.png", "GET")
    assert not rule.applies_to("/_app/immutable/assets/relative.woff2", "GET")


def test_composition_the_content_policy_carries_the_scripts_and_the_style_the_shell_names(
    tmp_path: Path,
) -> None:
    """The host duty of SHELL-07 and SHELL-08: the policy a host composes admits both."""
    host = a_shell_host(a_host_world(), a_page_build(tmp_path)).host

    policy = host.client.get(SIGNED_OUT_ADDRESS).headers["content-security-policy"]
    directives = dict(directive.split(" ", 1) for directive in policy.split("; "))

    assert f"'{BOOT_SCRIPT_HASH}'" in directives["script-src"]
    assert {"'unsafe-hashes'", ANNOUNCER_STYLE_HASH} <= set(directives["style-src"].split())


@pytest.mark.parametrize(
    "address",
    [
        pytest.param("/login", id="a-path"),
        pytest.param("/a/b", id="a-deep-path"),
        pytest.param("/a.b", id="a-dot-in-a-segment"),
    ],
)
def test_shell_13_an_address_the_sign_in_paths_rule_accepts_is_accepted(address: str) -> None:
    """SHELL-13, SHELL-26"""
    addresses = SignInPageAddresses(signed_out=address, no_access="/no-access")

    assert addresses.signed_out == address


@pytest.mark.parametrize(
    ("address", "problem"),
    [
        pytest.param("x", "must be an absolute path", id="relative"),
        pytest.param("", "must be an absolute path", id="empty"),
        pytest.param("//x", "must not read as another host", id="two-slashes"),
        pytest.param("/\\x", "must not read as another host", id="slash-backslash"),
        pytest.param("/\t/x", "must not read as another host", id="slash-tab-slash"),
        pytest.param("/x?y", "must not hold a query or a fragment", id="query"),
        pytest.param("/x#y", "must not hold a query or a fragment", id="fragment"),
        pytest.param("/a/../x", "must not hold a dot segment", id="dot-segment"),
    ],
)
@pytest.mark.parametrize("field", ["signed_out", "no_access"])
def test_shell_13_an_address_that_is_no_route_path_names_the_field_and_the_address(
    field: str, address: str, problem: str
) -> None:
    """SHELL-13, SHELL-26"""
    addresses = {"signed_out": "/login", "no_access": "/no-access", field: address}

    with pytest.raises(
        ValueError, match=re.escape(f"SignInPageAddresses.{field} {problem}")
    ) as raised:
        SignInPageAddresses(**addresses)

    assert repr(address) in str(raised.value)


def test_shell_13_two_equal_addresses_name_both_fields() -> None:
    """SHELL-13"""
    with pytest.raises(ValueError, match="signed_out and no_access must differ"):
        SignInPageAddresses(signed_out="/x", no_access="/x")
