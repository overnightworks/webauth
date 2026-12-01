"""The page shell's framed sign-in page: what loading it refuses, how it answers, the hashes of
its scripts and the public rule that lets a signed-out frame run SvelteKit's client.

Each case writes a build with ``a_page_build`` and ``add_a_framed_sign_in_page`` and drives a host
that serves it, through the installed session gate where the contract names it.
"""

from __future__ import annotations

import hashlib
import re
from typing import TYPE_CHECKING

import pytest

from tests.support.page_build_arrangement import (
    ANOTHER_CHUNK,
    BOOT_SCRIPT,
    BOOT_SCRIPT_HASH,
    FRAMED_ADDRESS,
    FRAMED_STEM,
    ICON,
    LANGUAGES,
    LAZY_CHUNK,
    PRELOADED_CHUNK,
    SECOND_SCRIPT,
    SECOND_SCRIPT_HASH,
    SIGNED_OUT_ADDRESS,
    VERSION_FILE,
    a_client_of_the_shell,
    a_framed_sign_in_page,
    a_page_build,
    a_page_shell,
    a_shell_host,
    a_sign_in_page,
    add_a_framed_sign_in_page,
    removing,
    the_sign_in_addresses,
    write_in,
)
from tests.support.web_auth_host_arrangement import a_host_world
from tests.support.webauth_arrangement import SAME_ORIGIN_REQUEST
from webauth.page_shell import FramedSignInPage, PageBuildError, PageShell

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

DE_FRAMED_FILE = f"de/{FRAMED_STEM}.html"
EN_FRAMED_FILE = f"en/{FRAMED_STEM}.html"


def _framed_page_with(head: str, *, tag: str = "de") -> Callable[[Path], None]:
    return lambda build: write_in(
        build, f"{tag}/{FRAMED_STEM}.html", a_framed_sign_in_page(tag, head=head)
    )


def _a_framed_build(root: Path) -> Path:
    build = a_page_build(root)
    add_a_framed_sign_in_page(build)
    return build


def _a_framed_page(build: Path) -> tuple[PageShell, FramedSignInPage]:
    shell = a_page_shell(build)
    return shell, shell.load_framed_sign_in_page(FRAMED_ADDRESS)


FRAMED_REFUSALS = [
    pytest.param(
        removing(EN_FRAMED_FILE), f"{EN_FRAMED_FILE}: cannot be read", id="missing-for-one-tag"
    ),
    pytest.param(
        lambda build: write_in(build, DE_FRAMED_FILE, b"\xff"),
        f"{DE_FRAMED_FILE}: is not UTF-8",
        id="not-utf-8",
    ),
    pytest.param(
        lambda build: write_in(build, DE_FRAMED_FILE, "<html>"),
        f"{DE_FRAMED_FILE}: needs one <html>",
        id="no-lang",
    ),
    pytest.param(
        _framed_page_with('<p style="color: red"></p>'), "style attribute", id="style-attribute"
    ),
    pytest.param(_framed_page_with("<style></style>"), "holds a <style>", id="style-element"),
    pytest.param(
        _framed_page_with(f'<img srcset="{ICON} 1x, {ICON} 2x">'),
        "names a _app/ file in a srcset",
        id="srcset",
    ),
    pytest.param(
        _framed_page_with('<link rel="stylesheet" href="_app/immutable/assets/login.css">'),
        "no absolute path",
        id="relative-app-reference",
    ),
    pytest.param(
        _framed_page_with('<link rel="modulepreload" href="/_app/immutable/chunks/gone.js">'),
        "/_app/immutable/chunks/gone.js",
        id="named-file-missing",
    ),
]


@pytest.mark.parametrize(("break_the_build", "message"), FRAMED_REFUSALS)
def test_shell_01_load_framed_sign_in_page_refuses_a_page_it_cannot_serve(
    tmp_path: Path, break_the_build: Callable[[Path], None], message: str
) -> None:
    """SHELL-01, SHELL-27, SHELL-16, SHELL-19, SHELL-20, SHELL-18"""
    build = _a_framed_build(tmp_path)
    shell = a_page_shell(build)
    break_the_build(build)

    with pytest.raises(PageBuildError, match=re.escape(message)):
        shell.load_framed_sign_in_page(FRAMED_ADDRESS)


def test_shell_27_a_script_is_admitted_on_the_framed_page_and_refused_on_a_sign_in_page(
    tmp_path: Path,
) -> None:
    """SHELL-27, SHELL-18"""
    build = _a_framed_build(tmp_path)
    shell, framed_page = _a_framed_page(build)
    write_in(build, "de/login.html", a_sign_in_page("de", "login", head="<script></script>"))

    with pytest.raises(PageBuildError, match=re.escape("de/login.html: holds a <script>")):
        shell.load_sign_in_pages(the_sign_in_addresses())

    assert framed_page.script_hashes == (SECOND_SCRIPT_HASH,)


def test_shell_02_a_framed_page_rewritten_after_load_changes_no_answer(tmp_path: Path) -> None:
    """SHELL-02"""
    build = _a_framed_build(tmp_path)
    shell, framed_page = _a_framed_page(build)
    client = a_client_of_the_shell(shell, framed_page=framed_page)
    before = client.get(FRAMED_ADDRESS).text

    write_in(build, EN_FRAMED_FILE, a_framed_sign_in_page("en", head="<p>rewritten</p>"))

    assert client.get(FRAMED_ADDRESS).text == before


@pytest.mark.parametrize("tag", LANGUAGES.offered)
def test_shell_28_04_the_framed_page_answers_200_in_the_deciders_language_with_the_page_headers(
    tmp_path: Path, tag: str
) -> None:
    """SHELL-28, SHELL-04"""
    host = a_shell_host(a_host_world(), a_page_build(tmp_path), framed_sign_in_page=True).host

    response = host.client.get(FRAMED_ADDRESS, headers={"accept-language": tag})

    assert response.status_code == 200
    assert f'<html lang="{tag}">' in response.text
    assert f"<p>{FRAMED_STEM} in {tag}</p>" in response.text
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert response.headers["content-language"] == tag
    assert response.headers["etag"] == f'"{hashlib.sha256(response.content).hexdigest()}"'
    assert response.headers["vary"] == "Accept-Language, Cookie"
    assert response.headers["cache-control"] == "no-cache"


def test_shell_28_a_head_request_answers_the_framed_page_without_a_body(tmp_path: Path) -> None:
    """SHELL-28"""
    host = a_shell_host(a_host_world(), a_page_build(tmp_path), framed_sign_in_page=True).host

    response = host.client.head(FRAMED_ADDRESS)

    assert (response.status_code, response.content) == (200, b"")


def test_shell_06_a_tag_the_languages_do_not_offer_is_the_hosts_error_on_the_framed_page(
    tmp_path: Path,
) -> None:
    """SHELL-06"""
    shell = PageShell.load(_a_framed_build(tmp_path), LANGUAGES, language_of=lambda _request: "fr")
    client = a_client_of_the_shell(
        shell, framed_page=shell.load_framed_sign_in_page(FRAMED_ADDRESS)
    )

    with pytest.raises(ValueError, match="language_of"):
        client.get(FRAMED_ADDRESS)


SCRIPT_HASHES = [
    pytest.param(
        {"de": (SECOND_SCRIPT,), "en": (SECOND_SCRIPT,)},
        (SECOND_SCRIPT_HASH,),
        id="one-script-shared-by-two-languages",
    ),
    pytest.param(
        {"de": (SECOND_SCRIPT,), "en": (BOOT_SCRIPT,)},
        (SECOND_SCRIPT_HASH, BOOT_SCRIPT_HASH),
        id="two-differing-scripts-in-language-order",
    ),
    pytest.param(
        {"de": (BOOT_SCRIPT, SECOND_SCRIPT), "en": (SECOND_SCRIPT, BOOT_SCRIPT)},
        (BOOT_SCRIPT_HASH, SECOND_SCRIPT_HASH),
        id="document-order-within-a-language",
    ),
    pytest.param({"de": (), "en": ()}, (), id="no-script"),
]


@pytest.mark.parametrize(("scripts_of", "hashes"), SCRIPT_HASHES)
def test_shell_29_the_script_hashes_are_those_of_the_inline_scripts_each_once(
    tmp_path: Path, scripts_of: dict[str, tuple[str, ...]], hashes: tuple[str, ...]
) -> None:
    """SHELL-29"""
    build = _a_framed_build(tmp_path)
    for tag, scripts in scripts_of.items():
        write_in(build, f"{tag}/{FRAMED_STEM}.html", a_framed_sign_in_page(tag, scripts=scripts))

    assert a_page_shell(build).load_framed_sign_in_page(FRAMED_ADDRESS).script_hashes == hashes


def test_shell_29_a_script_with_a_src_is_not_hashed(tmp_path: Path) -> None:
    """SHELL-29"""
    build = _a_framed_build(tmp_path)
    write_in(
        build,
        DE_FRAMED_FILE,
        a_framed_sign_in_page("de", scripts=(), head=f'<script src="{PRELOADED_CHUNK}"></script>'),
    )
    write_in(build, EN_FRAMED_FILE, a_framed_sign_in_page("en", scripts=()))

    assert a_page_shell(build).load_framed_sign_in_page(FRAMED_ADDRESS).script_hashes == ()


def test_composition_the_content_policy_carries_the_scripts_of_the_shell_and_the_framed_page(
    tmp_path: Path,
) -> None:
    """The host duty of SHELL-29: the policy a host composes admits both."""
    host = a_shell_host(a_host_world(), a_page_build(tmp_path), framed_sign_in_page=True).host

    policy = host.client.get(FRAMED_ADDRESS).headers["content-security-policy"]
    directives = dict(directive.split(" ", 1) for directive in policy.split("; "))

    assert {f"'{BOOT_SCRIPT_HASH}'", f"'{SECOND_SCRIPT_HASH}'"} <= set(
        directives["script-src"].split()
    )


FRAMED_SIGNED_OUT_ANSWERS = [
    pytest.param("GET", FRAMED_ADDRESS, 200, id="the-framed-page"),
    pytest.param("HEAD", FRAMED_ADDRESS, 200, id="the-framed-page-by-head"),
    pytest.param("GET", PRELOADED_CHUNK, 200, id="a-chunk-the-page-names"),
    pytest.param("GET", LAZY_CHUNK, 200, id="a-chunk-the-page-names-nowhere"),
    pytest.param("GET", ANOTHER_CHUNK, 200, id="another-immutable-chunk"),
    pytest.param("GET", VERSION_FILE, 200, id="the-version-file"),
    pytest.param("GET", "/_app/x.txt", 401, id="a-file-below-app-outside-immutable"),
    pytest.param("GET", "/_app/immutable/.x", 401, id="a-dot-led-file-of-immutable"),
    pytest.param("GET", "/_app/immutable/chunks/.x.js", 401, id="a-dot-led-inner-segment"),
    pytest.param("GET", "/", 401, id="the-shell"),
    pytest.param("POST", FRAMED_ADDRESS, 401, id="a-post-to-the-framed-page"),
    pytest.param("GET", SIGNED_OUT_ADDRESS, 200, id="the-signed-out-page-stays-public"),
]


@pytest.mark.parametrize(("method", "path", "status"), FRAMED_SIGNED_OUT_ANSWERS)
def test_shell_30_a_signed_out_frame_reaches_the_framed_page_and_the_immutable_bundle(
    tmp_path: Path, method: str, path: str, status: int
) -> None:
    """SHELL-30"""
    host = a_shell_host(a_host_world(), a_page_build(tmp_path), framed_sign_in_page=True).host

    answer = host.client.request(method, path, headers=SAME_ORIGIN_REQUEST)

    assert answer.status_code == status


@pytest.mark.parametrize(
    "path",
    [
        pytest.param(LAZY_CHUNK, id="a-chunk-the-page-names-nowhere"),
        pytest.param(ANOTHER_CHUNK, id="another-immutable-chunk"),
        pytest.param(VERSION_FILE, id="the-version-file"),
    ],
)
def test_shell_30_a_host_without_a_framed_page_keeps_the_bundle_gated(
    tmp_path: Path, path: str
) -> None:
    """SHELL-30"""
    build = _a_framed_build(tmp_path)
    host = a_shell_host(a_host_world(), build).host

    assert host.client.get(path, headers=SAME_ORIGIN_REQUEST).status_code == 401


@pytest.mark.parametrize(
    ("path", "method", "applies"),
    [
        pytest.param("/_app/immutable/chunks/x.js", "GET", True, id="an-immutable-chunk"),
        pytest.param("/_app/immutable/chunks/x.js", "HEAD", True, id="an-immutable-chunk-by-head"),
        pytest.param("/_app/immutable/chunks/x.js\n", "GET", False, id="a-trailing-newline"),
        pytest.param("/_app/immutable/chunks/x.js", "POST", False, id="a-post"),
        pytest.param("/_app/immutable/", "GET", False, id="the-directory-itself"),
        pytest.param("/_app/immutable/chunks/.x.js", "GET", False, id="a-dot-led-segment"),
        pytest.param("/_app/immutable/chunks//x.js", "GET", False, id="an-empty-segment"),
        pytest.param("/_app/immutable/chunks/x%2ejs", "GET", False, id="an-escaped-segment"),
        pytest.param("/_app/other/x.js", "GET", False, id="a-sibling-of-immutable"),
        pytest.param("/_app/version.json", "GET", True, id="the-version-file"),
        pytest.param("/_app/version.json", "POST", False, id="a-post-to-the-version-file"),
    ],
)
def test_shell_30_the_public_rule_ends_each_immutable_path_at_its_last_segment(
    tmp_path: Path, path: str, method: str, applies: bool
) -> None:
    """SHELL-30: a newline ends a path and is no segment character."""
    _, framed_page = _a_framed_page(_a_framed_build(tmp_path))

    assert framed_page.public_rule.applies_to(path, method) is applies


@pytest.mark.parametrize(
    "address",
    [
        pytest.param("//x", id="two-slashes"),
        pytest.param("/\\x", id="slash-backslash"),
        pytest.param("/x?y", id="query"),
        pytest.param("x", id="relative"),
    ],
)
def test_shell_31_an_address_that_is_no_route_path_raises_naming_it(
    tmp_path: Path, address: str
) -> None:
    """SHELL-31, SHELL-26"""
    shell = a_page_shell(_a_framed_build(tmp_path))

    with pytest.raises(ValueError, match="load_framed_sign_in_page") as raised:
        shell.load_framed_sign_in_page(address)

    assert repr(address) in str(raised.value)


def test_shell_31_an_address_of_a_route_path_is_accepted(tmp_path: Path) -> None:
    """SHELL-31, SHELL-26"""
    _, framed_page = _a_framed_page(_a_framed_build(tmp_path))

    assert framed_page.public_rule.applies_to(FRAMED_ADDRESS, "GET")
