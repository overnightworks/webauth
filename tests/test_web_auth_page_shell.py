"""The page shell reads a SvelteKit build at start and serves its shell, its sources and its assets.

Each case writes a build with ``a_page_build`` and drives a FastAPI host that serves it.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from http import HTTPStatus
from typing import TYPE_CHECKING, Never

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from logline import REQUEST_EVENT
from logline.testing import captured

from tests.support.page_build_arrangement import (
    ANNOUNCER_STYLE,
    ANNOUNCER_STYLE_HASH,
    APOSTROPHE_STYLE_HASH,
    BOOT_SCRIPT,
    BOOT_SCRIPT_HASH,
    FRAMED_ADDRESS,
    LANGUAGES,
    LOGIN_FAILED_PATH,
    NO_ACCESS_ADDRESS,
    QUOTED_STYLE_HASH,
    SECOND_SCRIPT,
    SECOND_SCRIPT_HASH,
    SIGNED_OUT_ADDRESS,
    STYLESHEET,
    VERSION_FILE,
    a_client_of_the_shell,
    a_dark_theme,
    a_page_build,
    a_page_shell,
    a_shell,
    a_shell_host,
    add_a_framed_sign_in_page,
    an_announcer_chunk,
    assert_page_headers,
    no_theme,
    removing,
    the_language_of_the_header,
    the_sign_in_addresses,
    write_in,
    writing,
)
from tests.support.web_auth_host_arrangement import a_host_world, a_signed_in_world
from webauth import WebAuthError
from webauth.page_shell import PageBuildError
from webauth.policies import CacheControlRule, PathRules, SecurityHeadersPolicy
from webauth.ports import AccountTheme, StoreUnavailableError

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from starlette.responses import Response

    from webauth.page_shell import PageShell

pytestmark = pytest.mark.integration

IMMUTABLE_CACHE = "private, max-age=31536000, immutable"
CHOICES = [
    pytest.param("", id="no-choice"),
    pytest.param("light", id="light"),
    pytest.param("dark", id="dark"),
]


def _the_theme_of_the_query(request: Request) -> AccountTheme | None:
    return AccountTheme(request.url.query) if request.url.query else None


@pytest.mark.parametrize("tag", LANGUAGES.offered)
@pytest.mark.parametrize("built", ["en", "de", "%page-language%"])
@pytest.mark.parametrize(
    "html_tag",
    [
        pytest.param('<html lang="{}">', id="only-lang"),
        pytest.param('<html lang="{}" class="app" data-lang="x">', id="lang-first"),
        pytest.param('<html class="app" data-lang="x" lang="{}">', id="lang-last"),
        pytest.param('<HTML LANG="{}">', id="upper-case"),
    ],
)
def test_shell_03_the_lang_value_is_the_tag_and_every_other_byte_stays_as_built(
    tmp_path: Path, html_tag: str, built: str, tag: str
) -> None:
    """SHELL-03"""
    build = a_page_build(tmp_path)
    write_in(build, "index.html", a_shell(html_tag=html_tag.format(built)))
    client = a_client_of_the_shell(a_page_shell(build))

    response = client.get("/", headers={"accept-language": tag})

    assert response.text == a_shell(html_tag=html_tag.format(tag))
    assert response.headers["content-language"] == tag


@pytest.mark.parametrize(
    ("theme", "written"),
    [
        pytest.param(None, "", id="no-choice"),
        pytest.param(AccountTheme.LIGHT, ' data-theme="light"', id="light"),
        pytest.param(AccountTheme.DARK, ' data-theme="dark"', id="dark"),
    ],
)
@pytest.mark.parametrize(
    "html_tag",
    [
        pytest.param('<html lang="de"{}>', id="only-lang"),
        pytest.param('<html class="app" lang="de"{} data-lang="x">', id="lang-between"),
        pytest.param('<HTML LANG="de"{}>', id="upper-case"),
    ],
)
def test_shell_36_the_shell_writes_the_choice_after_lang_and_without_one_stays_as_built(
    tmp_path: Path, html_tag: str, theme: AccountTheme | None, written: str
) -> None:
    """SHELL-36, SHELL-04"""
    build = a_page_build(tmp_path)
    write_in(build, "index.html", a_shell(html_tag=html_tag.format("")))
    client = a_client_of_the_shell(a_page_shell(build, theme_of=lambda _request: theme))

    response = client.get("/", headers={"accept-language": "de"})

    assert response.text == a_shell(html_tag=html_tag.format(written))
    assert_page_headers(response, "de")


@pytest.mark.parametrize("asked", CHOICES)
@pytest.mark.parametrize("held", CHOICES)
def test_shell_33_a_validator_of_one_choice_revalidates_that_choice_alone(
    tmp_path: Path, held: str, asked: str
) -> None:
    """SHELL-33, SHELL-36"""
    client = a_client_of_the_shell(
        a_page_shell(a_page_build(tmp_path), theme_of=_the_theme_of_the_query)
    )
    validator = client.get(f"/?{held}").headers["etag"]

    response = client.get(f"/?{asked}", headers={"if-none-match": validator})

    assert response.status_code == (304 if held == asked else 200)


@pytest.mark.parametrize(
    ("path", "if_none_match"),
    [
        pytest.param("/", "{etag}", id="strong-match"),
        pytest.param("/", "W/{etag}", id="weak-match"),
        pytest.param("/", '"other", {etag}', id="listed"),
        pytest.param("/", '"other",W/{etag} ,"third"', id="listed-weak-without-spaces"),
        pytest.param("/", "*", id="any"),
        pytest.param(SIGNED_OUT_ADDRESS, "{etag}", id="signed-out-page"),
        pytest.param(NO_ACCESS_ADDRESS, "{etag}", id="no-access-page"),
        pytest.param(FRAMED_ADDRESS, "{etag}", id="framed-page"),
    ],
)
@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_shell_33_a_matching_if_none_match_answers_304_without_a_body_and_with_the_page_headers(
    tmp_path: Path, method: str, path: str, if_none_match: str
) -> None:
    """SHELL-33"""
    client = _a_client_of_every_page(tmp_path)
    served = client.get(path)

    response = client.request(
        method, path, headers={"if-none-match": if_none_match.format(etag=served.headers["etag"])}
    )

    assert (response.status_code, response.content) == (304, b"")
    page_headers = ("etag", "cache-control", "vary", "content-language")
    assert {name: response.headers[name] for name in page_headers} == {
        name: served.headers[name] for name in page_headers
    }


@pytest.mark.parametrize(
    "if_none_match",
    [
        pytest.param('"other"', id="non-match"),
        pytest.param('"a", "b"', id="list-without-match"),
        pytest.param("", id="empty"),
        pytest.param("{etag}x", id="longer-tag"),
    ],
)
def test_shell_33_a_non_matching_if_none_match_answers_the_page(
    tmp_path: Path, if_none_match: str
) -> None:
    """SHELL-33"""
    client = a_client_of_the_shell(a_page_shell(a_page_build(tmp_path)))
    served = client.get("/")

    response = client.get(
        "/", headers={"if-none-match": if_none_match.format(etag=served.headers["etag"])}
    )

    assert (response.status_code, response.content) == (200, served.content)


@pytest.mark.parametrize(
    ("method", "path"),
    [
        pytest.param("GET", "/missing", id="a-404-answer"),
        pytest.param("GET", LOGIN_FAILED_PATH, id="a-403-answer"),
        pytest.param("POST", "/posted", id="a-post"),
    ],
)
def test_shell_33_a_matching_if_none_match_leaves_another_answer_unchanged(
    tmp_path: Path, method: str, path: str
) -> None:
    """SHELL-33"""
    client = _a_client_of_every_page(tmp_path)
    without_validator = client.request(method, path)
    validator = without_validator.headers["etag"]

    response = client.request(method, path, headers={"if-none-match": validator})

    assert (response.status_code, response.content) == (
        without_validator.status_code,
        without_validator.content,
    )
    assert response.status_code != 304


def _a_client_of_every_page(tmp_path: Path) -> TestClient:
    build = a_page_build(tmp_path)
    add_a_framed_sign_in_page(build)
    shell = a_page_shell(build)
    return a_client_of_the_shell(
        shell,
        shell.load_sign_in_pages(the_sign_in_addresses()),
        shell.load_framed_sign_in_page(FRAMED_ADDRESS),
    )


@pytest.mark.parametrize("tag", LANGUAGES.offered)
@pytest.mark.parametrize(("path", "status"), [("/", 200), ("/missing", 404)])
def test_shell_05_the_shell_answers_where_the_host_routes_it_in_the_deciders_language(
    tmp_path: Path, path: str, status: int, tag: str
) -> None:
    """SHELL-05, SHELL-38"""
    shell = a_page_shell(
        a_page_build(tmp_path),
        language_of=lambda request: request.url.query,
        theme_of=a_dark_theme,
    )
    client = a_client_of_the_shell(shell)

    response = client.get(f"{path}?{tag}")

    assert (response.status_code, response.headers["content-language"]) == (status, tag)
    assert f'<html lang="{tag}" data-theme="dark">' in response.text


def _the_shell_page(shell: PageShell) -> Callable[[Request], Response]:
    return shell.page


def _the_forbidden_shell_page(shell: PageShell) -> Callable[[Request], Response]:
    return shell.page_with_status(HTTPStatus.FORBIDDEN)


def _the_signed_out_page(shell: PageShell) -> Callable[[Request], Response]:
    return shell.load_sign_in_pages(the_sign_in_addresses()).signed_out


def _the_no_access_page(shell: PageShell) -> Callable[[Request], Response]:
    return shell.load_sign_in_pages(the_sign_in_addresses()).no_access


def _the_framed_page(shell: PageShell) -> Callable[[Request], Response]:
    return shell.load_framed_sign_in_page(FRAMED_ADDRESS).page


@pytest.mark.parametrize(
    ("member", "asked", "status"),
    [
        pytest.param(_the_shell_page, 404, 200, id="shell-page"),
        pytest.param(
            _the_forbidden_shell_page,
            200,
            403,
            id="shell-page-with-status",
        ),
        pytest.param(
            _the_signed_out_page,
            404,
            200,
            id="signed-out-page",
        ),
        pytest.param(
            _the_no_access_page,
            404,
            200,
            id="no-access-page",
        ),
        pytest.param(
            _the_framed_page,
            404,
            200,
            id="framed-page",
        ),
    ],
)
def test_shell_05_a_page_registered_as_a_route_reads_nothing_and_keeps_its_status(
    tmp_path: Path,
    member: Callable[[PageShell], Callable[[Request], Response]],
    asked: int,
    status: int,
) -> None:
    """SHELL-05, SHELL-39, SHELL-10, SHELL-28"""
    build = a_page_build(tmp_path)
    add_a_framed_sign_in_page(build)
    app = FastAPI()
    app.add_api_route("/registered", member(a_page_shell(build)))

    operation = app.openapi()["paths"]["/registered"]["get"]
    response = TestClient(app).get(f"/registered?status_code={asked}")

    assert operation.keys().isdisjoint({"parameters", "requestBody"})
    assert response.status_code == status


def _replace_with_a_directory(relative: str) -> Callable[[Path], None]:
    def replace(build: Path) -> None:
        (build / relative).unlink()
        (build / relative).mkdir()

    return replace


def _remove_the_app_directory(build: Path) -> None:
    shutil.rmtree(build / "_app")


def _remove_the_announcer(build: Path) -> None:
    write_in(build, "_app/immutable/chunks/app.js", "export {};")


LOAD_REFUSALS = [
    pytest.param(removing("index.html"), "index.html: cannot be read", id="no-shell"),
    pytest.param(
        _replace_with_a_directory("index.html"), "index.html: cannot be read", id="shell-directory"
    ),
    pytest.param(writing("index.html", b"\xff\xfe"), "index.html: is not UTF-8", id="not-utf-8"),
    pytest.param(
        writing("index.html", "<body></body>"), "index.html: needs one <html>", id="no-html-tag"
    ),
    pytest.param(
        writing("index.html", '<html lang="en"><html lang="en">'),
        "index.html: needs one <html>",
        id="two-html-tags",
    ),
    pytest.param(
        writing("index.html", "<html lang='en'>"),
        "index.html: needs one <html>",
        id="single-quotes",
    ),
    pytest.param(writing("index.html", "<html>"), "index.html: needs one <html>", id="no-lang"),
    pytest.param(
        writing("index.html", '<html lang="en" lang="de">'),
        "index.html: needs one <html>",
        id="two-lang-attributes",
    ),
    pytest.param(
        writing("index.html", '<html lang="en" data-theme="dark">'),
        "index.html: <html> already holds data-theme",
        id="data-theme-on-html",
    ),
    pytest.param(
        writing("index.html", '<HTML DATA-THEME LANG="en">'),
        "index.html: <html> already holds data-theme",
        id="data-theme-without-a-value",
    ),
    pytest.param(_remove_the_app_directory, "_app: is missing", id="no-app-directory"),
    pytest.param(_remove_the_announcer, "_app/immutable: holds 0 route-announcer", id="no-style"),
    pytest.param(
        writing("_app/immutable/chunks/second.js", an_announcer_chunk("left: 1px")),
        "_app/immutable: holds 2 route-announcer",
        id="two-different-styles",
    ),
    pytest.param(
        writing("_app/immutable/chunks/app.js", b"svelte-announcer \xff"),
        "_app/immutable/chunks/app.js: is not UTF-8",
        id="chunk-not-utf-8",
    ),
]


@pytest.mark.parametrize(("break_the_build", "message"), LOAD_REFUSALS)
def test_shell_01_load_refuses_a_build_it_cannot_serve_naming_the_file_and_the_cause(
    tmp_path: Path, break_the_build: Callable[[Path], None], message: str
) -> None:
    """SHELL-01, SHELL-15, SHELL-16, SHELL-17, SHELL-35"""
    build = a_page_build(tmp_path)
    break_the_build(build)

    with pytest.raises(PageBuildError, match=re.escape(message)) as refused:
        a_page_shell(build)

    assert isinstance(refused.value, WebAuthError)


def test_shell_01_a_refusal_never_repeats_the_page(tmp_path: Path) -> None:
    """SHELL-01"""
    build = a_page_build(tmp_path)
    write_in(build, "index.html", "<body>a page that must not be repeated</body>")

    with pytest.raises(PageBuildError) as refused:
        a_page_shell(build)

    assert "must not be repeated" not in str(refused.value)


def test_shell_02_a_build_rewritten_after_load_changes_no_answer(tmp_path: Path) -> None:
    """SHELL-02"""
    build = a_page_build(tmp_path)
    client = a_client_of_the_shell(a_page_shell(build))
    before = client.get("/").text

    write_in(build, "index.html", a_shell(scripts=("rewritten()",)))

    assert client.get("/").text == before


@pytest.mark.parametrize(
    "answered",
    [
        pytest.param("fr", id="a-tag-the-languages-do-not-offer"),
        pytest.param("DE", id="the-wrong-case-of-an-offered-tag"),
        pytest.param("", id="an-empty-answer"),
    ],
)
def test_shell_06_a_tag_the_languages_do_not_offer_as_spelled_is_the_hosts_error(
    tmp_path: Path, answered: str
) -> None:
    """SHELL-06"""
    shell = a_page_shell(a_page_build(tmp_path), language_of=lambda _request: answered)
    client = a_client_of_the_shell(shell)

    with pytest.raises(ValueError, match="language_of"):
        client.get("/")


@pytest.mark.parametrize("decider", ["language_of", "theme_of"])
def test_shell_06_an_exception_of_a_decider_passes_through_to_the_stack(
    tmp_path: Path, decider: str
) -> None:
    """SHELL-06: STACK-16 answers a store that cannot be reached with 503."""

    def store_down(_request: Request) -> Never:
        raise StoreUnavailableError("the store is down")

    world = a_signed_in_world()
    host = a_shell_host(
        world,
        a_page_build(tmp_path),
        language_of=store_down if decider == "language_of" else the_language_of_the_header,
        theme_of=store_down if decider == "theme_of" else no_theme,
    )

    assert host.client.get("/", headers=world.signed_cookie()).status_code == 503


@pytest.mark.parametrize(
    ("scripts", "head", "hashes"),
    [
        pytest.param((), "", (), id="no-script"),
        pytest.param((BOOT_SCRIPT,), "", (BOOT_SCRIPT_HASH,), id="one-script"),
        pytest.param(
            (BOOT_SCRIPT, SECOND_SCRIPT),
            "",
            (BOOT_SCRIPT_HASH, SECOND_SCRIPT_HASH),
            id="two-scripts-in-order",
        ),
        pytest.param(
            (SECOND_SCRIPT, BOOT_SCRIPT, SECOND_SCRIPT),
            "",
            (SECOND_SCRIPT_HASH, BOOT_SCRIPT_HASH),
            id="a-duplicate-once",
        ),
        pytest.param(
            (BOOT_SCRIPT,), '<script src="/_app/start.js"></script>', (BOOT_SCRIPT_HASH,), id="src"
        ),
    ],
)
def test_shell_07_the_script_hashes_are_those_of_the_inline_scripts_in_order_once_each(
    tmp_path: Path, scripts: tuple[str, ...], head: str, hashes: tuple[str, ...]
) -> None:
    """SHELL-07"""
    build = a_page_build(tmp_path)
    write_in(build, "index.html", a_shell(scripts=scripts, head=head))

    assert a_page_shell(build).script_hashes == hashes


@pytest.mark.parametrize(
    ("chunks", "hash_of_style"),
    [
        pytest.param([ANNOUNCER_STYLE], ANNOUNCER_STYLE_HASH, id="one-chunk"),
        pytest.param(
            [ANNOUNCER_STYLE, ANNOUNCER_STYLE], ANNOUNCER_STYLE_HASH, id="the-same-style-twice"
        ),
        pytest.param(["font-family: &quot;x&quot;"], QUOTED_STYLE_HASH, id="named-reference"),
        pytest.param(["font-family: &#39;x&#39;"], APOSTROPHE_STYLE_HASH, id="numeric-reference"),
    ],
)
def test_shell_08_the_style_source_is_the_hash_of_the_announcers_decoded_style(
    tmp_path: Path, chunks: list[str], hash_of_style: str
) -> None:
    """SHELL-08"""
    build = a_page_build(tmp_path)
    for position, style in enumerate(chunks):
        write_in(build, f"_app/immutable/chunks/announcer-{position}.js", an_announcer_chunk(style))
    (build / "_app/immutable/chunks/app.js").unlink()

    assert a_page_shell(build).style_sources == ("'unsafe-hashes'", hash_of_style)


@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize(
    ("path", "status", "cache_control"),
    [
        pytest.param(STYLESHEET, 200, IMMUTABLE_CACHE, id="an-immutable-file"),
        pytest.param(VERSION_FILE, 200, "no-cache", id="another-file"),
        pytest.param("/_app/immutable/missing.js", 404, "no-store", id="a-missing-immutable-file"),
        pytest.param("/_app/missing.json", 404, "no-store", id="a-missing-file"),
        pytest.param("/_app/immutable", 404, "no-store", id="a-directory"),
        pytest.param("/_app/%2e%2e/index.html", 404, "no-store", id="the-shell-by-traversal"),
        pytest.param(
            "/_app/immutable/..%2f..%2findex.html", 404, "no-store", id="encoded-traversal"
        ),
    ],
)
def test_shell_09_the_mount_serves_only_below_app_and_caches_by_what_a_file_is(
    tmp_path: Path, method: str, path: str, status: int, cache_control: str | None
) -> None:
    """SHELL-09, SHELL-21"""
    client = a_client_of_the_shell(a_page_shell(a_page_build(tmp_path)))

    response = client.request(method, path)

    assert (response.status_code, response.headers.get("cache-control")) == (status, cache_control)
    assert BOOT_SCRIPT not in response.text


@pytest.mark.parametrize(
    ("path", "cache_control"), [(STYLESHEET, IMMUTABLE_CACHE), (VERSION_FILE, "no-cache")]
)
def test_shell_09_a_matching_validator_answers_304_with_the_same_cache_control(
    tmp_path: Path, path: str, cache_control: str
) -> None:
    """SHELL-09, SHELL-21"""
    client = a_client_of_the_shell(a_page_shell(a_page_build(tmp_path)))
    validator = client.get(path).headers["etag"]

    response = client.get(path, headers={"if-none-match": validator})

    assert (response.status_code, response.headers["cache-control"]) == (304, cache_control)


@pytest.mark.parametrize(
    ("if_none_match", "if_modified_since", "status"),
    [
        pytest.param("*", None, 304, id="any-tag"),
        pytest.param("W/{etag}", None, 304, id="weak-tag"),
        pytest.param('"other", {etag}', None, 304, id="listed-tag"),
        pytest.param('"other"', "{last_modified}", 200, id="non-matching-tag-over-fresh-date"),
        pytest.param(None, "{last_modified}", 304, id="date-not-newer-alone"),
        pytest.param(None, "Mon, 01 Jan 1990 00:00:00 GMT", 200, id="date-older-alone"),
    ],
)
def test_shell_09_an_asset_answers_a_conditional_request_by_one_rule_with_the_pages(
    tmp_path: Path, if_none_match: str | None, if_modified_since: str | None, status: int
) -> None:
    """SHELL-09, SHELL-34"""
    client = a_client_of_the_shell(a_page_shell(a_page_build(tmp_path)))
    served = client.get(VERSION_FILE)
    given = {
        "if-none-match": if_none_match,
        "if-modified-since": if_modified_since,
    }
    headers = {
        name: value.format(
            etag=served.headers["etag"], last_modified=served.headers["last-modified"]
        )
        for name, value in given.items()
        if value is not None
    }

    response = client.get(VERSION_FILE, headers=headers)

    assert response.status_code == status


def test_shell_09_the_mount_answers_head_and_no_other_method(tmp_path: Path) -> None:
    """SHELL-09"""
    client = a_client_of_the_shell(a_page_shell(a_page_build(tmp_path)))

    head = client.head(STYLESHEET)
    post = client.post(STYLESHEET)

    assert (head.status_code, head.content, post.status_code) == (200, b"", 405)


def test_shell_09_a_host_cache_rule_replaces_the_mounts_header(tmp_path: Path) -> None:
    """SHELL-09, SHELL-22"""
    rule = CacheControlRule(PathRules(prefixes=("/_app/",)), "no-store")
    host = a_shell_host(
        a_host_world(),
        a_page_build(tmp_path),
        headers_policy=lambda content_policy: SecurityHeadersPolicy(
            content_security_policy=content_policy, cache_control_rules=(rule,)
        ),
    )

    assert host.client.get(STYLESHEET).headers["cache-control"] == "no-store"


def test_shell_09_the_request_line_names_the_mount_as_its_route_never_the_file(
    tmp_path: Path,
) -> None:
    """SHELL-09, SHELL-23"""
    host = a_shell_host(a_host_world(), a_page_build(tmp_path))

    with captured("webauth-tests") as stream:
        host.client.get(STYLESHEET)
    lines = stream.events(REQUEST_EVENT)

    assert [line["route"] for line in lines] == ["/_app"]


def test_shell_14_no_other_webauth_module_imports_the_page_shell() -> None:
    """SHELL-14"""
    imports_all_but_the_shell = (
        "import importlib, pkgutil, sys, webauth\n"
        "for module in pkgutil.walk_packages(webauth.__path__, 'webauth.'):\n"
        "    if module.name != 'webauth.page_shell':\n"
        "        importlib.import_module(module.name)\n"
        "sys.exit('webauth.page_shell' in sys.modules)\n"
    )

    subprocess.run([sys.executable, "-I", "-c", imports_all_but_the_shell], check=True)


def test_a_signed_in_person_gets_the_shell_through_the_hosts_own_route(tmp_path: Path) -> None:
    """SHELL-38: the host chooses the address, and the stack gates it like any route."""
    world = a_signed_in_world()
    host = a_shell_host(world, a_page_build(tmp_path))

    signed_out = host.client.get("/")
    signed_in = host.client.get("/", headers=world.signed_cookie())

    assert (signed_out.status_code, signed_in.status_code) == (401, 200)
