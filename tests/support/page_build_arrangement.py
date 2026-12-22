"""A SvelteKit-shaped static build in a temporary directory, and hosts that serve it."""

from __future__ import annotations

import hashlib
import re
from dataclasses import replace
from typing import TYPE_CHECKING, Concatenate

import pytest
from fastapi import FastAPI, Request, Response
from fastapi.testclient import TestClient

from tests.support.oidc_login_host import LOGOUT_PAGE_TEXT
from tests.support.web_auth_host_arrangement import (
    ComposedHost,
    HostWorld,
    a_composed_host,
    a_composition,
    an_oidc_sign_in,
    the_routes_of,
)
from webauth._language_negotiation import resolve_language
from webauth.admission import AdmissionRefusal
from webauth.languages import AppLanguages
from webauth.middleware import SessionGate
from webauth.page_shell import (
    BuiltSignInPages,
    FramedSignInPage,
    PageBuildError,
    PageShell,
    SignInPageAddresses,
)
from webauth.policies import (
    CspDirective,
    PublicRule,
    SecurityHeadersPolicy,
    default_content_security_policy,
)
from webauth.ports import AccountTheme
from webauth.sign_in_routes import SignInRefusal
from webauth.web_auth import SignInPages

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    import httpx

    from webauth.web_auth import WebAuth

LANGUAGES = AppLanguages(offered=("de", "en"), default="en")
SIGNED_OUT_ADDRESS = "/login"
NO_ACCESS_ADDRESS = "/no-access"
BOOT_SCRIPT = "boot()"
BOOT_SCRIPT_HASH = "sha256-MeZS89WlF0u+o0hCvHTBt4q1WHU+U+sJKgbdRUc36mY="
SECOND_SCRIPT = "second()"
SECOND_SCRIPT_HASH = "sha256-VRcK3v7WYQJL3yHheBe4dsvLYjAYwFTyoPi2odncRio="
ANNOUNCER_STYLE = "position: absolute; left: 0"
ANNOUNCER_STYLE_HASH = "'sha256-Tw6+ScIk2RZaueZbOcYpSYU2FEZ3jfhw2pkHd/ufz+I='"
QUOTED_STYLE_HASH = "'sha256-p55q6gWxQq0f3qLQI6KvLMvct/DPxcK0JITiM1tm6Vw='"
APOSTROPHE_STYLE_HASH = "'sha256-PvMVN10+t0yjHAeBfu4+BMKv5adPJgdOMwASIG0dFSI='"
IMMUTABLE_DIRECTORY = "/_app/immutable"
STYLESHEET = f"{IMMUTABLE_DIRECTORY}/assets/login.css"
ICON = f"{IMMUTABLE_DIRECTORY}/assets/icon.png"
ABSOLUTE_FONT = f"{IMMUTABLE_DIRECTORY}/assets/absolute.woff2"
RELATIVE_FONT = f"{IMMUTABLE_DIRECTORY}/assets/relative.woff2"
QUERIED_FONT = f"{IMMUTABLE_DIRECTORY}/assets/queried.woff2"
ANOTHER_CHUNK = f"{IMMUTABLE_DIRECTORY}/chunks/other.js"
VERSION_FILE = "/_app/version.json"
SIGN_IN_PAGE_STEMS = ("login", "login-failed", "no-access")
FRAMED_ADDRESS = "/login/call"
FRAMED_STEM = "login/framed"
PRELOADED_CHUNK = f"{IMMUTABLE_DIRECTORY}/chunks/preloaded.js"
ENVIRONMENT_FILE = "/_app/env.js"
LAZY_CHUNK = f"{IMMUTABLE_DIRECTORY}/nodes/lazy.js"

_STYLESHEET_TEXT = f"""\
@import url("https://fonts.example/css?family=a");
@import '/theme.css';
/* @import "commented-out.css"; */
@font-face {{ font-family: a; src: url({ABSOLUTE_FONT}); }}
@font-face {{ font-family: b; src: url("relative.woff2"); }}
@font-face {{ font-family: c; src: url('./queried.woff2?v=3#x'); }}
/* url(/_app/immutable/assets/commented-out.woff2) */
.d {{ background: url(data:image/png;base64,AAAA); }}
.e {{ background: url(https://cdn.example/_app/e.png); }}
"""


def inline_scripts(scripts: tuple[str, ...]) -> str:
    return "".join(f"<script>{script}</script>" for script in scripts)


def a_shell(
    *,
    html_tag: str = '<html lang="en">',
    scripts: tuple[str, ...] = (BOOT_SCRIPT,),
    head: str = "",
) -> str:
    inline = inline_scripts(scripts)
    meta = '<meta charset="utf-8">'
    return f"<!doctype html>\n{html_tag}\n<head>{meta}{inline}{head}</head>\n<body></body>\n"


def a_sign_in_page(tag: str, stem: str, *, head: str = "", body: str | None = None) -> str:
    links = (
        f'<link rel="stylesheet" href="{STYLESHEET}?v=2"><link rel="icon" href="{ICON}?v=1#x">'
        '<link rel="stylesheet" href="/theme.css">'
    )
    return (
        f'<!doctype html>\n<html lang="{tag}">\n<head>{links}{head}</head>\n'
        f'<body><p>{stem} in {tag}</p><a href="/">home</a>{body or ""}</body>\n'
    )


def a_framed_sign_in_page(
    tag: str, *, scripts: tuple[str, ...] = (SECOND_SCRIPT,), head: str = ""
) -> str:
    """The framed sign-in page of ``tag``: a preloaded chunk, the environment file outside
    ``immutable/`` and inline scripts, as SvelteKit's client writes it."""
    preload = (
        f'<link rel="modulepreload" href="{PRELOADED_CHUNK}">'
        f'<script type="module" src="{ENVIRONMENT_FILE}"></script>'
    )
    return a_sign_in_page(tag, FRAMED_STEM, head=f"{preload}{inline_scripts(scripts)}{head}")


def add_a_framed_sign_in_page(build: Path, *, languages: AppLanguages = LANGUAGES) -> None:
    """Write the framed sign-in page of each language, the files it names and a chunk its client
    imports lazily, which the page names nowhere."""
    write_in(build, PRELOADED_CHUNK.removeprefix("/"), "export const preloaded = 1;\n")
    write_in(build, ENVIRONMENT_FILE.removeprefix("/"), "export const env = {};\n")
    write_in(build, LAZY_CHUNK.removeprefix("/"), "export const lazy = 1;\n")
    for tag in languages.offered:
        write_in(build, f"{tag}/{FRAMED_STEM}.html", a_framed_sign_in_page(tag))


def an_announcer_chunk(style: str = ANNOUNCER_STYLE) -> str:
    return f'var t = `<div id="svelte-announcer" aria-live="assertive" style="{style}"></div>`;\n'


def a_page_build(root: Path, *, languages: AppLanguages = LANGUAGES) -> Path:
    """Write a build below ``root`` that serves ``PageShell`` and its sign-in pages as it is."""
    files = {
        "index.html": a_shell(),
        "_app/version.json": '{"version": "1"}',
        "_app/immutable/chunks/app.js": an_announcer_chunk(),
        "_app/immutable/chunks/other.js": "export const other = 1;\n",
        "_app/immutable/assets/login.css": _STYLESHEET_TEXT,
        "_app/immutable/assets/icon.png": "icon",
        "_app/immutable/assets/absolute.woff2": "absolute",
        "_app/immutable/assets/relative.woff2": "relative",
        "_app/immutable/assets/queried.woff2": "queried",
        **{
            f"{tag}/{stem}.html": a_sign_in_page(tag, stem)
            for tag in languages.offered
            for stem in SIGN_IN_PAGE_STEMS
        },
    }
    for relative, text in files.items():
        write_in(root, relative, text)
    return root


def write_in(build: Path, relative: str, content: str | bytes) -> None:
    file = build / relative
    file.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, str):
        file.write_text(content, encoding="utf-8")
    else:
        file.write_bytes(content)


def the_language_of_the_header(request: Request) -> str:
    """The request's language from its Accept-Language header alone: the shell arrangements'
    default decider."""
    return resolve_language(
        LANGUAGES, account_tag=None, accept_language=request.headers.get("accept-language")
    )


def no_theme(_request: Request) -> AccountTheme | None:
    """Nobody has chosen light or dark: the shell arrangements' default decider."""
    return None


def a_dark_theme(_request: Request) -> AccountTheme | None:
    """A decider that answers dark for every request."""
    return AccountTheme.DARK


def a_page_shell(
    build: Path,
    *,
    language_of: Callable[[Request], str] = the_language_of_the_header,
    theme_of: Callable[[Request], AccountTheme | None] = no_theme,
) -> PageShell:
    return PageShell.load(build, LANGUAGES, language_of=language_of, theme_of=theme_of)


def the_sign_in_addresses() -> SignInPageAddresses:
    return SignInPageAddresses(signed_out=SIGNED_OUT_ADDRESS, no_access=NO_ACCESS_ADDRESS)


def a_client_of_the_shell(
    shell: PageShell,
    sign_in_pages: BuiltSignInPages | None = None,
    framed_page: FramedSignInPage | None = None,
) -> TestClient:
    """A host with no stack: the shell, its sign-in pages and framed page when given, and its
    assets."""
    app = FastAPI()
    _add_page_routes(app, shell, sign_in_pages, framed_page)
    return TestClient(app, follow_redirects=False)


def a_shell_host(
    world: HostWorld,
    build: Path,
    *,
    language_of: Callable[[Request], str] = the_language_of_the_header,
    theme_of: Callable[[Request], AccountTheme | None] = no_theme,
    headers_policy: Callable[[str], SecurityHeadersPolicy] | None = None,
    framed_sign_in_page: bool = False,
    public: tuple[PublicRule, ...] = (),
) -> ComposedHost:
    """The host the page shell's contract describes, composed from the shell's own outputs:
    ``headers_policy`` takes the content policy the shell's sources compose, and
    ``framed_sign_in_page`` adds the framed page's files to the build and its route, rule and
    hashes to the host. ``public`` adds the host's own public rules to the gate."""
    shell = a_page_shell(build, language_of=language_of, theme_of=theme_of)
    sign_in_pages = shell.load_sign_in_pages(the_sign_in_addresses())
    framed_page = None
    if framed_sign_in_page:
        add_a_framed_sign_in_page(build)
        framed_page = shell.load_framed_sign_in_page(FRAMED_ADDRESS)
    content_policy = default_content_security_policy(
        (*shell.script_hashes, *(framed_page.script_hashes if framed_page else ())),
        added_sources={CspDirective.STYLE_SRC: shell.style_sources},
    )
    policy = (headers_policy or _the_default_headers)(content_policy)
    composition = a_composition(
        world,
        oidc=an_oidc_sign_in(
            world,
            pages=SignInPages(
                refused=sign_in_pages.refused,
                logout_page_text=lambda _request: LOGOUT_PAGE_TEXT,
                ui_language=lambda _request: None,
            ),
        ),
        gate=SessionGate(
            login_redirect=None,
            public=(
                sign_in_pages.public_rule,
                *((framed_page.public_rule,) if framed_page else ()),
                *public,
            ),
        ),
    )
    composition = replace(
        composition, settings=replace(composition.settings, security_headers=policy)
    )
    return a_composed_host(
        world, composition, routes=_the_routes_of_a_shell(world, shell, sign_in_pages, framed_page)
    )


def _the_default_headers(content_policy: str) -> SecurityHeadersPolicy:
    return SecurityHeadersPolicy(content_security_policy=content_policy)


def _the_routes_of_a_shell(
    world: HostWorld,
    shell: PageShell,
    sign_in_pages: BuiltSignInPages,
    framed_page: FramedSignInPage | None,
) -> Callable[[FastAPI, WebAuth], None]:
    def add(app: FastAPI, auth: WebAuth) -> None:
        the_routes_of(world)(app, auth)
        _add_page_routes(app, shell, sign_in_pages, framed_page)

    return add


LOGIN_FAILED_PATH = "/probe/login-failed"


def _add_page_routes(
    app: FastAPI,
    shell: PageShell,
    sign_in_pages: BuiltSignInPages | None,
    framed_page: FramedSignInPage | None,
) -> None:
    """The routes a host registers: the shell at ``/``, a 404 shell at ``/missing``, the shell for
    ``POST`` at ``/posted``, the mount, the framed page's address,
    and with sign-in pages their two addresses, which take the pages' bound methods, and a probe
    that answers a refusal."""
    app.router.routes.append(shell.asset_mount)
    methods = ["GET", "HEAD"]

    @app.api_route("/", methods=methods)
    def shell_page(request: Request) -> Response:
        return shell.page(request)

    @app.post("/posted")
    def posted_page(request: Request) -> Response:
        return shell.page(request)

    @app.get("/missing")
    def missing_page(request: Request) -> Response:
        return shell.page(request, status_code=404)

    if framed_page is not None:
        app.add_api_route(FRAMED_ADDRESS, framed_page.page, methods=methods)
    if sign_in_pages is None:
        return
    app.add_api_route(SIGNED_OUT_ADDRESS, sign_in_pages.signed_out, methods=methods)
    app.add_api_route(NO_ACCESS_ADDRESS, sign_in_pages.no_access, methods=methods)

    @app.get(LOGIN_FAILED_PATH)
    def login_failed(request: Request) -> Response:
        refusal = SignInRefusal(AdmissionRefusal.FOREIGN_ISSUER)
        return sign_in_pages.refused(request, refusal)


def removing(relative: str) -> Callable[[Path], None]:
    """A break of a build: ``relative`` is gone."""
    return lambda build: (build / relative).unlink()


def writing(relative: str, content: str | bytes) -> Callable[[Path], None]:
    """A break of a build: ``relative`` holds ``content``."""
    return lambda build: write_in(build, relative, content)


def assert_loading_refuses(
    build: Path,
    break_the_build: Callable[[Path], None],
    message: str,
    load: Callable[Concatenate[PageShell, ...], object],
    *address: object,
) -> None:
    """``load`` on a shell of ``build``, broken after load, raises naming ``message``."""
    shell = a_page_shell(build)
    break_the_build(build)

    with pytest.raises(PageBuildError, match=re.escape(message)):
        load(shell, *address)


def assert_page_headers(response: httpx.Response, tag: str) -> None:
    """The headers SHELL-04 gives every page of the shell."""
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert response.headers["content-language"] == tag
    assert response.headers["etag"] == f'"{hashlib.sha256(response.content).hexdigest()}"'
    assert response.headers["vary"] == "Accept-Language, Cookie"
    assert response.headers["cache-control"] == "no-cache"


def content_policy_directives(response: httpx.Response) -> dict[str, str]:
    """The directives of the response's content policy by name."""
    policy = response.headers["content-security-policy"]
    return dict(directive.split(" ", 1) for directive in policy.split("; "))
