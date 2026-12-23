"""A SvelteKit static build served to the person in their language, its shell with their choice of
light or dark, and what a host's content policy and session gate take from it.

``PageShell.load`` reads the build once at the host's start: its shell, the one style SvelteKit's
route announcer writes, and the inline scripts of the shell. ``PageShell.load_sign_in_pages`` reads
its sign-in pages the same way, and ``PageShell.load_framed_sign_in_page`` the one that another
origin's frame shows, which runs a script. The host registers every route, composes its policy and
its gate and chooses which page answers where; this module hands it responses and the sources,
paths and mount to compose from, and decides none of them for it.
"""

from __future__ import annotations

import hashlib
import posixpath
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from html.parser import HTMLParser
from http import HTTPStatus
from pathlib import Path
from typing import TYPE_CHECKING, Final
from urllib.parse import unquote

from logline import set_route
from starlette.exceptions import HTTPException
from starlette.requests import (
    Request,  # a host registers bound methods as routes, which FastAPI types at runtime
)
from starlette.responses import PlainTextResponse, RedirectResponse, Response
from starlette.routing import Mount
from starlette.staticfiles import StaticFiles

from webauth import WebAuthError
from webauth._own_policy import NO_STORE, inline_text_hash
from webauth._paths import carries_control_character, has_dot_segment, route_path_problem
from webauth._setting_error import WebAuthSettingError, require_rule_kept
from webauth.languages import AppLanguages
from webauth.policies import PathRules, PublicRule
from webauth.ports import AccountTheme
from webauth.sign_in_routes import RefusalPage, SignInRefusal

if TYPE_CHECKING:
    from starlette.datastructures import Headers
    from starlette.types import Receive, Scope, Send

__all__ = [
    "BuiltSignInPages",
    "FramedSignInPage",
    "PageBuildError",
    "PageShell",
    "SignInPageAddresses",
]

_SHELL_FILE: Final = "index.html"
_APP_DIRECTORY: Final = "_app"
_APP_PATH_PREFIX: Final = f"/{_APP_DIRECTORY}/"
_ASSET_ROUTE: Final = f"/{_APP_DIRECTORY}"
_IMMUTABLE_DIRECTORY: Final = "immutable"
_VERSION_FILE: Final = f"{_APP_PATH_PREFIX}version.json"
_FRAMED_SIGN_IN_PAGE_STEM: Final = "login/framed"
_IMMUTABLE_SEGMENT: Final = r"[A-Za-z0-9_-][A-Za-z0-9._-]*"
_ANNOUNCER_ID: Final = "svelte-announcer"
_REVALIDATE: Final = "no-cache"
_IMMUTABLE_CACHE_CONTROL: Final = "private, max-age=31536000, immutable"
_PAGE_VARY: Final = "Accept-Language, Cookie"
_NOT_MODIFIED_HEADERS: Final = ("ETag", "Cache-Control", "Vary", "Content-Language")
_PUBLIC_METHODS: Final = frozenset({"GET", "HEAD"})
_NOT_MODIFIED_METHODS: Final = frozenset({"GET", "HEAD"})
_LANGUAGE_ATTRIBUTE: Final = re.compile(r'\slang="([^"]*)"', re.IGNORECASE)
_THEME_ATTRIBUTE: Final = "data-theme"
_NAMES_APP_DIRECTORY: Final = re.compile(rf"(?:^|[\s,/]){_APP_DIRECTORY}/")
_CSS_COMMENT: Final = re.compile(r"/\*.*?\*/", re.DOTALL)
_CSS_IMPORT: Final = re.compile(r"""@import\s*(?:url\(\s*)?['"]?([^'")\s;]*)""", re.IGNORECASE)
_CSS_URL: Final = re.compile(r"""url\(\s*['"]?([^'")\s]*)""", re.IGNORECASE)
_ANOTHER_ORIGIN: Final = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.\-]*:|//)")
# PathRules.matches anchors only the start, and "$" would admit a path ending in a newline.
_IMMUTABLE_FILES: Final = re.compile(
    rf"^{_APP_PATH_PREFIX}{_IMMUTABLE_DIRECTORY}/(?:{_IMMUTABLE_SEGMENT}/)*{_IMMUTABLE_SEGMENT}\Z"
)


class PageBuildError(WebAuthError):
    """A build the host named cannot be served; the message names the file below the build and
    the cause, and never repeats a page."""


class _SignInPage(StrEnum):
    """The three sign-in pages a build holds for each offered language, by file stem."""

    SIGNED_OUT = "login"
    LOGIN_FAILED = "login-failed"
    NO_ACCESS = "no-access"


@dataclass(frozen=True, kw_only=True)
class SignInPageAddresses:
    """Where the host serves its signed-out and no-access pages.

    Each is a route path of the session gate's public rule and, for the no-access page, the
    browser-absolute ``Location`` of a refusal; a ``WebAuthSettingError`` at construction names the
    field that is not one, and ``no_access`` when the two are equal. Neither names the address.
    """

    signed_out: str
    no_access: str

    def __post_init__(self) -> None:
        for name, address in (("signed_out", self.signed_out), ("no_access", self.no_access)):
            require_rule_kept(name, route_path_problem(address))
        if self.signed_out == self.no_access:
            raise WebAuthSettingError("no_access", "must differ from", peer="signed_out")


@dataclass(frozen=True)
class _StartTag:
    offset: int
    text: str
    attributes: tuple[tuple[str, str | None], ...]


class _Markup(HTMLParser):
    """What the page shell reads of a document: its ``<html>`` start tags, its scripts, and every
    reference, style and announcer style it holds."""

    def __init__(self, text: str) -> None:
        super().__init__()
        self._line_starts = [0, *(index + 1 for index, mark in enumerate(text) if mark == "\n")]
        self.html_tags: list[_StartTag] = []
        self.has_script = False
        self.inline_scripts: list[str] = []
        self.has_style = False
        self.references: list[str] = []
        self.stylesheets: list[str] = []
        self.srcsets: list[str] = []
        self.announcer_styles: list[str] = []
        self._script_chunks: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "html":
            self._note_html_tag(attrs)
        if tag == "script":
            self.has_script = True
            self._script_chunks = [] if "src" not in values else None
        self._note_styles(tag, values)
        self._note_references(tag, values)

    def _note_html_tag(self, attrs: list[tuple[str, str | None]]) -> None:
        line, column = self.getpos()
        offset = self._line_starts[line - 1] + column
        self.html_tags.append(_StartTag(offset, self.get_starttag_text() or "", tuple(attrs)))

    def _note_styles(self, tag: str, values: dict[str, str | None]) -> None:
        if tag == "style" or "style" in values:
            self.has_style = True
        if values.get("id") == _ANNOUNCER_ID and values.get("style") is not None:
            self.announcer_styles.append(values["style"] or "")

    def _note_references(self, tag: str, values: dict[str, str | None]) -> None:
        self.references += [value for name in ("href", "src") if (value := values.get(name))]
        self.srcsets += [value for name in ("srcset", "imagesrcset") if (value := values.get(name))]
        if tag == "link" and "stylesheet" in (values.get("rel") or "").lower().split():
            self.stylesheets += [value for value in (values.get("href"),) if value]

    def handle_data(self, data: str) -> None:
        if self._script_chunks is not None:
            self._script_chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._script_chunks is not None:
            self.inline_scripts.append("".join(self._script_chunks))
            self._script_chunks = None


@dataclass(frozen=True)
class _Template:
    """A page's text up to its ``<html lang>`` value and after that attribute, so each language is
    written once, with or without a choice of theme."""

    before: str
    after: str

    def in_language(self, tag: str, theme: AccountTheme | None) -> bytes:
        chosen = "" if theme is None else f' {_THEME_ATTRIBUTE}="{theme}"'
        return f'{self.before}{tag}"{chosen}{self.after}'.encode()


@dataclass(frozen=True)
class _Variant:
    content: bytes
    etag: str


def _matches_weakly(etag: str, if_none_match: str | None) -> bool:
    """RFC 9110 section 13.1.2: ``*``, or a listed entity tag equal to ``etag`` once a ``W/`` prefix
    is dropped."""
    if if_none_match is None:
        return False
    listed = [candidate.strip().removeprefix("W/") for candidate in if_none_match.split(",")]
    return "*" in listed or etag in listed


@dataclass(frozen=True)
class _ServedPage:
    """One page held in each offered language, answered in the language the host's decider names."""

    variants: Mapping[str, _Variant]
    language_of: Callable[[Request], str]

    def answer(self, request: Request, status_code: int = HTTPStatus.OK) -> Response:
        tag = self.language_of(request)
        variant = self.variants.get(tag)
        if variant is None:
            raise ValueError(
                f"language_of answered {tag!r}, which is none of the offered languages "
                f"{sorted(self.variants)}"
            )
        headers = {
            "Content-Type": "text/html; charset=utf-8",
            "Content-Language": tag,
            "ETag": variant.etag,
            "Vary": _PAGE_VARY,
            "Cache-Control": _REVALIDATE,
        }
        if (
            status_code == HTTPStatus.OK
            and request.method in _NOT_MODIFIED_METHODS
            and _matches_weakly(variant.etag, request.headers.get("if-none-match"))
        ):
            return Response(
                status_code=HTTPStatus.NOT_MODIFIED,
                headers={name: headers[name] for name in _NOT_MODIFIED_HEADERS},
            )
        return Response(variant.content, status_code=status_code, headers=headers)


class _AppAssets(StaticFiles):
    """``StaticFiles`` over the build's ``_app/``, caching by what a file is, answering a missing
    file ``no-store`` and naming one route on the request line."""

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        set_route(scope, _ASSET_ROUTE)
        await super().__call__(scope, receive, send)

    def is_not_modified(self, response_headers: Headers, request_headers: Headers) -> bool:
        """RFC 9110 section 13.1.3: ``If-None-Match`` decides as it does for a page, and
        ``If-Modified-Since`` counts only when it is absent."""
        if_none_match = request_headers.get("if-none-match")
        if if_none_match is None:
            return super().is_not_modified(response_headers, request_headers)
        return _matches_weakly(response_headers["etag"], if_none_match)

    async def get_response(self, path: str, scope: Scope) -> Response:
        try:
            response = await super().get_response(path, scope)
        except HTTPException as failure:
            if failure.status_code != HTTPStatus.NOT_FOUND:
                raise
            return PlainTextResponse(
                failure.detail,
                status_code=failure.status_code,
                headers={"Cache-Control": NO_STORE},
            )
        immutable = Path(path).parts[:1] == (_IMMUTABLE_DIRECTORY,)
        response.headers["Cache-Control"] = _IMMUTABLE_CACHE_CONTROL if immutable else _REVALIDATE
        return response


def _refusal(file: str, cause: str) -> PageBuildError:
    return PageBuildError(f"{file}: {cause}")


def _read_text(build: Path, file: Path) -> str:
    name = file.relative_to(build).as_posix()
    try:
        return file.read_bytes().decode("utf-8")
    except OSError as failure:
        raise _refusal(name, f"cannot be read: {failure.strerror}") from failure
    except UnicodeDecodeError as failure:
        raise _refusal(name, "is not UTF-8") from failure


def _read_markup(text: str) -> _Markup:
    markup = _Markup(text)
    markup.feed(text)
    markup.close()
    return markup


def _language_template(name: str, text: str, markup: _Markup) -> _Template:
    cause = "needs one <html> start tag with a double-quoted lang"
    if len(markup.html_tags) != 1:
        raise _refusal(name, cause)
    tag = markup.html_tags[0]
    written = list(_LANGUAGE_ATTRIBUTE.finditer(tag.text))
    if len(written) != 1 or sum(attribute == "lang" for attribute, _ in tag.attributes) != 1:
        raise _refusal(name, cause)
    if any(attribute == _THEME_ATTRIBUTE for attribute, _ in tag.attributes):
        raise _refusal(name, f"<html> already holds {_THEME_ATTRIBUTE}")
    value_start, value_end = written[0].span(1)
    return _Template(text[: tag.offset + value_start], text[tag.offset + value_end + len('"') :])


def _variant(template: _Template, tag: str, theme: AccountTheme | None = None) -> _Variant:
    content = template.in_language(tag, theme)
    return _Variant(content, f'"{hashlib.sha256(content).hexdigest()}"')


def _announcer_style_sources(build: Path) -> tuple[str, str]:
    """``'unsafe-hashes'`` and the hash of the one style the build's immutable JavaScript writes
    on SvelteKit's route announcer, which the browser hashes after decoding its character
    references. The bundle is the one place that style can be read: SvelteKit writes it in the
    browser, from a template inside a string."""
    styles: set[str] = set()
    for chunk in sorted((build / _APP_DIRECTORY / _IMMUTABLE_DIRECTORY).rglob("*.js")):
        if _ANNOUNCER_ID.encode() in chunk.read_bytes():
            styles.update(_read_markup(_read_text(build, chunk)).announcer_styles)
    if len(styles) != 1:
        raise _refusal(
            f"{_APP_DIRECTORY}/{_IMMUTABLE_DIRECTORY}",
            f"holds {len(styles)} route-announcer styles in its JavaScript, not one",
        )
    return ("'unsafe-hashes'", f"'{inline_text_hash(styles.pop())}'")


def _without_query_and_fragment(reference: str) -> str:
    return reference.partition("#")[0].partition("?")[0]


def _app_file(build: Path, referrer: str, path: str) -> Path:
    """The file of ``build`` that ``path`` names, an absolute decoded path below ``/_app/``."""
    file = build / path.removeprefix("/")
    if has_dot_segment(path) or carries_control_character(path) or not file.is_file():
        raise _refusal(referrer, f"names {path!r}, which is not a file of the build's _app/")
    return file


def _app_path_named(stylesheet: str, reference: str) -> str | None:
    """The ``/_app/`` path that ``reference``, written in the stylesheet at the decoded path
    ``stylesheet``, names, or ``None`` for an empty reference, another origin and any path
    outside ``/_app/``."""
    path = _without_query_and_fragment(reference)
    if not path or _ANOTHER_ORIGIN.match(path):
        return None
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(stylesheet), unquote(path)))
    return resolved if resolved.startswith(_APP_PATH_PREFIX) else None


def _stylesheet_paths(build: Path, referrer: str, stylesheet: str) -> set[str]:
    """The ``/_app/`` paths the stylesheet at the decoded path ``stylesheet`` names in ``url()``."""
    file = _app_file(build, referrer, stylesheet)
    name = file.relative_to(build).as_posix()
    css = _CSS_COMMENT.sub("", _read_text(build, file))
    for reference in _CSS_IMPORT.findall(css):
        if (imported := _app_path_named(stylesheet, reference)) is not None:
            raise _refusal(name, f"imports {imported!r}, which the public paths cannot follow")
    paths: set[str] = set()
    for reference in _CSS_URL.findall(css):
        if (named := _app_path_named(stylesheet, reference)) is not None:
            _app_file(build, name, named)
            paths.add(named)
    return paths


def _refuse_what_the_page_may_not_hold(
    name: str, markup: _Markup, *, admit_scripts: bool = False
) -> None:
    if markup.has_script and not admit_scripts:
        raise _refusal(name, "holds a <script> element")
    if markup.has_style:
        raise _refusal(name, "holds a <style> element or a style attribute")


def _public_app_paths(build: Path, name: str, markup: _Markup) -> set[str]:
    """Every ``/_app/`` path the sign-in page names in an ``href`` or ``src``, and each such
    stylesheet names in ``url()``; a form this cannot read is refused rather than left gated."""
    if any(_NAMES_APP_DIRECTORY.search(srcset) for srcset in markup.srcsets):
        raise _refusal(name, "names a _app/ file in a srcset")
    paths: set[str] = set()
    for reference in markup.references:
        path = _without_query_and_fragment(reference)
        if path.startswith(_APP_PATH_PREFIX):
            decoded = unquote(path)
            _app_file(build, name, decoded)
            paths.add(decoded)
        elif _NAMES_APP_DIRECTORY.search(path):
            raise _refusal(name, f"names {reference!r}, a _app/ file that is no absolute path")
    for stylesheet in markup.stylesheets:
        path = unquote(_without_query_and_fragment(stylesheet))
        if path.startswith(_APP_PATH_PREFIX):
            paths |= _stylesheet_paths(build, name, path)
    return paths


@dataclass(frozen=True)
class _ReadSignInPage:
    variant: _Variant
    app_paths: frozenset[str]
    inline_scripts: tuple[str, ...]


@dataclass(frozen=True)
class _ReadSignInPages:
    """What one page stem holds in every offered language."""

    page: _ServedPage
    app_paths: frozenset[str]
    inline_scripts: tuple[str, ...]


def _script_hashes(scripts: Iterable[str]) -> tuple[str, ...]:
    """The bare hash of each inline script, in the order given and each once."""
    return tuple(dict.fromkeys(inline_text_hash(script) for script in scripts))


def _read_sign_in_page(
    build: Path, tag: str, stem: str, *, admit_scripts: bool = False
) -> _ReadSignInPage:
    """The page with file stem ``stem`` of language ``tag`` with its ``lang`` written, the
    ``/_app/`` paths it and its stylesheets name, and its inline scripts."""
    file = build / tag / f"{stem}.html"
    name = file.relative_to(build).as_posix()
    text = _read_text(build, file)
    markup = _read_markup(text)
    _refuse_what_the_page_may_not_hold(name, markup, admit_scripts=admit_scripts)
    variant = _variant(_language_template(name, text, markup), tag)
    return _ReadSignInPage(
        variant,
        frozenset(_public_app_paths(build, name, markup)),
        tuple(markup.inline_scripts),
    )


class BuiltSignInPages:
    """A build's sign-in pages in each offered language, as ``PageShell.load_sign_in_pages``
    reads them, and the public rule that lets a signed-out browser fetch exactly what they name."""

    def __init__(
        self,
        pages: Mapping[_SignInPage, _ServedPage],
        addresses: SignInPageAddresses,
        public_paths: frozenset[str],
    ) -> None:
        self._pages = pages
        self._no_access_address = addresses.no_access
        self._public_rule = PublicRule(
            PathRules(exact=public_paths | {addresses.signed_out, addresses.no_access}),
            methods=_PUBLIC_METHODS,
        )

    @property
    def public_rule(self) -> PublicRule:
        """``GET`` and ``HEAD`` on the two addresses and on each ``/_app/`` path the pages and
        their stylesheets name, and on nothing else of the build."""
        return self._public_rule

    def signed_out(self, request: Request) -> Response:
        return self._pages[_SignInPage.SIGNED_OUT].answer(request)

    def no_access(self, request: Request) -> Response:
        return self._pages[_SignInPage.NO_ACCESS].answer(request)

    def refused(self, request: Request, refusal: SignInRefusal) -> Response:
        """The answer of a callback that ended without a session: a person who is no member is
        sent to the no-access address, every other refusal gets the login-failed page."""
        if refusal.page is RefusalPage.NO_ACCESS:
            return RedirectResponse(self._no_access_address, status_code=HTTPStatus.SEE_OTHER)
        return self._pages[_SignInPage.LOGIN_FAILED].answer(request, HTTPStatus.FORBIDDEN)


class FramedSignInPage:
    """The build's framed sign-in page in each offered language, as
    ``PageShell.load_framed_sign_in_page`` reads it, the hashes of its scripts and the public rule
    that lets a signed-out frame run SvelteKit's client."""

    def __init__(
        self,
        page: _ServedPage,
        address: str,
        public_paths: frozenset[str],
        script_hashes: tuple[str, ...],
    ) -> None:
        self._page = page
        self._script_hashes = script_hashes
        self._public_rule = PublicRule(
            PathRules(exact=public_paths | {address, _VERSION_FILE}, patterns=(_IMMUTABLE_FILES,)),
            methods=_PUBLIC_METHODS,
        )

    @property
    def script_hashes(self) -> tuple[str, ...]:
        """The bare hash of each inline script of the page, for the host to add to the shell's."""
        return self._script_hashes

    @property
    def public_rule(self) -> PublicRule:
        """``GET`` and ``HEAD`` on the address, on the ``/_app/`` paths the page and its
        stylesheets name, on every file below ``/_app/immutable/`` whose segments start with a
        letter, a digit, ``_`` or ``-`` and hold only these and ``.``, and on
        ``/_app/version.json``: SvelteKit's client imports modules the page names nowhere and
        fetches the build's version."""
        return self._public_rule

    def page(self, request: Request) -> Response:
        return self._page.answer(request)


class PageShell:
    """A SvelteKit static build read once and served in the person's language, the shell with their
    choice of light or dark."""

    def __init__(
        self,
        *,
        build: Path,
        languages: AppLanguages,
        language_of: Callable[[Request], str],
        theme_of: Callable[[Request], AccountTheme | None],
        shell: Mapping[AccountTheme | None, Mapping[str, _Variant]],
        script_hashes: tuple[str, ...],
        style_sources: tuple[str, ...],
    ) -> None:
        self._build = build
        self._languages = languages
        self._language_of = language_of
        self._theme_of = theme_of
        self._shell = {
            theme: _ServedPage(variants, language_of) for theme, variants in shell.items()
        }
        self._script_hashes = script_hashes
        self._style_sources = style_sources
        self._asset_mount = Mount(
            _ASSET_ROUTE, app=_AppAssets(directory=build / _APP_DIRECTORY, check_dir=False)
        )

    @classmethod
    def load(
        cls,
        build: Path,
        languages: AppLanguages,
        *,
        language_of: Callable[[Request], str],
        theme_of: Callable[[Request], AccountTheme | None],
    ) -> PageShell:
        """Read the build at ``build``, which holds ``index.html`` and ``_app/``, or raise
        ``PageBuildError``. ``language_of`` answers one of ``languages.offered``, as spelled;
        ``theme_of`` answers the person's choice of light or dark for the shell, or ``None``."""
        text = _read_text(build, build / _SHELL_FILE)
        markup = _read_markup(text)
        template = _language_template(_SHELL_FILE, text, markup)
        shell = {
            theme: {tag: _variant(template, tag, theme) for tag in languages.offered}
            for theme in (None, *AccountTheme)
        }
        if not (build / _APP_DIRECTORY).is_dir():
            raise _refusal(_APP_DIRECTORY, "is missing")
        return cls(
            build=build,
            languages=languages,
            language_of=language_of,
            theme_of=theme_of,
            shell=shell,
            script_hashes=_script_hashes(markup.inline_scripts),
            style_sources=_announcer_style_sources(build),
        )

    @property
    def script_hashes(self) -> tuple[str, ...]:
        """The bare hash of each inline script of the shell, for the default content policy."""
        return self._script_hashes

    @property
    def style_sources(self) -> tuple[str, ...]:
        """The ``style-src`` sources that admit the route announcer's one inline style."""
        return self._style_sources

    @property
    def asset_mount(self) -> Mount:
        """``_app/`` at ``/_app``, which immutable files cache and every other file revalidates."""
        return self._asset_mount

    def page(self, request: Request) -> Response:
        """The shell in the request's language and with its choice of light or dark, with 200, at
        whichever address the host chooses."""
        return self.page_with_status(HTTPStatus.OK)(request)

    def page_with_status(self, status_code: HTTPStatus) -> Callable[[Request], Response]:
        """``page`` with ``status_code``, as a function of the request alone: FastAPI reads every
        other parameter of a route, one a ``partial`` binds included, from the query."""

        def page(request: Request) -> Response:
            return self._shell[self._theme_of(request)].answer(request, status_code)

        return page

    def _read_in_each_language(self, stem: str, *, admit_scripts: bool = False) -> _ReadSignInPages:
        variants: dict[str, _Variant] = {}
        public_paths: set[str] = set()
        inline_scripts: list[str] = []
        for tag in self._languages.offered:
            read = _read_sign_in_page(self._build, tag, stem, admit_scripts=admit_scripts)
            variants[tag] = read.variant
            public_paths |= read.app_paths
            inline_scripts += read.inline_scripts
        return _ReadSignInPages(
            _ServedPage(variants, self._language_of),
            frozenset(public_paths),
            tuple(inline_scripts),
        )

    def load_sign_in_pages(self, addresses: SignInPageAddresses) -> BuiltSignInPages:
        """Read the three sign-in pages of each offered language, or raise ``PageBuildError``."""
        pages: dict[_SignInPage, _ServedPage] = {}
        public_paths: set[str] = set()
        for kind in _SignInPage:
            read = self._read_in_each_language(kind)
            pages[kind] = read.page
            public_paths |= read.app_paths
        return BuiltSignInPages(pages, addresses, frozenset(public_paths))

    def load_framed_sign_in_page(self, address: str) -> FramedSignInPage:
        """Read the framed sign-in page of each offered language, which may run a script, or
        raise ``PageBuildError``; a ``WebAuthSettingError`` names an ``address`` that is no route
        path, never its value."""
        require_rule_kept("address", route_path_problem(address))
        read = self._read_in_each_language(_FRAMED_SIGN_IN_PAGE_STEM, admit_scripts=True)
        return FramedSignInPage(
            read.page, address, read.app_paths, _script_hashes(read.inline_scripts)
        )
