"""Which addresses a login may send a browser back to, and which read as another host."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from starlette.requests import Request

from tests.support.webauth_arrangement import an_http_scope
from webauth._paths import reads_as_another_host, route_path_problem, same_app_path

_A_LONG_PATH = "/" + "a" * 511
_RETURN_PATH_CASES = [
    pytest.param("", "/albums/42", "/albums/42", id="a deep link"),
    pytest.param("", "/albums/42?x=1", "/albums/42?x=1", id="a deep link with its query"),
    pytest.param("", "/%2F%2Fevil.example", "/%2F%2Fevil.example", id="an encoded path"),
    pytest.param(
        "",
        "/lieder/%C3%BC%3Fx?y=1",
        "/lieder/%C3%BC%3Fx?y=1",
        id="encoded characters stay raw",
    ),
    pytest.param("", "/lieder/\u00fc", "/lieder/%C3%BC", id="a non-ASCII path is encoded"),
    pytest.param("", "/", "/", id="the root"),
    pytest.param("", _A_LONG_PATH, _A_LONG_PATH, id="the longest path"),
    pytest.param("/app", "/app", "/app", id="the app root"),
    pytest.param("/app", "/app/", "/app/", id="the app root with a slash"),
    pytest.param("/app", "/app/albums/42", "/app/albums/42", id="a deep link below the app"),
    pytest.param("", "//evil.example", None, id="two slashes"),
    pytest.param("", "https://evil.example", None, id="an absolute URL"),
    pytest.param("", "https:/evil.example", None, id="a scheme with one slash"),
    pytest.param("", "javascript:alert(1)", None, id="a script URL"),
    pytest.param("", "evil.example", None, id="a bare host"),
    pytest.param("", "/albums/\x01", None, id="a C0 control"),
    pytest.param("", "/albums/\x7f", None, id="DEL"),
    pytest.param("", "/albums/\udcff", None, id="a lone surrogate from a non-UTF-8 raw path"),
    pytest.param("", "", None, id="the empty string"),
    pytest.param("", _A_LONG_PATH + "a", None, id="one byte over the cap"),
    pytest.param("", "/\u00fc" * 74, None, id="an encoded form over the cap"),
    pytest.param("/app", "/", None, id="the root outside the app"),
    pytest.param("/app", "/other", None, id="another path outside the app"),
    pytest.param("/app", "/application", None, id="a sibling of the app's name"),
    pytest.param(
        "/café",
        "/caf%C3%A9/albums/42",
        None,
        id="an encoded path under a non-ASCII root",
    ),
    pytest.param("/café", "/café/albums/42", None, id="a path under a non-ASCII root"),
    pytest.param("/a%20b", "/a%20b/albums/42", None, id="a root with a percent sign"),
    pytest.param("/my-app", "/my-app/albums/42", "/my-app/albums/42", id="a root with a hyphen"),
    pytest.param("", "/albums/..x", "/albums/..x", id="dots inside a segment"),
    pytest.param("", "/albums/x.", "/albums/x.", id="a trailing dot in a segment"),
    pytest.param("/app", "/app/../other", None, id="a dot-dot segment leaving the app"),
    pytest.param("/app", "/app/%2e%2e/other", None, id="an encoded dot-dot segment"),
    pytest.param("/app", "/app/%2E%2e//evil.example", None, id="a mixed-case encoded dot-dot"),
    pytest.param("/app", "/app/..\\other", None, id="a dot-dot segment before a backslash"),
    pytest.param("", "/albums/./42", None, id="a dot segment"),
    pytest.param("", "/albums/.%2e/x", None, id="a half-encoded dot-dot segment"),
    pytest.param("", "/albums/x/..?next=1", None, id="a dot-dot segment before the query"),
    pytest.param("", "/albums?back=../x", "/albums?back=../x", id="dots in the query"),
    pytest.param("/app", "/app/..#x", None, id="a dot-dot segment before a fragment mark"),
    pytest.param("/app", "/app/%2E%2E#x", None, id="an encoded dot-dot before a fragment mark"),
    pytest.param("", "/albums/42#top", None, id="a literal fragment mark"),
    pytest.param("", "/albums/42?q=%23x", "/albums/42?q=%23x", id="an encoded fragment mark"),
]


@pytest.mark.parametrize(("root_path", "asked_for", "returned"), _RETURN_PATH_CASES)
def test_only_a_path_of_this_app_is_a_return_path(
    root_path: str,
    asked_for: str,
    returned: str | None,
) -> None:
    """REFUSE-03, REFUSE-07: only a path of this app is a return path, and none gets `root_path`."""
    scope = {**an_http_scope(FastAPI()), "root_path": root_path}

    assert same_app_path(Request(scope), asked_for) == returned


@pytest.mark.parametrize(
    ("path", "reads_as_another"),
    [
        pytest.param("//evil.example", True, id="two slashes"),
        pytest.param("/\\evil.example", True, id="slash backslash"),
        pytest.param("\\/evil.example", True, id="backslash slash"),
        pytest.param("\\\\evil.example", True, id="two backslashes"),
        pytest.param("/\t/evil.example", True, id="a tab between the slashes"),
        pytest.param("/\r/evil.example", True, id="a CR between the slashes"),
        pytest.param("/\n/evil.example", True, id="an LF between the slashes"),
        pytest.param("/\r\n/evil.example", True, id="a CR and LF between the slashes"),
        pytest.param("\t//evil.example", True, id="a tab before the slashes"),
        pytest.param("/albums/42", False, id="a path of this app"),
        pytest.param("/", False, id="the root"),
        pytest.param("/albums//42", False, id="two slashes further in"),
        pytest.param("/albums/\\42", False, id="a backslash further in"),
        pytest.param("", False, id="the empty string"),
    ],
)
def test_a_browser_reads_a_path_as_another_host_when_it_starts_like_a_scheme_relative_address(
    path: str,
    reads_as_another: bool,
) -> None:
    assert reads_as_another_host(path) is reads_as_another


@pytest.mark.parametrize(
    ("path", "problem"),
    [
        pytest.param("/login", None, id="an absolute path"),
        pytest.param("/a.b/c", None, id="dots inside segments"),
        pytest.param("login", "must be an absolute path", id="a relative path"),
        pytest.param(None, "must be an absolute path", id="not a string"),
        pytest.param("//x", "must not read as another host", id="another host"),
        pytest.param("/x?y", "must not hold a query or a fragment", id="a query"),
        pytest.param("/x#y", "must not hold a query or a fragment", id="a fragment"),
        pytest.param("/a/../x", "must not hold a dot segment", id="a dot segment"),
    ],
)
def test_a_route_path_names_the_first_rule_it_breaks(path: object, problem: str | None) -> None:
    assert route_path_problem(path) == problem
