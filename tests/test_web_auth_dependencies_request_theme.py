"""What is ``request_theme``'s own, and the proof of the choice from sign-in to the served page.

The cases it shares with ``request_language`` run for both readers in
``test_web_auth_dependencies_request_language``. The cases here sign in at the fake issuer through
a composed host whose page shell is given ``request_theme``, and read the pages it serves.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from tests.support.oidc_login_host import LOGOUT_PATH, SUBJECT
from tests.support.page_build_arrangement import (
    FRAMED_ADDRESS,
    LOGIN_FAILED_PATH,
    NO_ACCESS_ADDRESS,
    SIGNED_OUT_ADDRESS,
    a_page_build,
    a_shell,
    a_shell_host,
)
from tests.support.web_auth_config_arrangement import SAME_ORIGIN_REQUEST
from tests.support.web_auth_host_arrangement import ComposedHost, a_host_world
from webauth.dependencies import request_theme
from webauth.policies import PathRules, PublicRule

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.integration

PUBLIC_SHELL = PublicRule(PathRules(exact=frozenset({"/"})))


def _a_host_signed_in_with(theme_claim: str | None, build: Path) -> ComposedHost:
    """A host whose shell at ``/`` is public, after a sign-in whose ID token holds
    ``theme_claim``."""
    world = a_host_world()
    world.issuer.subject_claims[SUBJECT]["theme"] = theme_claim
    host = a_shell_host(
        world,
        a_page_build(build),
        theme_of=request_theme,
        public=(PUBLIC_SHELL,),
        framed_sign_in_page=True,
    )
    assert host.sign_in().status_code == 303
    return host


@pytest.mark.parametrize(
    ("claim", "html_tag"),
    [
        pytest.param("light", '<html lang="en" data-theme="light">', id="light"),
        pytest.param("dark", '<html lang="en" data-theme="dark">', id="dark"),
        pytest.param(None, '<html lang="en">', id="no-choice"),
    ],
)
@pytest.mark.parametrize(("path", "status"), [("/", 200), ("/missing", 404)])
def test_the_shell_of_a_signed_in_person_carries_the_choice_of_the_sign_in(
    tmp_path: Path, claim: str | None, html_tag: str, path: str, status: int
) -> None:
    """THEME-05, SHELL-05, SHELL-36"""
    host = _a_host_signed_in_with(claim, tmp_path)

    response = host.client.get(path)

    assert (response.status_code, response.text) == (status, a_shell(html_tag=html_tag))


def test_after_sign_out_the_old_validator_answers_the_page_without_the_choice(
    tmp_path: Path,
) -> None:
    """SHELL-33, SHELL-36"""
    host = _a_host_signed_in_with("dark", tmp_path)
    validator = host.client.get("/").headers["etag"]
    assert host.client.post(LOGOUT_PATH, headers=SAME_ORIGIN_REQUEST).status_code == 200

    response = host.client.get("/", headers={"if-none-match": validator})

    assert (response.status_code, response.text) == (200, a_shell())


@pytest.mark.parametrize(
    ("method", "path"),
    [
        pytest.param("GET", SIGNED_OUT_ADDRESS, id="signed-out"),
        pytest.param("GET", LOGIN_FAILED_PATH, id="login-failed"),
        pytest.param("GET", NO_ACCESS_ADDRESS, id="no-access"),
        pytest.param("GET", FRAMED_ADDRESS, id="framed"),
        pytest.param("POST", LOGOUT_PATH, id="logout"),
    ],
)
def test_no_other_page_carries_the_choice_with_a_live_session(
    tmp_path: Path, method: str, path: str
) -> None:
    """SHELL-37"""
    host = _a_host_signed_in_with("dark", tmp_path)

    response = host.client.request(method, path, headers=SAME_ORIGIN_REQUEST)

    assert response.headers["content-type"].startswith("text/html")
    assert "data-theme" not in response.text
