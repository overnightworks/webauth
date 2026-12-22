"""The person's choice of light or dark: read from the ID token at sign-in and kept on the session
row.

The expected answers come from the host contract's THEME- sentences, never from the
implementation. Each case signs in through a host's callback route over the shared in-memory store.
"""

from __future__ import annotations

import pytest

from tests.support.oidc_login_host import SUBJECT, OidcHost, an_oidc_host
from webauth.ports import AccountTheme
from webauth.testing import ABSENT

pytestmark = pytest.mark.integration


def a_host_signed_in_with(theme_claim: object) -> OidcHost:
    host = an_oidc_host(theme_claim=theme_claim)
    assert host.callback(host.sign_in_at_issuer()).status_code == 303
    return host


@pytest.mark.parametrize(
    ("claim", "stored"),
    [
        pytest.param("light", AccountTheme.LIGHT, id="light"),
        pytest.param("dark", AccountTheme.DARK, id="dark"),
        pytest.param(ABSENT, None, id="no claim"),
        pytest.param("DARK", None, id="upper case"),
        pytest.param(" dark", None, id="a leading space"),
        pytest.param("blue", None, id="another word"),
        pytest.param("", None, id="the empty string"),
        pytest.param(42, None, id="a number"),
        pytest.param(["dark"], None, id="a list"),
        pytest.param(None, None, id="null"),
    ],
)
def test_the_sign_in_keeps_a_theme_claim_of_light_or_dark_and_else_none_without_refusing(
    claim: object, stored: AccountTheme | None
) -> None:
    """THEME-01, THEME-02, PGSTORE-18."""
    session = a_host_signed_in_with(claim).sessions.stored_record

    assert session.account_theme is stored


def test_a_later_sign_in_keeps_the_new_choice_and_leaves_the_older_session_its_own() -> None:
    """THEME-03: a choice changed at the issuer arrives at the next sign-in."""
    host = a_host_signed_in_with("dark")
    (older,) = host.sessions.list_active()
    host.issuer.subject_claims[SUBJECT]["theme"] = "light"
    host.client.cookies.clear()

    assert host.callback(host.sign_in_at_issuer()).status_code == 303

    assert [session.account_theme for session in host.sessions.list_active()] == [
        older.account_theme,
        AccountTheme.LIGHT,
    ]
    assert older.account_theme is AccountTheme.DARK
