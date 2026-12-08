"""The account's language at the issuer: read from the ID token at sign-in and kept on the session
row.

The expected answers come from the host contract's LANGUAGE- sentences and RFC 5646 section
4.4.1 (an implementation supports tags of at least 35 characters), never from the implementation.
Each case signs in through a host's callback route over the shared in-memory store.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest
from webauth_testing import ABSENT

from tests.support.oidc_arrangement import FakeClock
from tests.support.oidc_login_host import OidcHost, an_oidc_host
from tests.support.web_auth_config_arrangement import (
    SESSION_IDLE_SECONDS,
)
from tests.support.webauth_arrangement import (
    FIXED_INSTANT,
)
from webauth.dependencies import admit_session
from webauth.oidc_login import fresh_access_token
from webauth.ports import SessionRecord

pytestmark = pytest.mark.integration

LONGEST_TAG_EVERY_IMPLEMENTATION_SUPPORTS = 35
THE_LONGEST_TAG = "a" * LONGEST_TAG_EVERY_IMPLEMENTATION_SUPPORTS
ONE_CHARACTER_TOO_MANY = "a" * (LONGEST_TAG_EVERY_IMPLEMENTATION_SUPPORTS + 1)
CLAIMS_NOT_KEPT = {
    "a number": 42,
    "a list": ["de"],
    "the empty string": "",
    "one character past the bound": ONE_CHARACTER_TOO_MANY,
    "a NUL": "de\x00",
    "a line break inside": "de\r\nSet-Cookie: x",
    "a tab": "de\tCH",
}


@pytest.fixture
def clock() -> FakeClock:
    """The host's session clock, which the test moves."""
    return FakeClock(FIXED_INSTANT.timestamp())


def a_host_signed_in_with(locale_claim: object, clock: FakeClock) -> OidcHost:
    host = an_oidc_host(locale_claim=locale_claim, wall_clock=clock)
    assert host.callback(host.sign_in_at_issuer()).status_code == 303
    return host


@pytest.mark.parametrize(
    ("claim", "stored"),
    [
        pytest.param("de-CH", "de-CH", id="a tag"),
        pytest.param(THE_LONGEST_TAG, THE_LONGEST_TAG, id="the longest tag kept"),
        pytest.param(ABSENT, None, id="no claim"),
        *[pytest.param(claim, None, id=name) for name, claim in CLAIMS_NOT_KEPT.items()],
    ],
)
def test_the_sign_in_keeps_the_locale_claim_of_at_most_35_printable_characters_and_else_none(
    claim: object, stored: str | None, clock: FakeClock
) -> None:
    """LANGUAGE-13: the ID token's `locale` claim is the account's language when it is a non-empty
    string of at most 35 printable characters, and `None` otherwise."""
    session = a_host_signed_in_with(claim, clock).sessions.stored_record

    assert session.account_language == stored


@pytest.mark.parametrize(
    "claim",
    ["pt_BR", "DE-ch", " de", "de CH", "<b>", "日本語", "x-private", "i-klingon", "de-*"],
)
def test_the_tag_is_kept_as_the_issuer_gave_it(claim: str, clock: FakeClock) -> None:
    """LANGUAGE-14: webauth neither checks the tag's shape nor normalises it."""
    session = a_host_signed_in_with(claim, clock).sessions.stored_record

    assert session.account_language == claim


@pytest.mark.parametrize("claim", CLAIMS_NOT_KEPT.values(), ids=CLAIMS_NOT_KEPT)
def test_a_locale_claim_never_refuses_the_sign_in(claim: object) -> None:
    """LANGUAGE-15: a `locale` claim that cannot be kept reads as no language, and the sign-in
    still opens its session."""
    host = an_oidc_host(locale_claim=claim)

    response = host.callback(host.sign_in_at_issuer())

    assert (response.status_code, host.sessions.count_active()) == (303, 1)


def _renewed_by_the_gate(host: OidcHost, session: SessionRecord, clock: FakeClock) -> None:
    clock.now += SESSION_IDLE_SECONDS / 2
    admit_session(session.id, sessions=host.sessions, config=host.config)


def _rotated_with_the_issuer(host: OidcHost, session: SessionRecord, _clock: FakeClock) -> None:
    fresh_access_token(
        host.relying_party,
        session.id,
        session_transaction=host.sessions.in_transaction,
        config=host.config,
    )


@pytest.mark.parametrize(
    ("write", "changed_member"),
    [
        pytest.param(_renewed_by_the_gate, "expires_at", id="renewal by the gate"),
        pytest.param(_rotated_with_the_issuer, "refresh_token", id="refresh-token rotation"),
    ],
)
def test_nothing_after_the_sign_in_writes_the_language_again(
    write: Callable[[OidcHost, SessionRecord, FakeClock], None],
    changed_member: str,
    clock: FakeClock,
) -> None:
    """LANGUAGE-16: the language is written once, when the callback creates the session."""
    host = a_host_signed_in_with("de-CH", clock)
    session = host.sessions.stored_record
    before = (session.account_language, getattr(session, changed_member))

    write(host, session, clock)

    after = host.sessions.stored_record
    assert after.account_language == before[0] == "de-CH"
    assert getattr(after, changed_member) != before[1]
