"""The signed session cookie."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import secrets
from http.cookies import SimpleCookie

import pytest
from starlette.responses import Response

from tests.support.web_auth_config_arrangement import (
    SESSION_ID,
    a_web_auth_config,
    signed_without_bound,
)
from webauth.cookies import (
    PendingLogin,
    issue_session_cookies,
    session_cookie,
    sign_session_id,
)
from webauth.cookies._signed import (
    cookie_name,
    pending_login_cookie_name,
    sign_pending_login,
    verify_pending_login,
    verify_session_cookie,
)

_TEST_SECRET = b"a" * 64
MAX_PENDING_LOGIN_COOKIE_CHARS = 896
_PENDING = PendingLogin(
    state=secrets.token_urlsafe(32),
    nonce=secrets.token_urlsafe(32),
    code_verifier=secrets.token_urlsafe(32),
    issued_at=1_800_000_000,
)


@pytest.mark.parametrize(
    ("plain_name", "secure", "expected"),
    [
        ("session_id", True, "__Host-session_id"),
        ("custom", True, "__Host-custom"),
        ("session_id", False, "session_id"),
        ("custom", False, "custom"),
    ],
)
def test_a_cookie_name_is_prefixed_only_when_secure(
    plain_name: str,
    *,
    secure: bool,
    expected: str,
) -> None:
    assert cookie_name(plain_name, secure=secure) == expected


def test_sign_and_verify_session() -> None:
    signed = sign_session_id("my-session-token", _TEST_SECRET)
    assert "." in signed
    assert verify_session_cookie(signed, _TEST_SECRET) == "my-session-token"


def test_a_cookie_signed_without_the_length_bound_is_accepted_at_normal_length() -> None:
    cookie = signed_without_bound("my-session-token", _TEST_SECRET)

    assert verify_session_cookie(cookie, _TEST_SECRET) == "my-session-token"


def test_verify_rejects_tampered_signature() -> None:
    signed = sign_session_id("my-session-token", _TEST_SECRET)
    tampered = signed[:-4] + "XXXX"
    assert verify_session_cookie(tampered, _TEST_SECRET) is None


def test_verify_rejects_no_dot() -> None:
    assert verify_session_cookie("no-dot-here", _TEST_SECRET) is None


def test_verify_rejects_empty_parts() -> None:
    assert verify_session_cookie(".abc", _TEST_SECRET) is None
    assert verify_session_cookie("abc.", _TEST_SECRET) is None


def test_verify_rejects_another_secret() -> None:
    signed = sign_session_id("my-session-token", _TEST_SECRET)
    assert verify_session_cookie(signed, b"b" * 64) is None


@pytest.mark.parametrize(
    "borrowed_cookie",
    [
        pytest.param(
            f"oidc-pending:{sign_pending_login(_PENDING, _TEST_SECRET)}",
            id="a pending-login signature appended to its signing input",
        ),
    ],
)
def test_a_signature_made_for_another_purpose_is_no_session_cookie(
    borrowed_cookie: str,
) -> None:
    assert verify_session_cookie(borrowed_cookie, _TEST_SECRET) is None


@pytest.mark.parametrize(
    ("secure", "prefix"), [(True, "__Host-oidc_pending_"), (False, "oidc_pending_")]
)
def test_a_pending_login_cookie_is_named_after_a_digest_of_its_state(
    *, secure: bool, prefix: str
) -> None:
    digest = hashlib.sha256(_PENDING.state.encode()).hexdigest()[:16]

    assert pending_login_cookie_name(_PENDING.state, secure=secure) == f"{prefix}{digest}"


def test_each_login_holds_a_signed_pending_cookie_of_its_own() -> None:
    """Each login has its own cookie name and a tampered cookie does not verify."""
    other = dataclasses.replace(_PENDING, state="another-state")
    signed = sign_pending_login(_PENDING, _TEST_SECRET)
    tampered = signed[:-1] + ("0" if signed[-1] != "0" else "1")

    assert pending_login_cookie_name(_PENDING.state, secure=True) != pending_login_cookie_name(
        other.state, secure=True
    )
    assert verify_pending_login(signed, _TEST_SECRET) == _PENDING
    assert verify_pending_login(tampered, _TEST_SECRET) is None


def test_a_signed_pending_login_verifies_to_the_same_pending_login() -> None:
    signed = sign_pending_login(_PENDING, _TEST_SECRET)

    assert signed.startswith("v2.")
    assert verify_pending_login(signed, _TEST_SECRET) == _PENDING


@pytest.mark.parametrize(
    "return_to",
    [
        pytest.param("/albums/42?x=1", id="a deep link"),
        pytest.param("/lieder/%C3%BC%3Fx?y=1", id="an encoded deep link"),
        pytest.param("/" + "a" * 511, id="the longest return path"),
    ],
)
def test_a_signed_pending_login_carries_its_return_path_within_the_cookie_cap(
    return_to: str,
) -> None:
    signed = sign_pending_login(
        dataclasses.replace(_PENDING, return_to=return_to),
        _TEST_SECRET,
    )

    assert len(signed) <= MAX_PENDING_LOGIN_COOKIE_CHARS
    assert verify_pending_login(signed, _TEST_SECRET) == dataclasses.replace(
        _PENDING,
        return_to=return_to,
    )


def test_a_pending_login_cookie_with_another_return_path_than_signed_does_not_verify() -> None:
    signed = sign_pending_login(
        dataclasses.replace(_PENDING, return_to="/albums/42"),
        _TEST_SECRET,
    )
    *fields, return_path, signature = signed.split(".")
    other_path = base64.urlsafe_b64encode(b"/albums/43").decode().rstrip("=")

    assert return_path != other_path
    assert verify_pending_login(".".join([*fields, other_path, signature]), _TEST_SECRET) is None


_MINTED_SECRET = _PENDING.state


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param({"state": "short"}, id="state-not-minted"),
        pytest.param({"state": _MINTED_SECRET + "A"}, id="state-overlong"),
        pytest.param({"state": "+" + _MINTED_SECRET[1:]}, id="state-outside-base64url"),
        pytest.param({"nonce": ""}, id="nonce-empty"),
        pytest.param({"nonce": _MINTED_SECRET + "A"}, id="nonce-overlong"),
        pytest.param({"nonce": "=" + _MINTED_SECRET[1:]}, id="nonce-outside-base64url"),
        pytest.param({"code_verifier": _MINTED_SECRET[1:]}, id="verifier-short"),
        pytest.param({"code_verifier": _MINTED_SECRET + "A"}, id="verifier-overlong"),
        pytest.param({"code_verifier": "/" + _MINTED_SECRET[1:]}, id="verifier-outside-base64url"),
        pytest.param({"issued_at": -1}, id="issued-before-the-epoch"),
        pytest.param({"issued_at": 10**12}, id="issued-at-beyond-twelve-digits"),
        pytest.param({"return_to": "/" + "a" * 512}, id="return-path-over-the-cap"),
    ],
)
def test_a_pending_login_oidc_cannot_have_begun_is_refused_a_cookie(
    changes: dict[str, object],
) -> None:
    pending = dataclasses.replace(_PENDING, **changes)

    with pytest.raises(ValueError, match="does not fit"):
        sign_pending_login(pending, _TEST_SECRET)


@pytest.mark.parametrize("samesite", ["strict", "lax"])
@pytest.mark.parametrize("cookie_secure", [True, False])
def test_the_session_cookie_record_names_what_issuing_sets(
    *,
    cookie_secure: bool,
    samesite: str,
) -> None:
    """HOSTTEST-05: the record holds the attributes ``issue_session_cookies`` sets."""
    config = a_web_auth_config(cookie_secure=cookie_secure, cookie_samesite=samesite)
    response = Response()
    issue_session_cookies(response, SESSION_ID, config)
    [header] = response.headers.getlist("set-cookie")
    issued = SimpleCookie(header)[config.session_cookie_name]

    record = session_cookie(SESSION_ID, config)

    assert record.name == config.session_cookie_name
    assert verify_session_cookie(record.value, config.signing_key) == SESSION_ID
    assert (record.path, record.secure, record.http_only, record.same_site) == (
        issued["path"],
        bool(issued["secure"]),
        bool(issued["httponly"]),
        issued["samesite"],
    )
    assert record.max_age == int(issued["max-age"])
    assert record.value == issued.value
    assert record.max_age == config.session_lifetime.absolute_max_age_seconds
    assert (record.secure, record.http_only, record.same_site) == (cookie_secure, True, samesite)


def test_a_session_id_the_reader_would_refuse_has_no_session_cookie_record() -> None:
    """HOSTTEST-05: the record is built by the signing that refuses an empty id."""
    with pytest.raises(ValueError, match="must not be empty"):
        session_cookie("", a_web_auth_config())
