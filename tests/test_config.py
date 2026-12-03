"""The deployment facts the auth machinery reads, and the rules they must meet."""

from __future__ import annotations

import copy
from collections.abc import Callable
from dataclasses import replace

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr

from tests.support.gated_stack_arrangement import install_the_gated_stack
from tests.support.setting_refusal import assert_refused_naming
from tests.support.webauth_arrangement import (
    HTTPS_TEST_SERVER,
    MIN_SESSION_SECRET_CHARS,
    SESSION_ABSOLUTE_MAX_AGE_SECONDS,
    a_web_auth_config,
    web_auth_config_arguments,
)
from webauth.config import (
    SessionLifetime,
    WebAuthConfig,
    WebAuthSettingError,
    web_auth_config,
)
from webauth.cookies import (
    DEFAULT_SESSION_COOKIE_NAME,
)


def test_a_secret_shorter_than_the_floor_is_refused() -> None:
    """COMPOSE-27: it signs every session cookie, so a guessable one hands out sessions."""
    short = SecretStr("s" * (MIN_SESSION_SECRET_CHARS - 1))

    with pytest.raises(WebAuthSettingError) as refusal:
        a_web_auth_config(session_secret=short)

    assert refusal.value.field == "session_secret"
    assert short.get_secret_value() not in str(refusal.value)


@pytest.mark.parametrize(
    "secret", ["s" * MIN_SESSION_SECRET_CHARS, b"s" * MIN_SESSION_SECRET_CHARS, None]
)
def test_a_secret_that_is_no_secret_str_is_refused_naming_the_field(secret: object) -> None:
    """COMPOSE-27: the length check never meets a plain `str` and escapes as `AttributeError`."""
    assert_refused_naming(
        "session_secret",
        lambda: a_web_auth_config(session_secret=secret),
        value="s" * MIN_SESSION_SECRET_CHARS,
    )


def test_a_setting_error_reads_as_its_field_then_its_rule_and_survives_a_copy() -> None:
    """COMPOSE-24: a validator that wraps the error reads no worse than the text alone."""
    error = WebAuthSettingError("redirect_uri", "must be an https URL")

    copied = copy.copy(error)

    assert (str(copied), copied.field, copied.rule) == (
        "redirect_uri must be an https URL",
        "redirect_uri",
        "must be an https URL",
    )


@pytest.mark.parametrize("attribute", ["field", "rule"])
def test_a_setting_errors_field_and_rule_cannot_be_reassigned(attribute: str) -> None:
    """COMPOSE-24: a refusal's field and rule stay what the refusal raised."""
    error = WebAuthSettingError("redirect_uri", "must be an https URL")

    with pytest.raises(AttributeError):
        setattr(error, attribute, "changed")


def test_a_secret_at_the_floor_is_accepted() -> None:
    secret = a_web_auth_config().session_secret

    assert secret.get_secret_value() == "s" * MIN_SESSION_SECRET_CHARS


def test_the_signing_key_is_the_secret_the_signatures_take() -> None:
    assert a_web_auth_config().signing_key == b"s" * MIN_SESSION_SECRET_CHARS


def test_the_secret_never_shows_up_in_the_configuration_it_belongs_to() -> None:
    """A configuration lands in logs and tracebacks; the secret must not."""
    assert "s" * MIN_SESSION_SECRET_CHARS not in repr(a_web_auth_config())


def test_names_default_to_the_conventional_ones() -> None:
    config = a_web_auth_config()

    assert config.session_cookie_name == DEFAULT_SESSION_COOKIE_NAME == "__Host-session_id"
    assert config.cookie_samesite == "strict"
    assert config.cookie_secure is True


def test_a_configuration_built_positionally_is_refused() -> None:
    positional_arguments = list(web_auth_config_arguments().values())

    with pytest.raises(TypeError, match="positional"):
        WebAuthConfig(*positional_arguments)  # pyright: ignore[reportCallIssue] -- positional on purpose


@pytest.mark.parametrize("value", [None, "none"])
def test_a_cross_site_cookie_samesite_is_refused_at_configuration_time(
    value: str | None,
) -> None:
    """COMPOSE-27"""
    with pytest.raises(WebAuthSettingError) as refusal:
        a_web_auth_config(cookie_samesite=value)

    assert refusal.value.field == "cookie_samesite"


@pytest.mark.parametrize("value", ["false", 0, None])
def test_a_cookie_secure_that_is_not_a_bool_is_refused_at_configuration_time(
    value: object,
) -> None:
    """COMPOSE-27"""
    with pytest.raises(WebAuthSettingError) as refusal:
        a_web_auth_config(cookie_secure=value)

    assert refusal.value.field == "cookie_secure"


LIFETIMES: dict[str, Callable[[object], object]] = {
    "idle_seconds": lambda seconds: SessionLifetime(
        seconds,  # pyright: ignore[reportArgumentType] -- not an int on purpose
        SESSION_ABSOLUTE_MAX_AGE_SECONDS,
    ),
    "absolute_max_age_seconds": lambda seconds: SessionLifetime(
        1,
        seconds,  # pyright: ignore[reportArgumentType] -- not an int on purpose
    ),
}


@pytest.mark.parametrize("lifetime", LIFETIMES)
@pytest.mark.parametrize("seconds", [True, 60.0, 1.5, "60", 0, -1])
def test_a_lifetime_other_than_a_positive_whole_number_of_seconds_is_refused_at_construction(
    lifetime: str,
    seconds: object,
) -> None:
    """COMPOSE-27"""
    field = lifetime.split()[-1]
    with pytest.raises(WebAuthSettingError) as refusal:
        LIFETIMES[lifetime](seconds)

    assert refusal.value.field == field
    assert str(seconds) not in refusal.value.rule


@pytest.mark.parametrize("lifetime", LIFETIMES)
def test_a_lifetime_of_one_second_is_accepted(lifetime: str) -> None:
    LIFETIMES[lifetime](1)


def test_a_cap_of_400_days_is_accepted() -> None:
    SessionLifetime(3600, 34_560_000)


def test_a_cap_beyond_400_days_is_refused_at_construction() -> None:
    """COMPOSE-27"""
    with pytest.raises(WebAuthSettingError) as refusal:
        SessionLifetime(3600, 34_560_001)

    assert refusal.value.field == "absolute_max_age_seconds"


def test_a_lifetime_idling_as_long_as_its_cap_is_accepted() -> None:
    SessionLifetime(43200, 43200)


def test_a_lifetime_idling_longer_than_its_cap_is_refused_naming_the_dependent_value() -> None:
    """COMPOSE-25, COMPOSE-27: `field` is the idle time and `rule` names the cap."""
    with pytest.raises(WebAuthSettingError) as refusal:
        SessionLifetime(3600, 1800)

    assert (refusal.value.field, "absolute_max_age_seconds" in refusal.value.rule) == (
        "idle_seconds",
        True,
    )


def test_an_ipv6_budget_prefix_is_refused_at_construction() -> None:
    with pytest.raises(TypeError, match="ipv6_budget_prefix"):
        a_web_auth_config(ipv6_budget_prefix=48)


@pytest.mark.parametrize("cookie_secure", [True, False])
def test_the_session_cookie_name_follows_cookie_secure_through_construction_and_replace(
    cookie_secure: bool,
) -> None:
    expected = DEFAULT_SESSION_COOKIE_NAME if cookie_secure else "session_id"
    opposite = a_web_auth_config(cookie_secure=not cookie_secure)

    built = a_web_auth_config(cookie_secure=cookie_secure)
    replaced = replace(opposite, cookie_secure=cookie_secure)

    assert built.session_cookie_name == expected
    assert replaced.session_cookie_name == expected


def test_a_session_cookie_name_of_the_hosts_own_is_refused_at_construction() -> None:
    with pytest.raises(TypeError, match="session_cookie_name"):
        a_web_auth_config(session_cookie_name="sid")


@pytest.mark.parametrize("removed_option", ["admin_role", "user_role"])
def test_a_role_option_is_refused_because_app_role_alone_names_the_roles(
    removed_option: str,
) -> None:
    with pytest.raises(TypeError, match=removed_option):
        a_web_auth_config(**{removed_option: "admin"})


def test_a_request_reads_the_configuration_installed_on_its_application() -> None:
    config = a_web_auth_config()
    app = FastAPI()
    install_the_gated_stack(app, config=config)

    @app.get("/config-secret-length")
    def config_secret_length(installed: WebAuthConfig = Depends(web_auth_config)) -> dict:
        return {"length": len(installed.signing_key)}

    with TestClient(app, base_url=HTTPS_TEST_SERVER) as client:
        assert client.get("/config-secret-length").json() == {
            "length": MIN_SESSION_SECRET_CHARS,
        }


def test_an_application_without_a_configuration_refuses_the_request() -> None:
    """Reading the deployment's facts is not optional. An application that
    never installed them must say so, because the alternative is auth
    machinery quietly deciding on defaults nobody chose."""
    app = FastAPI()

    @app.get("/config-secret-length")
    def config_secret_length(installed: WebAuthConfig = Depends(web_auth_config)) -> dict:
        return {"length": len(installed.signing_key)}

    with (
        TestClient(app, base_url=HTTPS_TEST_SERVER) as client,
        pytest.raises(RuntimeError, match="WebAuth"),
    ):
        client.get("/config-secret-length")


def test_the_configuration_cannot_be_changed_after_it_is_installed() -> None:
    """Every reader must see the same facts for the life of the process."""
    config = a_web_auth_config()

    with pytest.raises(AttributeError):
        config.cookie_secure = False  # pyright: ignore[reportAttributeAccessIssue] -- frozen on purpose

    assert replace(config, cookie_secure=False).cookie_secure is False


def test_an_empty_host_list_is_refused_naming_the_field_and_the_localhost_hint() -> None:
    """COMPOSE-27"""
    with pytest.raises(WebAuthSettingError) as refusal:
        a_web_auth_config(allowed_hosts_exact=frozenset())

    assert refusal.value.field == "allowed_hosts_exact"
    assert "localhost" in refusal.value.rule


def test_a_single_string_for_the_host_list_is_refused_naming_the_field() -> None:
    """COMPOSE-27"""
    with pytest.raises(WebAuthSettingError) as refusal:
        a_web_auth_config(allowed_hosts_exact="app.test")

    assert refusal.value.field == "allowed_hosts_exact"
    assert "app.test" not in str(refusal.value)


@pytest.mark.parametrize(
    "entry",
    [
        "",
        "*",
        "*.notes.example",
        ".*",
        "https://notes.example",
        "notes.example/path",
        "notes.example?x",
        "Notes.Example",
        "u@notes.example",
        "u:p@notes.example",
        "notes.example:",
        "notes.example:port",
        "notes.example:08443",
        "notes example",
        "notes.example\n",
        "[::1",
        "[nonsense]",
        "[v1.a:b]",
        "::1",
        5,
        None,
    ],
    ids=repr,
)
def test_an_allowed_host_no_origin_can_match_is_refused_naming_the_field(entry: object) -> None:
    """CSRF-12, CSRF-18, CSRF-19: an entry the origin check reads no `Origin` as, a host pattern
    included, would silently refuse every request from that host."""
    assert_refused_naming(
        "allowed_hosts_exact",
        lambda: a_web_auth_config(allowed_hosts_exact=frozenset({"notes.example", entry})),
    )


@pytest.mark.parametrize(
    "entry",
    [
        "notes.example",
        "notes.example:8443",
        "localhost:8000",
        "[::1]",
        "[::1]:8000",
        "[::ffff:102:304]",
        "127.0.0.1",
    ],
)
def test_an_allowed_host_an_origin_can_match_is_accepted(entry: str) -> None:
    """CSRF-19"""
    config = a_web_auth_config(allowed_hosts_exact=frozenset({entry}))

    assert config.allowed_hosts_exact == frozenset({entry})
