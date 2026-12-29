"""A complete `WebAuthConfig` and the session cookie a request carries, over no adapter."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from fastapi import Depends, FastAPI
from pydantic import SecretStr

from tests.support.rate_limit_arrangement import RecordingRateLimitBackend
from webauth.config import SessionLifetime, WebAuthConfig, web_auth_config
from webauth.cookies import sign_session_id

ALLOWED_HOST = "notes.example"
ALLOWED_ORIGIN = f"https://{ALLOWED_HOST}"
SAME_ORIGIN_REQUEST = {"origin": ALLOWED_ORIGIN, "sec-fetch-site": "same-origin"}
# The suite reaches its applications over https, as production does, so the
# cookie and header flags under test are the ones a deployment really sends.
HTTPS_TEST_SERVER = "https://testserver"
MIN_SESSION_SECRET_CHARS = 32
SESSION_ID = "session-1"
SESSION_IDLE_SECONDS = 3600
SESSION_ABSOLUTE_MAX_AGE_SECONDS = 86400
SEVEN_DAYS_SECONDS = 7 * 24 * 3600
THIRTY_DAYS_SECONDS = 30 * 24 * 3600


def web_auth_config_arguments() -> dict[str, Any]:
    """Every argument a complete configuration is built from."""
    return {
        "session_secret": SecretStr("s" * MIN_SESSION_SECRET_CHARS),
        "rate_limits": RecordingRateLimitBackend(),
        "allowed_hosts_exact": frozenset({ALLOWED_HOST}),
        "session_lifetime": SessionLifetime(
            idle_seconds=SESSION_IDLE_SECONDS,
            absolute_max_age_seconds=SESSION_ABSOLUTE_MAX_AGE_SECONDS,
        ),
    }


def a_web_auth_config(**overrides: Any) -> WebAuthConfig:
    """A complete configuration; a keyword replaces the field it names."""
    return WebAuthConfig(**{**web_auth_config_arguments(), **overrides})


SESSION_COOKIE_NAME = a_web_auth_config().session_cookie_name


def signed_without_bound(payload: str, secret: bytes) -> str:
    """``payload`` signed like a session cookie but never refused for its length."""
    signature = hmac.new(secret, b"session:" + payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{signature}"


def session_cookie_header(*cookie_values: str) -> str:
    """A Cookie header carrying the default session cookie once per value, in order."""
    return "; ".join(f"{SESSION_COOKIE_NAME}={value}" for value in cookie_values)


def a_signed_in_same_origin_request(config: WebAuthConfig) -> list[tuple[bytes, bytes]]:
    cookie = f"{config.session_cookie_name}={sign_session_id(SESSION_ID, config.signing_key)}"
    return [(b"sec-fetch-site", b"same-origin"), (b"cookie", cookie.encode())]


CONFIG_SECRET_LENGTH_PATH = "/config-secret-length"


def add_the_config_secret_length_route(app: FastAPI) -> None:
    """Add a route answering the length of the signing key the request's configuration holds."""

    @app.get(CONFIG_SECRET_LENGTH_PATH)
    def config_secret_length(installed: WebAuthConfig = Depends(web_auth_config)) -> dict[str, int]:
        return {"length": len(installed.signing_key)}
