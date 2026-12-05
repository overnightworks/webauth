"""The registration of one OpenID Connect client: its URLs, credentials and scopes."""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass

from pydantic import SecretStr

from webauth._setting_error import WebAuthSettingError, require_rule_kept
from webauth._validation import (
    is_scope_token_tuple,
    non_empty_string_rule,
    non_negative_whole_number_rule,
)
from webauth.https_client import is_https_url

__all__ = ["OPENID_SCOPE", "OidcClientConfig"]

OPENID_SCOPE = "openid"
_ENDPOINT_URL_FIELDS = (
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "jwks_url",
    "end_session_endpoint",
)
_APP_URL_FIELDS = ("redirect_uri", "post_logout_redirect_uri")
# The logout page posts to `end_session_endpoint`; the issuer then redirects to
# `post_logout_redirect_uri`; both are `form-action` sources: a plain host and optional port.
_FORM_TARGET_FIELDS = ("end_session_endpoint", "post_logout_redirect_uri")
PLAIN_AUTHORITY = re.compile(r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::\d+)?", re.ASCII)
# RFC 8252 sections 7.3 and 8.3: the loopback literals and localhost, which let the app's own
# URLs and the protected resource's `url` (`ProtectedResource`) take http.
# `urlsplit` lowercases the hostname and drops the brackets of an IPv6 literal.
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_URL_RULE = (
    "a host, a valid port if any, and no control character, space, credentials, query or fragment"
)


@dataclass(frozen=True, kw_only=True)
class OidcClientConfig:
    """One client registered at one issuer.

    `end_session_endpoint` is the issuer's logout page and
    `post_logout_redirect_uri` the app page it sends the browser back to; the
    issuer checks the latter against the client's registered post-logout URIs.
    Every URL names a host and carries no control character, space,
    credentials, query or fragment. The host of `end_session_endpoint` and
    `post_logout_redirect_uri` is letters, digits, `.` and `-`, or a bracketed IPv6 literal,
    so it can stand as a source in the logout page's policy. The issuer, the three endpoints and
    `jwks_url` are https, because the library connects to them or trusts what
    they sign. `redirect_uri` and `post_logout_redirect_uri` are only values
    the browser is sent to, so they may also be http when the host is exactly
    `localhost`, `127.0.0.1` or `[::1]`, for local and CI test stacks. Browsers
    differ in whether they keep a `Secure` cookie over http on a loopback host,
    so a stack that must work in each sets `cookie_secure=False` on its
    `WebAuthConfig`. `scopes` includes `openid`. `leeway_seconds` is a whole number of seconds
    from zero up.
    `authorization_response_iss_parameter_supported` says whether the issuer sends
    `iss` in every authorization response (RFC 9207); when it does, a callback
    without `iss` is refused. Its default is the RFC's default for an issuer that
    does not announce it.

    A refused value raises a `WebAuthSettingError` whose `field` is the refused parameter."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_url: str
    end_session_endpoint: str
    client_id: str
    client_secret: SecretStr
    redirect_uri: str
    post_logout_redirect_uri: str
    scopes: tuple[str, ...] = (OPENID_SCOPE,)
    leeway_seconds: int
    authorization_response_iss_parameter_supported: bool = False

    def __post_init__(self) -> None:
        self._check_urls()
        require_rule_kept("client_id", non_empty_string_rule(self.client_id))
        if (
            not isinstance(self.client_secret, SecretStr)
            or not self.client_secret.get_secret_value()
        ):
            raise WebAuthSettingError("client_secret", "must be a non-empty SecretStr")
        if not _is_scope_list_with_openid(self.scopes):
            raise WebAuthSettingError(
                "scopes", "must be a tuple of scope tokens that includes openid"
            )
        require_rule_kept(
            "leeway_seconds", non_negative_whole_number_rule(self.leeway_seconds, unit="seconds")
        )
        if not isinstance(self.authorization_response_iss_parameter_supported, bool):
            raise WebAuthSettingError(
                "authorization_response_iss_parameter_supported", "must be True or False"
            )

    def _check_urls(self) -> None:
        for name in _ENDPOINT_URL_FIELDS:
            require_endpoint_url(name, getattr(self, name))
        for name in _APP_URL_FIELDS:
            if not is_endpoint_or_loopback_http_url(getattr(self, name)):
                raise WebAuthSettingError(
                    name,
                    "must be an https URL, or an http URL whose host is"
                    f" localhost, 127.0.0.1 or [::1], naming {_URL_RULE}",
                )
        for name in _FORM_TARGET_FIELDS:
            if not PLAIN_AUTHORITY.fullmatch(urllib.parse.urlsplit(getattr(self, name)).netloc):
                raise WebAuthSettingError(name, "must name a plain host and optional port")


def require_endpoint_url(name: str, url: object) -> None:
    """Raises the `WebAuthSettingError` naming `name`, never `url`, unless `url` is an endpoint."""
    if not is_endpoint_url(url):
        raise WebAuthSettingError(name, f"must be an https URL naming {_URL_RULE}")


def is_endpoint_url(url: object) -> bool:
    return is_https_url(url) and "?" not in url and "#" not in url


def is_endpoint_or_loopback_http_url(url: object) -> bool:
    """An endpoint URL, or the same shape over http on a loopback host.

    The http form is judged by `is_https_url` with its scheme swapped, so the
    control character, space, credential and port guards stay in one place."""
    if is_endpoint_url(url):
        return True
    if not isinstance(url, str) or url[:5].lower() != "http:":
        return False
    try:
        host = urllib.parse.urlsplit(url).hostname
    except ValueError:
        return False
    return host in _LOOPBACK_HOSTS and is_endpoint_url(f"https:{url[5:]}")


def _is_scope_list_with_openid(scopes: object) -> bool:
    return is_scope_token_tuple(scopes) and OPENID_SCOPE in scopes
