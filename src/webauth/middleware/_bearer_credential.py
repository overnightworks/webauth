"""The bearer credential of a request, and the refusals that name why there is none."""

from __future__ import annotations

import re
from enum import Enum
from typing import TYPE_CHECKING, Final

from starlette.responses import JSONResponse

from webauth._bearer_admission import (
    ADMIN_REQUIRED_DETAIL,
    AUTHENTICATION_REQUIRED_DETAIL,
    PERSON_PATH_INSUFFICIENT_SCOPE,
)
from webauth.oidc._token_endpoint import ACCESS_TOKEN

if TYPE_CHECKING:
    from starlette.requests import HTTPConnection

__all__: list[str] = []

_AUTH_SCHEME: Final = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_ONE_CREDENTIAL: Final = re.compile(r" +([^ \t,]+)")
_BEARER_SCHEME: Final = "bearer"
_ACCESS_TOKEN_QUERY_PARAMETER: Final = "access_token"  # noqa: S105 - query parameter name not a credential


class BearerRefusal(Enum):
    """The cases the gate refuses, each with its status, challenge error and detail.

    The first four refuse a machine path, which names its realm; the first three and
    ``RESOURCE_INSUFFICIENT_SCOPE`` refuse the resource's entry point, which names its
    metadata and scope; on a person path ``INVALID_REQUEST`` and ``INVALID_TOKEN`` carry
    neither and ``NOT_A_MEMBER`` belongs to it alone; ``USERNAME_TAKEN`` answers it and the
    resource's creation of an agent's account.
    ``RESOURCE_NOT_ADMITTED`` is the entry point's answer to a token that holds but whose
    person is unknown or outside the required group; a new sign-in cannot change it, so it
    carries no challenge a client would answer with one.
    """

    NO_CREDENTIALS = (401, None, AUTHENTICATION_REQUIRED_DETAIL)
    INVALID_REQUEST = (401, "invalid_request", "Invalid request")
    INVALID_TOKEN = (401, "invalid_token", "Invalid token")
    INSUFFICIENT_SCOPE = (403, "insufficient_scope", ADMIN_REQUIRED_DETAIL)
    RESOURCE_INSUFFICIENT_SCOPE = (403, "insufficient_scope", "Insufficient scope")
    RESOURCE_NOT_ADMITTED = (403, None, "Access denied")
    NOT_A_MEMBER = (403, None, "No access")
    USERNAME_TAKEN = (403, None, "Login failed")

    def __init__(self, status_code: int, error: str | None, detail: str) -> None:
        self.status_code = status_code
        self.error = error
        self.detail = detail

    @property
    def case(self) -> str:
        return self.name.lower().replace("_", "-")

    def challenge(self, kind_parameters: tuple[str, ...]) -> str | None:
        if self is BearerRefusal.NOT_A_MEMBER:
            return PERSON_PATH_INSUFFICIENT_SCOPE
        parameters = list(kind_parameters)
        if self.error is not None:
            parameters.append(f'error="{self.error}"')
        return f"Bearer {', '.join(parameters)}" if parameters else None

    def response(self, kind_parameters: tuple[str, ...]) -> JSONResponse:
        challenge = self.challenge(kind_parameters)
        return JSONResponse(
            {"detail": self.detail},
            status_code=self.status_code,
            headers=None if challenge is None else {"WWW-Authenticate": challenge},
        )


def credential_of(request: HTTPConnection) -> str | BearerRefusal:
    """The bearer credential of the one ``Authorization`` line, or why there is none.

    The first rule that applies decides: no or empty value; repeated line; no
    auth-scheme; another scheme; not exactly one credential; a second method
    (``access_token`` in the query); not a b64token.
    """
    lines = request.headers.getlist("authorization")
    if len(lines) > 1:
        return BearerRefusal.INVALID_REQUEST
    value = lines[0].strip(" \t") if lines else ""
    if not value:
        return BearerRefusal.NO_CREDENTIALS
    scheme = _AUTH_SCHEME.match(value)
    if scheme is None:
        return BearerRefusal.INVALID_REQUEST
    if scheme.group().lower() != _BEARER_SCHEME:
        return BearerRefusal.NO_CREDENTIALS
    credential = _ONE_CREDENTIAL.fullmatch(value, scheme.end())
    if credential is None or _ACCESS_TOKEN_QUERY_PARAMETER in request.query_params:
        return BearerRefusal.INVALID_REQUEST
    if ACCESS_TOKEN.fullmatch(credential.group(1)) is None:
        return BearerRefusal.INVALID_TOKEN
    return credential.group(1)
