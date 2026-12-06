"""The bearer gate's middleware layer: it admits or refuses each request the policy selects."""

from __future__ import annotations

import logging
from enum import Enum, auto
from functools import partial
from typing import TYPE_CHECKING, Final

from logline import set_sub
from starlette.responses import JSONResponse

from webauth._account_provisioning import admit_resource_holder, admit_token_holder
from webauth._bearer_admission import (
    mark_person_path,
    record_bearer_admission,
)
from webauth._worker import on_worker
from webauth.admission import AdmissionRefusal, AppRole, app_role
from webauth.middleware._bearer_credential import BearerRefusal, credential_of
from webauth.middleware._refusal import RefusalMiddleware
from webauth.middleware._route_path import route_path
from webauth.middleware.bearer_gate import BearerGate
from webauth.oidc import OidcRefusal, OidcRefusalReason, VerifiedAccessToken
from webauth.oidc._relying_party import names_another_audience, token_exchange
from webauth.ports import BearerCaller

if TYPE_CHECKING:
    from collections.abc import Callable

    from fastapi import FastAPI
    from starlette.requests import Request
    from starlette.responses import Response
    from starlette.types import ASGIApp

    from webauth.admission import AdmissionConfig
    from webauth.middleware.bearer_gate import MachinePaths, PersonPaths, ProtectedResource
    from webauth.oidc import OidcRelyingParty
    from webauth.policies import AuthorizedParties, PathRules
    from webauth.ports import SignInTransaction

__all__: list[str] = []

_LOGGER: Final = logging.getLogger(__name__)
_REFUSED_EVENT: Final = "bearer.refused"
_MACHINE_CHALLENGE: Final = ('realm="admin"',)


class _Continue(Enum):
    """A marked route's request the resource does not decide: it goes on as if unmarked."""

    AS_UNMARKED = auto()


_REFUSAL_OF_ADMISSION: Final = {
    AdmissionRefusal.NOT_A_MEMBER: BearerRefusal.NOT_A_MEMBER,
    AdmissionRefusal.USERNAME_TAKEN: BearerRefusal.USERNAME_TAKEN,
}


class BearerGateMiddleware(RefusalMiddleware[BearerGate]):
    """Admit a request on a gated path only with a valid access token.

    Every request the paths select is verified from its own ``Authorization``
    header; the cookie, CSRF and the session gate decide nothing there. On a machine
    path only an admin's token passes and the caller is recorded for
    ``bearer_caller``. The resource's entry point is decided on every method, and a marked
    route on its method, before CSRF and the session gate: a refusal carries the challenge of
    its metadata, except a token that holds whose person is not admitted, which gets a plain
    403; an admitted agent is the capped person. On a person path a bearer
    credential is the account behind the token, recorded for the session readers; a request
    with no bearer credential is decided by the session as it is outside the gate. Every
    method is gated, HEAD and OPTIONS included. At ``session_probe``, the installer's session path,
    no bearer credential is read, whatever paths the policy selects.
    """

    def __init__(
        self,
        app: ASGIApp,
        policy: BearerGate,
        *,
        relying_party: OidcRelyingParty,
        admission: AdmissionConfig,
        sign_in: SignInTransaction,
        session_probe: PathRules,
    ) -> None:
        super().__init__(app, policy)
        self._session_probe = session_probe
        self._relying_party = relying_party
        self._admission = admission
        self._sign_in = sign_in
        resource = policy.resource
        self._resource_verifier = (
            None
            if resource is None
            else (
                relying_party.resource_token_verifier(
                    resource_url=resource.url,
                    scope=resource.scope,
                    authorized_parties=resource.authorized_parties,
                    agent_group=resource.agent_group,
                    admits_client_audience=resource.admits_client_audience,
                )
            )
        )

    async def _refusal(self, request: Request) -> Response | None:
        path = route_path(request.scope)
        if self._session_probe.matches(path):
            return None
        machine_paths = self._policy.machine_paths
        person_paths = self._policy.person_paths
        if machine_paths is not None and machine_paths.paths.matches(path):
            return await self._machine_refusal(request, machine_paths)
        resource = self._policy.resource
        verify = self._resource_verifier
        if resource is not None and verify is not None:
            on_entry_point = resource.entry_point_rule.matches(path)
            if on_entry_point or resource.marks(request.method, path):
                decided = await self._resource_refusal(
                    request,
                    resource,
                    verify,
                    on_marked_route=not on_entry_point,
                )
                if decided is not _Continue.AS_UNMARKED:
                    return decided
        if person_paths is not None and person_paths.paths.matches(path):
            mark_person_path(request)
            return await self._person_refusal(request, person_paths)
        return None

    async def _machine_refusal(
        self,
        request: Request,
        machine_paths: MachinePaths,
    ) -> Response | None:
        credential = credential_of(request)
        if isinstance(credential, BearerRefusal):
            return self._refused(credential, challenge=_MACHINE_CHALLENGE)
        verified = await self._verified(credential, machine_paths.authorized_parties)
        if isinstance(verified, OidcRefusal):
            return self._refused(
                BearerRefusal.INVALID_TOKEN, verified, challenge=_MACHINE_CHALLENGE
            )
        if app_role(verified.groups, self._admission) is not AppRole.ADMIN:
            return self._refused(BearerRefusal.INSUFFICIENT_SCOPE, challenge=_MACHINE_CHALLENGE)
        record_bearer_admission(request, BearerCaller(subject=verified.subject))
        return None

    async def _resource_refusal(
        self,
        request: Request,
        resource: ProtectedResource,
        verify: Callable[[str], VerifiedAccessToken | OidcRefusal],
        *,
        on_marked_route: bool,
    ) -> JSONResponse | _Continue | None:
        challenge = resource.challenge_parameters
        credential = credential_of(request)
        if isinstance(credential, BearerRefusal):
            if on_marked_route and credential is BearerRefusal.NO_CREDENTIALS:
                return _Continue.AS_UNMARKED
            return self._refused(credential, challenge=challenge)
        verified = await on_worker(partial(verify, credential))
        if isinstance(verified, OidcRefusal):
            if on_marked_route and names_another_audience(verified):
                return _Continue.AS_UNMARKED
            refusal = (
                BearerRefusal.RESOURCE_INSUFFICIENT_SCOPE
                if verified.reason is OidcRefusalReason.INSUFFICIENT_SCOPE
                else BearerRefusal.INVALID_TOKEN
            )
            return self._refused(refusal, verified, challenge=challenge)
        person = await on_worker(
            partial(
                admit_resource_holder,
                self._sign_in,
                verified,
                required_group=resource.required_group,
                admission=self._admission,
            ),
        )
        if isinstance(person, AdmissionRefusal):
            return self._refused(_REFUSAL_OF_ADMISSION[person])
        if person is None:
            return self._refused(BearerRefusal.RESOURCE_NOT_ADMITTED)
        record_bearer_admission(
            request,
            person,
            resource_method=request.method,
            token_exchange=partial(token_exchange, self._relying_party),
        )
        set_sub(request.scope, person.id)
        return None

    async def _person_refusal(
        self,
        request: Request,
        person_paths: PersonPaths,
    ) -> Response | None:
        credential = credential_of(request)
        if credential is BearerRefusal.NO_CREDENTIALS:
            return None
        if isinstance(credential, BearerRefusal):
            return self._refused(credential)
        verified = await self._verified(credential, person_paths.authorized_parties)
        if isinstance(verified, OidcRefusal):
            return self._refused(BearerRefusal.INVALID_TOKEN, verified)
        person = await on_worker(
            partial(
                admit_token_holder,
                self._sign_in,
                verified,
                admission=self._admission,
            ),
        )
        if isinstance(person, AdmissionRefusal):
            return self._refused(_REFUSAL_OF_ADMISSION[person])
        record_bearer_admission(request, person)
        set_sub(request.scope, person.id)
        return None

    async def _verified(
        self,
        credential: str,
        authorized_parties: AuthorizedParties,
    ) -> VerifiedAccessToken | OidcRefusal:
        return await on_worker(
            partial(
                self._relying_party.verify_access_token,
                credential,
                authorized_parties=authorized_parties,
            ),
        )

    def _refused(
        self,
        refusal: BearerRefusal,
        reason: OidcRefusal | None = None,
        *,
        challenge: tuple[str, ...] = (),
    ) -> JSONResponse:
        fields: dict[str, str] = {"reason": refusal.case}
        if reason is not None:
            fields["oidc_reason"] = reason.reason.value
            if reason.token_rejection is not None:
                fields["token_rejection"] = reason.token_rejection.value
        level = logging.INFO if refusal is BearerRefusal.NO_CREDENTIALS else logging.WARNING
        _LOGGER.log(level, _REFUSED_EVENT, extra=fields)
        return refusal.response(challenge)


def install_resource_metadata(app: FastAPI, resource: ProtectedResource, *, issuer: str) -> None:
    """Register ``GET`` of the resource's metadata path (RFC 9728) on ``app``: the resource,
    its one authorization server ``issuer`` and its one scope.

    Install it ahead of any catch-all route. ``WebAuth.install`` lists ``resource.public_rule`` in
    the session gate's public rules so a client without a session reads it.
    """
    document = {
        "resource": resource.url,
        "authorization_servers": [issuer],
        "scopes_supported": [resource.scope],
    }

    def metadata() -> dict[str, object]:
        return document

    app.add_api_route(resource.metadata_path, metadata, methods=["GET"], include_in_schema=False)
