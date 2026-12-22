"""The session-gate middleware layer: it refuses a request without a live session."""

from __future__ import annotations

from functools import partial
from typing import TYPE_CHECKING

from logline import set_sub

from webauth._bearer_admission import bearer_admission
from webauth._paths import has_dot_segment
from webauth._worker import on_worker
from webauth.config import WebAuthConfig, web_auth_config
from webauth.dependencies import ConnectionRefusal, LoginRedirect
from webauth.dependencies._session_readers import (
    NO_CHOICES,
    GateAdmission,
    RowChoices,
    admit_session_with_choices,
    read_session_cookie,
    record_gate_admission,
    refusal_response,
)
from webauth.middleware._refusal import RefusalMiddleware
from webauth.middleware._route_path import route_path
from webauth.middleware.session_gate import SessionGate
from webauth.policies import PathRules
from webauth.ports import AuthenticatedUser

if TYPE_CHECKING:
    from starlette.requests import Request
    from starlette.responses import Response
    from starlette.types import ASGIApp

    from webauth.ports import SessionTransaction

__all__: list[str] = []


class SessionGateMiddleware(RefusalMiddleware[SessionGate]):
    """Refuse a request without a live session, and record who the others are.

    The decision is recorded for the request, so ``current_user`` and its
    dependants return it instead of admitting the session a second time. The admitted
    account's ``id`` goes on the request line as its ``sub``. At ``session_probe``, the installer's
    session path, no ``public`` or ``optional`` rule of the host opens the route and a refusal is
    the 401, never the ``login_redirect``.
    """

    def __init__(
        self,
        app: ASGIApp,
        policy: SessionGate,
        *,
        session_transaction: SessionTransaction,
        session_probe: PathRules,
    ) -> None:
        super().__init__(app, policy)
        self._session_transaction = session_transaction
        self._session_probe = session_probe

    async def _refusal(self, request: Request) -> Response | None:
        if bearer_admission(request) is not None:
            return None
        config = web_auth_config(request)
        reading = read_session_cookie(request, config)
        routed_path = route_path(request.scope)
        if self._is_public(routed_path, request.method):
            record_gate_admission(request, GateAdmission(config, reading, None))
            return None
        if isinstance(reading, ConnectionRefusal):
            return self._refused_or_passed(
                request, config, reading, reading, NO_CHOICES, routed_path
            )
        admitted = await on_worker(partial(self._admit, reading, config))
        if isinstance(admitted, ConnectionRefusal):
            return self._refused_or_passed(
                request, config, reading, admitted, NO_CHOICES, routed_path
            )
        user, choices = admitted
        return self._refused_or_passed(request, config, reading, user, choices, routed_path)

    def _refused_or_passed(
        self,
        request: Request,
        config: WebAuthConfig,
        reading: str | ConnectionRefusal,
        admission: AuthenticatedUser | ConnectionRefusal,
        choices: RowChoices,
        routed_path: str,
    ) -> Response | None:
        if isinstance(admission, ConnectionRefusal) and not self._is_optional(routed_path):
            return refusal_response(request, admission, self._login_redirect_at(routed_path))
        record_gate_admission(request, GateAdmission(config, reading, admission, choices))
        if isinstance(admission, AuthenticatedUser):
            set_sub(request.scope, admission.id)
        return None

    def _admit(
        self,
        session_id: str,
        config: WebAuthConfig,
    ) -> tuple[AuthenticatedUser, RowChoices] | ConnectionRefusal:
        with self._session_transaction() as sessions:
            return admit_session_with_choices(session_id, sessions=sessions, config=config)

    def _is_public(self, routed_path: str, method: str) -> bool:
        return (
            not has_dot_segment(routed_path)
            and not self._is_probe(routed_path)
            and any(rule.applies_to(routed_path, method) for rule in self._policy.public)
        )

    def _is_optional(self, routed_path: str) -> bool:
        return (
            not has_dot_segment(routed_path)
            and not self._is_probe(routed_path)
            and self._policy.optional.matches(routed_path)
        )

    def _login_redirect_at(self, routed_path: str) -> LoginRedirect | None:
        return None if self._is_probe(routed_path) else self._policy.login_redirect

    def _is_probe(self, routed_path: str) -> bool:
        return self._session_probe.matches(routed_path)
