"""The sign-in routes and their installer."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import StrEnum
from functools import partial
from typing import TYPE_CHECKING, Annotated, Final

import anyio.to_thread
from fastapi import FastAPI, Query, Request
from starlette.responses import RedirectResponse, Response

from webauth._account_provisioning import UsernameTakenSignal
from webauth._installed import installed_web_auth
from webauth._language_tag import language_tag_rule
from webauth._outage import session_store_unavailable_answer
from webauth._paths import same_app_path
from webauth._setting_error import require_rule_kept
from webauth._sign_in_paths import RETURN_PATH_QUERY_NAME, SignInPaths
from webauth.admission import AdmissionConfig, AdmissionRefusal
from webauth.config import WebAuthConfig, web_auth_config
from webauth.cookies._signed import take_pending_login
from webauth.oidc import OidcRefusal, OidcRefusalReason
from webauth.oidc._relying_party import callback_state
from webauth.oidc_login._steps import (
    AdmittedLogin,
    BackchannelLogoutResult,
    decide_admission,
    log_out,
    name_the_session_of,
    receive_backchannel_logout,
    start_login,
)
from webauth.ports import StoreUnavailableError
from webauth.sessions._opener import SignedIn, open_session_with

if TYPE_CHECKING:
    from collections.abc import Callable

    from starlette.types import Message, Receive, Scope, Send

    from webauth.cookies import PendingLogin
    from webauth.oidc import OidcRelyingParty
    from webauth.ports import SignInTransaction

__all__ = [
    "LogoutPageText",
    "RefusalPage",
    "SignInRefusal",
]

_LOGGER: Final = logging.getLogger(__name__)
_REFUSED_EVENT: Final = "sign_in.refused"
_COMPLETED_EVENT: Final = "sign_in.completed"
_SET_COOKIE = b"set-cookie"


@dataclass(frozen=True)
class LogoutPageText:
    """The words of the logout page and the language they are in, answered together.

    ``language`` is a BCP 47 tag written as the page's ``<html lang>``: subtags of 1 to 8
    ASCII letters or digits joined by hyphens, the first of 2 to 8 letters. Its shape is
    checked, not its registration, and anything else raises a ``WebAuthSettingError`` naming
    ``language``."""

    language: str
    button_label: str

    def __post_init__(self) -> None:
        require_rule_kept("language", language_tag_rule(self.language))


class RefusalPage(StrEnum):
    """Which of the host's two pages a refused sign-in shows."""

    NO_ACCESS = "no-access"
    LOGIN_FAILED = "login-failed"


@dataclass(frozen=True)
class SignInRefusal:
    """Why a sign-in ended without a session: no identity and no tokens, only the cause."""

    cause: OidcRefusal | AdmissionRefusal

    @property
    def page(self) -> RefusalPage:
        """``NO_ACCESS`` for a person who is not a member of the app; ``LOGIN_FAILED`` for
        every other cause, the setup errors (``FOREIGN_ISSUER``, ``USERNAME_TAKEN``) included."""
        if self.cause is AdmissionRefusal.NOT_A_MEMBER:
            return RefusalPage.NO_ACCESS
        return RefusalPage.LOGIN_FAILED


def install_sign_in_routes(
    app: FastAPI,
    *,
    paths: SignInPaths,
    relying_party: OidcRelyingParty,
    admission: AdmissionConfig,
    transaction: SignInTransaction,
    refused: Callable[[Request, SignInRefusal], Response],
    keeps_id_token: bool,
    logout_page_text: Callable[[Request], LogoutPageText] | None,
    ui_language: Callable[[Request], str | None],
) -> None:
    """Register the start and callback routes of the sign-in, the logout route, the back-channel
    logout route and the session probe on ``app``.

    The start route stores the pending login in its own signed cookie, with the ``next`` query value
    as the path to return to, and redirects (303) to the issuer. The callback clears exactly the
    pending cookie its state names and, once the transaction's exit returned, answers 303 to that
    return path, or to the app root when there is none, with the session cookie; the account's
    ``id`` is then the ``sub`` of the callback's request line. Every other answer is the host's
    ``refused`` hook's, which receives the cause and returns any ``Response``. Every callback answer
    sent after the pending cookie was selected carries its deletion, also the hook's, the 500 of a
    failure in the hook or in the transaction, and an answer that fails before it starts; a failure
    is then re-raised once that 500 is sent. A ``StoreUnavailableError`` is answered 503 with
    ``Retry-After`` and the same deletion, and is not re-raised. Nothing is sent after an answer
    has started.

    A callback names a usable state when it carries ``state`` exactly once,
    non-empty and decodable. Every refusal below comes before any token
    request. With a usable state, a malformed rest (a parameter named twice,
    one that does not decode, or a pair strict query parsing refuses, such as a
    trailing ``&`` or a name without ``=``) is refused to the hook as
    ``MALFORMED_CALLBACK`` when that state's cookie is genuine and
    ``STATE_MISMATCH`` otherwise. Without one, the same malformed rest is
    ``MALFORMED_CALLBACK`` and anything else ``STATE_MISMATCH``. A well-formed
    callback whose cookie is missing, forged, oversized, of an unknown version,
    duplicated or of another login is ``STATE_MISMATCH``.

    The logout route ends the session the request's cookie names and answers the page that
    ends the issuer's; ``logout_page_text`` is read per request: its label and ``<html lang>``.

    The module docstring holds the back-channel's answers.

    ``ui_language`` is called once per start request and
    its tag is sent as ``ui_locales``, ``None`` sends none, a non-tag raises ``ValueError``.
    ``keeps_id_token`` has no default: ``True`` stores the ID token as logout hint, ``False`` none.
    ``paths.logout`` and ``logout_page_text`` come together: a host without a logout route passes
    ``None`` for both.
    ``WebAuth.build`` has refused a value that breaks either.
    """
    routes = _SignIn(relying_party, admission, transaction, refused, keeps_id_token, ui_language)

    _register_routes(app, paths, routes, logout_page_text)


def logout_path_comes_with_page_text(
    paths: SignInPaths,
    logout_page_text: Callable[[Request], LogoutPageText] | None,
) -> bool:
    """Whether the logout path and the logout page text are both given or both ``None``."""
    return (paths.logout is None) == (logout_page_text is None)


def _register_routes(
    app: FastAPI,
    paths: SignInPaths,
    routes: _SignIn,
    logout_page_text: Callable[[Request], LogoutPageText] | None,
) -> None:
    def start(
        request: Request,
        return_path: Annotated[str | None, Query(alias=RETURN_PATH_QUERY_NAME)] = None,
    ) -> Response:
        return routes.start(request, return_path)

    def callback(request: Request) -> Response:
        return routes.callback(request)

    app.add_api_route(paths.start, start, methods=["GET"], include_in_schema=False)
    app.add_api_route(paths.callback, callback, methods=["GET"], include_in_schema=False)
    if paths.logout is not None and logout_page_text is not None:
        page_text = logout_page_text

        def logout(request: Request) -> Response:
            return routes.logout(request, page_text)

        app.add_api_route(paths.logout, logout, methods=["POST"], include_in_schema=False)
    if paths.session is not None:
        app.add_api_route(
            paths.session, _session_admitted, methods=["GET"], include_in_schema=False
        )
    if paths.backchannel_logout is not None:

        async def backchannel_logout(request: Request) -> Response:
            return await routes.backchannel_logout(request)

        app.add_api_route(
            paths.backchannel_logout,
            backchannel_logout,
            methods=["POST"],
            include_in_schema=False,
        )


def _session_admitted() -> Response:
    """The session probe: the session gate refused every request without an admitting session
    before this runs, so the answer is the admission itself."""
    return Response(status_code=204)


@dataclass(frozen=True)
class _SignIn:
    relying_party: OidcRelyingParty
    admission: AdmissionConfig
    transaction: SignInTransaction
    refused: Callable[[Request, SignInRefusal], Response]
    keeps_id_token: bool
    ui_language: Callable[[Request], str | None]

    def start(self, request: Request, return_to: str | None) -> Response:
        answer = Response(status_code=303)
        answer.headers["location"] = start_login(
            self.relying_party,
            request,
            answer,
            web_auth_config(request),
            return_to=return_to,
            ui_locales=self.ui_language(request),
        )
        return answer

    def logout(self, request: Request, page_text: Callable[[Request], LogoutPageText]) -> Response:
        try:
            text = page_text(request)
            return log_out(
                self.relying_party,
                request,
                web_auth_config(request),
                transaction=self.transaction,
                language=text.language,
                button_label=text.button_label,
            )
        except Exception as failure:
            return _RouteAnswer(Response(), failure, _plain_server_error)

    async def backchannel_logout(self, request: Request) -> Response:
        form_body = await request.body()
        try:
            result = await anyio.to_thread.run_sync(
                partial(
                    receive_backchannel_logout,
                    self.relying_party,
                    form_body,
                    request.headers.get("content-type"),
                    transaction=self.transaction,
                )
            )
        except Exception as failure:
            return _RouteAnswer(Response(), failure, _empty_bad_request, _empty_bad_request)
        if result is BackchannelLogoutResult.ACCEPTED:
            return Response()
        return _empty_bad_request()

    def callback(self, request: Request) -> Response:
        config = web_auth_config(request)
        state = callback_state(request.url.query)
        if isinstance(state, OidcRefusal):
            return self._refuse(request, state)
        carrier = Response()
        pending = take_pending_login(request, carrier, state, config)
        try:
            answer = self._answer(request, config, pending)
        except Exception as failure:
            return _RouteAnswer(carrier, failure, _plain_server_error)
        return _RouteAnswer(carrier, answer, _plain_server_error)

    def _answer(
        self,
        request: Request,
        config: WebAuthConfig,
        pending: PendingLogin | None,
    ) -> Response:
        if pending is None:
            return self._refuse(request, OidcRefusal(OidcRefusalReason.STATE_MISMATCH))
        identity = self.relying_party.complete_login(pending, request.url.query)
        if isinstance(identity, OidcRefusal):
            return self._refuse(request, identity)
        admitted = decide_admission(identity, admission=self.admission)
        if isinstance(admitted, AdmissionRefusal):
            return self._refuse(request, admitted)
        answer = RedirectResponse(
            same_app_path(request, pending.return_to) or _app_root(request),
            status_code=303,
        )
        try:
            signed_in = self._open_the_session_of(request, answer, config, admitted)
        except UsernameTakenSignal:
            return self._refuse(request, AdmissionRefusal.USERNAME_TAKEN)
        _LOGGER.info(_COMPLETED_EVENT, extra={"sub": signed_in.person_id})
        return answer

    def _open_the_session_of(
        self,
        request: Request,
        answer: Response,
        config: WebAuthConfig,
        admitted: AdmittedLogin,
    ) -> SignedIn:
        return open_session_with(
            request,
            answer,
            config,
            self.transaction,
            max_sessions=installed_web_auth(request.app).max_sessions,
            name_the_session=name_the_session_of(admitted, keeps_id_token=self.keeps_id_token),
        )

    def _refuse(self, request: Request, cause: OidcRefusal | AdmissionRefusal) -> Response:
        _LOGGER.info(_REFUSED_EVENT, extra=_refusal_fields(cause))
        return self.refused(request, SignInRefusal(cause))


def _refusal_fields(cause: OidcRefusal | AdmissionRefusal) -> dict[str, str]:
    if isinstance(cause, AdmissionRefusal):
        return {"reason": cause.value}
    fields = {"reason": cause.reason.value}
    if cause.token_rejection is not None:
        fields["token_rejection"] = cause.token_rejection.value
    if cause.idp_error is not None:
        fields["idp_error"] = cause.idp_error.value
    return fields


def _app_root(request: Request) -> str:
    return request.scope.get("root_path", "").rstrip("/") + "/"


def _plain_server_error() -> Response:
    return Response("Internal Server Error", status_code=500, media_type="text/plain")


def _empty_bad_request() -> Response:
    return Response(status_code=400)


class _RouteAnswer(Response):
    """A route's answer: ``outcome`` carrying the ``Set-Cookie`` headers of ``carrier``.
    A failure as the ``outcome``, or an answer that raises before it starts, is sent as the
    route's ``failure_answer`` with those headers and then raised, so no framework exception
    handler answers instead. A ``StoreUnavailableError`` is sent as the route's ``outage_answer``
    and not raised: the outage is already counted, and there is no traceback to log."""

    def __init__(
        self,
        carrier: Response,
        outcome: Response | Exception,
        failure_answer: Callable[[], Response],
        outage_answer: Callable[[], Response] = session_store_unavailable_answer,
    ) -> None:
        super().__init__()
        self._cookies = [header for header in carrier.raw_headers if header[0] == _SET_COOKIE]
        self._outcome = outcome
        self._failure_answer = failure_answer
        self._outage_answer = outage_answer

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if isinstance(self._outcome, Exception):
            await self._send_failure(self._outcome, scope, receive, send)
            return
        started = False

        async def send_with_cookies(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                message = {**message, "headers": [*message["headers"], *self._cookies]}
            await send(message)

        try:
            await self._outcome(scope, receive, send_with_cookies)
        except Exception as failure:
            if started:
                raise
            await self._send_failure(failure, scope, receive, send)

    async def _send_failure(
        self, failure: Exception, scope: Scope, receive: Receive, send: Send
    ) -> None:
        outage = isinstance(failure, StoreUnavailableError)
        answer = self._outage_answer() if outage else self._failure_answer()
        answer.raw_headers.extend(self._cookies)
        await answer(scope, receive, send)
        if not outage:
            raise failure
