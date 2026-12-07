"""A host's whole auth from one settings object: built before its routes, installed after the last.

``WebAuth.build`` checks every early value and builds the configuration and, for a host on an
OpenID Connect provider (its ``OidcSignIn``), the relying party and the admission the host's
routes take; ``auth.install(app, bearer=..., people=...)`` composes the library's middleware in
its one order, the sign-in routes and the people routes of such a host and the readers' handle on
the app. A host built with ``oidc=None`` proves who someone is itself and opens its sessions with
``webauth.sessions``. Neither call reads the environment or calls the issuer. ``web_auth_front``
serves several built apps behind one client-address writer and one request line.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, replace
from enum import Enum
from typing import TYPE_CHECKING

from starlette.middleware import Middleware

from webauth import _installed
from webauth._outage import tracked_transactions
from webauth._route_order import answer_ahead_of_the_routes_of_the_host
from webauth._setting_error import WebAuthSettingError, require_rule_kept
from webauth._validation import positive_whole_number_rule
from webauth.admission import NoAdmins
from webauth.https_client import fetch_key_set_over_https, fetch_provider_metadata_over_https
from webauth.languages import AppLanguages
from webauth.middleware import _bearer_gate, _stack
from webauth.middleware._client_address import front_entries
from webauth.middleware.bearer_gate import BearerGate
from webauth.oidc import OidcRelyingParty
from webauth.oidc_transport import post_token_request_over_https
from webauth.people import _routes as _people_routes
from webauth.proxies import TrustedProxies
from webauth.sign_in_routes import SignInPaths, _routes

if TYPE_CHECKING:
    from collections.abc import Callable

    from fastapi import FastAPI, Request, Response
    from starlette.types import ASGIApp

    from webauth.admission import AdmissionConfig
    from webauth.config import WebAuthConfig
    from webauth.middleware import SessionGate
    from webauth.oidc import OidcClientConfig, ProviderMetadataFetch, TokenRequestPost
    from webauth.policies import BodySizePolicy, CsrfPolicy, RateLimitPolicy, SecurityHeadersPolicy
    from webauth.ports import PersonHoldings, SessionTransaction, SignInTransaction
    from webauth.sign_in_routes import LogoutPageText, SignInRefusal

__all__ = [
    "IssuerCalls",
    "OidcSignIn",
    "ServedBehind",
    "SignInPages",
    "WebAuth",
    "WebAuthSettings",
    "WebAuthStores",
    "web_auth_front",
]


class ServedBehind(Enum):
    """The front an app is built for when it has none of its own.

    ``SHARED_FRONT``: one ``web_auth_front`` stands outside this app and every other app behind
    the same router, so the install places neither the client-address writer nor the request
    line.
    """

    SHARED_FRONT = "shared-front"


def web_auth_front(app: ASGIApp, *, trusted_proxies: TrustedProxies) -> ASGIApp:
    """Wrap ``app``, usually a router of several apps built with ``SHARED_FRONT``, in its front.

    The request line of logline is outermost and the client-address writer sits inside it, so the
    router's own answers and every child's lines carry the client ``trusted_proxies`` resolve.
    Serve every app built with ``SHARED_FRONT`` only through one such front; an app without it
    fails on its first request.
    """
    for entry in reversed(front_entries(trusted_proxies)):
        app = entry.cls(app, *entry.args, **entry.kwargs)
    return app


@dataclass(frozen=True, kw_only=True)
class WebAuthSettings:
    """The deployment facts of one app's auth, filled from the host's own environment.

    ``max_sessions`` is ``None`` for no cap, else a positive whole number of sessions per
    account. ``body_size`` and ``rate_limit`` name the library's defaults when ``None``.
    """

    config: WebAuthConfig
    max_sessions: int | None
    security_headers: SecurityHeadersPolicy
    csrf_origin: CsrfPolicy
    body_size: BodySizePolicy | None = None
    rate_limit: RateLimitPolicy | None = None
    languages: AppLanguages | None = None


@dataclass(frozen=True, kw_only=True)
class WebAuthStores:
    """The host's two transactions, over the same session data.

    ``sign_in`` serializes one sign-in; ``sessions`` is the entry ``current_user`` and
    ``authenticate_websocket`` read the session in.
    """

    sign_in: SignInTransaction
    sessions: SessionTransaction


@dataclass(frozen=True, kw_only=True)
class SignInPages:
    """What the host shows around the sign-in routes.

    ``refused`` answers a callback that ended without a session. ``logout_page_text`` is
    ``None`` exactly when ``oidc.sign_in_paths.logout`` is ``False``. ``ui_language`` names the
    language tag sent as ``ui_locales`` to the issuer, ``None`` sends none.
    """

    refused: Callable[[Request, SignInRefusal], Response]
    logout_page_text: Callable[[Request], LogoutPageText] | None
    ui_language: Callable[[Request], str | None]


@dataclass(frozen=True, kw_only=True)
class IssuerCalls:
    """The host's outbound dependencies on the issuer; the defaults are the HTTPS ones.

    ``post_token_request``, ``fetch_key_set`` and ``monotonic_clock`` are the relying party's.
    ``fetch_provider_metadata`` is the host's startup discovery fetch: the host passes it to
    ``discover_oidc_client_config``, and ``WebAuth.build`` never calls it.
    """

    post_token_request: TokenRequestPost = post_token_request_over_https
    fetch_key_set: Callable[[str], bytes] = fetch_key_set_over_https
    fetch_provider_metadata: ProviderMetadataFetch = fetch_provider_metadata_over_https
    monotonic_clock: Callable[[], float] = time.monotonic


@dataclass(frozen=True, kw_only=True)
class OidcSignIn:
    """What a host on an OpenID Connect provider hands ``WebAuth.build`` as ``oidc``.

    ``client`` is the host's ``OidcClientConfig``, discovered at startup or built by hand.
    ``sign_in_paths`` is the fleet's ``SignInPaths()`` unless the host switches a route off.
    ``keeps_id_token`` has no default: ``True`` stores the ID token as the logout hint, ``False``
    none. ``groups`` is the admission, ``pages`` what the host shows around the sign-in routes.
    ``issuer_calls`` is ``None`` for the HTTPS calls.
    """

    client: OidcClientConfig
    keeps_id_token: bool
    groups: AdmissionConfig
    pages: SignInPages
    sign_in_paths: SignInPaths = SignInPaths()
    issuer_calls: IssuerCalls | None = None


def _require_early_values(settings: WebAuthSettings, *, oidc: OidcSignIn | None) -> None:
    if oidc is not None:
        _require_early_oidc_values(oidc)
    if settings.max_sessions is not None:
        require_rule_kept(
            "settings.max_sessions",
            positive_whole_number_rule(settings.max_sessions, unit="sessions or None"),
        )


def _require_early_oidc_values(oidc: OidcSignIn) -> None:
    if oidc.groups.bound_issuer != oidc.client.issuer:
        raise WebAuthSettingError(
            "oidc.groups.bound_issuer", "must equal", peer="oidc.client.issuer"
        )
    if not _routes.logout_path_comes_with_page_text(
        oidc.sign_in_paths, oidc.pages.logout_page_text
    ):
        raise WebAuthSettingError(
            "oidc.pages.logout_page_text",
            "must be given exactly when",
            peer="oidc.sign_in_paths.logout",
        )


@dataclass(frozen=True)
class _BuiltOidc:
    """The host's ``OidcSignIn``, the relying party built from it and the sign-in paths as served:
    without a session gate there is no decision for the session probe to answer, so its route is
    switched off."""

    sign_in: OidcSignIn
    relying_party: OidcRelyingParty
    served_paths: SignInPaths


class _Permit:
    """What only ``WebAuth.build`` holds, so that ``WebAuth(...)`` is no way to make one."""


_PERMIT = _Permit()


class WebAuth:
    """The built auth of one app: ``build`` it before the routes, ``install`` it after the last.

    The handle exposes ``config`` and, on a host built with an ``OidcSignIn``, ``relying_party``
    and ``admission`` for the host's routes; without one they raise ``RuntimeError``. Until
    ``install`` has put it on the app, the first request that asks a reader for it raises
    ``RuntimeError``. A handle installs on one app, once: several apps behind one router are
    each built and installed once.
    """

    def __init__(
        self,
        permit: _Permit,
        *,
        settings: WebAuthSettings,
        stores: WebAuthStores,
        front: TrustedProxies | ServedBehind,
        gate: SessionGate | None,
        outside: tuple[Middleware, ...],
        inside: tuple[Middleware, ...],
        oidc: _BuiltOidc | None,
    ) -> None:
        self._settings = settings
        self._stores = stores
        self._front = front
        self._gate = gate
        self._outside = tuple(outside)
        self._inside = tuple(inside)
        self._oidc = oidc
        self._installed = False

    @classmethod
    def build(
        cls,
        settings: WebAuthSettings,
        *,
        oidc: OidcSignIn | None,
        stores: WebAuthStores,
        front: TrustedProxies | ServedBehind,
        gate: SessionGate | None = None,
        outside: tuple[Middleware, ...] = (),
        inside: tuple[Middleware, ...] = (),
    ) -> WebAuth:
        """Check every early value and, with ``oidc``, build the relying party; no outbound call,
        no environment.

        ``oidc`` has no default: an ``OidcSignIn``, or ``None`` for an app the operator ruled off
        the provider, which builds no relying party and mounts no sign-in route. ``outside`` and
        ``inside`` are tuples of Starlette ``Middleware`` records, outermost first. ``ValueError``
        (a ``WebAuthSettingError``) names the field of a refused value.
        """
        _require_early_values(settings, oidc=oidc)
        return cls(
            _PERMIT,
            settings=settings,
            stores=stores,
            front=front,
            gate=gate,
            outside=outside,
            inside=inside,
            oidc=None if oidc is None else _built_oidc(oidc, settings.config, gate=gate),
        )

    @property
    def relying_party(self) -> OidcRelyingParty:
        if self._oidc is None:
            raise _without_oidc("relying_party")
        return self._oidc.relying_party

    @property
    def config(self) -> WebAuthConfig:
        return self._settings.config

    @property
    def admission(self) -> AdmissionConfig:
        if self._oidc is None:
            raise _without_oidc("admission")
        return self._oidc.sign_in.groups

    def install(
        self, app: FastAPI, *, bearer: BearerGate | None, people: PersonHoldings | None
    ) -> None:
        """Place the stack, the sign-in routes, the people routes and the sessions entry the
        readers open on ``app``.

        Call it after the last route of the host. ``people`` is the host's ``PersonHoldings``, or
        ``None`` when the host has no people client: then the people routes do not exist.

        Outermost first: logline's request line and the client-address writer, both only when
        ``front`` is ``TrustedProxies`` (``SHARED_FRONT`` leaves them to ``web_auth_front``),
        ``outside``, the library's stack, ``inside``. A ``bearer`` that does not fit
        the early values or is given to a handle built with ``oidc=None`` raises a
        ``WebAuthSettingError``; so does a ``people`` that is not ``None`` for such a handle, for a
        ``bearer`` whose machine paths do not select both people routes, or for a login group that
        is not ``/apps/<name>``. A second install of the handle, on any app, or an app that already
        carries another ``WebAuth``'s stack, raises ``RuntimeError``. Both are refused before the
        app changes. Without OpenID Connect the install registers no route and derives no rule:
        the routes and policies are the host's. With it, the sign-in routes, the resource
        metadata route and the people routes answer ahead of every route the host added before.
        """
        if self._installed:
            raise RuntimeError(
                "This WebAuth is installed on an app already; build one WebAuth for each app.",
            )
        self._require_a_bearer_that_fits(bearer)
        people_routes = self._people_routes_that_fit(bearer, people)
        sign_in, sessions = tracked_transactions(self._stores.sign_in, self._stores.sessions)
        self._install_middleware(app, bearer, sessions, sign_in)
        self._installed = True
        installed = self._installed_record(sessions, sign_in)
        _installed.install_web_auth(app, installed)
        if self._oidc is not None:
            self._install_oidc_routes(app, self._oidc, sign_in, bearer)
        if people_routes is not None:
            people_routes.add_to(app, installed)

    def _install_middleware(
        self,
        app: FastAPI,
        bearer: BearerGate | None,
        sessions: SessionTransaction,
        sign_in: SignInTransaction,
    ) -> None:
        settings = self._settings
        built = self._oidc
        _stack.install_web_auth_middleware(
            app,
            security_headers=settings.security_headers,
            csrf_origin=settings.csrf_origin,
            body_size=settings.body_size,
            rate_limit=settings.rate_limit,
            session_gate=self._gate,
            trusted_proxies=self._front if isinstance(self._front, TrustedProxies) else None,
            outside=self._outside,
            inside=self._inside,
            binding=_stack.HandleBinding(
                sessions=sessions,
                oidc=None
                if built is None
                else _stack.OidcBinding(
                    sign_in_paths=built.served_paths,
                    relying_party=built.relying_party,
                    admission=built.sign_in.groups,
                    sign_in=sign_in,
                    bearer_gate=bearer,
                ),
            ),
        )

    def _installed_record(
        self, sessions: SessionTransaction, sign_in: SignInTransaction
    ) -> _installed.InstalledWebAuth:
        return _installed.InstalledWebAuth(
            config=self._settings.config,
            sessions=sessions,
            sign_in=sign_in,
            max_sessions=self._settings.max_sessions,
            uses_oidc=self._oidc is not None,
            languages=self._settings.languages,
        )

    def _install_oidc_routes(
        self,
        app: FastAPI,
        built: _BuiltOidc,
        sign_in: SignInTransaction,
        bearer: BearerGate | None,
    ) -> None:
        oidc = built.sign_in
        routes_of_the_host = len(app.router.routes)
        _routes.install_sign_in_routes(
            app,
            paths=built.served_paths,
            relying_party=built.relying_party,
            admission=oidc.groups,
            transaction=sign_in,
            refused=oidc.pages.refused,
            keeps_id_token=oidc.keeps_id_token,
            logout_page_text=oidc.pages.logout_page_text,
            ui_language=oidc.pages.ui_language,
        )
        if bearer is not None and bearer.resource is not None:
            _bearer_gate.install_resource_metadata(app, bearer.resource, issuer=oidc.client.issuer)
        answer_ahead_of_the_routes_of_the_host(app, routes_of_the_host)

    def _require_a_bearer_that_fits(self, bearer: BearerGate | None) -> None:
        if bearer is None:
            return
        if self._oidc is None:
            raise WebAuthSettingError("bearer", "must not be given without", peer="oidc")
        if (
            bearer.machine_paths is not None
            and self._oidc.sign_in.groups.admin_group is NoAdmins.IN_THIS_APP
        ):
            raise WebAuthSettingError(
                "bearer.machine_paths",
                "must be None unless an admin group is named in",
                peer="oidc.groups.admin_group",
            )

    def _people_routes_that_fit(
        self, bearer: BearerGate | None, people: PersonHoldings | None
    ) -> _people_routes.PeopleRoutes | None:
        """The people routes over ``people``, or ``None`` without them; ``people`` that this handle
        cannot serve raises."""
        if people is None:
            return None
        if self._oidc is None:
            raise WebAuthSettingError("people", "must not be given without", peer="oidc")
        machine_paths = None if bearer is None else bearer.machine_paths
        return _people_routes.people_routes_of(
            people,
            machine_paths=None if machine_paths is None else machine_paths.paths,
            login_group=self._oidc.sign_in.groups.login_group,
        )


def _built_oidc(oidc: OidcSignIn, config: WebAuthConfig, *, gate: SessionGate | None) -> _BuiltOidc:
    calls = oidc.issuer_calls or IssuerCalls()
    relying_party = OidcRelyingParty(
        oidc.client,
        post_token_request=calls.post_token_request,
        fetch_key_set=calls.fetch_key_set,
        wall_clock=config.wall_clock,
        monotonic_clock=calls.monotonic_clock,
    )
    served_paths = (
        oidc.sign_in_paths if gate is not None else replace(oidc.sign_in_paths, session=False)
    )
    return _BuiltOidc(oidc, relying_party, served_paths)


def _without_oidc(name: str) -> RuntimeError:
    return RuntimeError(f"{name} is not available: this WebAuth was built with oidc=None.")
