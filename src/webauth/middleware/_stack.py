"""The one order the library's middleware runs in, installed by ``WebAuth.install``."""

from __future__ import annotations

import copy
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from starlette.middleware import Middleware

from webauth._own_policy import NO_STORE
from webauth._sign_in_paths import (
    backchannel_paths,
    no_store_paths,
    rate_limited_paths,
    session_paths,
    signed_out_get_paths,
    signed_out_post_paths,
)
from webauth.middleware._bearer_gate import BearerGateMiddleware
from webauth.middleware._body_size import BodySizeLimitMiddleware
from webauth.middleware._client_address import (
    FrontRequiredMiddleware,
    front_entries,
)
from webauth.middleware._csrf import CsrfOriginMiddleware
from webauth.middleware._path_refusal import PathRefusalMiddleware
from webauth.middleware._rate_limit import IpRateLimitMiddleware
from webauth.middleware._security_headers import SecurityHeadersMiddleware
from webauth.middleware._session_gate import SessionGateMiddleware
from webauth.middleware._store_outage import StoreOutageMiddleware
from webauth.middleware.bearer_gate import BearerGate
from webauth.middleware.session_gate import SessionGate
from webauth.policies import (
    BodySizePolicy,
    BodySizeRule,
    CacheControlRule,
    CsrfPolicy,
    PathRules,
    PublicRule,
    RateLimitPolicy,
    SecurityHeadersPolicy,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from starlette.applications import Starlette

    from webauth._sign_in_paths import SignInPaths
    from webauth.admission import AdmissionConfig
    from webauth.oidc import OidcRelyingParty
    from webauth.ports import SessionTransaction, SignInTransaction
    from webauth.proxies import TrustedProxies

__all__: list[str] = []

_BACKCHANNEL_MAX_BODY_BYTES = 32 * 1024


@dataclass(frozen=True, kw_only=True)
class OidcBinding:
    """What the OpenID Connect half of one ``WebAuth`` binds its middleware to: the sign-in paths,
    the relying party, the admission, the sign-in transaction and the bearer gate, which verifies
    with the relying party and so exists only here."""

    sign_in_paths: SignInPaths
    relying_party: OidcRelyingParty
    admission: AdmissionConfig
    sign_in: SignInTransaction
    bearer_gate: BearerGate | None


@dataclass(frozen=True, kw_only=True)
class HandleBinding:
    """What one ``WebAuth`` binds its middleware to: the sessions entry, and the OpenID Connect
    half unless the host built it with ``oidc=None``."""

    sessions: SessionTransaction
    oidc: OidcBinding | None


@dataclass(frozen=True, kw_only=True)
class _StackPolicies:
    """The policies the stack's middleware read, and the rule that selects the session probe,
    which the sign-in paths derive."""

    body_size: BodySizePolicy
    rate_limit: RateLimitPolicy
    csrf_origin: CsrfPolicy
    session_gate: SessionGate | None
    session_probe: PathRules


def _with_sign_in_rules(
    sign_in_paths: SignInPaths, policies: _StackPolicies, *, bearer_gate: BearerGate | None
) -> _StackPolicies:
    """The host's policies with the rules the sign-in paths derive put ahead of the host's own,
    and the public rule of the bearer gate's resource behind them, and the rule that selects the
    session probe, which both gates leave to the route."""
    sign_in_page = PathRules(exact=signed_out_get_paths(sign_in_paths))
    browser = PathRules(exact=rate_limited_paths(sign_in_paths))
    posted = signed_out_post_paths(sign_in_paths)
    backchannel = PathRules(exact=backchannel_paths(sign_in_paths))
    session_gate = policies.session_gate
    if session_gate is not None:
        public = (PublicRule(sign_in_page, methods=frozenset({"GET"})),)
        if posted:
            public += (PublicRule(PathRules(exact=posted), methods=frozenset({"POST"})),)
        resource = None if bearer_gate is None else bearer_gate.resource
        resource_public = () if resource is None else (resource.public_rule,)
        session_gate = replace(
            session_gate, public=(*public, *session_gate.public, *resource_public)
        )
    return _StackPolicies(
        body_size=replace(
            policies.body_size,
            rules=(
                BodySizeRule(backchannel, _BACKCHANNEL_MAX_BODY_BYTES, methods=frozenset({"POST"})),
                *policies.body_size.rules,
            ),
        ),
        rate_limit=replace(
            policies.rate_limit,
            _sign_in_paths=browser,
            exempt=replace(
                policies.rate_limit.exempt,
                exact={*policies.rate_limit.exempt.exact, *backchannel.exact},
            ),
        ),
        csrf_origin=replace(
            policies.csrf_origin,
            exempt=replace(
                policies.csrf_origin.exempt,
                exact={*policies.csrf_origin.exempt.exact, *backchannel.exact},
            ),
        ),
        session_gate=session_gate,
        session_probe=PathRules(exact=session_paths(sign_in_paths)),
    )


def _effective_security_headers(
    security_headers: SecurityHeadersPolicy, oidc: OidcBinding | None
) -> SecurityHeadersPolicy:
    """The host's policy, with the ``no-store`` rules the paths derive put ahead of the host's own:
    the machine paths' and the resource's first, then every sign-in route's. Without OpenID Connect
    the host's policy stands."""
    if oidc is None:
        return security_headers
    bearer_gate = oidc.bearer_gate
    no_store_rules: list[PathRules] = []
    if bearer_gate is not None and bearer_gate.machine_paths is not None:
        no_store_rules.append(bearer_gate.machine_paths.paths)
    if bearer_gate is not None and bearer_gate.resource is not None:
        no_store_rules.append(bearer_gate.resource.entry_point_rule)
    no_store_rules.append(PathRules(exact=no_store_paths(oidc.sign_in_paths)))
    return copy.replace(
        security_headers,
        cache_control_rules=(
            *(CacheControlRule(rules, NO_STORE) for rules in no_store_rules),
            *security_headers.cache_control_rules,
        ),
    )


def _library_middleware(
    *,
    security_headers: SecurityHeadersPolicy,
    body_size: BodySizePolicy | None,
    rate_limit: RateLimitPolicy | None,
    csrf_origin: CsrfPolicy,
    session_gate: SessionGate | None,
    binding: HandleBinding,
) -> list[Middleware]:
    """The middleware to install, outermost first, for the policies the host named, bound to the
    sessions entry and, with OpenID Connect, to the relying party, the admission and the sign-in
    transaction of its ``WebAuth``; ``security_headers`` is the effective policy
    ``_effective_security_headers`` derives."""
    oidc = binding.oidc
    policies = _StackPolicies(
        body_size=body_size or BodySizePolicy(),
        rate_limit=rate_limit or RateLimitPolicy(),
        csrf_origin=csrf_origin,
        session_gate=session_gate,
        session_probe=PathRules(),
    )
    if oidc is not None:
        policies = _with_sign_in_rules(oidc.sign_in_paths, policies, bearer_gate=oidc.bearer_gate)
    entries = [
        Middleware(SecurityHeadersMiddleware, policy=security_headers),
        Middleware(PathRefusalMiddleware),
        Middleware(BodySizeLimitMiddleware, policy=policies.body_size),
        Middleware(IpRateLimitMiddleware, policy=policies.rate_limit),
        Middleware(StoreOutageMiddleware),
    ]
    if oidc is not None and oidc.bearer_gate is not None:
        entries.append(
            Middleware(
                BearerGateMiddleware,
                policy=oidc.bearer_gate,
                relying_party=oidc.relying_party,
                admission=oidc.admission,
                sign_in=oidc.sign_in,
                session_probe=policies.session_probe,
            )
        )
    entries.append(Middleware(CsrfOriginMiddleware, policy=policies.csrf_origin))
    if policies.session_gate is not None:
        entries.append(
            Middleware(
                SessionGateMiddleware,
                policy=policies.session_gate,
                session_transaction=binding.sessions,
                session_probe=policies.session_probe,
            )
        )
    return entries


def _refuse_an_app_that_has_a_stack(app: Starlette) -> None:
    """Every stack this module installs begins with security headers, so a second handle on the
    same app, which the one install of each handle cannot see, finds the first one's."""
    if any(entry.cls is SecurityHeadersMiddleware for entry in app.user_middleware):
        raise RuntimeError(
            "The app already carries the stack of another WebAuth; install one WebAuth "
            "on each app.",
        )


def _add_outermost_first(app: Starlette, entries: Sequence[Middleware]) -> None:
    for entry in reversed(entries):
        app.add_middleware(entry.cls, *entry.args, **entry.kwargs)


def _front_middleware(
    trusted_proxies: TrustedProxies | None, security_headers: SecurityHeadersPolicy
) -> list[Middleware]:
    """The outermost entries: the request line and the writer for ``trusted_proxies``, or, for an
    app a shared front serves (``None``), the guard that refuses a request without that front."""
    if trusted_proxies is None:
        return [Middleware(FrontRequiredMiddleware, policy=security_headers)]
    return front_entries(trusted_proxies)


def install_web_auth_middleware(
    app: Starlette,
    *,
    security_headers: SecurityHeadersPolicy,
    csrf_origin: CsrfPolicy,
    body_size: BodySizePolicy | None,
    rate_limit: RateLimitPolicy | None,
    session_gate: SessionGate | None,
    trusted_proxies: TrustedProxies | None,
    outside: Sequence[Middleware],
    inside: Sequence[Middleware],
    binding: HandleBinding,
) -> None:
    """Install what ``WebAuth.install`` places, outermost first: logline's request line and the
    client-address writer, only with ``trusted_proxies`` (``None`` for an app a shared front
    serves: a guard refuses a request without that front instead), the host's ``outside`` entries,
    the library stack, the host's ``inside`` entries. An app that already carries a library stack,
    installed by another handle, is refused untouched.

    The library stack is security headers, path refusal, body size, rate limit, store outage,
    bearer gate, CSRF origin, session gate. Security headers sit outside everything so the
    library's own refusals carry them; the path refusal answers 400 to a control character before a
    rule or route reads the path; the body size limit refuses a body declared too large before it
    costs a rate-limit budget or a session lookup; the rate limit sits outside CSRF so a refused
    forgery spends budget; the store outage layer sits inside the rate limit and outside both gates,
    so a store that cannot be reached answers 503 wherever a gate, a host entry or a route meets it;
    the bearer gate sits inside the rate limit, so a machine request spends the same budget, and
    outside CSRF and the session gate, so neither decides a machine path by a cookie; the session
    gate sits inside all of them, so a request refused before admission never costs a session
    lookup and a forged state-changing request is refused before it renews a session.

    The rules the sign-in paths and the bearer gate's resource derive are put ahead of the host's
    own, so the first match is the derived one; the session gate also takes the session path, which
    no rule of the host opens. Without OpenID Connect nothing derives a rule and
    the stack holds no bearer gate: the host's policies are exactly the host's.
    """
    _refuse_an_app_that_has_a_stack(app)
    effective_security_headers = _effective_security_headers(security_headers, binding.oidc)
    entries = [
        *_front_middleware(trusted_proxies, effective_security_headers),
        *outside,
        *_library_middleware(
            security_headers=effective_security_headers,
            body_size=body_size,
            rate_limit=rate_limit,
            csrf_origin=csrf_origin,
            session_gate=session_gate,
            binding=binding,
        ),
        *inside,
    ]
    _add_outermost_first(app, entries)
