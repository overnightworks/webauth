"""The bearer gate: hal's access token alone opens the host's machine paths, and on its
person paths is the account behind the token."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import partial
from typing import Final
from urllib.parse import urlsplit

from starlette.requests import HTTPConnection

from webauth._authorized_parties import require_authorized_parties
from webauth._bearer_admission import bearer_admission, raise_for_bearer_admission
from webauth._setting_error import WebAuthSettingError
from webauth._validation import is_method_token, is_scope_token_tuple
from webauth._worker import on_worker
from webauth.admission import GroupPath
from webauth.middleware._bearer_credential import credential_of
from webauth.oidc import ExchangedAccess, OidcRefusal
from webauth.oidc._client_config import PLAIN_AUTHORITY, is_endpoint_or_loopback_http_url
from webauth.policies import (
    AuthorizedParties,
    PathRules,
    PublicRule,
)
from webauth.ports import AuthenticatedUser, BearerCaller

__all__ = [
    "BearerGate",
    "MachinePaths",
    "MarkedRoute",
    "PersonPaths",
    "ProtectedResource",
    "bearer_caller",
    "exchanged_access_token",
    "is_resource_admission",
    "resource_person",
]

_METADATA_PREFIX: Final = "/.well-known/oauth-protected-resource"
_RESOURCE_PATH: Final = re.compile(r"(?:/[A-Za-z0-9._~-]+)+", re.ASCII)
_LITERAL_SEGMENT: Final = re.compile(r"[A-Za-z0-9._~-]+", re.ASCII)
_PARAMETER_SEGMENT: Final = re.compile(r"\{[A-Za-z_]\w*\}", re.ASCII)
_DOT_SEGMENTS: Final = frozenset({".", ".."})


@dataclass(frozen=True)
class MachinePaths:
    """The paths where a token is a machine's, and the clients allowed to hold it.

    ``paths`` are written as ``PathRules`` says. A token passes there only with an
    ``azp`` among ``authorized_parties``; a client listed here is not thereby
    admitted on the person paths. A ``WebAuthSettingError`` naming ``paths`` for no paths;
    ``TypeError`` for ``authorized_parties`` that is not an ``AuthorizedParties``.
    """

    paths: PathRules
    authorized_parties: AuthorizedParties

    def __post_init__(self) -> None:
        require_authorized_parties(self.authorized_parties)
        if self.paths == PathRules():
            raise WebAuthSettingError("paths", "must select at least one path")


@dataclass(frozen=True)
class PersonPaths:
    """The paths where a token is the person behind it, and the host's sign-in context.

    ``paths`` are written as ``PathRules`` says. A token passes there only with an
    ``azp`` among ``authorized_parties``; a client listed here is not thereby admitted
    on the machine paths. Each token request enters the ``stores.sign_in`` of the ``WebAuth`` the
    gate is installed with once, as a sign-in does, to find or create the account. A
    ``WebAuthSettingError`` naming ``paths`` for no paths; ``TypeError`` for ``authorized_parties``
    that is not an ``AuthorizedParties``.
    """

    paths: PathRules
    authorized_parties: AuthorizedParties

    def __post_init__(self) -> None:
        require_authorized_parties(self.authorized_parties)
        if self.paths == PathRules():
            raise WebAuthSettingError("paths", "must select at least one path")


def _is_resource_url(url: str) -> bool:
    parts = urlsplit(url)
    segments = parts.path.split("/")[1:]
    return (
        PLAIN_AUTHORITY.fullmatch(parts.netloc) is not None
        and _RESOURCE_PATH.fullmatch(parts.path) is not None
        and not _DOT_SEGMENTS & set(segments)
    )


def _is_template_segment(segment: str) -> bool:
    if _PARAMETER_SEGMENT.fullmatch(segment):
        return True
    return _LITERAL_SEGMENT.fullmatch(segment) is not None and segment not in _DOT_SEGMENTS


def _is_route_template(template: object) -> bool:
    if not isinstance(template, str):
        return False
    first, *segments = template.split("/")
    return first == "" and bool(segments) and all(map(_is_template_segment, segments))


@dataclass(frozen=True)
class MarkedRoute:
    """One operation of the host a protected resource's token may reach: a method and a path
    template.

    ``method`` is one upper-case HTTP method token. ``template`` is one or more
    ``/``-separated segments, each a literal of unreserved characters (RFC 3986, never ``.``
    or ``..``) or one ``{name}`` filling the whole segment: no converter, no partial
    parameter, no empty segment, no trailing slash. A request matches when its method equals
    ``method``, its route path has as many segments, each literal segment is equal, and each
    parameter is one non-empty segment other than ``.`` and ``..``; a decoded ``/`` reads as
    a longer path, so no parameter holds one. A ``WebAuthSettingError`` naming ``method`` or
    ``template`` for anything else.
    """

    method: str
    template: str

    def __post_init__(self) -> None:
        if not is_method_token(self.method):
            raise WebAuthSettingError("method", "must be one upper-case HTTP method token")
        if not _is_route_template(self.template):
            raise WebAuthSettingError(
                "template",
                "must be segments of unreserved characters or {name}, "
                "each after a slash, without a trailing slash",
            )

    def matches(self, method: str, path: str) -> bool:
        if method != self.method or not path.startswith("/"):
            return False
        template_segments = self.template.split("/")[1:]
        segments = path.split("/")[1:]
        return len(segments) == len(template_segments) and all(
            segment not in {"", *_DOT_SEGMENTS}
            if _PARAMETER_SEGMENT.fullmatch(template_segment)
            else segment == template_segment
            for segment, template_segment in zip(segments, template_segments, strict=True)
        )


@dataclass(frozen=True)
class ProtectedResource:
    """The resource a client finds by its URL and signs in to at the issuer.

    ``url`` is the resource's identifier and entry point: at its path the gate answers the
    challenge on every method. The metadata document sits at the path RFC 9728
    section 3.1 derives from it. ``scope`` is the one scope the challenge asks for and a token
    must hold. A token passes there only with an ``azp`` among ``authorized_parties``, which
    no other kind's parties extend, and groups that hold ``required_group`` or a path below it
    besides the admission's login group; a token whose groups hold ``agent_group`` as an exact
    element passes from any ``azp`` when it carries ``agent_owner`` and ``agent_name``, the realm
    alone deciding which clients can mint the resource's audience. The gate then looks the
    token's subject up in one entry of ``stores.sign_in``: for a token without the agent group a
    read, a person must have signed in once, admitted with the role ``"user"`` whatever role is
    stored; for one with it the account is created on its first admission and set to the kind
    ``AGENT``, and the agent is admitted with the role ``"user"`` and its ``AgentFacts``.
    ``TypeError`` for ``authorized_parties`` that is not an ``AuthorizedParties`` and for a
    ``required_group`` or ``agent_group`` that is not a ``GroupPath``. A ``WebAuthSettingError``
    naming ``url`` for a ``url`` that is not an https endpoint URL (or http on a loopback host,
    as for the app's own URLs) with a plain host, an optional port
    and a path of one or more segments of unreserved characters (RFC 3986), none being ``.`` or
    ``..``, without a trailing slash, and naming ``scope`` for a ``scope`` that is not one scope
    token. So the path needs no decoding and reads the same in a header, in the ASGI path and in
    a route.

    ``marked_routes`` are the host's operations, besides the entry point, that take the same
    token: on a request one of them matches, a bearer credential is checked as at the entry
    point and a token that holds is the capped person; without a bearer credential, and for a
    token whose audience is not ``url``, the request is decided as if unmarked. ``TypeError``
    for ``marked_routes`` that is not a ``frozenset`` of ``MarkedRoute``. The gate runs before
    routing, so a match must resolve to the host's marked operation: the host proves it.

    ``admits_client_audience`` is for an app that exchanges the token the resource admitted at the
    issuer, which exchanges only a token that names the exchanging client: the resource then
    admits a token whose audiences are ``url`` and the relying party's client id, in either
    order, besides one whose only audience is ``url``. It is ``False`` by default, ``TypeError``
    for anything but a ``bool``, and changes no machine or person path.
    """

    url: str
    scope: str
    required_group: GroupPath
    agent_group: GroupPath
    authorized_parties: AuthorizedParties
    marked_routes: frozenset[MarkedRoute] = frozenset()
    admits_client_audience: bool = False

    def __post_init__(self) -> None:
        require_authorized_parties(self.authorized_parties)
        if not isinstance(self.marked_routes, frozenset) or not all(
            isinstance(route, MarkedRoute) for route in self.marked_routes
        ):
            raise TypeError("ProtectedResource.marked_routes must be a frozenset of MarkedRoute")
        if not isinstance(self.admits_client_audience, bool):
            raise TypeError("ProtectedResource.admits_client_audience must be a bool")
        if not isinstance(self.required_group, GroupPath):
            raise TypeError("ProtectedResource.required_group must be a GroupPath")
        if not isinstance(self.agent_group, GroupPath):
            raise TypeError("ProtectedResource.agent_group must be a GroupPath")
        if not is_endpoint_or_loopback_http_url(self.url) or not _is_resource_url(self.url):
            raise WebAuthSettingError(
                "url",
                "must be an endpoint URL, or the same over http on a loopback host, with a plain"
                " host and a path of unreserved segments",
            )
        if not is_scope_token_tuple((self.scope,)):
            raise WebAuthSettingError("scope", "must be one scope token")

    @property
    def entry_point(self) -> str:
        """The path of ``url``."""
        return urlsplit(self.url).path

    @property
    def entry_point_rule(self) -> PathRules:
        return PathRules(exact=frozenset({self.entry_point}))

    def marks(self, method: str, path: str) -> bool:
        return any(route.matches(method, path) for route in self.marked_routes)

    @property
    def metadata_path(self) -> str:
        return f"{_METADATA_PREFIX}{self.entry_point}"

    @property
    def metadata_url(self) -> str:
        parts = urlsplit(self.url)
        return f"{parts.scheme}://{parts.netloc}{self.metadata_path}"

    @property
    def public_rule(self) -> PublicRule:
        """``GET`` of the metadata path, which a client without a session reads."""
        return PublicRule(
            PathRules(exact=frozenset({self.metadata_path})),
            methods=frozenset({"GET"}),
        )

    @property
    def challenge_parameters(self) -> tuple[str, ...]:
        return (f'resource_metadata="{self.metadata_url}"', f'scope="{self.scope}"')


@dataclass(frozen=True)
class BearerGate:
    """Which paths take hal's bearer access token, and whose tokens count.

    ``machine_paths``, ``resource`` and ``person_paths`` are the host's three kinds of
    path; each kind has its own authorized parties, and a path two
    kinds select belongs to the first of machine, resource, person. At the
    resource's entry point, and on a marked route when the request carries a bearer credential
    whose token does not belong to another audience, a token the resource's check refuses is
    answered 401, one without the resource's scope 403, and one that holds but whose person the
    resource does not admit a plain 403, each without any session; an admitted token is the
    capped person, recorded for ``resource_person`` and for this request's method alone. A
    marked route without a bearer credential, or with a token whose audience is not the
    resource, is decided as an unmarked path. On the other paths
    the token must come from the issuer of the ``WebAuth`` the gate is installed with, name its
    client as the only audience and carry an ``azp`` among the parties of the path's kind. At the
    entry point the only audience is the resource's URL or, with ``admits_client_audience``,
    exactly the URL and the relying party's client ID, and the parties are the resource's. A
    machine path also needs the admin group of the ``WebAuth``'s ``groups`` or a group below it.
    On a person path the token is the account behind its subject, admitted as a sign-in admits it.
    The relying party, the admission and the sign-in transaction are those of the ``WebAuth`` the
    gate is installed with. ``ValueError`` when the gate has no kind; ``WebAuth.install`` refuses
    machine paths for groups with ``NoAdmins`` (no token could pass there).
    """

    machine_paths: MachinePaths | None = None
    person_paths: PersonPaths | None = None
    resource: ProtectedResource | None = None

    def __post_init__(self) -> None:
        if self.machine_paths is None and self.person_paths is None and self.resource is None:
            raise ValueError(
                "the gate must name machine paths, a protected resource or person paths",
            )


def bearer_caller(connection: HTTPConnection) -> BearerCaller:
    """The caller the bearer gate admitted for this request: ``Depends(bearer_caller)``.

    Raises ``RuntimeError`` when no gate admitted a machine caller for this request:
    the gate is not installed or does not select this path as a machine path, the
    path is a person path (read ``current_user`` there), the connection is a
    WebSocket, the route runs in a sub-app below the gated path, or a middleware
    changed the ``Authorization`` header after admission. A forgotten gate never
    reads as a caller.
    """
    admission = bearer_admission(connection)
    caller = None if admission is None else admission.machine_caller
    if caller is None:
        raise RuntimeError(
            "The bearer gate admitted no caller for this request: install it with "
            "WebAuth.install(bearer=...) on the app that serves the "
            "route, and select the route's path as a machine path.",
        )
    return caller


def _resource_person_admitted(connection: HTTPConnection) -> AuthenticatedUser | None:
    """The capped person this request's resource admission holds, or ``None``."""
    admission = bearer_admission(connection)
    if admission is None or not admission.is_resource_admission:
        return None
    return admission.person


def resource_person(connection: HTTPConnection) -> AuthenticatedUser:
    """The capped person the resource admitted for this request, at its entry point or on one
    of its marked routes.

    Raises ``RuntimeError`` when the gate admitted no resource person for this request: the
    request is a session, person or machine request, the route runs in a sub-app, or a
    middleware changed the ``Authorization`` header or the method after admission. A
    forgotten gate never reads as a person.
    """
    person = _resource_person_admitted(connection)
    if person is None:
        raise RuntimeError(
            "The bearer gate admitted no resource person for this request: install it with "
            "WebAuth.install(bearer=...) on the app that serves the "
            "route, and read the person on the resource's entry point or marked route itself.",
        )
    return person


async def exchanged_access_token(
    connection: HTTPConnection, *, scopes: tuple[str, ...]
) -> ExchangedAccess | OidcRefusal:
    """The access token an RFC 8693 exchange of the token this request's resource admitted
    yields for ``scopes``, with the whole second it expires at; or why the issuer refused.

    The token goes to the token endpoint of the relying party whose gate admitted it, on a
    worker thread, and is neither returned nor stored. ``RuntimeError`` exactly where
    ``resource_person`` raises, and when the query gained an ``access_token`` after admission;
    then ``ValueError`` for ``scopes`` that are no non-empty tuple of RFC 6749 scope tokens.
    Nothing is posted in either case.
    """
    admitted = _resource_person_admitted(connection) is not None
    admission = bearer_admission(connection)
    credential = None if admission is None else credential_of(connection)
    if (
        not admitted
        or admission is None
        or admission.token_exchange is None
        or not isinstance(credential, str)
    ):
        raise RuntimeError(
            "The bearer gate admitted no resource token for this request: install it with "
            "WebAuth.install(bearer=...) on the app that serves the "
            "route, and exchange on the resource's entry point or marked route itself.",
        )
    return await on_worker(partial(admission.token_exchange, credential, scopes))


def is_resource_admission(connection: HTTPConnection) -> bool:
    """Whether the resource admitted this request as its capped person: true exactly when
    ``resource_person`` returns, at the entry point or on a marked route, with agent facts or
    without.

    False on a session, a person path's token, a machine request, a request without a
    credential, a WebSocket and in an app without a bearer gate. Raises ``RuntimeError``, as
    ``current_user`` does, where a bearer admission is recorded but no longer holds for this
    request: in a sub-app, and after the ``Authorization`` header or the method changed. It
    never raises to answer no.
    """
    if bearer_admission(connection) is None:
        raise_for_bearer_admission(connection)
        return False
    return _resource_person_admitted(connection) is not None
