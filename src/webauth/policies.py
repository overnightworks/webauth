"""What the host application decides about its own requests.

The library owns the mechanism — one rate-limit budget per request, one CSRF
verdict, one body limit, one set of response headers — and knows nothing
about which paths a particular deployment serves. Each policy below carries
those answers as data: the application builds it at startup and hands it to
the middleware that reads it, so no middleware reaches for a settings
singleton or an application module of its own.
"""

from __future__ import annotations

import base64
import hashlib
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

from webauth._validation import (
    require_collection_not_one_string,
    require_method_tokens,
    require_positive_whole_number,
)

__all__ = [
    "AuthorizedParties",
    "BodySizePolicy",
    "BodySizeRule",
    "CacheControlRule",
    "ContentSecurityPolicyRule",
    "CspDirective",
    "CsrfPolicy",
    "PathRules",
    "PathShape",
    "PublicRule",
    "RateLimitBudget",
    "RateLimitPolicy",
    "RateLimitRule",
    "SecurityHeadersPolicy",
    "default_content_security_policy",
]


@dataclass(frozen=True)
class PathShape:
    """A path recognised by how it begins and how it ends."""

    starts_with: str
    ends_with: str

    def matches(self, path: str) -> bool:
        return path.startswith(self.starts_with) and path.endswith(self.ends_with)


@dataclass(frozen=True)
class PathRules:
    """The paths a rule selects, named exactly or by shape.

    Every webauth policy writes its paths as the application's router routes
    them: below the application's own ``root_path``, with the prefix of every
    mount between the policy and the route included. Under
    ``FastAPI(root_path="/app")`` the rule ``/api/admin/`` selects ``/api/admin/x``
    and ``/app/api/admin/x`` alike, and behind a server that delivers
    ``--root-path /app`` it selects ``/app/api/admin/x``. The prefix is
    stripped at a segment boundary, so ``/application/x`` stays whole. The
    rule ``/app/api/admin/`` selects none of them.
    """

    exact: frozenset[str] = frozenset()
    prefixes: tuple[str, ...] = ()
    shapes: tuple[PathShape, ...] = ()
    patterns: tuple[re.Pattern[str], ...] = ()

    def __post_init__(self) -> None:
        require_collection_not_one_string("PathRules.exact", self.exact, noun="path")

    def matches(self, path: str) -> bool:
        return (
            path in self.exact
            or path.startswith(self.prefixes)
            or any(shape.matches(path) for shape in self.shapes)
            or any(pattern.match(path) for pattern in self.patterns)
        )


@dataclass(frozen=True)
class AuthorizedParties:
    """The OAuth clients whose access tokens the host admits, by their ``azp``.

    ``client_ids`` is a non-empty ``frozenset`` of non-empty ``str``; a ``str``
    or a mutable ``set`` is refused with ``ValueError``. The value comes from
    the host's configuration.
    """

    client_ids: frozenset[str]

    def __post_init__(self) -> None:
        if (
            type(self.client_ids) is not frozenset
            or not self.client_ids
            or not all(isinstance(client_id, str) and client_id for client_id in self.client_ids)
        ):
            raise ValueError("client_ids must be a non-empty frozenset of non-empty strings")

    def admits(self, authorized_party: object) -> bool:
        """Whether a token's ``azp`` claim names one of the clients, exactly."""
        return isinstance(authorized_party, str) and authorized_party in self.client_ids


_BUDGET_NAME: Final = re.compile(r"[a-z][a-z0-9_-]*")


@dataclass(frozen=True)
class RateLimitBudget:
    """How many requests the budget ``name`` grants an address within its window.

    The name is part of the limiter key, so it holds none of the characters a
    key or a Redis pattern gives meaning to: ``:`` separates the name from the
    address, ``{}`` form Redis Cluster hash tags, ``*?[]`` are glob characters.
    ``max_requests`` and ``window_seconds`` are positive whole numbers; a window
    of zero would make the limiter admit every request.
    """

    name: str
    max_requests: int
    window_seconds: int

    def __post_init__(self) -> None:
        if not _BUDGET_NAME.fullmatch(self.name):
            raise ValueError(
                f"Rate-limit budget name {self.name!r} must start with a lowercase letter "
                "and hold only lowercase letters, digits, '-' and '_'.",
            )
        label = f"RateLimitBudget {self.name!r}"
        require_positive_whole_number(f"{label} max_requests", self.max_requests, unit="requests")
        require_positive_whole_number(
            f"{label} window_seconds",
            self.window_seconds,
            unit="seconds",
        )


@dataclass(frozen=True)
class RateLimitRule:
    """The budget the paths it names spend from."""

    paths: PathRules
    budget: RateLimitBudget


@dataclass(frozen=True)
class RateLimitPolicy:
    """Which budget each request spends from, and how large each budget is.

    A request spends from one budget. Separate budgets exist so one traffic
    pattern cannot starve another arriving from the same address.

    ``sign_in`` is the budget the installer spends on the sign-in paths ahead of
    ``rules``: 40 requests per 10 minutes, two for each complete sign-in. Its name,
    ``"sign-in"`` by default, is reserved: neither ``default`` nor a rule may carry it.
    """

    default: RateLimitBudget = RateLimitBudget("default", 600, 60)
    rules: tuple[RateLimitRule, ...] = ()
    exempt: PathRules = PathRules()
    sign_in: RateLimitBudget = RateLimitBudget("sign-in", 40, 600)
    _sign_in_paths: PathRules | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        names = [self.sign_in.name, self.default.name, *(rule.budget.name for rule in self.rules)]
        repeated = sorted({name for name in names if names.count(name) > 1})
        if repeated:
            raise ValueError(
                "Each rate-limit budget needs its own name, or one counter would carry "
                f"two windows; repeated: {', '.join(repeated)}.",
            )

    def is_exempt(self, path: str) -> bool:
        return self.exempt.matches(path)

    def budget_for(self, path: str) -> RateLimitBudget:
        """The one budget ``path`` spends from; the sign-in paths, then the first matching rule.

        A path no rule claims spends from the default budget -- fail closed, so
        an unrecognised route cannot slip through unlimited.
        """
        if self._sign_in_paths is not None and self._sign_in_paths.matches(path):
            return self.sign_in
        for rule in self.rules:
            if rule.paths.matches(path):
                return rule.budget
        return self.default


@dataclass(frozen=True)
class CsrfPolicy:
    """Which requests must prove they were made from this site.

    Every state-changing request is checked except ``exempt``, which lists
    sessionless server calls whose route authenticates the caller itself and
    must not act on the session cookie. A prefix matches literally, so it ends
    in ``/``.
    """

    exempt: PathRules = PathRules()

    def requires_same_origin(self, path: str) -> bool:
        return not self.exempt.matches(path)


@dataclass(frozen=True)
class BodySizeRule:
    """Routes whose request body may be larger than the default, and by how much."""

    paths: PathRules
    max_bytes: int
    methods: frozenset[str] | None = None
    """The upper-case HTTP methods the larger budget applies to, compared with the request's
    method as given; ``None`` means every method."""

    def __post_init__(self) -> None:
        require_method_tokens("BodySizeRule.methods", self.methods)

    def applies_to(self, path: str, method: str) -> bool:
        if self.methods is not None and method not in self.methods:
            return False
        return self.paths.matches(path)


@dataclass(frozen=True)
class PublicRule:
    """Paths the session gate lets through without a session."""

    paths: PathRules
    methods: frozenset[str] | None = None
    """The upper-case HTTP methods the rule opens, compared with the request's method as
    given; ``None`` means every method."""

    def __post_init__(self) -> None:
        require_method_tokens("PublicRule.methods", self.methods)

    def applies_to(self, path: str, method: str) -> bool:
        if self.methods is not None and method not in self.methods:
            return False
        return self.paths.matches(path)


@dataclass(frozen=True)
class BodySizePolicy:
    """How large a request body may be, by default and on the routes that differ."""

    default_max_bytes: int = 4 * 1024
    rules: tuple[BodySizeRule, ...] = ()
    start_send_seconds: float = 10.0
    """How long a response start may take to reach the server before the request fails."""

    def __post_init__(self) -> None:
        if not 0 < self.start_send_seconds < math.inf:
            raise ValueError("start_send_seconds must be positive and finite.")

    def max_bytes(self, path: str, method: str) -> int:
        """The budget for this request; the first matching rule wins."""
        for rule in self.rules:
            if rule.applies_to(path, method):
                return rule.max_bytes
        return self.default_max_bytes


_NO_STORE: Final = "no-store"


@dataclass(frozen=True)
class CacheControlRule:
    """The ``Cache-Control`` value the paths it names are answered with."""

    paths: PathRules
    value: str

    def __post_init__(self) -> None:
        _require_header_field_value("CacheControlRule.value", self.value)


@dataclass(frozen=True)
class ContentSecurityPolicyRule:
    """The ``Content-Security-Policy`` value the paths it names are answered with."""

    paths: PathRules
    value: str

    def __post_init__(self) -> None:
        _require_header_field_value("ContentSecurityPolicyRule.value", self.value)


_DEFAULT_PERMISSIONS_POLICY: Final = "camera=(), microphone=(), geolocation=(), display-capture=()"


@dataclass(frozen=True)
class SecurityHeadersPolicy:
    """The policy headers every response carries out of this deployment.

    ``permissions_policy`` replaces the whole header, so a host that records
    audio names every feature it still wants off, for example
    ``"camera=(), microphone=(self), geolocation=()"``. This policy, its
    ``content_security_policy`` and the ``value`` of a ``CacheControlRule`` or a
    ``ContentSecurityPolicyRule`` may hold visible ASCII, and space and tab only
    between visible characters; anything else, such as an empty value, a space
    or tab at either end, CR, LF, NUL, DEL or a non-ASCII character, is refused
    when the policy or the rule is built.
    """

    content_security_policy: str
    cache_control_rules: tuple[CacheControlRule, ...] = ()
    permissions_policy: str = _DEFAULT_PERMISSIONS_POLICY
    content_security_policy_rules: tuple[ContentSecurityPolicyRule, ...] = ()
    """Paths that answer their own policy instead of ``content_security_policy``."""

    def __post_init__(self) -> None:
        _require_header_field_value("content_security_policy", self.content_security_policy)
        _require_header_field_value("permissions_policy", self.permissions_policy)

    def cache_control(self, path: str) -> str | None:
        """What this path may be cached as; the first matching rule wins."""
        for rule in self.cache_control_rules:
            if rule.paths.matches(path):
                return rule.value
        return None

    def content_security_policy_for(self, path: str) -> str:
        """The policy this path is answered with; the first matching rule wins."""
        for rule in self.content_security_policy_rules:
            if rule.paths.matches(path):
                return rule.value
        return self.content_security_policy


class CspDirective(StrEnum):
    """The directives a host may extend, in the order the default policy writes them."""

    SCRIPT_SRC = "script-src"
    STYLE_SRC = "style-src"
    CONNECT_SRC = "connect-src"
    IMG_SRC = "img-src"
    MEDIA_SRC = "media-src"
    FONT_SRC = "font-src"
    MANIFEST_SRC = "manifest-src"
    WORKER_SRC = "worker-src"
    FRAME_SRC = "frame-src"
    FRAME_ANCESTORS = "frame-ancestors"
    FORM_ACTION = "form-action"


_BYTES_LIKE: Final = (bytes, bytearray, memoryview)
_SELF_KEYWORD: Final = "'self'"
_NONE_SOURCE: Final = "'none'"
_DEFAULT_SOURCES: Final[Mapping[CspDirective, tuple[str, ...]]] = {
    CspDirective.SCRIPT_SRC: (_SELF_KEYWORD,),
    CspDirective.STYLE_SRC: (_SELF_KEYWORD,),
    CspDirective.CONNECT_SRC: (_SELF_KEYWORD,),
    CspDirective.IMG_SRC: (_SELF_KEYWORD, "data:", "blob:"),
    CspDirective.MEDIA_SRC: (_SELF_KEYWORD, "blob:"),
    CspDirective.FONT_SRC: (_SELF_KEYWORD,),
    CspDirective.MANIFEST_SRC: (_SELF_KEYWORD,),
    CspDirective.WORKER_SRC: (_SELF_KEYWORD,),
    CspDirective.FRAME_SRC: (_NONE_SOURCE,),
    CspDirective.FRAME_ANCESTORS: (_NONE_SOURCE,),
    CspDirective.FORM_ACTION: (_SELF_KEYWORD,),
}

_BASE64_VALUE: Final = r"[A-Za-z0-9+/\-_]+={0,2}"
_BARE_HASH: Final = re.compile(rf"sha(?:256|384|512)-{_BASE64_VALUE}", re.ASCII | re.IGNORECASE)
_SOURCE_TOKEN: Final = re.compile(r"[\x21-\x2b\x2d-\x3a\x3c-\x7e]+")
_HEADER_FIELD_VALUE: Final = re.compile(r"[\x21-\x7e](?:[\t\x20-\x7e]*[\x21-\x7e])?")
_FIXED_DIRECTIVES: Final = ("default-src 'none'", "base-uri 'self'")


def _require_authorized_parties(authorized_parties: object) -> None:
    if not isinstance(authorized_parties, AuthorizedParties):
        raise TypeError("authorized_parties must be an AuthorizedParties")


def _require_header_field_value(name: str, value: str) -> None:
    if not _HEADER_FIELD_VALUE.fullmatch(value):
        raise ValueError(
            f"{name} must be visible ASCII with space and tab only between visible "
            "characters, and not empty: any other value either breaks every response "
            "it is sent on or enforces nothing.",
        )


def _require_source_list(owner: str, sources: object) -> Sequence[str]:
    require_collection_not_one_string(owner, sources, noun="source")
    if isinstance(sources, _BYTES_LIKE) or not isinstance(sources, Sequence):
        raise TypeError(
            f"{owner}: sources must be a sequence of str, not {type(sources).__name__}.",
        )
    for source in sources:
        if not isinstance(source, str):
            raise TypeError(f"{owner}: a source must be a str, not {type(source).__name__}.")
    return sources


def _inline_text_hash(text: str) -> str:
    """The bare hash source (``sha256-<base64>``) that admits ``text`` as inline script or style."""
    return f"sha256-{base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()}"


def _validated_hash(script_hash: str) -> str:
    if not _BARE_HASH.fullmatch(script_hash):
        raise ValueError(
            f"{CspDirective.SCRIPT_SRC}: {script_hash!r} is not a bare sha256-, sha384- or "
            "sha512- hash with a base64 value.",
        )
    return f"'{script_hash}'"


def _validated_source(directive: CspDirective, source: str) -> str:
    if not _SOURCE_TOKEN.fullmatch(source):
        raise ValueError(
            f"{directive}: {source!r} must be one token of printable ASCII without "
            "space, ';' or ','.",
        )
    return source


def _validated_additions(
    added_sources: Mapping[CspDirective, Sequence[str]] | None,
) -> dict[CspDirective, tuple[str, ...]]:
    if added_sources is None:
        return {}
    if not isinstance(added_sources, Mapping):
        raise TypeError(f"added_sources must be a Mapping, not {type(added_sources).__name__}.")
    additions: dict[CspDirective, tuple[str, ...]] = {}
    for directive, sources in added_sources.items():
        if not isinstance(directive, CspDirective):
            raise TypeError(f"added_sources keys must be CspDirective members, not {directive!r}.")
        additions[directive] = tuple(
            _validated_source(directive, source)
            for source in _require_source_list(directive, sources)
        )
    return additions


def _source_list(
    directive: CspDirective,
    quoted_hashes: tuple[str, ...],
    additions: tuple[str, ...],
) -> str:
    defaults = _DEFAULT_SOURCES[directive]
    if additions and defaults == (_NONE_SOURCE,):
        defaults = ()
    hashes = quoted_hashes if directive is CspDirective.SCRIPT_SRC else ()
    return " ".join(dict.fromkeys((*defaults, *hashes, *additions)))


def default_content_security_policy(
    script_hashes: Sequence[str] = (),
    *,
    added_sources: Mapping[CspDirective, Sequence[str]] | None = None,
) -> str:
    """Nothing loads unless this origin serves it, and no page may frame it.

    Forms post only to this origin and a ``<base>`` may point only at it.
    Scripts, styles, connections, fonts, manifests and workers load from
    ``'self'``, images also from ``data:`` and ``blob:``, media also from
    ``blob:``, and ``frame-src`` and ``frame-ancestors`` are ``'none'``. Every kind of resource
    the policy does not name falls back to ``default-src 'none'`` and loads
    from nowhere, not even this origin.

    The default holds no host fact. Inline scripts a build emits into its own
    document are admitted by bare hash (``sha256-<base64>``), which this function
    quotes. A host adds its own sources per directive in ``added_sources`` as
    complete source expressions: keywords, nonces and hashes in their quotes,
    hosts and schemes bare. A non-empty addition to ``frame-src`` or ``frame-ancestors``
    replaces its ``'none'``, while an addition to ``form-action`` extends its ``'self'``.
    Under a ``frame-ancestors`` addition that names a framer the middleware sends no
    ``X-Frame-Options``, which ``frame-ancestors`` obsoletes; while ``frame-ancestors``
    allows no framer it sends ``DENY``.
    A source is one token of printable ASCII without space, ``;`` or ``,`` and
    is kept verbatim; anything else, and one string in place of a
    list of sources, is a ``ValueError`` and any other wrong type a
    ``TypeError``, raised before any policy is built. The library does not
    check that a token is a valid CSP source, so ``'selff'`` is emitted as
    written.

    A framework that writes style attributes needs ``'unsafe-inline'`` in
    ``style-src``; that is the host's choice, so the host names it. A form that
    posts to another origin, such as an issuer, names that origin in
    ``form-action``. Chromium and Safari also check ``form-action`` on the
    redirect that answers a submission and Firefox does not (see
    `MDN <https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/form-action>`_),
    so a form answered by a redirect to another origin adds that origin as
    well: the origin, not a path, because a path is ignored after a redirect.
    """
    quoted_hashes = tuple(
        _validated_hash(script_hash)
        for script_hash in _require_source_list(CspDirective.SCRIPT_SRC, script_hashes)
    )
    additions = _validated_additions(added_sources)
    directives = (
        f"{directive} {_source_list(directive, quoted_hashes, additions.get(directive, ()))}"
        for directive in CspDirective
    )
    return "; ".join((*_FIXED_DIRECTIVES, *directives))
