"""The proof a service runs on the token an app presents as itself.

A service builds one `ServiceCallerCheck` per process from the facts it owns
(`ServiceIdentity`) and the apps it registered, and calls `person_caller` with
the bearer token of each request and the token of the person the app acts for.
The first fault is the refusal, in the order of `docs/host-contract.md` (the two
tokens' stages interleave: both verified before either is read); the host maps its
`CallerRefusal.refusal_class` to a wire code, recommended as 503 for `UNAVAILABLE`
(`KEY_SET_UNAVAILABLE`), 401 for `UNAUTHENTICATED` (`MISSING_TOKEN`, `TOKEN_REJECTED`,
`INVALID_SUBJECT`, `MALFORMED_GROUPS`) and 403 for `FORBIDDEN` (the rest). Policy stays
with the service: its groups, routing and wire codes.

Nothing taken from a token (subject, client id, groups, any claim) appears in a
repr, an error message or a log record of this module, which logs nothing.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING

from webauth._setting_error import WebAuthSettingError, require_rule_kept
from webauth._validation import (
    non_empty_string_rule,
    non_negative_whole_number_rule,
    string_list_claim,
)
from webauth.admission import AdmissionConfig, AppRole, app_role
from webauth.jwt_verification import (
    KEY_SET_REFRESH_WAIT_SECONDS,
    KeySetFetch,
    MonotonicClock,
    RejectionReason,
)
from webauth.jwt_verification._verifier import (
    JwtVerifier,
    KeySetCache,
    Rejected,
    VerifiedClaims,
    key_set_url_rule,
)
from webauth.ports import WallClock

if TYPE_CHECKING:
    from pydantic import JsonValue

__all__ = [
    "CallerRefusal",
    "CallerRefusalClass",
    "CallerRefusalReason",
    "PersonCaller",
    "Principal",
    "RegisteredApp",
    "ServiceCallerCheck",
    "ServiceIdentity",
]


@dataclass(frozen=True, kw_only=True)
class ServiceIdentity:
    """The deployment facts of one service: the issuer and its key-set URL, the
    audience that names the service, the realm role that marks a workload, the
    claim that holds groups and the clock leeway.

    ``jwks_url`` is left out of the repr: its path or query can carry a secret. A refused value
    raises a ``WebAuthSettingError`` naming its field, never the value."""

    issuer: str
    audience: str
    jwks_url: str = field(repr=False)
    workload_role: str
    group_claim: str
    leeway_seconds: int

    def __post_init__(self) -> None:
        require_rule_kept("issuer", non_empty_string_rule(self.issuer))
        require_rule_kept("audience", non_empty_string_rule(self.audience))
        require_rule_kept("jwks_url", key_set_url_rule(self.jwks_url))
        require_rule_kept("workload_role", non_empty_string_rule(self.workload_role))
        require_rule_kept("group_claim", non_empty_string_rule(self.group_claim))
        require_rule_kept(
            "leeway_seconds", non_negative_whole_number_rule(self.leeway_seconds, unit="seconds")
        )


@dataclass(frozen=True)
class RegisteredApp:
    """An app a service knows by name, with the admission its realm group grants."""

    app: str
    admission: AdmissionConfig

    def __post_init__(self) -> None:
        require_rule_kept("app", non_empty_string_rule(self.app))


@dataclass(frozen=True)
class Principal:
    """The verified identity: the issuer and subject of a token. Its repr shows neither."""

    issuer: str = field(repr=False)
    subject: str = field(repr=False)


@dataclass(frozen=True)
class PersonCaller:
    """An app acting for a person. Its repr shows ``app`` and ``role`` only.

    ``principal`` and ``groups`` are the person's."""

    app: str
    client_id: str = field(repr=False)
    principal: Principal = field(repr=False)
    groups: frozenset[str] = field(repr=False)
    role: AppRole


class CallerRefusalReason(StrEnum):
    """The refusals. `person_caller` checks them in the order of `docs/host-contract.md`."""

    MISSING_TOKEN = "missing-token"  # noqa: S105 - refusal reason not a credential
    KEY_SET_UNAVAILABLE = "key-set-unavailable"
    TOKEN_REJECTED = "token-rejected"  # noqa: S105 - refusal reason not a credential
    INVALID_SUBJECT = "invalid-subject"
    MALFORMED_GROUPS = "malformed-groups"
    NOT_A_WORKLOAD = "not-a-workload"
    UNBOUND_CLIENT = "unbound-client"
    UNREGISTERED_CLIENT = "unregistered-client"
    CLIENT_MISMATCH = "client-mismatch"
    SAME_SUBJECT = "same-subject"
    NOT_A_MEMBER = "not-a-member"


class CallerRefusalClass(StrEnum):
    """The kind of answer a refusal calls for; the host owns the wire code of each."""

    UNAUTHENTICATED = "unauthenticated"
    UNAVAILABLE = "unavailable"
    FORBIDDEN = "forbidden"


_UNAUTHENTICATED_REASONS = frozenset(
    {
        CallerRefusalReason.MISSING_TOKEN,
        CallerRefusalReason.TOKEN_REJECTED,
        CallerRefusalReason.INVALID_SUBJECT,
        CallerRefusalReason.MALFORMED_GROUPS,
    }
)


@dataclass(frozen=True)
class CallerRefusal:
    """Why a caller was refused; ``token_rejection`` is the verifier's reason
    exactly when ``reason`` is ``TOKEN_REJECTED``."""

    reason: CallerRefusalReason
    token_rejection: RejectionReason | None

    def __post_init__(self) -> None:
        if (self.reason is CallerRefusalReason.TOKEN_REJECTED) != (
            self.token_rejection is not None
        ):
            raise ValueError("token_rejection is set exactly when the reason is TOKEN_REJECTED")

    @property
    def refusal_class(self) -> CallerRefusalClass:
        """``UNAVAILABLE`` for ``KEY_SET_UNAVAILABLE``; ``UNAUTHENTICATED`` for a missing or
        unverifiable token, an absent subject or malformed groups; ``FORBIDDEN`` for every other
        reason."""
        if self.reason is CallerRefusalReason.KEY_SET_UNAVAILABLE:
            return CallerRefusalClass.UNAVAILABLE
        if self.reason in _UNAUTHENTICATED_REASONS:
            return CallerRefusalClass.UNAUTHENTICATED
        return CallerRefusalClass.FORBIDDEN


class ServiceCallerCheck:
    """Verifies the workload token of a caller for one service; one per process.

    ``registered_apps`` is keyed by workload client id and is copied. The one
    verifier accepts a token whose ``aud`` names the service among others. A registry that is not a
    non-empty mapping of client ids to ``RegisteredApp``, all bound to the identity's issuer,
    raises a ``WebAuthSettingError`` naming ``registered_apps``."""

    def __init__(
        self,
        identity: ServiceIdentity,
        *,
        registered_apps: Mapping[str, RegisteredApp],
        fetch_key_set: KeySetFetch,
        wall_clock: WallClock,
        monotonic_clock: MonotonicClock,
    ) -> None:
        _require_registry(registered_apps, identity.issuer)
        self._identity = identity
        self._registered_apps: Mapping[str, RegisteredApp] = MappingProxyType(dict(registered_apps))
        self._verifier = JwtVerifier(
            issuer=identity.issuer,
            audiences=(identity.audience,),
            key_set_cache=KeySetCache(
                jwks_url=identity.jwks_url,
                fetch_key_set=fetch_key_set,
                monotonic_clock=monotonic_clock,
                refresh_wait_seconds=KEY_SET_REFRESH_WAIT_SECONDS,
            ),
            leeway_seconds=identity.leeway_seconds,
            wall_clock=wall_clock,
        )

    def person_caller(
        self, workload_token: str | None, person_token: str | None
    ) -> PersonCaller | CallerRefusal:
        """The app that presented ``workload_token`` acting for the person of
        ``person_token``, or the first refusal.

        Both tokens are verified and read before any check that compares them or
        looks at the app, so a 401 or 503 never gives way to a 403."""
        verified_workload = self._verified(workload_token)
        if isinstance(verified_workload, CallerRefusal):
            return verified_workload
        verified_person = self._verified(person_token)
        if isinstance(verified_person, CallerRefusal):
            return verified_person
        workload_identity = self._identified(verified_workload)
        if isinstance(workload_identity, CallerRefusal):
            return workload_identity
        person_identity = self._identified(verified_person)
        if isinstance(person_identity, CallerRefusal):
            return person_identity
        workload = self._workload(verified_workload)
        if isinstance(workload, CallerRefusal):
            return workload
        if _authorized_party(verified_person.claims) != workload.client_id:
            return CallerRefusal(CallerRefusalReason.CLIENT_MISMATCH, None)
        if person_identity.principal.subject == workload_identity.principal.subject:
            return CallerRefusal(CallerRefusalReason.SAME_SUBJECT, None)
        admission = workload.registered.admission
        role = app_role(person_identity.groups, admission)
        if role is None:
            return CallerRefusal(CallerRefusalReason.NOT_A_MEMBER, None)
        return PersonCaller(
            app=workload.registered.app,
            client_id=workload.client_id,
            principal=person_identity.principal,
            groups=person_identity.groups,
            role=role,
        )

    def _verified(self, token: str | None) -> VerifiedClaims | CallerRefusal:
        if not token:
            return CallerRefusal(CallerRefusalReason.MISSING_TOKEN, None)
        verified = self._verifier.verify(token)
        if isinstance(verified, Rejected):
            return _verifier_refusal(verified.reason)
        return verified

    def _identified(self, verified: VerifiedClaims) -> _Identity | CallerRefusal:
        subject = verified.subject
        if subject is None:
            return CallerRefusal(CallerRefusalReason.INVALID_SUBJECT, None)
        groups = _groups(verified.claims, self._identity.group_claim)
        if groups is None:
            return CallerRefusal(CallerRefusalReason.MALFORMED_GROUPS, None)
        return _Identity(Principal(issuer=verified.issuer, subject=subject), groups)

    def _workload(self, verified: VerifiedClaims) -> _Workload | CallerRefusal:
        claims = verified.claims
        if not _has_role(claims, self._identity.workload_role):
            return CallerRefusal(CallerRefusalReason.NOT_A_WORKLOAD, None)
        client_id = _bound_client_id(claims)
        if client_id is None:
            return CallerRefusal(CallerRefusalReason.UNBOUND_CLIENT, None)
        registered = self._registered_apps.get(client_id)
        if registered is None:
            return CallerRefusal(CallerRefusalReason.UNREGISTERED_CLIENT, None)
        return _Workload(registered, client_id)


@dataclass(frozen=True)
class _Workload:
    registered: RegisteredApp
    client_id: str = field(repr=False)


@dataclass(frozen=True)
class _Identity:
    principal: Principal
    groups: frozenset[str]


def _require_registry(registered_apps: Mapping[str, RegisteredApp], issuer: str) -> None:
    if not registered_apps:
        raise WebAuthSettingError("registered_apps", "must be a non-empty mapping")
    for client_id, registered in registered_apps.items():
        if non_empty_string_rule(client_id) is not None:
            raise WebAuthSettingError(
                "registered_apps", "must key each app by a non-empty client id"
            )
        if registered.admission.bound_issuer != issuer:
            raise WebAuthSettingError(
                "registered_apps",
                "must hold only apps whose admission bound_issuer equals",
                peer="identity.issuer",
            )


def _verifier_refusal(reason: RejectionReason) -> CallerRefusal:
    if reason is RejectionReason.KEY_SET_UNAVAILABLE:
        return CallerRefusal(CallerRefusalReason.KEY_SET_UNAVAILABLE, None)
    return CallerRefusal(CallerRefusalReason.TOKEN_REJECTED, reason)


def _groups(claims: Mapping[str, JsonValue], group_claim: str) -> frozenset[str] | None:
    groups = string_list_claim(claims, group_claim)
    return None if groups is None else frozenset(groups)


def _has_role(claims: Mapping[str, JsonValue], role: str) -> bool:
    realm_access = claims.get("realm_access")
    if not isinstance(realm_access, dict):
        return False
    roles = realm_access.get("roles")
    return isinstance(roles, list) and role in roles


def _authorized_party(claims: Mapping[str, object]) -> str | None:
    authorized_party = claims.get("azp")
    if isinstance(authorized_party, str) and authorized_party:
        return authorized_party
    return None


def _bound_client_id(claims: Mapping[str, object]) -> str | None:
    authorized_party = _authorized_party(claims)
    if authorized_party is not None and claims.get("client_id") == authorized_party:
        return authorized_party
    return None
