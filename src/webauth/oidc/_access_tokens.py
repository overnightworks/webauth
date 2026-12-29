"""The judgement of an access token presented to the client or to a resource it names.

The functions take the `JwtVerifier` the relying party builds for the audience, so every
verifier shares the relying party's one key-set cache, and judge the `VerifiedClaims`
it answers: an RS256 `at+jwt` (RFC 9068) whose only audience is the one the caller
admits, whose `azp` an `AuthorizedParties` admits, with a `sub` and `groups` absent or a
list of strings. `client_id`, `jti` and `scope` are not read, except that a resource
token's `scope` must include the one the resource demands.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from webauth._validation import string_list_claim
from webauth.jwt_verification import RejectionReason
from webauth.jwt_verification._verifier import JwtVerifier, Rejected, VerifiedClaims
from webauth.oidc._token_endpoint import OidcRefusal, OidcRefusalReason
from webauth.ports import AgentFacts

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pydantic import JsonValue

    from webauth.admission import GroupPath
    from webauth.policies import AuthorizedParties

__all__ = [
    "VerifiedAccessToken",
    "group_paths",
    "names_another_audience",
    "verify_access_token",
    "verify_resource_token",
]

_AGENT_NAME_MAX_LENGTH = 64
_ACCESS_TOKEN_MEDIA_TYPES = frozenset({"at+jwt", "application/at+jwt"})


@dataclass(frozen=True)
class VerifiedAccessToken:
    """An access token that held: the issuer's `subject`, its full group paths, the
    `preferred_username` it carries, `None` when absent or not a string, and the agent's facts
    when the resource's agent group admitted it, `None` otherwise."""

    subject: str
    groups: tuple[str, ...]
    preferred_username: str | None = None
    agent: AgentFacts | None = None


def names_another_audience(refusal: OidcRefusal) -> bool:
    return refusal.token_rejection is RejectionReason.INVALID_AUDIENCE


def group_paths(claims: Mapping[str, JsonValue]) -> tuple[str, ...] | None:
    groups = string_list_claim(claims, "groups")
    return None if groups is None else tuple(groups)


def verify_access_token(
    verifier: JwtVerifier,
    access_token: str,
    authorized_parties: AuthorizedParties,
    *,
    client_id: str,
) -> VerifiedAccessToken | OidcRefusal:
    """The token `verifier` verified for the audience `client_id`, judged as a token
    presented to this client."""
    return _judged_access_token(
        verifier, access_token, authorized_parties, audience=client_id, client_id=client_id
    )


def verify_resource_token(
    verifier: JwtVerifier,
    access_token: str,
    authorized_parties: AuthorizedParties,
    *,
    client_id: str,
    resource_url: str,
    scope: str,
    agent_group: GroupPath,
    admits_client_audience: bool,
) -> VerifiedAccessToken | OidcRefusal:
    """The token `verifier` verified for the audience `resource_url`, judged as a token
    presented to that resource, which demands `scope`."""
    return _judged_access_token(
        verifier,
        access_token,
        authorized_parties,
        audience=resource_url,
        client_id=client_id,
        agent_group=agent_group,
        admits_client_audience=admits_client_audience,
        scope=scope,
    )


def _judged_access_token(
    verifier: JwtVerifier,
    access_token: str,
    authorized_parties: AuthorizedParties,
    *,
    audience: str,
    client_id: str,
    agent_group: GroupPath | None = None,
    admits_client_audience: bool = False,
    scope: str | None = None,
) -> VerifiedAccessToken | OidcRefusal:
    verified = _verify_access_jwt(verifier, access_token)
    if isinstance(verified, OidcRefusal):
        return verified
    judged = _access_token_profile(
        verified,
        authorized_parties,
        audience=audience,
        client_id=client_id,
        agent_group=agent_group,
        admits_client_audience=admits_client_audience,
    )
    lacks_scope = scope is not None and not _holds_scope(verified.claims, scope)
    if isinstance(judged, VerifiedAccessToken) and lacks_scope:
        return OidcRefusal(OidcRefusalReason.INSUFFICIENT_SCOPE)
    return judged


def _access_token_profile(
    token: VerifiedClaims,
    authorized_parties: AuthorizedParties,
    *,
    audience: str,
    client_id: str,
    agent_group: GroupPath | None = None,
    admits_client_audience: bool = False,
) -> VerifiedAccessToken | OidcRefusal:
    admitted_audiences = {(audience,)}
    if admits_client_audience is True and client_id != audience:
        admitted_audiences |= {
            (audience, client_id),
            (client_id, audience),
        }
    if token.subject is None or token.audiences not in admitted_audiences:
        return OidcRefusal(OidcRefusalReason.INVALID_ACCESS_CLAIM)
    groups = group_paths(token.claims)
    is_agent = groups is not None and agent_group is not None and agent_group.path in groups
    if not is_agent and not authorized_parties.admits(token.claims.get("azp")):
        return OidcRefusal(OidcRefusalReason.AUTHORIZED_PARTY_MISMATCH)
    if groups is None:
        return OidcRefusal(OidcRefusalReason.INVALID_ACCESS_CLAIM)
    agent = _agent_facts(token.claims) if is_agent else None
    if is_agent and agent is None:
        return OidcRefusal(OidcRefusalReason.INVALID_ACCESS_CLAIM)
    username = token.claims.get("preferred_username")
    return VerifiedAccessToken(
        subject=token.subject,
        groups=groups,
        preferred_username=username if isinstance(username, str) else None,
        agent=agent,
    )


def _verify_access_jwt(verifier: JwtVerifier, access_token: str) -> VerifiedClaims | OidcRefusal:
    outcome = verifier.verify(access_token, expected_media_types=_ACCESS_TOKEN_MEDIA_TYPES)
    if isinstance(outcome, Rejected):
        return OidcRefusal(OidcRefusalReason.ACCESS_TOKEN_REJECTED, token_rejection=outcome.reason)
    return outcome


def _agent_facts(claims: Mapping[str, object]) -> AgentFacts | None:
    owner, name = claims.get("agent_owner"), claims.get("agent_name")
    if not isinstance(owner, str) or not owner:
        return None
    if not isinstance(name, str) or not 1 <= len(name) <= _AGENT_NAME_MAX_LENGTH:
        return None
    return AgentFacts(owner, name) if name.isprintable() else None


def _holds_scope(claims: Mapping[str, object], scope: str) -> bool:
    granted = claims.get("scope")
    return isinstance(granted, str) and scope in granted.split(" ")
