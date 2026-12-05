"""Verification of RS256 tokens signed by a remote issuer's published keys.

`JwtVerifier.verify` takes a raw compact JWS and answers `VerifiedClaims` or
`Rejected(reason)`. The caller names the issuer, the audiences it accepts, the
`KeySetCache` of the issuer's key set and the clock leeway; what a protocol demands of
the claims beyond signature, issuer, audience, time and a valid subject — an
ID token's nonce, a logout token's events — belongs to the caller, which reads
them from `VerifiedClaims.claims`.

PyJWT reads the token. This module bounds the token length and the header
segment before PyJWT parses anything, accepts an RS256-only header whose
`kid`, when present, is a bounded string, and lets PyJWT verify the
signature, audience and issuer; the time claims are checked here against the
injected wall clock, so leeway has one owner.

Signing keys come from the configured key-set URL through the injected fetch,
into a `KeySetCache`. Verifiers of one issuer that take the same cache share its
key set, its expiry, its refresh cooldown and its last refresh's outcome. A
fetched key set replaces the cached one only once every key in it is sound, so a
failed or poisoned refresh never evicts the last good set; that set expires one
hour after it was fetched, on the injected monotonic clock. Keys
published for another purpose — encryption, another algorithm or key type — are
passed over, not refused, because issuers such as Keycloak publish them beside
the signing keys. They do not count toward `_MAX_KEY_SET_KEYS`, which bounds the
RS256 verification keys, named or not, the only ones that cost key construction
and cache space. The size of the whole document is bounded by `MAX_KEY_SET_BYTES`, so
passed-over entries cost a few lookups each and nothing more. Each entry is
checked in this order: an object without a secret member, then RS256
eligibility, then the count, then the key itself.

A token without a `kid` member is read against the key set's only RS256
verification key, whether or not that key carries a `kid`; against several
eligible keys it is refused as `INVALID_KEY_ID`, as OIDC Core 10.1 requires.
An eligible key may lack `kid`; beside other eligible keys it is admitted but
unreachable, because a named `kid` looks up only named keys. An explicit
`"kid": null` is malformed, and a duplicate named `kid` is refused. A token
without `kid` triggers no refresh of its own, so a rotation of a sole key, or a
change between one and several keys, can stay unseen for up to that hour,
unless a token naming an unfamiliar `kid` triggers an earlier refresh
(OIDC Core 10.1.1: an unfamiliar `kid` is the rotation signal).

A token naming an unfamiliar `kid` triggers a refresh, but not on every such
token: a refresh is skipped for `KEY_SET_REFRESH_COOLDOWN_SECONDS` after the
last attempt and while another request is refreshing, except that a request
with no current key set waits for that refresh, at most
`KEY_SET_REFRESH_WAIT_SECONDS`, unless the last refresh attempt failed. The
refusal then depends on the last refresh attempt: `UNKNOWN_KEY_ID` when it
succeeded and the key set it fetched lacks the `kid`, `KEY_SET_UNAVAILABLE`
when it failed, because the `kid` may belong to a rotated key. A token that
passes the header checks while no current key set remains after the refresh
attempt is refused as `KEY_SET_UNAVAILABLE`.
"""

from __future__ import annotations

from webauth.jwt_verification._verifier import (
    KEY_SET_REFRESH_COOLDOWN_SECONDS,
    KEY_SET_REFRESH_WAIT_SECONDS,
    KeySetFetch,
    MonotonicClock,
    RejectionReason,
)

__all__ = [
    "KEY_SET_REFRESH_COOLDOWN_SECONDS",
    "KEY_SET_REFRESH_WAIT_SECONDS",
    "KeySetFetch",
    "MonotonicClock",
    "RejectionReason",
]
