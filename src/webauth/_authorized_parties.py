"""The check that a value is the `AuthorizedParties` a bearer path takes."""

from __future__ import annotations

from webauth.policies import AuthorizedParties

__all__ = ["require_authorized_parties"]


def require_authorized_parties(authorized_parties: object) -> None:
    if not isinstance(authorized_parties, AuthorizedParties):
        raise TypeError("authorized_parties must be an AuthorizedParties")
