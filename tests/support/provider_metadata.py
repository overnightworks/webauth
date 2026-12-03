"""The discovery document an issuer publishes, and a JSON document of a chosen size."""

from __future__ import annotations

import json
from typing import Any

from webauth_testing import ABSENT, FakeIssuer

OPENID_CONNECT_PATH = "/protocol/openid-connect"
METADATA_LIMIT_BYTES = 64 * 1024


def a_provider_metadata(realm_issuer: str, /, **changes: Any) -> bytes:
    """The discovery document of the realm at `realm_issuer` as `FakeIssuer` serves it;
    `changes` replace or, with `ABSENT`, remove members."""
    document = json.loads(
        FakeIssuer(issuer=realm_issuer, client_id="unused").fetch_provider_metadata(
            f"{realm_issuer}/.well-known/openid-configuration"
        )
    )
    members = {**document, **changes}
    return json.dumps(
        {name: value for name, value in members.items() if value is not ABSENT}
    ).encode()


def a_json_object_of_bytes(size: int) -> bytes:
    """A valid JSON object of exactly `size` bytes."""
    frame = len(json.dumps({"padding": ""}))
    return json.dumps({"padding": "a" * (size - frame)}).encode()
