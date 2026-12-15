"""The client and proxy the request-line tests arrange their requests through."""

from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi.testclient import TestClient

from tests.support.web_auth_config_arrangement import (
    HTTPS_TEST_SERVER,
)

if TYPE_CHECKING:
    from fastapi import FastAPI

TRUSTED_PEER = "172.16.0.9"
FORWARDED_CLIENT = "203.0.113.7"


def a_client_behind_the_proxy(app: FastAPI, *, peer: str = TRUSTED_PEER) -> TestClient:
    """A client of `app` connecting from `peer`, by default a proxy the configuration trusts."""
    return TestClient(app, base_url=HTTPS_TEST_SERVER, client=(peer, 55000), follow_redirects=False)
