"""The security-headers policy, driven through the composition call's stack."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.support.gated_stack_arrangement import install_the_gated_stack
from tests.support.session_store_arrangement import SessionRecordsInMemory
from tests.support.web_auth_config_arrangement import (
    a_web_auth_config,
)
from webauth.policies import (
    SecurityHeadersPolicy,
)

pytestmark = pytest.mark.integration


def _an_empty_answer() -> dict[str, str]:
    return {}


class TestSecurityHeadersPolicy:
    @pytest.mark.parametrize(
        ("policy", "expected"),
        [
            pytest.param(
                SecurityHeadersPolicy(content_security_policy="default-src 'none'"),
                "camera=(), microphone=(), geolocation=(), display-capture=()",
                id="without-the-field",
            ),
            pytest.param(
                SecurityHeadersPolicy(
                    content_security_policy="default-src 'none'",
                    permissions_policy="camera=(), microphone=(self), geolocation=()",
                ),
                "camera=(), microphone=(self), geolocation=()",
                id="with-microphone-for-this-origin",
            ),
            pytest.param(
                SecurityHeadersPolicy("default-src 'none'", ()),
                "camera=(), microphone=(), geolocation=(), display-capture=()",
                id="two-positional-arguments",
            ),
        ],
    )
    def test_every_response_answers_the_policy_permissions(
        self,
        policy: SecurityHeadersPolicy,
        expected: str,
    ) -> None:
        """STACK-07: the default header turns off display-capture with the other features."""
        app = FastAPI()
        app.get("/")(_an_empty_answer)
        install_the_gated_stack(
            app,
            config=a_web_auth_config(),
            sessions=SessionRecordsInMemory().in_transaction,
            security_headers=policy,
        )

        response = TestClient(app).get("/")

        assert response.headers["Permissions-Policy"] == expected
