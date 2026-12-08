"""A request reads the configuration the composition call installed on its application."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.support.gated_stack_arrangement import install_the_gated_stack
from tests.support.web_auth_config_arrangement import (
    CONFIG_SECRET_LENGTH_PATH,
    HTTPS_TEST_SERVER,
    MIN_SESSION_SECRET_CHARS,
    a_web_auth_config,
    add_the_config_secret_length_route,
)

pytestmark = pytest.mark.integration


def test_a_request_reads_the_configuration_installed_on_its_application() -> None:
    config = a_web_auth_config()
    app = FastAPI()
    install_the_gated_stack(app, config=config)

    add_the_config_secret_length_route(app)

    with TestClient(app, base_url=HTTPS_TEST_SERVER) as client:
        assert client.get(CONFIG_SECRET_LENGTH_PATH).json() == {
            "length": MIN_SESSION_SECRET_CHARS,
        }
