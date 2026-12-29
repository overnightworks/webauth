"""A request reads the configuration the composition call installed on its application."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.requests import HTTPConnection

from tests.support.gated_stack_arrangement import install_the_gated_stack
from tests.support.web_auth_config_arrangement import (
    CONFIG_SECRET_LENGTH_PATH,
    HTTPS_TEST_SERVER,
    MIN_SESSION_SECRET_CHARS,
    a_web_auth_config,
    add_the_config_secret_length_route,
)
from webauth.config import installed_web_auth_config, web_auth_config

if TYPE_CHECKING:
    from collections.abc import Callable

    from webauth.config import WebAuthConfig

pytestmark = pytest.mark.integration


def _configuration_of_a_connection(app: FastAPI) -> WebAuthConfig:
    return web_auth_config(HTTPConnection({"type": "http", "app": app}))


_READERS = pytest.mark.parametrize(
    "read",
    [
        pytest.param(installed_web_auth_config, id="from-the-app"),
        pytest.param(
            _configuration_of_a_connection,
            id="from-a-connection",
        ),
    ],
)


def test_a_request_reads_the_configuration_installed_on_its_application() -> None:
    """COMPOSE-38: a route reads the installed configuration from its connection."""
    config = a_web_auth_config()
    app = FastAPI()
    install_the_gated_stack(app, config=config)

    add_the_config_secret_length_route(app)

    with TestClient(app, base_url=HTTPS_TEST_SERVER) as client:
        assert client.get(CONFIG_SECRET_LENGTH_PATH).json() == {
            "length": MIN_SESSION_SECRET_CHARS,
        }


@_READERS
def test_both_readers_answer_the_installed_configuration(
    read: Callable[[FastAPI], WebAuthConfig],
) -> None:
    """COMPOSE-38: the answer is the configuration the composition call installed."""
    config = a_web_auth_config()
    app = FastAPI()
    install_the_gated_stack(app, config=config)

    assert read(app) is config


@_READERS
def test_an_app_without_an_installed_configuration_raises(
    read: Callable[[FastAPI], WebAuthConfig],
) -> None:
    """COMPOSE-38: there is no configuration to answer with."""
    with pytest.raises(RuntimeError):
        read(FastAPI())
