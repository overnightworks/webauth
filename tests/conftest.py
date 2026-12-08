from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from tests.support.fake_issuer_scenario import Scenario
    from tests.support.jwt_issuer import IssuerScenario
    from tests.support.loopback_arrangement import LoopbackHttpsServer
    from tests.support.postgres_arrangement import PostgresHost

pytest.register_assert_rewrite("tests.support")


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def issuer() -> IssuerScenario:
    # Inline: a top-level import of tests.support would load it before register_assert_rewrite
    # and lose assertion rewriting.
    from tests.support.jwt_issuer import IssuerScenario
    from tests.support.oidc_arrangement import (
        ACCESS_TOKEN_NOW,
        FakeClock,
        FakeKeySetEndpoint,
        served_key_set,
    )

    endpoint = FakeKeySetEndpoint(served_key_set())
    return IssuerScenario(endpoint, FakeClock(float(ACCESS_TOKEN_NOW)), FakeClock(5_000.0))


@pytest.fixture
def scenario() -> Scenario:
    from tests.support.fake_issuer_scenario import Scenario

    return Scenario()


@pytest.fixture
def token_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[LoopbackHttpsServer]:
    from tests.support.loopback_arrangement import loopback_https_server

    with loopback_https_server(tmp_path, monkeypatch) as server:
        yield server


@pytest.fixture
def closed_port() -> Iterator[int]:
    from tests.support.loopback_arrangement import closed_loopback_port

    with closed_loopback_port() as port:
        yield port


@pytest.fixture
def host() -> Iterator[PostgresHost]:
    """A host over a schema of its own in the database `WEBAUTH_TEST_POSTGRES_URL` names; a run
    without one skips the test."""
    from tests.support.postgres_arrangement import (
        PostgresHost,
        a_schema_of_its_own,
        postgres_url,
    )

    with a_schema_of_its_own(postgres_url()) as location:
        arranged = PostgresHost(location)
        try:
            yield arranged
        finally:
            arranged.close()


@pytest.fixture
def every_log_record(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
