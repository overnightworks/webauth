"""The Redis sliding-window backend: what it lets through, blocks, and fails on."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Sequence
from types import SimpleNamespace
from typing import Protocol
from unittest.mock import MagicMock

import fakeredis
import fakeredis.commands_mixins.server_mixin as fakeredis_server
import httpx2
import pytest
from fastapi.testclient import TestClient

from tests.support.log_records import fields_of, lines_of
from tests.support.rate_limit_arrangement import (
    AlwaysFailingRateLimitBackend,
    SwitchableRateLimitBackend,
)
from tests.support.web_auth_config_arrangement import (
    HTTPS_TEST_SERVER,
)
from tests.support.webauth_arrangement import (
    API_PATH,
    BULK_BUDGET_NAME,
    BULK_PATH,
    DEFAULT_BUDGET_NAME,
    RATE_LIMITED_PATH,
    a_policy_rate_limited_client,
    a_rate_limited_client,
)
from webauth.policies import PathRules, RateLimitBudget, RateLimitPolicy, RateLimitRule
from webauth.rate_limit import RedisRateLimitBackend

pytestmark = pytest.mark.integration

HOST_PREFIX = "host"
WINDOW_SECONDS = 60
ONE_HOUR = 3600
WORLD_START = 1_800_000_000.0
TwoHosts = tuple[RedisRateLimitBackend, RedisRateLimitBackend]


class WorldClock:
    now = WORLD_START

    def __call__(self) -> float:
        return self.now


class _KeyListing(Protocol):
    """`keys`, which the client's own stubs leave partly untyped."""

    def keys(self) -> Sequence[bytes | str]: ...


def _stored_keys(client: _KeyListing) -> Sequence[bytes | str]:
    return client.keys()


@pytest.fixture
def world_clock(monkeypatch: pytest.MonkeyPatch) -> WorldClock:
    world = WorldClock()
    monkeypatch.setattr(time, "time", world)
    return world


@pytest.fixture
def fake_redis() -> fakeredis.FakeRedis:
    return fakeredis.FakeRedis(decode_responses=True)


class TestRedisRateLimitBackend:
    def test_allows_within_limit(self, fake_redis: fakeredis.FakeRedis) -> None:
        backend = RedisRateLimitBackend(fake_redis, HOST_PREFIX)
        assert backend.is_allowed("rl:test", limit=3, window_seconds=60) is True
        assert backend.is_allowed("rl:test", limit=3, window_seconds=60) is True
        assert backend.is_allowed("rl:test", limit=3, window_seconds=60) is True

    def test_blocks_over_limit(self, fake_redis: fakeredis.FakeRedis) -> None:
        backend = RedisRateLimitBackend(fake_redis, HOST_PREFIX)
        backend.is_allowed("rl:test", limit=2, window_seconds=60)
        backend.is_allowed("rl:test", limit=2, window_seconds=60)
        assert backend.is_allowed("rl:test", limit=2, window_seconds=60) is False

    def test_counts_requests_with_identical_timestamps(
        self, fake_redis: fakeredis.FakeRedis, world_clock: WorldClock
    ) -> None:
        backend = RedisRateLimitBackend(fake_redis, HOST_PREFIX)
        assert backend.is_allowed("rl:test", limit=2, window_seconds=60) is True
        assert backend.is_allowed("rl:test", limit=2, window_seconds=60) is True
        assert backend.is_allowed("rl:test", limit=2, window_seconds=60) is False
        for _ in range(1_000):
            assert backend.is_allowed("rl:test", limit=2, window_seconds=60) is False
        assert fake_redis.zcard(f"{HOST_PREFIX}:rl:test") == 2

    def test_different_keys_independent(self, fake_redis: fakeredis.FakeRedis) -> None:
        backend = RedisRateLimitBackend(fake_redis, HOST_PREFIX)
        assert backend.is_allowed("rl:a", limit=1, window_seconds=60) is True
        assert backend.is_allowed("rl:b", limit=1, window_seconds=60) is True
        assert backend.is_allowed("rl:a", limit=1, window_seconds=60) is False
        assert backend.is_allowed("rl:b", limit=1, window_seconds=60) is False

    def test_two_prefixes_over_one_redis_count_independently(
        self, fake_redis: fakeredis.FakeRedis
    ) -> None:
        host_a = RedisRateLimitBackend(fake_redis, "host-a")
        host_b = RedisRateLimitBackend(fake_redis, "host-b")
        assert host_a.is_allowed("api:1.2.3.4", limit=1, window_seconds=60) is True
        assert host_b.is_allowed("api:1.2.3.4", limit=1, window_seconds=60) is True
        assert host_a.is_allowed("api:1.2.3.4", limit=1, window_seconds=60) is False
        assert host_b.is_allowed("api:1.2.3.4", limit=1, window_seconds=60) is False

    def test_regains_budget_once_the_window_slides_on_the_server_clock(
        self, fake_redis: fakeredis.FakeRedis, world_clock: WorldClock
    ) -> None:
        backend = RedisRateLimitBackend(fake_redis, HOST_PREFIX)
        assert backend.is_allowed("rl:test", limit=1, window_seconds=1) is True
        assert backend.is_allowed("rl:test", limit=1, window_seconds=1) is False
        world_clock.now += 2
        assert backend.is_allowed("rl:test", limit=1, window_seconds=1) is True

    def test_trims_a_request_only_once_a_full_window_has_passed_to_the_fraction_of_a_second(
        self, fake_redis: fakeredis.FakeRedis, world_clock: WorldClock
    ) -> None:
        backend = RedisRateLimitBackend(fake_redis, HOST_PREFIX)
        verdicts: list[bool] = []
        for seconds_after_start in (0.75, 30.75, 60.50, 60.75):
            world_clock.now = WORLD_START + seconds_after_start
            verdicts.append(backend.is_allowed("rl:k", limit=2, window_seconds=WINDOW_SECONDS))
        assert verdicts == [True, True, False, True]

    def test_raises_on_redis_failure(self) -> None:
        broken = MagicMock()
        broken.eval.side_effect = ConnectionError("down")
        backend = RedisRateLimitBackend(broken, HOST_PREFIX)
        with pytest.raises(ConnectionError):
            backend.is_allowed("rl:test", limit=10, window_seconds=60)


@pytest.mark.parametrize("offset_seconds", [ONE_HOUR, -ONE_HOUR], ids=["ahead", "behind"])
class TestHostsWithSkewedClocksSharingOneRedis:
    """The Redis server's clock decides the window, so the hosts' own clocks
    take no part: the server clock is the world's, every host reads another."""

    @pytest.fixture
    def two_hosts(
        self,
        fake_redis: fakeredis.FakeRedis,
        world_clock: WorldClock,
        monkeypatch: pytest.MonkeyPatch,
        offset_seconds: int,
    ) -> TwoHosts:
        monkeypatch.setattr(fakeredis_server, "time", SimpleNamespace(time=world_clock))
        host_clock = WorldClock()
        host_clock.now = world_clock.now + offset_seconds
        monkeypatch.setattr(time, "time", host_clock)
        return (
            RedisRateLimitBackend(fake_redis, HOST_PREFIX),
            RedisRateLimitBackend(fake_redis, HOST_PREFIX),
        )

    def test_never_pass_more_than_the_limit(self, two_hosts: TwoHosts) -> None:
        first, second = two_hosts
        verdicts = [first.is_allowed("rl:k", limit=2, window_seconds=WINDOW_SECONDS)]
        verdicts.append(second.is_allowed("rl:k", limit=2, window_seconds=WINDOW_SECONDS))
        verdicts.append(second.is_allowed("rl:k", limit=2, window_seconds=WINDOW_SECONDS))
        verdicts.append(first.is_allowed("rl:k", limit=2, window_seconds=WINDOW_SECONDS))
        assert verdicts == [True, True, False, False]

    def test_one_host_does_not_deny_the_other_after_the_window_slides(
        self, two_hosts: TwoHosts, world_clock: WorldClock
    ) -> None:
        first, second = two_hosts
        assert second.is_allowed("rl:k", limit=2, window_seconds=WINDOW_SECONDS) is True
        world_clock.now += WINDOW_SECONDS / 2
        assert first.is_allowed("rl:k", limit=2, window_seconds=WINDOW_SECONDS) is True
        world_clock.now += WINDOW_SECONDS / 2 + 1
        assert first.is_allowed("rl:k", limit=2, window_seconds=WINDOW_SECONDS) is True
        assert first.is_allowed("rl:k", limit=2, window_seconds=WINDOW_SECONDS) is False


class TestMiddlewareOverRedisBackend:
    def test_rejects_closed_when_the_backend_cannot_answer(self) -> None:
        """STACK-14: a limiter that raises refuses the request with 503 and `Retry-After: 5`."""
        client = a_rate_limited_client(AlwaysFailingRateLimitBackend(), max_requests=5)
        rejected = client.get(RATE_LIMITED_PATH)
        assert rejected.status_code == 503
        assert rejected.headers["Retry-After"] == "5"

    def test_a_rule_path_is_rejected_closed_when_redis_is_unreachable(self) -> None:
        server = fakeredis.FakeServer()
        server.connected = False
        unreachable = fakeredis.FakeRedis(server=server, decode_responses=True)
        client = TestRedisKeysOfNamedBudgets.a_client(unreachable)
        rejected = client.get(BULK_PATH)
        assert rejected.status_code == 503
        assert rejected.headers["Retry-After"] == "5"
        assert rejected.json() == {"detail": "Rate limiter unavailable"}


class TestLimiterOutageLogging:
    SECRET_MESSAGE = "redis://:hunter2@cache.internal:6379 refused"
    OUTAGE_REQUESTS = 8

    @staticmethod
    def a_switchable_client() -> tuple[TestClient, SwitchableRateLimitBackend]:
        backend = SwitchableRateLimitBackend(
            failure=ConnectionError(TestLimiterOutageLogging.SECRET_MESSAGE)
        )
        return a_rate_limited_client(backend, max_requests=5), backend

    @staticmethod
    def records_of(caplog: pytest.LogCaptureFixture, level: int) -> list[logging.LogRecord]:
        lines = lines_of(caplog, "rate_limit_backend.failed", "rate_limit_backend.recovered")
        return [record for record in lines if record.levelno == level]

    @staticmethod
    def get_concurrently(client: TestClient, count: int) -> list[httpx2.Response]:
        async def drive() -> list[httpx2.Response]:
            transport = httpx2.ASGITransport(app=client.app)
            async with httpx2.AsyncClient(transport=transport, base_url=HTTPS_TEST_SERVER) as http:
                requests = (http.get(RATE_LIMITED_PATH) for _ in range(count))
                return list(await asyncio.gather(*requests))

        return asyncio.run(drive())

    def test_concurrent_refusals_log_one_error_with_the_class_name_only(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """LOG-01: the outage opens one event with the exception's class name."""
        client, backend = self.a_switchable_client()
        backend.down = True
        caplog.set_level(logging.INFO)
        responses = self.get_concurrently(client, self.OUTAGE_REQUESTS)
        errors = self.records_of(caplog, logging.ERROR)
        assert len(errors) == 1
        assert errors[0].getMessage() == "rate_limit_backend.failed"
        assert fields_of(errors[0]) == {"error_type": "ConnectionError"}
        assert "hunter2" not in caplog.text
        assert errors[0].exc_info is None
        assert [(r.status_code, r.headers["Retry-After"]) for r in responses] == [
            (503, "5")
        ] * self.OUTAGE_REQUESTS

    def test_recovery_logs_one_info_with_the_refused_count(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """LOG-01: the outage's end is one event with the refused count."""
        client, backend = self.a_switchable_client()
        caplog.set_level(logging.INFO)
        backend.down = True
        self.get_concurrently(client, self.OUTAGE_REQUESTS)
        backend.down = False
        assert client.get(RATE_LIMITED_PATH).status_code == 200
        assert client.get(RATE_LIMITED_PATH).status_code == 200
        recoveries = self.records_of(caplog, logging.INFO)
        assert len(recoveries) == 1
        assert recoveries[0].getMessage() == "rate_limit_backend.recovered"
        assert fields_of(recoveries[0]) == {"refused_count": self.OUTAGE_REQUESTS}

    def test_a_second_outage_logs_again(self, caplog: pytest.LogCaptureFixture) -> None:
        client, backend = self.a_switchable_client()
        caplog.set_level(logging.INFO)
        for down in (True, False, True):
            backend.down = down
            client.get(RATE_LIMITED_PATH)
        assert len(self.records_of(caplog, logging.ERROR)) == 2
        assert len(self.records_of(caplog, logging.INFO)) == 1


class TestRedisKeysOfNamedBudgets:
    @staticmethod
    def a_client(redis_client: fakeredis.FakeRedis, default_max_requests: int = 5) -> TestClient:
        policy = RateLimitPolicy(
            default=RateLimitBudget(DEFAULT_BUDGET_NAME, default_max_requests, WINDOW_SECONDS),
            rules=(
                RateLimitRule(
                    PathRules(prefixes=("/bulk/",)),
                    RateLimitBudget(BULK_BUDGET_NAME, 5, WINDOW_SECONDS),
                ),
            ),
        )
        return a_policy_rate_limited_client(
            RedisRateLimitBackend(redis_client, HOST_PREFIX),
            policy,
            paths=(API_PATH, BULK_PATH),
        )

    def test_keys_hold_the_budget_name_and_the_budget_address(
        self, fake_redis: fakeredis.FakeRedis
    ) -> None:
        client = self.a_client(fake_redis)
        for address in ("203.0.113.7", "2001:db8:1:2::1"):
            peer = TestClient(client.app, base_url=HTTPS_TEST_SERVER, client=(address, 50000))
            peer.get(BULK_PATH)
            peer.get(API_PATH)

        assert set(_stored_keys(fake_redis)) == {
            "host:bulk:203.0.113.7",
            "host:api:203.0.113.7",
            "host:bulk:2001:db8:1:2::/64",
            "host:api:2001:db8:1:2::/64",
        }

    def test_two_named_rules_over_one_redis_stay_independent(
        self, fake_redis: fakeredis.FakeRedis
    ) -> None:
        policy = RateLimitPolicy(
            default=RateLimitBudget(DEFAULT_BUDGET_NAME, 1, WINDOW_SECONDS),
            rules=(
                RateLimitRule(
                    PathRules(prefixes=("/bulk/",)),
                    RateLimitBudget(BULK_BUDGET_NAME, 1, WINDOW_SECONDS),
                ),
                RateLimitRule(
                    PathRules(prefixes=("/other/",)),
                    RateLimitBudget("other", 1, WINDOW_SECONDS),
                ),
            ),
        )
        client = a_policy_rate_limited_client(
            RedisRateLimitBackend(fake_redis, HOST_PREFIX),
            policy,
            paths=(API_PATH, BULK_PATH, "/other/thing"),
        )
        assert client.get(BULK_PATH).status_code == 200
        assert client.get(BULK_PATH).status_code == 429
        assert client.get("/other/thing").status_code == 200
        assert client.get("/other/thing").status_code == 429
        assert client.get(API_PATH).status_code == 200

    def test_an_exhausted_key_of_the_fixed_classes_does_not_limit_the_new_default(
        self,
        fake_redis: fakeredis.FakeRedis,
    ) -> None:
        RedisRateLimitBackend(fake_redis, HOST_PREFIX).is_allowed(
            "API:203.0.113.7",
            limit=1,
            window_seconds=WINDOW_SECONDS,
        )
        client = self.a_client(fake_redis, default_max_requests=1)
        peer = TestClient(client.app, base_url=HTTPS_TEST_SERVER, client=("203.0.113.7", 50000))

        assert peer.get(API_PATH).status_code == 200
