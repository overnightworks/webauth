"""The throwaway Postgres container the bearer phase's host keeps its accounts, sessions and
people rows in.

``ThrowawayPostgres`` starts one container publishing its port on loopback only, and removes it
with its volume on every way out. The container carries a compose project label of its own, and
the project name is written to ``PROJECT_RECORD`` in the runtime directory before the container
exists, so ``scripts/run_oidc_proof.sh cleanup`` removes what a killed run left."""

from __future__ import annotations

import secrets
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType

from stack import StackError, docker

POSTGRES_IMAGE = (
    "postgres:18.6-alpine3.24"
    "@sha256:123b17998ccaf47e53b502e8c6a1e79afd8f579c6f3eec83c563da026f957395"
)
PROJECT_LABEL = "com.docker.compose.project"
PROJECT_RECORD = "postgres-project"  # in the runtime directory; run_oidc_proof.sh cleanup reads it
PORT_IN_CONTAINER = 5432
READY_SECONDS = 60
READY_POLL_SECONDS = 1
LOOPBACK = "127.0.0.1"


@dataclass
class ThrowawayPostgres:
    """``with ThrowawayPostgres(runtime) as database`` runs one container and removes it on exit."""

    runtime: Path
    project: str = field(default_factory=lambda: f"d3-postgres-{secrets.token_hex(4)}")
    password: str = field(default_factory=lambda: secrets.token_urlsafe(18), repr=False)
    container: str | None = None
    port: int = 0

    def __enter__(self) -> ThrowawayPostgres:
        (self.runtime / PROJECT_RECORD).write_text(self.project)
        try:
            self.container = docker(
                *("run", "--detach", "--label", f"{PROJECT_LABEL}={self.project}"),
                *("--publish", f"{LOOPBACK}::{PORT_IN_CONTAINER}"),
                *("--env", f"POSTGRES_PASSWORD={self.password}"),
                POSTGRES_IMAGE,
            ).strip()
            self.port = self._published_port()
            self._wait_until_ready()
        except BaseException:
            self._remove()
            raise
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self._remove()

    @property
    def url(self) -> str:
        return f"postgresql+psycopg://postgres:{self.password}@{LOOPBACK}:{self.port}/postgres"

    def _published_port(self) -> int:
        answer = docker("port", self._container_id(), str(PORT_IN_CONTAINER))
        return int(answer.splitlines()[0].rsplit(":", 1)[-1])

    def _wait_until_ready(self) -> None:
        """The server answers on TCP: the image's first, temporary server listens on its socket
        only."""
        deadline = time.monotonic() + READY_SECONDS
        while True:
            try:
                docker("exec", self._container_id(), "pg_isready", "-h", LOOPBACK, "-U", "postgres")
                return
            except subprocess.CalledProcessError:
                if time.monotonic() > deadline:
                    raise StackError("the throwaway Postgres did not come up") from None
                time.sleep(READY_POLL_SECONDS)

    def _container_id(self) -> str:
        assert self.container is not None
        return self.container

    def _remove(self) -> None:
        if self.container is not None:
            docker("rm", "--force", "--volumes", self.container)
            self.container = None
