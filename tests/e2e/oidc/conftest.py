"""Options of the browser-proof tests, which `scripts/run_oidc_proof.sh test` passes."""

from __future__ import annotations

import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("browser proof")
    group.addoption(
        "--platform", default=None, help="the platform checkout the browser proof runs against"
    )
    group.addoption(
        "--scratch", default=None, help="the empty run directory the browser proof writes to"
    )
