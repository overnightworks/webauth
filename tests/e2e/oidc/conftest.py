"""Options of the browser-proof tests, which `scripts/run_oidc_proof.sh test` passes, and the
import of the proof's modules."""

from __future__ import annotations

import sys
from collections.abc import Generator
from pathlib import Path

import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("browser proof")
    group.addoption(
        "--platform", default=None, help="the platform checkout the browser proof runs against"
    )
    group.addoption(
        "--scratch", default=None, help="the empty run directory the browser proof writes to"
    )


@pytest.fixture(scope="module")
def proof_modules() -> Generator[None]:
    """The proof's modules import one another by bare name: importable for one test module, and
    gone again afterwards, so no later test sees them."""
    proof_directory = Path(__file__).parent.resolve()
    modules_before = set(sys.modules)
    try:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(sys, "path", [str(proof_directory), *sys.path])
            yield
    finally:
        for name in set(sys.modules) - modules_before:
            module_file = getattr(sys.modules[name], "__file__", None)
            if module_file and Path(module_file).resolve().is_relative_to(proof_directory):
                del sys.modules[name]
