"""The browser proofs of `prove.py` that prove sentences of the host contract, as tests.

`prove.prove` starts the platform's Keycloak and the hosts, drives the scenarios of `logout.py`
and `engines.py` in real browsers and writes its result table. The run starts only where
`--platform` names the platform checkout the runbook describes; every other run skips this
module. Run it as `docs/runbooks/run-the-browser-proof.md` says, through
`scripts/run_oidc_proof.sh test`.
"""

from __future__ import annotations

import signal
import sys
from collections.abc import Callable
from functools import partial
from pathlib import Path

import pytest


@pytest.fixture(scope="module")
def unheld(request: pytest.FixtureRequest) -> Callable[[int], list[str]]:
    """What kept a scenario of one full proof run against the real stack from holding."""
    platform = request.config.getoption("--platform")
    scratch = request.config.getoption("--scratch")
    if not platform:
        pytest.skip("--platform names no platform checkout, so no stack is up")
    if not scratch:
        raise pytest.UsageError("--scratch names no run directory; use run_oidc_proof.sh test")
    # `prove` takes over SIGTERM and SIGINT and ignores them for good, and its modules import one
    # another by bare name; both are put back so no later test sees them.
    handlers = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT)}
    modules_before = set(sys.modules)
    try:
        with pytest.MonkeyPatch.context() as patch:
            patch.syspath_prepend(str(Path(__file__).parent))
            from proof import unheld_rows
            from prove import prove

            prove(Path(platform).resolve(), Path(scratch).resolve())
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)
        proof_directory = Path(__file__).parent.resolve()
        for name in set(sys.modules) - modules_before:
            module_file = getattr(sys.modules[name], "__file__", None)
            if module_file and Path(module_file).resolve().is_relative_to(proof_directory):
                del sys.modules[name]
    result_table = (Path(scratch) / "evidence" / "result-table.txt").read_text().splitlines()
    return partial(unheld_rows, result_table)


@pytest.mark.parametrize(
    "scenario",
    [
        pytest.param(2, id="APP-28-the-button-ends-the-keycloak-session"),
        pytest.param(9, id="APP-37-without-a-hint-keycloak-asks-once"),
    ],
)
def test_keycloak_ends_its_session_on_the_logout_a_browser_posts(
    unheld: Callable[[int], list[str]], scenario: int
) -> None:
    """APP-28, APP-37: posting the logout page ends the Keycloak session, and without a hint
    Keycloak asks once to confirm."""
    rows = unheld(scenario)
    assert not rows, "\n".join(rows)


@pytest.mark.parametrize(
    "scenario",
    [
        pytest.param(52, id="APP-32-CSRF-16-CSRF-17-chromium-without-javascript"),
        pytest.param(53, id="APP-32-CSRF-16-CSRF-17-firefox"),
        pytest.param(54, id="APP-32-CSRF-16-CSRF-17-webkit"),
    ],
)
def test_each_browser_engine_posts_the_logout_past_the_origin_check(
    unheld: Callable[[int], list[str]], scenario: int
) -> None:
    """APP-32, CSRF-16, CSRF-17: Chromium, Firefox and WebKit submit the logout page, or press
    its one button where scripts cannot run, and the origin check admits their own `Origin`."""
    rows = unheld(scenario)
    assert not rows, "\n".join(rows)
