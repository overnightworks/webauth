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
from pathlib import Path

import pytest

HELD = " held: "


@pytest.fixture(scope="module")
def result_rows(request: pytest.FixtureRequest) -> list[str]:
    """The result table of one full proof run against the real stack."""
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
    return (Path(scratch) / "evidence" / "result-table.txt").read_text().splitlines()


@pytest.mark.parametrize(
    "scenario",
    [
        pytest.param(2, id="APP-28-the-button-ends-the-keycloak-session"),
        pytest.param(9, id="APP-37-without-a-hint-keycloak-asks-once"),
        pytest.param(52, id="APP-32-CSRF-16-CSRF-17-chromium-without-javascript"),
        pytest.param(53, id="APP-32-CSRF-16-CSRF-17-firefox"),
        pytest.param(54, id="APP-32-CSRF-16-CSRF-17-webkit"),
    ],
)
def test_a_browser_posts_the_logout_through_the_page_and_keycloak_ends_its_session(
    result_rows: list[str], scenario: int
) -> None:
    """APP-28, APP-32, APP-37, CSRF-16, CSRF-17: a real browser submits the logout page, or
    presses its one button where scripts cannot run; the origin check admits its own `Origin`,
    Keycloak ends its session, and without a hint Keycloak asks once to confirm."""
    prefix = f"SCENARIO {scenario} "
    scenario_rows = [row for row in result_rows if row.startswith(prefix)]
    assert scenario_rows, f"the run recorded no row for scenario {scenario}"
    assert all(HELD in row for row in scenario_rows), "\n".join(scenario_rows)
