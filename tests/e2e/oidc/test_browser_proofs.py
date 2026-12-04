"""The browser proofs of `prove.py` that prove sentences of the host contract, as tests.

`prove.prove` starts the platform's Keycloak and the hosts, drives the scenarios of `logout.py`
and `engines.py` in real browsers and writes its result table. The run starts only where
`WEBAUTH_OIDC_PROOF_PLATFORM` names the platform checkout the runbook describes; every other
run skips this module. Run it as `docs/runbooks/run-the-browser-proof.md` says, under
`probe-run`.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

PLATFORM_VARIABLE = "WEBAUTH_OIDC_PROOF_PLATFORM"
HELD = " held: "


@pytest.fixture(scope="module")
def result_rows(tmp_path_factory: pytest.TempPathFactory) -> list[str]:
    """The result table of one full proof run against the real stack."""
    platform = os.environ.get(PLATFORM_VARIABLE)
    if not platform:
        pytest.skip(f"{PLATFORM_VARIABLE} names no platform checkout, so no stack is up")
    scratch = tmp_path_factory.mktemp("browser-proof")
    with pytest.MonkeyPatch.context() as patch:
        patch.syspath_prepend(str(Path(__file__).parent))
        from prove import prove  # the proof's modules import one another by bare name

        prove(Path(platform).resolve(), scratch)
    return (scratch / "evidence" / "result-table.txt").read_text().splitlines()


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
