from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from tests.support.fake_issuer_scenario import Scenario

# The tests arrange through webauth's builders, whose assertions pytest must rewrite.
pytest.register_assert_rewrite("tests.support")


@pytest.fixture
def scenario() -> Scenario:
    # Inline: a top-level import of tests.support would load it before register_assert_rewrite.
    from tests.support.fake_issuer_scenario import Scenario

    return Scenario()
