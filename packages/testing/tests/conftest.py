import pytest

from tests.support.fake_issuer_scenario import Scenario

# The tests arrange through webauth's builders, whose assertions pytest must rewrite.
pytest.register_assert_rewrite("tests.support")


@pytest.fixture
def scenario() -> Scenario:
    return Scenario()
