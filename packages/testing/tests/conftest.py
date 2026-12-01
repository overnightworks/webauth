import pytest

# The tests arrange through webauth's builders, whose assertions pytest must rewrite.
pytest.register_assert_rewrite("tests.support")
