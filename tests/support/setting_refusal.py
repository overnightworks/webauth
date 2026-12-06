"""The shape every refused host setting has: its field, a rule worded "must ...", a peer only for
a rule over two values, and no value."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from webauth.config import WebAuthSettingError

if TYPE_CHECKING:
    from collections.abc import Callable


def assert_refused_naming(
    field: str,
    refused_call: Callable[[], object],
    *,
    peer: str | None = None,
    value: str | None = None,
) -> WebAuthSettingError:
    """Run ``refused_call``, which must raise a ``WebAuthSettingError`` naming ``field``.

    The error is a ``ValueError`` (COMPOSE-23), its rule starts "must ", its ``peer`` is the one the
    test passes (none for a rule over one value) and neither ``str(error)`` nor the rule holds
    ``value``, the refused value's text, when the test passes one.
    """
    with pytest.raises(WebAuthSettingError) as refusal:
        refused_call()

    error = refusal.value
    assert isinstance(error, ValueError)
    assert error.field == field
    assert error.peer == peer
    assert error.rule.startswith("must ")
    if value is not None:
        assert value not in str(error)
        assert value not in error.rule
    return error
