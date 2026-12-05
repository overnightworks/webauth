"""What a call signature promises a host, read from the signature itself.

A host that leaves out a required keyword, or passes a keyword-only one by position, is refused
by the call's own signature; these checks read that signature, so no test makes the wrong call.
"""

from __future__ import annotations

import inspect
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable


def _parameter(of: Callable[..., object], name: str) -> inspect.Parameter:
    return inspect.signature(of).parameters[name]


def assert_keyword_only(of: Callable[..., object], name: str) -> None:
    """``name`` is taken by keyword only, so it is never the next positional argument."""
    assert _parameter(of, name).kind is inspect.Parameter.KEYWORD_ONLY


def assert_required_keyword(of: Callable[..., object], name: str) -> None:
    """``name`` is taken by keyword only and has no default, so a call without it is refused."""
    parameter = _parameter(of, name)
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty


def assert_takes_only_keywords(of: Callable[..., object]) -> None:
    """Every argument of ``of`` is a keyword, so no call by position is accepted."""
    positional = (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    assert not [
        name
        for name, parameter in inspect.signature(of).parameters.items()
        if parameter.kind in positional
    ]
