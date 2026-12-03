"""The plain JSON form of a value an export carries."""

from __future__ import annotations

import math
from collections.abc import Mapping
from datetime import UTC, datetime

__all__ = ["export_json_of"]


def export_json_of(owner: str, value: object) -> object:
    """The value as plain JSON types, a ``datetime`` as RFC 3339 in UTC with ``Z`` (its sub-second
    part written when it is not zero). Anything outside ``ExportValue`` raises ``ValueError``
    naming the owner and the type, never the value."""
    if value is None or isinstance(value, bool | int | str):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{owner} holds a float that is not finite")
        return value
    if isinstance(value, datetime):
        if value.utcoffset() is None:
            raise ValueError(f"{owner} holds a datetime without a time zone")
        return value.astimezone(UTC).isoformat().removesuffix("+00:00") + "Z"
    if isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            raise ValueError(f"{owner} holds a mapping with a key that is not a str")
        return {key: export_json_of(owner, item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [export_json_of(owner, item) for item in value]
    raise ValueError(f"{owner} holds a {type(value).__name__}, which an export cannot carry")
