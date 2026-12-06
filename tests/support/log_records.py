"""Reading a captured log record the way a log shipper does: its event and its fields."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pytest

WEBAUTH_LOGGER = "webauth"
"""The one logger name the host contract promises; the names below it follow webauth's modules."""

STORE_OUTAGE_FAILED_EVENT = "session_store_connection.failed"
STORE_OUTAGE_RECOVERED_EVENT = "session_store_connection.recovered"

_STANDARD_ATTRIBUTES = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime"}


def fields_of(record: logging.LogRecord) -> dict[str, object]:
    """The scalar `extra=` fields of `record`, which logline writes beside its event."""
    return {name: value for name, value in vars(record).items() if name not in _STANDARD_ATTRIBUTES}


def webauth_records(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    """Every captured record of the logger `webauth` or one below it."""
    return [
        record
        for record in caplog.records
        if record.name == WEBAUTH_LOGGER or record.name.startswith(f"{WEBAUTH_LOGGER}.")
    ]


def lines_of(caplog: pytest.LogCaptureFixture, *events: str) -> list[logging.LogRecord]:
    """The captured records of webauth whose event is one of `events`."""
    return [record for record in webauth_records(caplog) if record.getMessage() in events]
