"""The people routes of platform's export and erasure of one person's data.

``WebAuth.install`` serves them for the ``PersonHoldings`` a host passes as ``people``; the host
configures its ``BearerGate``'s machine paths to select ``PEOPLE_PATH_PREFIX``.
"""

from __future__ import annotations

from typing import Final

__all__ = ["PEOPLE_PATH_PREFIX"]

PEOPLE_PATH_PREFIX: Final = "/api/admin/people/"
