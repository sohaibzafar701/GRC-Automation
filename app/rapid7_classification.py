"""Nexpose hub ingest: classify assets into ``endpoints`` vs ``servers``.

**Endpoint** if hostname starts with ``wb-`` (case-insensitive), *or* OS matches
Windows 10 / 11 client — see ``classify_nexpose_hub_bucket``.
**Server** otherwise (includes Windows Server, Linux, etc.).
"""

from __future__ import annotations

import re
from typing import Literal

NexposeHubBucket = Literal["endpoint", "server"]

_WIN10 = re.compile(r"(?:microsoft\s+)?windows\s*10\b", re.IGNORECASE)
_WIN11 = re.compile(r"(?:microsoft\s+)?windows\s*11\b", re.IGNORECASE)


def is_nexpose_windows_10_or_11_client_os(os_name: str) -> bool:
    """True if Nexpose ``os`` field indicates Windows 10 or 11 *client* (desktop/laptop).

    Anything else — including empty OS, Windows Server, Linux — returns False so
    those assets are kept as **servers** for coverage tables.
    """

    s = (os_name or "").strip()
    if not s:
        return False
    return bool(_WIN10.search(s) or _WIN11.search(s))


def classify_nexpose_hub_bucket(hostname: str, os_name: str) -> NexposeHubBucket:
    """Nexpose asset → hub bucket for split ingest into ``endpoints`` vs ``servers``.

    Endpoint if ``wb-`` hostname prefix **or** Win10/Win11 client OS; else server.
    """

    h = (hostname or "").strip()
    if h.lower().startswith("wb-"):
        return "endpoint"
    if is_nexpose_windows_10_or_11_client_os(os_name):
        return "endpoint"
    return "server"
