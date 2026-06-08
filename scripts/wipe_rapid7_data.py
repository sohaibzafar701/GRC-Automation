"""Remove all locally stored Rapid7 / Nexpose snapshot data.

Deletes rows from ``rapid7_sites``, ``rapid7_vulnerabilities``,
clears ``rapid7_sync_state`` last ingest time, and truncates
``rapid7_hub_servers`` / ``rapid7_hub_endpoints``.

Does not remove Trend Micro tables or inventory reconcile columns.

Usage:
  python scripts/wipe_rapid7_data.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.db import SessionLocal, engine  # noqa: E402
from app.models import (  # noqa: E402
    Rapid7HubEndpoint,
    Rapid7HubServer,
    Rapid7Site,
    Rapid7SyncState,
    Rapid7Vulnerability,
)


def main() -> None:
    with SessionLocal() as db:
        v_ct = db.query(Rapid7Vulnerability).delete(synchronize_session=False)
        s_ct = db.query(Rapid7Site).delete(synchronize_session=False)

        row = db.get(Rapid7SyncState, 1)
        if row:
            row.last_sync_at = None
            db.add(row)

        r7_servers = db.query(Rapid7HubServer).delete(synchronize_session=False)
        r7_eps = db.query(Rapid7HubEndpoint).delete(synchronize_session=False)

        db.commit()

    print(
        f"Wiped Rapid7: sites={s_ct}, vulns={v_ct}, "
        f"sync timestamp cleared, hub-servers={r7_servers}, hub-endpoints={r7_eps}"
    )
    print(f"Database: {engine.url}")


if __name__ == "__main__":
    main()
