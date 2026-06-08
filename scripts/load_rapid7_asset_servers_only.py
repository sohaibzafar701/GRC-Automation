"""Ingest Nexpose ``/api/3/assets`` JSON into hub ``endpoints`` + ``servers``.

Classification: ``wb-`` hostname or Win10/11 client OS → ``endpoints`` (``r7-ep-{id}``);
else → ``servers`` (``r7-{id}``).

Usage:
  python scripts/load_rapid7_asset_servers_only.py
  python scripts/load_rapid7_asset_servers_only.py "C:\\path\\to\\assets_export.txt"
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.db import SessionLocal  # noqa: E402
from app.rapid7_services import ingest_nexpose_assets_hub  # noqa: E402


def discover_assets_file(folder: Path) -> Path | None:
    for p in sorted(folder.iterdir()):
        if not p.is_file():
            continue
        low = p.name.lower()
        if not low.endswith((".txt", ".json")):
            continue
        if "asset" in low and "vulnerabilit" not in low:
            return p
    return None


def main() -> None:
    if len(sys.argv) > 1:
        path = Path(sys.argv[1]).resolve()
    else:
        folder = ROOT / "rapid7 files"
        path = discover_assets_file(folder) or folder / "assets.json"
    if not path.is_file():
        print(f"File not found: {path}", file=sys.stderr)
        sys.exit(1)

    raw = path.read_bytes()
    print(f"Reading: {path} ({len(raw):,} bytes)")

    with SessionLocal() as db:
        servers_n, endpoints_n = ingest_nexpose_assets_hub(db, assets_raw=raw)

    print(f"Done. Servers: {servers_n:,} · Endpoints: {endpoints_n:,}")


if __name__ == "__main__":
    main()
