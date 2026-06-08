"""Ingest Nexpose ``/api/3/assets`` JSON from a folder (assets-only).

Usage:
  python scripts/load_rapid7_exports.py
  python scripts/load_rapid7_exports.py "C:\\path\\to\\exports"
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
        if "asset" in low:
            return p
    return None


def main() -> None:
    folder = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "rapid7 files"
    if not folder.is_dir():
        print(f"Not a folder: {folder}", file=sys.stderr)
        sys.exit(1)

    ap = discover_assets_file(folder)
    if ap is None:
        print(
            f"No assets .json/.txt (filename containing 'asset') found under {folder}",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"Assets file: {ap}")
    raw = ap.read_bytes()
    with SessionLocal() as db:
        srv_n, ep_n = ingest_nexpose_assets_hub(db, assets_raw=raw)

    print(f"Done. Hub rows written: {srv_n + ep_n} ({srv_n} server · {ep_n} endpoint).")


if __name__ == "__main__":
    main()
