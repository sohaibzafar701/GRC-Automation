"""
CLI: Applications.csv → normalized flat CSV (uses ``inventory_normalize`` pipeline).

Usage:
  .\\venv\\Scripts\\python.exe scripts\\export_application_ips.py [input.csv] [output.csv]
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.inventory_normalize import (  # noqa: E402
    decode_csv_bytes,
    flat_records_to_csv_bytes,
    normalize_inventory_rows,
)

DEFAULT_INPUT = PROJECT_ROOT / "Applications.csv"
DEFAULT_OUTPUT = PROJECT_ROOT / "output" / "Applications_ips_flat.csv"


def main() -> int:
    src = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else DEFAULT_INPUT
    dst = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else DEFAULT_OUTPUT

    if not src.is_file():
        print(f"Input not found: {src}", file=sys.stderr)
        return 1

    raw = src.read_bytes()
    _, rows = decode_csv_bytes(raw)

    try:
        records, layout_note = normalize_inventory_rows(rows)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1

    if not records:
        print("No IPv4 rows extracted.", file=sys.stderr)
        return 1

    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(flat_records_to_csv_bytes(records))
    print(f"Layout: {layout_note}")
    print(f"Wrote {len(records)} IP rows to {dst}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
