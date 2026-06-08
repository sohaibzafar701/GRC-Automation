"""One-off: reconcile workspace sample CSVs and print example rows."""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from types import SimpleNamespace

from app.inventory_normalize import _normalize_ipv4
from app.siem_inventory_reconcile import compute_siem_inventory_reconcile
from app.siem_parse import derive_keys_from_log_source_identifier, extract_ipv4s

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    inv_path = ROOT / "IS Inventory.csv"
    siem_path = ROOT / "seim" / "log-sources (1)2.csv"

    inv_lines: list[SimpleNamespace] = []
    rid = 0
    raw_inv = inv_path.read_bytes()
    for enc in ("utf-8-sig", "cp1252", "latin-1"):
        try:
            inv_text = raw_inv.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise RuntimeError("cannot decode inventory CSV")
    rows = list(csv.reader(io.StringIO(inv_text)))
    # Skip messy multiline header: first asset row starts after header row index 11
    for i, cells in enumerate(rows[11:], start=12):
        if len(cells) < 8:
            continue
        host = (cells[3] or "").strip()
        ip_cell = (cells[7] or "").strip()
        if host in ("", "\xff") or host == "N/A":
            host = ""
        if ip_cell.upper() == "N/A":
            ip_cell = ""
        ip_m = _normalize_ipv4(ip_cell) if ip_cell else None
        if not host and not ip_m:
            continue
        rid += 1
        inv_lines.append(
            SimpleNamespace(
                id=rid,
                ip=ip_m or "",
                hostname=host,
                application_name=(cells[1] or "")[:200],
                server_role="",
                source_csv_row=i,
            )
        )

    text = siem_path.read_bytes()
    for enc in ("utf-8-sig", "cp1252", "latin-1"):
        try:
            decoded = text.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise RuntimeError("cannot decode SIEM CSV")

    rows = list(csv.reader(io.StringIO(decoded)))
    headers = [h.strip().strip('"') for h in rows[0]]
    norm_h = [re.sub(r"\s+", "_", h.strip().strip('"').lower()) for h in headers]

    siem_sources: list[SimpleNamespace] = []
    for cells in rows[1:]:
        if not cells or all(not (c or "").strip() for c in cells):
            continue
        rd: dict[str, str] = {}
        for j, key in enumerate(norm_h):
            if not key:
                continue
            rd[key] = cells[j].strip().strip('"') if j < len(cells) else ""
        ext = (rd.get("id") or "").strip()
        if not ext:
            continue
        dips, dhosts, bucket = derive_keys_from_log_source_identifier(rd.get("log_source_identifier", ""))
        siem_sources.append(
            SimpleNamespace(
                external_id=ext,
                derived_ips_json=json.dumps(dips),
                derived_hostnames_json=json.dumps(dhosts),
                derive_bucket=bucket,
                enabled=rd.get("enabled", ""),
                name=rd.get("name", ""),
                log_source_identifier=rd.get("log_source_identifier", ""),
                status=rd.get("status", ""),
            )
        )

    payload = compute_siem_inventory_reconcile(inv_lines, siem_sources)
    s = payload["summary"]
    print("=== SAMPLE FILES IN REPO (not necessarily your live 609-row batch) ===")
    print(f"inventory_lines: {s['total_inventory']} | siem_total: {s['siem_total']}")
    print(
        "integrated:",
        s["integrated"],
        "| not_in_qradar:",
        s["not_in_qradar"],
        "| disabled:",
        s["disabled_in_qradar"],
        "| no_key:",
        s["no_inventory_key"],
    )
    print(
        "siem_only:",
        s["siem_only"],
        "| touched SIEM:",
        s["siem_total"] - s["siem_only"],
    )
    print()

    not_inv = [r for r in payload["inventory_rows"] if r["siem_category"] == "not_in_qradar"]
    siem_only_rows = payload["siem_only_rows"]

    print("--- Example NOT IN QRADAR (first 5) ---")
    for r in not_inv[:5]:
        ci = _normalize_ipv4(r["ip"] or "") or ""
        ch = (r["hostname"] or "").strip().lower()
        print(
            f"  csv_line={r['source_csv_row']} ip={ci!r} host={ch!r} "
            f"app={r['application_name'][:42]!r}"
        )

    print()
    print("--- Example SIEM-ONLY (first 5) ---")
    for r in siem_only_rows[:5]:
        print(f"  ext={r['external_id']!r} name={r['name'][:58]!r}")
        print(
            f"    ips={r['derived_ips']!r} hosts={r['derived_hostnames']!r} "
            f"bucket={r['derive_bucket']}"
        )

    if not_inv:
        sample_ip = _normalize_ipv4(not_inv[0]["ip"] or "") or ""
        if sample_ip:
            hits = [
                ls
                for ls in siem_sources
                if sample_ip in extract_ipv4s(ls.name + " " + ls.log_source_identifier)
            ]
            print()
            print(
                f"Spot-check first missing inventory IP {sample_ip!r}: "
                f"appears in raw SIEM name/LSI on {len(hits)} rows."
            )


if __name__ == "__main__":
    main()
