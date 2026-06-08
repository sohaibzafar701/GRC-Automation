"""Offline cross-check: IS Inventory.csv vs merged log-sources (2)+(3) using hub SIEM rules."""

from __future__ import annotations

import csv
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.inventory_normalize import _normalize_ipv4
from app.siem_inventory_reconcile import compute_siem_inventory_reconcile
from app.siem_parse import derive_keys_from_log_source_identifier


def _read_csv(path: Path) -> tuple[list[str], list[list[str]]]:
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "cp1252", "latin-1"):
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        rows = list(csv.reader(io.StringIO(text)))
        if not rows:
            raise ValueError(f"Empty {path}")
        headers = [c.strip().strip('"') for c in rows[0]]
        return headers, rows[1:]
    raise UnicodeDecodeError("utf-8", b"", 0, 1, "no encoding worked")


def _norm_header(h: str) -> str:
    return h.strip().strip('"').lower().replace(" ", "_")


def load_inventory(path: Path) -> list[SimpleNamespace]:
    raw = path.read_bytes()
    text = raw.decode("cp1252")
    rows = list(csv.reader(io.StringIO(text)))
    headers = [_norm_header(x) for x in rows[0]]
    try:
        ip_i = next(i for i, x in enumerate(headers) if "ip_address" == x or x.endswith("ip_address"))
    except StopIteration:
        ip_i = next(i for i, x in enumerate(headers) if "ip" in x and "address" in x)
    host_i = next(i for i, x in enumerate(headers) if x.startswith("hostname"))

    lines: list[SimpleNamespace] = []
    for idx, cells in enumerate(rows[1:], start=2):
        if len(cells) <= max(ip_i, host_i):
            continue
        ip_raw = (cells[ip_i] or "").strip()
        host = (cells[host_i] or "").strip()
        if ip_raw.upper() in ("N/A", ""):
            ip_raw = ""
        if host.upper() in ("N/A", "") or host in ("ÿ", "\xff"):
            host = ""
        if not ip_raw and not host:
            continue
        ip_norm = _normalize_ipv4(ip_raw) if ip_raw else ""
        lines.append(
            SimpleNamespace(
                id=len(lines) + 1,
                ip=ip_norm or ip_raw,
                hostname=host,
                application_name=(cells[1] or "").strip() if len(cells) > 1 else "",
                server_role=(cells[6] or "").strip() if len(cells) > 6 else "",
                source_csv_row=idx,
            )
        )
    return lines


def load_merged_siem(paths: list[Path]) -> list[SimpleNamespace]:
    by_id: dict[str, dict[str, str]] = {}
    for path in paths:
        headers, data_rows = _read_csv(path)
        keys = {_norm_header(h): i for i, h in enumerate(headers) if h}
        for cells in data_rows:
            if not cells or all(not (c or "").strip() for c in cells):
                continue
            row = {}
            for name, i in keys.items():
                row[name] = cells[i].strip().strip('"') if i < len(cells) else ""
            ext = row.get("id", "").strip()
            if not ext:
                continue
            by_id[ext] = row

    out: list[SimpleNamespace] = []
    for ext in sorted(by_id.keys(), key=lambda x: int(x) if x.isdigit() else 0):
        rd = by_id[ext]
        lsi = rd.get("log_source_identifier", "")
        dips, dhosts, bucket = derive_keys_from_log_source_identifier(lsi)
        out.append(
            SimpleNamespace(
                external_id=ext,
                name=rd.get("name", ""),
                description="",
                log_source_identifier=lsi,
                enabled=rd.get("enabled", ""),
                status=rd.get("status", ""),
                derived_ips_json=json.dumps(dips),
                derived_hostnames_json=json.dumps(dhosts),
                derive_bucket=bucket,
            )
        )
    return out


def main() -> None:
    inv_path = ROOT / "IS Inventory.csv"
    ls2 = ROOT / "files" / "log-sources (2).csv"
    ls3 = ROOT / "files" / "log-sources (3).csv"

    inv = load_inventory(inv_path)
    siem = load_merged_siem([ls2, ls3])

    payload = compute_siem_inventory_reconcile(inv, siem)
    s = payload["summary"]

    print("=== Cross-verify (offline files, hub matching rules) ===")
    print(f"IS Inventory.csv asset rows (with IP or hostname): {len(inv)}")
    print(f"Merged QRadar log sources (2)+(3) unique ID: {len(siem)}")
    print()
    print("Inventory × QRadar summary:")
    for k in (
        "total_inventory",
        "integrated",
        "not_in_qradar",
        "disabled_in_qradar",
        "no_inventory_key",
        "siem_total",
        "siem_only",
    ):
        print(f"  {k}: {s[k]}")
    print()

    # Sanity: every integrated row should have matching key in siem
    inv_ips = {_normalize_ipv4(x.ip) for x in inv if _normalize_ipv4(x.ip)}
    inv_hosts = {x.hostname.strip().lower() for x in inv if x.hostname and x.hostname.strip()}

    siem_ips: set[str] = set()
    siem_hosts: set[str] = set()
    for o in siem:
        for x in json.loads(o.derived_ips_json):
            n = _normalize_ipv4(str(x))
            if n:
                siem_ips.add(n)
        for x in json.loads(o.derived_hostnames_json):
            siem_hosts.add(str(x).strip().lower())

    inv_only_ip = inv_ips - siem_ips
    inv_only_host = inv_hosts - siem_hosts

    print(f"Distinct inventory IPv4s (normalized): {len(inv_ips)}")
    print(f"Distinct SIEM IPv4 keys: {len(siem_ips)}")
    print(f"Distinct inventory hostnames (non-empty): {len(inv_hosts)}")
    print(f"Distinct SIEM hostname keys: {len(siem_hosts)}")
    print()
    print(
        "Inventory IPv4s that are not any SIEM Log Source Identifier as IP "
        f"({len(inv_only_ip)} of {len(inv_ips)}); rows may still be integrated via hostname."
    )
    for x in sorted(inv_only_ip)[:12]:
        print(f"  {x}")
    if len(inv_only_ip) > 12:
        print(f"  ... +{len(inv_only_ip) - 12} more")
    print()
    print(
        "Sample inventory hostnames not equal to any SIEM hostname identifier "
        f"({min(10, len(inv_only_host))} of {len(inv_only_host)}):"
    )
    for x in sorted(inv_only_host)[:10]:
        print(f"  {x}")

    print()
    print("Sample integrated inventory rows (first 6):")
    for r in [x for x in payload["inventory_rows"] if x["siem_category"] == "integrated"][:6]:
        print(
            f"  row {r['source_csv_row']} ip={r['ip']!r} host={r['hostname']!r} -> {r['matched_summary']}"
        )
    print()
    print("Sample not_in_qradar inventory rows (first 6):")
    for r in [x for x in payload["inventory_rows"] if x["siem_category"] == "not_in_qradar"][:6]:
        print(
            f"  row {r['source_csv_row']} ip={r['ip']!r} host={r['hostname']!r}"
        )

    print()
    print("Sample SIEM-only (first 8): identifier -> match key")
    for r in payload["siem_only_rows"][:8]:
        print(
            f"  id={r['external_id']} enabled={r['enabled']!r} "
            f"ident={r['log_source_identifier']!r} key={r.get('primary_match_key','')!r} "
            f"kind={r.get('primary_match_kind','')!r}"
        )


if __name__ == "__main__":
    main()
