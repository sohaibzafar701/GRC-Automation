"""
Normalize IT-provided Applications inventory CSV into flat rows (one IPv4 per row).

Supports:
- Classic Applications export (no header row, fixed column positions).
- Header-based mapping when the first row looks like column titles.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from typing import Iterator

IPv4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:/\d{1,3})?\b"
)

# Default Applications sheet column indices (0-based), SR in col 0.
COL_APP_NAME = 1
COL_HOSTNAME = 3
COL_ROLE = 6
COL_IP_RAW = 7
MIN_COLS_POSITIONAL = 8


@dataclass(frozen=True)
class ColumnMap:
    ip: int
    hostname: int
    application_name: int
    server_role: int


def _normalize_ipv4(token: str) -> str | None:
    token = token.strip()
    if not token or token.upper() == "N/A":
        return None
    m = IPv4_RE.search(token)
    if not m:
        return None
    addr = m.group(0)
    if "/" in addr:
        addr = addr.split("/", 1)[0]
    return addr


def extract_ips(cell: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw_part in re.split(r"[\s,;]+", cell.replace("\r\n", "\n").replace("\r", "\n")):
        part = raw_part.strip().strip('"').strip("'")
        ip = _normalize_ipv4(part)
        if ip and ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def decode_csv_bytes(raw: bytes) -> tuple[str, list[list[str]]]:
    last_err: Exception | None = None
    for encoding in ("utf-8-sig", "cp1252", "latin-1"):
        try:
            text = raw.decode(encoding)
            rows = list(csv.reader(io.StringIO(text)))
            return encoding, rows
        except UnicodeDecodeError as exc:
            last_err = exc
            continue
    raise UnicodeDecodeError(last_err.encoding if last_err else "utf-8", b"", 0, 1, str(last_err))


def _clean_header_cell(s: str) -> str:
    return " ".join(s.replace("\r", " ").replace("\n", " ").split()).strip().lower()


def _clean_cell_text(s: str) -> str:
    # Some exported sheets carry cp1252 artifact marker "ÿ" in filler cells.
    return (s or "").replace("\ufeff", "").replace("ÿ", "").strip()


def detect_column_map(header_row: list[str]) -> ColumnMap | None:
    headers = [_clean_header_cell(h) for h in header_row]
    ip_idx = hostname_idx = app_idx = role_idx = None

    for i, h in enumerate(headers):
        if not h:
            continue
        if ip_idx is None:
            if h in ("ip", "ip address", "ip_address", "ipv4 address"):
                ip_idx = i
            elif "ip address" in h and "subnet" not in h:
                ip_idx = i
        if hostname_idx is None and any(
            k in h for k in ("hostname", "host name", "computer name", "server name")
        ):
            hostname_idx = i
        if app_idx is None:
            if any(k in h for k in ("application name", "asset name", "asset description")):
                app_idx = i
            elif h in ("application", "name") and not h.startswith("sr"):
                app_idx = i
        if role_idx is None and any(
            k in h for k in ("server description", "server role", "role")
        ):
            role_idx = i

    if ip_idx is None:
        return None

    if hostname_idx is None:
        hostname_idx = ip_idx
    if app_idx is None:
        app_idx = ip_idx
    if role_idx is None:
        role_idx = ip_idx

    return ColumnMap(
        ip=ip_idx,
        hostname=hostname_idx,
        application_name=app_idx,
        server_role=role_idx,
    )


def first_row_looks_like_header(row: list[str]) -> bool:
    """Avoid false positives (e.g. application names containing 'application')."""
    if not row:
        return False
    headers = [_clean_header_cell(c) for c in row[:16]]

    if any(
        h in ("hostname", "host name", "ip address", "ip_address", "ipv4", "subnet")
        or h.startswith("sr ")
        or h in ("sr. no", "sr no", "sr.no")
        or h == "asset description"
        for h in headers
    ):
        return True

    joined = " ".join(h for h in headers if h)
    if "ip address" in joined and ("hostname" in joined or "host name" in joined):
        return True
    return False


def infer_layout(rows: list[list[str]]) -> tuple[bool, ColumnMap | None]:
    """
    Returns (has_header_row, column_map or None for positional Applications layout).
    """
    if not rows:
        raise ValueError("CSV is empty.")

    first = rows[0]
    if first_row_looks_like_header(first):
        cmap = detect_column_map(first)
        if cmap:
            return True, cmap

    if len(first) >= MIN_COLS_POSITIONAL:
        return False, None

    raise ValueError(
        "Could not detect columns. Ensure the file includes an IP column or use the "
        "standard Applications export layout (wide rows)."
    )


def iter_flat_from_positional(rows: list[list[str]]) -> Iterator[dict[str, str | int]]:
    last_app = ""
    for idx, row in enumerate(rows, start=1):
        if len(row) < MIN_COLS_POSITIONAL:
            continue
        app = _clean_cell_text(row[COL_APP_NAME]) if row[COL_APP_NAME] else ""
        if app:
            last_app = app
        hostname = _clean_cell_text(row[COL_HOSTNAME]) if len(row) > COL_HOSTNAME else ""
        role = _clean_cell_text(row[COL_ROLE]) if len(row) > COL_ROLE else ""
        ip_cell = row[COL_IP_RAW] if len(row) > COL_IP_RAW else ""
        for ip in extract_ips(ip_cell):
            yield {
                "ip": ip,
                "application_name": last_app,
                "hostname": hostname,
                "server_role": role,
                "source_csv_row": idx,
            }


def iter_flat_from_header(rows: list[list[str]], cmap: ColumnMap) -> Iterator[dict[str, str | int]]:
    last_app = ""
    data_rows = rows[1:] if len(rows) > 1 else []

    for idx, row in enumerate(data_rows, start=2):
        max_idx = max(cmap.ip, cmap.hostname, cmap.application_name, cmap.server_role)
        if len(row) <= max_idx:
            continue
        app = (
            _clean_cell_text(row[cmap.application_name])
            if cmap.application_name < len(row) and row[cmap.application_name]
            else ""
        )
        if app:
            last_app = app
        hostname = _clean_cell_text(row[cmap.hostname]) if cmap.hostname < len(row) else ""
        role = _clean_cell_text(row[cmap.server_role]) if cmap.server_role < len(row) else ""
        ip_cell = row[cmap.ip] if cmap.ip < len(row) else ""
        for ip in extract_ips(ip_cell):
            yield {
                "ip": ip,
                "application_name": last_app,
                "hostname": hostname,
                "server_role": role,
                "source_csv_row": idx,
            }


def normalize_inventory_rows(rows: list[list[str]]) -> tuple[list[dict[str, str | int]], str]:
    """
    Returns (flat_records, layout_note).
    """
    has_header, cmap = infer_layout(rows)

    if has_header and cmap:
        records = list(iter_flat_from_header(rows, cmap))
        return records, "header_row mapping"

    records = list(iter_flat_from_positional(rows))
    return records, "applications_positional"


def flat_records_to_csv_bytes(records: list[dict[str, str | int]]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ip", "application_name", "hostname", "server_role", "source_csv_row"])
    for rec in records:
        w.writerow(
            [
                rec["ip"],
                rec["application_name"],
                rec["hostname"],
                rec["server_role"],
                rec["source_csv_row"],
            ]
        )
    return buf.getvalue().encode("utf-8-sig")
