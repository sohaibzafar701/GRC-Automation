"""Parse Nexpose / InsightVM API v3 JSON (offline exports or live responses)."""

from __future__ import annotations

import json
from decimal import Decimal
from typing import Any, BinaryIO, Iterator

_ASSET_JSON_KEEP_KEYS = frozenset(
    {
        "id",
        "hostName",
        "os",
        "riskScore",
        "addresses",
        "assessedForVulnerabilities",
        "assessedForPolicies",
        "links",
        "configurations",
    }
)


def extract_first_json_object_bytes(raw: bytes) -> bytes:
    """Return the first top-level ``{ ... }`` slice only.

    Browser paste / manual saves sometimes append stray characters after the closing
    brace (e.g. ``}s``), which breaks strict parsers and ``ijson``. This scanner is
    string-aware so braces inside JSON strings do not change depth.
    """

    text = raw.decode("utf-8-sig")
    start = text.find("{")
    if start < 0:
        raise ValueError("No JSON object found in payload.")
    depth = 0
    in_string = False
    escape = False
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[start : i + 1].encode("utf-8")
        i += 1
    raise ValueError("Unterminated JSON object (truncated or invalid).")


def compact_asset_record(asset: dict[str, Any]) -> dict[str, Any]:
    return {k: asset[k] for k in _ASSET_JSON_KEEP_KEYS if k in asset}


def _json_safe(value: Any) -> Any:
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_safe(x) for x in value]
    return value


def dumps_compact(obj: dict[str, Any]) -> str:
    return json.dumps(_json_safe(obj), separators=(",", ":"))


def _float_score(value: Any) -> float:
    if value is None:
        return 0.0
    if isinstance(value, Decimal):
        return float(value)
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def normalize_asset_record(asset: dict[str, Any]) -> dict[str, Any]:
    aid = asset.get("id")
    if aid is None:
        raise ValueError("Asset missing id")
    hostname = str(asset.get("hostName") or "").strip()
    os_name = str(asset.get("os") or "").strip()
    addresses = asset.get("addresses") or []
    ips: list[str] = []
    if isinstance(addresses, list):
        for addr in addresses:
            if isinstance(addr, dict):
                ip = addr.get("ip")
                if ip:
                    ips.append(str(ip).strip())
    primary_ip = ips[0] if ips else ""
    ip_csv = ",".join(ips)
    assessed = bool(asset.get("assessedForVulnerabilities"))
    compact = compact_asset_record(asset)
    raw_json = dumps_compact(compact)
    return {
        "asset_id": int(aid),
        "hostname": hostname,
        "ip_address": ip_csv,
        "primary_ip": primary_ip,
        "os": os_name,
        "risk_score": _float_score(asset.get("riskScore")),
        "assessed_for_vulnerabilities": assessed,
        "raw_json": raw_json,
    }


def iter_normalized_assets_from_file(fp: BinaryIO) -> Iterator[dict[str, Any]]:
    import ijson

    for asset in ijson.items(fp, "resources.item"):
        if isinstance(asset, dict):
            yield normalize_asset_record(asset)
