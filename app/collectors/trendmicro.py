"""Trend Micro coverage collector."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from app.collectors.base import CollectorResult
from app.coverage.normalization import (
    match_keys,
    normalize_asset_type,
    normalize_fqdn,
    normalize_hostname,
    normalize_ip,
)
from app.models import NormalizedAsset
from app.trendmicro_client import TrendMicroClient

SOURCE_NAME = "trendmicro"
SNAPSHOT_ROOT = Path("data") / "snapshots"


def _flatten_values(data: Any) -> dict[str, Any]:
    flat: dict[str, Any] = {}

    def walk(node: Any, prefix: str = "") -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                next_prefix = f"{prefix}.{key}" if prefix else key
                if isinstance(value, (dict, list)):
                    walk(value, next_prefix)
                else:
                    flat[next_prefix] = value
                    flat[key] = value
        elif isinstance(node, list):
            for idx, value in enumerate(node):
                next_prefix = f"{prefix}[{idx}]"
                if isinstance(value, (dict, list)):
                    walk(value, next_prefix)
                else:
                    flat[next_prefix] = value
                    if prefix:
                        flat[prefix] = value

    walk(data)
    return flat


def _first_str(data: dict[str, Any], keys: list[str], default: str = "") -> str:
    for key in keys:
        value = data.get(key)
        if value is None:
            continue
        return value if isinstance(value, str) else str(value)
    return default


def _first_from_flat(flat: dict[str, Any], keys: list[str], default: str = "") -> str:
    for key in keys:
        value = flat.get(key)
        if value is None:
            continue
        if isinstance(value, list):
            if not value:
                continue
            value = value[0]
        if isinstance(value, str):
            cleaned = value.strip()
            if cleaned:
                return cleaned
            continue
        return str(value)
    return default


def _looks_like_ip(value: str) -> bool:
    candidate = value.strip().lower()
    if not candidate:
        return False
    if ":" in candidate:
        return True
    parts = candidate.split(".")
    if len(parts) != 4:
        return False
    return all(part.isdigit() for part in parts)


def _clean_hostname(value: str) -> str:
    cleaned = (value or "").strip()
    if not cleaned:
        return ""
    lowered = cleaned.lower()
    if _looks_like_ip(cleaned):
        return ""
    if "pattern" in lowered:
        return ""
    if lowered in {"unknown", "n/a", "na", "none", "null"}:
        return ""
    return cleaned


@dataclass(slots=True)
class TrendMicroRawSnapshot:
    endpoints: list[dict[str, Any]]
    servers: list[dict[str, Any]]
    fetched_at: datetime
    ips_rules: list[dict[str, Any]] = field(default_factory=list)


class TrendMicroCollector:
    source_name = SOURCE_NAME

    def __init__(self, client: TrendMicroClient | None = None) -> None:
        self.client = client or TrendMicroClient()

    def test_connection(self) -> tuple[bool, str]:
        message = asyncio.run(self.client.test_endpoints())
        return True, message

    def fetch(self, on_progress=None) -> TrendMicroRawSnapshot:
        async def _fetch():
            endpoints = await self.client.fetch_endpoints(on_progress=on_progress)
            servers = await self.client.fetch_servers(
                on_progress=on_progress, start_count=len(endpoints)
            )
            # IPS rule catalog (Workload Security only; empty on other tenants).
            try:
                ips_rules = await self.client.fetch_ips_rules()
            except Exception:  # noqa: BLE001 - virtual-patch catalog is best-effort
                ips_rules = []
            return endpoints, servers, ips_rules

        endpoints, servers, ips_rules = asyncio.run(_fetch())
        return TrendMicroRawSnapshot(
            endpoints=endpoints,
            servers=servers,
            fetched_at=datetime.utcnow(),
            ips_rules=ips_rules,
        )

    def save_snapshot(self, raw: TrendMicroRawSnapshot, coverage_run_id: int) -> str:
        run_dir = SNAPSHOT_ROOT / str(coverage_run_id) / SOURCE_NAME
        run_dir.mkdir(parents=True, exist_ok=True)
        endpoints_path = run_dir / "endpoints.json"
        servers_path = run_dir / "servers.json"
        endpoints_path.write_text(json.dumps(raw.endpoints, ensure_ascii=False), encoding="utf-8")
        servers_path.write_text(json.dumps(raw.servers, ensure_ascii=False), encoding="utf-8")
        (run_dir / "ips_rules.json").write_text(
            json.dumps(raw.ips_rules or [], ensure_ascii=False), encoding="utf-8"
        )
        return str(run_dir)

    def normalize(
        self,
        raw: TrendMicroRawSnapshot,
        coverage_run_id: int,
        raw_ref: str,
    ) -> list[NormalizedAsset]:
        assets: list[NormalizedAsset] = []
        for item in raw.endpoints:
            asset = self._normalize_item(item, coverage_run_id, raw_ref, fallback_type="endpoint")
            if asset:
                assets.append(asset)
        for item in raw.servers:
            asset = self._normalize_item(item, coverage_run_id, raw_ref, fallback_type="server")
            if asset:
                assets.append(asset)
        return assets

    def _normalize_item(
        self,
        item: dict[str, Any],
        coverage_run_id: int,
        raw_ref: str,
        *,
        fallback_type: str,
    ) -> NormalizedAsset | None:
        flat = _flatten_values(item)
        source_asset_id = _first_str(
            item,
            ["id", "ID", "endpointID", "serverID", "serverId", "agentGuid", "uuid", "hostGUID", "agentGUID"],
        )
        if not source_asset_id:
            return None
        hostname = normalize_hostname(
            _clean_hostname(
                _first_from_flat(
                    flat,
                    ["endpointName", "displayName", "hostName", "hostname", "computerName", "serverName", "name"],
                    "",
                )
            )
        )
        fqdn = normalize_fqdn(_first_from_flat(flat, ["fqdn", "FQDN", "dnsName"], ""))
        ip_address = normalize_ip(
            _first_from_flat(
                flat,
                ["lastIPUsed", "lastUsedIp", "ipAddress", "ip", "serverIp", "ipAddresses", "externalIp", "internalIp"],
                "",
            )
        )
        os_name = _first_from_flat(flat, ["osName", "platform", "os", "operatingSystem"], "")
        asset_type = normalize_asset_type(
            _first_from_flat(flat, ["type", "endpointType", "assetType"], fallback_type)
            or fallback_type
        )
        keys = match_keys(hostname=hostname, fqdn=fqdn, ip_address=ip_address)
        return NormalizedAsset(
            coverage_run_id=coverage_run_id,
            source_name=SOURCE_NAME,
            source_asset_id=str(source_asset_id),
            hostname=hostname,
            fqdn=fqdn,
            ip_address=ip_address,
            mac_address="",
            serial_number="",
            asset_type=asset_type,
            os_name=os_name,
            domain="",
            last_seen=None,
            raw_ref=raw_ref,
            **keys,
        )

    def collect(self, coverage_run_id: int, on_phase=None) -> tuple[CollectorResult, list[NormalizedAsset]]:
        def phase(name: str, count: int | None = None) -> None:
            if on_phase:
                on_phase(name, count)

        phase("fetching")
        raw = self.fetch(on_progress=lambda count: phase("fetching", count))
        phase("saving")
        raw_ref = self.save_snapshot(raw, coverage_run_id)
        phase("normalizing")
        assets = self.normalize(raw, coverage_run_id=coverage_run_id, raw_ref=raw_ref)
        return (
            CollectorResult(
                source_name=SOURCE_NAME,
                status="success",
                raw_file_path=raw_ref,
                raw_count=len(raw.endpoints) + len(raw.servers),
                normalized_count=len(assets),
            ),
            assets,
        )
