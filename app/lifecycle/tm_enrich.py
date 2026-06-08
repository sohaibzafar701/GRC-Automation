"""Enrich AssetPosture + VirtualPatchRule from Trend Micro Workload Security.

Reads the run snapshot (servers.json with intrusionPrevention expand + ips_rules.json),
maps each Lansweeper baseline asset to its matched TM server (via CoverageToolMatch),
and records protection/IPS posture plus the applied virtual-patch rules and their
mapped CVEs.

Virtual patching applies to SERVERS (Cloud One Workload Security). A CVE is treated as
*blocked (prevent)* on a server when the server's IPS state is ``prevent`` and the
assigned rule is not ``detectOnly``; otherwise the assigned rule is *detect-only*.
The actual (asset, CVE) vulnerable-but-protected join against Rapid7 is milestone 5.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.coverage.normalization import hostname_short_key, normalize_ip
from app.models import AssetPosture, VirtualPatchRule

SNAPSHOT_ROOT = Path("data") / "snapshots"
RULE_STALE_DAYS = 365  # an IPS rule not updated in a year is "stale"


@dataclass(slots=True)
class TmEnrichSummary:
    available: bool = False
    matched_servers: int = 0
    protected: int = 0
    prevent_mode: int = 0
    detect_mode: int = 0
    vp_rule_rows: int = 0
    vp_status_breakdown: dict[str, int] = field(default_factory=dict)


def _snapshot_dir(run_id: int) -> Path:
    return SNAPSHOT_ROOT / str(run_id) / "trendmicro"


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def _epoch_ms_to_dt(value: Any) -> datetime | None:
    try:
        return datetime.fromtimestamp(int(value) / 1000, tz=timezone.utc).replace(tzinfo=None)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _build_server_indexes(
    servers: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Index WS servers by short hostname and by IP.

    We match Lansweeper baseline assets to WS *servers* directly (by host/IP) rather
    than via CoverageToolMatch, because the coverage match often points at the XDR
    *endpoint* record for the same host — but virtual patching lives on the WS server.
    """
    by_host: dict[str, dict[str, Any]] = {}
    by_ip: dict[str, dict[str, Any]] = {}
    for comp in servers:
        if not isinstance(comp, dict):
            continue
        host_key = hostname_short_key(comp.get("hostName") or comp.get("displayName") or "")
        if host_key:
            by_host.setdefault(host_key, comp)
        ip_key = normalize_ip(comp.get("lastIPUsed") or "")
        if ip_key:
            by_ip.setdefault(ip_key, comp)
    return by_host, by_ip


def _build_rule_index(rules: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    index: dict[int, dict[str, Any]] = {}
    for rule in rules or []:
        rid = rule.get("ID")
        if rid is not None:
            index[int(rid)] = rule
    return index


def enrich_from_trendmicro(session: Session, run_id: int) -> TmEnrichSummary:
    summary = TmEnrichSummary()
    snap = _snapshot_dir(run_id)
    servers = _load_json(snap / "servers.json")
    if not isinstance(servers, list):
        return summary  # TM not part of this run
    summary.available = True
    rules = _load_json(snap / "ips_rules.json") or []
    rule_index = _build_rule_index(rules)
    by_host, by_ip = _build_server_indexes(servers)

    # idempotent
    session.query(VirtualPatchRule).filter(
        VirtualPatchRule.coverage_run_id == run_id
    ).delete(synchronize_session=False)

    postures = (
        session.query(AssetPosture).filter(AssetPosture.coverage_run_id == run_id).all()
    )
    breakdown: dict[str, int] = {}
    vp_rows: list[VirtualPatchRule] = []

    for posture in postures:
        # match this Lansweeper asset to a WS server by hostname, then IP
        comp = by_host.get(hostname_short_key(posture.hostname))
        if comp is None and posture.ip_address:
            comp = by_ip.get(normalize_ip(posture.ip_address))
        if comp is None:
            posture.vp_status = "n/a"  # no WS server for this asset -> no virtual patching
            continue
        tm_id = comp.get("ID") if comp.get("ID") is not None else comp.get("id")
        summary.matched_servers += 1

        agent_status = str((comp.get("computerStatus") or {}).get("agentStatus") or "").lower()
        agent_online = agent_status == "active"
        ips = comp.get("intrusionPrevention") or {}
        state = str(ips.get("state") or "off").lower()  # prevent | detect | off
        rule_ids = [int(r) for r in (ips.get("ruleIDs") or []) if isinstance(r, (int, str)) and str(r).isdigit()]

        posture.tm_agent_online = agent_online
        posture.tm_policy = str(comp.get("policyID") or "")
        posture.tm_ips_enabled = state in {"prevent", "detect"}
        posture.tm_mode = state
        posture.tm_protected = agent_online and posture.tm_ips_enabled

        if state == "prevent":
            summary.prevent_mode += 1
        elif state == "detect":
            summary.detect_mode += 1
        if posture.tm_protected:
            summary.protected += 1

        # applied virtual-patch rules that map to CVEs
        cve_rule_count = 0
        for rid in rule_ids:
            rule = rule_index.get(rid)
            if rule is None:
                continue
            cves = rule.get("CVE") or []
            if not cves:
                continue
            cve_rule_count += 1
            detect_only = bool(rule.get("detectOnly"))
            mode = "prevent" if (state == "prevent" and not detect_only) else (
                "detect" if state in {"prevent", "detect"} else "off"
            )
            vp_rows.append(
                VirtualPatchRule(
                    coverage_run_id=run_id,
                    lansweeper_asset_id=posture.lansweeper_asset_id,
                    hostname=posture.hostname,
                    tm_computer_id=str(tm_id),
                    rule_id=rid,
                    rule_name=str(rule.get("name") or "")[:512],
                    mapped_cve=",".join(str(c) for c in cves),
                    severity=str(rule.get("severity") or ""),
                    mode=mode,
                    rule_updated_at=_epoch_ms_to_dt(rule.get("lastUpdated")),
                )
            )

        # per-server virtual-patch status
        if not posture.tm_ips_enabled or cve_rule_count == 0:
            posture.vp_status = "not_covered"
        elif state == "prevent":
            posture.vp_status = "covered"
        else:
            posture.vp_status = "detect_only"
        breakdown[posture.vp_status] = breakdown.get(posture.vp_status, 0) + 1

    if vp_rows:
        session.bulk_save_objects(vp_rows)
        summary.vp_rule_rows = len(vp_rows)
    summary.vp_status_breakdown = breakdown
    session.commit()
    return summary
