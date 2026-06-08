"""Enrich AssetPosture + DetectedTechnology from Rapid7 (read from the run snapshot).

No extra API calls: the coverage collector already saves every asset's full record
(software, vulnerabilities summary, osFingerprint, history) to
``data/snapshots/<run>/rapid7/assets.json``. We read that, map each Lansweeper
baseline asset to its matched Rapid7 asset (via CoverageToolMatch), and pull:
  * vulnerability severity counts  (critical/severe/moderate -> critical/high/medium)
  * last scan date + staleness     (from history)
  * OS build                       (from osFingerprint, when Lansweeper lacked it)
  * detected DB engines + versions (from software -> DetectedTechnology, source=rapid7)

Per-CVE enumeration is intentionally NOT done here: one asset can carry ~2000 vulns
across hundreds of pages, and many Rapid7 vulns have no CVE. The (asset, CVE) join
for virtual patching is handled report-side in a later milestone.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.lifecycle.detect import parse_software_db
from app.models import (
    AssetPosture,
    CoverageResult,
    CoverageToolMatch,
    DetectedTechnology,
)

SNAPSHOT_ROOT = Path("data") / "snapshots"
SCAN_STALE_DAYS = 30


@dataclass(slots=True)
class EnrichSummary:
    available: bool = False
    enriched_assets: int = 0
    with_vulns: int = 0
    stale_scans: int = 0
    db_rows: int = 0
    db_breakdown: dict[str, int] = field(default_factory=dict)


def rapid7_snapshot_path(run_id: int) -> Path:
    return SNAPSHOT_ROOT / str(run_id) / "rapid7" / "assets.json"


def _load_index(run_id: int) -> dict[str, dict[str, Any]] | None:
    path = rapid7_snapshot_path(run_id)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    records = data.get("resources", []) if isinstance(data, dict) else []
    index: dict[str, dict[str, Any]] = {}
    for rec in records:
        if isinstance(rec, dict) and rec.get("id") is not None:
            index[str(rec["id"])] = rec
    return index


def _parse_date(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    raw = value.strip().replace("Z", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(raw[: len(fmt) + 6], fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(raw)
    except ValueError:
        return None


def _latest_scan_date(history: Any) -> datetime | None:
    if not isinstance(history, list):
        return None
    dates: list[datetime] = []
    for entry in history:
        if not isinstance(entry, dict):
            continue
        # prefer actual scan events, fall back to any dated event
        d = _parse_date(entry.get("date"))
        if d:
            dates.append(d)
    return max(dates) if dates else None


def _match_map(session: Session, run_id: int) -> dict[str, str]:
    """lansweeper_asset_id -> matched Rapid7 asset id (from CoverageToolMatch)."""
    rows = (
        session.query(CoverageResult.lansweeper_asset_id, CoverageToolMatch.matched_asset_id)
        .join(CoverageToolMatch, CoverageToolMatch.coverage_result_id == CoverageResult.id)
        .filter(
            CoverageResult.coverage_run_id == run_id,
            CoverageToolMatch.tool_name == "rapid7",
        )
        .all()
    )
    return {ls_id: r7_id for ls_id, r7_id in rows if r7_id}


def enrich_from_rapid7(session: Session, run_id: int) -> EnrichSummary:
    summary = EnrichSummary()
    index = _load_index(run_id)
    if index is None:
        return summary  # rapid7 not part of this run
    summary.available = True

    matches = _match_map(session, run_id)
    now = datetime.utcnow()

    # idempotent: clear prior rapid7-sourced detections for this run
    session.query(DetectedTechnology).filter(
        DetectedTechnology.coverage_run_id == run_id,
        DetectedTechnology.source == "rapid7",
    ).delete(synchronize_session=False)

    postures = (
        session.query(AssetPosture).filter(AssetPosture.coverage_run_id == run_id).all()
    )
    db_breakdown: dict[str, int] = {}

    for posture in postures:
        rid = matches.get(posture.lansweeper_asset_id)
        if not rid or rid not in index:
            continue
        rec = index[rid]
        summary.enriched_assets += 1

        # --- vulnerability severity counts ---
        vsum = rec.get("vulnerabilities") or {}
        if isinstance(vsum, dict):
            posture.vuln_critical = int(vsum.get("critical") or 0)
            posture.vuln_high = int(vsum.get("severe") or 0)
            posture.vuln_medium = int(vsum.get("moderate") or 0)
            if (vsum.get("total") or 0) > 0:
                summary.with_vulns += 1

        # --- scan freshness ---
        scan_dt = _latest_scan_date(rec.get("history"))
        if scan_dt:
            posture.last_scan_at = scan_dt
            posture.scan_stale = (now - scan_dt) > timedelta(days=SCAN_STALE_DAYS)
            if posture.scan_stale:
                summary.stale_scans += 1

        # --- OS build from osFingerprint when Lansweeper lacked it ---
        if not posture.os_build:
            fp = rec.get("osFingerprint") or {}
            if isinstance(fp, dict):
                posture.os_build = str(fp.get("version") or "")[:128]

        # --- detected DB engines from software ---
        seen: set[tuple[str, str]] = set()
        for sw in rec.get("software") or []:
            if not isinstance(sw, dict):
                continue
            parsed = parse_software_db(sw.get("product"), sw.get("vendor"), sw.get("description"))
            if parsed is None:
                continue
            key = (parsed.technology_name, parsed.cycle_key)
            if key in seen:
                continue
            seen.add(key)
            session.add(
                DetectedTechnology(
                    coverage_run_id=run_id,
                    lansweeper_asset_id=posture.lansweeper_asset_id,
                    hostname=posture.hostname,
                    technology_type=parsed.technology_type,
                    technology_name=parsed.technology_name,
                    detected_version=parsed.version,
                    cycle_key=parsed.cycle_key,
                    raw_value=(sw.get("description") or sw.get("product") or "")[:512],
                    source="rapid7",
                    lifecycle_status="unknown",
                )
            )
            summary.db_rows += 1
            db_breakdown[parsed.technology_name] = db_breakdown.get(parsed.technology_name, 0) + 1

    summary.db_breakdown = db_breakdown
    session.commit()
    return summary
