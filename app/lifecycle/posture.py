"""Inventory-driven detection, scoped seeding, and reference matching.

Flow per coverage run:
  1. extract_detected_technologies()  -- pure, no network. Parses Lansweeper OS
     strings into DetectedTechnology rows and creates per-asset AssetPosture rows.
  2. seed_and_match_for_run()         -- seeds the lifecycle reference ONLY for the
     products/cycles actually detected (so the table reflects OUR assets, not the
     whole endoflife.date catalog), then links each detection to its reference row
     and computes a basic lifecycle_status.

This is what scopes the reference to real inventory (the milestone-2 fix).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import Any

from sqlalchemy.orm import Session

from app.lifecycle.detect import parse_os
from app.lifecycle.endoflife import DEFAULT_PRODUCTS, seed_reference
from app.models import (
    AssetPosture,
    DetectedTechnology,
    NormalizedAsset,
    TechnologyLifecycle,
)

SCAN_STALE_DAYS = 30


@dataclass(slots=True)
class DetectSummary:
    assets: int = 0
    os_detected: int = 0
    distinct_products: set[str] = field(default_factory=set)
    seeded: dict[str, Any] = field(default_factory=dict)
    matched: int = 0
    unmatched: int = 0
    pruned: int = 0
    rapid7: dict[str, Any] = field(default_factory=dict)
    trendmicro: dict[str, Any] = field(default_factory=dict)
    findings: dict[str, Any] = field(default_factory=dict)


def extract_detected_technologies(session: Session, run_id: int) -> DetectSummary:
    """Build DetectedTechnology + AssetPosture rows from a run's Lansweeper assets."""
    summary = DetectSummary()

    # idempotent: clear prior rows for this run
    session.query(DetectedTechnology).filter(
        DetectedTechnology.coverage_run_id == run_id
    ).delete(synchronize_session=False)
    session.query(AssetPosture).filter(
        AssetPosture.coverage_run_id == run_id
    ).delete(synchronize_session=False)

    assets = (
        session.query(NormalizedAsset)
        .filter(
            NormalizedAsset.coverage_run_id == run_id,
            NormalizedAsset.source_name == "lansweeper",
        )
        .all()
    )
    for asset in assets:
        summary.assets += 1
        parsed = parse_os(asset.os_name)
        posture = AssetPosture(
            coverage_run_id=run_id,
            lansweeper_asset_id=asset.source_asset_id,
            hostname=asset.hostname,
            ip_address=asset.ip_address,
            asset_type=asset.asset_type,
            os_name=asset.os_name or "",
            os_version=parsed.version if parsed else "",
            os_build=parsed.build if parsed else "",
            last_seen=asset.last_seen,  # Lansweeper discovery freshness (informational)
            # scan_stale reflects the Rapid7 VULN-SCAN freshness only (todo #3); set
            # during Rapid7 enrichment. Default False here.
            lifecycle_status="unknown",
        )
        session.add(posture)

        if parsed:
            summary.os_detected += 1
            summary.distinct_products.add(parsed.product_slug)
            session.add(
                DetectedTechnology(
                    coverage_run_id=run_id,
                    lansweeper_asset_id=asset.source_asset_id,
                    hostname=asset.hostname,
                    technology_type=parsed.technology_type,
                    technology_name=parsed.technology_name,
                    detected_version=parsed.version,
                    cycle_key=parsed.cycle_key,
                    raw_value=asset.os_name or "",
                    source="lansweeper",
                    lifecycle_status="unknown",
                )
            )
    session.commit()
    return summary


def _detected_slugs(session: Session, run_id: int) -> set[str]:
    """endoflife.date slugs for every technology detected in this run (OS + DB)."""
    name_to_slug = {meta["name"]: slug for slug, meta in DEFAULT_PRODUCTS.items()}
    names = (
        session.query(DetectedTechnology.technology_name)
        .filter(DetectedTechnology.coverage_run_id == run_id)
        .distinct()
        .all()
    )
    return {name_to_slug[n] for (n,) in names if n in name_to_slug}


def _detected_cycle_filter(session: Session, run_id: int) -> dict[str, set[str]]:
    """Map endoflife.date slug -> set of cycle keys detected in this run."""
    filt: dict[str, set[str]] = {}
    rows = (
        session.query(DetectedTechnology.technology_name, DetectedTechnology.cycle_key)
        .filter(DetectedTechnology.coverage_run_id == run_id)
        .distinct()
        .all()
    )
    name_to_slug = {meta["name"]: slug for slug, meta in DEFAULT_PRODUCTS.items()}
    for name, cycle_key in rows:
        slug = name_to_slug.get(name)
        if slug and cycle_key:
            filt.setdefault(slug, set()).add(cycle_key)
    return filt


def _compute_lifecycle_status(eol: date | None, today: date) -> str:
    if eol is None:
        return "unknown"
    days = (eol - today).days
    if days < 0:
        return "eol"
    if days <= 30:
        return "eol_soon_30"
    if days <= 60:
        return "eol_soon_60"
    if days <= 90:
        return "eol_soon_90"
    return "supported"


def match_detected_to_reference(session: Session, run_id: int) -> tuple[int, int]:
    """Link each DetectedTechnology to a TechnologyLifecycle row + set status."""
    today = date.today()
    name_to_slug = {meta["name"]: slug for slug, meta in DEFAULT_PRODUCTS.items()}
    matched = unmatched = 0

    # index reference rows by (technology_name, cycle)
    ref_index: dict[tuple[str, str], TechnologyLifecycle] = {}
    for row in session.query(TechnologyLifecycle).all():
        ref_index[(row.technology_name, row.cycle)] = row

    detections = (
        session.query(DetectedTechnology)
        .filter(DetectedTechnology.coverage_run_id == run_id)
        .all()
    )
    # cache posture per asset to mirror OS lifecycle_status onto it
    postures = {
        p.lansweeper_asset_id: p
        for p in session.query(AssetPosture).filter(
            AssetPosture.coverage_run_id == run_id
        )
    }

    for det in detections:
        ref = ref_index.get((det.technology_name, det.cycle_key))
        if ref is None:
            # Parsed the OS but no reference cycle matches. For Windows desktop the
            # endoflife.date cycle is feature-release specific (e.g. 11-24h2) which
            # "Win 11" can't pin down, so this is genuinely indeterminate, not unknown.
            det.lifecycle_status = "indeterminate"
            unmatched += 1
            continue
        det.matched_lifecycle_id = ref.id
        det.lifecycle_status = _compute_lifecycle_status(ref.eol_date, today)
        matched += 1
        # mirror the OS row's status onto the asset posture
        if det.technology_type == "OS":
            posture = postures.get(det.lansweeper_asset_id)
            if posture is not None:
                posture.lifecycle_status = det.lifecycle_status
    session.commit()
    return matched, unmatched


def prune_generic_reference(session: Session, run_id: int) -> int:
    """Delete endoflife.date reference rows NOT detected in this run.

    Keeps human-edited / manual rows and rows currently matched by a detection.
    This is what trims the table down to our own assets' technologies.
    """
    matched_ids = {
        det.matched_lifecycle_id
        for det in session.query(DetectedTechnology.matched_lifecycle_id).filter(
            DetectedTechnology.coverage_run_id == run_id,
            DetectedTechnology.matched_lifecycle_id.isnot(None),
        )
    }
    candidates = (
        session.query(TechnologyLifecycle)
        .filter(
            TechnologyLifecycle.source == "endoflife.date",
            TechnologyLifecycle.human_edited.is_(False),
        )
        .all()
    )
    pruned = 0
    for row in candidates:
        if row.id not in matched_ids:
            session.delete(row)
            pruned += 1
    session.commit()
    return pruned


def seed_and_match_for_run(
    session: Session, run_id: int, *, prune: bool = True
) -> DetectSummary:
    """Full inventory-driven cycle for one run.

    detect OS (Lansweeper) -> enrich from Rapid7 (vuln/scan/DB) -> scoped seed
    (OS + DB products) -> match -> prune.
    """
    summary = extract_detected_technologies(session, run_id)

    # Rapid7 enrichment adds DB detections + posture before seeding/matching so
    # DB products get scope-seeded and matched too. Best-effort (snapshot-based).
    try:
        from app.lifecycle.rapid7_enrich import enrich_from_rapid7

        enrich = enrich_from_rapid7(session, run_id)
        summary.rapid7 = {
            "available": enrich.available,
            "enriched_assets": enrich.enriched_assets,
            "with_vulns": enrich.with_vulns,
            "stale_scans": enrich.stale_scans,
            "db_rows": enrich.db_rows,
            "db_breakdown": enrich.db_breakdown,
        }
        # widen the product set with any DB products Rapid7 detected
        for slug in _detected_slugs(session, run_id):
            summary.distinct_products.add(slug)
    except Exception:  # noqa: BLE001 - enrichment is best-effort
        pass

    if not summary.distinct_products:
        return summary

    products = {
        slug: meta
        for slug, meta in DEFAULT_PRODUCTS.items()
        if slug in summary.distinct_products
    }
    cycle_filter = _detected_cycle_filter(session, run_id)
    seed_summary = seed_reference(
        session, products=products, cycle_filter=cycle_filter, refresh=True
    )
    summary.seeded = seed_summary.as_dict()

    matched, unmatched = match_detected_to_reference(session, run_id)
    summary.matched, summary.unmatched = matched, unmatched

    # Trend Micro Workload Security: protection + virtual-patch posture (best-effort).
    try:
        from app.lifecycle.tm_enrich import enrich_from_trendmicro

        tm = enrich_from_trendmicro(session, run_id)
        summary.trendmicro = {
            "available": tm.available,
            "matched_servers": tm.matched_servers,
            "protected": tm.protected,
            "prevent_mode": tm.prevent_mode,
            "detect_mode": tm.detect_mode,
            "vp_rule_rows": tm.vp_rule_rows,
            "vp_status_breakdown": tm.vp_status_breakdown,
        }
    except Exception:  # noqa: BLE001 - enrichment is best-effort
        pass

    # Only prune when seeding fully succeeded — a transient endoflife.date failure
    # must never wipe good reference rows.
    seed_ok = not seed_summary.products_failed and seed_summary.products_fetched > 0
    if prune and seed_ok:
        summary.pruned = prune_generic_reference(session, run_id)

    # Findings engine: roll posture + detections into LifecycleFinding rows and run
    # the compensating-control join. Runs last (needs lifecycle match + TM vp_status).
    try:
        from app.lifecycle.findings import build_findings

        fnd = build_findings(session, run_id)
        summary.findings = {"total": fnd.findings, "by_type": fnd.by_type}

        from app.lifecycle.notifications import generate_notifications

        generate_notifications(session, run_id)
    except Exception:  # noqa: BLE001 - best-effort
        pass

    return summary
