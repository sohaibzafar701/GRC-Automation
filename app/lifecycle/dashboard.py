"""Aggregations for the lifecycle dashboard, results table, and asset drill-down."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

from sqlalchemy import desc, func, or_
from sqlalchemy.orm import Session

from app.coverage.normalization import hostname_short_key, normalize_ip
from app.models import (
    AssetCve,
    AssetPosture,
    CoverageRun,
    DetectedTechnology,
    LifecycleFinding,
    TechnologyLifecycle,
    VirtualPatchRule,
)

STALE_REF_DAYS = 90


# ---------- run selection ----------

def latest_lifecycle_run_id(session: Session) -> int | None:
    row = (
        session.query(AssetPosture.coverage_run_id)
        .join(CoverageRun, CoverageRun.id == AssetPosture.coverage_run_id)
        .filter(CoverageRun.status == "completed")
        .order_by(desc(CoverageRun.started_at), desc(CoverageRun.id))
        .first()
    )
    return row[0] if row else None


# ---------- helpers ----------

def _tone_for_severity(sev: str) -> str:
    return {"critical": "red", "high": "orange", "medium": "yellow", "low": "gray", "info": "gray"}.get(sev, "gray")


def _count_by(session: Session, run_id: int, column) -> dict[str, int]:
    rows = (
        session.query(column, func.count(AssetPosture.id))
        .filter(AssetPosture.coverage_run_id == run_id)
        .group_by(column)
        .all()
    )
    return {str(k or "unknown"): int(v) for k, v in rows}


def _finding_type_counts(session: Session, run_id: int) -> dict[str, int]:
    rows = (
        session.query(LifecycleFinding.finding_type, func.count(LifecycleFinding.id))
        .filter(LifecycleFinding.coverage_run_id == run_id)
        .group_by(LifecycleFinding.finding_type)
        .all()
    )
    return {k: int(v) for k, v in rows}


def _distinct_assets_with_finding(session: Session, run_id: int, ftype: str, severity: str | None = None) -> int:
    q = session.query(func.count(func.distinct(LifecycleFinding.lansweeper_asset_id))).filter(
        LifecycleFinding.coverage_run_id == run_id,
        LifecycleFinding.finding_type == ftype,
    )
    if severity:
        q = q.filter(LifecycleFinding.severity == severity)
    return int(q.scalar() or 0)


# ---------- dashboard ----------

def lifecycle_overview(session: Session) -> dict[str, Any]:
    run_id = latest_lifecycle_run_id(session)
    if run_id is None:
        return {"has_data": False}

    run = session.get(CoverageRun, run_id)
    total_assets = (
        session.query(func.count(AssetPosture.id))
        .filter(AssetPosture.coverage_run_id == run_id)
        .scalar()
        or 0
    )
    lifecycle_counts = _count_by(session, run_id, AssetPosture.lifecycle_status)
    vp_counts = _count_by(session, run_id, AssetPosture.vp_status)
    ftypes = _finding_type_counts(session, run_id)

    ref_total = session.query(func.count(TechnologyLifecycle.id)).scalar() or 0
    stale_ref = sum(
        1
        for (lr,) in session.query(TechnologyLifecycle.last_reviewed_at).all()
        if lr is None or (datetime.utcnow() - lr).days > STALE_REF_DAYS
    )

    eol_assets = _distinct_assets_with_finding(session, run_id, "eol")
    eos_assets = _distinct_assets_with_finding(session, run_id, "eos")
    eol30 = _distinct_assets_with_finding(session, run_id, "eol_soon_30")
    eol60 = _distinct_assets_with_finding(session, run_id, "eol_soon_60")
    eol90 = _distinct_assets_with_finding(session, run_id, "eol_soon_90")
    exposed = ftypes.get("vulnerable_not_virtually_patched", 0)
    exposed_crit = _distinct_assets_with_finding(session, run_id, "vulnerable_not_virtually_patched", "critical")
    vpatched = ftypes.get("vulnerable_virtually_patched", 0)
    unknown_assets = lifecycle_counts.get("unknown", 0)
    stale_scans = (
        session.query(func.count(AssetPosture.id))
        .filter(AssetPosture.coverage_run_id == run_id, AssetPosture.scan_stale.is_(True))
        .scalar()
        or 0
    )

    # --- KPI strip (7) ---
    def kpi(label, value, sub, href, tone="gray"):
        return {"label": label, "value": value, "sub": sub, "href": href, "tone": tone}

    rurl = f"/lifecycle/results?run={run_id}"
    kpis = [
        kpi("Tracked Technologies", ref_total, f"{stale_ref} stale", "/lifecycle/technologies",
            "yellow" if stale_ref else "green"),
        kpi("EOL / EOS Now", eol_assets + eos_assets, f"{eol_assets} EOL · {eos_assets} EOS",
            f"{rurl}&finding=eol", "red" if (eol_assets + eos_assets) else "green"),
        kpi("EOL ≤ 90 days", eol30 + eol60 + eol90, f"{eol30}/{eol60}/{eol90} @30/60/90",
            f"{rurl}&finding=eol_soon_30", "orange" if (eol30 + eol60 + eol90) else "green"),
        kpi("Vulnerable & Exposed", exposed, f"{exposed_crit} with criticals",
            f"{rurl}&finding=vulnerable_not_virtually_patched", "red" if exposed else "green"),
        kpi("Vulnerable but Protected", vpatched, "virtual patch (prevent)",
            f"{rurl}&finding=vulnerable_virtually_patched", "yellow" if vpatched else "green"),
        kpi("Virtual Patch Coverage", vp_counts.get("covered", 0), f"{vp_counts.get('detect_only', 0)} detect-only",
            f"{rurl}&vp=covered", "green" if vp_counts.get("covered", 0) else "gray"),
        kpi("Unknown / Stale", unknown_assets + stale_scans, f"{unknown_assets} ver · {stale_scans} scan",
            f"{rurl}&status=unknown", "yellow" if (unknown_assets + stale_scans) else "green"),
    ]

    # --- Critical actions needed ---
    actions = [
        a for a in [
            _action("End-of-life technologies in production", eol_assets, "critical",
                    f"{rurl}&finding=eol", "Replace/upgrade — no vendor security support"),
            _action("Exposed: open criticals, no virtual patch", exposed_crit, "critical",
                    f"{rurl}&finding=vulnerable_not_virtually_patched", "Patch now or apply IPS prevent rule"),
            _action("Past end-of-support", eos_assets, "high",
                    f"{rurl}&finding=eos", "Plan upgrade — active support ended"),
            _action("Reaching EOL within 30 days", eol30, "high",
                    f"{rurl}&finding=eol_soon_30", "Schedule remediation"),
            _action("Stale lifecycle reference (>90d)", stale_ref, "medium",
                    "/lifecycle/technologies?status=needs_review", "Re-attest reference dates"),
        ]
        if a["count"]
    ]

    # --- posture matrix: technology_type x lifecycle bucket (from detected techs) ---
    matrix = _posture_matrix(session, run_id)

    # --- findings by severity ---
    sev_rows = (
        session.query(LifecycleFinding.severity, func.count(LifecycleFinding.id))
        .filter(LifecycleFinding.coverage_run_id == run_id)
        .group_by(LifecycleFinding.severity)
        .all()
    )
    sev_counts = {k: int(v) for k, v in sev_rows}

    # --- VP coverage + scan freshness ---
    scanned = (
        session.query(func.count(AssetPosture.id))
        .filter(AssetPosture.coverage_run_id == run_id, AssetPosture.last_scan_at.isnot(None))
        .scalar()
        or 0
    )

    return {
        "has_data": True,
        "run_id": run_id,
        "run_finished": (run.finished_at or run.started_at) if run else None,
        "total_assets": total_assets,
        "kpis": kpis,
        "actions": actions,
        "matrix": matrix,
        "severity": [
            {"label": s.title(), "count": sev_counts.get(s, 0), "tone": _tone_for_severity(s)}
            for s in ("critical", "high", "medium", "low", "info")
        ],
        "vp_coverage": [
            {"label": "Covered (all CVEs)", "count": vp_counts.get("covered", 0), "tone": "green"},
            {"label": "Partial coverage", "count": vp_counts.get("partial", 0), "tone": "orange"},
            {"label": "Detect-only", "count": vp_counts.get("detect_only", 0), "tone": "yellow"},
            {"label": "Not covered", "count": vp_counts.get("not_covered", 0), "tone": "red"},
            {"label": "No open CVEs (prevent on)", "count": vp_counts.get("no_open_cves", 0), "tone": "gray"},
            {"label": "N/A (no WS server)", "count": vp_counts.get("n/a", 0), "tone": "gray"},
        ],
        "scan_freshness": [
            {"label": "Fresh scan", "count": scanned - stale_scans, "tone": "green"},
            {"label": "Stale scan", "count": stale_scans, "tone": "orange"},
            {"label": "Never scanned", "count": total_assets - scanned, "tone": "gray"},
        ],
    }


def _action(label: str, count: int, severity: str, href: str, reason: str) -> dict[str, Any]:
    return {"label": label, "count": count, "severity": severity, "href": href,
            "reason": reason, "tone": _tone_for_severity(severity)}


def _posture_matrix(session: Session, run_id: int) -> dict[str, Any]:
    buckets = ("supported", "eol_soon", "eol_eos", "unknown")
    rows_raw = (
        session.query(
            DetectedTechnology.technology_type,
            DetectedTechnology.lifecycle_status,
            func.count(DetectedTechnology.id),
        )
        .filter(DetectedTechnology.coverage_run_id == run_id)
        .group_by(DetectedTechnology.technology_type, DetectedTechnology.lifecycle_status)
        .all()
    )
    grid: dict[str, dict[str, int]] = {}
    for ttype, status, count in rows_raw:
        b = grid.setdefault(ttype or "unknown", {k: 0 for k in buckets})
        if status == "supported":
            b["supported"] += count
        elif status in ("eol", "eos"):
            b["eol_eos"] += count
        elif status and status.startswith("eol_soon"):
            b["eol_soon"] += count
        else:
            b["unknown"] += count
    rows = []
    for ttype, b in sorted(grid.items()):
        total = sum(b.values())
        rows.append({
            "type": ttype,
            "total": total,
            "cells": [
                {"bucket": "supported", "count": b["supported"], "tone": "green"},
                {"bucket": "EOL ≤90d", "count": b["eol_soon"], "tone": "orange"},
                {"bucket": "EOL/EOS", "count": b["eol_eos"], "tone": "red"},
                {"bucket": "unknown", "count": b["unknown"], "tone": "gray"},
            ],
        })
    return {"columns": ["Supported", "EOL ≤90d", "EOL/EOS", "Unknown"], "rows": rows}


# ---------- results table ----------

_LIFECYCLE_FILTERS = {"all", "eol", "eos", "supported", "unknown"}
_VP_FILTERS = {"all", "covered", "detect_only", "not_covered", "n/a"}


def lifecycle_results_page(
    session: Session,
    *,
    run_id: int | None,
    status: str = "all",
    finding: str = "",
    vp: str = "all",
    asset_type: str = "all",
    search: str = "",
    limit: int = 500,
) -> dict[str, Any]:
    if run_id is None:
        run_id = latest_lifecycle_run_id(session)
    if run_id is None:
        return {"has_data": False, "rows": [], "run_id": None}

    q = session.query(AssetPosture).filter(AssetPosture.coverage_run_id == run_id)

    if status in _LIFECYCLE_FILTERS and status != "all":
        if status == "eol":
            q = q.filter(AssetPosture.lifecycle_status.in_(["eol", "eos"]))
        else:
            q = q.filter(AssetPosture.lifecycle_status == status)
    if vp in _VP_FILTERS and vp != "all":
        q = q.filter(AssetPosture.vp_status == vp)
    if asset_type != "all":
        q = q.filter(AssetPosture.asset_type == asset_type)
    if search.strip():
        like = f"%{search.strip()}%"
        q = q.filter(or_(AssetPosture.hostname.ilike(like), AssetPosture.ip_address.ilike(like)))
    if finding:
        asset_ids = session.query(LifecycleFinding.lansweeper_asset_id).filter(
            LifecycleFinding.coverage_run_id == run_id,
            LifecycleFinding.finding_type == finding,
        )
        q = q.filter(AssetPosture.lansweeper_asset_id.in_(asset_ids))

    total = q.count()
    postures = q.order_by(AssetPosture.risk_score.desc(), AssetPosture.hostname).limit(limit).all()

    # detected techs + findings grouped for the shown assets
    asset_ids = [p.lansweeper_asset_id for p in postures]
    techs: dict[str, list[DetectedTechnology]] = {}
    finds: dict[str, list[LifecycleFinding]] = {}
    if asset_ids:
        for d in (
            session.query(DetectedTechnology)
            .filter(DetectedTechnology.coverage_run_id == run_id,
                    DetectedTechnology.lansweeper_asset_id.in_(asset_ids))
            .all()
        ):
            techs.setdefault(d.lansweeper_asset_id, []).append(d)
        for f in (
            session.query(LifecycleFinding)
            .filter(LifecycleFinding.coverage_run_id == run_id,
                    LifecycleFinding.lansweeper_asset_id.in_(asset_ids))
            .all()
        ):
            finds.setdefault(f.lansweeper_asset_id, []).append(f)

    today = date.today()
    rows = [_result_row(p, techs.get(p.lansweeper_asset_id, []), finds.get(p.lansweeper_asset_id, []), today)
            for p in postures]

    asset_types = [t for (t,) in session.query(AssetPosture.asset_type).filter(
        AssetPosture.coverage_run_id == run_id).distinct().all()]

    return {
        "has_data": True,
        "run_id": run_id,
        "total": total,
        "shown": len(rows),
        "rows": rows,
        "asset_types": sorted(t for t in asset_types if t),
        "filters": {"status": status, "finding": finding, "vp": vp, "asset_type": asset_type, "search": search},
    }


def _result_row(p: AssetPosture, techs: list, finds: list, today: date) -> dict[str, Any]:
    dbs = [t for t in techs if t.technology_type == "DB"]
    return {
        "id": p.id,
        "asset_id": p.lansweeper_asset_id,
        "hostname": p.hostname or "(unknown)",
        "ip": p.ip_address,
        "asset_type": p.asset_type,
        "os": p.os_name,
        "os_build": p.os_build,
        "lifecycle_status": p.lifecycle_status,
        "lifecycle_tone": _lifecycle_tone(p.lifecycle_status),
        "dbs": [f"{d.technology_name} {d.detected_version}".strip() for d in dbs],
        "vuln_critical": p.vuln_critical,
        "vuln_high": p.vuln_high,
        "vp_status": p.vp_status,
        "vp_tone": _vp_tone(p.vp_status),
        "tm_mode": p.tm_mode,
        "patch_status": p.patch_status,
        "scan_stale": p.scan_stale,
        "risk_score": p.risk_score,
        "risk_tone": _risk_tone(p.risk_score),
        "findings": sorted(
            ({"type": f.finding_type, "severity": f.severity, "title": f.title,
              "tone": _tone_for_severity(f.severity)} for f in finds),
            key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(x["severity"], 5),
        ),
    }


def _asset_open_cves(session: Session, run_id: int, posture: AssetPosture) -> list[dict[str, Any]]:
    """Open CVEs for one asset (from the Rapid7 report) flagged covered/exposed by IPS."""
    host_key = hostname_short_key(posture.hostname)
    ip_key = normalize_ip(posture.ip_address)
    q = session.query(AssetCve)
    if host_key:
        rows = q.filter(AssetCve.host_key == host_key).all()
    else:
        rows = []
    if not rows and ip_key:
        rows = session.query(AssetCve).filter(AssetCve.ip_key == ip_key).all()
    if not rows:
        return []
    # prevent-mode CVEs for this asset
    prevent: set[str] = set()
    for vp in (
        session.query(VirtualPatchRule)
        .filter(VirtualPatchRule.coverage_run_id == run_id,
                VirtualPatchRule.lansweeper_asset_id == posture.lansweeper_asset_id,
                VirtualPatchRule.mode == "prevent")
        .all()
    ):
        prevent.update(c.strip().upper() for c in (vp.mapped_cve or "").split(",") if c.strip())
    # worst severity per cve
    best: dict[str, dict[str, Any]] = {}
    rank = {"critical": 3, "high": 2, "medium": 1}
    for r in rows:
        cur = best.get(r.cve_id)
        if cur is None or rank.get(r.severity, 0) > rank.get(cur["severity"], 0):
            best[r.cve_id] = {"cve_id": r.cve_id, "severity": r.severity, "cvss": r.cvss,
                              "covered": r.cve_id in prevent}
    out = list(best.values())
    # covered first, then by severity/CVSS (so prevent-covered CVEs are always visible)
    out.sort(key=lambda c: (not c["covered"], -(rank.get(c["severity"], 0)), -(c["cvss"] or 0)))
    return out[:1000]


def _lifecycle_tone(status: str) -> str:
    return {"eol": "red", "eos": "red", "eol_soon_30": "orange", "eol_soon_60": "yellow",
            "eol_soon_90": "yellow", "supported": "green"}.get(status, "gray")


def _vp_tone(status: str) -> str:
    return {"covered": "green", "partial": "orange", "detect_only": "yellow",
            "not_covered": "red", "no_open_cves": "gray"}.get(status, "gray")


def _risk_tone(score: float) -> str:
    if score >= 70:
        return "red"
    if score >= 40:
        return "orange"
    if score >= 15:
        return "yellow"
    return "green"


# ---------- asset drill-down ----------

def lifecycle_asset_detail(session: Session, run_id: int, asset_id: str) -> dict[str, Any] | None:
    posture = (
        session.query(AssetPosture)
        .filter(AssetPosture.coverage_run_id == run_id, AssetPosture.lansweeper_asset_id == asset_id)
        .first()
    )
    if posture is None:
        return None
    techs = (
        session.query(DetectedTechnology)
        .filter(DetectedTechnology.coverage_run_id == run_id,
                DetectedTechnology.lansweeper_asset_id == asset_id)
        .all()
    )
    finds = (
        session.query(LifecycleFinding)
        .filter(LifecycleFinding.coverage_run_id == run_id,
                LifecycleFinding.lansweeper_asset_id == asset_id)
        .all()
    )
    rules = (
        session.query(VirtualPatchRule)
        .filter(VirtualPatchRule.coverage_run_id == run_id,
                VirtualPatchRule.lansweeper_asset_id == asset_id)
        .order_by(VirtualPatchRule.mode.desc(), VirtualPatchRule.rule_id)
        .limit(500)
        .all()
    )
    cves = _asset_open_cves(session, run_id, posture)
    return {
        "posture": posture,
        "techs": techs,
        "findings": sorted(finds, key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(f.severity, 5)),
        "rules": rules,
        "cves": cves,
        "rule_total": session.query(func.count(VirtualPatchRule.id)).filter(
            VirtualPatchRule.coverage_run_id == run_id,
            VirtualPatchRule.lansweeper_asset_id == asset_id).scalar() or 0,
        "lifecycle_tone": _lifecycle_tone(posture.lifecycle_status),
        "vp_tone": _vp_tone(posture.vp_status),
        "risk_tone": _risk_tone(posture.risk_score),
    }
