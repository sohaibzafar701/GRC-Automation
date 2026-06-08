"""Findings engine: roll posture + detections into LifecycleFinding rows (todo #7)
and run the virtual-patch compensating-control join (todo #5).

Compensating-control note (asset-level): an exact (asset, CVE) intersection of
Rapid7-vulnerable CVEs vs Trend Micro prevent-mode CVEs is not affordable from the
live API (≈2000 vulns/asset; many without CVEs). So the join here is ASSET-LEVEL:
an asset with open critical/high vulnerabilities is classified
  * vulnerable_virtually_patched      -> IPS is in PREVENT mode with CVE rules (vp_status='covered')
  * vulnerable_not_virtually_patched  -> no active prevent-mode virtual patching
The prevent-mode CVE evidence per server lives in VirtualPatchRule. CVE-level
precision is a later enhancement via a Rapid7 SQL-query report.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date
from typing import Any

from sqlalchemy.orm import Session

from app.models import (
    AssetCve,
    AssetPosture,
    DetectedTechnology,
    LifecycleFinding,
    TechnologyLifecycle,
    VirtualPatchRule,
)

# finding_type -> severity
SEVERITY = {
    "eol": "critical",
    "eos": "high",
    "eol_soon_30": "high",
    "eol_soon_60": "medium",
    "eol_soon_90": "low",
    "vulnerable_not_virtually_patched": "critical",
    "vulnerable_virtually_patched": "medium",
    "critical_patch_missing": "high",
    "unknown_version": "info",
}

# risk weight per finding (summed, capped at 100)
RISK_WEIGHT = {
    "eol": 40,
    "eos": 25,
    "eol_soon_30": 20,
    "eol_soon_60": 12,
    "eol_soon_90": 6,
    "vulnerable_not_virtually_patched": 35,
    "vulnerable_virtually_patched": 12,
    "critical_patch_missing": 15,
    "unknown_version": 2,
}

_LIFECYCLE_FINDING_TYPES = {"eol", "eol_soon_30", "eol_soon_60", "eol_soon_90"}


@dataclass(slots=True)
class FindingsSummary:
    assets: int = 0
    findings: int = 0
    by_type: dict[str, int] = field(default_factory=dict)


def build_findings(session: Session, run_id: int) -> FindingsSummary:
    summary = FindingsSummary()
    today = date.today()

    session.query(LifecycleFinding).filter(
        LifecycleFinding.coverage_run_id == run_id
    ).delete(synchronize_session=False)

    # detections grouped by asset
    detections: dict[str, list[DetectedTechnology]] = {}
    for det in (
        session.query(DetectedTechnology)
        .filter(DetectedTechnology.coverage_run_id == run_id)
        .all()
    ):
        detections.setdefault(det.lansweeper_asset_id, []).append(det)

    # reference rows (for eos_date lookup) by id
    ref_by_id = {
        r.id: r for r in session.query(TechnologyLifecycle).all()
    }

    cve_ctx = _build_cve_context(session, run_id)

    postures = (
        session.query(AssetPosture).filter(AssetPosture.coverage_run_id == run_id).all()
    )
    rows: list[LifecycleFinding] = []

    for posture in postures:
        summary.assets += 1
        asset_findings: list[tuple[str, str, str, dict[str, Any]]] = []  # (type, severity, tech, evidence)
        worst_lifecycle = "supported"

        for det in detections.get(posture.lansweeper_asset_id, []):
            ref = ref_by_id.get(det.matched_lifecycle_id) if det.matched_lifecycle_id else None
            label = f"{det.technology_name} {det.detected_version}".strip()

            # End-of-support (active support ended but not yet EOL)
            if ref and ref.eos_date and ref.eos_date < today and det.lifecycle_status != "eol":
                asset_findings.append((
                    "eos", SEVERITY["eos"], label,
                    {"eos_date": ref.eos_date.isoformat(), "technology": label, "source": det.source},
                ))

            if det.lifecycle_status in _LIFECYCLE_FINDING_TYPES:
                ev = {"technology": label, "source": det.source, "lifecycle_status": det.lifecycle_status}
                if ref and ref.eol_date:
                    ev["eol_date"] = ref.eol_date.isoformat()
                    ev["days_to_eol"] = (ref.eol_date - today).days
                asset_findings.append((det.lifecycle_status, SEVERITY[det.lifecycle_status], label, ev))
                worst_lifecycle = _worse(worst_lifecycle, det.lifecycle_status)

        # unknown / indeterminate only (no supported, no eol-ish match)
        det_list = detections.get(posture.lansweeper_asset_id, [])
        if det_list and all(d.lifecycle_status in {"unknown", "indeterminate"} for d in det_list) and not asset_findings:
            asset_findings.append((
                "unknown_version", SEVERITY["unknown_version"], det_list[0].technology_name,
                {"reason": "version present but not mappable to a lifecycle cycle"},
            ))
            worst_lifecycle = "unknown"

        # --- compensating-control join ---
        cve_finding = _cve_level_finding(posture, cve_ctx) if cve_ctx["has_data"] else None
        if cve_finding is not None:
            asset_findings.append(cve_finding)
        elif (posture.vuln_critical or 0) + (posture.vuln_high or 0) > 0:
            # asset-level fallback (no CVE-report data for this asset)
            open_crit = posture.vuln_critical or 0
            if posture.vp_status == "covered":
                ftype = "vulnerable_virtually_patched"
                posture.patch_status = "vulnerable_protected"
                sev = "medium" if open_crit > 0 else "low"
            else:
                ftype = "vulnerable_not_virtually_patched"
                posture.patch_status = "exposed"
                sev = "critical" if open_crit > 0 else "high"
            asset_findings.append((
                ftype, sev, "",
                {"critical": open_crit, "high": posture.vuln_high or 0,
                 "vp_status": posture.vp_status, "tm_mode": posture.tm_mode, "level": "asset"},
            ))
        else:
            posture.patch_status = "no_known_critical" if posture.last_scan_at else "unknown"

        # persist findings + compute risk score
        score = 0.0
        type_counts = {}
        for ftype, severity, tech, evidence in asset_findings:
            score += RISK_WEIGHT.get(ftype, 0)
            type_counts[ftype] = type_counts.get(ftype, 0) + 1
            rows.append(
                LifecycleFinding(
                    coverage_run_id=run_id,
                    lansweeper_asset_id=posture.lansweeper_asset_id,
                    hostname=posture.hostname,
                    ip_address=posture.ip_address,
                    finding_type=ftype,
                    severity=severity,
                    technology_name=tech,
                    title=_title(ftype, tech, evidence),
                    evidence_json=json.dumps(evidence),
                )
            )
            summary.by_type[ftype] = summary.by_type.get(ftype, 0) + 1

        posture.lifecycle_status = worst_lifecycle
        posture.risk_score = float(min(round(score, 1), 100.0))

    if rows:
        session.bulk_save_objects(rows)
        summary.findings = len(rows)
    session.commit()
    return summary


def _build_cve_context(session: Session, run_id: int) -> dict:
    """Open (asset,CVE) data + per-asset prevent-mode CVE set for the CVE-level join.

    has_data is True only when a Rapid7 CVE report has been synced (AssetCve rows
    exist). Open CVEs are indexed by host/IP key; prevent CVEs come from this run's
    VirtualPatchRule rows (mode='prevent').
    """
    from app.coverage.normalization import hostname_short_key, normalize_ip  # local: avoid cycle

    has_data = session.query(AssetCve.id).first() is not None
    ctx = {"has_data": has_data, "open_by_host": {}, "open_by_ip": {},
           "prevent_by_asset": {}, "_norm_host": hostname_short_key, "_norm_ip": normalize_ip}
    if not has_data:
        return ctx

    # open CVEs by host/ip key -> {cve: worst_severity}
    for ac in session.query(AssetCve).all():
        for key, bucket in ((ac.host_key, "open_by_host"), (ac.ip_key, "open_by_ip")):
            if not key:
                continue
            d = ctx[bucket].setdefault(key, {})
            if _sev_rank(ac.severity) > _sev_rank(d.get(ac.cve_id, "")):
                d[ac.cve_id] = ac.severity

    # prevent-mode CVEs per asset (this run)
    for vp in (
        session.query(VirtualPatchRule)
        .filter(VirtualPatchRule.coverage_run_id == run_id, VirtualPatchRule.mode == "prevent")
        .all()
    ):
        s = ctx["prevent_by_asset"].setdefault(vp.lansweeper_asset_id, set())
        for cve in (vp.mapped_cve or "").split(","):
            cve = cve.strip().upper()
            if cve:
                s.add(cve)
    return ctx


def _sev_rank(sev: str) -> int:
    return {"critical": 3, "high": 2, "medium": 1}.get((sev or "").lower(), 0)


def _cve_level_finding(posture, ctx) -> tuple[str, str, str, dict] | None:
    """Return a CVE-precise compensating-control finding, or None if no open CVEs."""
    host_key = ctx["_norm_host"](posture.hostname)
    ip_key = ctx["_norm_ip"](posture.ip_address)
    open_map = ctx["open_by_host"].get(host_key) or ctx["open_by_ip"].get(ip_key) or {}
    if not open_map:
        posture.cve_open = posture.cve_virtually_patched = posture.cve_exposed = 0
        # Prevent mode being on with NO open CVEs is not "covered" — there is simply
        # nothing to virtually patch. Relabel so it doesn't overstate protection.
        if posture.vp_status == "covered":
            posture.vp_status = "no_open_cves"
        return None

    prevent = ctx["prevent_by_asset"].get(posture.lansweeper_asset_id, set())
    open_cves = set(open_map)
    covered = open_cves & prevent
    exposed = open_cves - prevent
    serious = {c for c in open_cves if open_map[c] in ("critical", "high")}
    serious_exposed = serious - prevent

    posture.cve_open = len(open_cves)
    posture.cve_virtually_patched = len(covered)
    posture.cve_exposed = len(exposed)

    # Reconcile vp_status to ACTUAL CVE coverage (overrides the server-level
    # "prevent mode is on" flag): prevent can be active yet cover none of the
    # CVEs that are really open on this host.
    if covered and not exposed:
        posture.vp_status = "covered"
    elif covered:
        posture.vp_status = "partial"
    else:
        posture.vp_status = "not_covered"

    if not serious:
        posture.patch_status = "no_known_critical"
        return None
    if not serious_exposed:
        posture.patch_status = "vulnerable_protected"
        return (
            "vulnerable_virtually_patched", "medium", "",
            {"cve_open": len(open_cves), "cve_virtually_patched": len(covered),
             "serious": len(serious), "level": "cve"},
        )
    posture.patch_status = "exposed"
    sev = "critical" if any(open_map[c] == "critical" for c in serious_exposed) else "high"
    return (
        "vulnerable_not_virtually_patched", sev, "",
        {"cve_open": len(open_cves), "cve_exposed": len(exposed),
         "serious_exposed": len(serious_exposed), "cve_virtually_patched": len(covered), "level": "cve"},
    )


_LIFECYCLE_ORDER = {
    "supported": 0, "unknown": 1, "eol_soon_90": 2, "eol_soon_60": 3,
    "eol_soon_30": 4, "eos": 5, "eol": 6,
}


def _worse(a: str, b: str) -> str:
    return a if _LIFECYCLE_ORDER.get(a, 0) >= _LIFECYCLE_ORDER.get(b, 0) else b


def _title(ftype: str, tech: str, evidence: dict[str, Any]) -> str:
    if ftype == "eol":
        return f"{tech} is end-of-life" + (f" (EOL {evidence.get('eol_date')})" if evidence.get("eol_date") else "")
    if ftype == "eos":
        return f"{tech} is past end-of-support (EOS {evidence.get('eos_date','')})"
    if ftype.startswith("eol_soon"):
        d = evidence.get("days_to_eol")
        return f"{tech} reaches EOL in {d} days" if d is not None else f"{tech} approaching EOL"
    if ftype == "vulnerable_not_virtually_patched":
        if evidence.get("level") == "cve":
            return f"{evidence.get('serious_exposed',0)} critical/high CVE(s) open and NOT virtually patched ({evidence.get('cve_virtually_patched',0)} of {evidence.get('cve_open',0)} CVEs covered)"
        return f"Open vulns (crit {evidence.get('critical',0)}, high {evidence.get('high',0)}) with no prevent-mode virtual patching"
    if ftype == "vulnerable_virtually_patched":
        if evidence.get("level") == "cve":
            return f"All {evidence.get('serious',0)} serious CVE(s) virtually patched (IPS prevent) — {evidence.get('cve_virtually_patched',0)}/{evidence.get('cve_open',0)} CVEs covered"
        return f"Open vulns (crit {evidence.get('critical',0)}, high {evidence.get('high',0)}) — virtually patched (IPS prevent)"
    if ftype == "unknown_version":
        return f"{tech}: version not mappable to a lifecycle cycle"
    return ftype
