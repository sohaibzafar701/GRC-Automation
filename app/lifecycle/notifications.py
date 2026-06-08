"""Generate in-app notifications from a run's findings (dashboard-only alerting)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models import LifecycleFinding, Notification, TechnologyLifecycle

STALE_REF_DAYS = 90


@dataclass(slots=True)
class NotifySummary:
    created: int = 0


def _distinct_assets(session: Session, run_id: int, ftype: str, severity: str | None = None) -> int:
    q = session.query(func.count(func.distinct(LifecycleFinding.lansweeper_asset_id))).filter(
        LifecycleFinding.coverage_run_id == run_id,
        LifecycleFinding.finding_type == ftype,
    )
    if severity:
        q = q.filter(LifecycleFinding.severity == severity)
    return int(q.scalar() or 0)


def generate_notifications(session: Session, run_id: int) -> NotifySummary:
    """Replace the lifecycle notification set with fresh ones for this run.

    Prior lifecycle notifications are cleared so the bell reflects the latest run
    (dismissal is per-run). High-risk buckets only — we don't notify on healthy state.
    """
    summary = NotifySummary()
    session.query(Notification).filter(Notification.category == "lifecycle").delete(
        synchronize_session=False
    )

    results_url = f"/lifecycle/results?run={run_id}"
    eol = _distinct_assets(session, run_id, "eol")
    eos = _distinct_assets(session, run_id, "eos")
    exposed_crit = _distinct_assets(session, run_id, "vulnerable_not_virtually_patched", "critical")
    eol30 = _distinct_assets(session, run_id, "eol_soon_30")
    vpatched = _distinct_assets(session, run_id, "vulnerable_virtually_patched")
    stale_ref = sum(
        1
        for (lr,) in session.query(TechnologyLifecycle.last_reviewed_at).all()
        if lr is None or (datetime.utcnow() - lr).days > STALE_REF_DAYS
    )

    candidates = [
        ("critical", "End-of-life technology in production", eol,
         f"{eol} asset(s) run software with no vendor security support.",
         f"{results_url}&finding=eol"),
        ("critical", "Exposed: open criticals without virtual patch", exposed_crit,
         f"{exposed_crit} asset(s) have critical vulnerabilities and no prevent-mode IPS coverage.",
         f"{results_url}&finding=vulnerable_not_virtually_patched"),
        ("high", "Past end-of-support", eos,
         f"{eos} asset(s) run technology past active vendor support.",
         f"{results_url}&finding=eos"),
        ("high", "Reaching end-of-life within 30 days", eol30,
         f"{eol30} asset(s) hit EOL in the next 30 days.",
         f"{results_url}&finding=eol_soon_30"),
        ("medium", "Vulnerable but virtually patched", vpatched,
         f"{vpatched} asset(s) are protected by IPS prevent rules but still need patching.",
         f"{results_url}&finding=vulnerable_virtually_patched"),
        ("medium", "Lifecycle reference needs review", stale_ref,
         f"{stale_ref} reference row(s) not re-attested in over {STALE_REF_DAYS} days.",
         "/lifecycle/technologies?status=needs_review"),
    ]

    rows = [
        Notification(
            coverage_run_id=run_id, category="lifecycle", severity=sev,
            title=title, body=body, href=href,
        )
        for sev, title, count, body, href in candidates
        if count > 0
    ]
    if rows:
        session.bulk_save_objects(rows)
        summary.created = len(rows)
    session.commit()
    return summary
