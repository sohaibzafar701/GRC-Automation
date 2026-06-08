"""Query + CSV helpers for the TechnologyLifecycle admin page."""

from __future__ import annotations

import csv
import io
from datetime import date, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.models import TechnologyLifecycle

TECH_TYPES = ("OS", "DB", "middleware", "application", "appliance")

# Columns supported by CSV import/export (in order).
CSV_COLUMNS = (
    "technology_type",
    "technology_name",
    "cycle",
    "version_pattern",
    "latest_supported_version",
    "latest_patch_version",
    "eol_date",
    "eos_date",
    "vendor_url",
    "evidence_reference",
    "owner",
)

STALE_DAYS = 90


def parse_optional_date(value: str | None) -> date | None:
    raw = (value or "").strip()
    if not raw:
        return None
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%m/%d/%Y"):
        try:
            return datetime.strptime(raw, fmt).date()
        except ValueError:
            continue
    return None


def _days_until(d: date | None, today: date) -> int | None:
    return (d - today).days if d else None


def lifecycle_reference_summary(
    session: Session,
    *,
    type_filter: str = "all",
    status_filter: str = "all",
    search: str = "",
) -> dict[str, Any]:
    """Rows (filtered) + headline counters for the admin page."""
    today = date.today()
    base = session.query(TechnologyLifecycle)

    total = base.count()
    needs_review = base.filter(TechnologyLifecycle.review_status == "needs_review").count()
    manual = base.filter(TechnologyLifecycle.source == "manual").count()
    stale = sum(
        1
        for r in base.all()
        if r.last_reviewed_at is None
        or (datetime.utcnow() - r.last_reviewed_at).days > STALE_DAYS
    )
    eol_passed = base.filter(
        TechnologyLifecycle.eol_date.isnot(None), TechnologyLifecycle.eol_date < today
    ).count()

    q = base
    if type_filter in TECH_TYPES:
        q = q.filter(TechnologyLifecycle.technology_type == type_filter)
    if status_filter == "needs_review":
        q = q.filter(TechnologyLifecycle.review_status == "needs_review")
    elif status_filter == "manual":
        q = q.filter(TechnologyLifecycle.source == "manual")
    elif status_filter == "eol":
        q = q.filter(
            TechnologyLifecycle.eol_date.isnot(None), TechnologyLifecycle.eol_date < today
        )
    if search.strip():
        like = f"%{search.strip()}%"
        q = q.filter(TechnologyLifecycle.technology_name.ilike(like))

    rows = (
        q.order_by(
            TechnologyLifecycle.technology_type,
            TechnologyLifecycle.technology_name,
            TechnologyLifecycle.cycle,
        )
        .limit(2000)
        .all()
    )

    enriched = []
    for r in rows:
        eol_days = _days_until(r.eol_date, today)
        reviewed_days = (
            (datetime.utcnow() - r.last_reviewed_at).days if r.last_reviewed_at else None
        )
        enriched.append(
            {
                "row": r,
                "eol_days": eol_days,
                "eol_tone": _eol_tone(eol_days),
                "is_stale": reviewed_days is None or reviewed_days > STALE_DAYS,
                "reviewed_days": reviewed_days,
            }
        )

    return {
        "rows": enriched,
        "counts": {
            "total": total,
            "needs_review": needs_review,
            "manual": manual,
            "stale": stale,
            "eol_passed": eol_passed,
        },
        "filters": {"type": type_filter, "status": status_filter, "search": search},
        "tech_types": TECH_TYPES,
    }


def _eol_tone(days: int | None) -> str:
    if days is None:
        return "gray"
    if days < 0:
        return "red"
    if days <= 30:
        return "red"
    if days <= 60:
        return "orange"
    if days <= 90:
        return "yellow"
    return "green"


def technologies_to_csv(session: Session) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(CSV_COLUMNS)
    rows = (
        session.query(TechnologyLifecycle)
        .order_by(
            TechnologyLifecycle.technology_type,
            TechnologyLifecycle.technology_name,
            TechnologyLifecycle.cycle,
        )
        .all()
    )
    for r in rows:
        writer.writerow(
            [
                r.technology_type,
                r.technology_name,
                r.cycle,
                r.version_pattern,
                r.latest_supported_version,
                r.latest_patch_version,
                r.eol_date.isoformat() if r.eol_date else "",
                r.eos_date.isoformat() if r.eos_date else "",
                r.vendor_url,
                r.evidence_reference,
                r.owner,
            ]
        )
    return out.getvalue()


def upsert_from_csv(session: Session, content: bytes) -> dict[str, int]:
    """Import rows from CSV. Matches on (technology_name, cycle). Imported rows are
    treated as human-curated (source='manual', human_edited=True)."""
    text = content.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    inserted = updated = skipped = 0
    now = datetime.utcnow()
    for raw in reader:
        row = {(k or "").strip(): (v or "").strip() for k, v in raw.items()}
        name = row.get("technology_name", "")
        cycle = row.get("cycle", "")
        if not name:
            skipped += 1
            continue
        existing = (
            session.query(TechnologyLifecycle)
            .filter(
                TechnologyLifecycle.technology_name == name,
                TechnologyLifecycle.cycle == cycle,
            )
            .first()
        )
        values = {
            "technology_type": row.get("technology_type") or "OS",
            "technology_name": name,
            "cycle": cycle,
            "version_pattern": row.get("version_pattern", ""),
            "latest_supported_version": row.get("latest_supported_version", ""),
            "latest_patch_version": row.get("latest_patch_version", ""),
            "eol_date": parse_optional_date(row.get("eol_date")),
            "eos_date": parse_optional_date(row.get("eos_date")),
            "vendor_url": row.get("vendor_url", ""),
            "evidence_reference": row.get("evidence_reference", ""),
            "owner": row.get("owner", ""),
            "source": "manual",
            "human_edited": True,
            "review_status": "current",
            "pending_change": "",
            "last_reviewed_at": now,
        }
        if existing is None:
            session.add(TechnologyLifecycle(**values))
            inserted += 1
        else:
            for k, v in values.items():
                setattr(existing, k, v)
            updated += 1
    session.commit()
    return {"inserted": inserted, "updated": updated, "skipped": skipped}
