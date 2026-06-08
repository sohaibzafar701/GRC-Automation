"""endoflife.date integration for the TechnologyLifecycle reference table.

Hybrid maintenance model (approved 2026-06-04):
  * Seed once from endoflife.date for the technologies we actually track.
  * A monthly refresh re-pulls and *proposes* changes (writes ``pending_change`` +
    flips ``review_status`` to ``needs_review``) instead of silently overwriting.
  * Rows a human has edited (``human_edited=True``) or created (``source='manual'``)
    are never auto-overwritten — refresh only proposes.

Field mapping (endoflife.date cycle -> TechnologyLifecycle):
  cycle          -> cycle (+ used to build technology label/version_pattern)
  latest         -> latest_patch_version
  latestReleaseDate / releaseDate (info only)
  eol            -> eol_date     (end of life / security support end)
  support        -> eos_date     (end of active/standard support)
  link           -> vendor_url / evidence_reference
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any

import httpx

from sqlalchemy.orm import Session

from app.models import TechnologyLifecycle

ENDOFLIFE_BASE = "https://endoflife.date/api"

# technology_type per endoflife.date product slug.
# Only the technologies we expect to detect across Lansweeper / Rapid7 / Trend Micro.
DEFAULT_PRODUCTS: dict[str, dict[str, str]] = {
    # --- Operating systems (seen live: Windows Server, Oracle Linux, CentOS, RHEL, SUSE) ---
    "windows-server": {"type": "OS", "name": "Windows Server"},
    "windows": {"type": "OS", "name": "Windows"},
    "ubuntu": {"type": "OS", "name": "Ubuntu"},
    "oracle-linux": {"type": "OS", "name": "Oracle Linux"},
    "centos": {"type": "OS", "name": "CentOS"},
    "rhel": {"type": "OS", "name": "Red Hat Enterprise Linux"},
    "sles": {"type": "OS", "name": "SUSE Linux Enterprise Server"},
    "debian": {"type": "OS", "name": "Debian"},
    # --- Databases (version source = Rapid7 fingerprints) ---
    "oracle-database": {"type": "DB", "name": "Oracle Database"},
    "mssqlserver": {"type": "DB", "name": "Microsoft SQL Server"},
    "postgresql": {"type": "DB", "name": "PostgreSQL"},
    "mysql": {"type": "DB", "name": "MySQL"},
    "mariadb": {"type": "DB", "name": "MariaDB"},
    "mongodb": {"type": "DB", "name": "MongoDB"},
}


@dataclass(slots=True)
class SeedSummary:
    products_fetched: int = 0
    products_failed: list[str] = field(default_factory=list)
    inserted: int = 0
    refreshed: int = 0
    proposed: int = 0
    unchanged: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "products_fetched": self.products_fetched,
            "products_failed": self.products_failed,
            "inserted": self.inserted,
            "refreshed": self.refreshed,
            "proposed": self.proposed,
            "unchanged": self.unchanged,
        }


def _parse_eol_date(value: Any) -> date | None:
    """endoflife.date dates are 'YYYY-MM-DD' strings, or bool (true/false)."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        try:
            return datetime.strptime(value.strip(), "%Y-%m-%d").date()
        except ValueError:
            return None
    return None


def _version_pattern(name: str, cycle: str) -> str:
    """Naive matcher used later by the version->lifecycle engine.

    Stored now; the matching milestone refines it. Matches the technology name
    plus the cycle token anywhere in a detected version/OS string.
    """
    return f"(?i){name}.*{cycle}" if cycle else f"(?i){name}"


def fetch_product(slug: str, *, timeout: int = 40, client: httpx.Client | None = None) -> list[dict[str, Any]]:
    """Fetch all cycles for one endoflife.date product. Raises on transport/HTTP error."""
    owns_client = client is None
    client = client or httpx.Client(timeout=timeout)
    try:
        resp = client.get(f"{ENDOFLIFE_BASE}/{slug}.json")
        resp.raise_for_status()
        payload = resp.json()
        return payload if isinstance(payload, list) else []
    finally:
        if owns_client:
            client.close()


def _row_values_from_cycle(slug: str, meta: dict[str, str], cycle: dict[str, Any]) -> dict[str, Any]:
    cycle_label = str(cycle.get("cycle", "")).strip()
    return {
        "technology_type": meta["type"],
        "technology_name": meta["name"],
        "cycle": cycle_label,
        "version_pattern": _version_pattern(meta["name"], cycle_label),
        "latest_supported_version": str(cycle.get("latest", "") or "").strip(),
        "latest_patch_version": str(cycle.get("latest", "") or "").strip(),
        "eol_date": _parse_eol_date(cycle.get("eol")),
        "eos_date": _parse_eol_date(cycle.get("support")),
        "vendor_url": str(cycle.get("link", "") or "").strip(),
        "evidence_reference": str(cycle.get("link", "") or f"{ENDOFLIFE_BASE}/{slug}.json").strip(),
        "source": "endoflife.date",
    }


# Fields the refresh compares / proposes (identity keys excluded).
_REFRESH_FIELDS = (
    "latest_supported_version",
    "latest_patch_version",
    "eol_date",
    "eos_date",
    "vendor_url",
    "evidence_reference",
)


def _serialize(value: Any) -> Any:
    return value.isoformat() if isinstance(value, date) else value


def seed_reference(
    session: Session,
    *,
    products: dict[str, dict[str, str]] | None = None,
    refresh: bool = True,
    cycle_filter: dict[str, set[str]] | None = None,
    client: httpx.Client | None = None,
) -> SeedSummary:
    """Seed or refresh the lifecycle reference from endoflife.date.

    refresh=False  -> only insert rows that don't exist yet (pure seed).
    refresh=True   -> also reconcile existing endoflife.date rows: auto-apply to
                      untouched rows, propose (pending_change) for human-edited rows.
    cycle_filter   -> {slug: {cycle_key, ...}} to keep ONLY the cycles actually
                      detected in inventory (inventory-scoped seeding). When a slug
                      is present with a set, cycles not in the set are skipped.
    """
    products = products or DEFAULT_PRODUCTS
    summary = SeedSummary()
    owns_client = client is None
    client = client or httpx.Client(timeout=40)
    now = datetime.utcnow()
    try:
        for slug, meta in products.items():
            try:
                cycles = fetch_product(slug, client=client)
            except Exception:  # noqa: BLE001 - keep seeding other products
                summary.products_failed.append(slug)
                continue
            summary.products_fetched += 1
            allowed = cycle_filter.get(slug) if cycle_filter else None
            for cycle in cycles:
                values = _row_values_from_cycle(slug, meta, cycle)
                if not values["cycle"]:
                    continue
                if allowed is not None and values["cycle"] not in allowed:
                    continue
                existing = (
                    session.query(TechnologyLifecycle)
                    .filter(
                        TechnologyLifecycle.technology_name == values["technology_name"],
                        TechnologyLifecycle.cycle == values["cycle"],
                    )
                    .first()
                )
                if existing is None:
                    session.add(
                        TechnologyLifecycle(
                            **values,
                            review_status="current",
                            last_reviewed_at=now,
                        )
                    )
                    summary.inserted += 1
                    continue
                if not refresh:
                    summary.unchanged += 1
                    continue
                _reconcile_existing(existing, values, summary, now)
        session.commit()
        return summary
    finally:
        if owns_client:
            client.close()


def _reconcile_existing(
    row: TechnologyLifecycle,
    values: dict[str, Any],
    summary: SeedSummary,
    now: datetime,
) -> None:
    diffs = {
        f: _serialize(values[f])
        for f in _REFRESH_FIELDS
        if getattr(row, f) != values[f]
    }
    if not diffs:
        summary.unchanged += 1
        return
    if row.human_edited or row.source == "manual":
        # Never clobber curated data — propose instead.
        row.pending_change = json.dumps(diffs)
        row.review_status = "needs_review"
        summary.proposed += 1
    else:
        for f in _REFRESH_FIELDS:
            setattr(row, f, values[f])
        row.review_status = "current"
        row.pending_change = ""
        row.last_reviewed_at = now
        summary.refreshed += 1


def accept_pending(session: Session, row_id: int) -> bool:
    """Apply a proposed pending_change to a row (human approves the refresh)."""
    row = session.get(TechnologyLifecycle, row_id)
    if row is None or not row.pending_change:
        return False
    try:
        diffs = json.loads(row.pending_change)
    except json.JSONDecodeError:
        return False
    for field_name, raw in diffs.items():
        if field_name in {"eol_date", "eos_date"}:
            setattr(row, field_name, _parse_eol_date(raw))
        else:
            setattr(row, field_name, raw)
    row.pending_change = ""
    row.review_status = "current"
    row.last_reviewed_at = datetime.utcnow()
    session.commit()
    return True
