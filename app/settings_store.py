"""DB-backed runtime settings with .env defaults.

Collectors and the engine read effective values here so the Settings page can
tune behaviour live (applied on the next run) without a server restart or
editing files. Secrets/credentials are intentionally NOT managed here — they
stay in .env.
"""

from __future__ import annotations

from app.config import settings
from app.db import SessionLocal
from app.models import AppSetting

# key -> default (sourced from .env via config where applicable)
INT_DEFAULTS: dict[str, int] = {
    "rapid7_page_size": settings.rapid7_page_size,
    "rapid7_page_concurrency": settings.rapid7_page_concurrency,
    "rapid7_timeout_seconds": settings.rapid7_timeout_seconds,
    "rapid7_max_assets": settings.rapid7_max_assets,
    "rapid7_max_retries": settings.rapid7_max_retries,
    "snapshot_keep_runs": 30,
}

BOOL_DEFAULTS: dict[str, bool] = {
    "default_tool_trendmicro": True,
    "default_tool_rapid7": True,
}

# Per-key clamps so a bad value typed in the UI can't break a run.
# Rapid7 ceilings are deliberately conservative: this Nexpose instance gets
# dramatically slower above ~250 assets/page (size 300=26s, 500=76s-timeout),
# and a large first page or too many concurrent heavy requests stalls the run.
INT_BOUNDS: dict[str, tuple[int, int]] = {
    "rapid7_page_size": (1, 250),
    "rapid7_page_concurrency": (1, 8),
    "rapid7_timeout_seconds": (5, 600),
    "rapid7_max_assets": (0, 1_000_000),
    "rapid7_max_retries": (1, 10),
    "snapshot_keep_runs": (1, 365),
}

# Recommended values surfaced in the UI next to each field.
RECOMMENDED: dict[str, int] = {
    "rapid7_page_size": 250,
    "rapid7_page_concurrency": 5,
    "rapid7_timeout_seconds": 120,
    "rapid7_max_assets": 0,
    "rapid7_max_retries": 3,
    "snapshot_keep_runs": 30,
}

_TRUE = {"1", "true", "yes", "on"}


def effective() -> dict[str, int | bool]:
    """Return all tunable settings: DB value if set, else the .env default."""
    with SessionLocal() as db:
        rows = {row.key: row.value for row in db.query(AppSetting).all()}

    out: dict[str, int | bool] = {}
    for key, default in INT_DEFAULTS.items():
        raw = rows.get(key)
        if raw is None or str(raw).strip() == "":
            out[key] = default
            continue
        try:
            out[key] = _clamp(key, int(str(raw).strip()))
        except ValueError:
            out[key] = default
    for key, default in BOOL_DEFAULTS.items():
        raw = rows.get(key)
        out[key] = (str(raw).strip().lower() in _TRUE) if raw is not None else default
    return out


def _clamp(key: str, value: int) -> int:
    bounds = INT_BOUNDS.get(key)
    if not bounds:
        return value
    low, high = bounds
    return max(low, min(high, value))


def save(int_values: dict[str, int], bool_values: dict[str, bool]) -> None:
    """Persist settings, clamping ints to safe bounds."""
    with SessionLocal() as db:
        for key, value in int_values.items():
            if key not in INT_DEFAULTS:
                continue
            _upsert(db, key, str(_clamp(key, int(value))))
        for key, value in bool_values.items():
            if key not in BOOL_DEFAULTS:
                continue
            _upsert(db, key, "on" if value else "")
        db.commit()


def _upsert(db, key: str, value: str) -> None:
    row = db.get(AppSetting, key)
    if row is None:
        db.add(AppSetting(key=key, value=value))
    else:
        row.value = value
