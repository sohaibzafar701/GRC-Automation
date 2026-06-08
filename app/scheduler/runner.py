"""Lightweight in-process scheduler for automated coverage runs (no extra deps).

A daemon thread wakes every CHECK_INTERVAL seconds, reads the schedule config from
AppSetting, and — when a daily/weekly slot is due and no run is already active —
triggers a full coverage cycle (Lansweeper + selected optional tools). The cycle's
own lifecycle enrichment then refreshes findings + notifications.

Disabled by default so heavy runs never fire unexpectedly. All times are PKT (UTC+5).
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.db import SessionLocal
from app.models import AppSetting, CoverageRun

PKT = timezone(timedelta(hours=5))
CHECK_INTERVAL = 60  # seconds
SETTING_KEY = "lifecycle_schedule"

DEFAULT_SCHEDULE = {
    "enabled": False,
    "cadence": "daily",      # daily | weekly
    "hour": 2,               # 0-23, PKT
    "weekday": 0,            # 0=Mon .. 6=Sun (weekly only)
    "tools": ["lansweeper", "rapid7", "trendmicro"],
}

_thread: threading.Thread | None = None
_stop = threading.Event()


# ---------- config ----------

def get_schedule(session: Session) -> dict:
    row = session.get(AppSetting, SETTING_KEY)
    cfg = dict(DEFAULT_SCHEDULE)
    if row and row.value:
        try:
            cfg.update(json.loads(row.value))
        except json.JSONDecodeError:
            pass
    return cfg


def save_schedule(session: Session, cfg: dict) -> dict:
    merged = dict(DEFAULT_SCHEDULE)
    merged.update({k: v for k, v in cfg.items() if k in DEFAULT_SCHEDULE})
    row = session.get(AppSetting, SETTING_KEY)
    if row is None:
        row = AppSetting(key=SETTING_KEY)
        session.add(row)
    row.value = json.dumps(merged)
    session.commit()
    return merged


# ---------- timing ----------

def compute_next_run(cfg: dict, now: datetime | None = None) -> datetime:
    """Next scheduled fire time in PKT (>= now)."""
    now = now or datetime.now(PKT)
    hour = int(cfg.get("hour", 2)) % 24
    target = now.replace(hour=hour, minute=0, second=0, microsecond=0)
    if cfg.get("cadence") == "weekly":
        weekday = int(cfg.get("weekday", 0)) % 7
        days_ahead = (weekday - target.weekday()) % 7
        target = target + timedelta(days=days_ahead)
        if target <= now:
            target = target + timedelta(days=7)
    else:  # daily
        if target <= now:
            target = target + timedelta(days=1)
    return target


def _last_scheduled_run_started(session: Session) -> datetime | None:
    run = (
        session.query(CoverageRun)
        .filter(CoverageRun.triggered_by == "schedule")
        .order_by(CoverageRun.started_at.desc(), CoverageRun.id.desc())
        .first()
    )
    if not run or not run.started_at:
        return None
    dt = run.started_at
    return dt.replace(tzinfo=timezone.utc).astimezone(PKT)


def _active_run_exists(session: Session) -> bool:
    return (
        session.query(CoverageRun)
        .filter(CoverageRun.status.in_(["queued", "running", "pending"]))
        .first()
        is not None
    )


def is_due(session: Session, cfg: dict, now: datetime | None = None) -> bool:
    """Due if we're at/past today's (or this week's) slot and haven't run it yet."""
    if not cfg.get("enabled"):
        return False
    now = now or datetime.now(PKT)
    hour = int(cfg.get("hour", 2)) % 24
    slot = now.replace(hour=hour, minute=0, second=0, microsecond=0)
    if now < slot:
        return False
    if cfg.get("cadence") == "weekly" and now.weekday() != int(cfg.get("weekday", 0)) % 7:
        return False
    last = _last_scheduled_run_started(session)
    if last is not None and last >= slot:
        return False  # already ran this slot
    return not _active_run_exists(session)


# ---------- runner ----------

def _trigger_run(cfg: dict) -> None:
    from app.coverage.engine import run_coverage_cycle_background, start_coverage_cycle

    tools = cfg.get("tools") or ["lansweeper"]
    with SessionLocal() as session:
        run = start_coverage_cycle(session, selected_tools=tools, triggered_by="schedule")
        run_id = run.id
    # run synchronously inside this daemon thread (it's already off the request path)
    run_coverage_cycle_background(run_id)


def _loop() -> None:
    while not _stop.is_set():
        try:
            with SessionLocal() as session:
                cfg = get_schedule(session)
                due = is_due(session, cfg)
            if due:
                _trigger_run(cfg)
        except Exception:  # noqa: BLE001 - scheduler must never crash the app
            pass
        _stop.wait(CHECK_INTERVAL)


def start_scheduler() -> None:
    global _thread
    if _thread is not None and _thread.is_alive():
        return
    _stop.clear()
    _thread = threading.Thread(target=_loop, name="lifecycle-scheduler", daemon=True)
    _thread.start()


def stop_scheduler() -> None:
    _stop.set()
