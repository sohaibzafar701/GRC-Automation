"""Dashboard aggregates for run-based coverage reconciliation."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, or_
from sqlalchemy.orm import Query, Session

from app.models import CollectorRunStatus, CoverageResult, CoverageRun

_PKT_TZ = timezone(timedelta(hours=5), "PKT")


def coverage_dashboard_summary(session: Session) -> dict[str, Any]:
    run = (
        session.query(CoverageRun)
        .filter(CoverageRun.status == "completed")
        .order_by(CoverageRun.started_at.desc(), CoverageRun.id.desc())
        .first()
    )
    if not run:
        return _empty_dashboard()
    return _coverage_run_dashboard_summary(session, run)


def _empty_dashboard() -> dict[str, Any]:
    return {
        "run": {
            "title": "Inventory Coverage Dashboard",
            "last_run": "Never",
            "status": "Awaiting data",
            "status_tone": "gray",
            "duration": "Not tracked yet",
            "next_run": "Schedule not configured",
            "trigger": "Manual",
            "warning": "No completed coverage run exists yet.",
            "baseline": "No baseline",
        },
        "kpis": [
            _kpi("Total Lansweeper Assets", 0, "0%", "No run", "/coverage"),
            _kpi("Overall Coverage Score", "0%", "No run", "No run", "/coverage"),
            _kpi("Fully Covered Assets", 0, "0%", "No run", "/coverage"),
            _kpi("Partially Covered Assets", 0, "0%", "No run", "/coverage"),
            _kpi("Uncovered Assets", 0, "0%", "No run", "/coverage"),
            _kpi("Critical Gaps", 0, "No run", "No run", "/coverage"),
            _kpi("Data Quality Issues", 0, "Pending rules", "No run", "/coverage"),
        ],
        "matrix": {"columns": ["Trend Micro", "Rapid7", "All Selected", "Missing Any"], "rows": []},
        "gap_priorities": [],
        "tool_health": [],
        "segments": [
            {
                "name": "Awaiting Coverage Run",
                "pct": None,
                "bar_width_class": "w-[12%]",
                "count": 0,
                "tone": "gray",
                "placeholder": "Run reconciliation first",
            }
        ],
        "changes": [{"label": "Previous-run comparison", "value": None, "detail": "Pending"}],
        "data_quality": {
            "total": 0,
            "items": [{"label": "Rules pending", "count": None, "href": "/coverage"}],
        },
        "action_queues": [],
        "meta": {
            "has_inventory_baseline": False,
            "summary_structures": ["coverage_run_summary"],
            "raw_counts_json": "{}",
        },
    }


def _coverage_run_dashboard_summary(session: Session, run: CoverageRun) -> dict[str, Any]:
    selected_tools = set(json.loads(run.selected_tools or "[]"))
    tm_included = "trendmicro" in selected_tools
    r7_included = "rapid7" in selected_tools

    base_q = session.query(CoverageResult).filter(CoverageResult.coverage_run_id == run.id)
    total = base_q.count()
    tm_covered = (
        base_q.filter(CoverageResult.covered_by_trendmicro.is_(True)).count()
        if tm_included
        else 0
    )
    r7_covered = (
        base_q.filter(CoverageResult.covered_by_rapid7.is_(True)).count()
        if r7_included
        else 0
    )
    included_count = int(tm_included) + int(r7_included)
    fully = _fully_covered_count(base_q, tm_included=tm_included, r7_included=r7_included)
    missing_any = total - fully if included_count else 0
    coverage_denominator = total * included_count
    coverage_numerator = tm_covered + r7_covered
    overall = _pct(coverage_numerator, coverage_denominator)
    missing_tm = total - tm_covered if tm_included else None
    missing_r7 = total - r7_covered if r7_included else None
    critical_gaps = (missing_tm or 0) + (missing_r7 or 0)

    statuses = {
        row.source_name: row
        for row in session.query(CollectorRunStatus)
        .filter(CollectorRunStatus.coverage_run_id == run.id)
        .all()
    }

    return {
        "run": _run_header(run),
        "kpis": [
            _kpi("Total Lansweeper Assets", total, "100%", "Current run", f"/coverage/results?run={run.id}"),
            _kpi(
                "Overall Coverage Score",
                f"{overall}%",
                f"{coverage_numerator}/{coverage_denominator}" if coverage_denominator else "No optional tools",
                "Current run",
                f"/coverage/results?run={run.id}",
            ),
            _kpi("Fully Covered Assets", fully, f"{_pct(fully, total)}%", "Current run", f"/coverage/results?run={run.id}"),
            _kpi("Partially Covered Assets", missing_any, f"{_pct(missing_any, total)}%", "Current run", f"/coverage/results?run={run.id}&filter=missing_any"),
            _kpi("Uncovered Assets", missing_any, f"{_pct(missing_any, total)}%", "Current run", f"/coverage/results?run={run.id}&filter=missing_any"),
            _kpi("Critical Gaps", critical_gaps, "Selected tools", "Current run", f"/coverage/results?run={run.id}&filter=missing_any"),
            _kpi("Data Quality Issues", 0, "Pending rules", "Current run", f"/coverage/results?run={run.id}"),
        ],
        "matrix": {
            "columns": ["Trend Micro", "Rapid7", "All Selected", "Missing Any"],
            "rows": [
                _matrix_row(
                    run_id=run.id,
                    total=total,
                    tm_included=tm_included,
                    r7_included=r7_included,
                    tm_covered=tm_covered,
                    r7_covered=r7_covered,
                    fully=fully,
                    missing_any=missing_any,
                )
            ],
        },
        "gap_priorities": _gap_priorities(run.id, missing_tm, missing_r7, tm_included, r7_included),
        "tool_health": _tool_health(statuses, selected_tools),
        "segments": _segments(session, run.id, total),
        "changes": [
            {"label": "New Lansweeper assets", "value": None, "detail": "Previous-run comparison pending"},
            {"label": "Removed assets", "value": None, "detail": "Previous-run comparison pending"},
            {"label": "Coverage improved", "value": None, "detail": "Delta summary pending"},
            {"label": "Coverage degraded", "value": None, "detail": "Delta summary pending"},
        ],
        "data_quality": {
            "total": 0,
            "items": [{"label": "Rules pending", "count": None, "href": f"/coverage/results?run={run.id}"}],
        },
        "action_queues": _action_queues(session, run.id, missing_tm, missing_r7, tm_included, r7_included),
        "meta": {
            "has_inventory_baseline": True,
            "summary_structures": [
                "coverage_run_summary",
                "tool_coverage_summary",
                "asset_type_coverage_summary",
                "gap_priority_summary",
                "collector_health_summary",
            ],
            "raw_counts_json": "{}",
        },
    }


def _run_header(run: CoverageRun) -> dict[str, str]:
    return {
        "title": "Inventory Coverage Dashboard",
        "last_run": _format_dt(run.finished_at or run.started_at),
        "status": run.status.title(),
        "status_tone": "green",
        "duration": "Not tracked yet",
        "next_run": "Schedule not configured",
        "trigger": run.triggered_by.title(),
        "warning": "",
        "baseline": f"Coverage run #{run.id}",
    }


def _kpi(label: str, value: Any, percent: str, change: str, href: str) -> dict[str, Any]:
    return {"label": label, "value": value, "percent": percent, "change": change, "href": href}


def _matrix_row(
    run_id: int,
    total: int,
    tm_included: bool,
    r7_included: bool,
    tm_covered: int,
    r7_covered: int,
    fully: int,
    missing_any: int,
) -> dict[str, Any]:
    return {
        "label": "All Assets",
        "total": total,
        "cells": [
            _matrix_cell(tm_covered if tm_included else None, total, f"/coverage/results?run={run_id}", "Trend Micro"),
            _matrix_cell(r7_covered if r7_included else None, total, f"/coverage/results?run={run_id}", "Rapid7"),
            _matrix_cell(fully if (tm_included or r7_included) else None, total, f"/coverage/results?run={run_id}", "Covered"),
            _matrix_cell(missing_any if (tm_included or r7_included) else None, total, f"/coverage/results?run={run_id}&filter=missing_any", "Missing"),
        ],
    }


def _matrix_cell(
    count: int | None,
    total: int,
    href: str,
    label: str | None = None,
) -> dict[str, Any]:
    if count is None:
        return {
            "label": label or "Not included",
            "count": None,
            "pct": None,
            "delta": "Not selected",
            "tone": "gray",
            "href": href,
            "available": False,
        }
    percent = _pct(count, total)
    return {
        "label": label or f"{percent}%",
        "count": int(count),
        "pct": percent,
        "delta": "Current run",
        "tone": _coverage_tone(percent),
        "href": href,
        "available": True,
    }


def _fully_covered_count(base_q: Query, *, tm_included: bool, r7_included: bool) -> int:
    query = base_q
    if tm_included:
        query = query.filter(CoverageResult.covered_by_trendmicro.is_(True))
    if r7_included:
        query = query.filter(CoverageResult.covered_by_rapid7.is_(True))
    return query.count()


def _gap_priorities(
    run_id: int,
    missing_tm: int | None,
    missing_r7: int | None,
    tm_included: bool,
    r7_included: bool,
) -> list[dict[str, Any]]:
    return [
        {
            "title": "Assets missing Trend Micro",
            "count": missing_tm,
            "reason": "Endpoint protection gap" if tm_included else "Trend Micro not selected",
            "action": "View Assets",
            "href": f"/coverage/results?run={run_id}&filter=missing_trendmicro",
            "severity": "critical" if missing_tm else "ok",
        },
        {
            "title": "Assets missing Rapid7",
            "count": missing_r7,
            "reason": "Vulnerability coverage gap" if r7_included else "Rapid7 not selected",
            "action": "View Assets",
            "href": f"/coverage/results?run={run_id}&filter=missing_rapid7",
            "severity": "high" if missing_r7 else "ok",
        },
    ]


def _tool_health(
    statuses: dict[str, CollectorRunStatus],
    selected_tools: set[str],
) -> list[dict[str, Any]]:
    labels = {"lansweeper": "Lansweeper", "trendmicro": "Trend Micro", "rapid7": "Rapid7"}
    output = []
    for source, label in labels.items():
        row = statuses.get(source)
        included = source in selected_tools
        output.append(
            {
                "name": label,
                "status": row.status if row else ("not selected" if not included else "missing"),
                "tone": "green" if row and row.status == "success" else ("gray" if not included else "red"),
                "last_successful_fetch": _format_dt(row.finished_at if row else None),
                "records_collected": row.raw_count if row else 0,
                "normalized_assets": row.normalized_count if row else 0,
                "collector_duration": "Not tracked yet",
                "error": row.error_message if row else "",
                "href": "/coverage",
            }
        )
    return output


def _segments(session: Session, run_id: int, total: int) -> list[dict[str, Any]]:
    rows = (
        session.query(CoverageResult.asset_type, func.count(CoverageResult.id))
        .filter(CoverageResult.coverage_run_id == run_id)
        .group_by(CoverageResult.asset_type)
        .all()
    )
    output = []
    for asset_type, count in rows:
        pct = _pct(int(count), total)
        output.append(
            {
                "name": (asset_type or "unknown").title(),
                "pct": pct,
                "bar_width_class": _bar_width_class(pct),
                "count": int(count),
                "tone": _coverage_tone(pct),
            }
        )
    return output


def _action_queues(
    session: Session,
    run_id: int,
    missing_tm: int | None,
    missing_r7: int | None,
    tm_included: bool,
    r7_included: bool,
) -> list[dict[str, Any]]:
    return [
        {
            "title": "Missing Trend Micro",
            "count": missing_tm,
            "severity": "Critical" if missing_tm else ("Not selected" if not tm_included else "Clear"),
            "examples": _examples(session, run_id, "trendmicro"),
            "href": f"/coverage/results?run={run_id}&filter=missing_trendmicro",
        },
        {
            "title": "Missing Rapid7",
            "count": missing_r7,
            "severity": "High" if missing_r7 else ("Not selected" if not r7_included else "Clear"),
            "examples": _examples(session, run_id, "rapid7"),
            "href": f"/coverage/results?run={run_id}&filter=missing_rapid7",
        },
        {
            "title": "Missing Any Selected Tool",
            "count": None,
            "severity": "Open",
            "examples": _examples(session, run_id, "any"),
            "href": f"/coverage/results?run={run_id}&filter=missing_any",
        },
    ]


def _examples(session: Session, run_id: int, tool: str) -> list[str]:
    query = session.query(CoverageResult).filter(CoverageResult.coverage_run_id == run_id)
    if tool == "trendmicro":
        query = query.filter(CoverageResult.covered_by_trendmicro.is_(False))
    elif tool == "rapid7":
        query = query.filter(CoverageResult.covered_by_rapid7.is_(False))
    elif tool == "any":
        query = query.filter(
            or_(
                CoverageResult.covered_by_trendmicro.is_(False),
                CoverageResult.covered_by_rapid7.is_(False),
            )
        )
    rows = query.order_by(CoverageResult.hostname, CoverageResult.ip_address).limit(3).all()
    return [row.hostname or row.ip_address or row.lansweeper_asset_id for row in rows] or ["No current examples"]


def _pct(part: int, whole: int) -> int:
    return int(round((part / whole) * 100)) if whole else 0


def _format_dt(dt: datetime | None) -> str:
    if not dt:
        return "Never"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(_PKT_TZ).strftime("%d %b %Y, %I:%M %p")


def _coverage_tone(percent: int | None) -> str:
    if percent is None:
        return "gray"
    if percent >= 95:
        return "green"
    if percent >= 85:
        return "yellow"
    if percent >= 70:
        return "orange"
    return "red"


def _bar_width_class(percent: int | None) -> str:
    if percent is None:
        return "w-[12%]"
    if percent >= 95:
        return "w-full"
    if percent >= 85:
        return "w-11/12"
    if percent >= 75:
        return "w-4/5"
    if percent >= 65:
        return "w-2/3"
    if percent >= 50:
        return "w-1/2"
    if percent >= 33:
        return "w-1/3"
    if percent >= 20:
        return "w-1/4"
    return "w-[12%]"
