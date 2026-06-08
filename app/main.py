import csv
import io
import json
from datetime import datetime
from pathlib import Path
from urllib.parse import quote_plus

from fastapi import BackgroundTasks, FastAPI, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import desc, or_

from app.collectors.lansweeper import LansweeperCollector
from app.collectors.rapid7 import Rapid7Collector
from app.collectors.trendmicro import TrendMicroCollector
from app.coverage.engine import run_coverage_cycle_background, start_coverage_cycle
from app.dashboard_data import coverage_dashboard_summary
from app.lifecycle.endoflife import accept_pending, seed_reference
from app.lifecycle.reference import (
    lifecycle_reference_summary,
    parse_optional_date,
    technologies_to_csv,
    upsert_from_csv,
)
from app.settings_store import INT_BOUNDS, RECOMMENDED, effective, save as save_settings_store
from app.db import (
    Base,
    SessionLocal,
    engine,
    ensure_clean_coverage_result_columns,
    ensure_collector_run_status_columns,
    ensure_coverage_run_columns,
)
from app.models import (
    AppSetting,
    AssetCve,
    AssetPosture,
    CollectorRunStatus,
    CoverageResult,
    CoverageRun,
    CoverageToolMatch,
    DetectedTechnology,
    LifecycleFinding,
    NormalizedAsset,
    Notification,
    SourceSnapshot,
    TechnologyLifecycle,
    VirtualPatchRule,
)

app = FastAPI(
    title="Security Inventory Hub",
    description="Run-based inventory coverage reconciliation.",
)

_templates_dir = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(_templates_dir))

Base.metadata.create_all(
    bind=engine,
    tables=[
        CoverageRun.__table__,
        SourceSnapshot.__table__,
        NormalizedAsset.__table__,
        CoverageResult.__table__,
        CoverageToolMatch.__table__,
        CollectorRunStatus.__table__,
        AppSetting.__table__,
        TechnologyLifecycle.__table__,
        AssetPosture.__table__,
        DetectedTechnology.__table__,
        VirtualPatchRule.__table__,
        LifecycleFinding.__table__,
        Notification.__table__,
        AssetCve.__table__,
    ],
)
ensure_coverage_run_columns()
ensure_clean_coverage_result_columns()
ensure_collector_run_status_columns()
Base.metadata.create_all(bind=engine, tables=[CoverageToolMatch.__table__])


def _parse_int_param(value: str | None, default: int) -> int:
    try:
        return int(value or default)
    except (TypeError, ValueError):
        return default


def _last_sync_display() -> str:
    with SessionLocal() as db:
        run = (
            db.query(CoverageRun)
            .filter(CoverageRun.status == "completed")
            .order_by(desc(CoverageRun.started_at), desc(CoverageRun.id))
            .first()
        )
        if not run:
            return "Never"
        return (run.finished_at or run.started_at).strftime("%Y-%m-%d %H:%M:%S")


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    error_message = request.query_params.get("error", "")
    warning_message = request.query_params.get("warning", "")
    success_message = request.query_params.get("success", "")
    with SessionLocal() as db:
        dashboard_payload = coverage_dashboard_summary(db)
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        headers={"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"},
        context={
            "error_message": error_message,
            "warning_message": warning_message,
            "success_message": success_message,
            "dashboard": dashboard_payload,
            "last_sync_display": _last_sync_display(),
        },
    )


@app.get("/coverage", response_class=HTMLResponse)
async def coverage_run_page(request: Request):
    error_message = request.query_params.get("error", "")
    warning_message = request.query_params.get("warning", "")
    success_message = request.query_params.get("success", "")
    with SessionLocal() as db:
        recent_runs = (
            db.query(CoverageRun)
            .order_by(desc(CoverageRun.started_at), desc(CoverageRun.id))
            .limit(10)
            .all()
        )
    eff = effective()
    return templates.TemplateResponse(
        request=request,
        name="coverage.html",
        headers={"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"},
        context={
            "error_message": error_message,
            "warning_message": warning_message,
            "success_message": success_message,
            "recent_runs": recent_runs,
            "last_sync_display": _last_sync_display(),
            "default_tool_trendmicro": eff["default_tool_trendmicro"],
            "default_tool_rapid7": eff["default_tool_rapid7"],
        },
    )


@app.post("/coverage/run/start")
def start_selected_coverage(
    background_tasks: BackgroundTasks,
    tool_trendmicro: str | None = Form(None),
    tool_rapid7: str | None = Form(None),
):
    selected_tools = ["lansweeper"]
    if tool_trendmicro == "on":
        selected_tools.append("trendmicro")
    if tool_rapid7 == "on":
        selected_tools.append("rapid7")

    with SessionLocal() as db:
        run = start_coverage_cycle(db, selected_tools=selected_tools, triggered_by="manual")
        run_id = run.id

    background_tasks.add_task(run_coverage_cycle_background, run_id)
    return JSONResponse({"run_id": run_id, "status": "queued"})


@app.get("/coverage/run/{run_id}/status")
def coverage_run_status(run_id: int):
    with SessionLocal() as db:
        run = db.get(CoverageRun, run_id)
        if run is None:
            return JSONResponse({"error": "Run not found"}, status_code=404)
        statuses = (
            db.query(CollectorRunStatus)
            .filter(CollectorRunStatus.coverage_run_id == run.id)
            .order_by(CollectorRunStatus.source_name)
            .all()
        )
        result_count = db.query(CoverageResult).filter(CoverageResult.coverage_run_id == run.id).count()
        return {
            "run_id": run.id,
            "status": run.status,
            "error": run.error_message,
            "selected_tools": json.loads(run.selected_tools or "[]"),
            "results_count": result_count,
            "results_url": f"/coverage/results?run={run.id}",
            "tools": [
                {
                    "source": status.source_name,
                    "status": status.status,
                    "phase": status.phase or "",
                    "raw_count": status.raw_count,
                    "normalized_count": status.normalized_count,
                    "error": status.error_message,
                    "started_at": status.started_at.isoformat() if status.started_at else None,
                    "finished_at": status.finished_at.isoformat() if status.finished_at else None,
                }
                for status in statuses
            ],
        }


@app.get("/coverage/results", response_class=HTMLResponse)
async def coverage_results_page(request: Request):
    run_id = max(_parse_int_param(request.query_params.get("run"), 0), 0)
    filter_value = (request.query_params.get("filter") or "all").strip().lower()
    if filter_value not in {"all", "missing_trendmicro", "missing_rapid7", "missing_any"}:
        filter_value = "all"

    with SessionLocal() as db:
        run = db.get(CoverageRun, run_id) if run_id else (
            db.query(CoverageRun)
            .filter(CoverageRun.status == "completed")
            .order_by(desc(CoverageRun.started_at), desc(CoverageRun.id))
            .first()
        )
        results: list[CoverageResult] = []
        statuses: list[CollectorRunStatus] = []
        total = covered_tm = covered_r7 = 0
        selected_tools: list[str] = []
        if run:
            selected_tools = json.loads(run.selected_tools or "[]")
            base_query = db.query(CoverageResult).filter(CoverageResult.coverage_run_id == run.id)
            total = base_query.count()
            covered_tm = base_query.filter(CoverageResult.covered_by_trendmicro.is_(True)).count()
            covered_r7 = base_query.filter(CoverageResult.covered_by_rapid7.is_(True)).count()
            query = base_query
            if filter_value == "missing_trendmicro":
                query = query.filter(CoverageResult.covered_by_trendmicro.is_(False))
            elif filter_value == "missing_rapid7":
                query = query.filter(CoverageResult.covered_by_rapid7.is_(False))
            elif filter_value == "missing_any":
                clauses = []
                if "trendmicro" in selected_tools:
                    clauses.append(CoverageResult.covered_by_trendmicro.is_(False))
                if "rapid7" in selected_tools:
                    clauses.append(CoverageResult.covered_by_rapid7.is_(False))
                if clauses:
                    query = query.filter(or_(*clauses))
            results = query.order_by(CoverageResult.hostname, CoverageResult.ip_address).limit(500).all()
            statuses = (
                db.query(CollectorRunStatus)
                .filter(CollectorRunStatus.coverage_run_id == run.id)
                .order_by(CollectorRunStatus.source_name)
                .all()
            )

    return templates.TemplateResponse(
        request=request,
        name="coverage_results.html",
        headers={"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"},
        context={
            "run": run,
            "results": results,
            "statuses": statuses,
            "selected_tools": selected_tools,
            "total": total,
            "covered_tm": covered_tm,
            "covered_r7": covered_r7,
            "filter_value": filter_value,
            "error_message": request.query_params.get("error", ""),
            "warning_message": request.query_params.get("warning", ""),
            "success_message": request.query_params.get("success", ""),
            "last_sync_display": _last_sync_display(),
        },
    )


@app.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="settings.html",
        headers={"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"},
        context={
            "values": effective(),
            "bounds": INT_BOUNDS,
            "success_message": request.query_params.get("success", ""),
            "error_message": request.query_params.get("error", ""),
            "last_sync_display": _last_sync_display(),
        },
    )


@app.post("/settings")
def save_settings(
    rapid7_page_size: str = Form("0"),
    rapid7_page_concurrency: str = Form("0"),
    rapid7_timeout_seconds: str = Form("0"),
    rapid7_max_assets: str = Form("0"),
    rapid7_max_retries: str = Form("0"),
    snapshot_keep_runs: str = Form("0"),
    default_tool_trendmicro: str | None = Form(None),
    default_tool_rapid7: str | None = Form(None),
):
    int_fields = {
        "rapid7_page_size": rapid7_page_size,
        "rapid7_page_concurrency": rapid7_page_concurrency,
        "rapid7_timeout_seconds": rapid7_timeout_seconds,
        "rapid7_max_assets": rapid7_max_assets,
        "rapid7_max_retries": rapid7_max_retries,
        "snapshot_keep_runs": snapshot_keep_runs,
    }
    try:
        int_values = {key: int(str(raw).strip()) for key, raw in int_fields.items()}
    except ValueError:
        msg = "All tuning values must be whole numbers."
        return RedirectResponse(url=f"/settings?error={quote_plus(msg)}", status_code=303)

    save_settings_store(
        int_values=int_values,
        bool_values={
            "default_tool_trendmicro": default_tool_trendmicro == "on",
            "default_tool_rapid7": default_tool_rapid7 == "on",
        },
    )
    return RedirectResponse(
        url=f"/settings?success={quote_plus('Settings saved. Applied on the next run.')}",
        status_code=303,
    )


@app.post("/settings/test/{tool}")
def settings_test_connection(tool: str):
    collectors = {
        "lansweeper": LansweeperCollector,
        "trendmicro": TrendMicroCollector,
        "rapid7": Rapid7Collector,
    }
    factory = collectors.get(tool)
    if factory is None:
        return JSONResponse({"ok": False, "message": "Unknown tool."}, status_code=400)
    try:
        ok, message = factory().test_connection()
        return JSONResponse({"ok": ok, "message": message})
    except Exception as exc:
        return JSONResponse({"ok": False, "message": str(exc)})


@app.on_event("startup")
def _start_background_scheduler() -> None:
    from app.scheduler.runner import start_scheduler

    start_scheduler()


@app.post("/lifecycle/cve-sync")
def trigger_cve_sync():
    """Kick off the Rapid7 SQL-query CVE report in a background thread (slow report)."""
    import threading

    from app.lifecycle.cve_sync import cve_sync_status, run_cve_sync

    status = cve_sync_status()
    if status.get("status") == "running":
        return RedirectResponse(
            url="/lifecycle?warning=" + quote_plus("A CVE sync is already running."), status_code=303
        )
    threading.Thread(target=run_cve_sync, name="rapid7-cve-sync", daemon=True).start()
    return RedirectResponse(
        url="/lifecycle?success=" + quote_plus("CVE sync started — this report can take several minutes. Refresh to see status."),
        status_code=303,
    )


@app.post("/lifecycle/schedule")
def save_lifecycle_schedule(
    enabled: str | None = Form(None),
    cadence: str = Form("daily"),
    hour: str = Form("2"),
    weekday: str = Form("0"),
    tool_rapid7: str | None = Form(None),
    tool_trendmicro: str | None = Form(None),
):
    from app.scheduler.runner import save_schedule

    tools = ["lansweeper"]
    if tool_rapid7 == "on":
        tools.append("rapid7")
    if tool_trendmicro == "on":
        tools.append("trendmicro")
    try:
        cfg = {
            "enabled": enabled == "on",
            "cadence": cadence if cadence in ("daily", "weekly") else "daily",
            "hour": max(0, min(23, int(hour or 2))),
            "weekday": max(0, min(6, int(weekday or 0))),
            "tools": tools,
        }
    except ValueError:
        return RedirectResponse(url="/lifecycle?error=" + quote_plus("Invalid schedule values."), status_code=303)
    with SessionLocal() as db:
        save_schedule(db, cfg)
    return RedirectResponse(url="/lifecycle?success=" + quote_plus("Automation schedule saved."), status_code=303)


@app.get("/notifications")
def list_notifications():
    with SessionLocal() as db:
        items = (
            db.query(Notification)
            .filter(Notification.dismissed.is_(False))
            .order_by(
                # critical first, then newest
                Notification.severity == "critical",
                desc(Notification.created_at),
            )
            .limit(50)
            .all()
        )
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        items.sort(key=lambda n: (order.get(n.severity, 5), -n.id))
        return {
            "count": len(items),
            "items": [
                {
                    "id": n.id, "severity": n.severity, "title": n.title,
                    "body": n.body, "href": n.href,
                }
                for n in items
            ],
        }


@app.post("/notifications/{notif_id}/dismiss")
def dismiss_notification(notif_id: int):
    with SessionLocal() as db:
        n = db.get(Notification, notif_id)
        if n is not None:
            n.dismissed = True
            db.commit()
    return JSONResponse({"ok": True})


@app.post("/notifications/dismiss-all")
def dismiss_all_notifications():
    with SessionLocal() as db:
        db.query(Notification).filter(Notification.dismissed.is_(False)).update(
            {Notification.dismissed: True}, synchronize_session=False
        )
        db.commit()
    return JSONResponse({"ok": True})


@app.get("/lifecycle", response_class=HTMLResponse)
async def lifecycle_dashboard_page(request: Request):
    from app.lifecycle.cve_sync import cve_sync_status
    from app.lifecycle.dashboard import lifecycle_overview
    from app.scheduler.runner import compute_next_run, get_schedule

    with SessionLocal() as db:
        overview = lifecycle_overview(db)
        schedule = get_schedule(db)
    schedule["next_run"] = (
        compute_next_run(schedule).strftime("%a %d %b, %H:%M PKT") if schedule.get("enabled") else "Disabled"
    )
    return templates.TemplateResponse(
        request=request,
        name="lifecycle_dashboard.html",
        headers={"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"},
        context={
            "ov": overview,
            "schedule": schedule,
            "cve_sync": cve_sync_status(),
            "last_sync_display": _last_sync_display(),
            "success_message": request.query_params.get("success", ""),
            "error_message": request.query_params.get("error", ""),
            "warning_message": request.query_params.get("warning", ""),
        },
    )


@app.get("/lifecycle/results", response_class=HTMLResponse)
async def lifecycle_results_page_view(request: Request):
    from app.lifecycle.dashboard import lifecycle_results_page

    qp = request.query_params
    run_id = _parse_int_param(qp.get("run"), 0) or None
    with SessionLocal() as db:
        payload = lifecycle_results_page(
            db,
            run_id=run_id,
            status=(qp.get("status") or "all").strip(),
            finding=(qp.get("finding") or "").strip(),
            vp=(qp.get("vp") or "all").strip(),
            asset_type=(qp.get("type") or "all").strip(),
            search=(qp.get("q") or "").strip(),
        )
    return templates.TemplateResponse(
        request=request,
        name="lifecycle_results.html",
        headers={"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"},
        context={"res": payload, "last_sync_display": _last_sync_display()},
    )


@app.get("/lifecycle/asset/{asset_id}", response_class=HTMLResponse)
async def lifecycle_asset_page(asset_id: str, request: Request):
    from app.lifecycle.dashboard import latest_lifecycle_run_id, lifecycle_asset_detail

    with SessionLocal() as db:
        run_id = _parse_int_param(request.query_params.get("run"), 0) or latest_lifecycle_run_id(db)
        detail = lifecycle_asset_detail(db, run_id, asset_id) if run_id else None
    if detail is None:
        return RedirectResponse(
            url="/lifecycle/results?error=" + quote_plus("Asset not found in latest lifecycle run."),
            status_code=303,
        )
    return templates.TemplateResponse(
        request=request,
        name="lifecycle_asset.html",
        headers={"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"},
        context={"d": detail, "run_id": run_id, "last_sync_display": _last_sync_display()},
    )


@app.get("/lifecycle/results/export.csv")
def lifecycle_results_export(request: Request):
    from app.lifecycle.dashboard import lifecycle_results_page

    qp = request.query_params
    run_id = _parse_int_param(qp.get("run"), 0) or None
    with SessionLocal() as db:
        payload = lifecycle_results_page(
            db, run_id=run_id,
            status=(qp.get("status") or "all").strip(),
            finding=(qp.get("finding") or "").strip(),
            vp=(qp.get("vp") or "all").strip(),
            asset_type=(qp.get("type") or "all").strip(),
            search=(qp.get("q") or "").strip(),
            limit=100000,
        )
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow([
        "hostname", "ip", "asset_type", "os", "os_build", "lifecycle_status",
        "databases", "vuln_critical", "vuln_high", "vp_status", "tm_mode",
        "patch_status", "scan_stale", "risk_score", "findings",
    ])
    for r in payload["rows"]:
        writer.writerow([
            r["hostname"], r["ip"], r["asset_type"], r["os"], r["os_build"], r["lifecycle_status"],
            "; ".join(r["dbs"]), r["vuln_critical"], r["vuln_high"], r["vp_status"], r["tm_mode"],
            r["patch_status"], r["scan_stale"], r["risk_score"],
            "; ".join(f["type"] for f in r["findings"]),
        ])
    return Response(
        content=out.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=lifecycle_results.csv"},
    )


@app.get("/lifecycle/technologies", response_class=HTMLResponse)
async def lifecycle_technologies_page(request: Request):
    type_filter = (request.query_params.get("type") or "all").strip()
    status_filter = (request.query_params.get("status") or "all").strip()
    search = (request.query_params.get("q") or "").strip()
    with SessionLocal() as db:
        payload = lifecycle_reference_summary(
            db, type_filter=type_filter, status_filter=status_filter, search=search
        )
    return templates.TemplateResponse(
        request=request,
        name="lifecycle_technologies.html",
        headers={"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"},
        context={
            "ref": payload,
            "success_message": request.query_params.get("success", ""),
            "error_message": request.query_params.get("error", ""),
            "warning_message": request.query_params.get("warning", ""),
            "last_sync_display": _last_sync_display(),
        },
    )


@app.post("/lifecycle/technologies/seed")
def lifecycle_seed(scope: str | None = Form("inventory")):
    """Seed/refresh the lifecycle reference.

    scope='inventory' (default): scope to technologies detected in the latest
    completed coverage run (recommended — keeps the table to OUR assets).
    scope='all': seed the full endoflife.date catalog for all tracked products.
    """
    try:
        if scope == "all":
            with SessionLocal() as db:
                summary = seed_reference(db, refresh=True)
            msg = (
                f"Full catalog seed: {summary.inserted} added, {summary.refreshed} refreshed, "
                f"{summary.proposed} proposed, {summary.unchanged} unchanged."
            )
            if summary.products_failed:
                msg += f" Failed: {', '.join(summary.products_failed)}."
            return RedirectResponse(
                url=f"/lifecycle/technologies?success={quote_plus(msg)}", status_code=303
            )

        from app.lifecycle.posture import seed_and_match_for_run

        with SessionLocal() as db:
            run = (
                db.query(CoverageRun)
                .filter(CoverageRun.status == "completed")
                .order_by(desc(CoverageRun.started_at), desc(CoverageRun.id))
                .first()
            )
            if run is None:
                return RedirectResponse(
                    url="/lifecycle/technologies?warning="
                    + quote_plus("No completed run yet. Run reconciliation first, or use full-catalog seed."),
                    status_code=303,
                )
            run_id = run.id
            summary = seed_and_match_for_run(db, run_id, prune=True)
        msg = (
            f"Scoped to run #{run_id}: {summary.os_detected} OS detected, "
            f"{summary.matched} matched to reference, {summary.unmatched} indeterminate, "
            f"{summary.pruned} generic rows pruned."
        )
        return RedirectResponse(
            url=f"/lifecycle/technologies?success={quote_plus(msg)}", status_code=303
        )
    except Exception as exc:  # noqa: BLE001
        return RedirectResponse(
            url=f"/lifecycle/technologies?error={quote_plus(str(exc))}", status_code=303
        )


@app.post("/lifecycle/technologies/add")
def lifecycle_add(
    technology_type: str = Form("OS"),
    technology_name: str = Form(...),
    cycle: str = Form(""),
    version_pattern: str = Form(""),
    latest_patch_version: str = Form(""),
    eol_date: str = Form(""),
    eos_date: str = Form(""),
    vendor_url: str = Form(""),
    owner: str = Form(""),
):
    if not technology_name.strip():
        return RedirectResponse(
            url=f"/lifecycle/technologies?error={quote_plus('Technology name is required.')}",
            status_code=303,
        )
    with SessionLocal() as db:
        db.add(
            TechnologyLifecycle(
                technology_type=technology_type.strip() or "OS",
                technology_name=technology_name.strip(),
                cycle=cycle.strip(),
                version_pattern=version_pattern.strip(),
                latest_supported_version=latest_patch_version.strip(),
                latest_patch_version=latest_patch_version.strip(),
                eol_date=parse_optional_date(eol_date),
                eos_date=parse_optional_date(eos_date),
                vendor_url=vendor_url.strip(),
                evidence_reference=vendor_url.strip(),
                owner=owner.strip(),
                source="manual",
                human_edited=True,
                review_status="current",
                last_reviewed_at=datetime.utcnow(),
            )
        )
        db.commit()
    return RedirectResponse(
        url=f"/lifecycle/technologies?success={quote_plus('Technology added.')}",
        status_code=303,
    )


@app.post("/lifecycle/technologies/{tech_id}/edit")
def lifecycle_edit(
    tech_id: int,
    technology_type: str = Form(...),
    cycle: str = Form(""),
    version_pattern: str = Form(""),
    latest_patch_version: str = Form(""),
    eol_date: str = Form(""),
    eos_date: str = Form(""),
    vendor_url: str = Form(""),
    owner: str = Form(""),
):
    with SessionLocal() as db:
        row = db.get(TechnologyLifecycle, tech_id)
        if row is None:
            return RedirectResponse(
                url=f"/lifecycle/technologies?error={quote_plus('Technology not found.')}",
                status_code=303,
            )
        row.technology_type = technology_type.strip() or row.technology_type
        row.cycle = cycle.strip()
        row.version_pattern = version_pattern.strip()
        row.latest_patch_version = latest_patch_version.strip()
        row.latest_supported_version = latest_patch_version.strip()
        row.eol_date = parse_optional_date(eol_date)
        row.eos_date = parse_optional_date(eos_date)
        row.vendor_url = vendor_url.strip()
        row.owner = owner.strip()
        row.human_edited = True  # protect from auto-overwrite on refresh
        row.review_status = "current"
        row.pending_change = ""
        row.last_reviewed_at = datetime.utcnow()
        db.commit()
    return RedirectResponse(
        url=f"/lifecycle/technologies?success={quote_plus('Technology updated and marked reviewed.')}",
        status_code=303,
    )


@app.post("/lifecycle/technologies/{tech_id}/accept")
def lifecycle_accept(tech_id: int):
    with SessionLocal() as db:
        ok = accept_pending(db, tech_id)
    msg = "Proposed change applied." if ok else "No pending change to apply."
    return RedirectResponse(
        url=f"/lifecycle/technologies?success={quote_plus(msg)}", status_code=303
    )


@app.post("/lifecycle/technologies/{tech_id}/delete")
def lifecycle_delete(tech_id: int):
    with SessionLocal() as db:
        row = db.get(TechnologyLifecycle, tech_id)
        if row is not None:
            db.delete(row)
            db.commit()
    return RedirectResponse(
        url=f"/lifecycle/technologies?success={quote_plus('Technology removed.')}",
        status_code=303,
    )


@app.post("/lifecycle/technologies/import")
async def lifecycle_import(file: UploadFile):
    try:
        content = await file.read()
        with SessionLocal() as db:
            result = upsert_from_csv(db, content)
        msg = (
            f"CSV import: {result['inserted']} added, {result['updated']} updated, "
            f"{result['skipped']} skipped."
        )
        return RedirectResponse(
            url=f"/lifecycle/technologies?success={quote_plus(msg)}", status_code=303
        )
    except Exception as exc:  # noqa: BLE001
        return RedirectResponse(
            url=f"/lifecycle/technologies?error={quote_plus(str(exc))}", status_code=303
        )


@app.get("/lifecycle/technologies/export.csv")
def lifecycle_export():
    with SessionLocal() as db:
        csv_text = technologies_to_csv(db)
    return Response(
        content=csv_text,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=technology_lifecycle.csv"},
    )


@app.get("/trend-micro")
@app.get("/rapid7")
@app.get("/siem")
@app.get("/pam")
@app.get("/reconciliation")
@app.get("/inventory")
async def removed_legacy_pages():
    return RedirectResponse(
        url="/coverage?warning=" + quote_plus("Legacy standalone workflows were removed. Use Run Reconciliation."),
        status_code=303,
    )


@app.get("/reconciliation/results")
@app.get("/inventory/results")
async def removed_legacy_results():
    return RedirectResponse(url="/coverage/results", status_code=303)
