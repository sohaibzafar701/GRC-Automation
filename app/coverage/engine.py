"""Coverage cycle orchestration."""

from __future__ import annotations

import json
import shutil
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

from sqlalchemy.orm import Session

from app.collectors.lansweeper import LansweeperCollector
from app.collectors.rapid7 import Rapid7Collector
from app.collectors.trendmicro import TrendMicroCollector
from app.coverage.matching import build_coverage_results
from app.db import SessionLocal
from app.models import CollectorRunStatus, CoverageRun, NormalizedAsset, SourceSnapshot

AVAILABLE_TOOLS = ("lansweeper", "trendmicro", "rapid7")
REQUIRED_TOOLS = ("lansweeper",)
SNAPSHOT_ROOT = Path("data") / "snapshots"
RAW_SNAPSHOT_KEEP_RUNS = 30


def create_coverage_run(
    session: Session,
    triggered_by: str = "manual",
    selected_tools: list[str] | None = None,
) -> CoverageRun:
    tools = selected_tools or ["lansweeper"]
    run = CoverageRun(
        status="pending",
        triggered_by=triggered_by,
        selected_tools=json.dumps(tools),
    )
    session.add(run)
    session.flush()
    return run


def run_lansweeper_coverage_cycle(
    session: Session,
    *,
    triggered_by: str = "manual",
    collector: LansweeperCollector | None = None,
) -> CoverageRun:
    run = create_coverage_run(
        session,
        triggered_by=triggered_by,
        selected_tools=["lansweeper"],
    )
    run.status = "running"

    status = CollectorRunStatus(
        coverage_run_id=run.id,
        source_name="lansweeper",
        status="running",
        started_at=datetime.utcnow(),
    )
    session.add(status)
    session.commit()

    collector = collector or LansweeperCollector()
    try:
        result, assets = collector.collect(run.id)

        session.query(NormalizedAsset).filter(
            NormalizedAsset.coverage_run_id == run.id,
            NormalizedAsset.source_name == "lansweeper",
        ).delete(synchronize_session=False)
        session.add_all(assets)
        session.add(
            SourceSnapshot(
                coverage_run_id=run.id,
                source_name=result.source_name,
                raw_file_path=result.raw_file_path,
                record_count=result.raw_count,
                status=result.status,
                fetched_at=datetime.utcnow(),
            )
        )

        status.status = result.status
        status.finished_at = datetime.utcnow()
        status.raw_count = result.raw_count
        status.normalized_count = result.normalized_count
        status.raw_file_path = result.raw_file_path
        status.error_message = " | ".join(result.errors)

        run.status = "completed"
        run.finished_at = datetime.utcnow()
        session.commit()
        return run
    except Exception as exc:
        message = str(exc)
        status.status = "failed"
        status.finished_at = datetime.utcnow()
        status.error_message = message
        run.status = "failed"
        run.finished_at = datetime.utcnow()
        run.error_message = message
        session.commit()
        return run


def normalize_selected_tools(selected_tools: list[str]) -> list[str]:
    normalized = []
    for tool in selected_tools:
        raw = (tool or "").strip().lower()
        if raw in AVAILABLE_TOOLS and raw not in normalized:
            normalized.append(raw)
    for required in REQUIRED_TOOLS:
        if required not in normalized:
            normalized.insert(0, required)
    return normalized


def run_coverage_cycle(
    session: Session,
    *,
    selected_tools: list[str],
    triggered_by: str = "manual",
) -> CoverageRun:
    run = start_coverage_cycle(
        session,
        selected_tools=selected_tools,
        triggered_by=triggered_by,
    )
    run_coverage_cycle_background(run.id)
    return session.get(CoverageRun, run.id)


def start_coverage_cycle(
    session: Session,
    *,
    selected_tools: list[str],
    triggered_by: str = "manual",
) -> CoverageRun:
    tools = normalize_selected_tools(selected_tools)
    run = create_coverage_run(session, triggered_by=triggered_by, selected_tools=tools)
    run.status = "queued"
    session.flush()
    for tool in tools:
        session.add(
            CollectorRunStatus(
                coverage_run_id=run.id,
                source_name=tool,
                status="pending",
            )
        )
    session.commit()
    return run


def run_coverage_cycle_background(coverage_run_id: int) -> None:
    with SessionLocal() as session:
        run = session.get(CoverageRun, coverage_run_id)
        if run is None:
            return
        tools = normalize_selected_tools(json.loads(run.selected_tools or "[]"))
        run.status = "running"
        run.started_at = datetime.utcnow()
        session.commit()

    try:
        errors: list[str] = []
        max_workers = max(len(tools), 1)
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(_run_collector_worker, coverage_run_id, tool): tool
                for tool in tools
            }
            for future in as_completed(futures):
                tool = futures[future]
                try:
                    future.result()
                except Exception as exc:
                    errors.append(f"{tool}: {exc}")

        with SessionLocal() as session:
            run = session.get(CoverageRun, coverage_run_id)
            if run is None:
                return
            if errors:
                run.status = "failed"
                run.finished_at = datetime.utcnow()
                run.error_message = " | ".join(errors)
                session.commit()
                return

            build_coverage_results(session, coverage_run_id, tools)
            _run_lifecycle_enrichment(session, coverage_run_id)
            cleanup_old_raw_snapshots(session)
            run.status = "completed"
            run.finished_at = datetime.utcnow()
            run.error_message = ""
            session.commit()
    except Exception as exc:
        with SessionLocal() as session:
            run = session.get(CoverageRun, coverage_run_id)
            if run is not None:
                run.status = "failed"
                run.finished_at = datetime.utcnow()
                run.error_message = str(exc)
                session.commit()


def _collector_for_tool(tool: str):
    if tool == "lansweeper":
        return LansweeperCollector()
    if tool == "trendmicro":
        return TrendMicroCollector()
    if tool == "rapid7":
        return Rapid7Collector()
    raise ValueError(f"Unknown coverage tool: {tool}")


def _run_collector(session: Session, run: CoverageRun, tool: str) -> None:
    status = CollectorRunStatus(
        coverage_run_id=run.id,
        source_name=tool,
        status="running",
        started_at=datetime.utcnow(),
    )
    session.add(status)
    session.commit()

    try:
        collector = _collector_for_tool(tool)
        result, assets = collector.collect(run.id)
        session.query(NormalizedAsset).filter(
            NormalizedAsset.coverage_run_id == run.id,
            NormalizedAsset.source_name == tool,
        ).delete(synchronize_session=False)
        session.add_all(assets)
        session.add(
            SourceSnapshot(
                coverage_run_id=run.id,
                source_name=result.source_name,
                raw_file_path=result.raw_file_path,
                record_count=result.raw_count,
                status=result.status,
                fetched_at=datetime.utcnow(),
            )
        )
        status.status = result.status
        status.finished_at = datetime.utcnow()
        status.raw_count = result.raw_count
        status.normalized_count = result.normalized_count
        status.raw_file_path = result.raw_file_path
        status.error_message = " | ".join(result.errors)
        session.commit()
    except Exception as exc:
        status.status = "failed"
        status.finished_at = datetime.utcnow()
        status.error_message = str(exc)
        session.commit()
        raise


def _update_collector_phase(
    coverage_run_id: int, tool: str, phase: str, count: int | None = None
) -> None:
    with SessionLocal() as session:
        status = (
            session.query(CollectorRunStatus)
            .filter(
                CollectorRunStatus.coverage_run_id == coverage_run_id,
                CollectorRunStatus.source_name == tool,
            )
            .first()
        )
        if status is not None:
            status.phase = phase
            if count is not None:
                status.raw_count = count
            session.commit()


def _run_collector_worker(coverage_run_id: int, tool: str) -> None:
    with SessionLocal() as session:
        status = (
            session.query(CollectorRunStatus)
            .filter(
                CollectorRunStatus.coverage_run_id == coverage_run_id,
                CollectorRunStatus.source_name == tool,
            )
            .first()
        )
        if status is None:
            status = CollectorRunStatus(
                coverage_run_id=coverage_run_id,
                source_name=tool,
            )
            session.add(status)
        status.status = "running"
        status.phase = "fetching"
        status.started_at = datetime.utcnow()
        status.finished_at = None
        status.error_message = ""
        status.raw_count = 0
        status.normalized_count = 0
        session.commit()

    def on_phase(phase: str, count: int | None = None) -> None:
        _update_collector_phase(coverage_run_id, tool, phase, count)

    try:
        collector = _collector_for_tool(tool)
        result, assets = collector.collect(coverage_run_id, on_phase=on_phase)
        with SessionLocal() as session:
            session.query(NormalizedAsset).filter(
                NormalizedAsset.coverage_run_id == coverage_run_id,
                NormalizedAsset.source_name == tool,
            ).delete(synchronize_session=False)
            session.query(SourceSnapshot).filter(
                SourceSnapshot.coverage_run_id == coverage_run_id,
                SourceSnapshot.source_name == tool,
            ).delete(synchronize_session=False)
            session.add_all(assets)
            session.add(
                SourceSnapshot(
                    coverage_run_id=coverage_run_id,
                    source_name=result.source_name,
                    raw_file_path=result.raw_file_path,
                    record_count=result.raw_count,
                    status=result.status,
                    fetched_at=datetime.utcnow(),
                )
            )
            status = (
                session.query(CollectorRunStatus)
                .filter(
                    CollectorRunStatus.coverage_run_id == coverage_run_id,
                    CollectorRunStatus.source_name == tool,
                )
                .first()
            )
            if status is not None:
                status.status = result.status
                status.phase = "done"
                status.finished_at = datetime.utcnow()
                status.raw_count = result.raw_count
                status.normalized_count = result.normalized_count
                status.raw_file_path = result.raw_file_path
                status.error_message = " | ".join(result.errors)
            session.commit()
    except Exception as exc:
        with SessionLocal() as session:
            status = (
                session.query(CollectorRunStatus)
                .filter(
                    CollectorRunStatus.coverage_run_id == coverage_run_id,
                    CollectorRunStatus.source_name == tool,
                )
                .first()
            )
            if status is not None:
                status.status = "failed"
                status.phase = "failed"
                status.finished_at = datetime.utcnow()
                status.error_message = str(exc)
                session.commit()
        raise


def _run_lifecycle_enrichment(session: Session, coverage_run_id: int) -> None:
    """Detect technologies, scope-seed the lifecycle reference, and match (best-effort).

    Wrapped so a transient endoflife.date / network failure never fails the
    coverage run itself. Detection (pure parsing) still runs even if seeding fails.
    """
    try:
        from app.lifecycle.posture import seed_and_match_for_run

        seed_and_match_for_run(session, coverage_run_id, prune=True)
    except Exception:  # noqa: BLE001 - enrichment is best-effort
        try:
            from app.lifecycle.posture import extract_detected_technologies

            extract_detected_technologies(session, coverage_run_id)
        except Exception:  # noqa: BLE001
            pass


def cleanup_old_raw_snapshots(session: Session, keep_runs: int | None = None) -> None:
    if keep_runs is None:
        from app.settings_store import effective

        keep_runs = int(effective()["snapshot_keep_runs"])
    keep_ids = {
        str(row[0])
        for row in session.query(CoverageRun.id)
        .order_by(CoverageRun.started_at.desc(), CoverageRun.id.desc())
        .limit(keep_runs)
        .all()
    }
    if not SNAPSHOT_ROOT.exists():
        return
    for child in SNAPSHOT_ROOT.iterdir():
        if not child.is_dir():
            continue
        if child.name not in keep_ids:
            shutil.rmtree(child, ignore_errors=True)
