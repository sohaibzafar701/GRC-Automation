from datetime import date, datetime

from sqlalchemy import Boolean, Date, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


class CoverageRun(Base):
    """One complete inventory coverage execution cycle."""

    __tablename__ = "coverage_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    status: Mapped[str] = mapped_column(String(32), index=True, default="pending")
    started_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    triggered_by: Mapped[str] = mapped_column(String(32), index=True, default="manual")
    selected_tools: Mapped[str] = mapped_column(Text, default='["lansweeper"]')
    error_message: Mapped[str] = mapped_column(Text, default="")


class SourceSnapshot(Base):
    """Raw source capture saved during a coverage run."""

    __tablename__ = "source_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    coverage_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("coverage_runs.id"), index=True
    )
    source_name: Mapped[str] = mapped_column(String(64), index=True)
    raw_file_path: Mapped[str] = mapped_column(String(1024), default="")
    record_count: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(32), index=True, default="pending")
    fetched_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    error_message: Mapped[str] = mapped_column(Text, default="")


class NormalizedAsset(Base):
    """Common asset representation emitted by every collector."""

    __tablename__ = "normalized_assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    coverage_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("coverage_runs.id"), index=True
    )
    source_name: Mapped[str] = mapped_column(String(64), index=True)
    source_asset_id: Mapped[str] = mapped_column(String(255), default="", index=True)
    hostname: Mapped[str] = mapped_column(String(255), default="", index=True)
    fqdn: Mapped[str] = mapped_column(String(512), default="", index=True)
    ip_address: Mapped[str] = mapped_column(String(64), default="", index=True)
    mac_address: Mapped[str] = mapped_column(String(64), default="", index=True)
    serial_number: Mapped[str] = mapped_column(String(255), default="", index=True)
    asset_type: Mapped[str] = mapped_column(String(64), default="unknown", index=True)
    os_name: Mapped[str] = mapped_column(String(255), default="")
    domain: Mapped[str] = mapped_column(String(255), default="", index=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    raw_ref: Mapped[str] = mapped_column(String(1024), default="")
    hostname_key: Mapped[str] = mapped_column(String(255), default="", index=True)
    fqdn_key: Mapped[str] = mapped_column(String(512), default="", index=True)
    ip_key: Mapped[str] = mapped_column(String(64), default="", index=True)
    mac_key: Mapped[str] = mapped_column(String(64), default="", index=True)
    serial_key: Mapped[str] = mapped_column(String(255), default="", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class CoverageResult(Base):
    """Coverage outcome for one Lansweeper baseline asset."""

    __tablename__ = "coverage_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    coverage_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("coverage_runs.id"), index=True
    )
    lansweeper_asset_id: Mapped[str] = mapped_column(String(255), index=True)
    hostname: Mapped[str] = mapped_column(String(255), default="", index=True)
    ip_address: Mapped[str] = mapped_column(String(64), default="", index=True)
    asset_type: Mapped[str] = mapped_column(String(64), default="unknown", index=True)
    covered_by_trendmicro: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    covered_by_rapid7: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    coverage_score: Mapped[float] = mapped_column(Float, default=0.0)
    missing_tools: Mapped[str] = mapped_column(Text, default="[]")
    match_summary: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class CoverageToolMatch(Base):
    """Audit evidence for how a tool record matched a coverage result."""

    __tablename__ = "coverage_tool_matches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    coverage_result_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("coverage_results.id"), index=True
    )
    tool_name: Mapped[str] = mapped_column(String(64), index=True)
    matched_asset_id: Mapped[str] = mapped_column(String(255), default="", index=True)
    match_type: Mapped[str] = mapped_column(String(64), default="")
    confidence: Mapped[str] = mapped_column(String(32), default="", index=True)
    matched_on: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class CollectorRunStatus(Base):
    """Per-collector lifecycle status for one coverage run."""

    __tablename__ = "collector_run_statuses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    coverage_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("coverage_runs.id"), index=True
    )
    source_name: Mapped[str] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(32), index=True, default="pending")
    phase: Mapped[str] = mapped_column(String(32), default="")
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    raw_count: Mapped[int] = mapped_column(Integer, default=0)
    normalized_count: Mapped[int] = mapped_column(Integer, default=0)
    raw_file_path: Mapped[str] = mapped_column(String(1024), default="")
    error_message: Mapped[str] = mapped_column(Text, default="")


class TechnologyLifecycle(Base):
    """Master lifecycle reference for a tracked technology version/cycle.

    One row = one technology cycle (e.g. "Windows Server 2022", "Oracle DB 19c").
    Maintained as a hybrid: seeded/refreshed from endoflife.date for rows whose
    ``source`` is ``endoflife.date`` and untouched by a human, while curated rows
    (``source='manual'`` or human-edited) are never silently overwritten. The
    monthly refresh writes proposed values into ``pending_change`` and flips
    ``review_status`` to ``needs_review`` instead of clobbering.
    """

    __tablename__ = "technology_lifecycles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # OS, DB, middleware, application, appliance
    technology_type: Mapped[str] = mapped_column(String(32), index=True, default="OS")
    technology_name: Mapped[str] = mapped_column(String(255), index=True, default="")
    # endoflife.date "cycle" / version label this row describes (e.g. "2022", "19c", "8.10")
    cycle: Mapped[str] = mapped_column(String(128), default="", index=True)
    # regex/glob used to match a detected version string back to this row
    version_pattern: Mapped[str] = mapped_column(String(255), default="")
    latest_supported_version: Mapped[str] = mapped_column(String(128), default="")
    latest_patch_version: Mapped[str] = mapped_column(String(128), default="")
    eol_date: Mapped[date | None] = mapped_column(Date, nullable=True, index=True)
    eos_date: Mapped[date | None] = mapped_column(Date, nullable=True, index=True)
    vendor_url: Mapped[str] = mapped_column(String(1024), default="")
    evidence_reference: Mapped[str] = mapped_column(String(1024), default="")
    owner: Mapped[str] = mapped_column(String(128), default="")
    # endoflife.date | manual
    source: Mapped[str] = mapped_column(String(32), index=True, default="manual")
    # current | needs_review (a refresh proposed a change to a curated/seeded row)
    review_status: Mapped[str] = mapped_column(String(32), index=True, default="current")
    # JSON of proposed-but-unapplied field changes from the last refresh
    pending_change: Mapped[str] = mapped_column(Text, default="")
    # set when a human edits the row, so refresh won't auto-overwrite it
    human_edited: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    last_reviewed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, onupdate=datetime.utcnow
    )


class AssetPosture(Base):
    """Per-asset lifecycle/patch/protection posture for one coverage run.

    One row per matched baseline (Lansweeper) asset. OS/scan fields are filled by
    the Lansweeper-derived detection step (milestone 2); Rapid7 (CVEs/patches) and
    Trend Micro (protection/IPS) fields are filled by later milestones. Derived
    status fields are computed by the findings engine.
    """

    __tablename__ = "asset_postures"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    coverage_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("coverage_runs.id"), index=True
    )
    lansweeper_asset_id: Mapped[str] = mapped_column(String(255), index=True, default="")
    hostname: Mapped[str] = mapped_column(String(255), default="", index=True)
    ip_address: Mapped[str] = mapped_column(String(64), default="", index=True)
    asset_type: Mapped[str] = mapped_column(String(64), default="unknown", index=True)

    # --- OS lifecycle (Lansweeper, milestone 2) ---
    os_name: Mapped[str] = mapped_column(String(255), default="")
    os_version: Mapped[str] = mapped_column(String(128), default="")
    os_build: Mapped[str] = mapped_column(String(128), default="")
    last_os_patch_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    scan_stale: Mapped[bool] = mapped_column(Boolean, default=False, index=True)

    # --- Rapid7 (milestone 3) ---
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    missing_patch_count: Mapped[int] = mapped_column(Integer, default=0)
    vuln_critical: Mapped[int] = mapped_column(Integer, default=0)
    vuln_high: Mapped[int] = mapped_column(Integer, default=0)
    vuln_medium: Mapped[int] = mapped_column(Integer, default=0)

    # --- Trend Micro Workload Security (milestone 4) ---
    tm_protected: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    tm_agent_online: Mapped[bool] = mapped_column(Boolean, default=False)
    tm_policy: Mapped[str] = mapped_column(String(128), default="")
    tm_ips_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    tm_mode: Mapped[str] = mapped_column(String(32), default="")  # prevent | detect | off

    # --- derived (findings engine, milestone 5) ---
    lifecycle_status: Mapped[str] = mapped_column(String(32), default="unknown", index=True)
    patch_status: Mapped[str] = mapped_column(String(32), default="unknown", index=True)
    vp_status: Mapped[str] = mapped_column(String(32), default="n/a", index=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    # --- CVE-level virtual-patch join (when Rapid7 CVE report data is available) ---
    cve_open: Mapped[int] = mapped_column(Integer, default=0)
    cve_virtually_patched: Mapped[int] = mapped_column(Integer, default=0)
    cve_exposed: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class DetectedTechnology(Base):
    """One detected technology (OS/DB/middleware/app) on one asset for one run.

    Linked to a TechnologyLifecycle row via ``matched_lifecycle_id`` when a
    reference cycle is found. ``source`` records which tool detected it.
    """

    __tablename__ = "detected_technologies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    coverage_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("coverage_runs.id"), index=True
    )
    lansweeper_asset_id: Mapped[str] = mapped_column(String(255), index=True, default="")
    hostname: Mapped[str] = mapped_column(String(255), default="", index=True)
    technology_type: Mapped[str] = mapped_column(String(32), default="OS", index=True)
    technology_name: Mapped[str] = mapped_column(String(255), default="", index=True)
    detected_version: Mapped[str] = mapped_column(String(128), default="")
    # endoflife.date cycle key used to match a reference row (e.g. "2012-r2", "8", "13")
    cycle_key: Mapped[str] = mapped_column(String(128), default="", index=True)
    raw_value: Mapped[str] = mapped_column(String(512), default="")
    source: Mapped[str] = mapped_column(String(64), default="", index=True)
    matched_lifecycle_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("technology_lifecycles.id"), nullable=True, index=True
    )
    lifecycle_status: Mapped[str] = mapped_column(String(32), default="unknown", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class LifecycleFinding(Base):
    """A generated lifecycle/patch/virtual-patch finding for one asset (todo #7).

    finding_type ∈ {supported, eol_soon_30, eol_soon_60, eol_soon_90, eol, eos,
    latest_patch_missing, critical_patch_missing, vulnerable_virtually_patched,
    vulnerable_not_virtually_patched, unknown_version}.
    """

    __tablename__ = "lifecycle_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    coverage_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("coverage_runs.id"), index=True
    )
    lansweeper_asset_id: Mapped[str] = mapped_column(String(255), index=True, default="")
    hostname: Mapped[str] = mapped_column(String(255), default="", index=True)
    ip_address: Mapped[str] = mapped_column(String(64), default="")
    finding_type: Mapped[str] = mapped_column(String(48), index=True, default="")
    severity: Mapped[str] = mapped_column(String(16), index=True, default="")  # critical|high|medium|low|info
    technology_name: Mapped[str] = mapped_column(String(255), default="")
    title: Mapped[str] = mapped_column(String(512), default="")
    evidence_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class VirtualPatchRule(Base):
    """One applied Trend Micro IPS (virtual-patch) rule on one server for one run.

    Audit evidence for todo #4: applied rule ID, mapped CVE(s), prevent/detect mode,
    and the rule's last-updated date. The (asset, CVE) compensating-control join
    against Rapid7 vulnerabilities is computed by the findings engine (milestone 5).
    """

    __tablename__ = "virtual_patch_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    coverage_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("coverage_runs.id"), index=True
    )
    lansweeper_asset_id: Mapped[str] = mapped_column(String(255), index=True, default="")
    hostname: Mapped[str] = mapped_column(String(255), default="", index=True)
    tm_computer_id: Mapped[str] = mapped_column(String(64), default="", index=True)
    rule_id: Mapped[int] = mapped_column(Integer, index=True, default=0)
    rule_name: Mapped[str] = mapped_column(String(512), default="")
    mapped_cve: Mapped[str] = mapped_column(Text, default="")  # CSV of CVE IDs
    severity: Mapped[str] = mapped_column(String(32), default="")
    mode: Mapped[str] = mapped_column(String(16), default="", index=True)  # prevent|detect|off
    rule_updated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class AssetCve(Base):
    """One open (asset, CVE) finding from the Rapid7 SQL-query report.

    Org-wide snapshot (not per coverage run) because the report is expensive to
    generate. Refreshed by an async CVE sync; the findings engine joins it to the
    current run's assets by host/IP key to compute CVE-level virtual-patch coverage.
    """

    __tablename__ = "asset_cves"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sync_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    ip_address: Mapped[str] = mapped_column(String(64), default="")
    hostname: Mapped[str] = mapped_column(String(255), default="")
    host_key: Mapped[str] = mapped_column(String(255), default="", index=True)
    ip_key: Mapped[str] = mapped_column(String(64), default="", index=True)
    cve_id: Mapped[str] = mapped_column(String(32), index=True, default="")
    severity: Mapped[str] = mapped_column(String(16), default="")
    cvss: Mapped[float] = mapped_column(Float, default=0.0)


class Notification(Base):
    """In-app notification (dashboard-only alerting; no email/file).

    Generated by the findings engine for high-risk buckets and surfaced via the
    header bell + dropdown and the dashboard "Critical Actions" section.
    """

    __tablename__ = "notifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    coverage_run_id: Mapped[int] = mapped_column(Integer, index=True, default=0)
    category: Mapped[str] = mapped_column(String(48), index=True, default="lifecycle")
    severity: Mapped[str] = mapped_column(String(16), index=True, default="info")
    title: Mapped[str] = mapped_column(String(255), default="")
    body: Mapped[str] = mapped_column(Text, default="")
    href: Mapped[str] = mapped_column(String(512), default="")
    dismissed: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class AppSetting(Base):
    """Simple key/value settings store for future coverage configuration."""

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, onupdate=datetime.utcnow
    )
