from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config import settings


class Base(DeclarativeBase):
    pass


_is_sqlite = settings.database_url.startswith("sqlite")
connect_args = {}
if _is_sqlite:
    connect_args = {"check_same_thread": False}

engine = create_engine(settings.database_url, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


if _is_sqlite:

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection, _connection_record):
        """Make concurrent collector writes survive.

        WAL lets one writer and many readers work without blocking, and a
        busy_timeout makes a second writer wait for the lock instead of raising
        'database is locked' immediately. Without these, parallel Trend Micro /
        Rapid7 writes into the same SQLite file fail the run.
        """

        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.execute("PRAGMA synchronous=NORMAL")
        finally:
            cursor.close()


def ensure_coverage_run_columns() -> None:
    """Add coverage-run columns introduced after the first coverage foundation."""

    insp = inspect(engine)
    if not insp.has_table("coverage_runs"):
        return
    existing = {c["name"] for c in insp.get_columns("coverage_runs")}
    if "selected_tools" in existing:
        return
    with engine.begin() as conn:
        conn.execute(
            text(
                "ALTER TABLE coverage_runs "
                "ADD COLUMN selected_tools TEXT DEFAULT '[\"lansweeper\"]'"
            )
        )


def ensure_collector_run_status_columns() -> None:
    """Add the live progress phase column for per-tool sync progress."""

    insp = inspect(engine)
    if not insp.has_table("collector_run_statuses"):
        return
    existing = {c["name"] for c in insp.get_columns("collector_run_statuses")}
    if "phase" in existing:
        return
    with engine.begin() as conn:
        conn.execute(
            text("ALTER TABLE collector_run_statuses ADD COLUMN phase VARCHAR(32) DEFAULT ''")
        )


def ensure_clean_coverage_result_columns() -> None:
    """Rebuild old coverage_results table if removed legacy columns still exist."""

    insp = inspect(engine)
    if not insp.has_table("coverage_results"):
        return
    existing = {c["name"] for c in insp.get_columns("coverage_results")}
    legacy_columns = {"covered_by_qradar", "covered_by_pam"}
    if not legacy_columns.intersection(existing):
        return

    with engine.begin() as conn:
        conn.execute(text("DROP TABLE IF EXISTS coverage_tool_matches"))
        conn.execute(text("DROP TABLE IF EXISTS coverage_results_new"))
        conn.execute(
            text(
                """
                CREATE TABLE coverage_results_new (
                    id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
                    coverage_run_id INTEGER NOT NULL,
                    lansweeper_asset_id VARCHAR(255) NOT NULL,
                    hostname VARCHAR(255) NOT NULL DEFAULT '',
                    ip_address VARCHAR(64) NOT NULL DEFAULT '',
                    asset_type VARCHAR(64) NOT NULL DEFAULT 'unknown',
                    covered_by_trendmicro BOOLEAN NOT NULL DEFAULT 0,
                    covered_by_rapid7 BOOLEAN NOT NULL DEFAULT 0,
                    coverage_score FLOAT NOT NULL DEFAULT 0.0,
                    missing_tools TEXT NOT NULL DEFAULT '[]',
                    match_summary TEXT NOT NULL DEFAULT '{}',
                    created_at DATETIME NOT NULL,
                    FOREIGN KEY(coverage_run_id) REFERENCES coverage_runs (id)
                )
                """
            )
        )
        conn.execute(
            text(
                """
                INSERT INTO coverage_results_new (
                    id, coverage_run_id, lansweeper_asset_id, hostname, ip_address,
                    asset_type, covered_by_trendmicro, covered_by_rapid7,
                    coverage_score, missing_tools, match_summary, created_at
                )
                SELECT
                    id, coverage_run_id, lansweeper_asset_id, hostname, ip_address,
                    asset_type, covered_by_trendmicro, covered_by_rapid7,
                    coverage_score, missing_tools, match_summary, created_at
                FROM coverage_results
                """
            )
        )
        conn.execute(text("DROP TABLE coverage_results"))
        conn.execute(text("ALTER TABLE coverage_results_new RENAME TO coverage_results"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_coverage_results_coverage_run_id ON coverage_results (coverage_run_id)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_coverage_results_lansweeper_asset_id ON coverage_results (lansweeper_asset_id)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_coverage_results_hostname ON coverage_results (hostname)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_coverage_results_ip_address ON coverage_results (ip_address)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_coverage_results_asset_type ON coverage_results (asset_type)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_coverage_results_covered_by_trendmicro ON coverage_results (covered_by_trendmicro)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_coverage_results_covered_by_rapid7 ON coverage_results (covered_by_rapid7)"))
