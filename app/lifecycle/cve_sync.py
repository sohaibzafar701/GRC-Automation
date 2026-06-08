"""Rapid7 SQL-query report → per-(asset, CVE) sync.

The asset-list API only exposes vulnerability COUNTS, and per-asset CVE paging is
infeasible (~2000 vulns/asset). Instead we run one bulk InsightVM/Nexpose
"SQL Query Export" report that returns (asset, CVE) rows for the whole console,
then store them in AssetCve for the CVE-level virtual-patch join.

The report is slow to generate on a large console, so this runs as an async
background job (manual or scheduled), independent of the inline coverage cycle.
The report config is created once and reused (its id is kept in AppSetting).
"""

from __future__ import annotations

import csv
import io
import time
from dataclasses import dataclass
from datetime import datetime

import requests
from requests.auth import HTTPBasicAuth

from app.config import settings
from app.coverage.normalization import hostname_short_key, normalize_ip
from app.db import SessionLocal
from app.models import AppSetting, AssetCve

REPORT_ID_KEY = "rapid7_cve_report_id"
LAST_SYNC_KEY = "rapid7_cve_last_sync"
STATUS_KEY = "rapid7_cve_sync_status"

_CVE_SQL = """
SELECT da.ip_address, da.host_name,
       dv.severity, dv.cvss_score,
       dvr.reference AS cve
FROM fact_asset_vulnerability_finding favf
JOIN dim_asset da USING (asset_id)
JOIN dim_vulnerability dv USING (vulnerability_id)
JOIN dim_vulnerability_reference dvr
     ON dvr.vulnerability_id = dv.vulnerability_id AND dvr.source = 'CVE'
"""

_SEVERITY_MAP = {"critical": "critical", "severe": "high", "moderate": "medium"}


@dataclass(slots=True)
class CveSyncResult:
    status: str = "pending"
    rows: int = 0
    distinct_cves: int = 0
    elapsed_sec: float = 0.0
    error: str = ""


def _http() -> requests.Session:
    s = requests.Session()
    s.trust_env = settings.rapid7_trust_env_proxy  # internal host -> bypass corp proxy
    s.auth = HTTPBasicAuth(settings.rapid7_username, settings.rapid7_password)
    s.headers.update({"Accept": "application/json"})
    return s


def _get_setting(session, key: str) -> str:
    row = session.get(AppSetting, key)
    return row.value if row else ""


def _set_setting(session, key: str, value: str) -> None:
    row = session.get(AppSetting, key)
    if row is None:
        row = AppSetting(key=key)
        session.add(row)
    row.value = value
    session.commit()


def _ensure_report(http: requests.Session, base: str) -> int:
    """Return a reusable SQL-query report id, creating it once if needed."""
    with SessionLocal() as session:
        existing = _get_setting(session, REPORT_ID_KEY)
    if existing:
        # verify it still exists
        r = http.get(f"{base}/api/3/reports/{existing}", verify=settings.rapid7_verify_tls, timeout=60)
        if r.status_code == 200:
            return int(existing)
    body = {
        "name": "Lifecycle Asset-CVE Export",
        "format": "sql-query",
        "query": _CVE_SQL,
        "version": "2.3.0",
    }
    r = http.post(f"{base}/api/3/reports", json=body, verify=settings.rapid7_verify_tls, timeout=60)
    r.raise_for_status()
    rid = int(r.json()["id"])
    with SessionLocal() as session:
        _set_setting(session, REPORT_ID_KEY, str(rid))
    return rid


def run_cve_sync(*, poll_seconds: int = 5, max_wait_sec: int = 2400) -> CveSyncResult:
    """Generate the report, wait, download, and replace the AssetCve snapshot."""
    started = time.time()
    result = CveSyncResult(status="running")
    _record_status("running", started)
    base = settings.rapid7_base_url.rstrip("/")
    http = _http()
    try:
        rid = _ensure_report(http, base)
        g = http.post(f"{base}/api/3/reports/{rid}/generate", verify=settings.rapid7_verify_tls, timeout=60)
        g.raise_for_status()
        instance = g.json()["id"]

        status = None
        deadline = started + max_wait_sec
        while time.time() < deadline:
            h = http.get(
                f"{base}/api/3/reports/{rid}/history/{instance}",
                verify=settings.rapid7_verify_tls, timeout=60,
            )
            status = h.json().get("status")
            if status in ("complete", "failed", "aborted"):
                break
            time.sleep(poll_seconds)

        if status != "complete":
            result.status = "failed"
            result.error = f"report status: {status}"
            _record_status(result.status, started, error=result.error)
            return result

        o = http.get(
            f"{base}/api/3/reports/{rid}/history/{instance}/output",
            verify=settings.rapid7_verify_tls, timeout=600,
        )
        o.raise_for_status()
        rows, distinct = _store_csv(o.content)
        result.status = "complete"
        result.rows = rows
        result.distinct_cves = distinct
        result.elapsed_sec = round(time.time() - started, 1)
        _record_status("complete", started, rows=rows, distinct=distinct)
        return result
    except Exception as exc:  # noqa: BLE001
        result.status = "failed"
        result.error = str(exc)[:300]
        _record_status("failed", started, error=result.error)
        return result


def _store_csv(content: bytes) -> tuple[int, int]:
    text = content.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    sync_at = datetime.utcnow()
    rows: list[AssetCve] = []
    cves: set[str] = set()
    for raw in reader:
        cve = (raw.get("cve") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        host = (raw.get("host_name") or "").strip()
        ip = (raw.get("ip_address") or "").strip()
        sev = _SEVERITY_MAP.get((raw.get("severity") or "").strip().lower(), "")
        try:
            cvss = float(raw.get("cvss_score") or 0)
        except (TypeError, ValueError):
            cvss = 0.0
        cves.add(cve)
        rows.append(
            AssetCve(
                sync_at=sync_at, ip_address=ip, hostname=host,
                host_key=hostname_short_key(host), ip_key=normalize_ip(ip),
                cve_id=cve, severity=sev, cvss=cvss,
            )
        )
    with SessionLocal() as session:
        session.query(AssetCve).delete(synchronize_session=False)
        if rows:
            session.bulk_save_objects(rows)
        session.commit()
        _set_setting(session, LAST_SYNC_KEY, sync_at.isoformat())
    return len(rows), len(cves)


def _record_status(status: str, started: float, *, rows: int = 0, distinct: int = 0, error: str = "") -> None:
    import json as _json

    with SessionLocal() as session:
        _set_setting(session, STATUS_KEY, _json.dumps({
            "status": status, "rows": rows, "distinct_cves": distinct,
            "error": error, "elapsed_sec": round(time.time() - started, 1),
            "at": datetime.utcnow().isoformat(),
        }))


def cve_sync_status() -> dict:
    import json as _json

    with SessionLocal() as session:
        raw = _get_setting(session, STATUS_KEY)
        last = _get_setting(session, LAST_SYNC_KEY)
    out = {"status": "never", "last_sync": last or "", "rows": 0, "distinct_cves": 0}
    if raw:
        try:
            out.update(_json.loads(raw))
        except ValueError:
            pass
    return out
