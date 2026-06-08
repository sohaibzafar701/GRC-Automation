"""Probe the Rapid7 InsightVM/Nexpose SQL-Query Export reporting API.

Confirms we can create a SQL-query report (asset -> CVE), generate it, poll to
completion, and download the CSV — and what columns/rows come back. Uses a small
LIMIT so the test report generates fast. Cleans up the report config afterward.
"""
from __future__ import annotations
import io, os, sys, time, csv
import requests
from requests.auth import HTTPBasicAuth
sys.path.insert(0, ".")
for v in ("HTTP_PROXY", "HTTPS_PROXY"):
    os.environ.pop(v, None)
from app.config import settings  # noqa: E402
import urllib3  # noqa: E402
urllib3.disable_warnings()

SQL = """
SELECT da.ip_address, da.host_name, da.mac_address,
       dv.nexpose_id, dv.title, dv.severity, dv.cvss_score,
       dvr.reference AS cve
FROM fact_asset_vulnerability_finding favf
JOIN dim_asset da USING (asset_id)
JOIN dim_vulnerability dv USING (vulnerability_id)
JOIN dim_vulnerability_reference dvr
     ON dvr.vulnerability_id = dv.vulnerability_id AND dvr.source = 'CVE'
LIMIT 100
"""


def main():
    base = settings.rapid7_base_url.rstrip("/")
    s = requests.Session(); s.trust_env = False
    s.auth = HTTPBasicAuth(settings.rapid7_username, settings.rapid7_password)
    s.headers.update({"Accept": "application/json"})
    report_id = None
    try:
        # 1) create SQL-query report
        body = {
            "name": f"_probe_asset_cve_{int(time.time())}",
            "format": "sql-query",
            "query": SQL,
            "version": "2.3.0",
        }
        r = s.post(f"{base}/api/3/reports", json=body, verify=False, timeout=60)
        print("create report ->", r.status_code, r.text[:200] if r.status_code >= 400 else "")
        if r.status_code >= 400:
            return
        report_id = r.json().get("id")
        print("report id:", report_id)

        # 2) generate
        g = s.post(f"{base}/api/3/reports/{report_id}/generate", verify=False, timeout=60)
        print("generate ->", g.status_code, g.text[:200] if g.status_code >= 400 else "")
        instance = g.json().get("id")
        print("instance id:", instance)

        # 3) poll history
        status = None
        for i in range(120):
            h = s.get(f"{base}/api/3/reports/{report_id}/history/{instance}", verify=False, timeout=60)
            status = h.json().get("status")
            if status in ("complete", "failed", "aborted"):
                break
            if i % 5 == 0:
                print(f"  poll {i}: {status}")
            time.sleep(4)
        print("final status:", status)
        if status != "complete":
            return

        # 4) download output
        o = s.get(f"{base}/api/3/reports/{report_id}/history/{instance}/output", verify=False, timeout=120)
        print("download ->", o.status_code, "| bytes:", len(o.content))
        text = o.content.decode("utf-8-sig", errors="replace")
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
        print("columns:", reader.fieldnames)
        print("rows:", len(rows))
        for row in rows[:5]:
            print("  ", {k: row[k] for k in (reader.fieldnames or [])[:8]})
    finally:
        if report_id:
            d = s.delete(f"{base}/api/3/reports/{report_id}", verify=False, timeout=60)
            print("cleanup delete ->", d.status_code)


if __name__ == "__main__":
    main()
