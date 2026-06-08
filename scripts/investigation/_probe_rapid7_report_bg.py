"""Background: generate the asset->CVE SQL report, wait (long), save CSV + schema."""
from __future__ import annotations
import io, os, sys, time, csv, json
import requests
from requests.auth import HTTPBasicAuth
sys.path.insert(0, ".")
for v in ("HTTP_PROXY", "HTTPS_PROXY"):
    os.environ.pop(v, None)
from app.config import settings  # noqa: E402
import urllib3  # noqa: E402
urllib3.disable_warnings()

SQL = """
SELECT da.ip_address, da.host_name,
       dv.nexpose_id, dv.severity, dv.cvss_score,
       dvr.reference AS cve
FROM fact_asset_vulnerability_finding favf
JOIN dim_asset da USING (asset_id)
JOIN dim_vulnerability dv USING (vulnerability_id)
JOIN dim_vulnerability_reference dvr
     ON dvr.vulnerability_id = dv.vulnerability_id AND dvr.source = 'CVE'
"""
OUT = "data/snapshots/_rapid7_cve_probe.csv"
META = "data/snapshots/_rapid7_cve_probe.meta.json"


def main():
    base = settings.rapid7_base_url.rstrip("/")
    s = requests.Session(); s.trust_env = False
    s.auth = HTTPBasicAuth(settings.rapid7_username, settings.rapid7_password)
    s.headers.update({"Accept": "application/json"})
    meta = {"started": time.time()}
    body = {"name": f"_probe_full_cve_{int(time.time())}", "format": "sql-query",
            "query": SQL, "version": "2.3.0"}
    r = s.post(f"{base}/api/3/reports", json=body, verify=False, timeout=60)
    rid = r.json().get("id"); meta["report_id"] = rid
    g = s.post(f"{base}/api/3/reports/{rid}/generate", verify=False, timeout=60)
    inst = g.json().get("id"); meta["instance"] = inst
    status = None
    for i in range(360):  # up to ~30 min
        h = s.get(f"{base}/api/3/reports/{rid}/history/{inst}", verify=False, timeout=60)
        status = h.json().get("status")
        if status in ("complete", "failed", "aborted"):
            break
        time.sleep(5)
    meta["status"] = status
    meta["elapsed_sec"] = round(time.time() - meta["started"], 1)
    if status == "complete":
        o = s.get(f"{base}/api/3/reports/{rid}/history/{inst}/output", verify=False, timeout=300)
        text = o.content.decode("utf-8-sig", errors="replace")
        with open(OUT, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
        meta["columns"] = reader.fieldnames
        meta["row_count"] = len(rows)
        meta["distinct_cves"] = len({r.get("cve") for r in rows if r.get("cve")})
        meta["sample"] = rows[:3]
    # keep report config for reuse; record it
    with open(META, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2, default=str)
    print(json.dumps({k: v for k, v in meta.items() if k != "sample"}, default=str))


if __name__ == "__main__":
    main()
