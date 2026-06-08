"""Probe Rapid7 asset detail: software, vulnerabilities summary, osFingerprint,
history (scan date), and the per-asset vulnerability -> CVE path."""
from __future__ import annotations
import json, os, sys
import requests
from requests.auth import HTTPBasicAuth
sys.path.insert(0, ".")
for v in ("HTTP_PROXY", "HTTPS_PROXY"):
    os.environ.pop(v, None)
from app.config import settings  # noqa: E402
import urllib3  # noqa: E402
urllib3.disable_warnings()


def redact(o, d=0):
    if isinstance(o, dict):
        return {k: redact(v, d + 1) for k, v in list(o.items())[:25]}
    if isinstance(o, list):
        return [redact(o[0], d + 1)] if o else []
    return type(o).__name__


def main():
    base = settings.rapid7_base_url.rstrip("/")
    s = requests.Session(); s.trust_env = False
    s.auth = HTTPBasicAuth(settings.rapid7_username, settings.rapid7_password)
    s.headers.update({"Accept": "application/json"})

    # find an asset that has vulnerabilities + software (size=1; Nexpose is slow on big pages)
    target = None
    first = None
    for page in range(0, 20):
        r = s.get(f"{base}/api/3/assets?size=1&page={page}", verify=False, timeout=90)
        res = r.json().get("resources", [])
        if not res:
            continue
        a = res[0]
        first = first or a
        v = a.get("vulnerabilities") or {}
        if isinstance(v, dict) and (v.get("total") or 0) > 0 and a.get("software"):
            target = a
            break
    target = target or first
    aid = target["id"]
    print("=== ASSET", aid, target.get("hostName"), "| os:", target.get("os"))
    print("vulnerabilities summary:", json.dumps(target.get("vulnerabilities")))
    print("osFingerprint:", json.dumps(redact(target.get("osFingerprint"))))
    print("history sample:", json.dumps(redact(target.get("history"))))
    sw = target.get("software") or []
    print(f"\nsoftware count: {len(sw)} | first 3 structures:")
    for item in sw[:3]:
        print("  ", json.dumps(item)[:200])

    # per-asset vulnerabilities (vuln IDs)
    print("\n=== /api/3/assets/{id}/vulnerabilities ===")
    rv = s.get(f"{base}/api/3/assets/{aid}/vulnerabilities?size=3&page=0", verify=False, timeout=30)
    print("HTTP", rv.status_code, "| page:", rv.json().get("page") if rv.status_code == 200 else rv.text[:120])
    vres = rv.json().get("resources", []) if rv.status_code == 200 else []
    if vres:
        print("vuln-instance structure:", json.dumps(redact(vres[0])))
        vid = vres[0].get("id")
        # vuln detail -> CVE mapping
        print("\n=== /api/3/vulnerabilities/{id} (CVE mapping) ===")
        rd = s.get(f"{base}/api/3/vulnerabilities/{vid}", verify=False, timeout=30)
        if rd.status_code == 200:
            d = rd.json()
            print("vuln id:", d.get("id"), "| severity:", d.get("severity"),
                  "| cvss:", (d.get("cvss") or {}).get("v3", {}).get("score") if isinstance(d.get("cvss"), dict) else None)
            print("categories:", d.get("categories"))
            print("cves:", d.get("cves"))
            print("keys:", list(d.keys()))

    # solutions / missing patches for one vuln
    if vres:
        print("\n=== /api/3/assets/{id}/vulnerabilities/{vid}/solution (missing patch) ===")
        rs = s.get(f"{base}/api/3/assets/{aid}/vulnerabilities/{vres[0].get('id')}/solution", verify=False, timeout=30)
        print("HTTP", rs.status_code)
        if rs.status_code == 200:
            sol = rs.json().get("resources", [])
            if sol:
                print("solution structure:", json.dumps(redact(sol[0])))


if __name__ == "__main__":
    main()
