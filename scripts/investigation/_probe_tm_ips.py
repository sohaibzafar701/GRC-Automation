"""Confirm IPS rule-catalog pagination + assigned-rule ID range, so the collector
can fetch the FULL catalog (GET caps at 5000) and cover high rule IDs."""
from __future__ import annotations
import json, sys
import httpx
sys.path.insert(0, ".")
from app.config import settings  # noqa: E402


def headers(key, mode):
    mode = (mode or "").lower()
    if mode in {"api-secret-key", "apisecretkey"}:
        return {"api-version": "v1", "api-secret-key": key}
    return {"api-version": "v1", "Authorization": f"ApiKey {key}"}


def main():
    ws = (settings.trendmicro_servers_base_url or settings.trendmicro_base_url).rstrip("/")
    key = settings.trendmicro_servers_api_key or settings.trendmicro_api_key
    h = headers(key, settings.trendmicro_servers_auth_mode or settings.trendmicro_auth_mode)
    c = httpx.Client(timeout=60, verify=True)

    # 1) max assigned rule ID across computers (do we need IDs > 5000?)
    r = c.get(f"{ws}/computers?expand=intrusionPrevention", headers=h)
    comps = r.json().get("computers", [])
    all_assigned = set()
    for comp in comps:
        ip = comp.get("intrusionPrevention") or {}
        all_assigned.update(ip.get("ruleIDs") or [])
    print("computers:", len(comps), "| distinct assigned rule IDs:", len(all_assigned),
          "| max assigned ID:", max(all_assigned) if all_assigned else None)

    # 2) GET catalog default cap
    rg = c.get(f"{ws}/intrusionpreventionrules", headers=h)
    g = rg.json().get("intrusionPreventionRules", [])
    print("GET /intrusionpreventionrules returned:", len(g), "| max ID:", max(x.get("ID", 0) for x in g) if g else None)

    # 3) cursor paging via POST /search with idValue > last
    print("\n--- POST /intrusionpreventionrules/search (idValue cursor) ---")
    last_id = 0
    total = 0
    pages = 0
    max_id = 0
    while True:
        body = {
            "maxItems": 5000,
            "searchCriteria": [{"idValue": last_id, "idTest": "greater-than"}],
            "sortByObjectID": True,
        }
        rs = c.post(
            f"{ws}/intrusionpreventionrules/search",
            headers={**h, "Content-Type": "application/json"},
            content=json.dumps(body),
        )
        if rs.status_code != 200:
            print("search HTTP", rs.status_code, rs.text[:160])
            break
        chunk = rs.json().get("intrusionPreventionRules", [])
        if not chunk:
            break
        pages += 1
        total += len(chunk)
        last_id = chunk[-1].get("ID", last_id)
        max_id = max(max_id, last_id)
        if len(chunk) < 5000:
            break
        if pages > 10:
            break
    print(f"cursor-paged total rules: {total} across {pages} page(s), max ID {max_id}")
    # how many assigned rules would be missed by a 5000-cap GET?
    missed = {i for i in all_assigned if i > 5000}
    print("assigned rule IDs > 5000 (missed by GET cap):", len(missed))
    c.close()


if __name__ == "__main__":
    main()
