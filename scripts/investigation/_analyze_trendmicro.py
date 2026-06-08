"""Deep analysis of the TM data we actually need for virtual patching.

- Computers: IPS state distribution, agent online/offline, mode, rule coverage
- IPS rule catalog: how many map to CVEs, severity spread, sample CVE values
- XDR endpoints: find the working request format (the ?top=1 probe 400'd)
"""
from __future__ import annotations
import json, sys
from collections import Counter
from datetime import datetime, timezone
import httpx
sys.path.insert(0, ".")
from app.config import settings  # noqa: E402


def headers(key, mode):
    mode = (mode or "").lower()
    if mode == "bearer":
        return {"Authorization": f"Bearer {key}"}
    if mode in {"api-secret-key", "apisecretkey"}:
        return {"api-version": "v1", "api-secret-key": key}
    return {"api-version": "v1", "Authorization": f"ApiKey {key}"}


def epoch_ms(v):
    try:
        return datetime.fromtimestamp(int(v) / 1000, tz=timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        return str(v)


def main():
    ws_base = (settings.trendmicro_servers_base_url or settings.trendmicro_base_url).rstrip("/")
    ws_key = settings.trendmicro_servers_api_key or settings.trendmicro_api_key
    ws_h = headers(ws_key, settings.trendmicro_servers_auth_mode or settings.trendmicro_auth_mode)
    c = httpx.Client(timeout=60, verify=True)

    # ---- COMPUTERS with IPS ----
    print("=" * 70, "\nCOMPUTERS (expand IPS + status)\n", "=" * 70)
    r = c.get(f"{ws_base}/computers?expand=intrusionPrevention&expand=computerStatus", headers=ws_h)
    comps = r.json().get("computers", [])
    print("total computers this call:", len(comps))
    ips_state = Counter(); agent = Counter(); ips_module = Counter()
    rulecount = []; platforms = Counter()
    for comp in comps:
        platforms[comp.get("platform", "?").split()[0] if comp.get("platform") else "?"] += 1
        agent[(comp.get("computerStatus") or {}).get("agentStatus", "?")] += 1
        ip = comp.get("intrusionPrevention") or {}
        ips_state[ip.get("state", "none")] += 1
        ips_module[(ip.get("moduleStatus") or {}).get("agentStatus", "?")] += 1
        rulecount.append(len(ip.get("ruleIDs") or []))
    print("\nagentStatus:", dict(agent))
    print("intrusionPrevention.state:", dict(ips_state))
    print("IPS moduleStatus.agentStatus:", dict(ips_module))
    print("platforms (top):", dict(platforms.most_common(8)))
    nz = [x for x in rulecount if x]
    print(f"\ncomputers with >=1 IPS rule: {len(nz)} / {len(comps)}")
    if nz:
        print(f"assigned-rule count: min={min(nz)} max={max(nz)} avg={sum(nz)//len(nz)}")
    # sample a protected computer
    for comp in comps:
        ip = comp.get("intrusionPrevention") or {}
        if ip.get("ruleIDs"):
            print("\nSAMPLE protected computer:")
            print("  host:", comp.get("hostName"), "| platform:", comp.get("platform"),
                  "| policyID:", comp.get("policyID"))
            print("  IPS state:", ip.get("state"), "| #rules:", len(ip["ruleIDs"]),
                  "| lastComm:", epoch_ms(comp.get("lastAgentCommunication")))
            break

    # ---- IPS RULE CATALOG ----
    print("\n" + "=" * 70, "\nIPS RULE CATALOG\n", "=" * 70)
    r = c.get(f"{ws_base}/intrusionpreventionrules", headers=ws_h)
    rules = r.json().get("intrusionPreventionRules", [])
    print("total rules this call:", len(rules))
    with_cve = [r for r in rules if r.get("CVE")]
    sev = Counter(r.get("severity", "?") for r in rules)
    detect_only = Counter(str(r.get("detectOnly")) for r in rules)
    print(f"rules mapping >=1 CVE: {len(with_cve)} / {len(rules)}")
    print("severity spread:", dict(sev))
    print("detectOnly flag spread:", dict(detect_only))
    cve_examples = []
    for rule in with_cve[:5]:
        cve_examples.append({
            "ID": rule.get("ID"), "name": (rule.get("name") or "")[:50],
            "CVE": rule.get("CVE"), "severity": rule.get("severity"),
            "CVSSScore": rule.get("CVSSScore"), "lastUpdated": epoch_ms(rule.get("lastUpdated")),
            "detectOnly": rule.get("detectOnly"),
        })
    print("\nSAMPLE CVE-mapped rules:")
    print(json.dumps(cve_examples, indent=2))

    # ---- XDR ENDPOINTS: find working format ----
    print("\n" + "=" * 70, "\nXDR ENDPOINTS format probe\n", "=" * 70)
    xdr_base = settings.trendmicro_base_url.rstrip("/")
    xdr_h = headers(settings.trendmicro_api_key, settings.trendmicro_auth_mode)
    for label, url, extra in [
        ("plain path", f"{xdr_base}{settings.trendmicro_endpoints_path}", {}),
        ("with top=50", f"{xdr_base}{settings.trendmicro_endpoints_path}?top=50", {}),
        ("with TMV1-Filter header", f"{xdr_base}{settings.trendmicro_endpoints_path}?top=50",
         {"TMV1-Filter": ""}),
    ]:
        try:
            rr = c.get(url, headers={**xdr_h, **extra})
            print(f"[{label}] HTTP {rr.status_code}", end=" ")
            if rr.status_code == 200:
                p = rr.json()
                items = p.get("items", []) if isinstance(p, dict) else []
                print("| items:", len(items), "| keys:", list(items[0].keys())[:15] if items else "none")
            else:
                print("|", rr.text[:160])
        except Exception as e:  # noqa: BLE001
            print(f"[{label}] ERR", str(e)[:120])
    c.close()


if __name__ == "__main__":
    main()
