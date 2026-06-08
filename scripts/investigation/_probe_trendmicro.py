"""One-off Trend Micro API probe.

Pulls a tiny sample from each relevant endpoint and prints the STRUCTURE
(keys only, plus a redacted sample row) so we can lock field names for the
lifecycle / virtual-patching plan. Does NOT fetch full inventory.
"""

from __future__ import annotations

import json
import sys

import httpx

sys.path.insert(0, ".")

from app.config import settings  # noqa: E402


def _redact(obj, depth=0):
    """Return structure with scalar values replaced by their type name."""
    if isinstance(obj, dict):
        return {k: _redact(v, depth + 1) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact(obj[0], depth + 1)] if obj else []
    return type(obj).__name__


def _headers(api_key, auth_mode):
    auth_mode = (auth_mode or "").lower()
    if auth_mode == "bearer":
        return {"Authorization": f"Bearer {api_key}"}
    if auth_mode == "apikey":
        return {"api-version": "v1", "Authorization": f"ApiKey {api_key}"}
    if auth_mode in {"api-secret-key", "apisecretkey"}:
        return {"api-version": "v1", "api-secret-key": api_key}
    return {"api-version": "v1", "Authorization": api_key}


def probe(label, method, url, headers, body=None):
    print("\n" + "=" * 70)
    print(f"{label}\n{method} {url}")
    print("=" * 70)
    try:
        with httpx.Client(timeout=40, verify=True) as c:
            if method == "GET":
                r = c.get(url, headers=headers)
            else:
                r = c.post(url, headers={**headers, "Content-Type": "application/json"},
                           content=json.dumps(body or {}))
        print(f"HTTP {r.status_code} {r.reason_phrase}")
        if r.status_code >= 400:
            print("BODY:", r.text[:600])
            return None
        payload = r.json()
        if isinstance(payload, dict):
            print("TOP-LEVEL KEYS:", list(payload.keys()))
            for list_key in ("items", "computers", "intrusionPreventionRules", "resources"):
                if isinstance(payload.get(list_key), list) and payload[list_key]:
                    print(f"\n'{list_key}' count this page:", len(payload[list_key]))
                    print(f"FIRST ROW STRUCTURE ({list_key}):")
                    print(json.dumps(_redact(payload[list_key][0]), indent=2)[:4000])
                    return payload
            print("FULL STRUCTURE:")
            print(json.dumps(_redact(payload), indent=2)[:3000])
        elif isinstance(payload, list) and payload:
            print("LIST len this page:", len(payload))
            print(json.dumps(_redact(payload[0]), indent=2)[:4000])
        return payload
    except Exception as exc:  # noqa: BLE001
        print("ERROR:", type(exc).__name__, str(exc)[:400])
        return None


def main():
    xdr_base = settings.trendmicro_base_url.rstrip("/")
    xdr_headers = _headers(settings.trendmicro_api_key, settings.trendmicro_auth_mode)

    ws_base = (settings.trendmicro_servers_base_url or settings.trendmicro_base_url).rstrip("/")
    ws_key = settings.trendmicro_servers_api_key or settings.trendmicro_api_key
    ws_headers = _headers(ws_key, settings.trendmicro_servers_auth_mode or settings.trendmicro_auth_mode)

    # 1. XDR endpoints (identity + protection telemetry)
    probe(
        "XDR ENDPOINTS",
        "GET",
        f"{xdr_base}{settings.trendmicro_endpoints_path}?top=1",
        xdr_headers,
    )

    # 2. Workload Security computers WITHOUT expand
    probe(
        "WORKLOAD SECURITY /computers (no expand)",
        "GET",
        f"{ws_base}{settings.trendmicro_servers_path}",
        ws_headers,
    )

    # 3. Workload Security computers WITH IPS + status expand (the key call)
    probe(
        "WORKLOAD SECURITY /computers (expand=intrusionPrevention,computerStatus)",
        "GET",
        f"{ws_base}{settings.trendmicro_servers_path}?expand=intrusionPrevention&expand=computerStatus",
        ws_headers,
    )

    # 4. Workload Security IPS rule catalog (rule -> CVE mapping)
    probe(
        "WORKLOAD SECURITY /intrusionpreventionrules (catalog)",
        "GET",
        f"{ws_base}/intrusionpreventionrules",
        ws_headers,
    )

    # 5. Workload Security search to limit page size (POST search w/ maxItems)
    probe(
        "WORKLOAD SECURITY /computers/search (maxItems=1, expand IPS)",
        "POST",
        f"{ws_base}{settings.trendmicro_servers_path}/search?expand=intrusionPrevention&expand=computerStatus",
        ws_headers,
        body={"maxItems": 1, "searchCriteria": []},
    )


if __name__ == "__main__":
    main()
