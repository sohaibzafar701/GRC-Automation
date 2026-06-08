import asyncio
import json
from typing import Any

import httpx

from app.config import settings


class TrendMicroApiError(RuntimeError):
    """Raised when Trend Micro rejects or cannot serve an API request."""


class TrendMicroClient:
    def __init__(self) -> None:
        self.base_url = settings.trendmicro_base_url.rstrip("/")
        self.api_key = settings.trendmicro_api_key
        self.auth_mode = settings.trendmicro_auth_mode.lower()
        self.servers_base_url = (
            settings.trendmicro_servers_base_url.rstrip("/") or self.base_url
        )
        self.servers_api_key = settings.trendmicro_servers_api_key or self.api_key
        self.servers_auth_mode = (
            settings.trendmicro_servers_auth_mode.lower() or self.auth_mode
        )

    def _headers(
        self, api_key: str, auth_mode: str, missing_key_name: str
    ) -> dict[str, str]:
        if not api_key:
            raise ValueError(f"{missing_key_name} is missing in environment.")

        if auth_mode == "bearer":
            return {"Authorization": f"Bearer {api_key}"}
        if auth_mode == "apikey":
            return {"api-version": "v1", "Authorization": f"ApiKey {api_key}"}
        if auth_mode in {"api-secret-key", "apisecretkey"}:
            return {"api-version": "v1", "api-secret-key": api_key}

        return {"api-version": "v1", "Authorization": api_key}

    async def _get_with_retry(
        self,
        client: httpx.AsyncClient,
        url: str,
        headers: dict[str, str],
        max_attempts: int = 3,
    ) -> httpx.Response:
        last_error: httpx.RequestError | None = None

        for attempt in range(1, max_attempts + 1):
            try:
                return await client.get(url, headers=headers)
            except httpx.RequestError as exc:
                last_error = exc
                if attempt == max_attempts:
                    raise
                # Retry transient DNS/network issues with small backoff.
                await asyncio.sleep(attempt)

        if last_error is not None:
            raise last_error
        raise RuntimeError("Unexpected HTTP client retry flow.")

    async def _get_paginated(
        self,
        base_url: str,
        path: str,
        headers: dict[str, str],
        on_progress=None,
        start_count: int = 0,
    ) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        next_url = f"{base_url}{path}"

        async with httpx.AsyncClient(timeout=30) as client:
            while next_url:
                response = await self._get_with_retry(client, next_url, headers=headers)
                if response.status_code in {401, 403}:
                    raise TrendMicroApiError(
                        self._auth_error_message(response, next_url)
                    )
                try:
                    response.raise_for_status()
                except httpx.HTTPStatusError as exc:
                    raise TrendMicroApiError(
                        self._status_error_message(response, next_url)
                    ) from exc
                payload = response.json()

                chunk: list[dict[str, Any]] | Any = []
                if isinstance(payload, dict):
                    # Vision One style
                    chunk = payload.get("items", [])
                    # Cloud One Workload Security style
                    if not chunk:
                        chunk = payload.get("computers", [])
                elif isinstance(payload, list):
                    chunk = payload

                if isinstance(chunk, list):
                    items.extend(chunk)

                if on_progress:
                    on_progress(start_count + len(items))

                if isinstance(payload, dict):
                    next_url = payload.get("nextLink")
                    if not next_url:
                        # Some APIs provide absolute/relative next URLs in alternate keys.
                        next_url = payload.get("next")
                else:
                    next_url = None

        return items

    def _auth_error_message(self, response: httpx.Response, url: str) -> str:
        status = f"{response.status_code} {response.reason_phrase}".strip()
        return (
            f"Trend Micro API returned {status} for {self._safe_url(url)}. "
            "Check that TRENDMICRO_API_KEY is a valid, unexpired API token for this tenant; "
            "TRENDMICRO_BASE_URL matches the tenant region; TRENDMICRO_AUTH_MODE is correct "
            "for the token type; and the token has read access to endpoint/server inventory APIs."
        )

    def _status_error_message(self, response: httpx.Response, url: str) -> str:
        status = f"{response.status_code} {response.reason_phrase}".strip()
        detail = self._response_detail(response)
        message = f"Trend Micro API returned {status} for {self._safe_url(url)}."
        if detail:
            message = f"{message} Detail: {detail}"
        return message

    @staticmethod
    def _safe_url(url: str) -> str:
        parsed = httpx.URL(url)
        return str(parsed.copy_with(query=None, fragment=None))

    @staticmethod
    def _response_detail(response: httpx.Response) -> str:
        try:
            payload = response.json()
        except ValueError:
            payload = response.text.strip()

        if isinstance(payload, dict):
            for key in ("message", "error_description", "detail", "error"):
                value = payload.get(key)
                if value:
                    return str(value)[:300]
            return ""
        if isinstance(payload, str):
            return payload[:300]
        return ""

    async def test_endpoints(self) -> str:
        """Single lightweight request to verify the token and endpoint API."""
        headers = self._headers(
            self.api_key, self.auth_mode, missing_key_name="TRENDMICRO_API_KEY"
        )
        url = f"{self.base_url}{settings.trendmicro_endpoints_path}"
        async with httpx.AsyncClient(timeout=30) as client:
            response = await self._get_with_retry(client, url, headers=headers)
            if response.status_code in {401, 403}:
                raise TrendMicroApiError(self._auth_error_message(response, url))
            try:
                response.raise_for_status()
            except httpx.HTTPStatusError as exc:
                raise TrendMicroApiError(self._status_error_message(response, url)) from exc
        return "Token accepted; endpoint API reachable."

    async def fetch_endpoints(self, on_progress=None) -> list[dict[str, Any]]:
        headers = self._headers(
            self.api_key, self.auth_mode, missing_key_name="TRENDMICRO_API_KEY"
        )
        return await self._get_paginated(
            self.base_url, settings.trendmicro_endpoints_path, headers, on_progress=on_progress
        )

    async def fetch_servers(self, on_progress=None, start_count: int = 0) -> list[dict[str, Any]]:
        headers = self._headers(
            self.servers_api_key,
            self.servers_auth_mode,
            missing_key_name="TRENDMICRO_SERVERS_API_KEY (or TRENDMICRO_API_KEY as fallback)",
        )
        candidates = [
            settings.trendmicro_servers_path,
            "/v3.0/serverSecurity/servers",
            "/v3.0/serverWorkloadSecurity/servers",
            "/v3.0/workloadSecurity/servers",
            "/v3.0/workloadProtection/servers",
        ]
        seen: set[str] = set()
        last_error: httpx.HTTPStatusError | None = None

        for path in candidates:
            normalized = (path or "").strip()
            if not normalized:
                continue
            if normalized in seen:
                continue
            seen.add(normalized)

            # Cloud One Workload Security /computers: expand the IPS module + status
            # so we get intrusionPrevention.state/ruleIDs and computerStatus.agentStatus
            # (needed for virtual-patching). Harmless query params on other products.
            request_path = normalized
            if "computers" in normalized.lower() and "expand=" not in normalized.lower():
                sep = "&" if "?" in normalized else "?"
                request_path = f"{normalized}{sep}expand=intrusionPrevention&expand=computerStatus"

            try:
                return await self._get_paginated(
                    self.servers_base_url,
                    request_path,
                    headers,
                    on_progress=on_progress,
                    start_count=start_count,
                )
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code == 404:
                    last_error = exc
                    continue
                raise

        if last_error is not None:
            raise last_error

        return []

    # Fields we keep from each IPS rule (the catalog is ~9k rules; trim for snapshot).
    _IPS_RULE_KEEP = (
        "ID", "name", "CVE", "severity", "CVSSScore", "detectOnly", "lastUpdated", "identifier",
    )

    async def fetch_ips_rules(self, on_progress=None) -> list[dict[str, Any]]:
        """Fetch the full Workload Security intrusion-prevention rule catalog.

        Uses POST /intrusionpreventionrules/search with an idValue cursor because the
        plain GET caps at 5000 rules while assigned rule IDs reach >12000. Returns
        trimmed rule dicts (ID, CVE[], severity, CVSSScore, detectOnly, lastUpdated).
        Only meaningful for Cloud One Workload Security tenants.
        """
        headers = self._headers(
            self.servers_api_key,
            self.servers_auth_mode,
            missing_key_name="TRENDMICRO_SERVERS_API_KEY (or TRENDMICRO_API_KEY as fallback)",
        )
        url = f"{self.servers_base_url}/intrusionpreventionrules/search"
        rules: list[dict[str, Any]] = []
        last_id = 0
        async with httpx.AsyncClient(timeout=60) as client:
            while True:
                body = {
                    "maxItems": 5000,
                    "searchCriteria": [{"idValue": last_id, "idTest": "greater-than"}],
                    "sortByObjectID": True,
                }
                resp = await client.post(
                    url,
                    headers={**headers, "Content-Type": "application/json"},
                    content=json.dumps(body),
                )
                if resp.status_code in {401, 403}:
                    raise TrendMicroApiError(self._auth_error_message(resp, url))
                if resp.status_code == 404:
                    return []  # not a Workload Security tenant
                try:
                    resp.raise_for_status()
                except httpx.HTTPStatusError as exc:
                    raise TrendMicroApiError(self._status_error_message(resp, url)) from exc
                chunk = resp.json().get("intrusionPreventionRules", []) if isinstance(resp.json(), dict) else []
                if not chunk:
                    break
                for rule in chunk:
                    if isinstance(rule, dict):
                        rules.append({k: rule.get(k) for k in self._IPS_RULE_KEEP if k in rule})
                last_id = chunk[-1].get("ID", last_id)
                if on_progress:
                    on_progress(len(rules))
                if len(chunk) < 5000:
                    break
        return rules
