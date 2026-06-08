"""Rapid7 / InsightVM coverage collector."""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import requests
from requests.auth import HTTPBasicAuth

from app.collectors.base import CollectorResult
from app.config import settings
from app.settings_store import effective
from app.coverage.normalization import (
    match_keys,
    normalize_asset_type,
    normalize_hostname,
    normalize_ip,
)
from app.models import NormalizedAsset
from app.rapid7_classification import classify_nexpose_hub_bucket
from app.rapid7_normalize import normalize_asset_record

SOURCE_NAME = "rapid7"
SNAPSHOT_ROOT = Path("data") / "snapshots"


@dataclass(slots=True)
class Rapid7RawSnapshot:
    assets: list[dict[str, Any]]
    fetched_at: datetime


class Rapid7Collector:
    source_name = SOURCE_NAME

    def __init__(self) -> None:
        eff = effective()
        # Connection details stay in .env; tuning knobs come from the Settings page.
        self.base_url = settings.rapid7_base_url.rstrip("/")
        self.username = settings.rapid7_username
        self.password = settings.rapid7_password
        self.verify_tls = settings.rapid7_verify_tls
        self.trust_env_proxy = settings.rapid7_trust_env_proxy
        self.timeout = int(eff["rapid7_timeout_seconds"])
        self.page_size = int(eff["rapid7_page_size"])
        self.max_retries = int(eff["rapid7_max_retries"])
        self.max_assets = int(eff["rapid7_max_assets"])
        self.page_concurrency = max(int(eff["rapid7_page_concurrency"]), 1)

    def validate_settings(self) -> None:
        missing = []
        if not self.base_url:
            missing.append("RAPID7_BASE_URL")
        if not self.username:
            missing.append("RAPID7_USERNAME")
        if not self.password:
            missing.append("RAPID7_PASSWORD")
        if missing:
            raise RuntimeError(f"Missing Rapid7 settings: {', '.join(missing)}")

    def test_connection(self) -> tuple[bool, str]:
        self.validate_settings()
        session = self._new_session()
        try:
            payload = self._fetch_page(session, page=0, size=1)
            info = payload.get("page") if isinstance(payload, dict) else {}
            total = info.get("totalResources") if isinstance(info, dict) else None
            detail = f" {total} assets available." if total is not None else ""
            return True, f"Connected to {self.base_url}.{detail}"
        finally:
            session.close()

    def _new_session(self) -> requests.Session:
        session = requests.Session()
        session.auth = HTTPBasicAuth(self.username, self.password)
        session.headers.update({"Accept": "application/json"})
        session.trust_env = self.trust_env_proxy
        return session

    @staticmethod
    def _resources_of(payload: dict[str, Any]) -> list[dict[str, Any]]:
        resources = payload.get("resources") if isinstance(payload, dict) else []
        if not isinstance(resources, list):
            return []
        return [asset for asset in resources if isinstance(asset, dict)]

    def fetch(self, on_progress=None) -> Rapid7RawSnapshot:
        self.validate_settings()

        # Fetch the first page up front: it gives us the resources AND the total
        # page count needed to schedule the rest concurrently.
        first_session = self._new_session()
        first_payload = self._fetch_page(first_session, page=0, size=self.page_size)
        page_info = first_payload.get("page") if isinstance(first_payload, dict) else {}
        total_pages = int(page_info.get("totalPages") or 0) if isinstance(page_info, dict) else 0
        total_pages = total_pages or 1

        pages: dict[int, list[dict[str, Any]]] = {0: self._resources_of(first_payload)}
        fetched_total = len(pages[0])
        if on_progress:
            on_progress(fetched_total)

        remaining = list(range(1, total_pages))
        capped = self.max_assets and fetched_total >= self.max_assets
        if remaining and not capped:
            lock = threading.Lock()
            progress = [fetched_total]
            workers = min(self.page_concurrency, len(remaining))

            def fetch_one(page: int) -> tuple[int, list[dict[str, Any]]]:
                session = self._new_session()
                try:
                    payload = self._fetch_page(session, page=page, size=self.page_size)
                    return page, self._resources_of(payload)
                finally:
                    session.close()

            with ThreadPoolExecutor(max_workers=workers) as executor:
                futures = {executor.submit(fetch_one, page): page for page in remaining}
                for future in as_completed(futures):
                    page, resources = future.result()
                    pages[page] = resources
                    if on_progress:
                        with lock:
                            progress[0] += len(resources)
                            on_progress(progress[0])

        # Reassemble pages in order so the asset list is deterministic.
        assets: list[dict[str, Any]] = []
        for page in sorted(pages):
            assets.extend(pages[page])
        if self.max_assets:
            assets = assets[: self.max_assets]
        return Rapid7RawSnapshot(assets=assets, fetched_at=datetime.utcnow())

    def _fetch_page(self, session: requests.Session, *, page: int, size: int) -> dict[str, Any]:
        url = f"{self.base_url}/api/3/assets?size={size}&page={page}&sort=id,asc"
        resp = self._get_with_retry(session, url)
        resp.raise_for_status()
        payload = resp.json()
        if not isinstance(payload, dict):
            raise RuntimeError("Rapid7 API returned an unexpected non-object response.")
        return payload

    def _get_with_retry(self, session: requests.Session, url: str) -> requests.Response:
        last_error: Exception | None = None
        for attempt in range(1, self.max_retries + 1):
            try:
                return session.get(url, verify=self.verify_tls, timeout=self.timeout)
            except requests.Timeout as exc:
                last_error = exc
                if attempt < self.max_retries:
                    time.sleep(min(attempt * 2, 10))
                    continue
        raise RuntimeError(
            f"Rapid7 API timed out after {self.timeout}s while fetching assets from {self.base_url}. "
            f"Tried {self.max_retries} time(s). If Nexpose is slow, increase RAPID7_TIMEOUT_SECONDS "
            "or reduce RAPID7_PAGE_SIZE."
        ) from last_error

    def save_snapshot(self, raw: Rapid7RawSnapshot, coverage_run_id: int) -> str:
        run_dir = SNAPSHOT_ROOT / str(coverage_run_id) / SOURCE_NAME
        run_dir.mkdir(parents=True, exist_ok=True)
        path = run_dir / "assets.json"
        path.write_text(json.dumps({"resources": raw.assets}, ensure_ascii=False), encoding="utf-8")
        return str(path)

    def normalize(
        self,
        raw: Rapid7RawSnapshot,
        coverage_run_id: int,
        raw_ref: str,
    ) -> list[NormalizedAsset]:
        assets: list[NormalizedAsset] = []
        for item in raw.assets:
            try:
                data = normalize_asset_record(item)
            except ValueError:
                continue
            hostname = normalize_hostname(data["hostname"])
            ip_address = normalize_ip(data["primary_ip"])
            os_name = data["os"]
            bucket = classify_nexpose_hub_bucket(hostname, os_name)
            asset_type = normalize_asset_type(bucket)
            keys = match_keys(hostname=hostname, ip_address=ip_address)
            assets.append(
                NormalizedAsset(
                    coverage_run_id=coverage_run_id,
                    source_name=SOURCE_NAME,
                    source_asset_id=str(data["asset_id"]),
                    hostname=hostname,
                    fqdn="",
                    ip_address=ip_address,
                    mac_address="",
                    serial_number="",
                    asset_type=asset_type,
                    os_name=os_name,
                    domain="",
                    last_seen=None,
                    raw_ref=raw_ref,
                    **keys,
                )
            )
        return assets

    def collect(self, coverage_run_id: int, on_phase=None) -> tuple[CollectorResult, list[NormalizedAsset]]:
        def phase(name: str, count: int | None = None) -> None:
            if on_phase:
                on_phase(name, count)

        phase("fetching")
        raw = self.fetch(on_progress=lambda count: phase("fetching", count))
        phase("saving")
        raw_ref = self.save_snapshot(raw, coverage_run_id)
        phase("normalizing")
        assets = self.normalize(raw, coverage_run_id=coverage_run_id, raw_ref=raw_ref)
        return (
            CollectorResult(
                source_name=SOURCE_NAME,
                status="success",
                raw_file_path=raw_ref,
                raw_count=len(raw.assets),
                normalized_count=len(assets),
            ),
            assets,
        )
