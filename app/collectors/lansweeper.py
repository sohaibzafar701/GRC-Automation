"""Lansweeper collector.

This wraps the working standalone NTLM export script into the coverage pipeline.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import requests
from bs4 import BeautifulSoup
from openpyxl import load_workbook
from requests_ntlm import HttpNtlmAuth

from app.collectors.base import CollectorResult
from app.config import settings
from app.coverage.normalization import (
    match_keys,
    normalize_asset_type,
    normalize_fqdn,
    normalize_hostname,
    normalize_ip,
    normalize_mac,
    normalize_serial,
)
from app.models import NormalizedAsset

SOURCE_NAME = "lansweeper"
SNAPSHOT_ROOT = Path("data") / "snapshots"


@dataclass(slots=True)
class LansweeperRawSnapshot:
    content: bytes
    fetched_at: datetime
    content_type: str = "text/csv"


def _clean_header(value: str) -> str:
    return "".join(ch for ch in value.lower().strip() if ch.isalnum())


def _pick(row: dict[str, str], *candidates: str) -> str:
    normalized = {_clean_header(k): v for k, v in row.items()}
    for candidate in candidates:
        value = normalized.get(_clean_header(candidate), "")
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


def _parse_datetime(value: str) -> datetime | None:
    raw = (value or "").strip()
    if not raw:
        return None
    formats = (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y",
    )
    for fmt in formats:
        try:
            return datetime.strptime(raw, fmt)
        except ValueError:
            continue
    return None


class LansweeperCollector:
    source_name = SOURCE_NAME

    def __init__(self, base_url: str | None = None) -> None:
        self.base_url = (base_url or settings.lansweeper_base_url).rstrip("/")
        self.username = settings.lansweeper_username
        self.password = settings.lansweeper_password
        self.auth_mode = settings.lansweeper_auth_mode
        self.verify_tls = settings.lansweeper_verify_tls
        self.timeout = settings.lansweeper_timeout_seconds
        self.trust_env_proxy = settings.lansweeper_trust_env_proxy

    def validate_settings(self) -> None:
        missing = []
        if not self.base_url:
            missing.append("LANSWEEPER_BASE_URL")
        if not self.username:
            missing.append("LANSWEEPER_USERNAME")
        if not self.password:
            missing.append("LANSWEEPER_PASSWORD")
        if missing:
            raise RuntimeError(f"Missing Lansweeper settings: {', '.join(missing)}")

    def test_connection(self) -> tuple[bool, str]:
        self.validate_settings()
        session = requests.Session()
        session.trust_env = self.trust_env_proxy
        session.headers.update(
            {
                "User-Agent": "Mozilla/5.0",
                "Content-Type": "application/x-www-form-urlencoded",
            }
        )
        self._login(session)
        resp = self._get(session, "/Assets.aspx")
        resp.raise_for_status()
        if "login.aspx" in resp.url.lower():
            raise RuntimeError("Login failed; redirected back to login page.")
        return True, f"Login successful at {self.base_url}."

    def _get(self, session: requests.Session, path: str, **kwargs: Any) -> requests.Response:
        return session.get(
            f"{self.base_url}{path}",
            verify=self.verify_tls,
            timeout=self.timeout,
            **kwargs,
        )

    def _login_with_ntlm(self, session: requests.Session) -> None:
        session.auth = HttpNtlmAuth(self.username, self.password)
        auth_resp = self._get(session, "/default.aspx")
        auth_resp.raise_for_status()
        if "login.aspx" in auth_resp.url.lower():
            raise RuntimeError("Lansweeper NTLM authentication failed; still on login page")

    @staticmethod
    def _login_error_message(html: str) -> str:
        soup = BeautifulSoup(html, "html.parser")
        messages: list[str] = []
        for tag in soup.find_all(["span", "div", "td"]):
            text = " ".join(tag.get_text(" ", strip=True).split())
            lowered = text.lower()
            if text and any(
                marker in lowered
                for marker in ("invalid", "credential", "access denied", "domain:")
            ):
                messages.append(text)
        return " | ".join(dict.fromkeys(messages[:3]))

    def _login_with_form(self, session: requests.Session) -> None:
        login_path = "/login.aspx?loginreturn=%2fdefault.aspx"
        login_url = f"{self.base_url}{login_path}"
        login_resp = self._get(session, login_path)
        login_resp.raise_for_status()

        soup = BeautifulSoup(login_resp.text, "html.parser")
        event_validation = ""
        view_state = ""
        for tag in soup.find_all("input"):
            name = tag.get("name")
            if name == "__EVENTVALIDATION":
                event_validation = tag.get("value", "")
            elif name == "__VIEWSTATE":
                view_state = tag.get("value", "")

        # Match the browser's ASP.NET form payload exactly. Lansweeper rejects the
        # shorter payload even when username/password are correct.
        payload = [
            ("__EVENTTARGET", ""),
            ("__EVENTARGUMENT", ""),
            ("__VIEWSTATE", view_state),
            ("__EVENTVALIDATION", event_validation),
            ("NameTextBox", self.username),
            ("PasswordTextBox", self.password),
            ("LoginButton", "WINDOWS LOGIN"),
        ]

        post_resp = session.post(
            login_url,
            data=payload,
            headers={
                "Referer": login_url,
                "Origin": self.base_url,
                "User-Agent": "Mozilla/5.0",
            },
            verify=self.verify_tls,
            timeout=self.timeout,
            allow_redirects=True,
        )
        post_resp.raise_for_status()

        assets_resp = self._get(session, "/Assets.aspx", allow_redirects=True)
        assets_resp.raise_for_status()
        if "login.aspx" in assets_resp.url.lower():
            detail = self._login_error_message(post_resp.text) or "still on login page"
            raise RuntimeError(f"Lansweeper form login failed: {detail}")

    def _login(self, session: requests.Session) -> None:
        if self.auth_mode == "ntlm":
            self._login_with_ntlm(session)
            return
        if self.auth_mode == "auto":
            try:
                self._login_with_form(session)
                return
            except Exception:
                self._login_with_ntlm(session)
                return
        self._login_with_form(session)

    def fetch(self) -> LansweeperRawSnapshot:
        self.validate_settings()
        session = requests.Session()
        session.trust_env = self.trust_env_proxy
        session.headers.update(
            {
                "User-Agent": "Mozilla/5.0",
                "Content-Type": "application/x-www-form-urlencoded",
            }
        )
        self._login(session)

        assets_resp = self._get(session, "/Assets.aspx")
        assets_resp.raise_for_status()
        workbook = self._download_excel_export(session)
        return LansweeperRawSnapshot(
            content=workbook,
            fetched_at=datetime.utcnow(),
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )

    def _asset_search_parameters(self) -> str:
        return (
            "&page=1&top=250"
            "&order=asc&orderby=1&scanningissues=1"
            "&s1=&s2=&s3=&s9=&s12=&s24=&s5=&s25=&s4=&s6=&s7=&s8="
            "&s10=&s11=&s13=&s14=&s15=&s16=&s17=&s18=&s19=&s20="
            "&s21=&s22=&s23=&s26=&s27=&s28=&s29=&s30=&s31=&s32="
            "&s33=&s34=&s35=&s36=&s37=&s38=&s39=&s40=&s41=&s42="
            "&s43=&s44=&s45=&s46=&s47=&s48=&s49=&s50=&s51=&s52="
            "&s53=&s54=-1&s55="
        )

    def _post_export_json(
        self,
        session: requests.Session,
        path: str,
        data: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        resp = session.post(
            f"{self.base_url}{path}",
            data=data,
            headers={
                "Referer": f"{self.base_url}/Assets.aspx",
                "User-Agent": "Mozilla/5.0",
                "X-Requested-With": "XMLHttpRequest",
            },
            verify=self.verify_tls,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        payload = resp.json()
        if payload.get("Error"):
            raise RuntimeError(str(payload.get("Emsg") or "Lansweeper export preflight returned an error"))
        return payload

    def _download_excel_export(self, session: requests.Session) -> bytes:
        self._post_export_json(session, "/Export.aspx?action=checkIsAllowed")
        self._post_export_json(
            session,
            "/AssetActions.aspx?action=setassetsexport",
            data={"AssetIDS": "{}"},
        )
        export_path = (
            "/export.aspx?export=xls&det=allassets"
            + self._asset_search_parameters()
        )
        resp = self._get(
            session,
            export_path,
            headers={"Referer": f"{self.base_url}/Assets.aspx", "User-Agent": "Mozilla/5.0"},
        )
        resp.raise_for_status()
        content_type = resp.headers.get("content-type", "")
        if "excel" not in content_type.lower() and not resp.content.startswith(b"PK"):
            raise RuntimeError("Lansweeper Excel export did not return a workbook")
        return resp.content

    def save_snapshot(self, raw: LansweeperRawSnapshot, coverage_run_id: int) -> str:
        run_dir = SNAPSHOT_ROOT / str(coverage_run_id) / SOURCE_NAME
        run_dir.mkdir(parents=True, exist_ok=True)
        suffix = "xlsx" if "spreadsheet" in raw.content_type else "csv"
        path = run_dir / f"assets.{suffix}"
        path.write_bytes(raw.content)
        return str(path)

    def parse(self, raw: LansweeperRawSnapshot) -> list[dict[str, str]]:
        if "spreadsheet" in raw.content_type:
            return self._parse_workbook(raw.content)
        text = raw.content.decode("utf-8-sig", errors="replace")
        reader = csv.DictReader(io.StringIO(text))
        return [
            {str(k or "").strip(): str(v or "").strip() for k, v in row.items()}
            for row in reader
            if any(str(v or "").strip() for v in row.values())
        ]

    @staticmethod
    def _parse_workbook(content: bytes) -> list[dict[str, str]]:
        workbook = load_workbook(io.BytesIO(content), read_only=True, data_only=True)
        try:
            sheet = workbook.active
            rows = sheet.iter_rows(values_only=True)
            headers = [str(value or "").strip() for value in next(rows, [])]
            parsed: list[dict[str, str]] = []
            for row in rows:
                item = {
                    headers[index]: (
                        value.isoformat(sep=" ") if isinstance(value, datetime) else str(value or "").strip()
                    )
                    for index, value in enumerate(row)
                    if index < len(headers) and headers[index]
                }
                if any(item.values()):
                    parsed.append(item)
            return parsed
        finally:
            workbook.close()

    def normalize(self, records: list[dict[str, str]], coverage_run_id: int, raw_ref: str) -> list[NormalizedAsset]:
        normalized: list[NormalizedAsset] = []
        for index, row in enumerate(records, start=1):
            source_asset_id = _pick(row, "AssetID", "Asset Id", "Asset Unique", "AssetName", "Name")
            hostname_raw = _pick(row, "AssetName", "Asset Name", "Name", "Hostname", "Computer Name")
            fqdn_raw = _pick(row, "FQDN", "DNS Name", "Full DNS Name")
            ip_raw = _pick(row, "IP Address", "IPAddress", "IP", "IPv4")
            mac_raw = _pick(row, "MAC Address", "MAC", "MacAddress")
            serial_raw = _pick(row, "Serial Number", "Serial", "SerialNumber", "Serialnumber")
            asset_type_raw = _pick(row, "Asset Type", "Type", "AssetType")
            os_raw = _pick(row, "OS", "Operating System", "OS Name", "OperatingSystem")
            domain_raw = _pick(row, "Domain", "Domain Name", "Windows Domain")
            last_seen_raw = _pick(row, "Last Seen", "Lastseen", "Last Successful Scan", "Last Scan")

            hostname = normalize_hostname(hostname_raw)
            fqdn = normalize_fqdn(fqdn_raw or hostname_raw)
            ip_address = normalize_ip(ip_raw)
            mac_address = normalize_mac(mac_raw)
            serial_number = normalize_serial(serial_raw)
            keys = match_keys(
                hostname=hostname,
                fqdn=fqdn,
                ip_address=ip_address,
                mac_address=mac_address,
                serial_number=serial_number,
            )

            normalized.append(
                NormalizedAsset(
                    coverage_run_id=coverage_run_id,
                    source_name=SOURCE_NAME,
                    source_asset_id=source_asset_id or f"row-{index}",
                    hostname=hostname,
                    fqdn=fqdn,
                    ip_address=ip_address,
                    mac_address=mac_address,
                    serial_number=serial_number,
                    asset_type=normalize_asset_type(asset_type_raw),
                    os_name=os_raw,
                    domain=normalize_hostname(domain_raw),
                    last_seen=_parse_datetime(last_seen_raw),
                    raw_ref=raw_ref,
                    **keys,
                )
            )
        return normalized

    def collect(self, coverage_run_id: int, on_phase=None) -> tuple[CollectorResult, list[NormalizedAsset]]:
        def phase(name: str, count: int | None = None) -> None:
            if on_phase:
                on_phase(name, count)

        phase("fetching")
        raw = self.fetch()
        phase("saving")
        raw_ref = self.save_snapshot(raw, coverage_run_id)
        phase("normalizing")
        records = self.parse(raw)
        assets = self.normalize(records, coverage_run_id=coverage_run_id, raw_ref=raw_ref)
        return (
            CollectorResult(
                source_name=SOURCE_NAME,
                status="success",
                raw_file_path=raw_ref,
                raw_count=len(records),
                normalized_count=len(assets),
            ),
            assets,
        )
