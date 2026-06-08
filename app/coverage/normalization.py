"""Shared normalization helpers for coverage matching."""

from __future__ import annotations

import re

from app.inventory_normalize import _normalize_ipv4


def normalize_hostname(value: str | None) -> str:
    return (value or "").strip().lower().rstrip(".")


def hostname_short_key(value: str | None) -> str:
    host = normalize_hostname(value)
    return host.split(".", 1)[0] if host else ""


def normalize_fqdn(value: str | None) -> str:
    host = normalize_hostname(value)
    return host if "." in host else ""


def normalize_ip(value: str | None) -> str:
    return _normalize_ipv4((value or "").strip())


def normalize_mac(value: str | None) -> str:
    raw = re.sub(r"[^0-9a-fA-F]", "", value or "").lower()
    return raw if len(raw) == 12 else ""


def normalize_serial(value: str | None) -> str:
    return re.sub(r"\s+", "", value or "").strip().lower()


def normalize_asset_type(value: str | None) -> str:
    raw = (value or "").strip().lower()
    if "server" in raw or raw in {"srv", "server", "linux", "unix", "windows", "webserver"}:
        return "server"
    if "network" in raw or raw in {"router", "switch", "firewall", "ios", "gateway", "vpn device"}:
        return "network"
    if raw in {"endpoint", "workstation", "desktop", "laptop", "client", "apple mac", "chrome os"}:
        return "endpoint"
    return "unknown"


def match_keys(
    *,
    hostname: str = "",
    fqdn: str = "",
    ip_address: str = "",
    mac_address: str = "",
    serial_number: str = "",
) -> dict[str, str]:
    return {
        "hostname_key": hostname_short_key(hostname or fqdn),
        "fqdn_key": normalize_fqdn(fqdn or hostname),
        "ip_key": normalize_ip(ip_address),
        "mac_key": normalize_mac(mac_address),
        "serial_key": normalize_serial(serial_number),
    }
