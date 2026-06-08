"""Parse detected OS/technology strings into normalized technology + version.

Handles the real Lansweeper short codes seen live ('Win 11', 'Win 2022',
'Win 2012 R2', 'Oracle Linux Server 8.10') as well as the longer forms returned
by Rapid7 / Trend Micro ('Microsoft Windows Server 2022 (64 bit) Build 20348',
'Red Hat Enterprise Linux 8.6', 'Ubuntu 22.04').

Returns the endoflife.date product slug + cycle key so detection can drive
inventory-scoped seeding (only technologies that actually exist in our assets).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Windows desktop release numbers vs server year releases.
_WIN_SERVER_YEARS = {"2008", "2012", "2016", "2019", "2022", "2025"}
_WIN_DESKTOP_RELEASES = {"7", "8", "8.1", "10", "11"}

_NON_OS_VALUES = {"", "not scanned", "unknown", "n/a", "na", "none", "null"}


@dataclass(slots=True)
class ParsedTech:
    technology_type: str          # OS
    technology_name: str          # canonical name (e.g. "Windows Server")
    version: str                  # detected version (e.g. "2012 R2", "8.10", "11")
    product_slug: str             # endoflife.date slug (e.g. "windows-server")
    cycle_key: str                # endoflife.date cycle key (e.g. "2012-R2", "8", "11")
    build: str = ""               # OS build when present (e.g. "20348")


def _win_build(raw: str) -> str:
    m = re.search(r"build\s*(\d{4,6})", raw, re.IGNORECASE)
    return m.group(1) if m else ""


def parse_os(raw: str | None) -> ParsedTech | None:
    """Best-effort parse of an OS string. Returns None if not recognizable."""
    if raw is None:
        return None
    text = " ".join(str(raw).split()).strip()
    low = text.lower()
    if low in _NON_OS_VALUES:
        return None

    # --- Windows (server vs desktop) ---
    if "win" in low:
        build = _win_build(text)
        # 2012 R2 / 2008 R2 first (two-token)
        m = re.search(r"\b(20\d{2})\s*r2\b", low)
        if m:
            year = m.group(1)
            # endoflife.date uses lowercase keys e.g. "2012-r2"
            return ParsedTech("OS", "Windows Server", f"{year} R2", "windows-server", f"{year}-r2", build)
        # plain server year
        m = re.search(r"\b(20\d{2})\b", low)
        if m and m.group(1) in _WIN_SERVER_YEARS:
            year = m.group(1)
            # "server" word, or any 4-digit win year, is a server release
            if "server" in low or year in _WIN_SERVER_YEARS:
                return ParsedTech("OS", "Windows Server", year, "windows-server", year, build)
        # desktop release number ("Win 11", "Win 10", "Windows 8.1")
        m = re.search(r"\bwin(?:dows)?\s*(\d{1,2}(?:\.\d)?)\b", low)
        if m and m.group(1) in _WIN_DESKTOP_RELEASES:
            rel = m.group(1)
            return ParsedTech("OS", "Windows", rel, "windows", rel, build)
        # generic windows fallback
        return ParsedTech("OS", "Windows", "", "windows", "", build)

    # --- Oracle Linux ---
    m = re.search(r"oracle\s+linux(?:\s+server)?\s+(\d+)(?:\.(\d+))?", low)
    if m:
        major, minor = m.group(1), m.group(2)
        ver = f"{major}.{minor}" if minor else major
        return ParsedTech("OS", "Oracle Linux", ver, "oracle-linux", major)

    # --- Red Hat Enterprise Linux ---
    m = re.search(r"red\s*hat.*?(\d+)(?:\.(\d+))?", low)
    if m:
        major, minor = m.group(1), m.group(2)
        ver = f"{major}.{minor}" if minor else major
        return ParsedTech("OS", "Red Hat Enterprise Linux", ver, "rhel", major)

    # --- CentOS ---
    m = re.search(r"centos.*?(\d+)(?:\.(\d+))?", low)
    if m:
        major, minor = m.group(1), m.group(2)
        ver = f"{major}.{minor}" if minor else major
        return ParsedTech("OS", "CentOS", ver, "centos", major)

    # --- Ubuntu (cycle is major.minor, e.g. 22.04) ---
    m = re.search(r"ubuntu\s+(\d{2})\.(\d{2})", low)
    if m:
        ver = f"{m.group(1)}.{m.group(2)}"
        return ParsedTech("OS", "Ubuntu", ver, "ubuntu", ver)

    # --- SUSE Linux Enterprise Server ---
    m = re.search(r"suse.*?(\d+)", low)
    if m:
        major = m.group(1)
        return ParsedTech("OS", "SUSE Linux Enterprise Server", major, "sles", major)

    # --- Debian ---
    m = re.search(r"debian.*?(\d+)", low)
    if m:
        major = m.group(1)
        return ParsedTech("OS", "Debian", major, "debian", major)

    return None


# Software packages that are clients/bindings/tools, NOT the DB server engine.
_DB_NON_SERVER = (
    "client", "lib", "php", "perl", "python", "connector", "odbc", "jdbc",
    "common", "defaults", "-doc", "workbench", "shell", "native", "management",
    "utilities", "tools", "data-tools", "compat", "compass", "mongosh",
    "pcp", "pmda", "exporter", "studio",
)


def _extract_version(text: str) -> str:
    """Pull a sensible version like '10.5.15', '13.9', '2019' from a desc string."""
    # Debian epoch form '1:10.5.15-0+deb...' -> 10.5.15
    m = re.search(r"(?:\d+:)?(\d+\.\d+(?:\.\d+)?)", text)
    if m:
        return m.group(1)
    m = re.search(r"\b(20\d{2})\b", text)
    return m.group(1) if m else ""


def _major_minor(version: str) -> str:
    parts = version.split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 else version


def parse_software_db(product: str | None, vendor: str | None, description: str | None) -> ParsedTech | None:
    """Detect a DB SERVER engine + version from a Rapid7 software entry.

    Conservative: ignores client libraries, bindings, ODBC/JDBC, tools, etc.
    Returns endoflife.date slug + cycle key so DB products feed scoped seeding.
    """
    product = (product or "").strip()
    desc = (description or "").strip()
    blob = f"{product} {desc}".lower()
    pl = product.lower()

    # exclude obvious non-server packages
    if any(tok in pl for tok in _DB_NON_SERVER):
        return None

    ver = _extract_version(desc or product)

    # PostgreSQL server: 'postgresql' or 'postgresql-<major>'
    if re.match(r"^postgresql(-?\d+)?$", pl) or "postgresql-server" in pl:
        m = re.search(r"postgresql-?(\d+)", pl)
        cycle = m.group(1) if m else (ver.split(".")[0] if ver else "")
        return ParsedTech("DB", "PostgreSQL", ver or cycle, "postgresql", cycle)

    # MariaDB server
    if re.match(r"^mariadb(-server)?(-\d+\.\d+)?$", pl) or "mariadb-server" in pl:
        mm = _major_minor(ver)
        m = re.search(r"mariadb-?(\d+\.\d+)", pl)
        cycle = (m.group(1) if m else mm)
        return ParsedTech("DB", "MariaDB", ver or cycle, "mariadb", cycle)

    # MySQL server ('mysql-server', 'mysql-server-8.0', 'MySQL Server 8.0').
    # Checked BEFORE SQL Server because "mysql server" contains "sql server".
    if re.search(r"mysql[ -]server", blob) or pl == "mysql-server":
        mm = _major_minor(ver)
        m = re.search(r"mysql-server-?(\d+\.\d+)", pl)
        cycle = (m.group(1) if m else mm)
        return ParsedTech("DB", "MySQL", ver or cycle, "mysql", cycle)

    # Microsoft SQL Server (Windows): cycle is the release year. Exclude MySQL.
    if "sql server" in blob and "mysql" not in blob and "management" not in blob:
        m = re.search(r"\b(20\d{2})\b", blob)
        year = m.group(1) if m else ""
        return ParsedTech("DB", "Microsoft SQL Server", year or ver, "mssqlserver", year)

    # Oracle Database (incl. the preinstall RPM, a strong 'NNc' signal).
    if "oracle database" in blob or re.search(r"\boracle\b.*\bdatabase\b", blob):
        m = re.search(r"\b(\d{2})c\b", blob) or re.search(r"\b(\d{2})\b", blob)
        major = m.group(1) if m else (ver.split(".")[0] if ver else "")
        return ParsedTech("DB", "Oracle Database", f"{major}c" if major else ver, "oracle-database", major)

    # MongoDB server (incl. Percona Server for MongoDB); strict to avoid tooling.
    if pl.startswith("mongodb") or "percona-server-mongodb" in pl or "mongodb-org-server" in pl:
        mm = _major_minor(ver)
        return ParsedTech("DB", "MongoDB", ver or mm, "mongodb", mm)

    return None
