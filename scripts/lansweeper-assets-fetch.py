import os
import logging
import requests
from bs4 import BeautifulSoup
from dotenv import load_dotenv
from pathlib import Path
from datetime import datetime

# ----------------------------
# Logging
# ----------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("lansweeper")

# ----------------------------
# Load env
# ----------------------------
load_dotenv()

BASE_URL = os.getenv("LANSWEEPER_BASE_URL")
USERNAME = os.getenv("LANSWEEPER_USERNAME")
PASSWORD = os.getenv("LANSWEEPER_PASSWORD")

LOGIN_URL = f"{BASE_URL}/login.aspx?loginreturn=%2fdefault.aspx"
ASSETS_URL = f"{BASE_URL}/Assets.aspx"
ASSET_ACTIONS_URL = f"{BASE_URL}/AssetActions.aspx"

OUTPUT_DIR = Path("lansweeper-assets")
OUTPUT_DIR.mkdir(exist_ok=True)


def login(session):
    logger.info("Opening Lansweeper login page...")

    resp = session.get(LOGIN_URL, verify=False)
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "html.parser")

    view_state = ""
    event_validation = ""
    for tag in soup.find_all("input"):
        name = tag.get("name")
        if name == "__VIEWSTATE":
            view_state = tag.get("value", "")
        elif name == "__EVENTVALIDATION":
            event_validation = tag.get("value", "")

    # Lansweeper's ASP.NET login expects the same ordered payload the browser sends.
    payload = [
        ("__EVENTTARGET", ""),
        ("__EVENTARGUMENT", ""),
        ("__VIEWSTATE", view_state),
        ("__EVENTVALIDATION", event_validation),
        ("NameTextBox", USERNAME),
        ("PasswordTextBox", PASSWORD),
        ("LoginButton", "WINDOWS LOGIN"),
    ]

    login_resp = session.post(
        LOGIN_URL,
        data=payload,
        headers={"Referer": LOGIN_URL, "Origin": BASE_URL, "User-Agent": "Mozilla/5.0"},
        verify=False,
        allow_redirects=True,
    )
    login_resp.raise_for_status()

    assets_resp = session.get(ASSETS_URL, verify=False, allow_redirects=True)
    assets_resp.raise_for_status()
    logger.info(f"Auth test URL: {assets_resp.url}")
    if "login.aspx" in assets_resp.url.lower():
        logger.error("Lansweeper login failed — still on login page")
        logger.error(login_resp.text[:500])
        raise Exception("Login failed")

    logger.info("Login successful!")
    
# ----------------------------
# DOWNLOAD NATIVE EXCEL EXPORT
# ----------------------------
def asset_search_parameters():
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


def post_export_json(session, url, data=None):
    resp = session.post(
        url,
        data=data,
        headers={
            "Referer": ASSETS_URL,
            "User-Agent": "Mozilla/5.0",
            "X-Requested-With": "XMLHttpRequest",
        },
        verify=False,
    )
    resp.raise_for_status()
    payload = resp.json()
    if payload.get("Error"):
        raise Exception(payload.get("Emsg") or "Lansweeper export preflight returned an error")
    return payload


def download_excel(session):
    logger.info("Loading Assets page...")

    assets_resp = session.get(ASSETS_URL, verify=False)
    with open("assets_page.html", "w", encoding="utf-8") as f:
        f.write(assets_resp.text)
    assets_resp.raise_for_status()

    logger.info("Assets page loaded")

    logger.info("Checking whether Excel export is allowed...")
    post_export_json(session, f"{BASE_URL}/Export.aspx?action=checkIsAllowed")

    logger.info("Preparing Lansweeper export selection...")
    post_export_json(
        session,
        f"{BASE_URL}/AssetActions.aspx?action=setassetsexport",
        data={"AssetIDS": "{}"},
    )

    export_url = (
        f"{BASE_URL}/export.aspx?export=xls&det=allassets"
        + asset_search_parameters()
    )
    logger.info("Downloading native Lansweeper Excel export...")
    resp = session.get(
        export_url,
        headers={"Referer": ASSETS_URL, "User-Agent": "Mozilla/5.0"},
        verify=False,
        timeout=120,
    )
    resp.raise_for_status()
    content_type = resp.headers.get("content-type", "")
    if "excel" not in content_type.lower() and not resp.content.startswith(b"PK"):
        logger.error("Export failed response preview:")
        logger.error(resp.text[:800])
        raise Exception("Lansweeper Excel export did not return a workbook")

    filename = f"assets_native_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
    file_path = OUTPUT_DIR / filename
    file_path.write_bytes(resp.content)

    logger.info(f"Saved native Excel export: {file_path}")
    return file_path


# ----------------------------
# MAIN
# ----------------------------
def main():
    logger.info("Starting Lansweeper automation (final version)...")

    session = requests.Session()

    session.headers.update({
        "User-Agent": "Mozilla/5.0",
        "Content-Type": "application/x-www-form-urlencoded"
    })

    try:
        login(session)
        download_excel(session)
        logger.info("DONE SUCCESSFULLY")

    except Exception as e:
        logger.error(f"FAILED: {e}")


if __name__ == "__main__":
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    main()