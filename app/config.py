from pydantic import BaseModel
from dotenv import load_dotenv
import os


load_dotenv()


class Settings(BaseModel):
    trendmicro_api_key: str = os.getenv("TRENDMICRO_API_KEY", "")
    trendmicro_endpoints_path: str = os.getenv(
        "TRENDMICRO_ENDPOINTS_PATH", "/v3.0/endpointSecurity/endpoints"
    )
    trendmicro_servers_path: str = os.getenv(
        "TRENDMICRO_SERVERS_PATH", "/v3.0/endpointSecurity/servers"
    )
    trendmicro_base_url: str = os.getenv(
        "TRENDMICRO_BASE_URL", "https://api.xdr.trendmicro.com"
    )
    trendmicro_auth_mode: str = os.getenv("TRENDMICRO_AUTH_MODE", "bearer")
    trendmicro_servers_api_key: str = os.getenv("TRENDMICRO_SERVERS_API_KEY", "")
    trendmicro_servers_base_url: str = os.getenv("TRENDMICRO_SERVERS_BASE_URL", "")
    trendmicro_servers_auth_mode: str = os.getenv("TRENDMICRO_SERVERS_AUTH_MODE", "")
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./trendmicro.db")

    rapid7_base_url: str = os.getenv(
        "RAPID7_BASE_URL", "https://nexpose.example.com"
    )
    rapid7_username: str = os.getenv("RAPID7_USERNAME", "")
    rapid7_password: str = os.getenv("RAPID7_PASSWORD", "")
    rapid7_verify_tls: bool = os.getenv("RAPID7_VERIFY_TLS", "true").lower() in (
        "1",
        "true",
        "yes",
    )
    # Nexpose /api/3/assets stalls intermittently and gets dramatically slower
    # with large pages (a single 500-asset page was observed taking 200-340s).
    # A moderate page size keeps round trips low while a shorter timeout lets a
    # stalled page fail fast and retry cheaply instead of hanging for minutes.
    rapid7_timeout_seconds: int = int(os.getenv("RAPID7_TIMEOUT_SECONDS", "120"))
    rapid7_page_size: int = int(os.getenv("RAPID7_PAGE_SIZE", "250"))
    rapid7_max_retries: int = int(os.getenv("RAPID7_MAX_RETRIES", "3"))
    # Nexpose serves some pages very slowly (100-250s). Fetching pages in
    # parallel overlaps the slow ones with the fast ones instead of summing them.
    rapid7_page_concurrency: int = int(os.getenv("RAPID7_PAGE_CONCURRENCY", "5"))
    # 0 = fetch all assets. The old default of 250 silently capped coverage well
    # below the real inventory size (~2000+), making reconciliation incomplete.
    rapid7_max_assets: int = int(os.getenv("RAPID7_MAX_ASSETS", "0"))
    rapid7_trust_env_proxy: bool = os.getenv("RAPID7_TRUST_ENV_PROXY", "false").lower() in (
        "1",
        "true",
        "yes",
    )
    rapid7_offline_mode: bool = os.getenv("RAPID7_OFFLINE_MODE", "true").lower() in (
        "1",
        "true",
        "yes",
    )

    lansweeper_base_url: str = os.getenv("LANSWEEPER_BASE_URL", "").rstrip("/")
    lansweeper_username: str = os.getenv("LANSWEEPER_USERNAME", "")
    lansweeper_password: str = os.getenv("LANSWEEPER_PASSWORD", "")
    lansweeper_auth_mode: str = os.getenv("LANSWEEPER_AUTH_MODE", "form").lower()
    lansweeper_verify_tls: bool = os.getenv("LANSWEEPER_VERIFY_TLS", "false").lower() in (
        "1",
        "true",
        "yes",
    )
    lansweeper_timeout_seconds: int = int(os.getenv("LANSWEEPER_TIMEOUT_SECONDS", "120"))
    # Lansweeper is an internal host; by default bypass any corporate HTTP(S)_PROXY
    # env vars (which only route external traffic) and connect directly.
    lansweeper_trust_env_proxy: bool = os.getenv("LANSWEEPER_TRUST_ENV_PROXY", "false").lower() in (
        "1",
        "true",
        "yes",
    )


settings = Settings()
