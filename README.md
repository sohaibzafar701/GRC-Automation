# Security Inventory Hub

FastAPI app with a Tailwind UI that centralizes **managed asset inventory** and compares it to coverage reported by **connected security platforms**.

Today it ships with one connector (Trend Vision One / XDR-style endpoints and servers). The product naming and UI are intentionally vendor-neutral so additional integrations—for example IBM QRadar or other SIEMs—can plug in without rebranding again.

What it does:

- Pulls endpoint and server inventory from configured APIs into a local SQLite database
- Shows synced records on a dashboard with pagination
- Supports an Applications CSV workflow: normalize → lock master list → refresh integrations → reconcile IPs → export results

## 1) Setup

1. Create and activate virtual environment.
2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Copy `.env.example` to `.env` and set values (example keys target the first connector; rename only when you add abstraction layers):

```env
TRENDMICRO_API_KEY=your_real_key
TRENDMICRO_ENDPOINTS_PATH=/v3.0/endpointSecurity/endpoints
TRENDMICRO_SERVERS_PATH=/v3.0/endpointSecurity/servers
TRENDMICRO_BASE_URL=https://api.xdr.trendmicro.com
TRENDMICRO_AUTH_MODE=bearer
TRENDMICRO_SERVERS_API_KEY=
TRENDMICRO_SERVERS_BASE_URL=
TRENDMICRO_SERVERS_AUTH_MODE=
DATABASE_URL=sqlite:///./trendmicro.db
```

If your server/workload API uses separate credentials, set:
- `TRENDMICRO_SERVERS_API_KEY` (falls back to `TRENDMICRO_API_KEY` if empty)
- `TRENDMICRO_SERVERS_BASE_URL` (falls back to `TRENDMICRO_BASE_URL` if empty)
- `TRENDMICRO_SERVERS_AUTH_MODE` (falls back to `TRENDMICRO_AUTH_MODE` if empty)

For Cloud One Workload Security APIs, use:
- `TRENDMICRO_SERVERS_BASE_URL=https://workload.<region>.cloudone.trendmicro.com/api`
- `TRENDMICRO_SERVERS_PATH=/computers`
- `TRENDMICRO_SERVERS_AUTH_MODE=apikey` (sends `Authorization: ApiKey <key>`)
  or `TRENDMICRO_SERVERS_AUTH_MODE=api-secret-key` (sends `api-secret-key: <key>`)

## 2) Run

```bash
uvicorn app.main:app --reload
```

Open: http://127.0.0.1:8000

## 3) Sync Data

- From UI: use **Refresh integrations** / **Sync now**
- API: `POST /sync` (if exposed)

## Notes

- If your tenant uses a different auth header pattern, update `app/trendmicro_client.py`.
- Server API paths can differ by tenant/product entitlement.
  The client tries fallback server paths automatically when the configured path returns 404.
