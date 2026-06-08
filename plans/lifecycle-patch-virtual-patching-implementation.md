# Technology Lifecycle, Patch Posture & Virtual Patching — Development Plan

Status: **ALL MILESTONES 1–7 DONE + CVE-level join (milestone 8) DONE. Live-verified.**

### Milestone 8 — CVE-level compensating-control join (DONE, live-verified)
The asset-level join is now upgraded to **CVE-precise** via a Rapid7 SQL-query report.
- `app/lifecycle/cve_sync.py` — runs one bulk InsightVM "SQL Query Export" report
  (`fact_asset_vulnerability_finding × dim_asset × dim_vulnerability_reference[CVE]`), reusable report
  config (id kept in AppSetting), generate→poll→download→parse→replace `AssetCve` snapshot. Async
  background job (the report takes ~5.5 min on this console; **676,306 asset-CVE rows, 20,782 CVEs**).
- `AssetCve` model (org-wide snapshot, host/IP keyed); `POST /lifecycle/cve-sync` (background thread)
  + sync-status card on the dashboard.
- Findings engine now computes, per asset, **open vs prevent-mode CVE intersection** → `cve_open /
  cve_virtually_patched / cve_exposed` on AssetPosture, and classifies vulnerable_virtually_patched
  (all serious CVEs covered) vs vulnerable_not_virtually_patched CVE-precisely; **asset-level fallback**
  when no CVE data. Asset drill-down lists open CVEs with per-CVE covered(prevent)/exposed status.
- **Key insight surfaced:** a server in IPS "prevent" mode (`vp_status=covered`) typically has only a
  handful of its open CVEs actually matched by prevent rules (e.g. **13 of 2,118** on 10.209.24.6) —
  "IPS prevent on" ≠ "open CVEs covered". This is the honest GRC picture the asset-level view hid.
Scope: todos.txt section 1, items 1–9 (backend + frontend).
Stack: FastAPI · SQLAlchemy · SQLite · Jinja2 · Tailwind (CDN) — extend in place, no rewrite.

**Decisions locked (2026-06-04):**
- **QRadar and PAM removed** — sources are Lansweeper + Rapid7 + Trend Micro only.
- **Software/DB version source = Rapid7 fingerprints** (Lansweeper export has no software data; §0.2).
- **Lifecycle reference = hybrid endoflife.date + monthly human attestation** (§1.7), approved.
- **Alerting = in-app only** — a "Critical Actions Needed" section on the dashboard + a notification
  badge/center, plus the dedicated Lifecycle pages. No email/file alerts. EOL-soon windows = 30/60/90.

---

## 0. Investigation results — **tested live, confirmed** (2026-06-04)

I ran the renewed APIs and inspected the real Lansweeper export. (Calls must run with the sandbox
disabled so they use the authenticated Windows session through proxy `mmblproxy...:8080`; a sandboxed
process gets `407`.) Repro scripts: `scripts/_probe_trendmicro.py`, `scripts/_analyze_trendmicro.py`,
`scripts/_analyze_lansweeper_xlsx.py`.

### 0.1 Trend Micro virtual patching — CONFIRMED, all required data is present
Endpoints = **Vision One XDR** (EDR/AV, no IPS). Servers = **Cloud One Workload Security**, whose
Intrusion Prevention module **is** virtual patching. → VP coverage is a **server** metric.

**`GET /computers?expand=intrusionPrevention&expand=computerStatus`** (353 servers live):
- `computerStatus.agentStatus` → active 255 / error 91 / warning 6 / inactive 1 (agent online/offline)
- `intrusionPrevention.state` → **detect 211 / prevent 135 / off 7** (the prevent-vs-detect mode)
- `intrusionPrevention.ruleIDs[]` → assigned IPS rules; **346/353 computers have ≥1 rule** (avg 77, max 286)
- `policyID`, `platform` (e.g. `Microsoft Windows Server 2022 (64 bit) Build 20348` — has OS **+ build**),
  `lastAgentCommunication` (epoch ms), `agentVersion`, `securityUpdates.updateStatus.status`, `ID`, `hostName`, `lastIPUsed`.

**`GET /intrusionpreventionrules`** (catalog, returns 5000/page — **paginated, needs ID-cursor paging**):
- per rule: `ID`, `CVE[]`, `severity`, `CVSSScore`, `detectOnly` (bool), `lastUpdated` (epoch ms), `name`
- **4286 / 5000 rules map to ≥1 CVE** — rich mapping. Severity: critical 2869 / high 657 / medium 1320 / low 154.

**Virtual-patch decision logic (now concrete):** a CVE is *blocked (prevent)* on a server when
`computer.intrusionPrevention.state == "prevent"` AND the mapped rule `ID ∈ computer.ruleIDs` AND
`rule.detectOnly == false`. If state is `detect` or the rule is `detectOnly`, it is *detect-only*
(logged, not blocked). `rule.lastUpdated` gives "rule last updated date" for staleness.

**XDR endpoints** (`GET /v3.0/endpointSecurity/endpoints`, plain path or `?top=N` — **not** with a
`TMV1-Filter` header → 400): returns `endpointName, osName, osVersion, osPlatform, lastUsedIp,
serialNumber, ipAddresses, agentGuid`. Good for endpoint **OS lifecycle**; no virtual patching (expected).

### 0.2 Lansweeper export reality — OS yes, software/patch NO
The export we import is the **all-assets summary**: 1 sheet `report`, **~4436 assets × 56 columns**.
Useful columns: `OS` (e.g. `Oracle Linux Server 8.10`, `Microsoft Windows Server 2022` — **name+version,
no build**), `Type` (Linux/Windows), `IP/MAC/FQDN/DNS Name/Domain/Serialnumber`, `Lastseen`/`LastTried`
(scan freshness), `Manufacturer`, `Model`.
**Gaps that change the design:**
- **No installed-software / DB-version columns** → DB & application version compliance **cannot** come
  from this export. Source it from **Rapid7 software fingerprints** (and TM `platform`/`securityUpdates`).
- **`Last Patched` column exists but is empty** (not populated by the current scan) and **no OS build /
  KB list** → OS patch posture must come from **Rapid7 missing-patches** + the TM `platform` build string,
  not Lansweeper.
- **Data-quality issue:** the `Name` field is polluted with Linux scan output (e.g. `... TMOUT: readonly
  variable`); the real hostname is embedded. Normalizer must clean this (prefer `FQDN`/`DNS Name`, strip noise).

> To get real software/DB inventory from Lansweeper specifically, we'd need a **different Lansweeper
> report** (software report / report-builder query incl. `tblSoftwareUni`, Windows `tblQuickFixEngineering`)
> or its DB/API — not the current all-assets export. **Open question #3 for you.**

### 0.3 Lifecycle reference data — endoflife.date is a clean fit (CONFIRMED reachable)
`https://endoflife.date/api/{product}.json` returns per-cycle JSON that maps almost 1:1 to
`TechnologyLifecycle`: `cycle`→version, `latest`→latest_patch_version, `eol`→eol_date,
`support`→eos_date (end of standard support), `extendedSupport`, `link`→evidence_reference. Verified
for windows-server, ubuntu, oracle-database, mssqlserver, postgresql, rhel. See §1.7 for the
maintenance recommendation.

### 0.4 Structural gap
The pipeline captures **identity + presence**, not **posture**. `NormalizedAsset` (`app/models.py:40`)
holds only match fields; collectors discard versions/CVEs/patches/IPS; `build_coverage_results`
(`app/coverage/matching.py:26`) emits booleans only. The run/snapshot/collector/match engine
(`app/coverage/engine.py`) is reused as-is; lifecycle is a **second analysis pass on the same CoverageRun**.

---

## 1. Backend

### 1.1 Data model (`app/models.py`)

**`TechnologyLifecycle`** — master reference (todo #1), not run-scoped:
`technology_type, technology_name, version_pattern, latest_supported_version,
latest_patch_version, eol_date, eos_date, vendor_url, evidence_reference, owner, last_reviewed_at`.

**`AssetPosture`** — one per matched baseline asset per run (todos #2–4):
```
coverage_run_id, lansweeper_asset_id, hostname, ip_address, asset_type
os_name, os_version, os_build, last_os_patch_at        # Lansweeper
last_scan_at, scan_stale, missing_patch_count          # Rapid7
vuln_critical, vuln_high, vuln_medium                  # Rapid7 rollup
tm_protected, tm_agent_online, tm_policy, tm_ips_enabled, tm_mode   # Workload Security
lifecycle_status, patch_status, vp_status, risk_score  # derived (todo #7)
```

**Child tables** (one-to-many, carry `source` + match evidence — todo #6):
- `DetectedTechnology(coverage_run_id, lansweeper_asset_id, technology_type, technology_name, detected_version, source, matched_lifecycle_id FK, lifecycle_status)`
- `AssetVulnerability(coverage_run_id, lansweeper_asset_id, cve_id, severity, cvss, missing_patch, solution, scan_date)`
- `VirtualPatchRule(coverage_run_id, lansweeper_asset_id, computer_id, rule_id, rule_name, mapped_cve, mode, rule_updated_at, status)`
- `LifecycleFinding(coverage_run_id, lansweeper_asset_id, finding_type, severity, title, evidence_json, created_at)`

`finding_type` enum (todo #7): `supported, eol_soon_30, eol_soon_60, eol_soon_90, eol, eos,
latest_patch_missing, critical_patch_missing, vulnerable_virtually_patched,
vulnerable_not_virtually_patched, unknown_version`.

### 1.2 Migrations (`app/db.py`)
Register new tables in `Base.metadata.create_all` (`app/main.py:38`); add additive `ensure_*` helpers
following the existing pattern (`ensure_coverage_run_columns`).

### 1.3 Collector changes (todos #2–4)
Keep emitting `NormalizedAsset` for matching; **additionally** emit posture/CVE/rule rows. Widen
`collect()` return to `(CollectorResult, normalized[], posture_payload)` and persist in the engine worker
(`engine.py:280`).

| Source | File / anchor | Add (confirmed against live data) |
|---|---|---|
| Lansweeper | `lansweeper.py:211` + `normalize` | Capture `OS` (parse name+version), `Type`, `Lastseen`/`LastTried` (scan freshness), and **clean the polluted `Name`** (prefer FQDN/DNS Name). **No software/DB/build available here** — see §0.2. |
| Rapid7 | `rapid7.py:127` | Per-asset `GET /api/3/assets/{id}/vulnerabilities` + **software fingerprints (DB/app versions)** + last scan date; roll up severity counts; throttle for ~2000+ assets. This is now the **primary source for DB/app versions and OS patch gaps**. |
| Trend Micro | `trendmicro_client.py` + `trendmicro.py:160` | WS `/computers?expand=intrusionPrevention&expand=computerStatus` → agentStatus, IPS `state`, `ruleIDs`, `policyID`, `platform`(OS+build). **Paginate** `/intrusionpreventionrules` (ID-cursor, >5000 rules) → build `{ruleID: {CVE[], detectOnly, severity, lastUpdated}}`. VP status per (server,CVE) via the §1.4 logic. |

### 1.4 Lifecycle & findings engine (`app/coverage/lifecycle.py`, todos #5,#7)
Runs right after `build_coverage_results` (`engine.py:192`):
1. **Version→lifecycle match**: `DetectedTechnology` × `TechnologyLifecycle` (name + version_pattern) →
   `lifecycle_status`; compute EOL-soon buckets from `eol_date` vs run date (30/60/90).
2. **Patch posture**: detected build vs `latest_patch_version` + Rapid7 missing-patch list →
   `latest_patch_missing` / `critical_patch_missing`.
3. **Virtual-patch compensating-control join (todo #5)**: for each (server, CVE) where Rapid7 =
   *vulnerable + patch missing*, find an **active, prevent-mode** `VirtualPatchRule` mapping that CVE →
   `vulnerable_virtually_patched` (GRC: *patch missing, virtually protected* + expiry/exception) else
   `vulnerable_not_virtually_patched`. Virtual patching = **compensating control, never a patch substitute**.
4. Emit `LifecycleFinding` rows + roll up `risk_score` per asset.

### 1.5 API routes (`app/main.py`)
- `GET /lifecycle` — overview dashboard data.
- `GET /lifecycle/results?run=&status=&tech=&finding=` — filtered, paginated table data (JSON for client filter/sort).
- `GET /lifecycle/asset/{id}` — single-asset drill-down (posture + CVEs + rules + findings).
- `GET /lifecycle/export.csv?...` — audit CSV (todo #8).
- `GET/POST /lifecycle/technologies` + `POST /lifecycle/technologies/import` — manage/seed `TechnologyLifecycle` via CSV.

### 1.7 Maintaining the `TechnologyLifecycle` reference (my recommendation — todo #4)
**Hybrid: automated data feed + monthly human attestation.** Rationale: EOL/EOS dates change rarely
but unpredictably (vendors add extended-support, shift dates); for GRC/audit you also need a human
owner attesting the table is current. Pure-manual goes stale; pure-automatic loses the audit signature.

Proposed model:
1. **Seed once** from `endoflife.date` (§0.3) for the technologies actually detected in inventory
   (don't import the whole world — only OS/DB/middleware seen in Lansweeper/Rapid7/TM). Store
   `source='endoflife.date'`, `evidence_reference=link`, `last_reviewed_at=now`.
2. **Monthly automated refresh job** (part of the scheduler, §1.6) re-pulls endoflife.date and:
   - **does not silently overwrite** curated rows; instead writes proposed new values to a
     `pending_change` field and flags `review_status='needs_review'` when a date/version differs.
   - auto-applies only for rows still marked `source='endoflife.date'` and untouched by a human
     (configurable), so curated overrides are never clobbered.
3. **Manual override** for what endoflife.date doesn't cover — appliances, niche middleware, internal
   apps. These rows get `source='manual'` and are owner-maintained via the admin page (§2.D).
4. **Staleness surfacing**: dashboard flags any row with `last_reviewed_at` older than 90 days
   ("reference stale — re-attest"), and any detected technology with **no** matching reference row
   ("untracked technology"). This closes todo #7's `unknown_version`/unknown-state bucket from the
   reference side too.
5. **Cadence**: automated monthly + event-driven (a run that detects a brand-new technology raises a
   "add to reference" task). Owner re-attests quarterly at minimum.

Net: you populate once (mostly automated), the job keeps it fresh and *proposes* changes, and a named
owner approves — giving an auditable, low-effort, always-current reference.

### 1.6 Automation + in-app alerting (todo #9, QRadar/PAM removed)
Rebuild `app/scheduler/` (source lost; only `.pyc` remain). Daily/weekly job → run cycle (Lansweeper +
Rapid7 + Trend Micro) → normalize/match/score/save findings → **raise in-app notifications** (no email/file).
APScheduler in-process, or Windows Task Scheduler hitting `POST /coverage/run/start`.

**Notification model (dashboard-only, per locked decision):** a lightweight `Notification` table
(`severity, category, title, body, href, created_at, run_id, dismissed`) written by the findings engine
for the high-risk buckets — EOL/EOS now, EOL ≤30/60/90, critical-patch-missing, vulnerable-not-virtually-
patched, stale reference (>90d), untracked technology. Surfaced as: (a) a header **badge + dropdown
notification center**, and (b) a **"Critical Actions Needed"** section on the main dashboard (§2.A) that
ranks the top open actions with counts and deep links into filtered Lifecycle Results.

---

## 2. Frontend — insights-rich, high-density (your explicit requirement)

**Design law for this feature: maximize information per pixel.** Do not enlarge cards. Reuse the existing
dark-zinc/teal system and the dense type scale already in `base.html`/`dashboard.html`
(`text-[10px]/[11px]`, `font-mono tabular-nums`, `tone_classes` macro, KPI grid to `xl:grid-cols-7`).

**Density rules to follow:**
- Tables, not cards, for the asset-level data; `text-xs`, `py-1.5` rows, sticky header, zebra via `odd:bg-zinc-900/30`.
- Multi-metric **cells**: pack several facts in one column (e.g. `vuln 12 · crit 3` as stacked mono lines).
- **Status as color chips**, not sentences — small pills via `tone_classes`; legend once at top.
- **Inline mini-bars / heat chips** for distributions (reuse `_bar_width_class`) instead of separate chart blocks.
- **Expandable rows** (details-on-demand) so the table stays compact but full detail is one click away.
- Full-bleed within `max-w-7xl`; use the existing 7-col KPI strip; avoid whitespace-heavy hero blocks.
- Client-side filter/sort/column-toggle on the results table so one dense page replaces many.

### New pages

**A. Lifecycle Dashboard (`/lifecycle`)** — single screen, dense, four bands:
0. **"Critical Actions Needed" strip (top, per locked decision):** compact ranked list of the highest-severity
   open findings (EOL/EOS now, critical-patch-missing, vulnerable-not-virtually-patched, stale reference),
   each = severity chip + count + one-line reason + deep link to filtered Results. Sourced from the
   `Notification`/findings tables (§1.6). Mirrored in the header notification badge/dropdown.
1. **KPI strip (7 tiles, reuse existing component):** Tracked Technologies · EOL/EOS Now · EOL ≤90d ·
   Critical Patch Missing · Vulnerable & Not Virtually Patched · Vulnerable but Virtually Protected · Unknown/Stale.
2. **Posture matrix (left, wide) + Findings breakdown (right):** rows = technology_type (OS/DB/middleware/app/appliance),
   columns = supported / EOL-soon / EOL-EOS / patch-missing / unknown, each cell = count + % heat chip linking to filtered results.
3. **Two compact panels:** *Virtual Patch Coverage* (server donut/bar: protected-prevent / detect-only / unprotected /
   no-agent) and *Scan Freshness* (fresh / stale / never).

The same "Critical Actions Needed" section is also added to the **main coverage dashboard** (`/`) so it's
visible without navigating, plus the header **notification badge + dropdown** on every page (`base.html`).

**B. Lifecycle Results (`/lifecycle/results`)** — the workhorse dense table:
Columns: Host · IP · Type · OS+build · DB/software (top, +N) · Lifecycle (chip) · EOL date (countdown) ·
Patch (chip) · CVEs (`crit/high` mono) · Virtual patch (chip: Protected-Prevent / Detect / None / N/A) ·
TM agent · Last scan · Risk. Sticky header, client filter bar (status/type/finding/search), column toggles,
CSV export button. Expandable row → CVE list with per-CVE virtual-patch status + matched rule IDs + evidence.

**C. Asset drill-down (`/lifecycle/asset/{id}`):** posture summary header (dense definition grid) +
three stacked tables: Detected Technologies (→ lifecycle match + EOL), Vulnerabilities (CVE/severity/missing-patch/
virtual-patch status), Applied IPS Rules (rule ID / mapped CVE / mode / updated).

**D. Technology Reference admin (`/lifecycle/technologies`):** dense editable table + CSV import; inline edit
of EOL/EOS/latest versions; `last_reviewed_at` + owner columns visible.

**Nav:** add a “Lifecycle” item to the header nav in `base.html` (after “Results”).

---

## 3. Build sequence (milestones)

1. ✅ **DONE** — `TechnologyLifecycle` table + endoflife.date seeding (hybrid attest model) + dense admin
   page (`/lifecycle/technologies`) + CSV import/export + nav. Verified live.
2. ✅ **DONE** — `AssetPosture` + `DetectedTechnology` models; OS parser (`app/lifecycle/detect.py`) for
   real Lansweeper short codes; **inventory-driven detection + scoped seeding** (`app/lifecycle/posture.py`):
   reference is now scoped to technologies actually in our assets (live: **292 generic → 9 real rows**),
   matched to reference with a basic lifecycle_status, wired into the engine after `build_coverage_results`.
   **Known limit:** Windows *desktop* ("Win 11"/"Win 10") is `indeterminate` — endoflife.date desktop
   cycles are feature-release specific (e.g. `11-24h2-e`) and Lansweeper's string lacks the release; revisit
   when Rapid7 fingerprints provide the build (milestone 3).
3. ✅ **DONE** — Rapid7 enrichment (`app/lifecycle/rapid7_enrich.py`), read from the run snapshot (zero
   extra API calls). Per matched asset: vuln severity counts (critical/severe/moderate), Rapid7 scan
   freshness/staleness, OS build, and **DB-server detection** (`parse_software_db`) → DetectedTechnology
   (DB) rows that feed scoped seeding + matching. Live run 30: **20 reference rows (9 OS + 11 DB)**,
   1840 assets enriched, surfaced EOL DBs (MariaDB 5.5, MongoDB 3.6, MySQL 5.5/5.6/8.0, PostgreSQL 11).
   **Key finding — per-CVE enumeration is impractical via live API** (~2000 vulns/asset × 2037 assets;
   many vulns carry no CVE). The per-(asset,CVE) virtual-patch join is therefore **report-driven in
   milestone 5**, not live paging. `missing_patch_count` deferred to that report too.
4. ✅ **DONE** — Trend Micro Workload Security IPS: client expands `/computers` + cursor-pages the
   full rule catalog (GET caps at 5000; assigned IDs reach 12083 → 9176 rules). `VirtualPatchRule`
   model + `tm_enrich.py` match Lansweeper→WS server by host/IP (coverage match often points at the
   XDR endpoint), fill AssetPosture tm_* + vp_status, write per-(asset,rule) VP rows w/ CVE/mode/
   updated-date. Live run 30: 262 servers matched, 99 prevent/159 detect, **513 CVEs virtually-patched
   (prevent)**, 874 detect-only, 16,953 VP rows.
5. ✅ **DONE** — `LifecycleFinding` model + `app/lifecycle/findings.py`. Per asset: lifecycle findings
   (eol/eos/eol_soon_30/60/90/unknown_version from detected techs + reference eos_date), the
   **compensating-control join** (asset-level: open crit/high + vp_status → vulnerable_virtually_patched
   vs vulnerable_not_virtually_patched), dynamic severity, and AssetPosture patch_status + risk_score +
   worst lifecycle_status. Live run 30: **3,141 findings** — 84 EOL, 6 EOS, **87 vulnerable-but-
   virtually-patched vs 1,753 exposed** (1,311 critical), 1,211 unknown (Win desktops). CVE-level
   precision = future Rapid7-report enhancement.
6. ✅ **DONE** — `app/lifecycle/dashboard.py` aggregations + 3 dense templates:
   **/lifecycle** (Critical Actions Needed strip, 7-tile KPI strip, posture matrix by tech-type,
   findings-by-severity bars, VP-coverage + scan-freshness panels), **/lifecycle/results** (dense
   filterable table: risk/host/ip/type/OS+build/lifecycle-chip/DBs/vulns C·H/VP-chip/patch-state,
   expandable rows, lifecycle+VP+finding filters, CSV export), **/lifecycle/asset/{id}** (posture
   summary + findings + detected techs + full applied IPS-rule table with CVE/mode/updated). Nav
   "Lifecycle" → dashboard with Dashboard/Results/Reference sub-tabs. Live-verified against run 30.
7. ✅ **DONE** — In-app notifications: `Notification` model + `app/lifecycle/notifications.py`
   (generated from findings after each run: EOL, exposed-critical, EOS, EOL≤30d, virtually-patched,
   stale-reference), header **bell + unread badge + dropdown** (JS-polled `/notifications`, dismiss /
   dismiss-all), wired into the pipeline. Lightweight **thread-based scheduler** (`app/scheduler/runner.py`,
   no new deps) — daily/weekly cadence in PKT, next-run computation, due-check that won't overlap an
   active run, OFF by default, started on app startup; compact **Automation card** on the dashboard to
   configure cadence/hour/weekday/tools. Live run 30 generated 4 notifications (2 critical/1 high/1 medium).

---

## 4. What I need from you (mostly resolved by the live investigation)
1. ✅ ~~TM schema~~ — **confirmed live** (§0.1). No longer a blocker.
2. ✅ ~~WS token scope~~ — confirmed: `/computers` (expand IPS/status) and `/intrusionpreventionrules` both return 200.
3. **Lansweeper software/DB data (open):** the current export has **no installed-software/DB/build columns**
   (§0.2). Either (a) accept DB/app versions coming **from Rapid7 fingerprints** (recommended, no extra Lansweeper
   work), or (b) provide a Lansweeper **software report / report-builder export** (or DB/API access) if you want
   Lansweeper as the software source too. **Which?**
4. **Lifecycle reference maintenance:** approve the hybrid endoflife.date + monthly-attestation model (§1.7)?
   And name the **owner** who attests.
5. Confirm EOL-soon windows (30/60/90) and alert destination (email / file / dashboard-only) for §1.6.
6. Confirm acceptable run duration / rate limits for per-asset Rapid7 vuln fetch over ~2000+ assets
   (or whether a nightly batch is fine).
7. **Probe scripts** `scripts/_probe_trendmicro.py`, `_analyze_trendmicro.py`, `_analyze_lansweeper_xlsx.py`
   are kept for re-validation. OK to keep, or move under a `scripts/investigation/` folder?
