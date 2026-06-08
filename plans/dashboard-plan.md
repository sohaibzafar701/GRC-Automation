## Dashboard Goal
The dashboard should answer three questions immediately:

1. **How complete is our security coverage?**
2. **Where are the biggest gaps?**
3. **What changed since the last run?**

It should not just show counts. It should guide action.

The dashboard should be dense, but not noisy. Think: executive summary at the top, operational detail below, drill-down links everywhere.

## Page Structure
Recommended layout:

```text
Coverage Dashboard
├── Header / Run Status
├── Executive KPI Strip
├── Coverage Matrix
├── Gap Priority Panel
├── Tool Health Panel
├── Asset Risk Segments
├── Change Since Last Run
├── Data Quality Insights
└── Action Queues
```

## 1. Header / Run Status
At the top, show current data freshness.

Content:

```text
Inventory Coverage Dashboard
Last run: 02 Jun 2026, 11:45 AM
Run status: Success / Partial / Failed
Duration: 4m 22s
Next run: 02 Jun 2026, 3:45 PM
Trigger: Scheduled / Manual
```

Actions:

```text
Run Now
View Run History
Settings
Export
```

If a run is partial, show a compact warning:

```text
Partial run: QRadar collector failed, results shown from previous successful QRadar snapshot.
```

This is important because dashboard trust depends on knowing data freshness.

## 2. Executive KPI Strip
Use 5 to 7 compact cards across the top.

Recommended KPIs:

```text
Total Lansweeper Assets
Overall Coverage Score
Fully Covered Assets
Partially Covered Assets
Uncovered Assets
Critical Gaps
Data Quality Issues
```

Example:

```text
Total Assets: 12,430
Overall Coverage: 87%
Fully Covered: 8,920
Partial: 2,810
Uncovered: 700
Critical Gaps: 143
Data Issues: 312
```

Each KPI should have:

```text
current value
percentage
change from previous run
small trend indicator
click-through filter
```

Avoid large charts here. The top row should be scan-friendly.

## 3. Coverage Matrix
This should be the central panel.

Rows:

```text
All Assets
Servers
Endpoints
Network Devices
Unknown Type
```

Columns:

```text
Trend Micro
Rapid7
QRadar
PAM
All Tools
Missing Any
```

Each cell should show:

```text
covered count
coverage percentage
delta since previous run
```

Example:

```text
Servers | Trend Micro 92% | Rapid7 84% | QRadar 78% | PAM 64%
```

Color logic:

```text
Green: >= 95%
Yellow: 85-94%
Orange: 70-84%
Red: < 70%
Gray: no applicable data
```

This gives more insight than separate charts because users can compare tool coverage by asset type in one view.

## 4. Gap Priority Panel
This is where the dashboard becomes useful.

Show the highest priority missing coverage groups:

```text
143 servers missing Trend Micro
92 internet-facing assets missing Rapid7
71 privileged servers missing PAM
56 production servers missing QRadar
33 assets missing all tools
```

Each row should include:

```text
gap type
asset count
business/technical reason
primary action
```

Example:

```text
Servers missing Trend Micro
143 assets
Endpoint protection gap on server estate
View Assets
```

This panel should be rule-based initially, not AI-based.

Priority order should consider:

```text
asset_type
server vs endpoint
criticality if available
internet-facing if available
missing security tools count
last_seen freshness
```

## 5. Tool Health Panel
Coverage is useless if source data is stale.

Show one compact card per source:

```text
Lansweeper
Trend Micro
Rapid7
QRadar
PAM
```

Each card:

```text
status: healthy / stale / failed / disabled
last successful fetch
records collected
normalized assets
collector duration
error if failed
```

Example:

```text
Lansweeper
Healthy
12,430 records
Last fetch: 11:45 AM
```

If one collector failed, make it visible but not overwhelming.

## 6. Asset Risk Segments
Use small segmented panels to show where gaps are concentrated.

Useful breakdowns:

```text
Coverage by Asset Type
Coverage by Operating System
Coverage by Domain
Coverage by Site/Location
Coverage by Server vs Endpoint
Coverage by Last Seen Age
```

Do not put six big charts. Use compact horizontal bars or mini tables.

Example:

```text
Lowest Coverage Segments
Windows Server 2012       61%
Unknown OS                58%
Branch Office Assets      72%
Assets not seen > 30 days 49%
```

This gives actionable knowledge without consuming the whole screen.

## 7. Change Since Last Run
This should answer: “What changed?”

Show:

```text
New Lansweeper assets
Removed assets
Coverage improved
Coverage degraded
New critical gaps
Resolved gaps
```

Example:

```text
+84 new assets discovered
+31 newly covered by Trend Micro
-12 lost Rapid7 coverage
+9 new assets missing all tools
```

This should be small but prominent. It tells the team whether things are improving.

## 8. Data Quality Insights
Matching depends on data quality, so surface problems.

Show counts for:

```text
Assets missing hostname
Assets missing IP
Duplicate hostnames
Duplicate IPs
Unknown asset type
Conflicting OS values
Stale Lansweeper records
Weak matches only
```

Example:

```text
Data Quality
312 assets need attention
89 missing IP
44 duplicate hostnames
71 weak matches
```

This prevents users from blindly trusting bad coverage results.

## 9. Action Queues
At the bottom or right side, show filtered queues.

Recommended queues:

```text
Missing Trend Micro
Missing Rapid7
Missing QRadar
Missing PAM
Missing Multiple Tools
Weak Match Review
Data Quality Review
```

Each queue should show:

```text
count
severity
top 3 examples
view all link
```

This makes the dashboard operational, not just informational.

## Recommended First Screen Layout
For a 1920x1080 screen:

```text
[Header: Run status + actions]

[KPI] [KPI] [KPI] [KPI] [KPI] [KPI]

[Coverage Matrix - 60% width] [Gap Priority Panel - 40% width]

[Tool Health - full width compact cards]

[Lowest Coverage Segments - 50%] [Change Since Last Run - 50%]

[Data Quality - 50%] [Action Queues - 50%]
```

This avoids oversizing. The biggest component is the matrix because it gives the most information per pixel.

## Dashboard Drilldowns
Every metric should be clickable.

Examples:

```text
Click “143 servers missing Trend Micro”
→ Coverage Results filtered by:
asset_type=server
missing_tool=trendmicro
```

```text
Click “Weak matches”
→ Match Review page filtered by confidence=low
```

```text
Click “Rapid7 84%”
→ Assets baseline with Rapid7 match status
```

The dashboard should be an entry point, not the final destination.

## MVP Dashboard
For the first implementation, build only the most valuable parts:

1. Header run status
2. KPI strip
3. Coverage matrix
4. Gap priority panel
5. Tool health panel
6. Basic action queues

Leave these for phase 2:

```text
change since last run
lowest coverage segments
data quality insights
trend charts
```

## Data Needed
The dashboard should be backed by precomputed summary data after each run, not heavy live calculations on every page load.

Create summary structures like:

```text
coverage_run_summary
tool_coverage_summary
asset_type_coverage_summary
gap_priority_summary
collector_health_summary
```

This keeps the dashboard fast and reliable.

## Final Recommendation
Make the dashboard **matrix-first and action-oriented**.

Do not lead with big pie charts. They look nice but waste space and hide detail.

The best dashboard for this platform is:

```text
KPI strip for status
Coverage matrix for knowledge
Gap priority list for action
Tool health for trust
Drilldowns for investigation
```

That gives leadership the summary and gives engineers the next action from the same screen.