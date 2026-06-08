# Enterprise AI Automation Implementation Plan

## 1. Product Vision

Transform the current Security Inventory Hub into a premium enterprise-grade, AI-powered security control coverage and automation platform.

The product should become the system organizations use to answer:

- Which business-critical assets exist?
- Which security controls should apply to each asset?
- Which tools are actually covering those assets?
- Which assets are missing EDR, SIEM, vulnerability scanning, PAM, or other required controls?
- What is the risk, who owns it, and what must happen next?
- Can audit evidence be generated automatically and defensibly?

The commercial positioning should be:

> AI-powered security coverage, compliance evidence, and remediation automation across enterprise assets.

This moves the app from a reconciliation utility into an operational platform for security, GRC, infrastructure, vulnerability management, SOC, and audit teams.

## 2. Current Starting Point

The codebase already contains important foundations:

- FastAPI backend with server-rendered UI.
- SQLite-backed SQLAlchemy data model.
- Trend Micro live API sync.
- Rapid7 / Nexpose JSON ingest.
- QRadar / SIEM CSV ingest.
- PAM XLS ingest.
- IT workbook reconciliation.
- Dashboard snapshots.
- CSV and workbook exports.
- Per-source sync state tracking.

The strongest existing capability is cross-tool asset coverage reconciliation. That should remain the product core.

## 3. Target Enterprise Architecture

### 3.1 Application Layers

Recommended long-term architecture:

1. Web/API layer
   - FastAPI REST APIs.
   - Server-rendered UI initially.
   - Optional React/Vue frontend later for richer workflows.

2. Domain service layer
   - Asset matching.
   - Reconciliation.
   - Risk scoring.
   - Compliance mapping.
   - Exception handling.
   - Ticket automation.

3. Connector layer
   - Trend Micro.
   - Rapid7 / InsightVM / Nexpose.
   - IBM QRadar.
   - PAM platform.
   - Lansweeper / CMDB.
   - ServiceNow.
   - Jira.
   - Microsoft Defender / CrowdStrike / Sentinel later.

4. Job and workflow layer
   - Scheduled syncs.
   - Background ingestion.
   - Evidence generation.
   - SLA monitoring.
   - Notification dispatch.

5. AI layer
   - Entity resolution.
   - Risk explanation.
   - Natural language query.
   - Executive summaries.
   - Remediation recommendation.
   - Audit narrative generation.

6. Data layer
   - PostgreSQL for production.
   - Object storage for evidence files.
   - Optional search/vector database for AI retrieval.
   - Audit log storage.

### 3.2 Production Infrastructure

Minimum enterprise deployment:

- Dockerized application.
- PostgreSQL instead of SQLite.
- Redis for background jobs and caching.
- Celery/RQ/Arq or FastAPI-native worker pattern for async jobs.
- Object storage for uploaded files, generated reports, and evidence packs.
- Reverse proxy with TLS.
- Centralized logs.
- Metrics and health checks.
- Environment-based configuration.

Recommended managed services:

- PostgreSQL: AWS RDS, Azure Database for PostgreSQL, or equivalent.
- Object storage: S3, Azure Blob, or equivalent.
- Secrets: AWS Secrets Manager, Azure Key Vault, HashiCorp Vault.
- Observability: Datadog, Grafana, Azure Monitor, CloudWatch, or OpenTelemetry stack.

## 4. Core Premium Capabilities

## 4.1 Unified Asset Graph

### Goal

Create a canonical asset model that represents the same real-world asset across many tools.

### Why Organizations Pay

Enterprise security teams waste significant time reconciling duplicate and inconsistent asset records. A trusted asset graph reduces manual investigation and improves control coverage accuracy.

### Implementation

Add canonical tables:

- `assets`
- `asset_identifiers`
- `asset_sources`
- `asset_relationships`
- `business_services`
- `asset_owners`
- `asset_tags`

Important identifiers:

- IP address.
- Hostname.
- FQDN.
- MAC address.
- Cloud instance ID.
- Agent ID.
- Serial number.
- CMDB CI ID.
- Application name.
- Business owner.

Matching should use deterministic and AI-assisted methods:

- Exact hostname match.
- Normalized hostname match.
- IP match.
- FQDN short-name match.
- Historical IP match.
- Source-specific agent ID match.
- AI confidence score for fuzzy cases.

Deliverables:

- Canonical asset profile page.
- Source evidence per asset.
- Confidence-based match explanation.
- Duplicate detection queue.

## 4.2 AI-Assisted Asset Matching

### Goal

Use AI to identify likely matches where traditional rules are insufficient.

### Use Cases

- `WB-PROD-APP01` in one source matches `wb-prod-app01.company.local` in another.
- An application workbook has a business name, but the tool has only hostname/IP.
- A server moved IP addresses between scans.
- A source has stale hostname but valid agent ID.

### Implementation

Start with a hybrid model:

1. Rule-based matching generates candidates.
2. AI ranks ambiguous candidates.
3. Human reviewer approves low-confidence matches.
4. Approved decisions train future deterministic rules.

Store:

- Match confidence.
- Match reason.
- Source fields used.
- Reviewer decision.
- Decision timestamp.

Example AI output:

```text
Likely match: confidence 87%
Reason: Hostname prefix, same subnet, same application owner, and matching server role.
Risk: IP address differs from latest Trend Micro record.
Recommended action: Verify current IP from CMDB before auto-linking.
```

## 4.3 Security Control Coverage Matrix

### Goal

Represent which controls are required for each asset and whether the controls are actually covered.

### Control Examples

- EDR/XDR installed and healthy.
- Vulnerability scanner coverage.
- SIEM log source exists and is active.
- PAM coverage for privileged access.
- Asset exists in CMDB.
- Backup coverage.
- Encryption requirement.
- Patch freshness.

### Implementation

Add tables:

- `controls`
- `control_requirements`
- `control_checks`
- `control_results`
- `control_evidence`
- `control_framework_mappings`

Example:

| Asset | Required Control | Source | Status |
| --- | --- | --- | --- |
| Payment API server | EDR healthy | Trend Micro | Pass |
| Payment API server | SIEM logging active | QRadar | Fail |
| Payment API server | Vulnerability scanned | Rapid7 | Pass |
| Payment API server | PAM onboarded | PAM | Unknown |

### Premium Value

This creates a board-level and audit-level answer to asset protection coverage.

## 4.4 Risk Scoring and Prioritization

### Goal

Prioritize issues by business risk, not raw count.

### Risk Inputs

- Business criticality.
- Environment: production vs development.
- Internet exposure.
- Data sensitivity.
- Missing security controls.
- Vulnerability severity.
- Exploitability.
- Asset owner.
- Past incident history.
- Exception status.
- Age of finding.

### Output

Each coverage gap should receive:

- Risk score.
- Severity.
- Explanation.
- Recommended owner.
- Recommended remediation.
- SLA due date.

Example:

```text
Critical: 10.20.1.15 is a production payment asset missing SIEM logging.
Reason: Critical application, production environment, privileged access observed, no QRadar log source match.
Recommended action: Onboard logs to QRadar and verify event ingestion within 3 business days.
```

## 4.5 AI Executive and Analyst Summaries

### Goal

Generate summaries for different audiences.

### Executive Summary

Plain language:

- Overall coverage.
- Top risks.
- Trend since last period.
- SLA exposure.
- Business impact.

### Analyst Summary

Technical:

- Missing controls.
- Failed matches.
- Evidence gaps.
- Recommended remediation.
- Queryable supporting records.

### Implementation

Use retrieval-augmented generation over:

- Current asset state.
- Reconciliation results.
- Historical trend.
- Control mappings.
- Exceptions.
- Ticket status.

All AI-generated summaries must include:

- Source data references.
- Generated timestamp.
- Warning if data is stale.
- Clear distinction between facts and recommendations.

## 4.6 Natural Language Security Assistant

### Goal

Allow users to ask questions about coverage, risk, compliance, and remediation.

Example questions:

- Which critical assets are missing EDR?
- Which PCI assets are not sending logs to QRadar?
- Show production servers with Rapid7 coverage but no PAM entry.
- Why is this application marked high risk?
- What changed since last week?
- Generate a remediation plan for all critical SIEM gaps.

### Safety Requirements

- Tenant-aware access control.
- Role-aware results.
- No secrets in prompts.
- Prompt injection protection for uploaded files.
- Audit log for all AI queries.
- Source citations for answers.

## 4.7 Automated Remediation Workflows

### Goal

Turn findings into tracked action.

### Integrations

- Jira.
- ServiceNow.
- Microsoft Teams.
- Slack.
- Email.

### Features

- Auto-create tickets for high-risk findings.
- Assign tickets using asset owner mapping.
- SLA based on severity.
- Deduplicate repeated findings.
- Reopen if a previously fixed control fails again.
- Auto-close after verification from source systems.

### Ticket Fields

- Asset.
- Control gap.
- Evidence.
- Severity.
- Risk explanation.
- Remediation steps.
- Due date.
- Owner.
- Source sync batch.

## 4.8 Exception and Risk Acceptance Management

### Goal

Handle legitimate exceptions without losing governance.

### Features

- Request exception.
- Assign approver.
- Add reason and compensating control.
- Add expiry date.
- Attach evidence.
- Periodic review.
- Auto-expire and re-open risk.
- Full audit history.

### Example Exceptions

- Decommissioning in progress.
- Appliance cannot run EDR.
- Isolated legacy system.
- Lab system out of production scope.
- Vendor-managed server.

## 4.9 Compliance and Audit Evidence Automation

### Goal

Produce audit-ready evidence packages automatically.

### Supported Frameworks

Start with mappings, not full legal compliance claims:

- ISO 27001.
- SOC 2.
- NIST CSF.
- CIS Controls.
- PCI DSS where relevant.

### Evidence Pack Contents

- Scope statement.
- Asset population.
- Control coverage summary.
- Failed controls.
- Exceptions.
- Sync history.
- Data source list.
- Evidence hashes.
- Exported detailed workbook.
- Generated audit narrative.

### Important Principle

The product should say:

> This evidence supports control validation.

Avoid claiming:

> This guarantees compliance.

Compliance approval remains the customer's responsibility.

## 4.10 Connector Marketplace

### Goal

Make integrations modular and sellable.

### Connector Types

1. Security coverage connectors
   - Trend Micro.
   - CrowdStrike.
   - Microsoft Defender.
   - SentinelOne.

2. Vulnerability connectors
   - Rapid7.
   - Tenable.
   - Qualys.

3. SIEM connectors
   - QRadar.
   - Splunk.
   - Microsoft Sentinel.

4. Asset source connectors
   - Lansweeper.
   - ServiceNow CMDB.
   - Active Directory.
   - Azure.
   - AWS.
   - GCP.

5. Workflow connectors
   - Jira.
   - ServiceNow.
   - Slack.
   - Teams.

### Implementation Pattern

Each connector should implement:

- Authentication.
- Test connection.
- Full sync.
- Incremental sync when possible.
- Normalization.
- Evidence metadata.
- Error handling.
- Rate limit handling.
- Source health status.

## 5. Enterprise Platform Requirements

## 5.1 Authentication and Authorization

Required for enterprise:

- Local admin bootstrap.
- SSO via OIDC/SAML.
- Azure AD / Entra ID.
- Okta.
- Role-based access control.
- Optional team-based data access.

Roles:

- Platform Admin.
- Security Admin.
- Security Analyst.
- GRC/Auditor.
- Application Owner.
- Executive Viewer.
- Connector Admin.

Permissions should control:

- Viewing assets.
- Managing connectors.
- Uploading data.
- Running scans/syncs.
- Creating exceptions.
- Approving exceptions.
- Exporting evidence.
- Using AI assistant.

## 5.2 Multi-Tenancy

If selling as SaaS, design for multi-tenancy early.

Options:

1. Shared database with `tenant_id`.
2. Separate schema per tenant.
3. Separate database per tenant.

Recommended initial enterprise-safe path:

- Add `tenant_id` to all major tables.
- Enforce tenant scoping at service/repository layer.
- Add tests for tenant isolation.
- Consider separate database for regulated customers later.

## 5.3 Audit Logging

Track all sensitive actions:

- Login.
- Connector credential changes.
- Data uploads.
- Sync runs.
- AI queries.
- Report exports.
- Exception approvals.
- Ticket creation.
- Role changes.
- Deletions.

Audit fields:

- Actor.
- Tenant.
- Action.
- Entity type.
- Entity ID.
- Before/after metadata where safe.
- Timestamp.
- IP/user agent.

## 5.4 Secrets Management

Never store API keys in plain `.env` for production.

Requirements:

- Encrypt connector credentials at rest.
- Rotate credentials.
- Mask secrets in UI and logs.
- Store secret references instead of raw values when using external vault.
- Record credential last updated timestamp.

## 5.5 Data Retention and Evidence Integrity

Evidence should be defensible.

Add:

- Immutable evidence snapshot records.
- Hash of uploaded/exported files.
- Collector version.
- Source query or endpoint.
- Sync status.
- Retention policy.
- Legal hold support later.

## 6. Data Model Roadmap

### Phase 1 Additions

- `organizations` or `tenants`
- `users`
- `roles`
- `permissions`
- `connectors`
- `connector_runs`
- `canonical_assets`
- `asset_identifiers`
- `asset_source_records`
- `control_definitions`
- `control_results`
- `risk_findings`
- `audit_logs`

### Phase 2 Additions

- `exceptions`
- `exception_approvals`
- `tickets`
- `ticket_events`
- `evidence_items`
- `evidence_packs`
- `frameworks`
- `framework_controls`
- `control_framework_mappings`
- `ai_interactions`
- `match_decisions`

### Phase 3 Additions

- `business_services`
- `ownership_groups`
- `sla_policies`
- `notification_rules`
- `saved_queries`
- `report_templates`
- `workflow_rules`

## 7. AI Architecture

## 7.1 AI Use Cases by Priority

Priority 1:

- Asset match explanation.
- Risk explanation.
- Executive summary.
- Remediation recommendation.

Priority 2:

- Natural language query over inventory.
- Audit narrative generation.
- Duplicate asset clustering.
- Owner recommendation.

Priority 3:

- Predictive risk.
- Anomaly detection.
- Auto-generated connector mappings.
- Policy-to-control mapping suggestions.

## 7.2 Recommended AI Design

Use AI only where it adds value:

- Do not use AI for deterministic checks.
- Use AI for summarization, fuzzy matching, explanation, and prioritization.
- Keep all final control pass/fail states explainable and traceable.

Architecture:

1. Structured data remains source of truth.
2. Retrieval layer fetches relevant rows.
3. AI generates explanation or recommendation.
4. Output is stored with references.
5. Human can accept, reject, or edit where needed.

## 7.3 AI Guardrails

Required:

- No secrets in prompts.
- Redact tokens and credentials.
- Restrict by user permissions.
- Store prompt/output audit logs.
- Include source references.
- Mark AI output as advisory.
- Use deterministic workflows for final approvals.

## 8. Implementation Phases

## Phase 0: Foundation Hardening

### Objective

Prepare the current app for scalable development.

### Work Items

- Split `app/main.py` into routers:
  - `dashboard.py`
  - `trend_micro.py`
  - `rapid7.py`
  - `siem.py`
  - `pam.py`
  - `reconciliation.py`
  - `reports.py`
- Introduce service/repository boundaries.
- Add Alembic migrations.
- Move from SQLite-only assumptions to PostgreSQL compatibility.
- Add structured logging.
- Add unit tests around parsing and reconciliation.
- Add integration tests for core routes.
- Add Dockerfile and docker-compose for local production-like setup.

### Success Criteria

- Existing behavior still works.
- App can run with PostgreSQL.
- Database changes use migrations.
- Core tests run in CI.

## Phase 1: Enterprise Data Foundation

### Objective

Create canonical data structures for assets, connectors, runs, evidence, and findings.

### Work Items

- Add connector registry.
- Add connector run history.
- Add canonical asset model.
- Normalize existing Trend Micro, Rapid7, SIEM, and PAM data into canonical assets.
- Add asset detail page.
- Add source record drill-down.
- Add data freshness indicators.
- Add audit log base table.

### Success Criteria

- One asset can show all known source records.
- User can see why an asset is considered covered or uncovered.
- All sync/ingest jobs produce run records.

## Phase 2: Coverage Matrix and Risk Engine

### Objective

Convert reconciliation results into control coverage and risk findings.

### Work Items

- Define initial control library:
  - EDR present.
  - EDR healthy.
  - Vulnerability scanner present.
  - SIEM logging present.
  - PAM onboarded.
- Build rule engine for control checks.
- Add risk scoring formula.
- Add risk findings table.
- Build prioritized remediation queue.
- Add finding status lifecycle:
  - Open.
  - In Progress.
  - Exception Requested.
  - Accepted Risk.
  - Resolved.
  - Reopened.

### Success Criteria

- The dashboard shows risk-ranked gaps.
- Every high-risk finding has reason and evidence.
- Findings update after new syncs.

## Phase 3: Workflow Automation

### Objective

Make findings actionable.

### Work Items

- Add owner assignment.
- Add SLA policies.
- Add manual status updates.
- Add exception workflow.
- Add ticket export initially.
- Add Jira integration.
- Add ServiceNow integration.
- Add Teams/Slack/email notifications.

### Success Criteria

- High-risk findings can create tickets.
- Exceptions require approval and expiry.
- Resolved findings can auto-close after source verification.

## Phase 4: AI-Powered Experience

### Objective

Add AI features that reduce analysis and reporting time.

### Work Items

- AI match explanation.
- AI risk explanation.
- AI executive summary.
- AI remediation recommendation.
- Natural language assistant over authorized data.
- AI-generated audit narrative.
- Prompt and response audit logs.

### Success Criteria

- Users can ask coverage questions in natural language.
- AI answers include source references.
- Executive summaries can be generated from live posture.
- AI does not make irreversible workflow decisions automatically.

## Phase 5: Compliance and Evidence Packs

### Objective

Package evidence for audit and compliance workflows.

### Work Items

- Add framework/control mapping.
- Add evidence item model.
- Add evidence pack generator.
- Add PDF/Excel export.
- Add audit-friendly README generation.
- Add historical evidence retention.
- Add report templates.

### Success Criteria

- User can generate a control evidence pack for a time period.
- Evidence includes source, timestamp, and hash.
- Reports can be used by audit/GRC teams without manual spreadsheet assembly.

## Phase 6: Enterprise Scale and SaaS Readiness

### Objective

Prepare for real enterprise customers.

### Work Items

- SSO via OIDC/SAML.
- RBAC.
- Tenant isolation.
- Encrypted connector secrets.
- Admin console.
- Usage analytics.
- Rate limiting.
- Backup/restore process.
- Performance optimization.
- Security hardening.
- Deployment automation.

### Success Criteria

- Product is deployable for a customer pilot.
- Access is controlled.
- Tenant data is isolated.
- Audit logs exist for sensitive operations.
- Operational dashboards show health.

## 9. Suggested MVP Scope

The first sellable MVP should not try to do everything.

Recommended MVP:

1. PostgreSQL-ready deployment.
2. Canonical asset inventory.
3. Trend Micro, Rapid7, SIEM, and PAM normalized into one asset view.
4. Security coverage matrix.
5. Risk-ranked gap dashboard.
6. Excel/PDF executive report.
7. Exception workflow.
8. Jira or ServiceNow ticket creation.
9. AI executive summary.
10. AI remediation explanation.

This is enough to run pilots with security and GRC teams.

## 10. Premium Differentiators

Organizations should pay because the product provides:

- A single answer for security tool coverage.
- Reduced manual reconciliation effort.
- Faster audit evidence collection.
- Risk-based prioritization.
- Automated remediation tracking.
- Cross-tool visibility.
- AI-generated explanations for executives and analysts.
- Defensible history of evidence, exceptions, and decisions.

The most important differentiator:

> It does not just show assets. It proves whether required security controls are actually operating across those assets.

## 11. Technical Debt to Address Early

Current areas to improve before scaling:

- `app/main.py` is too large and should be split into routers/services.
- SQLite migration helpers should be replaced with Alembic migrations.
- Production configuration should not rely only on `.env`.
- Authentication is missing.
- Authorization is missing.
- Background jobs are needed for long-running syncs.
- Uploaded files and generated reports need durable storage.
- Secrets need encryption and vault support.
- Tests should be added around parsers, match logic, and reconciliation.
- Connector errors should be standardized.

## 12. Security Requirements

Minimum requirements before enterprise pilot:

- SSO or strong local authentication.
- RBAC.
- Encrypted secrets.
- Audit logging.
- Secure file upload validation.
- File size limits.
- Malware scanning for uploads if possible.
- CSRF protection for form actions.
- Secure headers.
- TLS-only deployment.
- Least-privilege connector credentials.
- No secrets in logs.
- Dependency scanning.
- SAST and DAST in CI/CD.

## 13. DAST and SAST Integration

Security testing should become part of the product delivery pipeline.

SAST:

- Continue using Semgrep.
- Add dependency scanning.
- Add secret scanning.
- Run on pull requests.

DAST:

- Run OWASP ZAP against a staging deployment.
- Use authenticated scan for protected routes.
- Keep active destructive tests out of production.
- Track findings as security backlog.

Recommended cadence:

- SAST on every PR.
- Dependency scan daily or on PR.
- Secret scan on PR.
- DAST nightly against staging.
- Deeper DAST before release.

## 14. Customer-Facing Packaging

### Starter

- Manual upload workflows.
- Basic reconciliation.
- Dashboard.
- CSV/Excel exports.

### Professional

- Scheduled connectors.
- Risk scoring.
- Exception management.
- Ticket integration.
- Trend reporting.

### Enterprise

- SSO/RBAC.
- AI assistant.
- AI executive summaries.
- Compliance evidence packs.
- ServiceNow/Jira automation.
- Multi-tenant support.
- Custom connectors.
- Advanced audit logs.
- Premium support.

## 15. Suggested Delivery Timeline

### Month 1

- Refactor app structure.
- Add tests.
- Add PostgreSQL and Alembic.
- Add connector run history.

### Month 2

- Build canonical asset model.
- Normalize existing sources into unified asset view.
- Add asset profile page.
- Add coverage matrix prototype.

### Month 3

- Add risk scoring.
- Add findings queue.
- Add exception workflow.
- Add executive report export.

### Month 4

- Add Jira/ServiceNow integration.
- Add scheduled syncs.
- Add background job processing.
- Add audit logs.

### Month 5

- Add AI executive summaries.
- Add AI remediation recommendations.
- Add AI match explanations.
- Add prompt audit logging.

### Month 6

- Add SSO/RBAC.
- Add evidence packs.
- Harden security.
- Prepare enterprise pilot deployment.

## 16. Key Metrics

Product success metrics:

- Hours saved per reconciliation cycle.
- Number of automatically detected control gaps.
- Percentage of assets with verified control coverage.
- Mean time to remediate coverage gaps.
- Number of audit evidence items auto-generated.
- Reduction in manually maintained spreadsheets.
- Number of stale or orphaned assets detected.

Commercial metrics:

- Pilot conversion rate.
- Time to first value.
- Number of connected tools per customer.
- Monthly active analysts.
- Evidence packs generated.
- Tickets created and auto-closed.

## 17. Recommended Immediate Next Steps

1. Decide MVP customer persona:
   - Security operations.
   - GRC/audit.
   - Vulnerability management.
   - Infrastructure risk.

2. Refactor current app into maintainable modules.

3. Add PostgreSQL and Alembic.

4. Add canonical asset model.

5. Build the first coverage matrix from existing data.

6. Add risk-ranked findings.

7. Add one workflow integration, preferably Jira or ServiceNow.

8. Add AI summaries after structured data is stable.

Do AI after the data model is strong. The enterprise value depends on trustworthy source data, traceable evidence, and explainable findings.
