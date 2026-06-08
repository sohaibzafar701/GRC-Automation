
Pull only fields we need: hostname, FQDN, IPs, MACs, serial number, asset type, OS, state, last seen, owner/location.

Build a read-only SQL connector against the Lansweeper on-prem database.

Lansweeper Classic stores data in Microsoft SQL Server / SQL LocalDB. Their docs confirm database documentation is available inside Lansweeper under:

Reports -> Database Documentation

The key table family is tbl*, with tblAssets being the core asset table.

Flow:

Lansweeper SQL DB -> Read-only SQL View/Query -> Our Tool -> Normalized Inventory Batch -> Existing Reconciliation

This is practical and enterprise-grade if done with controls:

Create a dedicated read-only SQL user.
Prefer a Lansweeper-owned/custom SQL view or report query exposing only required columns.
Never write to Lansweeper DB.
Pull only fields we need: hostname, FQDN, IPs, MACs, serial number, asset type, OS, state, last seen, owner/location.
Store imported assets in our own DB as a frozen inventory batch.
Keep audit logs: sync time, row count, failed rows, source.
Run scheduled syncs instead of manual Excel import.
Relevant doc:

Access Lansweeper database documentation