### Breaking changes

- Account SQLite schema advances to migration `0230_recovery_hot_path_indexes` (adding three partial hot-path indexes on `account_recovery_units`); databases upgraded to schema 230 cannot be opened by older binaries.

### Added

- Added read-only, range-bounded `SqliteAppStorage::transport_reconciliation_inventory_since` and `SqliteAppStorage::transport_reconciliation_inventory_in_range` queries for NIP-77 comparison and re-check planning.

### Changed

- Eliminated per-quantum SQLite write locks on read-only recovery budget, probe, and reconciliation-inventory lookups, added partial hot-path indexes on `account_recovery_units` (migration 0230), and removed the duplicate adapter live-count observation inside each recovery runner debt turn.
