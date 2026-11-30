### Breaking changes

- Account SQLite schema advances to migration `0230_recovery_hot_path_indexes` (adding partial indexes `account_recovery_units_pending_probes`, `account_recovery_units_broken`, and `account_recovery_units_saturated` on `account_recovery_units`); databases upgraded to schema 230 cannot be opened by older binaries.

### Added

- Added read-only, range-bounded `SqliteAppStorage::transport_reconciliation_inventory_since` and `SqliteAppStorage::transport_reconciliation_inventory_in_range`.

### Changed

- Made `recovery_account_usage`, `recovery_account_paused_until`, and non-due `arm_due_recovery_probes` strictly read-only, and added an empty-table fast path to `recovery_coverage_newest_released`.
