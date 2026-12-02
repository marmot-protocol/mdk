### Breaking changes

- Removed the unused Gen-2 transport reconciliation cursor methods (`transport_reconciliation_replay_cursor`, `advance_transport_reconciliation_replay_cursor`, `transport_reconciliation_route_cursor`, and `advance_transport_reconciliation_route_cursor`) from `SqliteAppStorage` (SQLite schema tables and historical migrations are unchanged).
- Added `newly_covered_seconds: u64` to `RecoveryStaged` so callers staging a recovery slice receive the newly covered second count directly from the same transaction instead of running extra coverage-range reads.

### Changed

- Replaced per-unit point query loops in `SqliteAppStorage::recovery_unit_debts` and `SqliteAppStorage::recovery_recheck_owed_seconds` with constant-count bulk scans joined in memory, eliminating hundreds of per-survey SQLite statements on multi-group accounts.
