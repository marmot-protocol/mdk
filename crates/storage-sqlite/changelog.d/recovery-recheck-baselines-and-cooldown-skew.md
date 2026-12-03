### Breaking changes

- Added `recheck_cooldown_skew_seconds: u64` to `RecoveryUnitPolicy` so callers configure the clock-skew margin subtracted from `cooldown_since` when a long relay cooldown ends and scopes post-cooldown re-checks. Struct literals constructing `RecoveryUnitPolicy` must set it.

### Added

- Added `SqliteAppStorage::seed_recovery_recheck_baselines` to batch-seed initial `recheck_completed_at_seconds = Some(now_seconds)` baselines via `INSERT OR IGNORE` in a single transaction without ever overwriting existing `NULL` or completed rows.
- Added `SqliteAppStorage::ensure_recovery_units_for_repair` to materialize missing `(route, relay)` rows with `recheck_completed_at_seconds = NULL` before explicit repair rearms all units.

### Changed

- Updated `begin_recovery_unit_attempt` and `settle_recovery_unit_saturated` to seed newly created `account_recovery_units` rows with `recheck_completed_at_seconds = Some(now_seconds)` via `INSERT OR IGNORE`, while explicit re-check arming paths (`make_recovery_recheck_due` with a named relay, `settle_recovery_recheck`, `record_recovery_recheck`) continue inserting `NULL`.
- Scoped post-cooldown re-check re-arming (`cooldown_ended_tx`) to `[cooldown_since - recheck_cooldown_skew_seconds, now]` instead of resetting completed units to the full 30-day retention floor, while preserving older in-progress resume positions (`MIN(recheck_position_seconds, from)`) and already-due full passes (`(NULL, NULL)`).
