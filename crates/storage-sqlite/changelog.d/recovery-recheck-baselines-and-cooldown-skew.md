### Breaking changes

- Added `recheck_interval_seconds: u64` and `recheck_cooldown_skew_seconds: u64` to `RecoveryUnitPolicy` so callers configure both the periodic full-pass cadence (used to promote already-overdue units directly to a full pass when a long relay cooldown ends) and the clock-skew margin subtracted from `cooldown_since` when scoping post-cooldown re-checks. Struct literals constructing `RecoveryUnitPolicy` must set them.

### Added

- Added `SqliteAppStorage::seed_recovery_recheck_baselines` to batch-seed initial `recheck_completed_at_seconds = Some(now_seconds)` baselines via `INSERT OR IGNORE` in a single transaction without ever overwriting existing `NULL` or completed rows.
- Added `SqliteAppStorage::ensure_recovery_units_for_repair` to materialize missing `(route, relay)` rows with `recheck_completed_at_seconds = NULL` before explicit repair rearms all units or starts debt attempts for routes joining mid-repair.

### Changed

- Updated `begin_recovery_unit_attempt` and `settle_recovery_unit_saturated` to seed newly created `account_recovery_units` rows with `recheck_completed_at_seconds = Some(now_seconds)` via `INSERT OR IGNORE`, while explicit re-check paths (`settle_recovery_recheck`, `record_recovery_recheck`) continue inserting `NULL`.
- Updated `make_recovery_recheck_due` to create a missing `(route, relay)` row with `recheck_completed_at_seconds = NULL` when `relay` is named, and to preserve `recheck_completed_at_seconds` when `from_seconds` is `Some(_)` so completing a scoped pass keeps the full-pass deadline intact.
- Scoped post-cooldown re-check re-arming (`cooldown_ended_tx`) to `[cooldown_since - recheck_cooldown_skew_seconds, now]` while preserving `recheck_completed_at_seconds` on not-yet-overdue units (so completing scoped passes in `record_recovery_recheck` never postpones the next full periodic pass), promoting already-overdue units directly to `(NULL, NULL)`, and preserving older in-progress resume positions (`MIN(recheck_position_seconds, from)`) and already-due full passes (`(NULL, NULL)`).
