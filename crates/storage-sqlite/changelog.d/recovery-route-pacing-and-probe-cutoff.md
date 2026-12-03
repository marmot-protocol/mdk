### Breaking changes

- Added account-database schema migration `0236_recovery_route_pacing` creating the `WITHOUT ROWID` tables `account_recovery_route_budget` and `account_recovery_route_pacing` for durable per-route slow-group pacing and rolling-hour route budgets. Older binaries refuse schema version 236; schema downgrade is not supported.
- Added `max_broken_probes`, `slow_route_demote_streak`, `slow_route_backoff_streak`, `slow_route_backoff_base_seconds`, `slow_route_backoff_cap_seconds`, `max_route_attempts_per_hour`, and `max_route_event_bytes_per_hour` to `RecoveryUnitPolicy`. Struct literals constructing `RecoveryUnitPolicy` must set these fields.
- Updated `SqliteAppStorage::arm_due_recovery_probes(now_seconds, max_broken_probes)` and `SqliteAppStorage::pending_recovery_probes(max_broken_probes)` to accept the finite broken-unit probe cap (`backoff_step <= max_broken_probes`).

### Added

- Added `RecoveryRoutePacing`, `RecoveryRoutePacingUpdate` (`Unchanged`, `DemoteOnly`, `Slow`, `Reset`), and `RecoveryRouteSchedule` plus `SqliteAppStorage::settle_recovery_unit_with_pacing`, `settle_recovery_recheck_with_pacing`, `charge_recovery_batch_bytes`, `clear_recovery_route_pacing_and_budget`, `recovery_route_schedule`, and constant-statement (2 SQL statements) bulk `recovery_route_schedules`. Per-route attempts, event bytes, and slow pacing update inside existing begin/stage/settle transactions with `Inbox` exempt, prune alongside `account_recovery_budget`, and clear on `rearm_all_recovery_units`, `clear_recovery_route_pacing_and_budget`, `forget_group_local`, and ended-route `retire_gone_recovery_units`.
- Added `SqliteAppStorage::recovery_given_up_epoch_gaps` and `SqliteAppStorage::recovery_epoch_gap_given_up` to identify parked (`exhausted = 1` / `parked_at_ms IS NOT NULL`) and user-dismissed (`retired = 1`) Gen-3 epoch-gap rows.

### Changed

- Probing `Broken` units (`state = Broken`, `probe = 1`) that settle `Unreachable` or `RateLimited` now re-park under the same park revision and increment `backoff_step` (alongside updating relay `unreachable_streak` / cooldown) so permanently offline or rate-limiting relays hit `max_broken_probes` instead of probing indefinitely, while `Unanswered` and `LocalFailure` continue preserving the probe grant.

### Fixed

- Re-arm orphaned `Broken` units (`state = 1`) back to `Active` inside `prune_spans_tx` once retention pruning deletes their last remaining `PARKED_SPAN` row, eliminating phantom timed probes on empty debt.
