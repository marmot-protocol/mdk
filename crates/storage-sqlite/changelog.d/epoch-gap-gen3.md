### Breaking changes

- Schema migration `0232_epoch_gap_gen3` introduces `account_recovery_epoch_gaps`, migrates
  `account_recovery_obligations` rows with `cause = 1` joined with `account_recovery_epoch_gap_retries`,
  deletes `cause = 1` rows from `account_recovery_obligations`, and drops
  `account_recovery_epoch_gap_retries`, `app_epoch_stall_evidence`, and
  `app_group_recovery_failures`. Older binaries refuse schema 232; downgrade is not supported.
- Removed the dead Gen-1 recovery-health storage APIs (`StoredEpochStallEvidence`,
  `record_epoch_stall_evidence`, `epoch_stall_evidence`, `clear_recovery_failure`,
  `automatic_recovery_failed`).

### Added

- Native Gen-3 epoch-gap storage types and scoped visit APIs (`RecoveryEpochGap`,
  `RecoveryEpochGapScope`, `recovery_epoch_gaps`, `recovery_epoch_gap`,
  `begin_recovery_epoch_gap_retry_scoped`) that uncover only the caller-specified required relays
  from a bounded floor without touching best-effort relays.

### Fixed

- Releasing a receipt for a group with an already-exhausted epoch gap preserves its parked state
  instead of un-parking and re-parking its `HistoryNotice`.
- Group deletion and local wipe (`delete_group_tx`, `forget_group_local_data`) purge
  `account_recovery_epoch_gaps` alongside other group recovery state.
