### Breaking changes

- Account SQLite schema migration `0233_drop_gen2_recovery_tables` drops the retired Gen-2
  recovery tables (`account_recovery_scopes`, `account_recovery_obligations`,
  `account_recovery_state`, `account_recovery_comparison`, `account_recovery_conversion_counts`,
  `account_recovery_conversion`) and removes the Gen-2-to-Gen-3 conversion code path; older
  binaries refuse schema 233 and downgrade is not supported. Before dropping the tables,
  unconverted pre-0.15 databases preserve live delivery-loss evidence and pending explicit
  history repairs into Gen-3 state, while legacy Gen-2 parked/dismissed/known-event/maintenance
  obligations (including parked known-event notices) are retired.

### Added

- Bounded TLA+ safety and liveness model for Gen-3 inbound history recovery
  (`formal/liveness/InboundRecovery.tla` and `formal/liveness/verify_inbound_recovery.py`, wired
  into `just tla-liveness`), verifying coverage certification, bounded epoch-gap visits, unit
  failure caps, crash/restart resumption, and progressive uncover/parking liveness with 8
  sensitivity mutants and 4 reachability witnesses.

### Changed

- Consolidated `RecoveryRunner` backoff tables, live-tail/repair bounds, transactional settle/rearm
  writes, and `marmot-session` recipient-challenge hold evaluation onto shared helpers.

### Fixed

- Migration `0233_drop_gen2_recovery_tables` cleans up any pre-PR-#3877 leaked group-route recovery
  rows and orphaned group recovery rows across Gen-3 ledger tables, advancing
  `account_recovery_coverage_uncover_state.pruned_through` and pruning relays referenced solely by
  leaked rows.
- Post-begin `debt_turn` failures in `RecoveryRunner` now refund the open unit/re-check attempt as
  `Unanswered` instead of leaving an unsettled attempt open until runner stop.
- Multi-step `RecoveryRunner` settle, reconnect, and explicit repair re-arm storage writes now run
  atomically inside `SqliteAppStorage::with_transaction`.
