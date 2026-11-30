### Breaking changes

- Schema migration `0233_drop_gen2_recovery_tables` drops the retired Gen-2 recovery tables
  (`account_recovery_scopes`, `account_recovery_obligations`, `account_recovery_state`,
  `account_recovery_comparison`, `account_recovery_conversion_counts`,
  `account_recovery_conversion`) and performs a one-shot cleanup of pre-PR-#3877 leaked
  group-route and orphaned-group recovery rows. Before dropping the tables, unconverted
  pre-0.15 databases preserve live delivery-loss evidence and pending explicit history repairs
  into Gen-3 state, while legacy Gen-2 parked/dismissed/known-event/maintenance obligations
  (including parked known-event notices) are retired. Older binaries refuse schema 233;
  downgrade is not supported.
- Removed the Gen-2 recovery-obligation storage and conversion APIs (`convert_recovery_obligations`,
  `recovery_conversion_pending`, `RecoveryConversionInput`, `RecoveryConversionReport`,
  `RecoveryConversionRoute`, `RecoveryConvertedObligations`, and legacy Gen-2 obligation/scope
  CRUD methods), replacing conversion with direct `import_recovery_loss_to_ledger`
  (`RecoveryLossImportInput`, `RecoveryLossImportRoute`).

### Added

- `SqliteAppStorage::with_transaction` so multi-step app storage writes commit or roll back
  atomically on the shared account connection.
