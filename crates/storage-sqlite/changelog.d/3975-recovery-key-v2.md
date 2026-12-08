### Breaking changes

- Changed `BackupHistorySource.recovery_public_key` from `[u8; 32]` to `Vec<u8>` and changed `SqliteAppStorage::retain_backup_restore_archives` key parameter from `&[u8; 32]` to `&[u8]` (validated `1..=8192` bytes).

### Added

- Added migration `0246_widen_backup_recovery_keys` widening recovery public key length bounds to `BETWEEN 1 AND 8192` across `backup_recovery_key`, `backup_runs`, `backup_condemned_blobs`, `backup_schedule`, `backup_restore_catalog`, and `app_event_imports` (`#3975`).
