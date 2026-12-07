### Breaking changes

- Changed `BackupHistoryAvailability.recovery_public_key` from `[u8; 32]` to `Vec<u8>`; `begin_recovery_words` now generates 24 BIP-39 English words (`RecoveryKeyVersion::V2`) when backups are newly enabled or recovery words are replaced (`#3975`).

### Added

- Support Recovery Key v2 (`"v": 2` backup archives, heads, and `HKDF-SHA384` / `"marmot backup pointer v2"` pointers) while retaining legacy `"v": 1` writing for unreplaced 32-byte v1 roster keys and accepting both 24-word v2 and 12-word v1 phrases in `begin_backup_restore` (`marmot#545`).
