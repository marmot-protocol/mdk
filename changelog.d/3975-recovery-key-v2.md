### Breaking changes

- `cgka_engine::recovery_key` and `marmot_session`: split recovery-key derivation/open APIs into explicit `recovery_public_key_v1`/`recovery_public_key_v2`, `open_with_recovery_key_v1`/`open_with_recovery_key_v2`, and `RECOVERY_V1_ENTROPY_LEN`/`RECOVERY_V2_ENTROPY_LEN` (`16` vs `32` bytes), replacing unversioned `RECOVERY_ENTROPY_LEN`, `derive_recovery_key_pair`, `recovery_public_key`, and `open_with_recovery_key`.
- `storage_sqlite`: changed `BackupHistorySource.recovery_public_key` from `[u8; 32]` to `Vec<u8>`, changed `SqliteAppStorage::retain_backup_restore_archives` to accept `&[u8]` (validated `1..=8192` bytes), and added SQLite migration `0246_widen_backup_recovery_keys` widening backup recovery-key columns across all six tables (`backup_recovery_key`, `backup_runs`, `backup_condemned_blobs`, `backup_schedule`, `backup_restore_catalog`, `app_event_imports`).
- `marmot_app`: changed `BackupHistoryAvailability.recovery_public_key` from `[u8; 32]` to `Vec<u8>`; `begin_recovery_words` (including UniFFI and C bindings) now generates 24 BIP-39 English words (`RecoveryKeyVersion::V2`) for new backup setup and recovery-word replacement while preserving legacy 12-word v1 support on restore and for existing 32-byte v1 roster keys.

### Added

- Implemented **Recovery Key v2** (`marmot#545`, `mdk#3975` PR 2.2b-2): 24-word BIP-39 recovery keys deriving `(kem_id = 0x647a, kdf_id = 0x0002, aead_id = 0x0003)` (`MLKEM768-X25519` + `HKDF-SHA384` + `ChaCha20Poly1305`) via `HKDF-SHA384` and `draft-ietf-hpke-pq` labeled `SHAKE256` `DeriveKeyPair`, encoded as tagged `0x02 || kem_id || kdf_id || aead_id || pk` (`1,223` bytes) independently of default MLS `supported_ciphersuites = [0x0001]` (`#3973`).
- Added `"v": 2` backup archive, head (`"marmot backup v2"`), and pointer (`HKDF-SHA384`, `"marmot backup pointer v2"` AAD) support in `marmot-app` alongside full legacy v1 retention and 12/24-word manual restore.
