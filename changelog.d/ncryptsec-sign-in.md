### Breaking changes

- `MarmotKitError` adds `InvalidEncryptedSecret`, `WrongPassphrase` and `UnsupportedEncryptionCost { log_n }`, and `MarmotStatus` appends `MARMOT_STATUS_INVALID_ENCRYPTED_SECRET` (141), `MARMOT_STATUS_WRONG_PASSPHRASE` (142) and `MARMOT_STATUS_UNSUPPORTED_ENCRYPTION_COST` (143); exhaustive host switches must handle them.

### Added

- Sign in with a NIP-49 `ncryptsec` backup plus passphrase instead of an nsec: `AccountHome::decrypt_ncryptsec` and the decrypted-backup import path in `marmot-account`, `AccountSetup::begin_encrypted_onboarding` and `MarmotAppRuntime::recover_incomplete_account_setup_encrypted` in `marmot-app`, `MarmotAppRuntime::login_encrypted` in `marmot-app`, `Marmot::{begin_encrypted_onboarding, login_encrypted, login_recovering_incomplete_setup_encrypted}` in `marmot-uniffi`, and `marmot_begin_encrypted_onboarding[_with_options]`, `marmot_login_encrypted` plus `marmot_login_recovering_incomplete_setup_encrypted` in `marmot-c`. Decryption runs off the async executor, the scrypt cost is bounded before any key derivation, and a backup that advertises weak (0x00) key handling imports with that byte preserved.

### Changed

- `login` (plain nsec, public-key identity and encrypted) and `begin_onboarding` (plain nsec and encrypted) now reject an account record stored under the identity's id that belongs to another key with `IdentityKeyMismatch` (`InvalidIdentity` in the UniFFI bindings) instead of reactivating it, restarting the other account's checkpoint, or failing with the previous `AccountExists`-style error.
