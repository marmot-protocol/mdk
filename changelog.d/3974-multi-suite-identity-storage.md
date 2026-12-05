### Breaking changes

- Keyed `cgka-traits`'s `MaintenanceStorage::{key_package_lifecycle, put_key_package_lifecycle}` and `AccountDeviceHistoryKeyStorage::account_device_history_key` by `ciphersuite: u16`, with SQLite schema migration `0239` rebuilding `cgka_key_package_lifecycle` (primary key `ciphersuite`) and `cgka_account_device_history_keys` (primary key `(marmot_identity, ciphersuite)`); Rust storage callers and trait implementations must pass the ciphersuite wire ID (#3974).

### Changed

- Extended `AccountDeviceSignerBinding` with backward-compatible per-`SignatureScheme` signing key and per-`Ciphersuite` kind-450 proof maps alongside `cgka-engine`'s lazy multi-suite `Identity` API, allowed per-`(marmot_identity, ciphersuite)` history keys to coexist independently across ciphersuites instead of refusing cross-suite rows, and audited 48-byte `SHA-384` `KeyPackageRef` (`i` tag) handling across engine, storage, session, peeler, adapter, directory, and app layers while keeping existing single-ciphersuite callers on `0x0001` (#3974).
