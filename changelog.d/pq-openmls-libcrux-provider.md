### Breaking changes

- Upgraded `storage-sqlite`'s public `rusqlite` dependency from `0.40` to `0.41` (`CloseableConnection::new`, `open_hardened_sqlcipher`, and `ConnectionGuard`); Rust callers must update to `rusqlite 0.41` and `&mut Connection` hook/trace registrations.

### Changed

- Isolated `cgka-engine`'s OpenMLS crypto backend behind a single internal `provider` boundary (`EngineCrypto` / `new_crypto()`), retaining `openmls_rust_crypto::RustCrypto` in production while adding dev-only cross-provider PQ KAT coverage (`openmls_libcrux_crypto` vs `openmls_rust_crypto` on `0x0052`, `0x0051`, `0x0907`) and preserving strict `0x0001` production gating.
- Updated OpenMLS to `5cd48cd6de` (`openmls#2286`, enforcing `draft-ietf-mls-extensions §4.7-4`), rejecting `AppDataUpdateProposal::remove` when the target component has no entry in `GroupContext`'s `AppDataDictionary`.

### Security

- Updated workspace OpenMLS dependencies to `5cd48cd6de554068a024dac3f90316deae1cb0a1` (`libcrux-ecdsa` `0.0.10`, resolving `RUSTSEC-2026-0625`) and upgraded `rusqlite` to `0.41.1` with bundled `sqlcipher-src` `420.0.0` (SQLCipher `4.20.0` / SQLite `3.54.1`, resolving `RUSTSEC-2026-0502`).
