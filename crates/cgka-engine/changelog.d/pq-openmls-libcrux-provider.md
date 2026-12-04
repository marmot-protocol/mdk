### Changed

- Isolated `cgka-engine`'s OpenMLS crypto backend behind `provider::EngineCrypto` / `new_crypto()` (retaining `openmls_rust_crypto::RustCrypto` in production), moved `openmls_libcrux_crypto` and `draft-ietf-mls-pq-ciphersuites` strictly to `[dev-dependencies]` for cross-provider PQ KATs, and verified strict `0x0001` production gating.
- Updated OpenMLS to `5cd48cd6de` (`openmls#2286`), which rejects `AppDataUpdateProposal::remove` when the target component is absent from `GroupContext`'s `AppDataDictionary`.
