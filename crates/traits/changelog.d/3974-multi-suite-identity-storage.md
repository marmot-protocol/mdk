### Breaking changes

- Added `ciphersuite: u16` to `MaintenanceStorage::key_package_lifecycle`, `MaintenanceStorage::put_key_package_lifecycle`, and `AccountDeviceHistoryKeyStorage::account_device_history_key` (#3974).

### Changed

- Extended `AccountDeviceSignerBinding` with `#[serde(default)]` legacy fields (`mls_signature_public_key` for `0x0807`, `account_identity_proof` for `0x0001`), additive `signature_public_keys` and `account_identity_proofs` `BTreeMap<u16, Vec<u8>>` maps, and canonical accessors (`ED25519_SIGNATURE_SCHEME_ID`, `DEFAULT_CIPHERSUITE_ID`) (#3974).
