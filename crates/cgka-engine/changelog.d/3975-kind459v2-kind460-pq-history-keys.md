### Breaking changes

- Added `ciphersuite: u16` to `private_key_packages::PrivateKeyPackageRequest`, encoding canonical v1 JSON for `0x0001` and canonical v2 JSON with `"ciphersuite"` for other suites (`#3975`).

### Added

- Added `MAX_HAND_OFF_RAW_BYTES`, `hand_off_encoded_len`, `partition_hand_off_batches`, `private_key_package_ciphersuite_id`, and `private_key_package_stock_for_ciphersuite` (`#3975`).

### Changed

- Scoped per-`(recipient, ciphersuite)` retained caps, request re-counting, and at-cap reissuance in `issue_private_key_packages_for_ciphersuite`, decoupled `KeyPackageRequirements::supported_by_leaf` from the device group's ciphersuite, and verified device-group leaf tags with the active group signature scheme (`#3975`).
