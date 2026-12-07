### Added

- Support explicit ciphersuite queries and device-group creation on `AccountDeviceSession` and `AccountDeviceRuntime` (`ciphersuite_id`, `group_ciphersuite_id`, `own_signature_key_for_ciphersuite`, chosen-id creation under an explicit ciphersuite, and `validate_received_private_key_package_for_ciphersuite`) while keeping default runtime `supported_ciphersuites` unchanged at `[0x0001]` (`#3975`, `#3973`).

### Changed

- Widened `device-roster-v1` (`0x800e`) and `device-tag-v1` (`0x800f`) vector bounds from 255 to 8,192 bytes and `device-pairing` bounds (`SIGNATURE_KEY_MAX_LEN` 4,096 B, `MAX_CONTENT_LEN` 10,240 B) over existing wire formats while keeping `0x0001` encodings byte-identical (`#3975`).
- Updated `cgka-engine` device tagging to sign and verify `0x800f` tags using the device group's active MLS ciphersuite signature scheme (supporting both `Ed25519` and post-quantum schemes under `pq-ciphersuites-experimental`), and updated device pairing and device-group creation to enforce ciphersuite matching and found new device groups matching the confirmed KeyPackage's ciphersuite (`#3975`).
