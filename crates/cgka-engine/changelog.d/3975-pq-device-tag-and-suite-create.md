### Added

- Added `engine::validate_configured_ciphersuite`, `Engine::create_group_with_chosen_id_and_ciphersuite_and_audit_context`, `device_tag::device_tag_claim_for_ciphersuite`, and `private_key_packages::validate_received_private_key_package_for_ciphersuite` (`#3975`).

### Changed

- Signed and verified `0x800f` device tags using the device group's active MLS ciphersuite signature scheme instead of hardcoding Ed25519 (`#3975`).
