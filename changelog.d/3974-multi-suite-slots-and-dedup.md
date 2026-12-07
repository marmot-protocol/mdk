### Added

- Implemented derived KeyPackage suite-slot helpers (`SUITE_SLOT_DERIVATION_DOMAIN`, `derive_suite_slot`, `derive_suite_slot_hex`, `parse_canonical_slot_id`) in `cgka-traits` for deterministic secondary `0x0001`-primary-slot derivation (`#3974`).
- Added full-list `LeafNode.capabilities.ciphersuites` advertisement on KeyPackages and own commits (`effective_leaf_ciphersuites`, `own_leaf_refresh_capabilities`), `KeyPackageMetadata.advertised_ciphersuites`, and `Engine::{own_leaf_ciphersuites_stale, own_leaf_advertises_ciphersuite, sibling_leaf_advertises_ciphersuite}` in `cgka-engine` while keeping the default runtime suite gate unchanged (`#3974`, `#3973`).

### Changed

- Updated `nostr-directory` KeyPackage selection and journal/deletion fencing to deduplicate multi-suite logical devices when the primary `0x0001` slot's `LeafNode.capabilities.ciphersuites` advertises the derived secondary slot's ciphersuite, and to cascade `kind 5` `a`-tag deletions and journal address-deletion barriers from canonical primary slots to derived secondary slots (`#3974`).
