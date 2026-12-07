### Breaking changes

- Added `KeyPackageMetadata.advertised_ciphersuites: Vec<u16>` in `cgka-engine` on a non-`#[non_exhaustive]` struct; downstream struct literals or exhaustive destructuring must include the new field (`#3974`).

### Added

- Implemented derived KeyPackage suite-slot helpers (`SUITE_SLOT_DERIVATION_DOMAIN`, `derive_suite_slot`, `derive_suite_slot_hex`, `parse_canonical_slot_id`) in `cgka-traits` for deterministic derivation of secondary slots from the `0x0001` primary slot (`#3974`).
- Added full-list `LeafNode.capabilities.ciphersuites` advertisement on KeyPackages and own commits, and `Engine::{own_leaf_ciphersuites_stale, own_leaf_advertises_ciphersuite, sibling_leaf_advertises_ciphersuite}` in `cgka-engine` while keeping the default runtime suite gate unchanged (`#3974`, `#3973`).

### Changed

- Updated `nostr-directory` KeyPackage selection, journal/deletion fencing, and follow-availability caching (directory cache migration `v6`) to deduplicate multi-suite logical devices when the primary `0x0001` slot's `LeafNode.capabilities.ciphersuites` advertises the derived secondary slot's ciphersuite, and to cascade `kind 5` `a`-tag deletions and journal address-deletion barriers from canonical primary slots to derived secondary slots (`#3974`).
