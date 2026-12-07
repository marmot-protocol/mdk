### Added

- Added `KeyPackageMetadata.advertised_ciphersuites` and `Engine::{own_leaf_ciphersuites_stale, own_leaf_advertises_ciphersuite, sibling_leaf_advertises_ciphersuite}` (`#3974`).

### Changed

- Populated `LeafNode.capabilities.ciphersuites` on built KeyPackages, founding groups, self-updates, and own UpdatePath commits with the engine's deduplicated locally supported ciphersuites (plus the active suite), and included advertised ciphersuites in `key_package_advertises_current_capabilities_for_ciphersuite` (`#3974`).
