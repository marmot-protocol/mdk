### Breaking changes

- Added account database migration `0257_leaf_pq_key_held` (`group_leaf_pq_keys.held`, `group_leaf_pq_keys.signature_key_hash`), advancing the SQLite schema version to 257; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`).
- `cgka_engine::GroupLeafPqKeyInfo` (re-exported by `marmot-session`) gains `signature_key`, the leaf's MLS signature public key, and `storage_sqlite::PeerPqKeyLeaf` gains `signature_key_hash`; code that builds either with a struct literal must set the new field.

### Fixed

- A post-quantum downgrade alert raised by a fork's losing branch, which removed a pinned peer's leaf without `0x8011` and added another for the same account at the same index, now clears when a reorg restores the earlier leaf, instead of staying until dismissed (#4272). The alert stays if the winning branch rotated that leaf's signature key.
