### Breaking changes

- Added account database migration `0256_leaf_pq_key_incarnation` (`group_leaf_pq_keys.incarnation_epoch`), advancing the SQLite schema version to 256; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`).

### Fixed

- A Commit that removes a pinned peer's leaf without `0x8011` and adds another leaf without it for the same account at the same index now raises the post-quantum downgrade alert an Add requires, instead of passing as a routine update (#4240).
