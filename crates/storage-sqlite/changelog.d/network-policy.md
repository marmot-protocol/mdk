### Breaking changes

- Added shared-root schema migration `0008_network_policy`. Opening a root applies it even when no proxy is configured. Older binaries refuse the migrated schema; schema downgrade is not supported.

### Changed

- `SqliteSharedStorage::open` creates missing parent directories owner-only but no longer changes the mode of an existing one. The database and its sidecars remain owner-only.
