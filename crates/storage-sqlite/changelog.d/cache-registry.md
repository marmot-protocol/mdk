### Breaking changes

- Added account-database schema migration `0242_cache_schema_versions`, which creates `cache_schema_versions` and records version 1 of the `timeline` cache for the `message_timeline` table a database already has, so the upgrade rebuilds nothing. Older binaries refuse schema version 242; schema downgrade is not supported.

### Added

- Added `SqliteAppStorage::install_caches(&CacheRebuildContext)`. It drops, recreates and rebuilds, in one transaction, each cache whose registered version differs from the version in `cache_schema_versions`, and returns the rebuild's error with the old tables kept. `CacheRebuildContext` names the local account and its mention classifier, which the chat-list cache counts unread mentions with. `marmot-app` calls it on every account open; a host that opens account storage without `marmot-app` must call it once per open, before any read (#3505, #3506).
