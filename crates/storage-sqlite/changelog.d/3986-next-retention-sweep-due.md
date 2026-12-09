### Breaking changes

- Added account-database schema migration `0249_app_event_retention_expiry_index`, a partial index on `app_events(retention_expires_at, group_id_hex)` over rows that carry an expiry. Older binaries refuse schema version 249; schema downgrade is not supported (`#3986`).

### Added

- `SqliteAppStorage::earliest_retention_expiry_after` returns the earliest pinned retention expiry after a time, in any group, including groups whose policy is now `0` and groups absent from the chat list. It is one seek of the new index, however much expiring history an account keeps (`#3986`).

### Changed

- `SqliteAppStorage::groups_with_expiring_app_events` reads only expired rows from the new index and deduplicates and sorts the groups itself, rather than walking the group-leading index across every expiring row. A retention sweep, or a next-sweep read while an unread row keeps a group deferred, no longer costs the account's whole expiring history (`#3986`).
