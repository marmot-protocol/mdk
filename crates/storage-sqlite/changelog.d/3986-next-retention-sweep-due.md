### Breaking changes

- Added account-database schema migration `0249_app_event_retention_expiry_index`, a partial index on `app_events(retention_expires_at, group_id_hex)` over rows that carry an expiry. Older binaries refuse schema version 249; schema downgrade is not supported (`#3986`).

### Added

- `SqliteAppStorage::earliest_retention_expiry_after` returns the earliest pinned retention expiry after a time, in any group, including groups whose policy is now `0` and groups absent from the chat list. It is one seek of the new index, however much expiring history an account keeps (`#3986`).

### Changed

- `SqliteAppStorage::groups_with_expiring_app_events` steps through the groups holding an expiry with a few index seeks each, rather than walking every expiring row. A retention sweep, or a next-sweep read while an unread backlog keeps a group deferred, costs the number of such groups, not their rows (`#3986`).
- The retention scan's unread check, which the sweep and the next-sweep read share, looks up each unread row's expiry instead of listing every expired message in the chat. A chat that one unread row holds back no longer costs its whole read history on each check (`#3986`).

### Fixed

- In a chat with no read marker, the retention scan no longer counts a blocked sender's expired row as unread. The projection never counted it, so blocking the sender now lets the sweep prune it instead of deferring it until the chat is read (`#3986`).
