### Breaking changes

- Added account-database schema migration `0247_member_activity_index`: the partial index `app_events_group_sender_messages` on `app_events(group_id_hex, sender, recorded_at DESC, message_id_hex DESC)` for chat, poll and comment rows. Older binaries refuse schema version 247; schema downgrade is not supported (`#4089`).

### Added

- `SqliteAppStorage::group_member_activity` returns one page of a caller-supplied roster with each account's latest visible authored message in a group, in one statement with one index seek per account. It counts what the chat list counts as activity, without group-system rows, and pages with an opaque keyset cursor (`#4089`).
