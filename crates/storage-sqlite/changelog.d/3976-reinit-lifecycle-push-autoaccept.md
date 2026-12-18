### Breaking changes

- Added migration `0250_account_groups_reinitialized` (`account_groups.reinitialized` column, historical backfill from `cgka_group_reinit_lineage` and non-device `cgka_groups`, and push state retirement), added required `reinitialized: bool` field to `StoredAccountGroup` and `ConversationAccountSnapshot`, and extended `CONVERSATION_GROUP_STATE_SQL` (`Part of #3976`).

### Added

- Added `SqliteAppStorage::mark_group_reinitialized_and_retire_push` and excluded `reinitialized = 1` groups from push registration shares, removals, and push gossip queries (`Part of #3976`).
