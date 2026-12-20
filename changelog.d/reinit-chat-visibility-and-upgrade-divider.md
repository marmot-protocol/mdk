### Breaking changes

- Added account-database schema migration `0265_reinit_dismissed_chat_list_scope` (`account_groups.reinit_dismissed`), advancing the schema version to 265; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`).

### Fixed

- Keep unstitched reinitialized chats visible in `Chats`/`Archived` until their successor group stitches or the user explicitly dismisses the `NotReceived` notice (migration `0265` adds `account_groups.reinit_dismissed`, backfills dismissed tombstones, and clears premature kind-1210 `group_reinitialized` rows from `app_events`; a one-shot `reinit_unstitched_divider_cleanup` cache pass cleans matching `message_timeline` cache rows on open).
- Defer projecting the kind-1210 `group_reinitialized` system divider until `G_old -> G_new` continuity actually stitches, with durable same-session retry and reopen reconciliation, so awaiting chats never display contradictory "was upgraded" and "is upgrading" states at the same time.
