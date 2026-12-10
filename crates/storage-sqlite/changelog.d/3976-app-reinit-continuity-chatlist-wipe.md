### Breaking changes

- Added migration `0251_app_group_reinit_continuity` (`app_group_reinit_continuity`, `app_group_reinit_detached`, `idx_account_groups_reinitialized`, and `chat_list_rows` continuity triggers with `list_scope = 3` for superseded predecessors) and added `reinitialized: bool` to `StoredAccountGroupState` (`Part of #3976`).

### Added

- Added `app/reinit_lineage.rs`, `cross/reinit_lineage.rs`, and lineage-aware continuity across `app/chat_list` (including `small_state.rs`, `pages.rs`, `query.rs`), `app/message_drafts/revisioned.rs`, `app/local_submissions.rs`, and `cross/wipe.rs` (`Part of #3976`).
