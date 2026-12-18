### Breaking changes

- Added account-database schema migration `0251_app_group_reinit_continuity`, creating the `app_group_reinit_continuity` ledger and `app_group_reinit_detached` local-detach tombstone table, suppressing superseded predecessor rows in `chat_list_rows` (`list_scope = 3`, `list_unread = 0`), marking un-stitched `reinitialized != 0` rows (`list_scope = 2`), and refusing schema downgrade below version 251 (`Part of #3976`).
- Added required `reinitialized: bool` field to `storage_sqlite::StoredAccountGroupState` (`Part of #3976`).

### Added

- Added SQLite `ReInit` continuity stitching and state carry-over (`stitch_all_pending_reinit_continuity`, `ensure_hidden_reinit_predecessor_for_import`) across archive, pin order, notification settings, drafts + file-backed attachments, read markers/anchors, and small-state items (`Part of #3976`).
- Updated SQLite chat-list queries, filters, unread/mention reconciliation, small-state sync, revisioned drafts, local submission lookup, and stitched wipe/forget handling (`cross/wipe.rs`) to operate seamlessly across multi-hop `ReInit` chains while preserving durable anti-rollback lineage guards and preventing deleted predecessors from re-stitching (`Part of #3976`).
