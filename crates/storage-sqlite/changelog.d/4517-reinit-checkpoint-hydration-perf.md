### Breaking changes

- Account SQLite schema migration `0266_chat_list_write_epoch` adds the 1-row durable `app_chat_list_write_epoch` table, advancing the account database schema version from `265` to `266` (older binaries refuse schema `266` with `UnsupportedSchemaVersion`) (`#4517`).
- `SqliteAccountStorage::stitch_all_pending_reinit_continuity` and `SqliteAccountStorage::ensure_hidden_reinit_predecessor_for_import` now require `(local_account_id_hex, mention_classifier)` so newly admitted unread messages on stitched heads are classified immediately inside the stitch transaction (`#4517`).

### Added

- Added `SqliteAppStorage::foreign_app_write_epoch` (backed by once-per-transaction `TEMP` triggers updating durable `app_chat_list_write_epoch` and per-connection `temp._mdk_own_chat_list_write_epoch`, plus the `PRAGMA data_version` fallback for unattributed writers) so protocol-only engine commits leave warmed chat-list projections intact while foreign app-table writes from sibling `SqliteAccountStorage` connections or independent MDK processes always invalidate them (`#4517`).
- Added `SqliteAppStorage::save_account_projection_delta_and_refresh_dirty_chat_list_rows` and `SqliteAppStorage::sync_chat_list_row` for dirty-only projection checkpoints and ready-unread reuse (`#4517`).

### Fixed

- Avoided unnecessary ReInit stitch full-timeline rebuilds (`reproject_stitched_chain_if_needed_tx`), per-row `content_reports` scans during timeline rebuilds (`reports::refresh_chain`), cross-chain preview scans, and whole-account chat-list rebuilds on ordinary delta checkpoints and ReInit stitches (`#4517`).
- Fixed an uncorrelated `account_groups` subquery in `chat_list_activity_filter_sql` that could mark `kind = 1210` group-system events as unread in unnamed 2-member direct chats, and bumped the `CHAT_LIST` cache version from `5` to `6` so upgraded databases rebuild unread state cleanly once on open (`#4517`).
