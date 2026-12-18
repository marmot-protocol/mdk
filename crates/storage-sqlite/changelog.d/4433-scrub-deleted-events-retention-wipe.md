### Breaking changes

- Added account-database schema migration `0262_app_event_content_scrubbed` (`app_events.content_scrubbed`), advancing the SQLite schema version to 262; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`) (#4433).
- `RetentionExpiryScan` gains `prunable_expired_rows: bool`; callers constructing `RetentionExpiryScan` with a struct literal must set the new field (#4433).

### Added

- `SqliteAppStorage::scrub_settled_deleted_app_events`, `SqliteAppStorage::scrub_deleted_app_events_by_control`, and `ScrubDeletedAppEventsResult` to zero-overwrite and scrub deleted `app_events` rows, dependent `kind: 1009` edits, `message_timeline` / `chat_list_rows` copies, `imported_media_file_keys`, `encrypted_media_epoch_secret_references`, unreferenced media files, and retired media epoch secrets past the convergence rollback horizon or on immediate local delete (#4433).
- `SqliteAppStorage::secure_prune_read_expired_app_events` and `SqliteAppStorage::secure_prune_read_expired_app_events_with_commit` to prune eligible expired rows while preserving unread expired rows and their `kind IN (7, 1009, 1018)` modifiers (#4433).

### Fixed

- `forget_group_local_data` now deletes `small_state_items` and `invitation_decisions` across the head and stitched `ReInit` predecessor hops, and clears `attachment_body_removals` (preserving `high_water` so hosts trigger one full derivative-cache reconciliation without retaining forgotten group IDs) whenever the forgotten lineage had removal records (#4433).
