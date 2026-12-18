### Breaking changes

- Added account-database schema migration `0262_app_event_content_scrubbed` (`app_events.content_scrubbed`), advancing the SQLite schema version to 262; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`) (#4433).
- `storage_sqlite::RetentionExpiryScan` gains `prunable_expired_rows: bool` to distinguish groups with eligible read expired rows from groups holding only unread expired rows; callers constructing `RetentionExpiryScan` with a struct literal must set the new field (#4433).

### Fixed

- Scrub deleted `app_events` rows (`plaintext`, `tags_json` including `imeta` keys/nonces/locators/filenames, `message_timeline` copies, dependent `kind: 1009` edits, `imported_media_file_keys`, `encrypted_media_epoch_secret_references`, and unreferenced media files / retired epoch secrets) under `PRAGMA secure_delete = ON` + WAL checkpoint once convergence rollback eligibility (`max_rewind_commits`) has passed, or immediately on published local user delete, while preserving rollback-horizon withdrawal safety (SC-083) and blocking relay-replay or late-edit resurrection (#4433).
- Unblock group retention pruning when unread expired messages coexist with older already-read (or own sent / blocked-sender) expired messages: unread rows and their `kind IN (7, 1009, 1018)` modifiers now protect only themselves rather than freezing pruning for the entire group (#4433).
- Delete `small_state_items` and `invitation_decisions` across the head and any stitched `ReInit` predecessor hops in `forget_group_local_data`, and clear `attachment_body_removals` (preserving `high_water` so hosts trigger one full derivative-cache reconciliation without retaining forgotten group IDs) whenever the forgotten lineage had removal records (#4433).
