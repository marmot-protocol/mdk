### Breaking changes

- Removed `AppEventReplayCursor` and `StoredAppMessageRecord::replay_cursor`. Only the message subscriptions of `marmot-app` used them, and those now recover by insertion position.

### Added

- Added `SqliteAppStorage::live_app_messages_after_insert_order`. It reads the messages stored after a position and leaves out history that was imported from another device or a backup.
