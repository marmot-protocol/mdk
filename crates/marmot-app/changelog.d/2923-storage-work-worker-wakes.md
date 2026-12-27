### Fixed

- Wired post-commit storage-work notifications from account SQLite storage into each account worker's wake loop so automatic attachment downloads in existing chats and imported history wake `AttachmentPass` immediately, and off-pass `media_files` / `attachment_partial` deletions (`clear_avatar_cache`, clearing file-backed drafts, partial-only deletes) wake `Housekeeping` and `AttachmentPass` without relying on the 15 s watchdog (`#2923`, `#3265`).
