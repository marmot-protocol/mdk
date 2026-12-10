### Added

- `SqliteAppStorage::attachment_ciphertext_hop` names the `ReInit` hop whose attachment history holds a file at a source epoch (`Part of #3976`).

### Changed

- Attachment history pages, versions and cursors, account attachment history, retained-asset and descriptor lookups, transfer status and snapshots, explicit/automatic/again download requests, reaction artwork lookups, storage usage by chat, largest retained attachments and chat attachment removal all follow `app_group_reinit_continuity`: callers may name a stitched chat by its head or any predecessor (`Part of #3976`).
