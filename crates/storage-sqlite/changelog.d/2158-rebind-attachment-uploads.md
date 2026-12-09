### Added

- `SqliteAppStorage::rebind_attachment_uploads` rebinds staged outgoing uploads to the descriptors of a re-encryption at a newer epoch, moving each row's `slot_json` and `source_epoch` together so ownership and promotion still match the sent message (`#2158`).

### Fixed

- `SqliteAppStorage::bind_attachment_uploads` and `rebind_attachment_uploads` run in a savepoint, so a batch with a row that fails moves none of its rows even inside a caller's transaction that goes on to commit (`#2158`).
