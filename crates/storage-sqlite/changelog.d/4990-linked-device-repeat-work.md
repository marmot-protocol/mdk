### Fixed

- `SqliteAppStorage::device_group_work_owed` no longer counts chat histories owed to a linked device; the caller reads `unsent_history_deliveries` and decides when each is due (`#4990`).
