### Changed

- Route pure UI read queries (chat list, timeline windows, attachment history, search, and emoji/sticker pickers) on file-backed WAL account databases through a dedicated read-only SQLite connection (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`) that closes before the read-write checkpoint on shutdown, avoiding lock contention with writes and compaction while preserving same-thread read-your-own-writes inside transactions.
