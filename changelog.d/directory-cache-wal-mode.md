### Changed

- `nostr-directory`: `DirectoryCache` (`app-cache.sqlite3`) now opens in bounded WAL mode (`PRAGMA journal_mode = WAL`, `PRAGMA synchronous = NORMAL`, `PRAGMA wal_autocheckpoint = 250`, `PRAGMA journal_size_limit = 1048576`), matching `SqliteSharedStorage` (`shared.sqlite3`) to avoid per-write rollback-journal fsyncs on directory, preview, availability, and relay-health cache updates.
