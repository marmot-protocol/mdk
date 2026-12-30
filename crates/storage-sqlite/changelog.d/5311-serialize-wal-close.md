### Fixed

- Serialized `CloseableConnection` closes per database file across `close()` and `Drop` so concurrent closes of the same WAL database no longer both lose SQLite's non-blocking WAL cleanup lock and leave `-wal`/`-shm` sidecars behind (`#5311`).
