### Fixed

- **Bounded live SQLite `-wal` sidecar size during active sessions (`storage-sqlite`, `marmot-app`, `#4414`)**:
  - Account databases (`session.sqlite`) now explicitly pin `PRAGMA wal_autocheckpoint = 1000` (~3.93 MiB at 4 KiB pages) and set `PRAGMA journal_size_limit = 4194304` (4 MiB) on every WAL-mode connection, so steady-state checkpoint cycles reuse the WAL file in place without `ftruncate` or extra checkpoint `fsync`s while post-burst or reader-pinned spikes shrink back to 4 MiB on the next WAL-reset commit.
  - The shared store (`shared.sqlite3`) now sets `PRAGMA wal_autocheckpoint = 250` (~0.98 MiB) and `PRAGMA journal_size_limit = 1048576` (1 MiB) when opened in WAL mode.
  - Added `SqliteAppStorage::truncate_wal_if_oversized` (inspecting `-wal` size via `symlink_metadata` without opening a descriptor) and wired it into `marmot-app` storage housekeeping (`storage_compaction::reclaim`), so an idle WAL that grew past 4 MiB with no follow-up commit still shrinks to zero without waiting on or failing against active readers.
