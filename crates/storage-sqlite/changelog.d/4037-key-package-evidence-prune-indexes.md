### Breaking changes

- Shared storage schema migration `0007_key_package_evidence_indexes` advances `shared_schema_migrations` from version 6 to version 7 to add secondary indexes for key-package replacement, barrier, and eviction-watermark pruning; older readers reject upgraded `shared.sqlite3` files with `StorageError::UnsupportedSchemaVersion`.

### Fixed

- Add secondary and partial indexes (`v7.sql`) for key-package evidence pruning, scope per-account cap eviction to affected accounts via covering indexes, replace `key_package_prune_watermarks` temp-table sorting with an indexed read plus in-memory fallback selection, skip pruning on no-op replacement writes, and gate orphan revision cleanup on actual deletions (`#4037`).
