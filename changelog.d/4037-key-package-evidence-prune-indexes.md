### Breaking changes

- Shared storage schema migration `0007_key_package_evidence_indexes` bumps `shared_schema_migrations` from version 6 to version 7 to index key-package replacement, barrier, and eviction-watermark tables. Shared `shared.sqlite3` files upgraded to version 7 cannot be opened by older MDK readers (`StorageError::UnsupportedSchemaVersion`).

### Fixed

- Eliminate full-table scans, `ROW_NUMBER()` window sorts, and temporary B-tree / `TEMP TABLE` allocations in `SqliteSharedStorage` key-package evidence pruning, skip pruning on no-op replacement replays, eliminate duplicate replacement writes during live KeyPackage ingestion, and batch live evidence writes across drained sync batches into one transaction (`#4037`).
