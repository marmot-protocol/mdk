### Fixed

- **Eliminated disk-backed guard snapshots on SQLite probes, duplicate post-apply anchor writes, and unbatched engine write transactions (`#4414`)**:
  - `SnapshotRollbackGuard::contained` and `with_rewound_anchor` now run speculative/read-only probes inside rolled-back SQLite savepoints with zero `cgka_group_snapshots` writes when `StorageProvider::has_atomic_group_savepoints()` is true, keeping the snapshot-guard fallback on non-savepoint backends and full legacy open-time recovery.
  - Removed duplicate post-savepoint `openmls-retained-anchor-E` writes on commit apply, aligned pre-projected `SelfRemove` auto-commit records to `source_epoch` before snapping the pre-commit anchor, and flushed replayed `ReInit` offers before advancing intermediate epochs.
  - Batched commit staging, commit confirmation/application (including transport route indexing), and application message sends into minimal SQLite transactions.
