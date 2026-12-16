### Fixed

- **Eliminated disk-backed guard snapshots on SQLite probes, redundant retained-anchor writes, and unbatched engine write transactions (`#4414`)**:
  - `SnapshotRollbackGuard::contained` and `with_rewound_anchor` now run speculative/read-only probes inside rolled-back SQLite savepoints with zero `cgka_group_snapshots` writes when `StorageProvider::has_atomic_group_savepoints()` is true, keeping the snapshot-guard fallback on non-savepoint backends and full legacy open-time recovery.
  - Clean commits skip rewriting an already-persisted `openmls-retained-anchor-(E-1)` unless pending proposals are present (and align pre-projected `SelfRemove` auto-commit records to `source_epoch` before snapping), and write `openmls-retained-anchor-E` once inside the apply/confirm transaction.
  - Batched commit staging, commit confirmation/application (including transport route indexing), and application message sends into minimal SQLite transactions.
