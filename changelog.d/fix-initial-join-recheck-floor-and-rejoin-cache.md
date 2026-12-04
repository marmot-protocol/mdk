### Fixed

- Clamp periodic NIP-77 history re-checks (`recheck::survey`, `recheck::owed`, and `recheck::begin`) to a Welcome-joined copy's non-retiring `welcome_floor` (computed dynamically from `local_copy_welcome_created_at` against `now` when `welcome <= now`) so periodic re-checks skip pre-Welcome history without writing `BeforeThisCopy` retirements, preserving full-window explicit Deep Repair and keeping `EpochGap`, loss, and clock-skewed post-Welcome commits recoverable.

### Changed

- Reuse `settled_recovery_copies` keyed by `StorageProvider::group_write_generation().committed` across `settle_recovery_rejoins` and `recovery_runner_routes_at` so steady-state recovery turns perform zero `engine_storage.get_group` SQLite reads while immediately invalidating on group writes, carried-route changes, or settlement errors.
- Add an empty-slice fast path in `record_native_coverage_observing` that skips the no-op coverage write transaction and redundant second `adapter.replay_admission()` observation while preserving the post-read `recovery_coverage_lost_since` check for mid-observation delivery loss.
