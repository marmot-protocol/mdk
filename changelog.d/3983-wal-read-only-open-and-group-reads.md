### Breaking changes

- Added `SqliteTimingOperation::ReadOnlyConnectionWait` to `storage_sqlite::SqliteTimingOperation` and `RuntimePerformanceOperation::StorageReadOnlyConnectionWait` (`storage_read_only_connection_wait`) to `marmot_observability::RuntimePerformanceOperation` (re-exported by `marmot_app`) so WAL read-only companion connection waits are reported separately from read-write `storage_connection_wait` (`#3983`).

### Added

- Added `SqliteAppStorage::account_group_state` (`StoredAccountGroupState`) to read a group's projected app row together with its engine-owned leave-request, disband-request, disband-candidate, and disband-tombstone overlays from a single deferred WAL read-only snapshot (`#3983`).

### Changed

- Routed `SqliteAppStorage::avatar_target_presentations`, `SqliteAppStorage::is_user_blocked`, and `MarmotApp::group()` through the WAL read-only companion connection so `conversation_local_read`, `conversation_presentation`, and `subscribe_group_state` initial snapshots complete without waiting behind active read-write transactions (`#3983`).
