### Breaking changes

- Removed the unused ungated `SqliteAppStorage::queue_push_registration_share_for_group` method; callers should use `queue_current_push_registration_share_for_group` (gated on `native_push_enabled`) or `queue_pre_departure_push_registration_removal`.

### Added

- Added `SqliteAppStorage::queue_pre_departure_push_registration_removal` to atomically queue a group's pre-departure push registration removal alongside its compensating share in a single SQLite transaction when native push is enabled.
