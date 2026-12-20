### Added

- Added `HydrationMessages` and `MessageStorage::load_group_hydration_messages` (with a single-scan `list_messages` trait default) so indexed storage backends can hydrate a group with one bounded snapshot read instead of an unfiltered `EpochId(0)` scan (`#4517`).
