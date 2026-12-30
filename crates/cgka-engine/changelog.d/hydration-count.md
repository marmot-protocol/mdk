### Added

- `Engine::unhydrated_group_count()` reports how many groups still need hydration without copying their IDs. Background session hydration uses it to track progress while resuming the preferred chat order between batches.
