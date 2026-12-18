### Breaking changes

- `SqliteAccountStorage::ensure_hidden_reinit_predecessor_for_import` returns whether it inserted a new link (`StorageResult<bool>`) (`Part of #3976`).

### Added

- `AppReInitContinuityEdge` gains `old_group_epoch` and `new_ciphersuite` (`Part of #3976`).
