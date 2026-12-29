### Breaking changes

- `cgka-traits`: a storage backend has to offer real transactions and savepoints, and has to load a past state of a group
  into memory. `StorageProvider::with_transaction`, `with_read_snapshot`, `with_savepoint`, `after_commit`,
  `past_peel_context_generation`, `group_replay_state_fingerprint`, `load_group_state_snapshot_readonly`,
  `load_group_state_checkpoint_readonly`, `list_snapshots_with_prefixes` and
  `MessageStorage::rollback_group_state_to_snapshot` have no default any more, and the four that could answer "not
  supported" with `None` no longer can. `with_savepoint` takes the place of `with_group_savepoint`. Gone are
  `has_atomic_group_savepoints`, `supports_readonly_overlay`, `is_memory_overlay`,
  `rollback_group_state_keeping_live_records`, and the functions `with_group_snapshot_rollback` and
  `rollback_group_state_and_put_back_live_records` (mdk#5144).
- `cgka-engine`: the module `snapshot_guard` is gone. The engine reads a past state of a group in memory and no longer
  writes it into the database first (mdk#5144).

### Changed

- When the database fails at the moment of going back to a past state of a group, the operation fails and can be tried
  again. MDK used to switch to a way that wrote the past state into the database, which could lock the group until the
  account was opened again (mdk#5144).
