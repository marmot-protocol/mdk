### Changed

- Scope `ReadState` dirtying per recovery runner turn and coalesce plain staged delivery checkpoints in `admit_staged` to eliminate unnecessary full account read-state rebuilds and per-message checkpoint writes during recovery.

### Fixed

- Stop the 15-second `AccountWorker` recovery wake loop while non-terminal epoch-gap recovery sleeps in durable runner backoff.
