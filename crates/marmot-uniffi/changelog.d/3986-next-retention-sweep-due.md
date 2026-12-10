### Added

- `Marmot::next_retention_sweep_due` returns `RetentionSweepDueFfi`, whose `due_at_ms` is when `sweep_expired_retention` next has work to do for an account, or `None` when nothing will expire, so a host can schedule its background sweep instead of waking on a fixed timer (`#3986`).
