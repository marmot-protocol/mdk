### Fixed

- `wn groups` and `wn group` now propagate `GroupCatchUpOutcome::Cancelled` during runtime shutdown as `runtime_stopping` instead of acknowledging stale state or retrying under `--accept-stale` (`#5128`).
