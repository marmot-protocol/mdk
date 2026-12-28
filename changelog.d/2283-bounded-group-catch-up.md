### Added

- Added bounded single-group history catch-up (`MarmotAppRuntime::catch_up_group`, `GroupCatchUpOutcome`, `Marmot::catch_up_group`, `GroupCatchUpOutcomeFfi`, `marmot_catch_up_group`, and `MarmotGroupCatchUpOutcome`) that runs a targeted, backoff-bypassing single-route fetch, oldest-first drain, and convergence settlement inside the account's existing `RecoveryRunner` for one group's current and retained routes (default 5 s budget, clamped to 30 s) without widening or touching unrelated groups' recovery state (`#2283`).

### Changed

- `wn groups` / `wn group` now run one bounded `catch_up_group` and retry the group change once on `GroupCatchingUp` when the group catches up before failing or applying `--accept-stale` (`#2283`).
