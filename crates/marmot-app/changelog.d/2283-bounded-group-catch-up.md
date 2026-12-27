### Added

- Added `MarmotAppRuntime::catch_up_group`, `GroupCatchUpOutcome` (`NotBehind`, `CaughtUp`, `StillBehind`, `TimedOut`, `Cancelled`), `DEFAULT_GROUP_CATCH_UP_BUDGET` (5 s), `MAX_GROUP_CATCH_UP_BUDGET` (30 s), and `RecoveryRunner` single-group `CatchUpGroup` preemption so callers can run a bounded, backoff-bypassing targeted catch-up for one group's current and retained routes before refusing or prompting on `AppError::GroupCatchingUp` (`#2283`).
