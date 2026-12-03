### Added

- Persist durable per-route slow-group pacing and rolling-hour route budgets (`account_recovery_route_pacing` and `account_recovery_route_budget`, schema migration `0236_recovery_route_pacing`, updated inside existing recovery transactions with `Inbox` and explicit `repair_full_history` exempt): group routes with consecutive slow, `DeadlineReached` (even when `newly_covered_seconds > 0`), or low-yield (`>= 1 MiB` fetched with `< 60 s` newly covered) quanta demote behind healthy background groups (class 4) after 2 slow quanta, stay excluded from quiet-sweep batching, are capped to at most 1 concurrent relay lane across relays, enter exponential backoff (`30 s` doubling to `30 min`) after 4 slow quanta, and pause only themselves at `240` quanta/hour or `128 MiB`/hour without tripping the account-wide breaker.

### Changed

- Cap quiet timed probes on `Broken` recovery units at `RUNNER_MAX_BROKEN_PROBES = 10` failed probes (`~6.3` days of doubling retries) before going quiescent until fresh delivery loss, explicit `repair_full_history`, or retention pruning overtakes the unit.

### Fixed

- Quiesce background `#h` offline-gap sweeps, periodic and post-cooldown NIP-77 re-checks, live `#h` frame fences, and `catching_up` status for parked (`exhausted = 1` / `NeedsDeepRepair`) and user-dismissed (`retired = 1`) `EpochGap` groups while `local_epoch <= stalled_epoch`, keeping `Inbox` replacement Welcomes and live `#h` Commits active so explicit `repair_full_history` unparks `exhausted = 1` and advancing `local_epoch > stalled_epoch` automatically resumes `#h` recovery.
- Clear orphaned `Broken` unit state during retention pruning once all `PARKED_SPAN` rows expire past the retention floor so units stop firing phantom probes on empty debt.
