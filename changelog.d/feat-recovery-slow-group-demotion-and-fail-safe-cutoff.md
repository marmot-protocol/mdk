### Added

- Persist durable per-route slow-group pacing and rolling-hour route budgets (`account_recovery_route_pacing` and `account_recovery_route_budget`, schema migration `0236_recovery_route_pacing`, updated inside existing recovery transactions with `Inbox`, open conversation windows, and explicit `repair_full_history` exempt, and cleared on every post-rearm repair exit): group routes with consecutive progressing `DeadlineReached` debt quanta or moving incomplete re-check quanta demote behind healthy background groups (class 4) after 2 slow quanta, stay excluded from quiet-sweep batching, and are capped to at most 1 concurrent relay lane across relays without sleeping when idle; `NoProgress`, non-moving re-check, or low-yield (`>= 1 MiB` fetched with `< 60 s` newly covered) debt quanta additionally enter exponential backoff (`30 s` doubling to `30 min`) after 4 slow quanta; both proven and saturated fallback quiet-sweep batches attribute fetched wire bytes per route from demultiplexed events while preserving the exact single account total; and per-route caps (`600` quanta/hour or `128 MiB`/hour) pause only the offending group without tripping the account-wide breaker.

### Changed

- Cap quiet timed probes on `Broken` recovery units at `RUNNER_MAX_BROKEN_PROBES = 10` failed probes (`NoProgress`, `Refused`, `Unreachable`, or `RateLimited`, ~`6.3` days of doubling retries; preempted `Unanswered` / `LocalFailure` probes preserve their grant) before going quiescent until fresh delivery loss, explicit `repair_full_history`, or retention pruning overtakes the unit.

### Fixed

- Quiesce background `#h` offline-gap sweeps, periodic and post-cooldown NIP-77 re-checks, live `#h` frame fences, and `catching_up` status for parked (`exhausted = 1` / `NeedsDeepRepair`) and user-dismissed (`retired = 1`) `EpochGap` groups while `local_epoch <= stalled_epoch`, keeping `Inbox` replacement Welcomes and live `#h` Commits active so explicit `repair_full_history` unparks `exhausted = 1` and advancing `local_epoch > stalled_epoch` automatically resumes `#h` recovery.
- Clear orphaned `Broken` unit state during retention pruning once all `PARKED_SPAN` rows expire past the retention floor so units stop firing phantom probes on empty debt.
