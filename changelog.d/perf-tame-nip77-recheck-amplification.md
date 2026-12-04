### Changed

- Tamed NIP-77 periodic history re-check amplification in the recovery runner (#3941):
  - Fresh debt catch-up units and newly observed `LiveBoundary`-only units seed a one-shot baseline completion timestamp (outside explicit repair) so they defer their first periodic re-check by one full interval instead of firing an immediate full-window NIP-77 comparison right after catch-up, while explicit repair still ensures and re-checks brand-new units (including routes joining mid-repair) and steady-state turns take zero SQLite write locks.
  - Post-cooldown NIP-77 re-checks after a relay cooldown longer than 1 hour now compare only `[cooldown_since - 15m, now]` while preserving the unit's full-pass deadline (so repeated scoped outage checks never postpone the 24-hour full pass, and already-overdue units promote directly to a full pass), while also preserving older in-progress resume points and already-due full passes.
  - Raised the steady-state healthy periodic NIP-77 re-check interval (`RUNNER_RECHECK_INTERVAL_SECS`) from 6 hours to 24 hours.
  - Reused one `Admission` instance across each `debt_turn` and `begin_turn` (spanning epoch-gap checks, fence recording, staging reclamation/admission, survey/planning, and trailing `live_fences`), invalidating cached snapshots only when underlying writes occur.
