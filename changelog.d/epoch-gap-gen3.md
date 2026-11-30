### Breaking changes

- Account SQLite schema migration `0232_epoch_gap_gen3` replaces the legacy epoch-gap rows in
  `account_recovery_obligations` and `account_recovery_epoch_gap_retries` with the native Gen-3
  `account_recovery_epoch_gaps` table and drops the dead Gen-1 `app_epoch_stall_evidence` and
  `app_group_recovery_failures` tables. Older binaries refuse schema 232; downgrade is not supported.

### Changed

- Epoch-gap return visits now uncover a progressive lookback window on required relays only
  (`24h` on visit 1, `72h` on visit 2, `7d` on visit 3, full route coverage goal on visit 4+,
  clamped by retention, route coverage goal, and rejoined-copy floor), sparing older proved
  coverage on recent stalls and best-effort relays while still reaching older missing commits
  before parking.
- `GroupCatchingUp` now lifts automatically after 24 hours or once automatic epoch-gap recovery has
  given up (parked after exhausting visits or dismissed via `dismiss_history_notice`), while keeping
  `acknowledge_group_catching_up` during the active bounded catch-up window.
- `GroupRecoveryStatus::automatic_recovery_failed` remains ABI-compatible and is now driven solely
  by non-terminal parked automatic rejoin (`GroupRejoinStatus::Parked`); parked epoch gaps remain
  surfaced via `HistoryNotice` and `history_may_be_incomplete`.

### Fixed

- Automatic recipient rejoin in `Phase::Challenge` no longer burns `MAX_RECIPIENT_ATTEMPTS` while
  its trusted device group is held by an epoch gap; maintenance waits until the hold expires.
- A group with an empty-required retained prior route no longer skips epoch-gap return visits on its
  servable current route.
- An epoch-gap visit whose required sources all stop pursuing (broken without a live probe, retired,
  or saturated) now finishes with backoff and parks visibly instead of locking `in_progress` forever.
- Releasing a receipt for a group with an already-exhausted epoch gap no longer un-parks and flickers
  its `HistoryNotice`.
- Leaving a stalled epoch onto a `ContestedForkDeferral` now clears the superseded older
  `stalled_epoch` intent and handoff while still scheduling local convergence.
- `TransportDeferredCapacity` resource refusals emitted in both `GroupEvent` and `IngestOutcome`
  during one ingest are now observed once by the stall detector.
