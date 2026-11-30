### Changed

- Epoch-gap return visits now uncover a progressive lookback window on required relays only
  (`24h` -> `72h` -> `7d` -> full route goal, clamped by retention, route goal, and rejoined-copy
  floor) instead of wiping 30 days of proved coverage across all relays on visit 1, while still
  reaching older missing commits before parking.
- `AppError::GroupCatchingUp` now lifts after 24 hours or once automatic epoch-gap recovery has
  given up (parked or dismissed via `dismiss_history_notice`).
- `GroupRecoveryStatus::automatic_recovery_failed` is driven solely by non-terminal parked automatic
  rejoin (`GroupRejoinStatus::Parked`); dead Gen-1 fruitless-completion evidence persistence has been
  removed from `EpochStallDetector` and `AppClient`.

### Fixed

- Automatic rejoin passes epoch-gap-held groups into `prepare_group_recovery_holding` so held device
  groups do not burn recipient rejoin attempts.
- Multi-route groups with an empty-required retained prior route still run epoch-gap visits on their
  servable routes.
- Epoch-gap visits whose required sources all become broken (without a probe), retired, or saturated
  finish with backoff and park visibly instead of staying locked `in_progress`.
- Leaving a stalled epoch onto a `ContestedForkDeferral` clears the superseded older `stalled_epoch`
  intent and pending handoff while still scheduling local convergence.
- `TransportDeferredCapacity` refusals present in both `GroupEvent` and `IngestOutcome` on one
  ingest are observed once instead of twice.
