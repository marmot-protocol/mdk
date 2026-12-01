### Fixed

- Coalesced contiguous covered and retired spans in periodic NIP-77 recovery re-checks and clamped re-checks to a
  rejoined group's copy floor (excluding `BeforeThisCopy` spans), eliminating high-request re-check storms over
  fragmented pre-rejoin history.
- Scoped `CursorPersistence::Frozen` wake-collection recovery (such as iOS Notification Service Extension wakes)
  strictly to groups that actually hold a buffered live frame behind a fence and suppressed background epoch-gap
  backfill visits during non-repair frozen wakes, avoiding account-wide sweeps across quiet unhydrated groups.
