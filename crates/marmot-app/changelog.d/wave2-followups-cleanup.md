### Breaking changes

- `AppGroupHydrationQuarantineReason` adds `UnsupportedCiphersuite` to mirror `GroupHydrationQuarantineReason::UnsupportedCiphersuite` for stored groups whose MLS ciphersuite is not enabled; exhaustive matches must handle it (`#3974`).

### Fixed

- Durable batched invite plans now map unstarted caller-turn non-typed errors to per-member `StageFailed`, consolidate retry-cap handling across lookup/stage/drive errors, and re-queue rather than immediately failing with `EventTooLarge` when an interrupted multi-member size-refused batch shrinks to one invitee during roster reconciliation (`#3516`).
