### Breaking changes

- `GroupHydrationQuarantineReason`, `AppGroupHydrationQuarantineReason`, `AppGroupHydrationQuarantineReasonFfi`, and `MarmotAppGroupHydrationQuarantineReason` add `UnsupportedCiphersuite` (`MARMOT_APP_GROUP_HYDRATION_QUARANTINE_REASON_UNSUPPORTED_CIPHERSUITE`) so reopening without a stored group's MLS ciphersuite enabled reports a dedicated quarantine reason instead of `OpenMlsLoadFailed`; exhaustive matches must handle it (`#3974`).

### Fixed

- Durable batched invite plans now map unstarted caller-turn non-typed errors to per-member `StageFailed` instead of leaving members `Pending` on a `Failed` plan, and re-queue rather than immediately marking `EventTooLarge` when an interrupted multi-member size-refused batch shrinks to one invitee during roster reconciliation (`#3516`).
