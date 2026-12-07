# MDK 0.22.0 → 0.23.0-rc.1 Integration Guide

## Scope and provenance

- **Baseline:** `v0.22.0` (`6ef5a3480b93e1f7ba7ab2f12b997b6ce535b91b`)
- **Target:** `0.23.0-rc.1` (`fa4920b2e62d11bc9a0f214602d224510b6d8dd3`)
- **Classified SemVer impact:** `minor`

## Impact triggers

- UniFFI breaking ABI changes (1): changed UniFFI type `AppGroupHydrationQuarantineReasonFfi`
- C ABI breaking changes (1): changed C type `MarmotAppGroupHydrationQuarantineReason`
- SQLite storage migrations (1): 0239_multi_suite_lifecycle_and_history_keys.rs
- Pending changelog.d fragment contains `### Breaking changes`
- Commit trailer `Release-Impact: minor` (2): c72c0737b (fix(cgka-engine,marmot-app): wave 2 follow-ups cleanup (#4065, #4068) (#4074)), 364116819 (deps(cgka-engine): bump OpenMLS to d8f4c85cd4 (draft-08 PQ codepoints) (#4073))

## Storage migrations (required upgrade coordination)

This release advances the SQLite account schema. Downgrade across these migrations is unsupported; update all processes opening the account database together:

- `crates/storage-sqlite/src/base/migrations/0239_multi_suite_lifecycle_and_history_keys.rs`

## Summary of changes

### Breaking changes

- Bumped workspace OpenMLS dependencies to `d8f4c85cd4` (`0.10.0-rc.1` / `openmls_traits 0.7.0-rc.1`, `openmls#2328`), merging `OpenMlsRand` into `OpenMlsCrypto` and removing `OpenMlsProvider::RandProvider` / `OpenMlsProvider::rand()`; direct Rust callers of `cgka_engine::provider::EngineOpenMlsProvider`, `cgka_engine::device_tag::seal_device_tag`, or `cgka_engine::history_key::generate_history_key_pair` must drop `OpenMlsRand` bounds and `provider.rand()` arguments.
- Updated `draft-ietf-mls-pq-ciphersuites` codepoints under the non-default `pq-ciphersuites-experimental` feature to `draft-08` (`openmls#2354`: `0x0020`, `0x0021`, `0x0022` replacing provisional `0x0052`, `0x0051`, `0x0907`; `0x0011` replacing `0x004E`); experimental/test stores or peers created on provisional codepoints do not interoperate with `draft-08`. Default production builds stay strictly on `0x0001` (`#3973`).
- `GroupHydrationQuarantineReason`, `AppGroupHydrationQuarantineReason`, `AppGroupHydrationQuarantineReasonFfi`, and `MarmotAppGroupHydrationQuarantineReason` add `UnsupportedCiphersuite` (`MARMOT_APP_GROUP_HYDRATION_QUARANTINE_REASON_UNSUPPORTED_CIPHERSUITE`) so reopening without a stored group's MLS ciphersuite enabled reports a dedicated quarantine reason instead of `OpenMlsLoadFailed`; exhaustive matches must handle it (`#3974`).
- Adapted `EngineOpenMlsProvider`, `device_tag::seal_device_tag`, and `history_key::generate_history_key_pair` to OpenMLS `d8f4c85cd4` (`openmls#2328`), removing `OpenMlsRand` bounds and `OpenMlsProvider::rand()`.
- Updated `pq-ciphersuites-experimental` ciphersuite codepoints to `draft-08` (`openmls#2354`: `0x0020`, `0x0021`, `0x0022` replacing provisional `0x0052`, `0x0051`, `0x0907`), keeping `pq-ciphersuites-experimental` off by default and production `supported_ciphersuites` gated strictly on `0x0001` (`#3973`).
- `AppGroupHydrationQuarantineReason` adds `UnsupportedCiphersuite` to mirror `GroupHydrationQuarantineReason::UnsupportedCiphersuite` for stored groups whose MLS ciphersuite is not enabled; exhaustive matches must handle it (`#3974`).
- `MarmotAppGroupHydrationQuarantineReason` adds `MARMOT_APP_GROUP_HYDRATION_QUARANTINE_REASON_UNSUPPORTED_CIPHERSUITE`; exhaustive C switches must handle it (`#3974`).
- `AppGroupHydrationQuarantineReasonFfi` adds `UnsupportedCiphersuite` (Swift `.unsupportedCiphersuite`, Kotlin `UNSUPPORTED_CIPHERSUITE`); exhaustive `switch` / `when` matches must handle it (`#3974`).
- `GroupHydrationQuarantineReason` adds `UnsupportedCiphersuite` for stored groups whose MLS ciphersuite is not enabled in the engine's configured `supported_ciphersuites` (`#3974`).

### Changed

- Reopening an engine without a stored group's MLS ciphersuite configured now quarantines the group with `GroupHydrationQuarantineReason::UnsupportedCiphersuite` (`"unsupported_ciphersuite"`) instead of `OpenMlsLoadFailed` (`#3974`).
- Incoming Welcome admission avoids duplicate Welcome deserialization on the normal join path while keeping unconfigured-suite refusal strictly before KeyPackage lookup or consumption (`#3974`).

### Fixed

- Picked up OpenMLS's `ResumptionPskStore` overflow eviction fix (`openmls#2229`), evicting the oldest entry from the first overflow onward.
- Durable batched invite plans now map unstarted caller-turn non-typed errors to per-member `StageFailed` instead of leaving members `Pending` on a `Failed` plan, and re-queue rather than immediately marking `EventTooLarge` when an interrupted multi-member size-refused batch shrinks to one invitee during roster reconciliation (`#3516`).
- Adopted OpenMLS `d8f4c85cd4` with the `ResumptionPskStore` oldest-first overflow eviction fix (`openmls#2229`).
- Durable batched invite plans now map unstarted caller-turn non-typed errors to per-member `StageFailed`, consolidate retry-cap handling across lookup/stage/drive errors, and re-queue rather than immediately failing with `EventTooLarge` when an interrupted multi-member size-refused batch shrinks to one invitee during roster reconciliation (`#3516`).

## Binding surface delta

- **Baseline:** `v0.22.0` (`6ef5a3480b93e1f7ba7ab2f12b997b6ce535b91b`)
- **Target:** `fa4920b2e62d11bc9a0f214602d224510b6d8dd3` (classified `minor`, target `0.23.0`)

## UniFFI (`marmot-uniffi`)

### Removed or changed exported types (breaking)

- Changed `AppGroupHydrationQuarantineReasonFfi`

## C ABI (`marmot-c`)

### Removed or changed exported types (breaking)

- Changed `MarmotAppGroupHydrationQuarantineReason`

## SQLite Storage Migrations

Downgrade across these migrations is unsupported. Upgrade all processes sharing an account database together and keep a pre-upgrade backup/export.

- `crates/storage-sqlite/src/base/migrations/0239_multi_suite_lifecycle_and_history_keys.rs`
