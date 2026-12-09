# MDK 0.22.0 → 0.23.0-rc.2 Integration Guide

## Scope and provenance

- **Baseline:** `v0.22.0` (`6ef5a3480b93e1f7ba7ab2f12b997b6ce535b91b`)
- **Target:** `0.23.0-rc.2` (`f30da894a74e1ae4ca4514ded9cf6f2481f8422a`)
- **Classified SemVer impact:** `minor`

## Impact triggers

- UniFFI breaking ABI changes (6): changed UniFFI type `AppGroupHydrationQuarantineReasonFfi`, changed UniFFI type `AppInvitePlanMemberFailureFfi`, changed UniFFI type `AppInvitePlanSourceFfi`, changed UniFFI type `AppInviteTreeModeFfi`, changed UniFFI type `InviteDeliveryProblemFfi`
- C ABI breaking changes (6): changed C type `MarmotAppGroupHydrationQuarantineReason`, changed C type `MarmotAppInvitePlanMemberFailureKind`, changed C type `MarmotAppInvitePlanSource`, changed C type `MarmotAppInviteTreeMode`, changed C type `MarmotInviteDeliveryProblem`
- SQLite storage migrations (11): migrations.rs, migrations.rs, 0237_transport_fanout_schedule.rs, 0239_multi_suite_lifecycle_and_history_keys.rs, 0241_drop_legacy_attachment_partials.rs
- Pending changelog.d fragment contains `### Breaking changes`
- Commit trailer `Release-Impact: minor` (14): c72c0737b (fix(cgka-engine,marmot-app): wave 2 follow-ups cleanup (#4065, #4068) (#4074)), 364116819 (deps(cgka-engine): bump OpenMLS to d8f4c85cd4 (draft-08 PQ codepoints) (#4073)), 9e370bf26 (Make the CGKA engine synchronous (#4035))

## Storage migrations (required upgrade coordination)

This release advances the SQLite account schema. Downgrade across these migrations is unsupported; update all processes opening the account database together:

- `crates/nostr-directory/src/cache/migrations.rs`
- `crates/storage-sqlite/src/base/migrations.rs`
- `crates/storage-sqlite/src/base/migrations/0237_transport_fanout_schedule.rs`
- `crates/storage-sqlite/src/base/migrations/0239_multi_suite_lifecycle_and_history_keys.rs`
- `crates/storage-sqlite/src/base/migrations/0241_drop_legacy_attachment_partials.rs`
- `crates/storage-sqlite/src/base/migrations/0242_cache_schema_versions.rs`
- `crates/storage-sqlite/src/base/migrations/0243_chat_activity_anchors.rs`
- `crates/storage-sqlite/src/base/migrations/0244_sign_in_ciphersuite.rs`
- `crates/storage-sqlite/src/base/migrations/0245_ratchet_tree_reference_receive.rs`
- `crates/storage-sqlite/src/base/migrations/0246_widen_backup_recovery_keys.rs`
- `crates/storage-sqlite/src/base/migrations/0247_ratchet_tree_reference_send.rs`

## Summary of changes

### Breaking changes

- `cgka_traits::KeyPackageLifecycleState`: added public `slot_withdrawal_pending_at: Option<Timestamp>` field.
- `marmot_app::MarmotAppConfig`: added public `supported_ciphersuites: Vec<u16>` field (struct literal callers should use `..Default::default()` or builder methods).
- `nostr_directory`: added public fields `all_valid_key_packages`, `own_secondary_slots`, `observed_own_derived_slots`, and `observed_slot_ciphersuites` to `AccountKeyPackageSlots`, `ciphersuite` to `SlotPublicationKeyPackage`, and `ciphersuite`, `advertised_ciphersuites`, `leaf_signature_key`, and `fresh` to `SlotKeyPackage`.
- `storage_sqlite`: added migration `0244_sign_in_ciphersuite` and public `ciphersuite: u16` field to `SignInRecord` and `ObservedSignIn`.
- Added `KeyPackageMetadata.advertised_ciphersuites: Vec<u16>` in `cgka-engine` on a non-`#[non_exhaustive]` struct; downstream struct literals or exhaustive destructuring must include the new field (`#3974`).
- Added `ciphersuite: u16` to `PrivateKeyPackageRequest` to support `kind 459` v2 ciphersuite-scoped private KeyPackage requests while keeping canonical `kind 459` v1 encoding for `0x0001` (`#3975`).
- `cgka_engine::recovery_key` and `marmot_session`: split recovery-key derivation/open APIs into explicit `recovery_public_key_v1`/`recovery_public_key_v2`, `open_with_recovery_key_v1`/`open_with_recovery_key_v2`, and `RECOVERY_V1_ENTROPY_LEN`/`RECOVERY_V2_ENTROPY_LEN` (`16` vs `32` bytes), replacing unversioned `RECOVERY_ENTROPY_LEN`, `derive_recovery_key_pair`, `recovery_public_key`, and `open_with_recovery_key`.
- `storage_sqlite`: changed `BackupHistorySource.recovery_public_key` from `[u8; 32]` to `Vec<u8>`, changed `SqliteAppStorage::retain_backup_restore_archives` to accept `&[u8]` (validated `1..=8192` bytes), and added SQLite migration `0246_widen_backup_recovery_keys` widening backup recovery-key columns across all six tables (`backup_recovery_key`, `backup_runs`, `backup_condemned_blobs`, `backup_schedule`, `backup_restore_catalog`, `app_event_imports`).
- `marmot_app`: changed `BackupHistoryAvailability.recovery_public_key` from `[u8; 32]` to `Vec<u8>`; `begin_recovery_words` (including UniFFI and C bindings) now generates 24 BIP-39 English words (`RecoveryKeyVersion::V2`) for new backup setup and recovery-word replacement while preserving legacy 12-word v1 support on restore and for existing 32-byte v1 roster keys.
- `cgka_traits::engine_state`: added `GroupLifecycleState::Reinitialized`, `EpochState::Reinitialized(Reinitialized)`, and `EpochState::is_reinitialized` / `EpochState::is_terminal` for Option B terminal predecessor settlement (`#3976`).
- `cgka_traits::engine`: added `GroupStateChange::GroupReinitialized { new_group_id, new_ciphersuite }`, `GROUP_SYSTEM_TYPE_GROUP_REINITIALIZED`, and `WelcomeMetadata::key_package_ref: Option<Vec<u8>>` (`#3976`).
- `cgka_traits::error`: added `EngineError::ReInitPredecessorMismatch`, `ReInitLeafMismatch`, `ReInitDeferred`, `ReInitDeferredCapacity`, `ReInitOfferLapsed`, and `ReInitAuthorizationFailed(&'static str)` (`#3976`).
- `cgka_traits::group`: added serde-defaulted `leaf_incarnations`, `reinit_offers`, `reinitialized`, and `reinit_origin` fields to `Group`, plus `ReInitTombstone` (with `without_secrets()`), `GroupReInitLineage`, `ReInitOldLeafKey`, `AcceptedReInitWelcome`, `StagedReInitCreatorOffer`, `ReceivedReInitOffer`, and `RedactedSecretBlob` (`#3976`).
- `cgka_traits::ingest`: added serde-defaulted `key_package_ref: Option<Vec<u8>>` to `PeeledContent::Welcome` (`#3976`).
- `cgka_traits::maintenance`: added serde-defaulted `reinit_request` and `reinit_candidates` fields to `GroupMaintenanceState`, plus `ReInitRequest` and `ReInitCandidate` (`#3976`).
- `cgka_traits::storage`: added serde-defaulted `kind: PrivateKeyPackageKind` (`Sibling` / `ReInitOffer`) to `IssuedPrivateKeyPackage` (`#3976`).
- `cgka_traits::transport_adapter`: added `FanoutPendingKind::ReInit` (`#3976`).
- `cgka_traits::welcome`: added serde-defaulted `reinit_deferred: Option<DeferredReInitWelcome>` to `PendingWelcome` (`#3976`).
- `transport_nostr_peeler`: changed `WelcomePeelProvenance::key_package_event_id` from `[u8; 32]` to `Option<[u8; 32]>` and added `key_package_ref: Option<Vec<u8>>` to support mutually exclusive `e`-tagged vs `i`-tagged kind `444` Welcome rumors (`#3976`).
- Added `SqliteTimingOperation::ReadOnlyConnectionWait` to `storage_sqlite::SqliteTimingOperation` and `RuntimePerformanceOperation::StorageReadOnlyConnectionWait` (`storage_read_only_connection_wait`) to `marmot_observability::RuntimePerformanceOperation` (re-exported by `marmot_app`) so WAL read-only companion connection waits are reported separately from read-write `storage_connection_wait` (`#3983`).
- Bumped workspace OpenMLS dependencies to `d8f4c85cd4` (`0.10.0-rc.1` / `openmls_traits 0.7.0-rc.1`, `openmls#2328`), merging `OpenMlsRand` into `OpenMlsCrypto` and removing `OpenMlsProvider::RandProvider` / `OpenMlsProvider::rand()`; direct Rust callers of `cgka_engine::provider::EngineOpenMlsProvider`, `cgka_engine::device_tag::seal_device_tag`, or `cgka_engine::history_key::generate_history_key_pair` must drop `OpenMlsRand` bounds and `provider.rand()` arguments.
- Updated `draft-ietf-mls-pq-ciphersuites` codepoints under the non-default `pq-ciphersuites-experimental` feature to `draft-08` (`openmls#2354`: `0x0020`, `0x0021`, `0x0022` replacing provisional `0x0052`, `0x0051`, `0x0907`; `0x0011` replacing `0x004E`); experimental/test stores or peers created on provisional codepoints do not interoperate with `draft-08`. Default production builds stay strictly on `0x0001` (`#3973`).
- Added `ratchet_tree_reference: Option<RatchetTreeReference>` to `cgka_traits::ingest::PeeledContent::Welcome`, `ratchet_tree: Option<RatchetTreeReference>` to `cgka_engine::private_key_packages::SiblingWelcome`, and `deferred_ratchet_tree_welcome: Option<PeeledMessage>` to `marmot_session::IngestEffects` / `AccountIngestEffects` (set these fields to `None` when constructing inline Welcome literals or patterns), and renamed internal session helper `RejoinRatchetTreeResolution::Retire` (`#3516`).
- Added account-database schema migration `0245_ratchet_tree_reference_receive`, creating tables `held_ratchet_tree_welcomes`, `ratchet_tree_blobs`, and `expired_ratchet_tree_invites`. Older binaries refuse schema version 245; schema downgrade is not supported (`#3516`).
- Added account-database schema migration `0247_ratchet_tree_reference_send`, creating tables `cgka_outbound_ratchet_tree_blobs` and `cgka_ratchet_tree_invite_custody` (while storing new `FoundingCreate`, `Reference`, `MissingRequiredCapabilities`, and `BlobUploadFailed` variants in existing `app_invite_plans` text columns). Older binaries refuse schema version 247; schema downgrade is not supported (`#3516`).
- Extended `cgka_traits`, `cgka_engine`, `marmot_session`, `marmot_app`, `marmot_uniffi`, and `marmot_c` enums/structs with `AppInvitePlanSource::FoundingCreate`, `AppInviteTreeMode::Reference`, `AppInvitePlanMemberFailure::{MissingRequiredCapabilities, BlobUploadFailed}`, `AppError::RatchetTreeBlobUploadFailed`, `MarmotKitError::RatchetTreeBlobUploadFailed`, and `MarmotStatus::RatchetTreeBlobUploadFailed = 136`; exhaustive `match` / `switch` callers must handle the new variants (`#3516`).
- `GroupHydrationQuarantineReason`, `AppGroupHydrationQuarantineReason`, `AppGroupHydrationQuarantineReasonFfi`, and `MarmotAppGroupHydrationQuarantineReason` add `UnsupportedCiphersuite` (`MARMOT_APP_GROUP_HYDRATION_QUARANTINE_REASON_UNSUPPORTED_CIPHERSUITE`) so reopening without a stored group's MLS ciphersuite enabled reports a dedicated quarantine reason instead of `OpenMlsLoadFailed`; exhaustive matches must handle it (`#3974`).
- `cgka_traits::maintenance::WelcomeDeliveryProblem` (re-exported by `marmot-app`), `marmot_uniffi::InviteDeliveryProblemFfi`, and `MarmotInviteDeliveryProblem` add `ProofOfWorkRequired` (`MARMOT_INVITE_DELIVERY_PROBLEM_PROOF_OF_WORK_REQUIRED`); exhaustive matches must handle it.
- Added `KeyPackageMetadata.advertised_ciphersuites: Vec<u16>` on a non-`#[non_exhaustive]` struct; downstream struct literals or exhaustive destructuring must handle the new field (`#3974`).
- Added `ciphersuite: u16` to `private_key_packages::PrivateKeyPackageRequest`, encoding canonical v1 JSON for `0x0001` and canonical v2 JSON with `"ciphersuite"` for other suites (`#3975`).
- Replaced unversioned `RECOVERY_ENTROPY_LEN`, `derive_recovery_key_pair`, `open_with_recovery_key`, and `Engine::{recovery_public_key, open_with_recovery_key}` in `recovery_key` with explicit v1 (`16`-byte entropy) and v2 (`32`-byte entropy, explicit `RecoveryKeyHpkeSuite`) APIs (`#3975`).
- Adapted `EngineOpenMlsProvider`, `device_tag::seal_device_tag`, and `history_key::generate_history_key_pair` to OpenMLS `d8f4c85cd4` (`openmls#2328`), removing `OpenMlsRand` bounds and `OpenMlsProvider::rand()`.
- Updated `pq-ciphersuites-experimental` ciphersuite codepoints to `draft-08` (`openmls#2354`: `0x0020`, `0x0021`, `0x0022` replacing provisional `0x0052`, `0x0051`, `0x0907`), keeping `pq-ciphersuites-experimental` off by default and production `supported_ciphersuites` gated strictly on `0x0001` (`#3973`).
- Added `ratchet_tree: Option<RatchetTreeReference>` to `private_key_packages::SiblingWelcome`; downstream constructors for v1–v3 sibling Welcomes must set `ratchet_tree: None` (`#3516`).
- Added `RatchetTreeCustodyStorage` methods and `OutboundRatchetTreeBlob` / `OutboundRatchetTreeBlobMetadata` storage types required of `StorageProvider` backends, plus `confirm_*` / `commit_prepared_founding_create` / outbound reference API updates (`#3516`).
- `Engine` and `CgkaEngine` operations now return directly and need no async runtime. Remove `.await` from engine calls and `async` from implementations of `CgkaEngine`. Session networking and account-inbox signing remain asynchronous (mdk#3502).
- Added public field `supported_ciphersuites: Vec<u16>` to `MarmotAppConfig` (use `MarmotAppConfig::white_noise().with_supported_ciphersuites(...)` or `..Default::default()`).
- Changed `BackupHistoryAvailability.recovery_public_key` from `[u8; 32]` to `Vec<u8>`; `begin_recovery_words` now generates 24 BIP-39 English words (`RecoveryKeyVersion::V2`) when backups are newly enabled or recovery words are replaced (`#3975`).
- Extended `AppInvitePlanSource` (`FoundingCreate`), `AppInviteTreeMode` (`Reference`), `AppInvitePlanMemberFailure` (`MissingRequiredCapabilities`, `BlobUploadFailed`), and `AppError` (`RatchetTreeBlobUploadFailed`) (`#3516`).
- `AppGroupHydrationQuarantineReason` adds `UnsupportedCiphersuite` to mirror `GroupHydrationQuarantineReason::UnsupportedCiphersuite` for stored groups whose MLS ciphersuite is not enabled; exhaustive matches must handle it (`#3974`).
- Re-exported `WelcomeDeliveryProblem` adds `ProofOfWorkRequired` when all answering inbox relays refuse an outbound Welcome for insufficient NIP-13 proof of work even after MDK's bounded PoW pre-check and retry; exhaustive matches must handle it.
- Appended `MarmotStatus::RatchetTreeBlobUploadFailed = 136`, extended `MarmotAppInvitePlanSource` (`FoundingCreate`), `MarmotAppInviteTreeMode` (`Reference`), and `MarmotAppInvitePlanMemberFailureKind` (`MissingRequiredCapabilities`, `BlobUploadFailed`) (`#3516`).
- `MarmotAppGroupHydrationQuarantineReason` adds `MARMOT_APP_GROUP_HYDRATION_QUARANTINE_REASON_UNSUPPORTED_CIPHERSUITE`; exhaustive C switches must handle it (`#3974`).
- `MarmotInviteDeliveryProblem` adds `MARMOT_INVITE_DELIVERY_PROBLEM_PROOF_OF_WORK_REQUIRED` for Welcomes refused by all answering inbox relays for NIP-13 proof of work even after MDK's bounded PoW pre-check and retry; exhaustive C switches must handle it.
- Extended `AppInvitePlanSourceFfi` with `FoundingCreate`, `AppInviteTreeModeFfi` with `Reference`, `AppInvitePlanMemberFailureFfi` with `MissingRequiredCapabilities` / `BlobUploadFailed`, and `MarmotKitError` with `RatchetTreeBlobUploadFailed` (`#3516`).
- `AppGroupHydrationQuarantineReasonFfi` adds `UnsupportedCiphersuite` (Swift `.unsupportedCiphersuite`, Kotlin `UNSUPPORTED_CIPHERSUITE`); exhaustive `switch` / `when` matches must handle it (`#3974`).
- `InviteDeliveryProblemFfi` adds `ProofOfWorkRequired` (Swift `.proofOfWorkRequired`, Kotlin `PROOF_OF_WORK_REQUIRED`) for Welcomes refused by all answering inbox relays for NIP-13 proof of work even after MDK's bounded PoW pre-check and retry; exhaustive `switch` / `when` matches must handle it.
- Added public field `ciphersuite: u16` to `SignInRecord` and `ObservedSignIn` (backed by migration `0244_sign_in_ciphersuite`).
- Changed `BackupHistorySource.recovery_public_key` from `[u8; 32]` to `Vec<u8>` and changed `SqliteAppStorage::retain_backup_restore_archives` key parameter from `&[u8; 32]` to `&[u8]` (validated `1..=8192` bytes).
- Added account-database schema migration `0242_cache_schema_versions`, which creates `cache_schema_versions` and records version 1 of the `timeline` cache for the `message_timeline` table a database already has, so the upgrade rebuilds nothing. Older binaries refuse schema version 242; schema downgrade is not supported.
- Added account-database schema migration `0243_chat_activity_anchors`. It moves the `retained_activity_sort_at` and `accepted_activity_insert_order` columns of `chat_list_rows` into the new `chat_activity_anchors` table, and drops them. It also replaces `chat_list_projection_meta` with the `chat_list` row of `cache_schema_versions`. A chat list already built at the current projection version keeps every chat's place without a rebuild; an older one is rebuilt by `install_caches` at the first open instead of at the first chat-list read. Older binaries refuse schema version 243; schema downgrade is not supported (#3506).
- Added account-database schema migration `0245_ratchet_tree_reference_receive`, creating `held_ratchet_tree_welcomes`, `ratchet_tree_blobs`, and `expired_ratchet_tree_invites`. Older binaries refuse schema version 245; schema downgrade is not supported (`#3516`).
- Added account-database schema migration `0247_ratchet_tree_reference_send` creating `cgka_outbound_ratchet_tree_blobs` and `cgka_ratchet_tree_invite_custody` (and persisting `FoundingCreate`, `Reference`, `MissingRequiredCapabilities`, and `BlobUploadFailed` variants in existing `app_invite_plans` text columns) (`#3516`).
- Added public field `slot_withdrawal_pending_at: Option<Timestamp>` to `KeyPackageLifecycleState`.
- Added `ratchet_tree_reference: Option<RatchetTreeReference>` to `ingest::PeeledContent::Welcome` (`#[serde(default, skip_serializing_if = "Option::is_none")]`); struct literals and exhaustive match arms matching inline Welcomes must set or match `ratchet_tree_reference: None` (`#3516`).
- Extended `ConfirmedCommit` / `PendingRatchetTreeRef` and added `RatchetTreeCustodyStorage` and outbound reference-send / custody types (`RatchetTreeCustodyRecord`, `RatchetTreeInviteCustodyRecord`, `RatchetTreeCustodyState`, `RatchetTreeInviteOutcome`) on storage/engine traits (`#3516`).
- `CgkaEngine` methods now return results directly. Remove `async` from implementations and `.await` from calls. `InboxSealer` and `TransportAdapter` remain asynchronous (mdk#3502).
- `GroupHydrationQuarantineReason` adds `UnsupportedCiphersuite` for stored groups whose MLS ciphersuite is not enabled in the engine's configured `supported_ciphersuites` (`#3974`).
- `maintenance::WelcomeDeliveryProblem` adds `ProofOfWorkRequired` for Welcomes refused by all answering inbox relays for insufficient proof of work; exhaustive matches must handle it.
- `TransportEndpointFailure` adds `required_pow_difficulty: Option<u8>` (serde-defaulted, omitted when `None`) for the required bit count parsed from a relay's `pow:` refusal.
- `engine::SealedWelcome` adds `rewrap_material: Option<Vec<u8>>`, `maintenance::DurableTransportFanout` adds `pow_message: Option<TransportMessage>` (serde-defaulted), and `message::StoredMessagePayload::{OutboundWelcome, StagedInviteWelcome}` add `rewrap_material: Option<Vec<u8>>` (binary codec variants `21` and `22`, preserving variants `0..=20` byte-for-byte).

### Added

- Exposed `AccountCatchUpFailure::classification(&self) -> SyncFailureClassification` on `marmot-app` so callers and conformance probes can distinguish account-worker timeouts from transport or storage catch-up failures (#2102).
- Multi-suite KeyPackage slot publication, per-ciphersuite lifecycle maintenance, disabled secondary slot withdrawal with durable pending intent and backoff, and expired material sweep across `marmot-session` and `marmot-app` (default runtime configuration remains `[0x0001]`).
- `cgka_traits::KNOWN_SECONDARY_CIPHERSUITE_IDS` and `nostr_directory::account_key_package_slots_from_records_with_secondary` to inspect declared and observed derived secondary KeyPackage slots.
- Sign-in classification Conditions 1–3, logical-device secondary pairing preserving primary `KeyPackageRef`, decoded-ciphersuite sign-in suppression and compromise checks, and removed-device secondary slot withdrawal in `marmot-app`.
- Implemented derived KeyPackage suite-slot helpers (`SUITE_SLOT_DERIVATION_DOMAIN`, `derive_suite_slot`, `derive_suite_slot_hex`, `parse_canonical_slot_id`) in `cgka-traits` for deterministic derivation of secondary slots from the `0x0001` primary slot (`#3974`).
- Added full-list `LeafNode.capabilities.ciphersuites` advertisement on KeyPackages and own commits, and `Engine::{own_leaf_ciphersuites_stale, own_leaf_advertises_ciphersuite, sibling_leaf_advertises_ciphersuite}` in `cgka-engine` while keeping the default runtime suite gate unchanged (`#3974`, `#3973`).
- Implemented spec-compliant creator PQ ciphersuite selection (`foundation/key-packages.md#selection-and-lifecycle` step 3) behind the default-off `#3973` Option A gate: multi-suite founding group candidate ranking and device preservation in `nostr-directory`, explicit founding ciphersuite group creation in `cgka-engine`/`marmot-session`, creator suite selection across invitees and own-account linked siblings in `marmot-app` (preserving `#3516` external ratchet trees and `FoundingCreate` durable plans), and ordered multi-suite pairing fallback in `marmot-app` (`#3975`).
- Added `kind 459` v2 (`"ciphersuite"`-scoped private KeyPackage requests) and `28 KiB` (`28,672`-byte) single-ciphersuite `kind 460` hand-off batching across `cgka-engine`, `storage-sqlite`, `marmot-session`, and `marmot-app`, scoping sibling stock, requests, responses, hand-offs, and Add admission to the target ciphersuite (`#3975`).
- Exposed `history_public_key_for_ciphersuite`, `seal_history_for_ciphersuite`, and `open_history_for_ciphersuite` on `AccountDeviceSession` and `AccountDeviceRuntime` (`#3975`).
- Implemented **Recovery Key v2** (`marmot#545`, `mdk#3975` PR 2.2b-2): 24-word BIP-39 recovery keys deriving `(kem_id = 0x647a, kdf_id = 0x0002, aead_id = 0x0003)` (`MLKEM768-X25519` + `HKDF-SHA384` + `ChaCha20Poly1305`) via `HKDF-SHA384` and `draft-ietf-hpke-pq` labeled `SHAKE256` `DeriveKeyPair`, encoded as tagged `0x02 || kem_id || kdf_id || aead_id || pk` (`1,223` bytes) independently of default MLS `supported_ciphersuites = [0x0001]` (`#3973`).
- Added `"v": 2` backup archive, head (`"marmot backup v2"`), and pointer (`HKDF-SHA384`, `"marmot backup pointer v2"` AAD) support in `marmot-app` alongside full legacy v1 retention and 12/24-word manual restore.
- Support explicit ciphersuite queries and device-group creation on `AccountDeviceSession` and `AccountDeviceRuntime` (`ciphersuite_id`, `group_ciphersuite_id`, `own_signature_key_for_ciphersuite`, chosen-id creation under an explicit ciphersuite, and `validate_received_private_key_package_for_ciphersuite`) while keeping default runtime `supported_ciphersuites` unchanged at `[0x0001]` (`#3975`, `#3973`).
- Added `MaintenanceStorage::list_reinit_guard_group_ids` (bulk unsettled `ReInit` guard lookup) and `cgka_traits::welcome::DeferredReInitWelcome` metadata (`#3976`).
- Implemented `marmot.group.reinit.v1` (`0x8010`), `kind 462` / `kind 463` KeyPackage request/offer codecs and O(1) reuse (with fixed 7-day `604,800`s remaining-lifetime floor and `0 mod 2048` padding alignment), `0x800e` device-group exclusion (`authorization_failed`), durable `(leaf_index, incarnation_start_epoch)` tracking, Phase-1 `Recovering -> Reinitialized` terminal convergence, Phase-2 `G_new` creation with rotated `0x8004` `nostr_group_id` and inline or external ratchet trees, strict Epoch-1 authentication (`GroupInfo.signer == 0x8010.primary_creator_signature_key`, 1-to-1 `ReInitLeafProofV1` bijection), fail-closed lapse handling, atomic secret/offer erasure, open-time and explicit abandonment sweeps (`sweep_expired_reinit_predecessors`; periodic background scheduling deferred to PR 2.3c), deferred Welcome restart/retry recovery (`reevaluate_pending_reinit_welcomes`), and explicit dismissal (`#3976`, `marmot#546`; default runtime `supported_ciphersuites` remains `[0x0001]`).
- Added `SqliteAppStorage::account_group_state` (`StoredAccountGroupState`) to read a group's projected app row together with its engine-owned leave-request, disband-request, disband-candidate, and disband-tombstone overlays from a single deferred WAL read-only snapshot (`#3983`).
- Added receiving support for out-of-band external ratchet-tree Welcomes (`marmot.feature.ratchet_tree_reference.v1` / `0xf2e1`) and `SiblingWelcomeV4` device-group deliveries, including strict kind `444` `ratchet_tree` tag parsing and `blossom-v1` locator canonicalization, non-consuming pre-fetch MLS inspection with `MLS-Exporter("marmot", "ratchet-tree-v1", 32)` key derivation, dial-safe bounded Blossom blob fetching with in-flight download budget reservations and ChaCha20-Poly1305 verification (`MLS-Exporter` key + `"marmot-ratchet-tree-v1"` AAD + NIP-44 padding), durable held retries and R10 budgets, atomic held-to-sibling-stash transfer, per-delivery rejoin confirmation/retry support, bounded Decision 7 expired-invite notices naming the authenticated transport sender (with `MarmotApp` read/dismiss accessors), and `0xf2e1` advertisement in published KeyPackage `LeafNode.capabilities.extensions` (`#3516`).
- Implemented `#3516` PR 5 ("Send by reference, with custody"):
  - **R7 & R5 send orchestration:** Select inline Welcome when within 64 KiB and relay limits, or external ratchet-tree reference (`0xF2E1`) when all commit invitees (including automatically selected founding siblings) advertise `0xF2E1`, without adding `0xF2E1` to group `RequiredCapabilities` and while keeping `use_ratchet_tree_extension` active so later inline Commits still embed the tree. Encrypt padded TLS ratchet-tree payloads (`application/octet-stream`), upload to configured media endpoints (up to 2, canonical extensionless `blossom-v1` URL) using a fresh ephemeral keypair per blob before publishing Commits/Welcomes, and fall back to inline when inline fits or return `RatchetTreeBlobUploadFailed`.
  - **Mixed-capability invites & Decision 9 Option A founding:** Split mixed-capability existing-group invites sequentially into inline batches first and external-reference batches second. For mixed founding creation, refuse legacy invitees missing a founded group requirement (such as `0x800d` / `account-devices.v1`) immediately with `MissingRequiredCapabilities` without creating the group or consuming siblings, otherwise found with capable invitees plus capable founding siblings and enqueue legacy invitees (with deferred `initial_admins`) as sequential inline `Add`s in a `FoundingCreate` plan. Upgrade oversized external sibling Adds to `SiblingWelcomeV4`.
  - **R8 30-day Blossom custody & R12 expired invitations:** Persist custody deadlines before publish, run periodic off-worker custody maintenance to repair missing blobs before `available_until`, delete released blobs via their ephemeral upload keypair after `available_until` (never early on completion evidence), delete blobs on upload/publish failure or post-crash abandonment, and emit durable `AppExpiredInvitation` observations exposed through `MarmotApp`, `Marmot::{expired_invitations, dismiss_expired_invitation}`, and C ABI `marmot_expired_invitations` / `marmot_dismiss_expired_invitation` (`#3516`).
- Support NIP-13 proof-of-work mining for outbound NIP-59 gift-wrapped Welcomes (`transport-nostr-peeler`, `marmot-session`, `marmot-app`): MDK pre-checks cached NIP-11 `limitation.min_pow_difficulty` before sealing, reactively re-wraps and retries on NIP-20 `pow:` rejections (up to a 22-bit cap) without re-invoking the account signer, caches learned per-relay PoW requirements, and surfaces `WelcomeDeliveryProblem::ProofOfWorkRequired` when all answering inbox relays still refuse the Welcome for proof of work.
- Added `Engine::{own_leaf_ciphersuites_stale, own_leaf_advertises_ciphersuite, sibling_leaf_advertises_ciphersuite}` (`#3974`).
- Multi-suite ciphersuite configuration and queries (`supported_ciphersuite_ids`, `own_signature_keys`), per-ciphersuite KeyPackage capability and lifecycle methods (`key_package_advertises_current_capabilities_for_ciphersuite_id`, `stage_key_package_replacement_for_ciphersuite_id`, `promote_key_package_lifecycle_for_ciphersuite_id`, `retire_key_package_lifecycle_material`), and device-group leaf ciphersuite inspection (`own_leaf_advertises_ciphersuite_id`, `sibling_leaf_advertises_ciphersuite_id`, `sibling_leaf_advertised_ciphersuites`).
- Added `ciphersuite_preference_rank`, `preferred_ciphersuites`, `preferred_ciphersuite_ids`, `Engine::create_group_with_optional_group_id_and_ciphersuite_and_siblings_and_audit_context`, and `KeyPackageRequirements::validate_for_ciphersuite_ids` to support spec-compliant creator ciphersuite selection (`#3975`).
- Added `MAX_HAND_OFF_RAW_BYTES`, `hand_off_encoded_len`, `partition_hand_off_batches`, `private_key_package_ciphersuite_id`, and `private_key_package_stock_for_ciphersuite` (`#3975`).
- Added `engine::validate_configured_ciphersuite`, `Engine::create_group_with_chosen_id_and_ciphersuite_and_audit_context`, `device_tag::device_tag_claim_for_ciphersuite`, and `private_key_packages::validate_received_private_key_package_for_ciphersuite` (`#3975`).
- Implemented **Recovery Key v2** (`marmot#545`): `MLKEM768-X25519` / `HKDF-SHA384` / `ChaCha20Poly1305` (`0x647a` / `0x0002` / `0x0003`) via `hpke-rs` + `hpke-rs-rust-crypto/experimental` decoupled from MLS `supported_ciphersuites = [0x0001]` (`#3973`), tagged `0x02 || ...` encoding/decoding (`parse_recovery_public_key`, `recovery_key_version`, `encode_recovery_v2_public_key`), and version-aware `seal_to_recovery_key` / `open_with_recovery_key_v2` alongside legacy v1.
- Added `SiblingWelcomeV4` wire encoding/decoding, `ratchet_tree_blob` encryption/verification (`MLS-Exporter("marmot", "ratchet-tree-v1", 32)` + ChaCha20-Poly1305 + NIP-44 padding), non-consuming pre-fetch inspection (`inspect_welcome_for_ratchet_tree_fetch`, `inspect_sibling_welcome_for_ratchet_tree_fetch`, `inspect_rejoin_welcome_for_ratchet_tree_fetch`), external-tree join/ingest/rejoin helpers, and `0xF2E1` leaf capability advertisement excluded from group `RequiredCapabilities` (`#3516`).
- Added outbound external ratchet-tree reference preparation, padding/encryption for upload before publish, R8 custody state transitions (never deleted early on completion evidence; condemned on abandonment/rollback/branch loss), R12 expired-invitation observation tracking, Decision 9 Option A mixed-capability founding validation, and `SiblingWelcomeV4` external sibling Add generation (`#3516`).
- `MarmotAppConfig::with_supported_ciphersuites`, multi-suite KeyPackage inventory projection across primary and derived secondary slots, sign-in classification/pairing and compromise checks for secondary slots, and removed-device secondary slot withdrawal.
- Wired creator ciphersuite selection into group creation, direct-conversation creation, own-account linked-sibling founding, and ordered multi-suite device pairing fallback while keeping default `supported_ciphersuites` strictly on `[0x0001]` under `#3973` Option A (`#3975`).
- Added `kind 459` v2 (`want_private_key_packages_for_ciphersuite`) and `28 KiB` single-ciphersuite `kind 460` batching so siblings maintain, request, hand over, and admit private KeyPackages independently per ciphersuite without falling back to other suites or public KeyPackages (`#3975`).
- Support Recovery Key v2 (`"v": 2` backup archives, heads, and `HKDF-SHA384` / `"marmot backup pointer v2"` pointers) while retaining legacy `"v": 1` writing for unreplaced 32-byte v1 roster keys and accepting both 24-word v2 and 12-word v1 phrases in `begin_backup_restore` (`marmot#545`).
- `MarmotAppRuntime::abandon_uploaded_media` releases the staging rows of uploaded references a host will not admit, such as a `send = false` upload whose send was cancelled or refused for good, so those uploads no longer hold one of the account's 256 staging slots for seven days. References a pending or engine-owned message owns keep their staging (`#4102`).
- `MarmotAppRuntime::submit_prepared_media_reply_snapshot` admits an uploaded media snapshot as a reply under a stable client token, with `submit_reply`'s `e` and `q` tags and target rule. It consumes the captured draft only while that revision is current and replies to the same target, so a newer or cleared composer draft no longer fails a media reply or its retry with `MessageDraftRevisionConflict` (`#4103`).
- `MarmotAppRuntime::submit_tagged_media` durably admits uploaded attachments and application
  tags in one message and recovers the same send with the original client token.
- Added external ratchet-tree receive orchestration (`ratchet_tree_receive`), R10 download budget reservations and per-locator byte caps in bounded Blossom retrieval, off-worker rejoin confirmation (including startup-hydration deferral), `MarmotApp::expired_ratchet_tree_invites` / `dismiss_expired_ratchet_tree_invite`, and `0xF2E1` leaf capability registration (`#3516`).
- Added `MarmotApp` send-by-reference upload/fallback orchestration, mixed-capability sequential invite splitting and Decision 9 Option A founding creation, `SiblingWelcomeV4` device-group Adds, off-worker `Job::RatchetTreeCustody` 30-day repair/deletion sweeps, and `expired_invitations` / `dismiss_expired_invitation` accessors returning `AppExpiredInvitation` (`#3516`).
- Parse `limitation.min_pow_difficulty` from NIP-11 relay documents in `RelayCapsCache`, remember per-relay PoW difficulties learned from NIP-20 `pow:` rejections, and wire them through `AppRelayEventLimits` for outbound Welcome PoW pre-check and reactive retry.
- `marmot_abandon_uploaded_media` is the C binding of `abandon_uploaded_media`. Requires the matching header and library (`#4102`).
- `marmot_send_prepared_media_reply_with_client_token` is the C binding of `send_prepared_media_reply_with_client_token`; free its result with `marmot_local_send_acceptance_free`. Requires the matching header and library (`#4103`).
- `marmot_submit_tagged_media` durably admits uploaded attachments and
  application tags in a single kind-9 message with a client token.
- Added `MarmotAppExpiredInvitation`, `MarmotAppExpiredInvitationList`, `marmot_app_expired_invitation_free`, `marmot_app_expired_invitation_list_free`, `marmot_expired_invitations`, and `marmot_dismiss_expired_invitation` (`#3516`).
- `Marmot::abandon_uploaded_media` releases the staging of uploaded references a host will not admit after a Cancel or a terminal refusal. Without it, about 256 such uploads within a week blocked every media upload on the account until they expired (`#4102`).
- `Marmot::send_prepared_media_reply_with_client_token` admits uploaded media as a reply to `target_message_id` with a stable client token and an optional captured draft revision, so a media reply and its retries no longer depend on `send_message_draft_with_client_token` and fail with `MessageDraftRevisionConflict` once the composer moves on (`#4103`).
- `Marmot::submit_tagged_media` durably admits a kind-9 message with uploaded
  attachments and application tags. Reusing the original client token and
  payload recovers the same local send identity.
- Added `AppExpiredInvitationFfi` and `Marmot::expired_invitations` / `Marmot::dismiss_expired_invitation` (`#3516`).
- `SqliteAccountStorage::list_key_package_lifecycles` returning all persisted ciphersuite KeyPackage lifecycle rows, `SqliteAppStorage::sign_in_removals` listing recorded sign-in removal timestamps, and `SqliteAppStorage::dismiss_paired_secondary_sign_ins`.
- Added ciphersuite-scoped private KeyPackage need storage helpers (`private_key_package_need_for_ciphersuite`, `put_private_key_package_need_for_ciphersuite`, `delete_private_key_package_need_for_ciphersuite`, and `list_private_key_package_needs_for_issuer`) cleared atomically when discarding a sibling (`#3975`).
- Added migration `0246_widen_backup_recovery_keys` widening recovery public key length bounds to `BETWEEN 1 AND 8192` across `backup_recovery_key`, `backup_runs`, `backup_condemned_blobs`, `backup_schedule`, `backup_restore_catalog`, and `app_event_imports` (`#3975`).
- Added `SqliteAppStorage::install_caches(&CacheRebuildContext)`. It drops, recreates and rebuilds, in one transaction, each cache whose registered version differs from the version in `cache_schema_versions`, and returns the rebuild's error with the old tables kept. `CacheRebuildContext` names the local account and its mention classifier, which the chat-list cache counts unread mentions with. `marmot-app` calls it on every account open; a host that opens account storage without `marmot-app` must call it once per open, before any read (#3505, #3506).
- Added `SqliteAppStorage` helpers for R10-bounded held external-tree Welcomes, atomic held-to-sibling-stash transfer, verified encrypted blob LRU caching, and bounded/age-pruned Decision 7 expired-invite notices (`#3516`).
- Exported `SUITE_SLOT_DERIVATION_DOMAIN`, `derive_suite_slot`, `derive_suite_slot_hex`, and `parse_canonical_slot_id` in `cgka_traits` (and `cgka_traits::app_components`) (`#3974`).
- `KNOWN_SECONDARY_CIPHERSUITE_IDS` constant and `MaintenanceStorage::list_key_package_lifecycles` with a default fallback returning the `DEFAULT_CIPHERSUITE_ID` row.
- Added `ratchet_tree_reference` module (`RatchetTreeReference`, `RatchetTreeLocator`, `RATCHET_TREE_REFERENCE_FEATURE`, `RATCHET_TREE_REFERENCE_EXTENSION_TYPE` / `0xF2E1`, `RATCHET_TREE_REFERENCE_CAPABILITY`, exporter/AEAD constants, and canonical `blossom-v1` URL validation) (`#3516`).
- `InboxSealer` adds defaulted `seal_welcome_with_pow`, `seal_welcome_for_pow`, `rewrap_welcome_with_pow`, `message_pow_difficulty`, and `sealed_welcome_len_with_pow` methods; `TransportAdapter` adds defaulted `cached_relay_pow_difficulty` and `note_relay_pow_difficulty` methods.

### Changed

- Updated `nostr-directory` KeyPackage selection, journal/deletion fencing, and follow-availability caching (directory cache migration `v6`) to deduplicate multi-suite logical devices when the primary `0x0001` slot's `LeafNode.capabilities.ciphersuites` advertises the derived secondary slot's ciphersuite, and to cascade `kind 5` `a`-tag deletions and journal address-deletion barriers from canonical primary slots to derived secondary slots (`#3974`).
- Wired device-group history keys and `kind 473` sealed history deliveries to use the device group's active ciphersuite, handling `1,216`-byte `MLKEM768-X25519` history keys and `1,204`-byte `sealed` envelopes with a `22 KiB` (`22,528`-byte) inline plaintext ceiling and dynamic Blossom fallback while leaving `0x0001` behavior unchanged (`#3975`).
- Widened `device-roster-v1` (`0x800e`) and `device-tag-v1` (`0x800f`) vector bounds from 255 to 8,192 bytes and `device-pairing` bounds (`SIGNATURE_KEY_MAX_LEN` 4,096 B, `MAX_CONTENT_LEN` 10,240 B) over existing wire formats while keeping `0x0001` encodings byte-identical (`#3975`).
- Updated `cgka-engine` device tagging to sign and verify `0x800f` tags using the device group's active MLS ciphersuite signature scheme (supporting both `Ed25519` and post-quantum schemes under `pq-ciphersuites-experimental`), and updated device pairing and device-group creation to enforce ciphersuite matching and found new device groups matching the confirmed KeyPackage's ciphersuite (`#3975`).
- Routed `SqliteAppStorage::avatar_target_presentations`, `SqliteAppStorage::is_user_blocked`, and `MarmotApp::group()` through the WAL read-only companion connection so `conversation_local_read`, `conversation_presentation`, and `subscribe_group_state` initial snapshots complete without waiting behind active read-write transactions (`#3983`).
- Populated `LeafNode.capabilities.ciphersuites` on built KeyPackages, founding groups, self-updates, and own UpdatePath commits with the engine's deduplicated locally supported ciphersuites (plus the active suite), and included advertised ciphersuites in `key_package_advertises_current_capabilities_for_ciphersuite` (`#3974`).
- Scoped per-`(recipient, ciphersuite)` retained caps, request re-counting, and at-cap reissuance in `issue_private_key_packages_for_ciphersuite`, decoupled `KeyPackageRequirements::supported_by_leaf` from the device group's ciphersuite, and verified device-group leaf tags with the active group signature scheme (`#3975`).
- Signed and verified `0x800f` device tags using the device group's active MLS ciphersuite signature scheme instead of hardcoding Ed25519 (`#3975`).
- Reopening an engine without a stored group's MLS ciphersuite configured now quarantines the group with `GroupHydrationQuarantineReason::UnsupportedCiphersuite` (`"unsupported_ciphersuite"`) instead of `OpenMlsLoadFailed` (`#3974`).
- Incoming Welcome admission avoids duplicate Welcome deserialization on the normal join path while keeping unconfigured-suite refusal strictly before KeyPackage lookup or consumption (`#3974`).
- Wired device-group history keys and `kind 473` deliveries to the active device group's ciphersuite, enforcing the `22 KiB` (`22,528`-byte) inline plaintext ceiling for `MLKEM768-X25519` and dynamically falling back to Blossom when oversized (`#3975`).
- Enforced device-group ciphersuite matching and `own_signature_key_for_ciphersuite` selection in device pairing and device-group creation so new device groups adopt the confirmed KeyPackage's ciphersuite when supported (`#3975`).
- Validated handed-over private KeyPackage device tags under the device group's active ciphersuite (`#3975`).
- `marmot_begin_recovery_words` now returns 24 BIP-39 words (Recovery Key v2) and `marmot_begin_backup_restore` accepts both 24-word v2 and legacy 12-word v1 phrases, with `recovery_public_key_hex` returning variable-length hex (`2,446` chars for v2, `64` chars for legacy v1) and no C ABI break (`#3975`).
- `begin_recovery_words` now returns 24 BIP-39 words (`RecoveryKeyVersion::V2`, `MLKEM768-X25519` / `HKDF-SHA384` / `ChaCha20Poly1305`), `begin_backup_restore` accepts both 24-word v2 and legacy 12-word v1 phrases, and `recovery_public_key_hex` carries variable-length hex (`2,446` chars for v2 `tagged_pk`, `64` chars for legacy v1) (`#3975`).
- Widened `DEVICE_ROSTER_TAG_SIGNATURE_KEY_MAX_LEN`, `DEVICE_ROSTER_RESERVED_KEY_MAX_LEN`, and `DEVICE_TAG_VECTOR_MAX_LEN` from 255 to 8,192 bytes over existing QUIC varints while keeping `<= 255`-byte `0x0001` encodings byte-identical (`#3975`).

### Fixed

- Fixed large-group post-join maintenance commit and push-announce thundering herds on reopen (`marmot-session`, `marmot-app`): scaled post-join `SelfUpdate` contention jitter and join-window push-announce spread with member count above 10 members (up to 15 min), re-armed stale large-group post-join `Jitter` deadlines expired during offline/restart gaps instead of firing simultaneously at reopen, and reset `MaintenancePhase::Retry` obligations with no in-flight `SelfUpdate` evolution back to `Quiet` on valid peer state-bearing input (#2102).
- Fixed spurious account-wide recovery coverage loss during in-place group subscription repacks (`transport-nostr-adapter`): when a retiring batch still has an unfinished replay stream holding buffered history copies that a replacement batch already asks for on the same route and relay from no later a floor, those copies are now tracked as owed `replayed` obligations until delivered or settled instead of being discarded as immediate loss (#3917).
- Triggered external ratchet-tree Welcomes during founding group creation whenever inline Welcomes exceed a recipient relay's `max_event_bytes`, even when total size stays under the 64 KiB threshold (`#3975`).
- Close surviving `ConversationWindowHandle`s immediately when `RuntimeConversationWindowSubscription` is dropped, instead of waiting for the background window actor task to be scheduled and observe channel closure.
- Isolated transient local storage (`SQLITE_BUSY` / `SQLITE_LOCKED`), transient I/O, and receipt-check failures on the live-receive path (`#4018`): live receive no longer drops dequeued deliveries when receipt checks fail, and transient live-receive failures are durably parked in `account_delivery_spill` for retry (starting with a short 2-second retry floor before falling back to the spill table's durable exponential backoff, preserving adapter cursor pins until stored and keeping pending own-echo confirmations eligible) instead of tearing down the account worker into reconnect backoff. Full worker teardown and reconnect backoff remain reserved for transport-fatal or session-unusable errors (`TransportClosed`, `AccountNotActive`, closed/corrupt/full storage, `RuntimeStopping`) and spill fallback failures.
- Retry incomplete canonical primary KeyPackage discovery during post-quantum device pairing and device-group creation using the completion-aware account slot inventory instead of a 12-publication fetch, keeping immediate refusal when a completed read establishes the primary is missing (`#4116`).
- Fixed a 100% CPU spin loop in background convergence when an expired undecryptable message had already been retried in a later epoch, ensuring expired rows are evicted cleanly and unattempted expired rows still get one peel attempt before eviction. Also added exponential backoff for repeated zero-progress `Ready` wakes and skipped post-tick invite and recovery scans on no-op or continuation-only scheduled convergence ticks (#4079).
- Enabled adaptive reconnect backoff with jitter (`adjust_retry_interval(true)`) on SDK relay connections so persistently unreachable group relays back off up to 60 seconds instead of hammering DNS and TCP connects every 5 seconds, and immediately wake `Disconnected` read relays on `ConnectivityRestored` edges (#4092).
- Preserved `RecoveryRunner` background windows across `Idle` timer wakes, routine non-debt wakes, unrelated `PriorityHints` changes, and sibling relay reconnects (using the ledger un-cover mark for route-scoped loss and released receipts), eliminating infinite rolling-window empty sweep loops on tail-less group routes (#4092).
- Fixed re-adding a reaction emoji within the same second after removing it: `marmot-app` now advances the new reaction's `created_at` past any already-recorded reaction event id in the group instead of minting the retracted id and leaving the re-added reaction hidden.
- Picked up OpenMLS's `ResumptionPskStore` overflow eviction fix (`openmls#2229`), evicting the oldest entry from the first overflow onward.
- Durable batched invite plans now map unstarted caller-turn non-typed errors to per-member `StageFailed` instead of leaving members `Pending` on a `Failed` plan, and re-queue rather than immediately marking `EventTooLarge` when an interrupted multi-member size-refused batch shrinks to one invitee during roster reconciliation (`#3516`).
- Adopted OpenMLS `d8f4c85cd4` with the `ResumptionPskStore` oldest-first overflow eviction fix (`openmls#2229`).
- Triggered external ratchet-tree Welcomes during founding group creation whenever inline Welcomes exceed a recipient relay's `max_event_bytes`, even when total size stays under the 64 KiB threshold (`#3975`).
- Resolved canonical primary KeyPackage slots during post-quantum device pairing and device-group founding via the completion-aware account slot inventory, retrying incomplete reads within the pairing deadline while preserving refusal on completed missing-primary reads (`#4116`).
- Durable batched invite plans now map unstarted caller-turn non-typed errors to per-member `StageFailed`, consolidate retry-cap handling across lookup/stage/drive errors, and re-queue rather than immediately failing with `EventTooLarge` when an interrupted multi-member size-refused batch shrinks to one invitee during roster reconciliation (`#3516`).

### Security

- On Unix, the user-directory cache, the legacy projection import, the agent connector's allowlist store, and `wn`'s private data and log directories now create missing directories at mode 0700. As before, the allowlist directory, `wn`'s own layout and a directory passed to `--logs-dir` are tightened to 0700 if they already exist. Other existing directories keep their mode.
- The agent connector's send-idempotency store no longer follows untrusted symlinks when creating its directories on Unix.

## Binding surface delta

- **Baseline:** `v0.22.0` (`6ef5a3480b93e1f7ba7ab2f12b997b6ce535b91b`)
- **Target:** `f30da894a74e1ae4ca4514ded9cf6f2481f8422a` (classified `minor`, target `0.23.0`)

## UniFFI (`marmot-uniffi`)

### Removed or changed exported types (breaking)

- Changed `AppGroupHydrationQuarantineReasonFfi`
- Changed `AppInvitePlanMemberFailureFfi`
- Changed `AppInvitePlanSourceFfi`
- Changed `AppInviteTreeModeFfi`
- Changed `InviteDeliveryProblemFfi`
- Changed `MarmotKitError`

### Added functions

- `Marmot::abandon_uploaded_media`: `pub async fn abandon_uploaded_media( &self, account_ref: String, group_id_hex: String, attachments: Vec<MediaAttachmentReferenceFfi>, ) -> Result<(), MarmotKitError>`
- `Marmot::dismiss_expired_invitation`: `pub async fn dismiss_expired_invitation( &self, account_ref: String, custody_id: String, ) -> Result<(), MarmotKitError>`
- `Marmot::expired_invitations`: `pub async fn expired_invitations( &self, account_ref: String, group_id_hex: Option<String>, ) -> Result<Vec<AppExpiredInvitationFfi>, MarmotKitError>`
- `Marmot::send_prepared_media_reply_with_client_token`: `pub async fn send_prepared_media_reply_with_client_token( &self, account_ref: String, group_id_hex: String, target_message_id: String, attachments: Vec<MediaAttachmentReferenceFfi>, caption: Option<String>, client_token: String, consuming_draft: Option<Arc<MessageDraftRevisionFfi>>, ) -> Result<LocalSendAcceptanceFfi, MarmotKitError>`
- `Marmot::submit_tagged_media`: `pub async fn submit_tagged_media( &self, account_ref: String, group_id_hex: String, attachments: Vec<MediaAttachmentReferenceFfi>, caption: Option<String>, tags: Vec<Vec<String>>, client_token: String, ) -> Result<LocalSendAcceptanceFfi, MarmotKitError>`

### Added exported types

- `AppExpiredInvitationFfi`

## C ABI (`marmot-c`)

### Removed or changed exported types (breaking)

- Changed `MarmotAppGroupHydrationQuarantineReason`
- Changed `MarmotAppInvitePlanMemberFailureKind`
- Changed `MarmotAppInvitePlanSource`
- Changed `MarmotAppInviteTreeMode`
- Changed `MarmotInviteDeliveryProblem`
- Changed `enum MarmotStatus`

### Added functions

- `marmot_abandon_uploaded_media`: `MarmotStatus marmot_abandon_uploaded_media(const struct MarmotClient *client, const char *account_ref, const char *group_id_hex, const struct MarmotMediaAttachmentReference *attachments, uintptr_t attachments_len);`
- `marmot_app_expired_invitation_free`: `void marmot_app_expired_invitation_free(struct MarmotAppExpiredInvitation *ptr);`
- `marmot_app_expired_invitation_list_free`: `void marmot_app_expired_invitation_list_free(struct MarmotAppExpiredInvitationList *list);`
- `marmot_dismiss_expired_invitation`: `MarmotStatus marmot_dismiss_expired_invitation(const struct MarmotClient *client, const char *account_ref, const char *custody_id);`
- `marmot_expired_invitations`: `MarmotStatus marmot_expired_invitations(const struct MarmotClient *client, const char *account_ref, const char *group_id_hex, struct MarmotAppExpiredInvitationList **out);`
- `marmot_send_prepared_media_reply_with_client_token`: `MarmotStatus marmot_send_prepared_media_reply_with_client_token(const struct MarmotClient *client, const char *account_ref, const char *group_id_hex, const char *target_message_id, const struct MarmotMediaAttachmentReference *attachments, uintptr_t attachments_len, const char *caption, const char *client_token, const struct MarmotMessageDraftRevision *consuming_draft, struct MarmotLocalSendAcceptance **out);`
- `marmot_submit_tagged_media`: `MarmotStatus marmot_submit_tagged_media(const struct MarmotClient *client, const char *account_ref, const char *group_id_hex, const struct MarmotMediaAttachmentReference *attachments, uintptr_t attachments_len, const struct MarmotStringArray *tags, uintptr_t tags_len, const char *caption, const char *client_token, struct MarmotLocalSendAcceptance **out);`

### Added exported types

- `MarmotAppExpiredInvitation`
- `MarmotAppExpiredInvitationList`

## SQLite Storage Migrations

Downgrade across these migrations is unsupported. Upgrade all processes sharing an account database together and keep a pre-upgrade backup/export.

- `crates/nostr-directory/src/cache/migrations.rs`
- `crates/storage-sqlite/src/base/migrations.rs`
- `crates/storage-sqlite/src/base/migrations/0237_transport_fanout_schedule.rs`
- `crates/storage-sqlite/src/base/migrations/0239_multi_suite_lifecycle_and_history_keys.rs`
- `crates/storage-sqlite/src/base/migrations/0241_drop_legacy_attachment_partials.rs`
- `crates/storage-sqlite/src/base/migrations/0242_cache_schema_versions.rs`
- `crates/storage-sqlite/src/base/migrations/0243_chat_activity_anchors.rs`
- `crates/storage-sqlite/src/base/migrations/0244_sign_in_ciphersuite.rs`
- `crates/storage-sqlite/src/base/migrations/0245_ratchet_tree_reference_receive.rs`
- `crates/storage-sqlite/src/base/migrations/0246_widen_backup_recovery_keys.rs`
- `crates/storage-sqlite/src/base/migrations/0247_ratchet_tree_reference_send.rs`
