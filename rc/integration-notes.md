# MDK 0.21.0 → 0.22.0-rc.1 Integration Guide

## Scope and provenance

- **Baseline:** `v0.21.0` (`abf100f10bcea1a1766210cfd85b2af559478682`)
- **Target:** `0.22.0-rc.1` (`7feb6f697d18a75f5326026958ccba310ebb2f8d`)
- **Classified SemVer impact:** `minor`

## Impact triggers

- UniFFI breaking ABI changes (1): changed UniFFI type `PublicEventPreviewFfi`
- C ABI breaking changes (1): changed C type `MarmotPublicEventPreview`
- SQLite storage migrations (7): migrations.rs, migrations.rs, 0115_recovery_replay_admission.rs, 0238_local_submission_media_receipt.rs, 0239_multi_suite_lifecycle_and_history_keys.rs
- Pending changelog.d fragment contains `### Breaking changes`
- Commit trailer `Release-Impact: minor` (7): 6ce147325 (Isolate OpenMLS crypto provider boundary and add PQ KATs (#4027)), 6b33643be (cgka-engine: support joins from supplied ratchet trees (#4051)), 012d1020e (feat(identity,storage): per-scheme Identity, migration 0239, and 48B KeyPackageRef audit (#4059))

## Storage migrations (required upgrade coordination)

This release advances the SQLite account schema. Downgrade across these migrations is unsupported; update all processes opening the account database together:

- `crates/nostr-directory/src/cache/migrations.rs`
- `crates/storage-sqlite/src/base/migrations.rs`
- `crates/storage-sqlite/src/base/migrations/0115_recovery_replay_admission.rs`
- `crates/storage-sqlite/src/base/migrations/0238_local_submission_media_receipt.rs`
- `crates/storage-sqlite/src/base/migrations/0239_multi_suite_lifecycle_and_history_keys.rs`
- `crates/storage-sqlite/src/base/migrations/0240_durable_invite_plans.rs`
- `crates/storage-sqlite/src/shared/migrations.rs`

## Summary of changes

### Breaking changes

- Keyed `cgka-traits`'s `MaintenanceStorage::{key_package_lifecycle, put_key_package_lifecycle}` and `AccountDeviceHistoryKeyStorage::account_device_history_key` by `ciphersuite: u16`, with SQLite schema migration `0239` rebuilding `cgka_key_package_lifecycle` (primary key `ciphersuite`) and `cgka_account_device_history_keys` (primary key `(marmot_identity, ciphersuite)`); Rust storage callers and trait implementations must pass the ciphersuite wire ID (#3974).
- Shared storage schema migration `0007_key_package_evidence_indexes` bumps `shared_schema_migrations` from version 6 to version 7 to index key-package replacement, barrier, and eviction-watermark tables. Shared `shared.sqlite3` files upgraded to version 7 cannot be opened by older MDK readers (`StorageError::UnsupportedSchemaVersion`).
- Changed `transport_nostr::DirectoryRelayPlaneEvent::Record` to wrap `VerifiedDirectoryRelayEventRecord` instead of `DirectoryRelayEventRecord`, preventing callers from constructing or deserializing unverified live directory notification records (#4037).
- Upgraded `storage-sqlite`'s public `rusqlite` dependency from `0.40` to `0.41` (`CloseableConnection::new`, `open_hardened_sqlcipher`, and `ConnectionGuard`); Rust callers must update to `rusqlite 0.41` and `&mut Connection` hook/trace registrations.
- Added `EngineError::WelcomeRatchetTreeUnavailable` to non-`#[non_exhaustive]` `cgka_traits::error::EngineError` (`privacy_safe_kind() == "welcome_ratchet_tree_unavailable"`, `is_transient() == false`) so callers can keep unavailable tree-less Welcome deliveries and rejoin offers pending until their deadline without marking delivery or content deduplication state.
- `MarmotPublicEventPreview` gains a trailing `share_reference` field, which changes its size. Rebuild against the matching header and library.
- Rust callers constructing `PublicEventPreview::Present` or `PublicEventPreviewFfi` must supply `share_reference`. Include it or use `..` in existing match patterns. Regenerate UniFFI bindings alongside the native library to pick up the updated record layout.
- Added migration `0239_multi_suite_lifecycle_and_history_keys` re-keying `cgka_key_package_lifecycle` by `ciphersuite` and `cgka_account_device_history_keys` by `(marmot_identity, ciphersuite)`, and updated `MaintenanceStorage` and `AccountDeviceHistoryKeyStorage` implementations to take `ciphersuite: u16` (#3974).
- Shared storage schema migration `0007_key_package_evidence_indexes` advances `shared_schema_migrations` from version 6 to version 7 to add secondary indexes for key-package replacement, barrier, and eviction-watermark pruning; older readers reject upgraded `shared.sqlite3` files with `StorageError::UnsupportedSchemaVersion`.
- Upgraded `storage-sqlite`'s public `rusqlite` dependency from `0.40` to `0.41` (`CloseableConnection::new`, `open_hardened_sqlcipher`, and `ConnectionGuard`). Downstream Rust callers must upgrade to `rusqlite 0.41` and pass `&mut rusqlite::Connection` when registering SQLite hooks or `trace_v2`.
- Added `ciphersuite: u16` to `MaintenanceStorage::key_package_lifecycle`, `MaintenanceStorage::put_key_package_lifecycle`, and `AccountDeviceHistoryKeyStorage::account_device_history_key` (#3974).
- Added `EngineError::WelcomeRatchetTreeUnavailable` to non-`#[non_exhaustive]` `cgka_traits::error::EngineError` as a distinct non-terminal variant (`privacy_safe_kind() == "welcome_ratchet_tree_unavailable"`, `is_transient() == false`) for Welcomes whose external ratchet tree could not be fetched yet.

### Added

- Added the non-default `pq-ciphersuites-experimental` Cargo feature and multi-suite `EngineBuilder::supported_ciphersuites` configuration to `cgka-engine`, alongside explicit-suite group, KeyPackage, history-key, and signature accessors while keeping default builds and unfeatured production configurations strictly on `0x0001` (and keeping off-spec classical suites rejected) (#3974).
- Durable size-driven batched invite plans (`app_invite_plans`, `app_invite_plan_members`, migration `0240`): `MarmotAppRuntime::invite_members_with_plan`, `MarmotAppRuntime::invite_plans`, and `MarmotAppRuntime::invite_plan` persist large, mixed-limit, or queued invites in SQLite before staging batch 1, split into sequential inline `Add` Commits (keeping `initial_admins` with the batch that adds them), record typed per-invitee size, KeyPackage, authority, and bounded-retry `StageFailed` refusals without blocking valid invitees, expose `AppInvitePlanHoldReason` (`held_reason`) on uncertain publishes or catch-up gates, and resume across worker maintenance, reconnects, and restarts, while legacy `invite_members*` calls keep single-Commit atomic semantics and fail with `GroupCommitPending` when an active durable plan exists (`AppInviteMembersOutcome`, `AppInvitePlanHoldReason`).
- Additive UniFFI and C ABI durable invite plan surfaces (`Marmot::invite_members_with_plan`, `Marmot::invite_plans`, `Marmot::invite_plan`; `marmot_invite_members_with_plan`, `marmot_invite_plans`, `marmot_invite_plan`) preserving existing `invite_members*` and `marmot_invite_members*` signatures and atomic behavior.
- Added `*_with_ratchet_tree` Welcome join, ingest, rejoin-consent, trusted-removal retry, and sibling-join methods on `cgka_engine::Engine` and `PreparedRejoin` to join tree-less MLS Welcomes using a caller-supplied TLS `RatchetTreeIn`, enforcing single tree source (`inline` xor supplied) and full OpenMLS verification while leaving outbound inline Welcomes unchanged.
- Added the non-default `pq-ciphersuites-experimental` Cargo feature and multi-suite `EngineBuilder::supported_ciphersuites` API alongside explicit-suite group, KeyPackage, lifecycle, and history-key helpers while retaining `[DEFAULT_CIPHERSUITE]` (`[0x0001]`) by default and continuing to reject off-spec non-`0x0001` classical suites (#3974).
- Added `Engine::join_welcome_with_ratchet_tree`, `Engine::ingest_unsealed_with_ratchet_tree`, `Engine::ingest_unsealed_with_ratchet_tree_and_audit_context`, `Engine::confirm_group_rejoin_with_ratchet_tree`, `Engine::join_sibling_welcome_with_ratchet_tree`, and `PreparedRejoin::apply_with_ratchet_tree` to join tree-less Welcomes from a caller-supplied TLS `RatchetTreeIn`, enforcing strict single tree source (`inline` xor supplied), OpenMLS GroupInfo/tree integrity checks, delivery-only refusal isolation, and non-terminal handling of `EngineError::WelcomeRatchetTreeUnavailable`.
- Added `marmot_invite_members_with_plan`, `marmot_invite_plans`, `marmot_invite_plan`, `marmot_invite_members_with_plan_free`, `marmot_app_invite_plan_free`, `marmot_app_invite_plan_list_free`, and `MarmotInviteMembersWithPlanResult` / `MarmotAppInvitePlan*` C ABI types for durable SQLite-backed multi-batch invitations, while keeping `marmot_invite_members*` atomically single-Commit.
- `MarmotPublicEventPreview.share_reference` carries a shareable `nostr:` URI with public relay hints when one is known, including for NIP-53 live streams.
- Added `Marmot::invite_members_with_plan`, `Marmot::invite_plans`, and `Marmot::invite_plan` alongside additive `InviteMembersWithPlanResultFfi`, `AppInvitePlanFfi`, `AppInvitePlanHoldReasonFfi`, and related plan inspection types for durable SQLite-backed multi-batch invitations, while keeping `Marmot::invite_members*` atomically single-Commit (`GroupCommitPending` when a durable plan is active).
- Cached public event previews expose a shareable Nostr URI with relay hints when available, including for NIP-53 live streams.
- Exported `MAX_GROUP_RECOVERY_SIGNATURE_BYTES` (8 KiB) for bounded non-Ed25519 group recovery grant signatures (#3974).

### Changed

- Plumbed per-group ciphersuites across `cgka-engine` group hydration, commits, self-updates, Welcome admission (including supplied ratchet trees), KeyPackage lifecycle tracking, recovery signing/validation (alongside bounded non-Ed25519 grant signatures up to `MAX_GROUP_RECOVERY_SIGNATURE_BYTES` in `cgka-traits`), and `device-tag-v1` signing so one account can concurrently operate classical and post-quantum MLS groups (#3974). Reopening an engine without a stored group's suite configured quarantines that group as `OpenMlsLoadFailed` until re-enabled.
- Extended `AccountDeviceSignerBinding` with backward-compatible per-`SignatureScheme` signing key and per-`Ciphersuite` kind-450 proof maps alongside `cgka-engine`'s lazy multi-suite `Identity` API, allowed per-`(marmot_identity, ciphersuite)` history keys to coexist independently across ciphersuites instead of refusing cross-suite rows, and audited 48-byte `SHA-384` `KeyPackageRef` (`i` tag) handling across engine, storage, session, peeler, adapter, directory, and app layers while keeping existing single-ciphersuite callers on `0x0001` (#3974).
- Isolated `cgka-engine`'s OpenMLS crypto backend behind a single internal `provider` boundary (`EngineCrypto` / `new_crypto()`), retaining `openmls_rust_crypto::RustCrypto` in production while adding dev-only cross-provider PQ KAT coverage (`openmls_libcrux_crypto` vs `openmls_rust_crypto` on `0x0052`, `0x0051`, `0x0907`) and preserving strict `0x0001` production gating.
- Updated OpenMLS to `5cd48cd6de` (`openmls#2286`, enforcing `draft-ietf-mls-extensions §4.7-4`), rejecting `AppDataUpdateProposal::remove` when the target component has no entry in `GroupContext`'s `AppDataDictionary`.
- Every outbound Welcome delivery (founding creates, group invites, member recovery, device links, and sibling Welcomes) now carries only its target recipient's `EncryptedGroupSecrets` entry rather than the full multi-invitee list, shrinking multi-recipient Welcome payloads and keeping co-device deliveries distinct while staying wire-compatible with existing receivers.
- Updated `Engine` group hydration, Welcome admission, commit staging, self-updates, recovery signing/validation (bounded up to `MAX_GROUP_RECOVERY_SIGNATURE_BYTES`), and `device-tag-v1` production to derive suites from each group's MLS ciphersuite and sign via `ProviderSigner` across schemes; reopening without a stored group's suite configured quarantines it as `OpenMlsLoadFailed` until re-enabled (#3974).
- Refactored `Identity` to hold per-`SignatureScheme` `SignatureKeyPair` signers and per-`Ciphersuite` durable `0x8009` proofs with strict lazy generation (`load_or_generate_for_ciphersuites`, `ensure_ciphersuite`, and per-scheme/per-suite accessors) while retaining single-ciphersuite compatibility methods for `0x0001` callers, updated history-key storage lookups to be keyed per `(marmot_identity, ciphersuite)`, and added 48-byte `SHA-384` `KeyPackageRef` regression coverage (#3974).
- Isolated `cgka-engine`'s OpenMLS crypto backend behind `provider::EngineCrypto` / `new_crypto()` (retaining `openmls_rust_crypto::RustCrypto` in production), moved `openmls_libcrux_crypto` and `draft-ietf-mls-pq-ciphersuites` strictly to `[dev-dependencies]` for cross-provider PQ KATs, and verified strict `0x0001` production gating.
- Updated OpenMLS to `5cd48cd6de` (`openmls#2286`), which rejects `AppDataUpdateProposal::remove` when the target component is absent from `GroupContext`'s `AppDataDictionary`.
- Split every multi-invitee MLS `Welcome` into single-recipient `MLSMessage(Welcome)` payloads keyed by `KeyPackageRef` (`welcome_split::SplitWelcome`) across founding creates, invites, member recovery, device links, and sibling Welcomes, removing per-invitee `EncryptedGroupSecrets` growth while preserving unmodified receiver compatibility.
- Updated `rusqlite` to `0.41.1` (`libsqlite3-sys` `0.39.1`), adapting `rusqlite::Connection` hook and `trace_v2` call sites to the updated `&mut self` signatures, clearing registered hooks before connection close/drop, and enabling `SQLITE_DBCONFIG_ENABLE_QPSG` so cached statements keep their query plans on SQLite `3.54.1`.
- Relaxed `GroupRecoveryMessage::validate` to accept device signature lengths from `1` through `MAX_GROUP_RECOVERY_SIGNATURE_BYTES` bytes so post-quantum recovery grants round-trip through the codec while engines retain exact 64-byte validation for Ed25519 groups (#3974).
- Extended `AccountDeviceSignerBinding` with `#[serde(default)]` legacy fields (`mls_signature_public_key` for `0x0807`, `account_identity_proof` for `0x0001`), additive `signature_public_keys` and `account_identity_proofs` `BTreeMap<u16, Vec<u8>>` maps, and canonical accessors (`ED25519_SIGNATURE_SCHEME_ID`, `DEFAULT_CIPHERSUITE_ID`) (#3974).

### Fixed

- Bound ordinary account catch-up sync drains to a resumable work quantum (elapsed time and delivery/skip count, checked on every loop path including already-received skips) and yield early at the next drain turn when a host command, due durable local submission, or shutdown arrives. Yielded slices flush dirty projections and routes without settling the transport cursor or replying early to catch-up callers, and managed-worker drain catch-ups skip inline outbound-fanout resumption so retries stay on the existing per-group convergence and detached tail schedulers.
- A notification wake on a `CursorPersistence::Frozen` runtime (the iOS notification service extension) now reports messages the runtime received while no wake was collecting, such as a message that arrived over an open relay connection before its push. Such a runtime keeps one wake listener for its lifetime, reports each message once (including after a cancelled wake), and on overflow rebuilds from messages stored since the runtime started; overlapping wakes take turns within their own time budget. A message notification, whether from a wake (including its overflow recovery) or the live notification subscription, is now withheld when its message was deleted, invalidated or reached its disappearing-message expiry before the notification was built, so removed text never reaches a preview. Other runtimes keep listening per wake, so a foreground app's wake never re-reports messages it already showed (mdk#3939, mdk#4028).
- Sending a message or group update in a healthy group no longer blocks behind unrelated groups' failed subscription repacks, pending route reissues, or stalled unsubscribes. Pre-send subscription sync now checks account activation and ensures only the target group's own routes are subscribed, leaving background refresh armed to retry unrelated dirty groups (mdk#4012).
- Cached `AccountHome::accounts()` with cross-handle epoch and filesystem-metadata validation, latched one-time directory cache cleanup and legacy migration checks per `MarmotApp`, avoided repeated cleanup scans inside `directory_caches()`, and removed a redundant `cached_relay_list_status()` pre-read during live KeyPackage ingestion (#4037).
- Prevent directory relay sync from entering an unbounded lag/rebuild loop by draining and batching up to 64 ready events per worker turn inline via `blocking_directory_task`, running sync passes off the select loop, gating automatic rebuilds on newly added watched users rather than updates to existing users, sizing the directory broadcast buffer to 4,096 events, and replacing lag-triggered `force_rebuild` subscription churn with backed-off (2s to 60s, retrying on failure, 30s quiet reset window) per-endpoint batch catch-up via `fetch_directory_events_with_completion`.
- Changed directory sync planning to read only normalized account IDs instead of loading and deserializing full profiles, follow lists, and relay-list JSON payloads, enabled prepared-statement caching with SQLite QPSG on per-account directory caches, and batched full directory cache scans into three snapshot queries (#4037).
- Eliminate full-table scans, `ROW_NUMBER()` window sorts, and temporary B-tree / `TEMP TABLE` allocations in `SqliteSharedStorage` key-package evidence pruning, skip pruning on no-op replacement replays, eliminate duplicate replacement writes during live KeyPackage ingestion, and batch live evidence writes across drained sync batches into one transaction (`#4037`).
- Filtered live directory notifications against active subscriptions before cryptographic verification, cached verified `(event_id, pubkey, sig)` Schnorr results in the directory forwarder while preserving unconditional `verify_id()` checks on every event copy, and skipped redundant `to_verified_nostr_event()` re-verification during verified live batch ingestion (#4037).
- Included Unix file mode and symlink-aware (`symlink_metadata`) checks in `AccountHome::accounts()` cache validation so loosened permissions are re-tightened and symlinked account records are rejected even within the same filesystem timestamp tick (#4064).
- Prevent high-rate wakes, commands, or deliveries on higher-priority arms of the account worker's biased `select!` from starving due scheduled jobs (`SessionMaintenance`, `Recovery`, `ContentBackfill`, device-group sync, and MultiDevice sibling adds), by guaranteeing due scheduled jobs a turn after a bounded burst of non-scheduled turns and yielding to the executor after each scheduled turn.
- Suppress `DeviceGroupWakes` broadcasts for untracked non-local KeyPackage publications and duplicate sign-in nudges until the local account's sign-in check consumes the pending nudge.
- Prevent contested fork convergence from freezing and applying a rival branch (such as an un-witnessed member removal) before unattempted `PeelDeferred` messages in the current peel context are swept and admitted into the collecting convergence pass (#4049).
- Terminalize deterministic OpenMLS wire, framing, signature, and decryption rejections across `Application`, `Proposal`, and `Commit` messages per-group (`Failed` / `Ignored`) instead of returning `EngineError::Backend` from direct ingest, preventing a single malformed group event from tearing down the account worker, dropping commands in healthy groups during reconnect backoff, or poison-looping on reopen (#4011).
- Foreground sends finish a deferred-message retry that has already started, even if it runs past the time budget. Later messages remain eligible for the next sweep (mdk#3500).
- Prevent contested fork convergence from freezing and applying a rival branch (such as an un-witnessed member removal) before unattempted `PeelDeferred` messages in the current peel context are swept and admitted into the collecting convergence pass (#4049).
- Latched one-time future-dated directory cache cleanup and legacy directory cache migration checks per `MarmotApp` and avoided redundant cleanup checks across multi-account `directory_caches()` loops (#4037).
- Preserve application tags in token-based media sends.

- Replay an admitted token-based media send with its original upload references and acceptance without uploading again.
- Exported `configure_statement_cache` and added `SqliteSharedStorage::public_directory_user_ids` for ID-only directory sync planning without deserializing follow edges or JSON metadata columns (#4037).
- Add secondary and partial indexes (`v7.sql`) for key-package evidence pruning, scope per-account cap eviction to affected accounts via covering indexes, replace `key_package_prune_watermarks` temp-table sorting with an indexed read plus in-memory fallback selection, skip pruning on no-op replacement writes, and gate orphan revision cleanup on actual deletions (`#4037`).

### Security

- Updated workspace OpenMLS dependencies to `5cd48cd6de554068a024dac3f90316deae1cb0a1` (`libcrux-ecdsa` `0.0.10`, resolving `RUSTSEC-2026-0625`) and upgraded `rusqlite` to `0.41.1` with bundled `sqlcipher-src` `420.0.0` (SQLCipher `4.20.0` / SQLite `3.54.1`, resolving `RUSTSEC-2026-0502`).
- Offer TLS 1.3 post-quantum hybrid key exchange (`X25519MLKEM768`, `0x11EC`, RFC 10024) first across all outbound relay WebSocket and HTTPS clients using `rustls`, `ring`, and pure-Rust `libcrux-ml-kem`, with 1-RTT fallback to classical `X25519` for peers without post-quantum support (#3971).
- Bumped bundled `sqlcipher-src` to `420.0.0` (SQLCipher `4.20.0` on SQLite `3.54.1`), resolving `RUSTSEC-2026-0502` (SQLite CVE-2026-119375) and retiring the earlier `libsqlite3-sys` `0.38.1` git patch.

## Binding surface delta

- **Baseline:** `v0.21.0` (`abf100f10bcea1a1766210cfd85b2af559478682`)
- **Target:** `7feb6f697d18a75f5326026958ccba310ebb2f8d` (classified `minor`, target `0.22.0`)

## UniFFI (`marmot-uniffi`)

### Removed or changed exported types (breaking)

- Changed `PublicEventPreviewFfi`

### Added functions

- `Marmot::invite_members_with_plan`: `pub async fn invite_members_with_plan( &self, account_ref: String, group_id_hex: String, member_refs: Vec<String>, initial_admin_refs: Vec<String>, ) -> Result<InviteMembersWithPlanResultFfi, MarmotKitError>`
- `Marmot::invite_plan`: `pub async fn invite_plan( &self, account_ref: String, plan_id: String, ) -> Result<Option<AppInvitePlanFfi>, MarmotKitError>`
- `Marmot::invite_plans`: `pub async fn invite_plans( &self, account_ref: String, group_id_hex: Option<String>, ) -> Result<Vec<AppInvitePlanFfi>, MarmotKitError>`

### Added exported types

- `AppInvitePlanBatchFfi`
- `AppInvitePlanFfi`
- `AppInvitePlanHoldReasonFfi`
- `AppInvitePlanInFlightFfi`
- `AppInvitePlanInFlightStateFfi`
- `AppInvitePlanMemberFailureFfi`
- `AppInvitePlanMemberFfi`
- `AppInvitePlanMemberStatusFfi`
- `AppInvitePlanSourceFfi`
- `AppInvitePlanStatusFfi`
- `AppInviteTreeModeFfi`
- `InviteMembersWithPlanResultFfi`

## C ABI (`marmot-c`)

### Removed or changed exported types (breaking)

- Changed `MarmotPublicEventPreview`

### Added functions

- `marmot_app_invite_plan_free`: `void marmot_app_invite_plan_free(struct MarmotAppInvitePlan *ptr);`
- `marmot_app_invite_plan_list_free`: `void marmot_app_invite_plan_list_free(struct MarmotAppInvitePlanList *list);`
- `marmot_invite_members_with_plan`: `MarmotStatus marmot_invite_members_with_plan(const struct MarmotClient *client, const char *account_ref, const char *group_id_hex, const char *const *member_refs, uintptr_t member_refs_len, const char *const *initial_admin_refs, uintptr_t initial_admin_refs_len, struct MarmotInviteMembersWithPlanResult **out);`
- `marmot_invite_members_with_plan_free`: `void marmot_invite_members_with_plan_free(struct MarmotInviteMembersWithPlanResult *ptr);`
- `marmot_invite_plan`: `MarmotStatus marmot_invite_plan(const struct MarmotClient *client, const char *account_ref, const char *plan_id, struct MarmotAppInvitePlan **out);`
- `marmot_invite_plans`: `MarmotStatus marmot_invite_plans(const struct MarmotClient *client, const char *account_ref, const char *group_id_hex, struct MarmotAppInvitePlanList **out);`

### Added exported types

- `MarmotAppInvitePlan`
- `MarmotAppInvitePlanBatch`
- `MarmotAppInvitePlanHoldReason`
- `MarmotAppInvitePlanInFlight`
- `MarmotAppInvitePlanInFlightState`
- `MarmotAppInvitePlanList`
- `MarmotAppInvitePlanMember`
- `MarmotAppInvitePlanMemberFailure`
- `MarmotAppInvitePlanMemberFailureKind`
- `MarmotAppInvitePlanMemberStatus`
- `MarmotAppInvitePlanMemberStatusKind`
- `MarmotAppInvitePlanSource`
- `MarmotAppInvitePlanStatus`
- `MarmotAppInviteTreeMode`
- `MarmotInviteMembersWithPlanResult`
- `MarmotOversizedArtifact`

## SQLite Storage Migrations

Downgrade across these migrations is unsupported. Upgrade all processes sharing an account database together and keep a pre-upgrade backup/export.

- `crates/nostr-directory/src/cache/migrations.rs`
- `crates/storage-sqlite/src/base/migrations.rs`
- `crates/storage-sqlite/src/base/migrations/0115_recovery_replay_admission.rs`
- `crates/storage-sqlite/src/base/migrations/0238_local_submission_media_receipt.rs`
- `crates/storage-sqlite/src/base/migrations/0239_multi_suite_lifecycle_and_history_keys.rs`
- `crates/storage-sqlite/src/base/migrations/0240_durable_invite_plans.rs`
- `crates/storage-sqlite/src/shared/migrations.rs`
