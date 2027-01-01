# MDK 0.25.0 → 0.26.0-rc.4 Integration Guide

## Scope and provenance

- **Baseline:** `v0.25.0` (`cf2cf675c4a39ceabaa182be62ccf134a731a0dd`)
- **Target:** `0.26.0-rc.4` (`ebf4b7f82a86a304f9963437c0f524f1788073a4`)
- **Classified SemVer impact:** `minor`

## Impact triggers

- UniFFI breaking ABI changes (2): changed UniFFI type `GroupRecoveryStatusFfi`, changed UniFFI type `MarmotKitError`
- C ABI breaking changes (1): changed C type `MarmotGroupRecoveryStatus`
- SQLite storage migrations (10): migrations.rs, 0270_group_other_account_activity.rs, 0271_group_local_mutations.rs, 0272_explicit_avatar_approvals.rs, 0273_sibling_recovery_runtime.rs
- Pending changelog.d fragment contains `### Breaking changes`
- Commit trailer `Release-Impact: minor` (13): 3f8a074ab (feat(marmot-app,bindings,cli): add bounded single-group catch-up before GroupCatchingUp (#2283) (#5100)), 765e27384 (feat(cgka-engine): add Phase 1 sibling device-group healing engine & traits (#5282)), a6431708c (feat(marmot-app,storage-sqlite,bindings): auto-load accepted/follow avatars and persist explicit taps (#5289))

## Storage migrations (required upgrade coordination)

This release advances the SQLite account schema. Downgrade across these migrations is unsupported; update all processes opening the account database together:

- `crates/storage-sqlite/src/base/migrations.rs`
- `crates/storage-sqlite/src/base/migrations/0270_group_other_account_activity.rs`
- `crates/storage-sqlite/src/base/migrations/0271_group_local_mutations.rs`
- `crates/storage-sqlite/src/base/migrations/0272_explicit_avatar_approvals.rs`
- `crates/storage-sqlite/src/base/migrations/0273_sibling_recovery_runtime.rs`
- `crates/storage-sqlite/src/base/migrations/0274_sibling_recovery_phase2.rs`
- `crates/storage-sqlite/src/base/migrations/0275_retry_blocked_profile_pictures.rs`
- `crates/storage-sqlite/src/base/migrations/0276_attachment_keep_age_index.rs`
- `crates/storage-sqlite/src/base/migrations/0277_sibling_recovery_v574.rs`
- `crates/storage-sqlite/src/base/migrations/baseline.sql`

## Summary of changes

### Breaking changes

- `marmot_forensics::AuditEventKind` adds `RecoveryRunnerHeld` for the new v5 `recovery_runner_held` row. The enum is
  not `#[non_exhaustive]`, so exhaustive matches add an arm (`#4908`).
- `cgka-traits` and `marmot-session`: `SendResult::ApplicationMessage`, `OutboundApplicationMessage` and
  `PublishWork::ApplicationMessage` gain `gives_way: bool`. The engine sets it for push-token gossip, which goes out after
  the other messages its group owes. Rust code that builds one of them must set the field (`false` keeps the order as it
  was), and a pattern that names every field must name or ignore it. A stored message without it reads as `false`
  (`#5091`).
- `storage-sqlite`: `mark_push_registration_share_attempted` and `mark_push_registration_removal_attempted` return
  whether the attempt is the first since the share or removal was last queued, in place of `()` (`#5101`).
- `transport-nostr-adapter`'s history sweep and comparison say when a request ran out of time while its events were still arriving. `SliceReply`, `SecondReply` and `IdsReply` gain `Partial`, `SweepEnd` and `CompareEnd` gain `PartialReply`, and `CompareReply` gains `Busy`: exhaustive matches need the new variants. `SweepPolicy` gains `slow_answer`, `ComparePolicy` gains `first_width`, `CompareReport` gains `next_width`, and `SweepStats` and `CompareStats` gain `partial_replies`: struct literals need the new fields (`#5118`).
- `marmot-uniffi` and `marmot-c`: `GroupRecoveryStatusFfi` appends `sibling_recovery: Option<SiblingChatRecoveryStatusFfi>` (defaulting to `None` in UniFFI), and the C ABI layout of `MarmotGroupRecoveryStatus` appends `struct MarmotSiblingChatRecoveryStatus *sibling_recovery` (released by `marmot_group_recovery_status_free`). Regenerate bindings/headers and use matching libraries (`#5252`).
- `marmot-app`: `SiblingChatRecoveryTrigger` gains the `Automatic` variant (`"automatic"` in JSON) for Phase 2 automatic pull-on-`NeedsDeepRepair` sibling chat recovery. Exhaustive matches on `SiblingChatRecoveryTrigger` must handle `Automatic` (`#5252`).
- `marmot-forensics`: `SiblingRecoveryTrigger` gains `Automatic` (`"automatic"`) and `SiblingRecoveryReason` gains `GroupCommitRateCap` (`"group_commit_rate_cap"`) and `AutomaticBudgetExhausted` (`"automatic_budget_exhausted"`) in both Rust and `audit-log-event.v5.schema.json`. Exhaustive matches on those enums must handle the new variants, and downstream `whitenoise-data` v5 receivers must repin the updated schema before clients emitting these rows ship (`#5252`).
- `storage-sqlite`: `SiblingRecoveryTriggerKind` gains `Automatic` (`"automatic"`), and migration `0274_sibling_recovery_phase2` widens `sibling_recovery_episodes.trigger_kind` and adds `sibling_recovery_auto_state` and `sibling_recovery_group_commits` (`#5252`).
- `marmot-app`: `GroupRecoveryStatus` gains `sibling_recovery: Option<SiblingChatRecoveryStatus>` (defaulting to `None` in JSON and omitted when absent). Rust code constructing `GroupRecoveryStatus` or pattern-matching all of its fields must account for the new field (`#5252`).
- `storage-sqlite`: `OwedHistoryDelivery` gains `from_epoch: Option<u64>` and `from_timestamp: Option<u64>` for scoped delta history deliveries (`#5252`).
- `cgka-traits`, `cgka-engine`, `marmot-session`, `storage-sqlite`, and `marmot-app`: Cut trusted device-group sibling chat healing (`kind 479`) over from the superseded draft codec (`marmot#572`) to the strict `marmot#574` v1 wire protocol (`"v": 1`, four messages `probe`, `offer`, `grant`, `recovery_welcome`), canonical QUIC-varint `SiblingRecoveryGrantTBS` grant signing, exact-signer resolution on the coordinator's current settled epoch, and tentative Welcome validation (`#5252`).
- `cgka-traits` and `cgka-engine`: Replaced `SiblingRecoveryProbeResponse` with `SiblingRecoveryOffer`, removed the wire-level 64-ID message diff (`recent_own_message_ids`, `missing_own_message_ids`, history floors) and pinned `source` from `probe`/`offer`/`grant`, added `SiblingRecoveryProbeTip` and `sibling_recovery_grant_tbs`, updated `ExpectedSiblingRecoveryGrant` and `SiblingRecoveryProbeEvaluation::Eligible`, and updated `Engine::build_sibling_recovery_probe`, `issue_sibling_recovery_key_package` (adding `retain_signer: bool`), `sign_sibling_recovery_grant`, `stage_sibling_recovery_grant`, `inspect_sibling_recovery_welcome_for_ratchet_tree_fetch`, and `join_sibling_recovery_welcome` (`#5252`).
- `storage-sqlite`: Added migration `0277_sibling_recovery_v574` to clear incompatible pre-`#574` in-flight rows from `sibling_recovery_episodes`, `sibling_recovery_coordinator_state`, and `sibling_recovery_welcomes_stashed` while preserving durable parked decline/exhausted rows and `attempts_used` in `sibling_recovery_auto_state` (clearing only pre-`#574` `active_request_id` and rescheduling unparked rows), chat history, existing `sibling_recovery_fork_undelivered` markers, other-account activity, local mutations, and owed history deliveries; updated `SiblingRecoveryEpisodeRecord` / `SiblingRecoveryCoordinatorRecord`; and removed `SiblingRecoveryHistoryCoverage` / `sibling_recovery_history_coverage` (`#5252`).
- Added account-database schema migration `0272_explicit_avatar_approvals` (`approved_avatar_owners`, `avatar_acquisition.explicit_request`, `avatar_acquisition.user_approved`, `avatar_acquisition.restricted_refusal`, `cgka_committed_roster_members_member_idx`, `chat_presentation_members_member_idx`, `avatar_approved_owner_blocked` trigger, and one-time requeue of `Blocked` `RemoteImage` rows), advancing schema version to 272; older binaries refuse upgraded account databases with `UnsupportedSchemaVersion`.
- `storage_sqlite::AvatarWorkFilter` gains `acquire_public_avatars: bool` and `followed_accounts: HashSet<String>`; callers constructing struct literals must set the new fields (or use `..AvatarWorkFilter::default()`).
- `cgka-engine`: canonicalization takes finished branches only. `CanonicalizationInput` has `candidates`, a list of
  `MaterializedCandidate`, in place of `candidate_branches`, and `canonicalize` replaces
  `canonicalize_with_materialized_candidates`. `PeeledMessageKind::Commit` is gone: a commit reaches the decision as
  part of the branch it leads to, and is dropped with a branch that is too old even when no other one wins (mdk#5144).
- `cgka-traits`: a storage backend no longer implements `CapabilityStorage`, `ConvergencePolicyStorage`,
  `GroupStorage::delete_transport_group_route`, `MessageStorage::release_message_for_replay_without_stall_evidence`,
  `MessageStorage::delete_pending_application_events`, `DisbandCandidateStorage::disband_candidate`,
  `ConvergencePassStorage::list_convergence_passes` and
  `RatchetTreeCustodyStorage::condemn_group_ratchet_tree_blobs`. Only tests used them. `GroupStateImage` has no
  `convergence_policy` any more (mdk#5144).
- `cgka-engine`: `Engine::set_group_convergence_policy` is gone; the policy of `Engine::set_convergence_policy` holds
  for every group. Canonicalization no longer takes and returns the messages that wait to be sent: gone are
  `OutboundIntent`, the `outbound_intents` of `CanonicalizationInput`, `OpenMlsCanonicalizationBatch` and
  `canonicalize_stored_openmls_messages`, and `queued_outbound_intents` and `publishable_outbound_messages` in the
  result. So are the `CanonicalizationError` variants that nothing ever returned: `UnsupportedPolicy`,
  `MlsValidationFailed`, `OutboundIntentStale` and `StorageUnavailable` (mdk#5144).
- `cgka-traits`: `CreateGroupOptions` says how to create a group: its ciphersuite, app components that it does not
  require of members, the account's other devices, and an id chosen beforehand (`ChosenGroup`), which can carry what a
  device link asks for (`FoundingLink`). The trait method `CgkaEngine::create_group_with_optional_app_components` is gone
  (mdk#4936).
- `cgka-engine`: `create_group_with_options` takes these options in place of a method for each combination, such as
  `create_group_with_ciphersuite`, `create_group_with_siblings_and_audit_context` or
  `create_group_with_chosen_id_and_audit_context`. The methods that measure, validate or prepare a new group with an
  external ratchet tree take the options too (mdk#4936).
- `marmot-session`: `AccountDeviceRuntime` creates every group, with `prepare_create_group` for these options and
  `create_group` without them. `AccountDeviceSession` creates none by itself, except in tests (mdk#4936).
- `marmot-session`: `AccountDeviceRuntime` checks the size of a new group's Welcomes before it creates the group, and
  gives them the proof of work that their relays ask for before it sends them. `create_group` and the group of a device
  link did neither; `create_group_with_audit_context`, which did both, is gone (mdk#4936).
- `cgka-traits`: a storage backend has to offer real transactions and savepoints, and has to load a past state of a group
  into memory. `StorageProvider::with_transaction`, `with_read_snapshot`, `with_savepoint`, `after_commit`,
  `past_peel_context_generation`, `group_replay_state_fingerprint`, `load_group_state_snapshot_readonly`,
  `load_group_state_checkpoint_readonly`, `list_snapshots_with_prefixes` and
  `MessageStorage::rollback_group_state_to_snapshot` have no default any more, and the four that could answer "not
  supported" with `None` no longer can. `with_savepoint` takes the place of `with_group_savepoint`. Gone are
  `has_atomic_group_savepoints`, `supports_readonly_overlay`, `is_memory_overlay`,
  `rollback_group_state_keeping_live_records`, and the functions `with_group_snapshot_rollback` and
  `rollback_group_state_and_put_back_live_records` (mdk#5144).
- `cgka-engine`: the module `snapshot_guard` is gone. The engine reads a past state of a group in memory and no longer
  writes it into the database first (mdk#5144).
- `cgka-engine` and `marmot-session`: the methods for outbound ratchet trees and the invitations that wait for them moved
  from `Engine`, `AccountDeviceSession` and `AccountDeviceRuntime` to `RatchetTreeCustody`, which each of the three lends
  with `ratchet_tree_custody()`. They have shorter names there, such as `attach_locators` for
  `attach_staged_ratchet_tree_locators`, and they fail with `EngineError`. `condemn_ratchet_tree_blob_by_commit`, which
  nothing called, is gone. On the session and the runtime, `set_ratchet_tree_custody_policy` needs the `test-support`
  feature (mdk#4936).
- Removed vendored OpenSSL (`bundled-sqlcipher-vendored-openssl`) from `storage-sqlite` and all shipped MDK artifacts (`marmot-uniffi`, `marmot-c`, `wn-cli`). Prebuilt release artifacts and workspace builds now route SQLCipher through the pure-Rust `sqlcipher-crypto` RustCrypto provider automatically. Downstream Rust workspaces pulling MDK crates as a Git dependency do not inherit MDK's `[patch.crates-io]` section and must replace the `0.22.0` `rusqlite` `libsqlite3-sys` patch in their root `Cargo.toml` with `libsqlite3-sys = { git = "https://github.com/marmot-protocol/mdk.git", rev = "<mdk-commit-or-tag>" }` so `bundled-sqlcipher` compiles against `sqlcipher-crypto` without requiring system OpenSSL.
- `cgka-traits`: added `StoredMessagePayload::StagedSiblingRecoveryWelcome`,
  `StoredMessagePayload::OutboundSiblingRecoveryWelcome`, and
  `PrivateKeyPackageKind::SiblingRecovery` to those exhaustive enums (`mdk#5252`).
- Removed the 19 methods of `AccountManager` for linked devices, sign-ins and peer keys, such as `linked_devices` and
  `answer_sign_in`. Call the method of the same name on `MarmotAppRuntime`, which takes the same arguments and gives the
  same answer. The bindings do not change (mdk#4936).
- Removed `AccountManager::repair_full_history`. Call the method of the same name on `MarmotAppRuntime`, which takes the
  same argument and gives the same answer. The bindings do not change (mdk#4936).
- `MarmotGroupRecoveryStatus` appends `struct MarmotSiblingChatRecoveryStatus *sibling_recovery` (NULL when absent, released by `marmot_group_recovery_status_free`). Rebuild against the regenerated `marmot.h` and matching library (`#5252`).
- `GroupRecoveryStatusFfi` appends `sibling_recovery: Option<SiblingChatRecoveryStatusFfi>` (`#[uniffi(default = None)]`). Regenerate bindings and pair them with the matching native library (`#5252`).
- `RecoveryUnitOutcome` gains `Narrowed`: the relay answered without covering anything, and the next request asks for less: at most half the span, or only the events this one did not bring. The attempt stays charged, but it is not a no-progress strike and waits out no backoff. Exhaustive matches need the new variant (`#5118`).
- Account schema migration `0276_attachment_keep_age_index` bumps the account schema version from 275 to 276; older builds supporting only schema versions through 275 refuse to open the upgraded database (`#5202`).
- Account schema migration `0275_retry_blocked_profile_pictures` bumps the account schema version from 274 to 275; older builds supporting only schema versions through 274 refuse to open the upgraded database (`#5254`).
- Removed `AppEventReplayCursor` and `StoredAppMessageRecord::replay_cursor`. Only the message subscriptions of `marmot-app` used them, and those now recover by insertion position.
- Switched `rusqlite` from `bundled-sqlcipher-vendored-openssl` to `bundled-sqlcipher` backed by the new `sqlcipher-crypto` RustCrypto provider (`mdk_sqlcipher_provider_setup`). Downstream Rust Git-dependency consumers must replace the `0.22.0` `rusqlite` `libsqlite3-sys` `[patch.crates-io]` entry in their root `Cargo.toml` with `libsqlite3-sys = { git = "https://github.com/marmot-protocol/mdk.git", rev = "<mdk-commit-or-tag>" }` to avoid linking system OpenSSL.

### Added

- Added bounded single-group history catch-up (`MarmotAppRuntime::catch_up_group`, `GroupCatchUpOutcome`, `Marmot::catch_up_group`, `GroupCatchUpOutcomeFfi`, `marmot_catch_up_group`, and `MarmotGroupCatchUpOutcome`) that runs a targeted, backoff-bypassing single-route fetch, oldest-first drain, and convergence settlement inside the account's existing `RecoveryRunner` for one group's current and retained routes (default 5 s budget, clamped to 30 s) without widening or touching unrelated groups' recovery state (`#2283`).
- `marmot-session`: `AccountDeviceRuntime::outbox_will_send_push_gossip` says whether push gossip to a group goes out by
  itself as soon as a relay the group uses answers, so that nobody needs to send it again (`#5101`).
- `cgka-engine`: `has_queued_intent_awaiting_preparation` says whether a new send to a group would join the queue behind
  another one (`#5101`).
- `SweepSink::admit_partial` takes the events of such a reply, and of one the call itself cut. Its default drops them. `narrowed_width` says how wide the next request should be (`#5118`).
- `marmot-uniffi`, `marmot-c`, and `wn-cli`: exposed trusted device-group sibling chat healing across the bindings and CLI (`Marmot::request_sibling_chat_resync`, `SiblingChatRecoveryStatusFfi`, `SiblingChatRecoveryStateFfi`, `SiblingChatRecoveryTriggerFfi`; `marmot_request_sibling_chat_resync`, `MarmotSiblingChatRecoveryStatus`, `MarmotSiblingChatRecoveryState`, `MarmotSiblingChatRecoveryTrigger`; and `wn groups resync-from-device <group-hex>` plus `sibling_recovery` output in `wn groups recovery-status`) (`#5252`).
- `marmot-app`, `storage-sqlite`, and `marmot-forensics`: Phase 2 automatic sibling device-group healing (`KIND_SIBLING_RECOVERY = 479`) triggered after a chat's Gen-3 epoch gap parks as `NeedsDeepRepair` plus a durable randomized 30–180 s jitter delay surfaced via `worker_due.rs` (alongside `AwaitingConfirmation` offer expiry deadlines; disabled under `CursorPersistence::Frozen` / `MaintenancePasses::Frozen` and on the device group itself), bounded by an A21 finite durable episode budget (`MAX_AUTOMATIC_EPISODES = 2` per `(group_id, stalled_epoch, local_state_token)`, zero restart rearm, stopping cleanly on `AlreadyConverged` or when a user declines an automatic or manual sibling-recovery offer for that stalled state, while manual `request_sibling_chat_resync` remains available), plus a durable rolling-window per-group coordinator Commit rate cap complementing the 600 s per-`(group, target)` cooldown and preserving Phase 1 hybrid install consent (`#5252`).
- `marmot-app`, `marmot-session`, `storage-sqlite`, and `marmot-forensics`: Phase 1 trusted device-group sibling chat healing (`KIND_SIBLING_RECOVERY = 479`), including `MarmotAppRuntime::request_sibling_chat_resync`, `SiblingChatRecoveryStatus` on `GroupRecoveryStatus`, `Probe` -> settle window -> single-winner self-signed `Grant` -> atomic `RecoverMembers` Commit -> `RecoveryWelcome` (with Policy A `SiblingWelcomeV4` Blossom ratchet-tree upload/fetch and hybrid auto-install vs `confirm_group_rejoin`), `Unrecoverable` fast-path with `#2672` NIP-59 fallback, scoped delta `KIND_HISTORY_DELIVERY` catch-up on heal confirmation, fork-local `sibling_recovery_fork_undelivered` marking for confirmed-missing own messages (excluded from future history exports), durable crash/restart recovery state, and privacy-safe v5 `sibling_recovery_changed` audit events (`#5252`).
- `MarmotAppRuntime::request_explicit_avatar_assets`, `Marmot::request_explicit_avatar_assets` (UniFFI), and `marmot_request_explicit_avatar_assets` (C ABI): explicit user-tap avatar loading for up to 16 opaque targets that bypasses `HeldForPolicy` for the tapped fetch, queues durable acquisition into MDK's avatar cache, and persists per-account approval (`approved_avatar_owners` and `user_approved`) so future views and profile updates for that person load automatically under `AllMembers` without tapping again. Later periodic refreshes still honor `Restricted`/network rules and `TrustedOnly`, and blocked accounts (`HeldForBlockedAccount`) and `disable_public_avatar_acquisition` remain strictly enforced.
- `cgka-traits`, `storage-sqlite`, and `cgka-engine`: added Phase 1 engine protocol types, bounded JSON codecs (`KIND_SIBLING_RECOVERY = 479`), coordinator probe evaluation, `RecoverMembers` staging, and durable owed delivery (`owed_sibling_recovery_welcomes`), durable other-account activity tracking (`cgka_group_other_account_activity`, migration `0270`), durable fail-closed `authored_group_mutation` tracking (`cgka_group_local_mutations`, migration `0271`), and hybrid-consent requester Welcome admission for sibling device-group healing while keeping unsolicited `kind 461` sibling Welcomes held on usable copies (`mdk#5252`).
- `Engine::ensure_hydrated_batch` returns a result for each group in order. Background session hydration uses it to commit up to four validated tree markers together, reducing durable commits on first open. Storage providers can opt in through `MemberValidationCacheStorage::try_put_validated_tree_markers`. The default skips this optional write.
- `Engine::unhydrated_group_count()` reports how many groups still need hydration without copying their IDs. Background session hydration uses it to track progress while resuming the preferred chat order between batches.
- Added `wn groups resync-from-device <group-hex>` (daemon-required via `wnd`, failing with `daemon_required` in one-shot mode) to trigger trusted device-group sibling chat healing, and surfaced `sibling_recovery` in `wn groups recovery-status` human-readable and `--json` output (`#5252`).
- Added `MarmotAppRuntime::catch_up_group`, `GroupCatchUpOutcome` (`NotBehind`, `CaughtUp`, `StillBehind`, `TimedOut`, `Cancelled`), `DEFAULT_GROUP_CATCH_UP_BUDGET` (5 s), `MAX_GROUP_CATCH_UP_BUDGET` (30 s), and `RecoveryRunner` single-group `CatchUpGroup` preemption so callers can run a bounded, backoff-bypassing targeted catch-up for one group's current and retained routes before refusing or prompting on `AppError::GroupCatchingUp` (`#2283`).
- The v5 audit log records when a group's new messages are held back behind missing history: how many, how old the oldest is, which relay the history is owed from, until when that relay is left alone and when the hold ends (`recovery_runner_held`, `#4908`). It holds no message content. An audit receiver that does not know this kind refuses the batch that holds it, so update the receiver before shipping an app with this version.
- `MediaFileTransferControl::progress` tells what a file upload is doing (`MediaFileTransferPhase`), with bytes that
  start again at 0 for each attempt and the number of that attempt. A server that fails, a pause before servers are
  asked again and a deployment mirror no longer look like a stalled upload; `processed_bytes` is unchanged (`#5256`).
- `MarmotAppRuntime::repair_full_history_reporting` is `repair_full_history` that also returns what the repair applied, as
  a `SyncSummary` or, when it failed or stayed incomplete, inside the `SyncFailure` (mdk#4936).
- `MarmotAppRuntime::thread_reply_context` returns the root and parent that a thread reply to a message would name, from
  local storage only. It returns `None` when the parent or root is unavailable.
- Exported `marmot_catch_up_group` and `MarmotGroupCatchUpOutcome` (`NotBehind`, `CaughtUp`, `StillBehind`, `TimedOut`, `Cancelled`) in the C ABI for bounded single-group history catch-up (`#2283`). Rebuild against the regenerated `marmot.h` and matching library to call it.
- Exported `marmot_request_sibling_chat_resync` along with `MarmotSiblingChatRecoveryStatus`, `MarmotSiblingChatRecoveryState`, and `MarmotSiblingChatRecoveryTrigger` for trusted device-group sibling chat healing (`#5252`).
- `marmot_media_file_transfer_control_progress` writes the phase of a file upload, its bytes for the current attempt and
  the attempt's number to a caller-owned `MarmotMediaFileTransferProgress` (`#5256`).
- `marmot_request_explicit_avatar_assets`: C ABI wrapper for explicit user-tap avatar loading that bypasses `HeldForPolicy`, queues durable cache acquisition, and persists owner approval. Free the returned list with `marmot_avatar_asset_list_free`. Requires matching `marmot.h` and library.
- `marmot_thread_reply_context` writes the root and parent of a possible thread reply as `MarmotThreadReplyContext`, or
  NULL with `MARMOT_STATUS_OK` when the parent or root is unavailable. Free it with `marmot_thread_reply_context_free`.
- Exported `Marmot::catch_up_group(account_ref, group_id_hex, max_wait_ms)` and `GroupCatchUpOutcomeFfi` (`NotBehind`, `CaughtUp`, `StillBehind`, `TimedOut`, `Cancelled`) so hosts can run a bounded single-group catch-up before prompting to call `acknowledge_group_catching_up` (`#2283`).
- Exported `Marmot::request_sibling_chat_resync(account_ref, group_id_hex)` along with `SiblingChatRecoveryStatusFfi`, `SiblingChatRecoveryStateFfi`, and `SiblingChatRecoveryTriggerFfi` for trusted device-group sibling chat healing (`#5252`).
- `MediaFileTransferControlFfi.progress()` returns `MediaFileTransferProgressFfi`: the phase of a file upload
  (`Preparing`, `Encrypting`, `Uploading`, `Retrying`, `Mirroring` or `Finishing`), its bytes, which start again at 0
  for each attempt, and the attempt's number. `processedBytes()` is unchanged (`#5256`).
- `thread_reply_context` checks from local storage whether a thread reply to a message can be placed, before any upload.
  It returns the root's id and the kinds and authors of the root and parent as `ThreadReplyContextFfi`, or nothing when
  the parent or root is unavailable.
- Added `SqliteAccountStorage::set_storage_work_observer` (`StorageWorkSignal`, `StorageWorkObserver`) to emit coalesced post-commit wakeups outside SQLite locks whenever `attachment_worker_demand` rows are inserted/updated or `media_files` / `attachment_partial` rows are deleted, with zero notifications on rolled-back transactions or savepoints (`#2923`, `#3265`).
- Added `SqliteAppStorage::live_app_messages_after_insert_order`. It reads the messages stored after a position and leaves out history that was imported from another device or a backup.

### Changed

- `wn groups` / `wn group` now run one bounded `catch_up_group` and retry the group change once on `GroupCatchingUp` when the group catches up before failing or applying `--accept-stale` (`#2283`).
- Under the default automatic fetch policy (`AllMembers` + `TrustedServersOnly`), `RemoteImage` profile avatars now automatically load from arbitrary HTTPS hosts (subject to dial safety) for accepted groups and DMs, members of any accepted chat (including 3+ member groups via committed rosters), locally cached Nostr follows (`kind:3`), and previously tapped avatar owners (`approved_avatar_owners`). Pending or ended chats from unfollowed strangers outside accepted chats remain gated to deployment-trusted origins (`HeldForPolicy` otherwise), `TrustedOnly` sender audience and `Restricted`/network rules remain enforced for automatic fetches, and encrypted attachment host policy remains `TrustedServersOnly`.
- When the database fails at the moment of going back to a past state of a group, the operation fails and can be tried
  again. MDK used to switch to a way that wrote the past state into the database, which could lock the group until the
  account was opened again (mdk#5144).
- Release builds now optimize for binary size (`opt-level = "s"`) with active single-CGU thin LTO (`--crate-type` without `lib`) while keeping hot SQLCipher, OpenMLS/HPKE, and cryptographic crates at `opt-level = 3`.
- Packaged MarmotKit release artifacts (`marmot-uniffi`) now build with `panic = "abort"`, so any Rust panic terminates the host process instead of unwinding across UniFFI; unexpected host callback exceptions from `SecretStore` or `ExternalAccountSignerFfi` are converted into a privacy-safe `MarmotKitError::Runtime` rather than panicking (older source checkouts without that conversion stay on `panic = "unwind"`). Android targets keep their default unwind tables (`.eh_frame` / `.ARM.exidx`) and Apple native slices pass `-C force-unwind-tables=yes` so crash reporters unwind and symbolicate aborts against dSYMs or unstripped symbols. Android JNI links also enable `-Wl,--icf=safe`.
- `marmot-c` remains on `panic = "unwind"` to preserve `MARMOT_STATUS_PANIC_CAUGHT` and strips residual DWARF debug info (`strip = "debuginfo"`) on non-Darwin builds.
- Replaced OpenSSL in `media-store` (64 KiB segment AEAD), `marmot-app` (streaming Blossom AEAD), and `storage-sqlite` (SQLCipher via `sqlcipher-crypto`) with zeroizing RustCrypto primitives and OS `getrandom`, preserving byte-for-byte on-disk and wire compatibility with existing encrypted databases and media files. For `media-store`, choosing zeroizing `chacha20poly1305` over OpenSSL / non-zeroizing `ring` trades about 1.1–1.8× raw in-memory cipher ceiling on x86_64 and 2–2.3× on the measured ARMv8 devices per mdk#2314 (iPhone RustCrypto throughput not measured; still ~440–1,150 MiB/s, well above flash sync and SQLCipher I/O) to preserve key erasure on drop while removing vendored OpenSSL.
- Reduce storage reads when opening accounts with many groups by reusing ciphersuites and small application component results from batch hydration during read-state publication.
- Reduce startup reads for small groups by reusing validated push and admin data during token cleanup and group projection.
- `wn groups` and `wn group` now run one bounded `catch_up_group` and retry the group change once when a command hits `group_catching_up` and the group catches up, before failing or applying `--accept-stale` (`#2283`).
- Commands that `wnd` runs on its own app runtime read through the databases that the daemon already has open. Until now each of them opened the databases again first, which took most of the time of a quick one such as `wn groups list`. Commands that do not use that runtime, such as `wn whoami`, still open them (mdk#4936).
- While `wnd` runs, `wn sync` compares the last 30 days with the account's relays, for up to a minute, instead of
  reading everything they keep. If a minute is not enough, it fails with the code `full_history_repair_deadline` and
  what it found so far: run it again. Only relays that support NIP-77 can compare. From the others it reads what the
  daemon has not read yet of the account's groups, but no invitation that it missed. To read everything again, stop the
  daemon first. Without a daemon nothing changes (mdk#4936).
- File uploads with more than 8 MiB of ciphertext to mirror return, and send their message, as soon as the primary
  server has everything. The best-effort mirror to a deployment media server then runs in the background with the same
  ciphertext, upload key and 30-second budget; before, a slow mirror server could hold the send for those 30 seconds.
  Smaller uploads, payloads handed over as bytes, and a further large upload while two are being mirrored still wait for
  their mirror. Receivers on older versions under `TrustedServersOnly` may park a large attachment at `UntrustedHost`
  until tapped if the message arrives before the background mirror finishes (`#5255`).
- Opening an account with many groups for the first time saves its initial history recovery records in batches, reducing the time spent waiting for disk writes.
- Packaged `marmot-c` release artifacts now build with `opt-level = "s"` (keeping hot SQLCipher, OpenMLS/HPKE, and crypto crates at `opt-level = 3`), active thin LTO (`--crate-type cdylib,staticlib` without `lib`, removing unused dependency `.llvmbc` bitcode from `libmarmot_c.a`), and `strip = "debuginfo"` on non-Darwin builds while preserving `panic = "unwind"` (`MARMOT_STATUS_PANIC_CAUGHT`).
- Packaged MarmotKit artifacts now build with `opt-level = "s"` (keeping hot SQLCipher, OpenMLS/HPKE, and crypto crates at `opt-level = 3`), active thin LTO (`--crate-type cdylib` for Android/host and `--crate-type staticlib` for Apple without `-C embed-bitcode=no`), `panic = "abort"`, and `-Wl,--icf=safe` on Android JNI links, substantially reducing shipped binary size.
- With `panic = "abort"`, any Rust panic in packaged MarmotKit builds terminates the host process instead of unwinding into a UniFFI exception; unexpected host exceptions from `SecretStore` or `ExternalAccountSignerFfi` callbacks now map to a privacy-safe `MarmotKitError::Runtime` instead of panicking (older source checkouts without that conversion stay on `panic = "unwind"`), while Android default unwind tables (`.eh_frame` / `.ARM.exidx`) and Apple `-C force-unwind-tables=yes` preserve stack unwinding for crash symbolication.
- Under `TrustedServersOnly`, an automatic attachment of a message less than five minutes old that returns HTTP 404
  (missing blob) from trusted servers is looked up again after the message's age clamped between 15 seconds and two
  minutes before parking for good, since the sender may still be mirroring a large file. Terminal integrity or
  non-404 protocol failures stay out of mirror wait and park immediately. While waiting it shows as
  `PolicyBlocked(UntrustedHost)`; a tap or explicit Retry starts immediately when parked or joins a live lookup so
  sender-locator fallback starts once that lookup settles, switching to `AllowSenderLocators` starts it at once, and
  missing-blob or interrupted delayed lookups spend none of a host-managed row's acquisition attempts, only its
  network requests (`#5255`).
- Replaced vendored OpenSSL with the pure-Rust `sqlcipher-crypto` provider (`aes`, `cbc`, `hmac`, `pbkdf2`, `sha1`, `sha2`, `getrandom`) with full byte-for-byte SQLCipher 3 and SQLCipher 4 on-disk compatibility.

### Fixed

- When catching up on missed history, comparing what the app holds with a relay no longer waits five seconds if the relay is offline or drops the connection: the attempt ends at once and is retried later. A relay that is still connecting gets up to five seconds to finish. A slow comparison that keeps making progress may now run for up to seven and a half seconds instead of being cut at five (`#4966`).
- A relay that publishes no information document (NIP-11) and drops its connection just before the app asks it about a crowded second of missed history is now treated as unreachable for that attempt. It used to count as an answer that brought nothing, and enough of those paused fetching that history from the relay for an hour (`#4966`).
- Fixed bounded single-group `catch_up_group` edge cases: sub-bound remaining untried siblings against waiting cut relays so a hung cooling relay cannot starve a slow healthy relay's retry, propagate caller cancellation and deadlines into optional convergence settlement and relay size-limit warmup (`warm_size_check_limits`), keep route refresh scoped to the target group so unrelated groups' retained routes are untouched, use the bounded repair ceiling when deciding continued-visit refreshes with an older standing live tail, avoid double-counting per-group admission holds on retained ingest failures, and propagate `Ok(GroupCatchUpOutcome::Cancelled)` as shutdown in `wn groups` instead of acknowledging stale state (`#5128`).
- Fixed `catch_up_group` returning `CaughtUp` prematurely after a partial multi-commit advance while deferred undecryptable messages still hold the group behind: convergence settlement now runs any due epoch-gap handoff before checking the catch-up hold, so `catch_up_group` keeps querying remaining relays (including cooling ones) when time remains and otherwise returns `StillBehind` (`#5130`).
- Healthy idle write-only publish relays now sleep directly until their idle expiration deadline instead of polling every second, while still waking immediately on relay disconnects, status changes, and lease cleanup (`#5212`).
- `marmot-app`: `request_sibling_chat_resync` now returns `AppError::UnknownGroup` when called for an unknown `group_id`, rejects `kind 479` events carrying non-empty app-event `tags`, sets `delivery_unverified = true` and requires user confirmation before replacing a usable local copy with own sent messages on the probed epoch (instead of auto-installing without wire diffing), enforces scoped `kind 473` delta history preconditions (including `group_id.len() <= 256` bytes, `bring_history`, and `history_key`), and cleanly retires pre-`#574` stored pending sibling-recovery offers on reopen without quarantining the group (`#5252`).
- `cgka-engine`: Keep unconsumed standalone proposals (such as `SelfRemove`) retained in `ConvergenceDeferred` while their source epoch remains within the retained anchor window, and buffer in-horizon past-epoch proposals into convergence instead of rejecting them as `Stale` (`Failed`). Previously, advancing past a proposal's epoch on one branch retired the proposal before a competing deeper branch committing it arrived, permanently preventing convergence onto the winning branch. Also keep higher-epoch candidate commits deferred rather than dropping them as invalid while an earlier-epoch commit is still waiting on a missing proposal.
- The audit row of a message that only an earlier epoch's state could open names in `error_kind` what the first attempt
  failed with: `decrypt_failed` or `stale_epoch`. Until now that was lost on the way into the audit log.
- `wn groups` and `wn group` now propagate `GroupCatchUpOutcome::Cancelled` during runtime shutdown as `runtime_stopping` instead of acknowledging stale state or retrying under `--accept-stale` (`#5128`).
- While `wnd` runs, `wn login --relay` and `wn create-identity --relay` set the account up on the relay they name, as they do without a daemon. The daemon used its own relays instead and did not say so. Without `--relay` nothing changes (mdk#4936).
- A remote-signer login through `wnd` without relay options publishes the daemon's account relays in the account's relay lists. It published the daemon's first discovery relay (mdk#4936).
- `wn accounts create <npub> --default-relays` fails with `public_account_cannot_sign` while `wnd` runs too. The daemon added the account and ignored the relays, which nobody can publish for an account that cannot sign (mdk#4936).
- `wnd` refuses to start when another daemon already serves its home, also on a socket of its own. Until now both ran the same accounts on the same files, and the second one replaced the first one's recorded socket, so `wn` without `--socket` no longer found the first.
- `wn media download` no longer fetches an attachment from a group whose invitation you have not answered; it fails without contacting the media server. Run `wn groups accept` first.
- `wn messages search --limit N` and `wn messages search-all --limit N` return the newest matches. They returned the oldest.
- `wn groups relays` names every relay of the group. It showed only the first.
- `wn relays health --check` without `wnd` works although another account cannot start, for example because its database is damaged.
- `wn daemon status` says `daemon not running` only when nobody listens on the socket. It said so too when it could not reach a running `wnd`, and now fails then. It also fails when `wnd` does not answer within a minute, instead of waiting without end. For a stopped daemon with `--socket`, it shows the home, pid file and log of the selected home, no longer of the socket's folder.
- A command that reaches `wnd` at its connection limit fails with `server_busy`. It could fail with a connection error instead, on Linux nearly always.
- While `wnd` runs, whoever subscribes to the daemon hears of the messages and invitations that `wn sync` finds. It used
  a second session beside the daemon's own, told nobody, and restarted the account in the daemon afterwards (mdk#4936).
- Wired post-commit storage-work notifications from account SQLite storage into each account worker's wake loop so automatic attachment downloads in existing chats and imported history wake `AttachmentPass` immediately, and off-pass `media_files` / `attachment_partial` deletions (`clear_avatar_cache`, clearing file-backed drafts, partial-only deletes) wake `Housekeeping` and `AttachmentPass` without relying on the 15 s watchdog (`#2923`, `#3265`).
- This device's own key rotation, group upgrade and activation commits in a chat now wait while it uploads media there,
  so a slow upload is no longer encrypted and uploaded again because of them. They wait for at most an hour, and a
  rotation the user asks for does not wait. A waiting rotation now reports `caller_hold` as its `last_failure_code`,
  also when it waits for an epoch gap, which reported `epoch_gap_hold` (`#4161`).
- A message you send no longer waits until a backlog of incoming messages or group updates is processed. It now takes turns with that work, though a single long step can still delay it (`#4187`).
- Resumed onboarding respects the account's current relay restriction for lookups, approved repairs, automatic inbox
  retries and the destination preview. Onboarding also keeps implicit public indexers out of cached bootstrap routes
  used for later publications (mdk#4955).
- Catching up no longer waits longer than it needs to. After a relay's history reply was cut short, each check for new messages waited a full 250 ms, or 750 ms at first, until that relay reconnected, instead of about 100 ms; and new messages that had to wait, for older history or for a relay that was still answering, kept a check running for as long as they arrived. Missed history is still fetched as before (`#4967`).
- A durably submitted message no longer waits while the account shares push tokens, its own or those of other members, with chats whose relays do not answer: the push pass gives way to it and carries on later. Push gossip that is still unsent also goes out after the other unsent messages of its chat, and no longer holds them back (`#5091`).
- While a push-token share or removal waits for a chat's relays, a retry adds no further copy of it; each retry used to
  add one. Once the outbox has delivered what waited, the device sends the share or removal once more, for the chat as it
  is by then. If a relay stops answering while the device stays connected, a changed token can reach the chat up to an
  hour after the relay answers again, because the outbox waits up to that long between its attempts (`#5101`).
- Missed messages now load on slow connections. A history request was cut after 5 seconds even while messages were still arriving, what had arrived was thrown away, and the relay was put on hold for up to an hour after three of them. A request now goes on while messages keep coming, up to 7.5 seconds; what arrived is kept, and the next request is smaller. Time spent waiting for the app's other requests no longer counts against a relay (`#5118`).
- Recent messages arrive sooner when several chats catch up together and the relay answers with complete, small, quick replies. Previously, a request for up to 16 chats covered only the oldest missing period, and the recent one waited until every other chat had its turn; the same turn now goes on to the next period while replies stay complete, small, and quick (`#5119`).
- Schedule a prompt retry when sending owed sibling Welcomes (`kind:461`) hits an epoch mismatch or unsettled epoch, include sendable outbound sibling Welcomes in `device_group_due` (respecting epoch-gap holds and in-flight carriers), and back off relay-refused `kind:461` sends instead of retrying every 15 seconds. (#5231)
- When a picture qualifies for automatic fetching solely because its URL matches a deployment-trusted origin, a redirect can now stay on the same registrable domain, scheme and port. This lets `blossom.primal.net` redirect to `r2a.primal.net`. In this case a redirect to a different domain still requires a deployment-trusted destination (`#5254`).
- Runtime shutdown no longer starts a queued local send that was just selected or blocks in direct worker-loop read-state publishes behind a concurrent read-only database search (`#5380`).
- A block-list subscription stays open when reading the list fails, and delivers the change once a read succeeds. It
  used to end as if the runtime had stopped.
- A login with a host signer that fails no longer leaves the signer registered for an account that the rollback removed or
  made public-only again.
- `reset_incomplete_account_setup` cleans up all that removing an account does. A host that followed the account's setup did
  not see its update stream end.
- Removing an account that is deleted, but leaves a secret behind that could not be deleted, still fails, but no longer
  keeps the account's host signer and the update stream of its setup.
- When the 15 second limit cuts off a KeyPackage catch-up, the messages and group changes that it has already saved are
  announced. The ones from before the current step could stay unannounced until the app read its storage again.
- Linking a device checks, as other new groups do, whether the new device's relays take an event as large as its
  invitation, and does the proof of work they ask for before it sends one. An invitation that is too large ends the link
  at once and no longer leaves a device group that the new device cannot join (mdk#4936).
- A relay that puts its refusal behind `error:`, as in `ERROR: restricted: members only`, counts as refusing. The inbox
  relay check now reports that it refused the account's login, and the user directory no longer treats a relay that asks
  for a login as one that sends it updates.
- Changing a group's picture asks for an audit upload, like every other group change.
- A KeyPackage deletion that MDK sends by itself, such as at sign-out, asks the account's signer for one signature
  instead of one per relay.
- A message subscription that fell behind now gets the messages that arrived since it opened, and no others. With `limit` 0 it got every stored message as new. With any other limit it could miss a message that was written before the newest one it started from but arrived later. `wn messages subscribe` uses it.
- `pause_maintenance` also holds back what a linked device still owes the account's device group: taking over the backups
  from a device that is gone, removing a device, and making a lost rename again. Each could send a commit from an app in
  the background. They run after `resume_maintenance` now, as the other device-group work does. Removing a device
  yourself still works during a pause.
- `download_media` no longer fetches an attachment while the chat is a pending invitation; it fails with `MediaUnfetchable` and contacts no server. Accept the invitation, then retry. This covers direct downloads only; the automatic and explicit download queue is unchanged.
- A full-history repair that compared its whole window with every required relay no longer counts as a failure: it
  publishes no `AccountError` event, and the performance and usage measurements record a success. It still returns
  `BelowRetentionWindow`, because older history stays unsearched (mdk#4936).
- After a save with a clock that was far ahead, later saves of the profile, the follow list, the relay lists and backups
  are dated by the corrected clock once relays refused one of that date. They were dated after it, so relays refused
  them too until that time had passed. A date that a relay is known to have accepted, or that no relay answered, is still
  kept.
- When an account cannot start, `MarmotAppRuntime::start` still starts what belongs to the whole runtime before it
  returns that account's error: relay telemetry, usage diagnostics, the clean-up of old audit files and the first
  directory sync.
- Skipped unfinished setup, signed-out, and non-signing accounts during background block-list reconciliation and live mute-list event ingestion so background directory sync no longer creates `session.sqlite` for pre-local-ready or inactive accounts.
- `marmot_download_media` no longer fetches an attachment while the chat is a pending invitation; it returns `MARMOT_STATUS_MEDIA_UNFETCHABLE` and contacts no server. Offer the download once the user accepts.
- `download_media` no longer fetches an attachment while the chat is a pending invitation; it fails with `MediaUnfetchable` and contacts no server. Offer the download once the user accepts. This covers direct downloads only; the transfer controls are unchanged.
- The display text of `MediaUnfetchable` no longer blames the locator policy for every refusal. It is now `media cannot be fetched: {details}`, and `details` names the reason.
- Finite "Keep media" sweeps now use a trigger-maintained `attachment_acquisition.keep_age` column with a partial index covering only structurally sweep-eligible rows (excluding missing history, hidden/blocked-sender completed rows, body-less completed rows, and unfinished explicit downloads) plus a read-only `EXISTS` probe before opening a write transaction, keeping empty sweeps lock-free on WAL databases and making both empty sweeps and 64-row backlog drains `O(log N)` (`#5202`).
- Account schema migration `0275_retry_blocked_profile_pictures` clears permanently refused profile-picture acquisition rows recorded under restricted fetch (`restricted_refusal = 1`) while leaving `avatar_assets` intact, so visible pending invites and reopened ended chats re-request them cleanly under the updated redirect rule without firing unsolicited startup fetches for hidden, evicted, or unviewed rows (`#5254`).
- Serialized `CloseableConnection` closes per database file across `close()` and `Drop` so concurrent closes of the same WAL database no longer both lose SQLite's non-blocking WAL cleanup lock and leave `-wal`/`-shm` sidecars behind (`#5311`).

### Security

- On Linux and BSD, the account key store now requires zbus 6.10 or later
  to prevent malformed D-Bus messages from interrupting access to stored
  keys (RUSTSEC-2026-0740).
- On Unix, `wn daemon start` now requires `wnd.log` to be a regular file at mode `0600` and refuses a symlink or non-regular file in its place (ancestor symlinks in `--logs-dir` remain allowed).

## Binding surface delta

- **Baseline:** `v0.25.0` (`cf2cf675c4a39ceabaa182be62ccf134a731a0dd`)
- **Target:** `ebf4b7f82a86a304f9963437c0f524f1788073a4` (classified `minor`, target `0.26.0`)

## UniFFI (`marmot-uniffi`)

### Removed or changed exported types (breaking)

- Changed `GroupRecoveryStatusFfi`
- Changed `MarmotKitError`

### Added functions

- `Marmot::catch_up_group`: `pub async fn catch_up_group( &self, account_ref: String, group_id_hex: String, max_wait_ms: Option<u32>, ) -> Result<GroupCatchUpOutcomeFfi, MarmotKitError>`
- `Marmot::request_explicit_avatar_assets`: `pub async fn request_explicit_avatar_assets( &self, account_ref: String, targets: Vec<String>, ) -> Result<Vec<AvatarAssetFfi>, MarmotKitError>`
- `Marmot::request_sibling_chat_resync`: `pub async fn request_sibling_chat_resync( &self, account_ref: String, group_id_hex: String, ) -> Result<crate::conversions::GroupRecoveryStatusFfi, MarmotKitError>`
- `Marmot::thread_reply_context`: `pub fn thread_reply_context( &self, account_ref: String, group_id_hex: String, parent_message_id: String, ) -> Result<Option<ThreadReplyContextFfi>, MarmotKitError>`
- `MediaFileTransferControlFfi::progress`: `pub fn progress(&self) -> MediaFileTransferProgressFfi`

### Added exported types

- `GroupCatchUpOutcomeFfi`
- `MediaFileTransferPhaseFfi`
- `MediaFileTransferProgressFfi`
- `SiblingChatRecoveryStateFfi`
- `SiblingChatRecoveryStatusFfi`
- `SiblingChatRecoveryTriggerFfi`
- `ThreadReplyContextFfi`

## C ABI (`marmot-c`)

### Removed or changed exported types (breaking)

- Changed `MarmotGroupRecoveryStatus`

### Added functions

- `marmot_catch_up_group`: `MarmotStatus marmot_catch_up_group(const struct MarmotClient *client, const char *account_ref, const char *group_id_hex, uint8_t has_max_wait_ms, uint32_t max_wait_ms, enum MarmotGroupCatchUpOutcome *out);`
- `marmot_media_file_transfer_control_progress`: `MarmotStatus marmot_media_file_transfer_control_progress(const struct MarmotMediaFileTransferControl *control, struct MarmotMediaFileTransferProgress *out);`
- `marmot_request_explicit_avatar_assets`: `MarmotStatus marmot_request_explicit_avatar_assets(const struct MarmotClient *client, const char *account_ref, const char *const *targets, uintptr_t targets_len, struct MarmotAvatarAssetList **out);`
- `marmot_request_sibling_chat_resync`: `MarmotStatus marmot_request_sibling_chat_resync(const struct MarmotClient *client, const char *account_ref, const char *group_id_hex, struct MarmotGroupRecoveryStatus **out);`
- `marmot_thread_reply_context`: `MarmotStatus marmot_thread_reply_context(const struct MarmotClient *client, const char *account_ref, const char *group_id_hex, const char *parent_message_id, struct MarmotThreadReplyContext **out);`
- `marmot_thread_reply_context_free`: `void marmot_thread_reply_context_free(struct MarmotThreadReplyContext *ptr);`

### Added exported types

- `MarmotGroupCatchUpOutcome`
- `MarmotMediaFileTransferPhase`
- `MarmotMediaFileTransferProgress`
- `MarmotSiblingChatRecoveryState`
- `MarmotSiblingChatRecoveryStatus`
- `MarmotSiblingChatRecoveryTrigger`
- `MarmotThreadReplyContext`

## SQLite Storage Migrations

Downgrade across these migrations is unsupported. Upgrade all processes sharing an account database together and keep a pre-upgrade backup/export.

- `crates/storage-sqlite/src/base/migrations.rs`
- `crates/storage-sqlite/src/base/migrations/0270_group_other_account_activity.rs`
- `crates/storage-sqlite/src/base/migrations/0271_group_local_mutations.rs`
- `crates/storage-sqlite/src/base/migrations/0272_explicit_avatar_approvals.rs`
- `crates/storage-sqlite/src/base/migrations/0273_sibling_recovery_runtime.rs`
- `crates/storage-sqlite/src/base/migrations/0274_sibling_recovery_phase2.rs`
- `crates/storage-sqlite/src/base/migrations/0275_retry_blocked_profile_pictures.rs`
- `crates/storage-sqlite/src/base/migrations/0276_attachment_keep_age_index.rs`
- `crates/storage-sqlite/src/base/migrations/0277_sibling_recovery_v574.rs`
- `crates/storage-sqlite/src/base/migrations/baseline.sql`
