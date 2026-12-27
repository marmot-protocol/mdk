# MDK 0.24.0 → 0.25.0-rc.6 Integration Guide

## Scope and provenance

- **Baseline:** `v0.24.0` (`17ed88612429cab69d16886fd2660a4572bbfd75`)
- **Target:** `0.25.0-rc.6` (`92218ec792fb602e07b869f4dd97d23fea2f255e`)
- **Classified SemVer impact:** `minor`

## Impact triggers

- UniFFI breaking ABI changes (17): changed UniFFI signature `Marmot::create_identity`, changed UniFFI signature `Marmot::create_identity_with_initial_profile`, changed UniFFI signature `Marmot::create_identity_with_profile`, changed UniFFI signature `Marmot::login`, changed UniFFI signature `Marmot::login_external_signer`
- C ABI breaking changes (15): changed C signature `marmot_create_identity`, changed C signature `marmot_create_identity_with_initial_profile`, changed C signature `marmot_create_identity_with_profile`, changed C signature `marmot_login`, changed C signature `marmot_login_recovering_incomplete_setup`
- SQLite storage migrations (95): migrations.rs, migrations.rs, 0011_chat_list_avatar_url.rs, 0072_chat_list_pages.rs, 0073_message_draft_revisions.rs
- Pending changelog.d fragment contains `### Breaking changes`
- Commit trailer `Release-Impact: minor` (23): ffbfe8f85 (feat(app,bindings): expose active group encryption status (#4516)), 3cb8a00c0 (Keep the local relay and property generators out of production builds (#4575)), cb1103ec5 (Remove 47,645 lines of dead code, v4 schemas, and fixture bloat (#4534))

## Storage migrations (required upgrade coordination)

This release advances the SQLite account schema. Downgrade across these migrations is unsupported; update all processes opening the account database together:

- `crates/nostr-directory/src/cache/migrations.rs`
- `crates/storage-sqlite/src/base/migrations.rs`
- `crates/storage-sqlite/src/base/migrations/0011_chat_list_avatar_url.rs`
- `crates/storage-sqlite/src/base/migrations/0072_chat_list_pages.rs`
- `crates/storage-sqlite/src/base/migrations/0073_message_draft_revisions.rs`
- `crates/storage-sqlite/src/base/migrations/0074_chat_list_invite_attention.rs`
- `crates/storage-sqlite/src/base/migrations/0076_accepted_edits.rs`
- `crates/storage-sqlite/src/base/migrations/0083_attachment_acquisition.rs`
- `crates/storage-sqlite/src/base/migrations/0084_attachment_worker_demand.rs`
- `crates/storage-sqlite/src/base/migrations/0087_attachment_automatic_history.rs`
- `crates/storage-sqlite/src/base/migrations/0088_draft_attachment_descriptors.rs`
- `crates/storage-sqlite/src/base/migrations/0097_loss_created_at_bound.rs`
- `crates/storage-sqlite/src/base/migrations/0099_attachment_preparation_deferrals.rs`
- `crates/storage-sqlite/src/base/migrations/0102_attachment_emoji_role.rs`
- `crates/storage-sqlite/src/base/migrations/0103_outgoing_attachment_upload_bodies.rs`
- `crates/storage-sqlite/src/base/migrations/0104_file_attachment_retention.rs`
- `crates/storage-sqlite/src/base/migrations/0105_file_attachment_partials.rs`
- `crates/storage-sqlite/src/base/migrations/0106_retained_attachment_chunks.rs`
- `crates/storage-sqlite/src/base/migrations/0108_account_attachment_history.rs`
- `crates/storage-sqlite/src/base/migrations/0109_attachment_storage_block.rs`
- `crates/storage-sqlite/src/base/migrations/0113_staged_media.rs`
- `crates/storage-sqlite/src/base/migrations/0114_avatar_media_files.rs`
- `crates/storage-sqlite/src/base/migrations/0115_recovery_replay_admission.rs`
- `crates/storage-sqlite/src/base/migrations/0116_attachment_keep_media.rs`
- `crates/storage-sqlite/src/base/migrations/0117_push_token_reshare_repair.rs`
- `crates/storage-sqlite/src/base/migrations/0118_push_token_gossip_state.rs`
- `crates/storage-sqlite/src/base/migrations/0119_push_snapshot_owed.rs`
- `crates/storage-sqlite/src/base/migrations/0120_member_count_accounts.rs`
- `crates/storage-sqlite/src/base/migrations/0121_drop_member_capabilities.rs`
- `crates/storage-sqlite/src/base/migrations/0122_push_join_window.rs`
- `crates/storage-sqlite/src/base/migrations/0123_recovery_coverage_ledger.rs`
- `crates/storage-sqlite/src/base/migrations/0124_recovery_attempt_cap.rs`
- `crates/storage-sqlite/src/base/migrations/0126_recovery_coverage_uncovers.rs`
- `crates/storage-sqlite/src/base/migrations/0127_recovery_units.rs`
- `crates/storage-sqlite/src/base/migrations/0128_loss_evidence_routes.rs`
- `crates/storage-sqlite/src/base/migrations/0130_recovery_coverage_remainders.rs`
- `crates/storage-sqlite/src/base/migrations/0132_loss_import_revision.rs`
- `crates/storage-sqlite/src/base/migrations/0134_recovery_recheck_revision.rs`
- `crates/storage-sqlite/src/base/migrations/0135_recovery_unit_fences.rs`
- `crates/storage-sqlite/src/base/migrations/0136_recovery_conversion.rs`
- `crates/storage-sqlite/src/base/migrations/0147_device_removed_membership.rs`
- `crates/storage-sqlite/src/base/migrations/0151_recovery_unit_saturated_second.rs`
- `crates/storage-sqlite/src/base/migrations/0152_reopened_epoch_gaps.rs`
- `crates/storage-sqlite/src/base/migrations/0153_recovery_copies.rs`
- `crates/storage-sqlite/src/base/migrations/0164_backup_ledger.rs`
- `crates/storage-sqlite/src/base/migrations/0166_blossom_history_deliveries.rs`
- `crates/storage-sqlite/src/base/migrations/0167_reaction_attachment_sources.rs`
- `crates/storage-sqlite/src/base/migrations/0168_backup_restore.rs`
- `crates/storage-sqlite/src/base/migrations/0174_heartbeat_welcome_repair.rs`
- `crates/storage-sqlite/src/base/migrations/0175_pending_ref_watermark.rs`
- `crates/storage-sqlite/src/base/migrations/0177_welcome_failure_size_class.rs`
- `crates/storage-sqlite/src/base/migrations/0179_chat_list_kind.rs`
- `crates/storage-sqlite/src/base/migrations/0200_chat_list_search_text.rs`
- `crates/storage-sqlite/src/base/migrations/0204_deleted_failed_sends.rs`
- `crates/storage-sqlite/src/base/migrations/0205_attachment_storage_readmitted.rs`
- `crates/storage-sqlite/src/base/migrations/0206_committed_rosters.rs`
- `crates/storage-sqlite/src/base/migrations/0208_nip22_comments.rs`
- `crates/storage-sqlite/src/base/migrations/0209_file_backed_draft_attachments.rs`
- `crates/storage-sqlite/src/base/migrations/0212_attachment_body_removals.rs`
- `crates/storage-sqlite/src/base/migrations/0213_epoch_gap_visit_window.rs`
- `crates/storage-sqlite/src/base/migrations/0215_released_receipt_stall_evidence.rs`
- `crates/storage-sqlite/src/base/migrations/0216_welcome_key_package_event_id.rs`
- `crates/storage-sqlite/src/base/migrations/0217_untyped_thread_messages.rs`
- `crates/storage-sqlite/src/base/migrations/0218_retired_agent_text_streams.rs`
- `crates/storage-sqlite/src/base/migrations/0219_agent_item_order.rs`
- `crates/storage-sqlite/src/base/migrations/0220_chat_activity_creation_fallback.rs`
- `crates/storage-sqlite/src/base/migrations/0223_local_deletion_invitation.rs`
- `crates/storage-sqlite/src/base/migrations/0224_epoch_gap_evidence_floor.rs`
- `crates/storage-sqlite/src/base/migrations/0226_local_submission_refused.rs`
- `crates/storage-sqlite/src/base/migrations/0227_welcome_expiry_mark.rs`
- `crates/storage-sqlite/src/base/migrations/0228_canonicalize_group_id_hex.rs`
- `crates/storage-sqlite/src/base/migrations/0229_unsealed_welcome.rs`
- `crates/storage-sqlite/src/base/migrations/0230_recovery_hot_path_indexes.rs`
- `crates/storage-sqlite/src/base/migrations/0231_link_chat_closed_count.rs`
- `crates/storage-sqlite/src/base/migrations/0232_epoch_gap_gen3.rs`
- `crates/storage-sqlite/src/base/migrations/0233_drop_gen2_recovery_tables.rs`
- `crates/storage-sqlite/src/base/migrations/0236_recovery_route_pacing.rs`
- `crates/storage-sqlite/src/base/migrations/0237_transport_fanout_schedule.rs`
- `crates/storage-sqlite/src/base/migrations/0239_multi_suite_lifecycle_and_history_keys.rs`
- `crates/storage-sqlite/src/base/migrations/0240_durable_invite_plans.rs`
- `crates/storage-sqlite/src/base/migrations/0241_drop_legacy_attachment_partials.rs`
- `crates/storage-sqlite/src/base/migrations/0243_chat_activity_anchors.rs`
- `crates/storage-sqlite/src/base/migrations/0244_sign_in_ciphersuite.rs`
- `crates/storage-sqlite/src/base/migrations/0246_widen_backup_recovery_keys.rs`
- `crates/storage-sqlite/src/base/migrations/0255_sign_in_pq_key.rs`
- `crates/storage-sqlite/src/base/migrations/0258_peer_pq_key_pin_sets.rs`
- `crates/storage-sqlite/src/base/migrations/0261_salted_push_token_fingerprints.rs`
- `crates/storage-sqlite/src/base/migrations/0262_app_event_content_scrubbed.rs`
- `crates/storage-sqlite/src/base/migrations/0265_reinit_dismissed_chat_list_scope.rs`
- `crates/storage-sqlite/src/base/migrations/0266_chat_list_write_epoch.rs`
- `crates/storage-sqlite/src/base/migrations/0267_mobile_push_gossip_resilience.rs`
- `crates/storage-sqlite/src/base/migrations/0268_chat_notification_modes.rs`
- `crates/storage-sqlite/src/base/migrations/0269_openmls_key_packages_v3.rs`
- `crates/storage-sqlite/src/base/migrations/baseline.sql`
- `crates/storage-sqlite/src/shared/migrations.rs`

## Summary of changes

### Breaking changes

- `RuntimePerformanceOperation` gains `ConversationPresentationIdentityHydration` and `ConversationPresentationRemaining` for conversation presentation phase latency diagnostics; exhaustive Rust matches on `RuntimePerformanceOperation` must add these two arms (`#1967`).
- `transport-nostr`, `transport-nostr-adapter`, and `marmot-app`: `RelayTelemetrySnapshot` adds
  `recovery: Vec<RelayRecoveryStats>` (omitted when empty in JSON; older snapshots still deserialize),
  `RelayRollupEntry` adds `recovery_failures`, `recovery_cooldown_escalations`, and `recovery_unit_breaks`, and
  `rollup_from_snapshots` now takes `recovery: Vec<RelayRecoveryStats>` between `sync` and `metrics`. Update Rust
  struct literals (or use `..Default::default()`) and direct `rollup_from_snapshots` callers (mdk#2257).
- `ChatNotificationSettings`, `ChatNotificationSettingsFfi`, and the C `MarmotChatNotificationSettings` gain a `mode` field (changing the C struct layout). Rebuild C callers against the regenerated `marmot.h` and matching library; regenerate the UniFFI Swift and Kotlin bindings and pair them with the matching native library.
- Added `capabilities: RelayCapabilitiesSummary` (with `RelayNip11Status`: `Unknown`, `Available`, `Unavailable`, `Malformed`) to `RelayHealthRow`, and appended three `RelayWarningKind` variants (`RelayEventLimitTooSmall`, `InboxRelayRestrictsSenders`, `RelayRequiresHighPow`) (`#4637`).
- Expanded `AccountRelayHealth`, `RelayHealthRow`, `AccountRelayWarning`, `RelayWarningKind`, `RelayRepairAction`, and `AppError` with persisted reachability fields (`last_healthy_unix`, `unhealthy_since_unix`, `consecutive_failures`), flat optional warning metrics (`observed_value`, `recommended_value`), dismissal fields (`dismissed`, `affected_relays_fingerprint`, `dismissed_until_unix`, `active_highest_severity`), `AppError::RelayWarningNotDismissible`, three repair actions (`RemoveNip65Relay`, `TrimInboxRelays`, `TrimRelays`), and six warning kinds (`TooManyInboxRelays`, `TooManyRelays`, `InboxRelayUnreachable`, `AllInboxRelaysUnreachable`, `Nip65RelayUnreachable`, `Nip65RelaysNotAllowed`) (`#4637`).
- Added four optional metadata fields (`event_id`, `raw_tags`, `content`, `raw_event_truncated`) to
  `nostr_directory::AccountRelayListState` to retain bounded raw kind `10050` / `10002` event payloads
  for lossless repair; callers constructing `AccountRelayListState` literals can use
  `AccountRelayListState::empty_for_kind(kind)` with struct-update syntax (`#4637`).
- Added `AppError::StaleRelayRepairProposal` to `marmot_app::AppError` (`#4637`).
- Added SQLite account migration `0267_mobile_push_gossip_resilience` (persisted push join-window jitter draw, bounded announce retry metadata, and `group_push_repair_asks` / `group_push_repair_replies` tables); older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`) because downgrading across schema migrations is unsupported (`#4666`).
- Extended `storage_sqlite::AccountGroupPushGossipState` with `join_window_jitter_draw`, `announce_retry_count`, and `announce_retry_after_ms`, and updated `SqliteAppStorage::push_gossip_timing_pending` to take `now_ms: i64` (`#4666`).
- `transport_nostr::DirectoryFetchOutcome` gains `stalled_endpoints: Vec<TransportEndpoint>`. Callers constructing struct literals or destructuring `DirectoryFetchOutcome` exhaustively must initialize or ignore the new field (for example with `stalled_endpoints: Vec::new()` or `..Default::default()`) (#4884).
- `transport-nostr-adapter` / `transport-nostr`: `receive` on `NostrTransportAdapter` and on
  `MarmotRelayPlaneAccountAdapter` hands out inbox messages only. Group messages reach a consumer only through the
  ingress that `open_replay_ingress` on the same type opens; an account without one no longer gets them from the
  delivery queue (mdk#4936).
- `nostr-directory`: removed `DirectoryCache::open_legacy_plaintext`. `DirectoryCache::{entry, entries, put}`, `hydrate_directory_record` and `public_directory_user_record` are no longer part of the public API. Outside the crate, only the import of the directory cache from before 0.9.0 used them.
- Added account-database schema migration `0265_reinit_dismissed_chat_list_scope` (`account_groups.reinit_dismissed`), advancing the schema version to 265; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`).
- `cgka-traits`: removed the deprecated `StaleReason` variants (`AlreadySeen`, `NotForThisClient`, `UnknownGroup`, `OwnEcho`, `SelfEvicted`, `Quarantined`) and `GROUP_ENCRYPTED_MEDIA_COMPONENT*` aliases.
- `cgka-engine` / `marmot-session` / `marmot-app` / `cgka-conformance-simulator`: retired the `pq-ciphersuites-experimental` Cargo feature; post-quantum ciphersuites are now built unconditionally in `cgka-engine` (classical-only runtime policies remain configurable via `EngineBuilder::supported_ciphersuites`).
- `marmot-forensics`: removed the frozen `v1`–`v4` audit JSON schemas and the legacy `v4` `JsonlRecorder` writer (`open`, `open_with_account_ref`, `default_jsonl_path`, `AUDIT_LOG_SCHEMA_VERSION`, `AuditEvent`); use `JsonlRecorder::open_v5_with_account_ref` and `default_v5_jsonl_path`.
- `marmot-markdown`: folded the single-caller `marmot-markdown-ast` crate into `marmot_markdown::ast` and removed the `marmot-markdown-ast` workspace member.
- `transport-nostr-adapter` / `transport-nostr` / `nostr-directory` / `marmot-app`: removed the unused post-`#2660` `GroupMaintenance` / scoped-subscription transport APIs, the `acquire_history` / `NostrAcquisition*` wrapper (read-backs now call `FiniteRequests::fetch` directly), unused `nostr-directory` public APIs (`Directory::search_user_directory`, `UserDirectorySearch` re-exported from `marmot-app`, `Directory::resolve_member_key_packages`, `Directory::fetch_current_follow_list_for_account_id`), and unused internal helper methods.
- `transport-nostr-adapter`: removed `NostrSdkRelayClient::is_multi_account`. The relay plane always holds one client
  per account, so nothing needs to ask any more (mdk#4936).
- `transport-nostr-adapter`: removed the notification-loss watch, which nothing but tests read: `notification_loss` and
  `notification_loss_for_account` on `NostrRelayClient` and `NostrTransportAdapter`,
  `NostrSdkRelayClient::record_notification_gap`, and the types `NostrNotificationLoss`, `NostrNotificationLossError`
  and `NostrNotificationLossScope`. A gap still arrives as `NotificationUpdate::Lagged` on the client's notification
  stream, and `NostrSdkRelayClient::notification_loss_bounds` still gives its bounds (mdk#4936).
- `transport-nostr` and `marmot-app`: removed the four `account_delivery_recovery_*` counters from `RelayPlaneHealth`.
  Nothing has raised them since #4534, so they always read zero (mdk#4936).
- `transport-nostr`, `marmot-observability` and `marmot-app`: removed `EngineReorgMetrics`,
  `RelayTelemetryRollup::engine`, `RelayTelemetryRollup::observed_reorg_rate` and the four `relay_*` export metrics they
  fed. No host ever passed engine metrics in, so the export never contained them. `telemetry_rollup`,
  `rollup_from_snapshots` and the `RelayTelemetryExporter` methods lose their `engine` parameter: drop the `None`.
  `Engine::engine_metrics()` still reports the same numbers locally (mdk#4936).
- `cgka-conformance-simulator` no longer exports `proptest_support`. Tests that imported its strategies must define their own. The simulator keeps its generators in `tests/support/proptest_support.rs`.
- `marmot-session`: Replace `AccountDeviceRuntime::set_reinit_phase2_by_host`, `set_reinit_phase2_tree_by_reference`, and `reinit_phase2_tree_by_reference` with `set_ratchet_tree_uploader` / `with_ratchet_tree_uploader` and `has_deployment_ratchet_tree_upload_endpoints` (backed by `cgka_traits::RatchetTreeBlobUploader`).
- Removed the `pq-ciphersuites-experimental` Cargo feature; OpenMLS `draft-ietf-mls-pq-ciphersuites` support is now enabled unconditionally while runtime ciphersuite selection continues via `EngineBuilder::supported_ciphersuites`.
- `wn --json` no longer reports `command_failed` (#4936). `error.code` now names what went wrong, for example `user_blocked` or `external_signer_rejected`, and a refused device-group request has its reason as the code, such as `device_group_busy`. The messages and all other codes are unchanged. **A script that checks for `command_failed` has to check for the codes it means instead.**
- `RuntimePerformanceOperation` gains `ConversationPresentationIdentityHydration` and `ConversationPresentationRemaining` for conversation presentation phase latency diagnostics; exhaustive Rust matches on `RuntimePerformanceOperation` must add these two arms (`#1967`).
- `send_message_draft` and `submit_message_draft` now require each prepared attachment reference's `plaintext_sha256` to match the selected draft revision's stored bytes (in addition to filename, media type, and order), returning `InvalidMessageDraft` and leaving the draft intact on mismatch (#2430). Hosts that transcode a draft attachment before uploading must save the final upload bytes as a new draft revision before uploading.
- `CatchUpAccountsSummary` now includes `catch_up_id: u64`.
- Added `AppGroupEncryptionStatus` (`Unavailable`, `Classical`, `PostQuantum`; default `Unavailable`) and `AppGroupMlsState.encryption_status` (defaulting to `Unavailable` when omitted in JSON) to expose MDK's engine-derived encryption classification for active groups, returning `Unavailable` for terminal records (removed, disbanded, or reinitialized) or missing/unrecognized live MLS ciphersuites (`#4504`).
- `AccountSetupRequest` and `OnboardingOptions` have a new `selected_relays_only` field, and `MarmotAppRuntime::nip46_login` takes it as a new last argument (#4671). `false` keeps the previous behavior.
- `DeviceLinkOp` gains `ReportMismatch` and `ReportPromptMismatch`; exhaustive Rust matches must add them. No public function takes or returns this type.
- `transport_nostr_adapter::network_proxy::nostr_builder` still accepts a proxy snapshot, but now installs it when no process policy is set and fails closed on conflict with an installed policy. Use `set_network_policy` before constructing clients. `ProxyConfig` gains `tor_egress`, and `NetworkPolicy::Required` wraps a `ProxyConfig`. `WN_SOCKS5_TOR` values other than empty, `0` or `1` are now a configuration error instead of silently disabling Tor resolution. Combined SOCKS5 username and password length is capped at 234 UTF-8 bytes to stay within the HTTP SOCKS5 connector's handshake buffer on IPv4 and IPv6.
- Externally coordinated Rust hosts using `MarmotApp::with_relays_and_account_home` or `with_relays_and_account_home_and_config` must handle an error if MDK cannot prepare the installation root at construction. The root for shared storage is no longer resolved at first use.
- `marmot_send_message_draft` and `marmot_send_message_draft_with_client_token` now require each prepared attachment reference's `plaintext_sha256` to match the selected draft revision's stored bytes, failing with `InvalidMessageDraft` and leaving the draft intact on mismatch (#2430). Hosts that transcode a draft attachment before uploading must save the final upload bytes as a new draft revision before uploading.
- Added `MarmotGroupEncryptionStatus` (`Unavailable`, `Classical`, `PostQuantum`) and appended `encryption_status` to `MarmotAppGroupMlsState`, changing its C struct layout and that of the types that embed it (`#4504`). Regenerate `marmot.h` and use the matching library.
- Appended inline `capabilities` (`MarmotRelayCapabilitiesSummary`, with `MarmotRelayNip11Status`) to `MarmotRelayHealthRow` (freed deeply by `marmot_account_relay_health_free`) and appended `MARMOT_RELAY_WARNING_KIND_RELAY_EVENT_LIMIT_TOO_SMALL`, `MARMOT_RELAY_WARNING_KIND_INBOX_RELAY_RESTRICTS_SENDERS`, and `MARMOT_RELAY_WARNING_KIND_RELAY_REQUIRES_HIGH_POW` to `MarmotRelayWarningKind`; regenerate `marmot.h` and pair matching headers and libraries (`#4637`).
- Appended persisted reachability fields to `MarmotRelayHealthRow`, warning metrics, `dismissed`, `affected_relays_fingerprint`, and `dismissed_until_unix` to `MarmotAccountRelayWarning`, inline `has_active_highest_severity` / `active_highest_severity` to `MarmotAccountRelayHealth`, `MARMOT_STATUS_RELAY_WARNING_NOT_DISMISSIBLE` (141) to `MarmotStatus`, three variants to `MarmotRelayRepairAction`, and six variants to `MarmotRelayWarningKind`, changing those C struct layouts (`#4637`). Regenerate `marmot.h` and use the matching library.
- `marmot_create_identity`, `marmot_create_identity_with_profile`, `marmot_create_identity_with_initial_profile`, `marmot_login`, `marmot_login_recovering_incomplete_setup` and `marmot_nip46_login` take a new `uint8_t selected_relays_only` before `out` (#4671). Pass `0` to keep the previous behavior, or `1` to keep the account off public indexers. Regenerate `marmot.h` and pair matching headers and libraries.
- A refused device-group call, such as renaming or linking a device, now returns the new `MARMOT_STATUS_REFUSED` (145) instead of `MARMOT_STATUS_RUNTIME` (31), and `marmot_last_error_message()` is then exactly the reason, for example `device_group_busy` (#4936). Before, it read `marmot runtime error: device group refused: device_group_busy`. The reasons themselves have not changed. **Code that checks for `MARMOT_STATUS_RUNTIME` or cuts off that prefix still compiles but no longer finds them**, so check the new status and compare the whole message in the same release that takes this library.
- The C ABI adds `MarmotNetworkMode`, `MarmotNetworkPolicySave`, `MarmotNetworkCheckOutcome`, `MarmotNetworkPolicy`, `MarmotNetworkStatus`, `MARMOT_STATUS_NETWORK_POLICY_UNAVAILABLE` (146), and `MARMOT_STATUS_INVALID_NETWORK_POLICY` (147). Regenerate `marmot.h` and use the matching library.
- `Marmot::send_message_draft` and `Marmot::send_message_draft_with_client_token` now require each prepared attachment reference's `plaintext_sha256` to match the selected draft revision's stored bytes, failing with `InvalidMessageDraft` and leaving the draft intact on mismatch (#2430). Hosts that transcode a draft attachment before uploading must save the final upload bytes as a new draft revision before uploading.
- Added `GroupEncryptionStatusFfi` (`Unavailable`, `Classical`, `PostQuantum`) and `AppGroupMlsStateFfi.encryption_status` to expose MDK's derived encryption status for active groups (returning `PostQuantum` for newly created post-quantum chats and active post-quantum successors, `Classical` for active classical chats, and `Unavailable` for terminal records or missing live MLS state) (`#4504`). Regenerate Swift/Kotlin bindings and pair them with the matching native library.
- Appended `capabilities: RelayCapabilitiesSummaryFfi` (with `RelayNip11StatusFfi`) to `RelayHealthRowFfi` and appended `RelayEventLimitTooSmall`, `InboxRelayRestrictsSenders`, and `RelayRequiresHighPow` to `RelayWarningKindFfi` (`#4637`).
- Appended persisted reachability fields (`last_healthy_unix`, `unhealthy_since_unix`, `consecutive_failures`) to `RelayHealthRowFfi`, warning metrics and dismissal state (`observed_value`, `recommended_value`, `dismissed`, `affected_relays_fingerprint`, `dismissed_until_unix`) to `AccountRelayWarningFfi`, `active_highest_severity` to `AccountRelayHealthFfi`, `RelayWarningNotDismissible` to `MarmotKitError`, three variants (`RemoveNip65Relay`, `TrimInboxRelays`, `TrimRelays`) to `RelayRepairActionFfi`, and six variants (`TooManyInboxRelays`, `TooManyRelays`, `InboxRelayUnreachable`, `AllInboxRelaysUnreachable`, `Nip65RelayUnreachable`, `Nip65RelaysNotAllowed`) to `RelayWarningKindFfi` (`#4637`). Regenerate Swift/Kotlin bindings and pair them with the matching native library.
- A refused device-group call, such as renaming or linking a device, now fails with the new `MarmotKitError.Refused { code }` instead of `Runtime` (#4936). `code` is the reason alone, for example `device_group_busy`; before, it had to be cut out of `Runtime.details`, `device group refused: device_group_busy`. The reasons themselves have not changed. **Code that looks for them in `Runtime.details` still compiles but no longer finds them**, so move it to `code` in the same app release that takes this library: `case .Refused(let code)` in Swift, `is MarmotKitException.Refused` in Kotlin.
- Added `MarmotKitError::InvalidNetworkPolicy` and `MarmotKitError::NetworkPolicyUnavailable`; exhaustive Swift `switch` and Kotlin `when` over `MarmotKitError` must handle them. To keep the enum's UniFFI metadata under its size limit, `GroupUnrecoverableRepairRequired` now carries its explanation as a plain source comment, so generated Swift and Kotlin no longer show its doc comment; its behavior is unchanged.
- Account SQLite schema migration `0266_chat_list_write_epoch` adds the 1-row durable `app_chat_list_write_epoch` table, advancing the account database schema version from `265` to `266` (older binaries refuse schema `266` with `UnsupportedSchemaVersion`) (`#4517`).
- `SqliteAccountStorage::stitch_all_pending_reinit_continuity` and `SqliteAccountStorage::ensure_hidden_reinit_predecessor_for_import` now require `(local_account_id_hex, mention_classifier)` so newly admitted unread messages on stitched heads are classified immediately inside the stitch transaction (`#4517`).
- Removed the unused ungated `SqliteAppStorage::queue_push_registration_share_for_group` method; callers should use `queue_current_push_registration_share_for_group` (gated on `native_push_enabled`) or `queue_pre_departure_push_registration_removal`.
- Added no-op account schema migration `0269_openmls_key_packages_v3` so older binaries capped at schema 268 refuse databases containing binary v3 (`[0x00, 0x03]`) OpenMLS `KeyPackage` rows with `StorageError::UnsupportedSchemaVersion` instead of retiring them as invalid JSON; existing legacy JSON and v2 MessagePack `KeyPackage` rows remain readable indefinitely.
- Added shared-root schema migration `0009_network_policy`. Opening a root applies it even when no proxy is configured. Older binaries refuse the migrated schema; schema downgrade is not supported.
- Shared storage schema migration `0008_relay_nip11_cache` advances `shared_schema_migrations` from version 7 to version 8 to create `relay_nip11_cache` for installation-wide public NIP-11 relay metadata and runtime-learned relay limits; older readers reject upgraded `shared.sqlite3` files with `StorageError::UnsupportedSchemaVersion` (`Part of #4637`).
- `cgka_traits::storage::StoredKeyPackageBundle<B>` is now generic over the decoded OpenMLS KeyPackage entity (`bundle: Option<B>` + `lookup_key_package_ref: Option<Vec<u8>>`) instead of exposing raw serialized JSON bytes (`value: Zeroizing<Vec<u8>>`), and `KeyPackageBundleStorage` now takes a generic `stored_key_package_bundles<B>` plus `has_stored_key_package_bundles`.
- Removed the deprecated `StaleReason` variants (`AlreadySeen`, `NotForThisClient`, `UnknownGroup`, `OwnEcho`, `SelfEvicted`, `Quarantined`) and deprecated `GROUP_ENCRYPTED_MEDIA_COMPONENT_ID` / `GROUP_ENCRYPTED_MEDIA_COMPONENT` aliases.

### Added

- Escalate persistent per-relay history recovery failures separately from group stall notices (mdk#2257):
  - `marmot_app::recovery_runner` emits transition-only, privacy-safe `tracing::warn!` logs (closed fields only, no
    relay URLs, group IDs, or account IDs) when a required relay enters or steps up persistent recovery cooldown, when
    a `(route, relay)` unit transitions into `Broken(NoProgress | Refused)`, or when a broken unit exhausts timed
    probes.
  - Per-relay history recovery failure, cooldown-escalation, and unit-break counters are recorded under opaque
    `RelayIndex` in `RelayTelemetrySnapshot.recovery` (and rendered in `wn relay-stats`), aggregated into
    `RelayTelemetryRollup`, and exported under the sole `relay` label behind opt-in `RelayExportConsent` as
    `relay_recovery_failures`, `relay_recovery_cooldown_escalations`, and `relay_recovery_unit_breaks`.
- Added `marmot_session::AccountDeviceRuntime::key_package_maintenance_catch_up_plan` (returning `marmot_session::KeyPackageCatchUpPlan`) to evaluate KeyPackage catch-up readiness, its earliest actionable future deadline, and whether any secondary suite read was incomplete from a single wall-clock sample and lifecycle snapshot (`#3265`).
- Bare `ws://` and `wss://` URLs in messages are now recognized as autolinks by `marmot-markdown` and classified as `LinkDestinationKind::Web`, so clients can highlight and copy complete relay addresses (`#4137`).
- Durable per-chat notification mode (`ChatNotificationMode`) stored on this device and set through UniFFI or the C ABI. An unmuted chat can notify on all messages or only direct mentions, both live and during background wake collection. The mode follows the chat across a ReInit and is removed with the chat. `wn chats mute` and `unmute` include the mode in their JSON output.
- Projected cached NIP-11 relay capabilities, deployment `relay_event_limits` overrides, and runtime-learned `TooLarge` / `pow:` bounds onto `AccountRelayHealth` rows without network I/O, keeping capability transitions in `AccountRelayHealth::announced()` so `RelayHealthChanged` fires cleanly without flapping (`#4637`).
- Added NIP-11 warnings (`RelayEventLimitTooSmall` at `< 128 KiB` `Warning` / `< 512 KiB` `Notice`, `InboxRelayRestrictsSenders` for allowed inbox relays advertising `auth_required` / `payment_required` / `restricted_writes`, and `RelayRequiresHighPow` at `> 22` bits `Warning` / `16..=22` bits `Notice`) with independent per-severity dismissal tracking and auto-resurface on severity escalation (`#4637`).
- Wired bounded, non-blocking background NIP-11 warming (`RelayCapsCache::warm_relays_with_policy`) on account worker startup, relay-list changes, `check_account_relays`, and periodic check cycles, emitting `RelayHealthChanged` when newly warmed capabilities change `announced()` (`#4637`).
- Fed NIP-11 diagnoses (`EventLimitTooSmall`, `RestrictsSenders`, `RequiresHighPow`), `< 512 KiB` and moderate-PoW excess-count trim tie-breaking, and replacement-default capability eligibility checks into `propose_relay_repair` and `apply_relay_repair` revalidation (`#4637`).
- Exposed `RelayCapabilitiesSummary`, `RelayNip11Status`, and the three appended `RelayWarningKind` variants across `marmot-uniffi`, `marmot-c`, and `wn relays health` (`#4637`).
- Persisted per-account relay health observations (`relay_health_observations`, keyed by `(relay_url, probe_kind)`, pruned when relays leave known lists) and warning dismissals (`relay_warning_dismissals`) in `app-cache.sqlite3` (migration 7) to support >= 12-hour unreachability hysteresis and 14-day snooze across restarts (`#4637`).
- Extended relay checks with bounded unauthenticated kind-10002 NIP-65 reachability probes, independent online corroboration for complete outages, and bounded periodic 6-hour reachability checks (unauthenticated for external signers so NIP-46/Amber signers are never prompted in the background) (`#4637`).
- Added `MarmotAppRuntime::dismiss_relay_warning` (keyed by warning kind and `affected_relays_fingerprint`, rejecting `Critical` warnings) and `MarmotAppRuntime::clear_dismissed_relay_warnings`, with automatic clearing on severity escalation, affected relay-set changes, or snooze expiry (emitting `RelayHealthChanged` automatically when an active snooze expires) (`#4637`).
- Extended `wn relays health` JSON and plain output with `active_highest_severity`, persisted observation fields, warning metrics, fingerprints, and snoozed-warning annotations (`#4637`).
- Added consent-gated 1-tap relay-list repair runtime methods `MarmotAppRuntime::propose_relay_repair` and
  `MarmotAppRuntime::apply_relay_repair`, along with `RelayRepairScope`, `RelayRepairMode`,
  `RelayRepairTagDisposition`, `RelayRepairReason`, `RelayRepairTagChange`, `RelayRepairEntry`,
  `RelayRepairProposal`, and `RelayRepairApplyOutcome` (`#4637`).
- Retained bounded raw signed event metadata on cached kind `10050` / `10002` `AccountRelayListState`
  records (and enabled same-timestamp metadata enrichment on refresh for pre-upgrade cache rows) so
  repair proposals preserve unknown tags and original event content losslessly without network I/O (`#4637`).
- Exposed consent-gated relay repair across `marmot-uniffi` (`propose_relay_repair`, `apply_relay_repair`),
  `marmot-c` (`marmot_propose_relay_repair`, `marmot_apply_relay_repair`, `marmot_relay_repair_proposal_free`,
  `marmot_relay_repair_apply_outcome_free`, `MARMOT_STATUS_STALE_RELAY_REPAIR_PROPOSAL`, and symbolic C enums),
  and `wn relays repair` (`--scope all|inbox|nip65`, `--apply --proposal-id <id>`, `--json`) (`#4637`).
- Usage diagnostics now report `mdk_maintenance_health` for local audit expiry.
  The event shows whether cleanup is progressing or stalled, with bucketed ages
  and counts and no segment identifiers. Users who opted in must accept the
  expanded scope before usage diagnostics resume.
- Hosts can route every relay and HTTP connection through an Off/Required SOCKS5 policy (Tor or another proxy, with optional credentials), saved per installation and installed before any client connects. Required never falls back to direct. See the `marmot-app`, `marmot-uniffi`, `marmot-c` and `storage-sqlite` changelogs for the API and schema changes.
- NIP-46 session JSON reports login progress, signer activity, KeyPackage publication, and completed NIP-44 decryptions in Rust, UniFFI, and C.
- Replace an existing NIP-46 signer without removing the pairing first. Local account and communication-key conflicts are distinct from a full request queue.
   Older MDK versions cannot resume a pairing stored in the alternate key slot after replacement.
- `wn relay-stats` now displays per-relay history recovery failure counters (`failures`, `cooldown_escalations`,
  `unit_breaks`) under opaque device-local `relay#<index>` rows, and `wn relay-stats --json` includes them in
  `recovery` (omitted when empty) (mdk#2257).
- Extended `wn relays health` (`--json` and plain output) with per-row NIP-11 `capabilities` (concise human capability pills for size limit, PoW, restrictions, negentropy, and `terminal_safe_text`-sanitized `name`/`software`/`version`) and the three NIP-11 warning kinds (`relay_event_limit_too_small`, `inbox_relay_restricts_senders`, `relay_requires_high_pow`) (`#4637`).
- Added `wn relays repair` (alias `wn relay repair`) with `--scope all|inbox|nip65` (default `all`), preview-only
  default diff output displaying `proposal_id`, `--apply --proposal-id <id>` for consent-bound revalidation,
  signing, and publication, `--json` structured output, and `stale_relay_repair_proposal` error mapping (`#4637`).
- NIP-46 JSON errors distinguish `nip46_account_bound` and `nip46_client_key_in_use` from a full request queue (`nip46_busy`).
- `wn relays health` (alias `wn relay health`) inspects an account's relay health (`inbox_list`,
  `falls_back_to_defaults`, `highest_severity`, per-relay `rows`, and prioritized `warnings`) from held lists, dial
  policy, and live `wnd` state without dialing. Pass `--check` to actively probe allowed inbox relays (returning
  `relay_check_running` when a daemon check is already in flight) and `--json` for structured output.
- `wn messages send --client-token <token>` sends a message at most once: repeating the command with the same token and
  text, also after a crash or a restart, sends nothing new and answers for the same message. `wn messages send-status
  <group-hex> <token>` reports what became of such a send.
- `wn messages send --text-stdin` reads the message text from stdin, so a program can send text without putting it in
  the command's arguments, where other users of the machine can read it.
- `MarmotAppRuntime::subscribe_notification_events` opts in to `NotificationSubscriptionEvent` (`Notification` and `DrainedThrough { catch_up_id }`) via `recv_event`. Hosts can release push wake locks as soon as their catch-up batch resolves. `subscribe_notifications` keeps delivering notification candidates alone (`#3863`).
- `selected_relays_only` keeps an account's setup, later relay-list and profile edits, and relay repair off the deployment's public indexers. It is saved with the account, and only `MarmotApp::set_account_selected_relays_only` lifts it. Publishing or rotating a restricted account's KeyPackage while its relay lists are not known locally fails with `MissingRelayLists` instead of asking, or publishing, the app's relays. `MarmotApp::account_setup_destinations` previews the relays setup may contact (#4671).
- `submit_tagged_poll` durably admits a poll with a client token and returns its message id before relay publication. The token recovers the same poll after a lost response or restart (`#4831`).
- `report_device_link_mismatch` on the new device and `report_device_link_prompt_mismatch` on the one already signed in, for a user who says that the emoji differ while linking. Both devices then show `CodesDiffer`; after `cancel_device_link` or `decline_device_link` the other device shows only `CancelledElsewhere`.
- `AppError::privacy_safe_kind` is public: a stable name for each error, without ids or text. `wn` reports it for an error it has no code of its own for (#4936).
- Hosts can install an Off/Required network policy before opening a runtime. MDK persists the policy in the installation's shared store with a durable commit, seals proxy credentials there under one per-root key kept in the platform keyring, and every process loads it before constructing clients. An unreadable policy, a missing key or credentials that fail to open fail closed with `AppError::NetworkPolicyUnavailable`; an invalid policy is `AppError::InvalidNetworkPolicy`. With no saved policy, client construction still reads `WN_SOCKS5_*` and fails with `InvalidInput` on invalid values; that failure installs nothing, so a host can save a valid policy and open again without restarting.
- Explicit Tor egress enables Tor RESOLVE for HTTP destinations; MDK validates and pins the returned address. Generic SOCKS5 retains local resolve/vet/pin behavior.
- A bounded, candidate-only Tor connectivity check with typed outcomes.
- Use `nip46_replace` to switch an existing pairing. `Nip46Error::AccountBound` and `ClientKeyInUse` distinguish local conflicts from queue saturation (`Busy`).
- `MarmotAppRuntime::update_user_profile` changes some fields of the account's profile: the caller edits the newest version this device knows. `wn profile update` uses it (#4936).
- `marmot_catch_up_accounts_with_id` runs catch-up and writes the ID used by drain markers (`#3863`).
- `marmot_subscribe_notification_events` opts in to catch-up drain markers alongside notification candidates. Read with `marmot_notifications_subscription_next_event` and free the result with `marmot_notification_subscription_event_free`. `marmot_subscribe_notifications` keeps delivering notification candidates alone (`#3863`).
- Exported `marmot_dismiss_relay_warning` (taking `kind` and `affected_relays_fingerprint`, returning `MARMOT_STATUS_RELAY_WARNING_NOT_DISMISSIBLE` for `Critical` warnings) and `marmot_clear_dismissed_relay_warnings` returning owned `MarmotAccountRelayHealth` results freed with `marmot_account_relay_health_free` (`#4637`).
- Added `marmot_propose_relay_repair`, `marmot_apply_relay_repair`, `marmot_relay_repair_proposal_free`,
  `marmot_relay_repair_apply_outcome_free`, `MarmotRelayRepairScope`, `MarmotRelayRepairMode`,
  `MarmotRelayRepairTagDisposition`, `MarmotRelayRepairReason`, `MarmotRelayRepairTagChange`,
  `MarmotRelayRepairEntry`, `MarmotRelayRepairProposal`, `MarmotRelayRepairApplyOutcome`, and
  `MARMOT_STATUS_STALE_RELAY_REPAIR_PROPOSAL` (`142`) (`#4637`).
- Added `MARMOT_ONBOARDING_SELECTED_RELAYS_ONLY` (`4`), `marmot_account_selected_relays_only`, `marmot_set_account_selected_relays_only`, `marmot_account_setup_destinations` with `MarmotAccountSetupDestination` and `MarmotAccountSetupDestinationList`, and `marmot_account_setup_destination_list_free` (#4671).
- `marmot_submit_tagged_poll` durably admits a poll with a client token and returns `MarmotLocalSendAcceptance` before relay publication (`#4831`).
- `marmot_report_device_link_mismatch` on the new device and `marmot_report_device_link_prompt_mismatch` on the one already signed in, for a user who says that the emoji differ while linking. Both devices then show `CodesDiffer`; after `marmot_cancel_device_link` or `marmot_decline_device_link` the other device shows only `CancelledElsewhere`.
- Installation-wide network policy controls: `marmot_set_network_policy`, `marmot_client_set_network_policy`, `marmot_load_network_policy`, `marmot_client_load_network_policy`, `marmot_network_status`, and `marmot_check_network_policy`, with owned status records and deep frees. Saved credentials are never returned. `marmot_load_network_policy(root_path, out_policy)` reports the saved policy, including whether it has credentials, reading them from the keychain service that saved them; `marmot_network_status` reports only a policy already installed in this process, and NULL when none is, and never installs one. `marmot_set_network_policy` writes a `MarmotNetworkPolicySave`: `INSTALLED`, or `SAVED_FOR_RESTART` when this process already has a different policy installed, or no usable one because an invalid `WN_SOCKS5_*` environment was latched. `marmot_check_network_policy` reports an invalid candidate as the `INVALID_CANDIDATE` outcome, as UniFFI does. An invalid policy passed to `marmot_set_network_policy` returns `MARMOT_STATUS_INVALID_NETWORK_POLICY`; a storage or keyring failure while reading or saving returns `MARMOT_STATUS_NETWORK_POLICY_UNAVAILABLE`. `marmot_client_new` returns the same two statuses for a saved policy it cannot read or install (except after an invalid `WN_SOCKS5_*` environment was already latched in the process, which keeps failing as an invalid configuration, as on master), and still fails on invalid `WN_SOCKS5_*` values when no policy is saved.
- Added `marmot_nip46_replace`, `MARMOT_STATUS_NIP46_ACCOUNT_BOUND` (143), `MARMOT_STATUS_NIP46_CLIENT_KEY_IN_USE` (144), and corresponding `MarmotNip46Error` values. Use matching headers and libraries.
- `Marmot::catch_up_accounts_with_id` runs catch-up and returns the ID used by drain markers (`#3863`).
- `Marmot::subscribe_notification_events` opts in to catch-up drain markers alongside notification candidates via `NotificationsSubscription::next_event`. `Marmot::subscribe_notifications` keeps delivering notification candidates alone (`#3863`).
- Exposed cached NIP-11 relay capability summaries (`effective_max_event_bytes`, `max_content_length`, `min_pow_difficulty`, `auth_required`, `payment_required`, `restricted_writes`, `supports_negentropy`, sanitized `name`/`software`/`version`) and NIP-11 warnings through `account_relay_health`, backed by bounded background NIP-11 warming and integrated into `propose_relay_repair` / `apply_relay_repair` (`#4637`).
- Exported `Marmot::dismiss_relay_warning` (taking `kind` and `affected_relays_fingerprint`, rejecting `Critical` warnings with `RelayWarningNotDismissible`) and `Marmot::clear_dismissed_relay_warnings` for MDK-owned 14-day warning snooze with auto-clear on escalation, relay-set change, or expiry (`#4637`).
- Added `Marmot::propose_relay_repair` and `Marmot::apply_relay_repair` (`survives_cancellation`) along with
  `RelayRepairScopeFfi`, `RelayRepairModeFfi`, `RelayRepairTagDispositionFfi`, `RelayRepairReasonFfi`,
  `RelayRepairTagChangeFfi`, `RelayRepairEntryFfi`, `RelayRepairProposalFfi`, `RelayRepairApplyOutcomeFfi`,
  and `MarmotKitError::StaleRelayRepairProposal` for consent-gated 1-tap kind `10050` / `10002` relay repair
  (`#4637`).
- Let a host keep an account off the deployment's public indexers from before its first setup request (#4671). `create_identity`, `create_identity_with_profile`, `create_identity_with_initial_profile`, `login`, `login_recovering_incomplete_setup`, `login_external_signer` and `nip46_login` take a trailing `selected_relays_only` (default `false`), and `OnboardingOptionsFfi` has the same field. The choice is saved with the account and covers retries, resumed setup, later relay-list and profile edits, and relay repair. `account_selected_relays_only` and `set_account_selected_relays_only` read and change it. A restricted sign-in never publishes relay lists it could not find without approval.
- Added `account_setup_destinations`, which lists every relay setup may contact and why, without network I/O (#4671).
- `submit_tagged_poll` durably admits a poll with a client token and returns `LocalSendAcceptanceFfi` before relay publication, so a host can close its poll editor at once. `local_send_status` or an identical call recovers the poll id after a lost response or restart (`#4831`).
- `report_device_link_mismatch` on the new device and `report_device_link_prompt_mismatch` on the one already signed in, for a user who says that the emoji differ while linking. Both devices then show `CodesDiffer`; after `cancel_device_link` or `decline_device_link` the other device shows only `CancelledElsewhere`.
- Installation-wide Off/Required SOCKS5 network policy: free `set_network_policy`, `load_network_policy`, `network_status` and `check_network_policy`, with `NetworkPolicyFfi`, `NetworkStatusFfi`, `NetworkModeFfi`, `NetworkPolicySaveFfi` and `NetworkCheckOutcomeFfi`. The free save and load refuse while a client is open on the root; with a client open, use `Marmot::set_network_policy` and `Marmot::load_network_policy`, which `shutdown_and_close` waits for. Credentials are sealed in the root's shared store under one per-root key kept in the platform keychain, and are never returned.
- Use `Marmot::nip46_replace` to switch pairings. Handle the new `Nip46ErrorFfi` cases `AccountBound` and `ClientKeyInUse` separately from `Busy`.
- Added `SqliteAppStorage::foreign_app_write_epoch` (backed by once-per-transaction `TEMP` triggers updating durable `app_chat_list_write_epoch` and per-connection `temp._mdk_own_chat_list_write_epoch`, plus the `PRAGMA data_version` fallback for unattributed writers) so protocol-only engine commits leave warmed chat-list projections intact while foreign app-table writes from sibling `SqliteAccountStorage` connections or independent MDK processes always invalidate them (`#4517`).
- Added `SqliteAppStorage::save_account_projection_delta_and_refresh_dirty_chat_list_rows` and `SqliteAppStorage::sync_chat_list_row` for dirty-only projection checkpoints and ready-unread reuse (`#4517`).
- `SqliteAppStorage::arm_due_recovery_probes_for_routes` so scoped recovery surveys (`HeldFramesOnly` / paused maintenance) can arm due broken-unit probes for held routes without writing probe state for quiet groups.
- Added `SqliteAppStorage::queue_pre_departure_push_registration_removal` to atomically queue a group's pre-departure push registration removal alongside its compensating share in a single SQLite transaction when native push is enabled.
- Added `SqliteSharedStorage::{get_relay_nip11, get_relay_nip11_many, upsert_relay_nip11, note_learned_relay_limits, prune_expired_relay_nip11}` and supporting public types (`CachedRelayNip11`, `CachedRelayNip11Document`, `RelayNip11Status`, `LearnedRelayLimits`, `LearnedRelayMaxEventBytes`, `LearnedRelayMinPowDifficulty`) with bounded display metadata, 512-entry capacity eviction, and privacy-safe `Debug` redaction (`Part of #4637`).
- Added `HydrationMessages` and `MessageStorage::load_group_hydration_messages` (with a single-scan `list_messages` trait default) so indexed storage backends can hydrate a group with one bounded snapshot read instead of an unfiltered `EpochId(0)` scan (`#4517`).

### Changed

- Muted chats now suppress direct mention notifications as well. Mutes sync across linked devices. Clearing a mute or letting it expire restores each device's own mode. Pending group invites still notify.
- Persist parsed NIP-11 relay capability documents for root-path public relay URLs (including `payment_required`, `restricted_writes`, `max_event_tags`, `created_at_lower_limit`, bounded `supported_nips`, sanitized `name`/`software`/`version`, and negative `Unavailable`/`Malformed` outcomes) and runtime-learned `TooLarge` / `pow:` bounds in `shared.sqlite3` (`relay_nip11_cache`), lazily hydrated on warming, capability inspection, and `> 64 KiB` lookups; apply learned `TooLarge` upper bounds to tighten `> 64 KiB` publish and preflight admission without weakening unknown-limit safeguards, and add bounded proactive NIP-11 warming (`#4637`).
- `nostr-directory`: `DirectoryCache` (`app-cache.sqlite3`) now opens in bounded WAL mode (`PRAGMA journal_mode = WAL`, `PRAGMA synchronous = NORMAL`, `PRAGMA wal_autocheckpoint = 250`, `PRAGMA journal_size_limit = 1048576`), matching `SqliteSharedStorage` (`shared.sqlite3`) to avoid per-write rollback-journal fsyncs on directory, preview, availability, and relay-health cache updates.
- Lower `RATCHET_TREE_INLINE_THRESHOLD_BYTES` from 1 MiB to 64 KiB so `0xF2E1`-capable Welcomes above 64 KiB — including both post-quantum (`0x0020`) groups / `ReInit` Phase 2 successors and ordinary `0x0001` groups of modest size (typically four or more members with `0x8011` account-identity proofs) — deliver their ratchet tree via Blossom when upload endpoints are configured, falling back to inline on upload failure only when every eligible target relay explicitly advertises room.
- Unify out-of-band ratchet-tree delivery across all five Welcome producers (founding create, direct/plan invites, engine-drained queued `Invite` and `AddOwnAccountDevices` commits, `ReInit` Phase 2, and direct `AddOwnAccountDevices`) inside `marmot-session` via an injected `RatchetTreeBlobUploader` trait, replacing duplicated app-layer threshold/upload paths.
- Session-level callers requesting `OutboundRatchetTreeMode::ExternalReference` for `Invite` or empty-forwarded `AddOwnAccountDevices` while a group is unsettled now receive `SendResult::Queued` instead of an immediate `InvalidTransition` error (without an injected uploader, the queued intent drains inline and falls through normal relay size refusal checks).
- `wn media upload` without `--server` now preserves group endpoint order for primary uploads and performs a bounded best-effort mirror of the ciphertext to a receiver-fetchable deployment media server (preferring one also in group endpoints, skipped when the primary is already in the deployment's receiver-fetchable `.bin` endpoint set), updating the `--server` help text and endpoint documentation to match (`#4626`).
- `wn settings` and `wn reset` run before the app is built, so an unreadable saved network policy no longer blocks them. `wn reset --confirm` removes the network policy key before wiping local data, keeps the home directory and its runtime lock file, and refuses while `wnd` or another client is using the home. If the shared store is unreadable, the command still wipes the data and warns that a keyring entry may remain.
- `wnd` refuses to start if it cannot install the saved network policy. It does not publish a socket or PID file in that case.
- `wn daemon status` reports the resolved installation directory even when `wnd` was started with a relative `--home`.
- `wn messages send` refuses text that holds a separate `--client-token` or `--client-token=<token>` argument, as it
  does for `--reply-to`: a flag placed after the text would otherwise be sent as text.
- Default encrypted-media uploads (`blossom_server: None`, across byte, file-backed, draft-attachment, and epoch re-uploads) now preserve usable `blossom-v1` group endpoints in group policy order as primary targets (falling back to usable deployment `new_group_media_endpoints` only if every usable group endpoint fails) and perform a bounded, best-effort mirror of the same ciphertext and ephemeral upload key to a receiver-fetchable deployment server (preferring one also in group endpoints, skipping mirroring when the primary is already in the deployment's receiver-fetchable `.bin` endpoint set, skipping failed mirror servers for remaining attachments in a batch, and staying within a 30-second per-batch mirror budget). Under `AutoFetchHostPolicy::TrustedServersOnly`, automatic fetch requires a server trusted by the receiver's deployment to hold the ciphertext alongside the receiver's category, network, sender, and size rules (`#4626`).
- Deployment media endpoint bases are now validated against V2 encrypted-media URL rules (rejecting queries, fragments, credentials, and overlong URLs) for both uploads (extensionless `/<sha256>` within 2,048 bytes, preserving the 2,176-byte limit for ratchet-tree uploads) and receiver `TrustedServersOnly` `.bin` fetches (passing normalized endpoint lists to receivers), and outbound descriptor URL validation now runs inside both the byte and file upload failover loops so an invalid same-host descriptor fails over to the next candidate server (`#4626`).
- Existing persisted explicit or 900 MiB hard-ceiling size-blocked attachment rows now project as `AttachmentTransferState::Failed` with `policy_block_reason: None` instead of `PolicyBlocked(SizeLimit)` (with no dedicated size failure reason on `Failed`), and exhausted automatic-history size-capped or untrusted-host rows now project as `AttachmentTransferState::RetryExhausted` (`policy_block_reason: None`) instead of `PolicyBlocked(SizeLimit)` or `PolicyBlocked(UntrustedHost)` (`#4661`).
- `PushRegistrationShareOutcome::pending_groups` no longer counts a group whose invitation is unanswered (`#4672`).
- Relay and HTTP clients follow the installed policy without falling back to direct under Required. A process uses one policy: a different valid save returns `SavedForRestart` and takes effect at the next launch. The free save, load and `install_network_policy` refuse while a client or a reset holds the root; the corresponding `MarmotApp` methods are coordinated with `close_storage`. Credentials use a single wrapping key, created only by the first authenticated save on a root that records none and recorded in the same commit as the credentials. A recorded key the process cannot read fails both loads and authenticated saves closed, and is never replaced; `reset_local_root` is the way forward. A key write the platform keyring reports as failed leaves the previous policy in place and can be retried without a reset, including Android `SharedPreferences` commits that fail to reach disk: `marmot-account` depends directly on a pinned Git backport of `android-native-keyring-store` that reports them, so apps pulling MDK through Git resolve it too. `PreparedMarmotRoot::install_network_policy` takes a shared root lease and refuses while a client or reset holds the root exclusively. IPv6 proxy endpoints with a nonzero scope id or flow label are invalid.
- `reset_local_root` deletes the network policy key and wipes local data under one exclusive lease, keeping the directory and stable lock file. It durably marks the root before deleting the key or any file and clears the mark only after the wipe is synced; an interrupted reset blocks opening the root until it is run again. An unreadable shared store (`StoreUnreadable`), a keyring that refuses to delete the key (`RemovalFailed`), a stored key reference MDK did not generate, which is never passed to the keyring (`InvalidKeyReference`), or a resumed reset that can no longer name the key (`RemovalUncertain`) is reported after the wipe finishes, so callers can warn that a key might remain. The reset marker is only created new, and a Windows root that is a symlink or junction is refused rather than followed.
- Opening the shared store no longer tightens an existing installation root to 0700; it creates a missing root owner-only and keeps the database files owner-only.
- `MarmotApp` constructors that take an `AccountHome` fix a relative root to an absolute path when the app opens, as the UniFFI constructor already did, so a later working-directory change cannot move account reads to another installation. `AccountHome::with_absolute_root` does this for hosts that build their own.
- Existing persisted explicit or 900 MiB hard-ceiling size-blocked attachment rows now project as `MARMOT_ATTACHMENT_TRANSFER_STATE_FAILED` with `has_policy_block_reason = false` instead of `MARMOT_ATTACHMENT_TRANSFER_STATE_POLICY_BLOCKED` (`MARMOT_POLICY_BLOCK_REASON_SIZE_LIMIT`), and exhausted automatic-history size-capped or untrusted-host rows now project as `MARMOT_ATTACHMENT_TRANSFER_STATE_RETRY_EXHAUSTED` (`has_policy_block_reason = false`) instead of `MARMOT_ATTACHMENT_TRANSFER_STATE_POLICY_BLOCKED` (`MARMOT_POLICY_BLOCK_REASON_SIZE_LIMIT` or `MARMOT_POLICY_BLOCK_REASON_UNTRUSTED_HOST`) (`#4661`).
- `open_conversation_window` now returns `ConversationWindowClosed` when the window or runtime closes while the first snapshot is still being converted, for example on account removal. It previously returned a subscription whose window had already closed (`#4625`).
- Existing persisted explicit or 900 MiB hard-ceiling size-blocked attachment rows now project as `AttachmentTransferStateFfi::Failed` with `policy_block_reason: None` instead of `PolicyBlocked(SizeLimit)` (with no dedicated size failure reason on `Failed`), and exhausted automatic-history size-capped or untrusted-host rows now project as `AttachmentTransferStateFfi::RetryExhausted` (`policy_block_reason: None`) instead of `PolicyBlocked(SizeLimit)` or `PolicyBlocked(UntrustedHost)` (`#4661`).
- Fresh account databases now apply the checked-in `baseline.sql` schema through migration `0264` instead of `0227`, skipping 37 post-baseline migrations on first open while leaving existing databases and final schema state unchanged (`#2758`).
- Existing persisted explicit or 900 MiB hard-ceiling size-blocked attachment rows (`explicit_request = 1` or `size_blocked_max >= MAX_RETAINED_FILE_ATTACHMENT_BYTES`) now project as `AttachmentTransferState::Failed` with `policy_block_reason: None` instead of `PolicyBlocked(SizeLimit)` (with no dedicated size failure reason on `Failed`), and exhausted automatic-history size-capped or untrusted-host rows now project as `AttachmentTransferState::RetryExhausted` (`policy_block_reason: None`) instead of `PolicyBlocked(SizeLimit)` or `PolicyBlocked(UntrustedHost)` (`#4661`).
- `pending_push_registration_shares`, `has_pending_push_registration_work`, `mark_push_registration_shared` and `push_gossip_timing_pending` leave out groups whose invitation is unanswered; their queued rows stay stored and count once the invitation is accepted (`#4672`).
- New account databases open faster. SQLite applies the schema through migration 264 in one transaction instead of
  replaying 37 migrations after the initial setup. Existing databases follow the same upgrade path as before.
- `SqliteSharedStorage::open` creates missing parent directories owner-only but no longer changes the mode of an existing one. The database and its sidecars remain owner-only.

### Removed

- Removed dead experiments (`experiments/relay-backend-probe`), historical/superseded architecture plans and reviews, abandoned CI measurement/experiment workflows, dead Odin install steps and markdown benchmark harnesses, `marmot-c/examples/nip46_smoke.rs`, unused simulator/campaign-runner tooling (`scenario_authoring`, `reference_subject`, `failure_corpus`, unbacked `VirtualMachine` backend), and redundant SQL DDL / repetitive seed bloat in `fuzz/`.
- `wn daemon status --json` and `wn relay-stats --json` no longer list the four `account_delivery_recovery_*` counters
  under relay health. They always read zero.
- MDK no longer imports two files of development builds from before 0.9.0: the app database `accounts/<label>/app.sqlite3` and the plaintext directory cache `app-cache.sqlite3` in the root directory. It also no longer converts the directory records that such builds kept as JSON in the table `user_directory_records`. No release wrote any of these, so upgrading from a release is unaffected. 0.9.12 is now the oldest version that must upgrade directly.

### Fixed

- Batch conversation window identity hydration in `nostr-directory` (`Directory::profile_summaries_for_account_ids_with_handles` / `DirectoryProfileSummary`) and `MarmotApp::conversation_window_presentation` so bounded windows issue `O(stores * ceil(ids / 900))` chunked profile-summary queries instead of per-identity follow/key-package/profile SQL fan-out, bound peak memory by discarding unused `extra` metadata per chunk, tolerate corrupt non-profile directory columns during presentation hydration, and record privacy-safe phase diagnostics (`#1967`).
- Kept healthy idle write-only publish relays warm for 10 minutes (`SDK_PUBLISH_RELAY_IDLE_WAIT`, up from 60 seconds), preserved slower already-`Connected` relays across quorum cancellation on the isolated anonymous publish pools instead of discarding and cold-dialing them on sparse mobile sends, and evicted idle publish sockets on `ConnectivityRestored` so network transitions dial fresh (`#2267`).
- Raised the publish relay cold-dial connect budget (`SDK_RELAY_CONNECT_WAIT`) from 5 seconds to 10 seconds, aligned the overall single-event publish deadline (`SDK_RELAY_PUBLISH_OVERALL_WAIT`) to 25 seconds, and budgeted mid-publish reconnects against remaining send attempts so mobile cold dials do not time out prematurely while keeping send retries inside the outer ceiling (`#2267`).
- Fixed publish-during-connect and post-connect/pre-send disconnect races by waking sleeping `Disconnected` relays before dialing (preserving `Background` reconnect ownership for READ-capable relays), retrying with remaining connect budget when joining an earlier expiring or woken attempt, verifying `Connected` status before sending so pre-send drops reconnect cleanly or report `pre_send` `RetryableUnavailable` instead of `PossiblyExposed`, and adding privacy-safe connect-phase tracing (`#2267`).
- Included `current_not_after` and secondary-suite advertisement dwell deadlines in `marmot_session::AccountDeviceRuntime::key_package_maintenance_next_due`, and excluded consumed, slot-only, or pending-replacement suites before taking the minimum so an older suite never masks a future eligible refresh (`#3265`).
- Cache per-group deferred-peel capacity refusals in a bounded in-memory set of fixed 32-byte delivery digests in `cgka-engine`, skipping redundant live and recovery-context peel attempts when the same refused delivery is redelivered while the group's peel state, retained anchors, and deferred-peel capacity are unchanged, while still re-evaluating smaller or modified same-ID redeliveries (`#3591`). `EngineMetricsSnapshot::deferred_peel_*_capacity_refusals` now counts evaluated capacity refusals and omits cached fast-path redeliveries.
- Skipped future-dated profile and relay declarations during existing-key onboarding with an advisory `FutureDated` finding instead of stalling on `RetryableFailure`, while preserving signed-inbox observation evidence so automatic inbox creation never overwrites a seen list, and cleared future-dated cached relay lists after backward clock corrections in `nostr-directory` so eligible records can replace them (`#3726`).
- Distinguished device connectivity loss from dead declared relays during onboarding by re-checking a discovery relay that just answered before emitting `DeclaredRoute / NoUsableRoute` and offering relay edits (`#3728`).
- Persisted manual onboarding relay-repair acknowledgments before local directory ingestion so a post-ACK ingestion error or restart resumes local completion without re-publishing (`#3730`).
- Reading or changing chat notification settings during account removal can no longer reopen the account's database after the runtime evicts it.
- Allow v5 `welcome_unwrapped` records with `result: "validated"` to carry `key_package_event_ref: null` when a valid Welcome targets an unpublished ReInit KeyPackage or a rotated-away KeyPackage publication, preventing the v5 audit recorder from dropping them as `recording_capture_loss` (`#4518`).
- Made push token announce and repair gossip resilient to short-lived mobile sessions and restarts: per-group subscription readiness isolates healthy groups from unrelated unreachable relays, join-window progress and randomized jitter draws persist across short sessions with tighter mobile catch-up/settle defaults, responder repair asks and 24-hour rate-limit state survive runtime restarts and `Frozen` NSE wakes, and unresponded post-join kind `447` announces retry with bounded backoff until a peer repair reply arrives (`#4666`).
- Fan out `kind 446` push notification triggers across both stored token `relay_hint`s (prioritized first) and the push server's `kind 10050` NIP-17 inbox relays (with opportunistic bounded background `kind 10050` discovery), and add short bounded off-lane retries with exponential backoff and freshness expiry for transient publish failures without blocking sends or retrying permanent or unlinked errors (`#4668`).
- Stop multi-member relay-list fallback in `nostr-directory` from re-dialing discovery relays that already stalled or timed out during the batch fetch, eliminating repeated settle-grace delays when one discovery relay is unresponsive (#4884).
- Preserve arrival order for live and local-publish group frames that arrive within the same wall-clock second through `transport-nostr-adapter`'s `ReplayIngress` buffering, batch merging, and carried-live activation replacement instead of breaking same-second timestamp ties by random outer event ID (`#4912`).
- Adjusted `RelayEventLimitTooSmall` and `propose_relay_repair` event-size floor comparisons for the 10-byte `["EVENT",…]` WebSocket message framing and applied a 64 KiB (`Warning`-only) floor to NIP-65-only relays instead of the 128 KiB / 512 KiB commit/inbox thresholds, so working NIP-65 relays advertising strfry's default `131_072`-byte `max_message_length` (such as `nos.lol` and `whitenoise.nostrdev.com`) no longer trigger warnings or removal proposals (`#4947`).
- Refresh all engine-owned group fields (including the admin list, profile, and routing metadata) from MLS when reconciling already-projected groups on account open, instead of only member counts, so reopening an account repairs stale group projections rather than persisting an old admin list (`#4993`).
- Queue a compensating push token share and arm worker retry when leaving a group fails during push token removal, so push notifications keep working for groups the member did not leave (`#4994`).
- The audit log now says what a convergence pass decided about each message, why a pass failed, and which of 13 more engine errors occurred. It wrote all of these as `unclassified`.
- `storage-sqlite`, `marmot-app`: Stop raising a peer key alert for a contact's KeyPackage that carries no post-quantum key when another of the contact's KeyPackages is used. An old install or a device not yet updated no longer warns about a contact whose invite went through. The KeyPackage without the key is still left out, a contact left with no usable KeyPackage still alerts, and a changed key always does.
- Honor NIP-11 `limitation.max_content_length` and exclude `auth_required` relays from unauthenticated Welcome size admission across preflight and publish checks.
- Trigger a paced refresh-only `kind 10050` inbox-route lookup when a Welcome publish fails across all cached recipient relays so stale inbox lists recover without discarding existing routes.
- A signer that ignores `switch_relays` no longer holds a verified connection open until the request times out.
- External-signer setup publishes the initial KeyPackage before the worker opens older inbox messages.
- Reject signed Nostr events with an event ID or public key longer or shorter than 32 bytes during verification. KeyPackage references can still be 48 bytes.
- An account whose maintenance is paused, or that is leaving or disbanding a chat, no longer wakes every 15 seconds to look at key refreshes and account-devices activations it cannot do yet.
- A group change that went through is no longer reported as failed when only deleting its stored delivery record fails afterwards. MDK deletes the record on a later pass.
- Keep unstitched reinitialized chats visible in `Chats`/`Archived` until their successor group stitches or the user explicitly dismisses the `NotReceived` notice (migration `0265` adds `account_groups.reinit_dismissed`, backfills dismissed tombstones, and clears premature kind-1210 `group_reinitialized` rows from `app_events`; a one-shot `reinit_unstitched_divider_cleanup` cache pass cleans matching `message_timeline` cache rows on open).
- Defer projecting the kind-1210 `group_reinitialized` system divider until `G_old -> G_new` continuity actually stitches, with durable same-session retry and reopen reconciliation, so awaiting chats never display contradictory "was upgraded" and "is upgrading" states at the same time.
- A group that still uses the legacy account-proof format (`0xf2f1`) no longer starts the post-quantum upgrade. The
  upgrade ended the old chat and then could not create the new one. Upgrade requests, offers and ReInit Commits for such
  a group are now refused.
- **A removed account's folder no longer comes back (`marmot-account`)**: four writers of account files did not wait for
  a removal under way. One that had already found the account could write after the removal and create the deleted folder
  again, with an onboarding, relay-list or key-handling file in it. They now wait, then report the account as unknown
  (mdk#4936).
- `marmot-app`: encrypted attachment uploads no longer fail at once when Blossom servers have brief HTTP or connection errors. When no server takes the body, the upload retries those servers after pauses of 1, 3, and 8 seconds.
- The simulator's property coverage matrix now lists the post-quantum tests for varied delivery, multi-device convergence, and restart equivalence.
- Queue unsettled `Invite` and empty-forwarded `AddOwnAccountDevices` sends cleanly into `queued_outbound_intents` in a single engine admission pass, re-evaluate live Policy A for resumed durable `Inline` invite-plan batches, upgrade drained queued intents to out-of-band `0xF2E1` ratchet-tree delivery at drain time, and apply bounded in-memory per-process exponential backoff (pausing follow-up queued intents in that group for up to ~75 s + jitter across 5 attempts while keeping inbound convergence live) with durable retirement (`ratchet_tree_blob_upload_failed`) if Blossom upload remains unavailable without explicit relay room for inline fallback.
- `marmot-app`: in-memory Blossom attachment uploads now stop when a server goes silent; before, a silent server held them until the 15-minute deadline. Slow file uploads are no longer cut off after a 30-second pause. In-memory and file uploads share an idle limit of 61-124 seconds depending on bytes handed over. File uploads to a stalled server take that long to move to the next server.
- Reading pending invites, and finding Welcomes still to seal, no longer reads and decodes the account's chat messages, so the cost no longer grows with received history (`#4839`).
- A group member can now apply a removal commit that arrived before the leave proposal it references. The engine retries the commit when the proposal arrives.
- Undoing a commit that no relay accepted no longer reports an error once the commit is undone. A storage error in the work that follows, such as replaying the messages that had waited for the commit, was returned as if the rollback had failed. The caller could not repeat it, because the commit was gone, and the app never learned that its change had been undone (mdk#4936).
- The engine now checks every commit it creates against the same rules the other members check it against, before publishing it. A commit they would refuse is refused with an error, instead of leaving this device alone on its own branch. If it is the automatic commit of a member's departure, the departure waits and other sends go on.
- After concurrent commits, a client comparing the resulting branches in slices no longer re-reads and re-hashes all retained group state on every slice. In a 50-member race this cut the group's CPU time by about a quarter.
- Setting something a group already has, such as making an admin an admin again, no longer sends a commit that every
  member has to process. Nothing is published, and `wn` reports `published=0`.
- One account that cannot be opened no longer stops `wnd` from serving the others. Every command used to fail with "relay URL is required", for healthy accounts too. Now only commands for that account fail, and they say why.
- `wn` finds the daemon of its home when `wnd` uses a socket of its own. Without `--socket`, `wn` used to look only at the default path, so every command ran beside that daemon on the same files, and `wn daemon stop` could not reach it.
- A `wn` command no longer runs beside a daemon that it cannot reach, for example because the socket may not be opened, and `wn daemon start` starts none beside it. Both fail with `daemon_unavailable`. Without a daemon, commands run on their own, as before.
- `wn groups management` no longer says that you can invite, manage members or disband while your invitation is unaccepted, your leave is pending or the group is unrecoverable. It now uses the same rules as the apps (#4936).
- An account can log in again after `wn logout`. Logout left files behind that made every later login for that account fail, and a running `wnd` kept using the deleted database. The daemon now removes the account itself, so `wn logout --socket` works too. For an account that is already stuck, run `wn logout` once more and then log in.
- `wn messages subscribe` no longer shows messages from people the account blocked, and shows no more history than
  `--limit` asks for. `wnd` also sent up to 256 recent messages from its own memory, which skipped both rules.
- `wn profile update` no longer undoes a newer profile change from another device or app that this device has seen when the relay still answers with an older profile. Its output shows the profile as it was published.
- `wnd` subscriptions (`messages subscribe`, `message timeline subscribe`, `chats subscribe`, `groups subscribe-state`)
  and `users search` no longer fail with "unknown account" in a home whose account is stored under a label instead of
  its account id, as homes made by another host are.
- Batch conversation window identity hydration in `MarmotApp::conversation_window_presentation` using chunked per-store `O(stores * ceil(ids / 900))` profile-summary reads (`Directory::profile_summaries_for_account_ids_with_handles` / `DirectoryProfileSummary`) instead of per-identity directory entry lookups, eliminating `identities x stores` SQL fan-out, discarding unused `extra` profile metadata per chunk to bound peak memory, ensuring corrupt non-profile directory columns (follow tables, relay lists, key-package evidence) no longer fail conversation presentation hydration, and recording privacy-safe phase timing diagnostics (`#1967`).
- Deferred automatic push-registration gossip retries behind account startup drain, catch-up completion, and worker reconnect durable-send handoff so pending push gossip cannot preempt or stall durable local sends (`#2188`).
- A sync no longer tries, fails and warns about encrypted media keys for every group this device has left, such as a declined invite. The remaining warnings now carry a privacy-safe `error_kind` (`#2701`).
- Eliminated remaining account-worker missed wakes across `post_join`, `key_package_catch_up`, and `session_maintenance` by reconciling schedule signals after pre-`select!` admission seams, waking `PostJoin` for joins published through `applied_summary` and ratchet-tree settlement, re-reading maintenance due times after local submissions / retained projection retries / onboarding and relay-list replication transitions, reading the watchdog wall clock before `try_maintenance_due`, keeping fractional-second epoch-gap holds aligned with their rounded wall deadline, and preserving earlier plans on transient due-read errors (`#2923`, `#3265`).
- Kept open-time secondary KeyPackage maintenance behind `marmot-session`'s 5–25 second consumption-replacement jitter when a Welcome consumes the current `0x0020` KeyPackage during startup catch-up, while preserving immediate explicit publication and urgent replacements (`#4462`).
- Kept incomplete own-slot sign-in retries within one hour even at maximum jitter (`50–60` minutes instead of `60–70` minutes) for both scheduled and host-initiated checks (`#4462`).
- Trust the validated deployment `profile_image_endpoint` origin (such as `https://blossom.primal.net` in `MarmotDeployment::white_noise()`) for automatic `RemoteImage` avatar acquisition under `AutoFetchHostPolicy::TrustedServersOnly`, while keeping group attachment host policy separate and preserving network, sender-audience, pending-invitation, block-list, and cross-origin redirect restrictions (`#4530`).
- Replace the fixed 1,000 ms `ReadStateNotReady` retry sleep during `open_conversation_window` with a capped exponential backoff (15 ms to 250 ms, governed by the caller's deadline, cancellation, shutdown, or account reset) and use atomic read-or-refresh conversation snapshots (`conversation_account_snapshot_or_refresh`) in `Reader::read_local` to eliminate concurrent-ingest re-dirty races (`#4624`).
- Gate background `RecoveryRunner` sweeps, periodic NIP-77 re-checks, epoch-gap return visits, timed probes, and background storage-maintenance jobs (`ContentBackfill`, `LegacyPromotion`, `Housekeeping`) under `pause_maintenance()` while keeping live-frame fence unblocking and explicit foreground repair active, and offload heavy synchronous MLS/SQLite ingest, convergence, recovery, and storage-maintenance turns off multi-threaded Tokio async workers with cooperative batch pacing (`#4625`).
- Project explicit and 900 MiB hard-ceiling attachment size failures as `AttachmentTransferState::Failed` (`policy_block_reason: None`) instead of `PolicyBlocked(SizeLimit)`, allow `MarmotAppRuntime::request_explicit_attachment` to promote automatic size-cap refusals while keeping hard-ceiling failures terminal until deliberate `Retry`, preserve automatic `SizeLimit` classification when a sibling locator returns missing (`404`/`410`), and report the enforced transfer limit (rather than untrusted `Content-Length`) on file-download size-limit failures (`#4661`).
- Record and schedule an owed push token snapshot when adding a linked sibling device to an existing chat (`add_sibling_to_chat`), restoring prior owed state on refusal or relay rejection, so newly linked devices receive current peer push tokens promptly instead of waiting for a slow repair cycle (`#4667`).
- Re-queue and re-share a monotonic `marmot-push-v1` token (clearing any stale local v1 retirement tombstone) when a non-`0xf2e3` leaf joins a coexistence group after v1 retirement without firing `MemberAdded` (`#4667`).
- Reuse a healthy, unconsumed `CursorPersistence::Frozen` startup transport activation and drain for the first post-startup `CatchUp` (`collect_notifications_after_wake()` / `catch_up_accounts()`) instead of tearing down and reinstalling relay subscriptions and draining a second time, while keeping fresh activation and drain on subsequent wakes of a reused runtime (`#4669`).
- Returning to the newest messages after paging through a conversation loads as many rows as it opened with, instead of up to 200 (`#4678`).
- Persist `AutomaticFetchPolicy`, pause active automatic attachment work, and resume eligible `UntrustedHost`-parked rows atomically inside `SqliteAppStorage::set_automatic_fetch_policy`, holding the `attachment_permissions` lock across the storage transaction and publishing the bumped runtime revocation epoch only after the transaction commits so rolled-back writes keep live leases valid, stale worker passes cannot lease resumed rows, and concurrent settlement cannot miss a paused-claim refund (`#4714`).
- Heal pre-upgrade automatic attachment rows stranded in `PolicyBlocked(UntrustedHost)` (including with stale `permission_paused = 1`) at each worker start when the account is already configured for `AllowSenderLocators`, while leaving exhausted automatic-history rows in `RetryExhausted` (`#4714`).
- `peer_pq_key_alerts` no longer waits for the account's running work, such as a long catch-up, and no longer fails after 10 seconds when that work takes longer. Apps read it when a chat, an invite or a profile opens, so a busy account showed a key-check error and kept Accept disabled. It now answers at once from the account's last published state, and accepting an invite still checks the keys itself (#4819).
- Saving a draft no longer makes the open conversation window re-read its messages through the account worker. If nothing
  else changed, it reads only the draft, so typing stays cheap (#4829).
- A message that arrived just before a jump to a missing message no longer stays hidden in the open conversation window
  until something else changes (#4829).
- Sending or receiving a message no longer reads the stored record and media key of every other group, so the cost of one message grows less with the number of groups (`#4833`).
- Throttled background `ReadState` rebuilds during startup group hydration after publishing the first batches immediately, while still publishing before commands, emitted events, and hydration completion so accounts with many groups avoid `O(N)` rebuilds every four groups (`#4851`).
- `NotificationUpdate.is_from_self` is now true for a message from any account signed in on this device, not only the receiving one. When two of a user's accounts share a chat, a message sent as one no longer alerts the other. After the sending account signs out here, its messages alert again (`#4866`).
- Signing back in to a signed-out account by its public key keeps the relay lists the account already published, instead of replacing them with the relays passed to `login`. When relays are passed, it now looks first and publishes only missing lists, and only when `publish_missing_relay_lists` is set, as private-key sign-in does. When none are passed, publishing the initial KeyPackage can still publish MDK's configured relays for lists it confirms are missing, as before (#4867).
- After a restart, a connected relay is asked for missed history at once, even if an earlier outage left it on a stored wait of up to an hour. Before, new messages in the affected groups could be held back until that wait ran out (`#4908`).
- A relay that starts delivering live messages again after an outage is asked for missed history again soon after, no sooner than two minutes after the last try. Before, new messages in the affected groups could be held back for up to an hour while the same relay delivered messages to other groups (`#4908`).
- Turning push notifications off and back on after a failed token removal no longer lets a delayed retry of the old removal delete the newly shared token for the same platform and push server (#4985).
- Queue pre-departure push registration removals and their compensating shares in a single SQLite transaction, closing the crash, client-reopen, and transaction-rollback windows left by the previous in-memory hold (`#4994`).
- `delete_group_local` now also drains a pending push share that restores a token retired by this device's own removal before wiping local projection data, while continuing to wipe ordinary pending shares without blocking offline or dead-relay deletes.
- A conversation opened while its account worker is busy no longer stays unable to send for as long as the worker keeps a queue. The window waits only 50 ms for each request before it shows stored messages, and the worker used to throw away the live state it could have given a request it reached later than that. The window now gets it.
- When a background catch-up hit its time limit, the messages it had already saved were announced only by the next catch-up, even if the user had deleted their chat by then. They are now announced as soon as the catch-up stops (#4936).
- A device making a link of its own ignored a cancel from another device it was comparing codes with, and went on showing the code until time ran out. The prompt now ends with the reason the other device sent.
- **The import's legacy-setup check no longer caches the database of an account that is being removed (`marmot-app`)**: The check at the start of an import opened the account database without `worker_transactions`, so a removal that had evicted the caches but not yet renamed the account directory could have its deleted handle cached again, and the next sign-in under that label reused it. The check now runs under `worker_transactions`, the lock is released before the rest of the import, and nothing the check decides changes. Other unlocked storage opens are listed in #4484.
- Deleting a KeyPackage by hand now reaches every relay. The first relay to accept used to cancel the requests to the
  others, which could keep offering the KeyPackage. The number returned is how many relays accepted, where it used to be
  1 at most.
- After a device's clock was set back, a profile stored with a date in the future no longer replaces the one just saved, so changing the profile twice no longer undoes the first change.
- Saving a profile no longer brings back an older banner or custom field when a newer version from another device or app arrives while the save waits for a relay.
- An access to an account's storage reads the account's record file once instead of twice.
- When an account was removed, or an unfinished or failed setup was undone, another call reading that account at the same moment could reopen its database just before the files were deleted, and MDK kept using the deleted file. If the account was then added again without a restart, settings and other data saved to it were lost at the next start. The other call now waits and reports an unknown account (#4484).
- A saved profile, follow list or relay list is now dated after the newest version seen from another device or app. Before, a save made right after a change elsewhere, or while the other device's clock ran ahead, could be refused by relays or lose to the older version.
- Following or unfollowing someone no longer undoes a newer change that this device has already seen from another device or app, for example when a relay still answers with an older follow list. The edit then fails as "follow list unavailable" and can be tried again.
- Account setup no longer needs a second check of the relay lists when the configured relays and the published list
  spell the same relay with and without a trailing slash. MDK counted that relay as two.
- When two versions of a follow list or profile were signed in the same second, MDK read the one with the higher event id, while Nostr keeps the lower one. A follow or unfollow then built on the dropped version and overwrote the list other apps show. MDK now reads the version Nostr keeps (#4936).
- Block lists, sticker lists and packs, and the relay lists published while an account is set up now reach every relay they are saved to. The first relay to accept one used to cut off the others, which kept serving the old version.
- Distinguish automatic size-cap refusals (`MARMOT_ATTACHMENT_TRANSFER_STATE_POLICY_BLOCKED` with `MARMOT_POLICY_BLOCK_REASON_SIZE_LIMIT`, promotable via `marmot_request_explicit_attachment`) from explicit or 900 MiB hard-ceiling size failures (`MARMOT_ATTACHMENT_TRANSFER_STATE_FAILED` with `has_policy_block_reason = false`, preserved across reopen and not restarted by `marmot_request_explicit_attachment`) (`#4661`).
- `marmot_conversation_window_subscription_return_to_latest` returns to the newest messages with as many rows as the window opened with, instead of keeping the size it reached while paging (`#4678`).
- Prevent an attempt in flight when the account switches to `MARMOT_AUTO_FETCH_HOST_POLICY_ALLOW_SENDER_LOCATORS` from stranding in `MARMOT_ATTACHMENT_TRANSFER_STATE_POLICY_BLOCKED` (`MARMOT_POLICY_BLOCK_REASON_UNTRUSTED_HOST`) or losing its fourth automatic-history claim refund into `MARMOT_ATTACHMENT_TRANSFER_STATE_RETRY_EXHAUSTED`, skip exhausted automatic-history rows when resuming untrusted-host blocks, and heal pre-upgrade stranded rows at each worker start for accounts already allowing sender locators (`#4714`).
- `marmot_peer_pq_key_alerts` no longer waits for the account's running work, such as a long catch-up, or fails after 10 seconds behind it. It answers from the account's last published state (#4819).
- Typing in an open conversation no longer re-reads its messages for each saved draft. The conversation window still sends a
  complete snapshot with the new draft and its revision (#4829).
- Offload `ConversationWindowSubscription` snapshot conversion (`ConversationConversionCache::convert`) and cache close off `marmotkit-rt` async worker threads onto Tokio's blocking pool during `open_conversation_window` and window commands (`#4625`).
- Distinguish automatic size-cap refusals (`AttachmentTransferStateFfi::PolicyBlocked` with `PolicyBlockReasonFfi::SizeLimit`, promotable via `request_explicit_attachment`) from explicit or 900 MiB hard-ceiling size failures (`AttachmentTransferStateFfi::Failed` with `policy_block_reason: None`, preserved across reopen and not restarted by `request_explicit_attachment`) (`#4661`).
- `ConversationWindowSubscription::return_to_latest` returns to the newest messages with as many rows as the window opened with, instead of keeping the size it reached while paging (`#4678`).
- Prevent an attempt in flight when the account switches to `AllowSenderLocators` from stranding in `PolicyBlocked(UntrustedHost)` or losing its fourth automatic-history claim refund into `RetryExhausted`, skip exhausted automatic-history rows when resuming `UntrustedHost` blocks, and heal pre-upgrade stranded `UntrustedHost` rows at each worker start for accounts already using `AllowSenderLocators` (`#4714`).
- `peer_pq_key_alerts` no longer waits for the account's running work, such as a long catch-up, or fails after 10 seconds behind it. It answers from the account's last published state (#4819).
- Typing in an open conversation no longer re-reads its messages for each saved draft. The conversation window still sends a
  complete snapshot with the new draft and its revision (#4829).
- Avoided unnecessary ReInit stitch full-timeline rebuilds (`reproject_stitched_chain_if_needed_tx`), per-row `content_reports` scans during timeline rebuilds (`reports::refresh_chain`), cross-chain preview scans, and whole-account chat-list rebuilds on ordinary delta checkpoints and ReInit stitches (`#4517`).
- Fixed an uncorrelated `account_groups` subquery in `chat_list_activity_filter_sql` that could mark `kind = 1210` group-system events as unread in unnamed 2-member direct chats, and bumped the `CHAT_LIST` cache version from `5` to `6` so upgraded databases rebuild unread state cleanly once on open (`#4517`).
- Query multi-hop post-quantum `ReInit` lineage timelines and anchor-recovery lookups hop-by-hop with `WHERE group_id_hex = ?` (for chains up to 64 disjoint hops) so SQLite uses `idx_message_timeline_group_canonical_order` without a full-lineage temp B-tree sort, add `ensure_chat_read_state_initialized` to short-circuit on the read-only connection when the group's read state and chat-list row are already initialized and aligned via a shared readiness predicate (while preserving reclassification in `initialize_chat_read_state`), and add `conversation_account_snapshot_or_refresh` to repair and capture `ReadStateNotReady` conversation snapshots atomically in one transaction (`#4624`).
- Distinguish automatic attachment size-cap policy blocks (`explicit_request = 0`, `state = 4`, remaining retry budget, and `0 <= size_blocked_max < MAX_RETAINED_FILE_ATTACHMENT_BYTES`, projected as `AttachmentTransferState::PolicyBlocked` with `PolicyBlockReason::SizeLimit`) from explicit or hard-ceiling size failures (`Failed` with `policy_block_reason: None`), allow `promote_attachment_demand` / `request_explicit_attachment` to promote automatic size-cap blocks while refusing hard-ceiling failures, requeue claimed automatic attempts whose `transfer_limit` was raised mid-flight, and prevent automatic transfer-cap increases from readmitting explicit, hard-ceiling, completed, storage-blocked, or exhausted rows (`#4661`).
- Prevent in-flight automatic attachments from stranding in `PolicyBlocked(UntrustedHost)` or losing their fourth automatic-history claim refund into `RetryExhausted` across `AllowSenderLocators` switches by making `SqliteAppStorage::set_automatic_fetch_policy` atomically persist the policy, pause active automatic attachment work, and resume eligible `UntrustedHost` rows in one transaction, and by checking host policy, retry budgets, `body_completed`, and `retry_not_before` (while clearing stale `permission_paused` on state-4 parks) in `block_attachment_untrusted_host` (`#4714`).
- Skip exhausted automatic-history rows (`acquisition_attempts >= 4` or `network_attempts >= 64`) in `SqliteAppStorage::resume_untrusted_host_attachments` while clearing stale `permission_paused` on re-admitted rows (`#4714`).
- Storing an unchanged sticker pack, or checking for old packs while their number is within the limit, no longer scans the whole message history while holding the database write lock (`#4834`).
- Loading a group's messages at startup no longer makes SQLite recompile every cached query on the account connection, so an account with many groups becomes ready sooner (`#4849`).
- Group snapshot capture and startup group-fanout listing now use their group indexes instead of scanning every group's OpenMLS values or delivered Welcome rows (`#4850`).
- Bumped the `timeline` cache schema from version 1 to version 2 (`timeline_v2.sql`) with an in-place v1-to-v2 trigger swap in `SqliteAppStorage::install_caches` (no full `message_timeline` row rebuild on upgrade). `attachment_acquisition_source_INSERT` and `attachment_acquisition_source_UPDATE` now check `chat_attachment_history_source` and `reaction_attachment_history_source` in separate correlated `NOT EXISTS` subqueries so SQLite uses indexed primary-key lookups instead of scanning `message_timeline` and `app_events` through the `UNION ALL` view `attachment_history_source`, eliminating multi-minute stalls during ReInit lineage rebuilds, fork rewinds, and media message upserts (#4623). Because this cache bump does not add a numbered account schema migration, downgrading an upgraded database to an older dev, RC, or CLI build at the same numbered schema causes that older build to rebuild `message_timeline` at open (re-running the slow v1 triggers and, for messages whose `app_events.tags_json` no longer decodes under `DamagedTagRecovery::TreatAsEmpty`, losing materialized media, reply links, and modifier-edge targets while also deleting already-downloaded attachment files via the `attachment_acquisition` -> `retained_attachment_bytes` / `media_file_refs` `ON DELETE CASCADE` -> `media_files` last-ref trigger cascade); stable v0.24.0 at an earlier numbered schema still refuses the database with `UnsupportedSchemaVersion`.
- Disappearing messages in an unanswered invite now expire on time after the user blocks whoever sent the invite. They no longer counted as unread then, but the retention sweep still kept them as if they did.
- Reading this device's KeyPackage lifecycle record no longer decodes it again while it is unchanged, so receiving and sending messages, and an idle app, use less CPU.
- Split optional-filter `(?N IS NULL OR ...)` SQL predicates in `pending_application_authority_batch`, recovery re-check updates, single-route recovery coverage un-covers, and relay-scoped staged recovery usage so SQLite seeks existing primary-key and composite indexes instead of scanning unrelated rows.
- Some saves no longer fail at once with "database is locked" while another part of MDK writes to the same account; they now wait their turn like every other write. This affected device groups, invite plans, sign-in checks, post-quantum key checks and the compromise warning, and also reading a cached avatar (#4936).

### Security

- `marmot-account`: `read_private_json` / `read_private_json_bounded` now open records through
  `fs_private::open_existing_regular_nofollow` (`O_NOFOLLOW | O_NONBLOCK` on Unix, `FILE_FLAG_OPEN_REPARSE_POINT`
  on Windows), rejecting planted FIFOs and non-regular files immediately instead of blocking under the account
  mutation lock (`#4636`).
- `marmot-account`: `AccountHome::external_database_secret` now reads legacy `.external-sqlcipher-secret` files
  through the hardened linked-secret reader (`O_NOFOLLOW | O_NONBLOCK`, regular-file check, `0600` mode check,
  64 KiB cap, and zeroized buffer) rather than raw `fs::read_to_string`; legacy files with permissive modes such as
  `0644` are now rejected with `PermissionDenied` until restricted to `0600` (`#4636`).
- On Linux and the BSDs, account keys are now stored through `zbus-secret-service-keyring-store` 2, whose `zbus` 6.9 is
  past RUSTSEC-2026-0724: any program on the same D-Bus session could cut MDK off from the desktop's key store with a
  single message, so that keys could no longer be read or saved until a restart. Keys that are already stored stay where
  they are and are found as before.
- Plain CLI and daemon text rendering (`terminal_safe_text` / `terminal_safe_json_display`) now also strips the
  unconditionally invisible Unicode `Default_Ignorable_Code_Point` nonspacing marks (`U+034F`, `U+17B4`–`U+17B5`)
  as well as standalone or misplaced Mongolian free variation selectors (`U+180B`–`U+180D`, `U+180F`), while
  preserving Mongolian selectors attached to a Mongolian letter, visible combining marks, and emoji/text variation
  selectors (`#4475`).
- Hold this device's push registration, token announces and repair lists back from a group until the user accepts its invitation. Joining on the Welcome used to share the token with the group before the user answered, and declining did not stop its members from having it. Accepting on this or a linked device now shares the current registration, and declining publishes only the departure, unless an earlier version already shared the token, which is then withdrawn (`#4672`).

## Binding surface delta

- **Baseline:** `v0.24.0` (`17ed88612429cab69d16886fd2660a4572bbfd75`)
- **Target:** `92218ec792fb602e07b869f4dd97d23fea2f255e` (classified `minor`, target `0.25.0`)

## UniFFI (`marmot-uniffi`)

### Changed function signatures (breaking)

- `Marmot::create_identity`
  - before: `pub async fn create_identity( &self, default_relays: Vec<String>, bootstrap_relays: Vec<String>, inbox_relays: Vec<String>, ) -> Result<AccountSummaryFfi, MarmotKitError>`
  - after:  `pub async fn create_identity( &self, default_relays: Vec<String>, bootstrap_relays: Vec<String>, inbox_relays: Vec<String>, selected_relays_only: bool, ) -> Result<AccountSummaryFfi, MarmotKitError>`
- `Marmot::create_identity_with_initial_profile`
  - before: `pub async fn create_identity_with_initial_profile( &self, profile: UserProfileMetadataFfi, default_relays: Vec<String>, bootstrap_relays: Vec<String>, inbox_relays: Vec<String>, ) -> Result<IdentityCreationResultFfi, MarmotKitError>`
  - after:  `pub async fn create_identity_with_initial_profile( &self, profile: UserProfileMetadataFfi, default_relays: Vec<String>, bootstrap_relays: Vec<String>, inbox_relays: Vec<String>, selected_relays_only: bool, ) -> Result<IdentityCreationResultFfi, MarmotKitError>`
- `Marmot::create_identity_with_profile`
  - before: `pub async fn create_identity_with_profile( &self, default_relays: Vec<String>, bootstrap_relays: Vec<String>, inbox_relays: Vec<String>, ) -> Result<IdentityCreationResultFfi, MarmotKitError>`
  - after:  `pub async fn create_identity_with_profile( &self, default_relays: Vec<String>, bootstrap_relays: Vec<String>, inbox_relays: Vec<String>, selected_relays_only: bool, ) -> Result<IdentityCreationResultFfi, MarmotKitError>`
- `Marmot::login`
  - before: `pub async fn login( &self, identity: String, default_relays: Vec<String>, bootstrap_relays: Vec<String>, inbox_relays: Vec<String>, ) -> Result<AccountSummaryFfi, MarmotKitError>`
  - after:  `pub async fn login( &self, identity: String, default_relays: Vec<String>, bootstrap_relays: Vec<String>, inbox_relays: Vec<String>, selected_relays_only: bool, ) -> Result<AccountSummaryFfi, MarmotKitError>`
- `Marmot::login_external_signer`
  - before: `pub async fn login_external_signer( &self, public_key: String, signer: std::sync::Arc<dyn ExternalAccountSignerFfi>, default_relays: Vec<String>, bootstrap_relays: Vec<String>, inbox_relays: Vec<String>, ) -> Result<AccountSummaryFfi, MarmotKitError>`
  - after:  `pub async fn login_external_signer( &self, public_key: String, signer: std::sync::Arc<dyn ExternalAccountSignerFfi>, default_relays: Vec<String>, bootstrap_relays: Vec<String>, inbox_relays: Vec<String>, selected_relays_only: bool, ) -> Result<AccountSummaryFfi, MarmotKitError>`
- `Marmot::login_recovering_incomplete_setup`
  - before: `pub async fn login_recovering_incomplete_setup( &self, nsec: String, default_relays: Vec<String>, bootstrap_relays: Vec<String>, acknowledge_possible_key_package_orphan: bool, inbox_relays: Vec<String>, ) -> Result<AccountSummaryFfi, MarmotKitError>`
  - after:  `pub async fn login_recovering_incomplete_setup( &self, nsec: String, default_relays: Vec<String>, bootstrap_relays: Vec<String>, acknowledge_possible_key_package_orphan: bool, inbox_relays: Vec<String>, selected_relays_only: bool, ) -> Result<AccountSummaryFfi, MarmotKitError>`
- `Marmot::nip46_login`
  - before: `pub async fn nip46_login( &self, session: Arc<Nip46SessionFfi>, default_relays: Vec<String>, bootstrap_relays: Vec<String>, inbox_relays: Vec<String>, ) -> Result<AccountSummaryFfi, MarmotKitError>`
  - after:  `pub async fn nip46_login( &self, session: Arc<Nip46SessionFfi>, default_relays: Vec<String>, bootstrap_relays: Vec<String>, inbox_relays: Vec<String>, selected_relays_only: bool, ) -> Result<AccountSummaryFfi, MarmotKitError>`

### Removed or changed exported types (breaking)

- Changed `AccountRelayHealthFfi`
- Changed `AccountRelayWarningFfi`
- Changed `AppGroupMlsStateFfi`
- Changed `ChatNotificationSettingsFfi`
- Changed `MarmotKitError`
- Changed `Nip46ErrorFfi`
- Changed `OnboardingOptionsFfi`
- Changed `RelayHealthRowFfi`
- Changed `RelayRepairActionFfi`
- Changed `RelayWarningKindFfi`

### Added functions

- `Marmot::account_selected_relays_only`: `pub fn account_selected_relays_only( &self, account_ref: String, ) -> Result<bool, MarmotKitError>`
- `Marmot::account_setup_destinations`: `pub fn account_setup_destinations( &self, account_ref: Option<String>, declared_relays: Vec<String>, selected_relays: Vec<String>, selected_relays_only: bool, ) -> Result<Vec<conversions::AccountSetupDestinationFfi>, MarmotKitError>`
- `Marmot::apply_relay_repair`: `pub async fn apply_relay_repair( &self, account_ref: String, proposal: conversions::RelayRepairProposalFfi, ) -> Result<conversions::RelayRepairApplyOutcomeFfi, MarmotKitError>`
- `Marmot::catch_up_accounts_with_id`: `pub async fn catch_up_accounts_with_id(&self) -> Result<u64, MarmotKitError>`
- `Marmot::clear_dismissed_relay_warnings`: `pub async fn clear_dismissed_relay_warnings( &self, account_ref: String, ) -> Result<conversions::AccountRelayHealthFfi, MarmotKitError>`
- `Marmot::dismiss_relay_warning`: `pub async fn dismiss_relay_warning( &self, account_ref: String, kind: conversions::RelayWarningKindFfi, affected_relays_fingerprint: String, ) -> Result<conversions::AccountRelayHealthFfi, MarmotKitError>`
- `Marmot::load_network_policy`: `pub fn load_network_policy(&self) -> Result<Option<crate::NetworkStatusFfi>, MarmotKitError>`
- `Marmot::nip46_replace`: `pub async fn nip46_replace( &self, current: Arc<Nip46SessionFfi>, replacement: Arc<Nip46SessionFfi>, ) -> Result<(), MarmotKitError>`
- `Marmot::propose_relay_repair`: `pub async fn propose_relay_repair( &self, account_ref: String, scope: conversions::RelayRepairScopeFfi, ) -> Result<conversions::RelayRepairProposalFfi, MarmotKitError>`
- `Marmot::report_device_link_mismatch`: `pub async fn report_device_link_mismatch( &self, account_ref: String, ) -> Result<DeviceLinkSnapshotFfi, MarmotKitError>`
- `Marmot::report_device_link_prompt_mismatch`: `pub async fn report_device_link_prompt_mismatch( &self, account_ref: String, prompt_id: String, ) -> Result<DeviceLinkSnapshotFfi, MarmotKitError>`
- `Marmot::set_account_selected_relays_only`: `pub fn set_account_selected_relays_only( &self, account_ref: String, selected_relays_only: bool, ) -> Result<(), MarmotKitError>`
- `Marmot::set_chat_notification_mode`: `pub fn set_chat_notification_mode( &self, account_ref: String, group_id_hex: String, mode: ChatNotificationModeFfi, ) -> Result<ChatNotificationSettingsFfi, MarmotKitError>`
- `Marmot::set_network_policy`: `pub fn set_network_policy( &self, policy: crate::NetworkPolicyFfi, ) -> Result<crate::NetworkPolicySaveFfi, MarmotKitError>`
- `Marmot::submit_tagged_poll`: `pub async fn submit_tagged_poll( &self, account_ref: String, group_id_hex: String, question: String, options: Vec<String>, poll_type: PollTypeFfi, ends_at: Option<u64>, tags: Vec<Vec<String>>, client_token: String, ) -> Result<LocalSendAcceptanceFfi, MarmotKitError>`
- `Marmot::subscribe_notification_events`: `pub async fn subscribe_notification_events( &self, ) -> Result<Arc<NotificationsSubscription>, MarmotKitError>`
- `NotificationsSubscription::next_event`: `pub async fn next_event(&self) -> Option<NotificationSubscriptionEventFfi>`
- `check_network_policy`: `pub fn check_network_policy(policy: NetworkPolicyFfi) -> NetworkCheckOutcomeFfi`
- `load_network_policy`: `pub fn load_network_policy(root_path: String) -> Result<Option<NetworkStatusFfi>, MarmotKitError>`
- `network_status`: `pub fn network_status() -> Result<Option<NetworkStatusFfi>, MarmotKitError>`
- `set_network_policy`: `pub fn set_network_policy( root_path: String, keychain_service: String, policy: NetworkPolicyFfi, ) -> Result<NetworkPolicySaveFfi, MarmotKitError>`

### Added exported types

- `AccountSetupDestinationFfi`
- `ChatNotificationModeFfi`
- `GroupEncryptionStatusFfi`
- `NetworkCheckOutcomeFfi`
- `NetworkModeFfi`
- `NetworkPolicyFfi`
- `NetworkPolicySaveFfi`
- `NetworkStatusFfi`
- `NotificationSubscriptionEventFfi`
- `RelayCapabilitiesSummaryFfi`
- `RelayNip11StatusFfi`
- `RelayRepairApplyOutcomeFfi`
- `RelayRepairEntryFfi`
- `RelayRepairModeFfi`
- `RelayRepairProposalFfi`
- `RelayRepairReasonFfi`
- `RelayRepairScopeFfi`
- `RelayRepairTagChangeFfi`
- `RelayRepairTagDispositionFfi`

## C ABI (`marmot-c`)

### Changed function signatures (breaking)

- `marmot_create_identity`
  - before: `MarmotStatus marmot_create_identity(const struct MarmotClient *client, const char *const *default_relays, uintptr_t default_relays_len, const char *const *bootstrap_relays, uintptr_t bootstrap_relays_len, const char *const *inbox_relays, uintptr_t inbox_relays_len, struct MarmotAccountSummary **out);`
  - after:  `MarmotStatus marmot_create_identity(const struct MarmotClient *client, const char *const *default_relays, uintptr_t default_relays_len, const char *const *bootstrap_relays, uintptr_t bootstrap_relays_len, const char *const *inbox_relays, uintptr_t inbox_relays_len, uint8_t selected_relays_only, struct MarmotAccountSummary **out);`
- `marmot_create_identity_with_initial_profile`
  - before: `MarmotStatus marmot_create_identity_with_initial_profile(const struct MarmotClient *client, const struct MarmotUserProfileMetadata *profile, const char *const *default_relays, uintptr_t default_relays_len, const char *const *bootstrap_relays, uintptr_t bootstrap_relays_len, const char *const *inbox_relays, uintptr_t inbox_relays_len, struct MarmotIdentityCreationResult **out);`
  - after:  `MarmotStatus marmot_create_identity_with_initial_profile(const struct MarmotClient *client, const struct MarmotUserProfileMetadata *profile, const char *const *default_relays, uintptr_t default_relays_len, const char *const *bootstrap_relays, uintptr_t bootstrap_relays_len, const char *const *inbox_relays, uintptr_t inbox_relays_len, uint8_t selected_relays_only, struct MarmotIdentityCreationResult **out);`
- `marmot_create_identity_with_profile`
  - before: `MarmotStatus marmot_create_identity_with_profile(const struct MarmotClient *client, const char *const *default_relays, uintptr_t default_relays_len, const char *const *bootstrap_relays, uintptr_t bootstrap_relays_len, const char *const *inbox_relays, uintptr_t inbox_relays_len, struct MarmotIdentityCreationResult **out);`
  - after:  `MarmotStatus marmot_create_identity_with_profile(const struct MarmotClient *client, const char *const *default_relays, uintptr_t default_relays_len, const char *const *bootstrap_relays, uintptr_t bootstrap_relays_len, const char *const *inbox_relays, uintptr_t inbox_relays_len, uint8_t selected_relays_only, struct MarmotIdentityCreationResult **out);`
- `marmot_login`
  - before: `MarmotStatus marmot_login(const struct MarmotClient *client, const char *identity, const char *const *default_relays, uintptr_t default_relays_len, const char *const *bootstrap_relays, uintptr_t bootstrap_relays_len, const char *const *inbox_relays, uintptr_t inbox_relays_len, struct MarmotAccountSummary **out);`
  - after:  `MarmotStatus marmot_login(const struct MarmotClient *client, const char *identity, const char *const *default_relays, uintptr_t default_relays_len, const char *const *bootstrap_relays, uintptr_t bootstrap_relays_len, const char *const *inbox_relays, uintptr_t inbox_relays_len, uint8_t selected_relays_only, struct MarmotAccountSummary **out);`
- `marmot_login_recovering_incomplete_setup`
  - before: `MarmotStatus marmot_login_recovering_incomplete_setup(const struct MarmotClient *client, const char *nsec, const char *const *default_relays, uintptr_t default_relays_len, const char *const *bootstrap_relays, uintptr_t bootstrap_relays_len, uint8_t acknowledge_possible_key_package_orphan, const char *const *inbox_relays, uintptr_t inbox_relays_len, struct MarmotAccountSummary **out);`
  - after:  `MarmotStatus marmot_login_recovering_incomplete_setup(const struct MarmotClient *client, const char *nsec, const char *const *default_relays, uintptr_t default_relays_len, const char *const *bootstrap_relays, uintptr_t bootstrap_relays_len, uint8_t acknowledge_possible_key_package_orphan, const char *const *inbox_relays, uintptr_t inbox_relays_len, uint8_t selected_relays_only, struct MarmotAccountSummary **out);`
- `marmot_nip46_login`
  - before: `MarmotStatus marmot_nip46_login(const struct MarmotClient *client, const struct MarmotNip46Session *session, const char *const *default_relays, uintptr_t default_len, const char *const *bootstrap_relays, uintptr_t bootstrap_len, const char *const *inbox_relays, uintptr_t inbox_len, struct MarmotAccountSummary **out);`
  - after:  `MarmotStatus marmot_nip46_login(const struct MarmotClient *client, const struct MarmotNip46Session *session, const char *const *default_relays, uintptr_t default_len, const char *const *bootstrap_relays, uintptr_t bootstrap_len, const char *const *inbox_relays, uintptr_t inbox_len, uint8_t selected_relays_only, struct MarmotAccountSummary **out);`

### Removed or changed exported types (breaking)

- Changed `MarmotAccountRelayHealth`
- Changed `MarmotAccountRelayWarning`
- Changed `MarmotAppGroupMlsState`
- Changed `MarmotChatNotificationSettings`
- Changed `MarmotNip46Error`
- Changed `MarmotRelayHealthRow`
- Changed `MarmotRelayRepairAction`
- Changed `MarmotRelayWarningKind`
- Changed `enum MarmotStatus`

### Added functions

- `marmot_account_selected_relays_only`: `MarmotStatus marmot_account_selected_relays_only(const struct MarmotClient *client, const char *account_ref, bool *out);`
- `marmot_account_setup_destination_list_free`: `void marmot_account_setup_destination_list_free(struct MarmotAccountSetupDestinationList *list);`
- `marmot_account_setup_destinations`: `MarmotStatus marmot_account_setup_destinations(const struct MarmotClient *client, const char *account_ref, const char *const *declared_relays, uintptr_t declared_relays_len, const char *const *selected_relays, uintptr_t selected_relays_len, uint8_t selected_relays_only, struct MarmotAccountSetupDestinationList **out);`
- `marmot_apply_relay_repair`: `MarmotStatus marmot_apply_relay_repair(const struct MarmotClient *client, const char *account_ref, const struct MarmotRelayRepairProposal *proposal, struct MarmotRelayRepairApplyOutcome **out);`
- `marmot_catch_up_accounts_with_id`: `MarmotStatus marmot_catch_up_accounts_with_id(const struct MarmotClient *client, uint64_t *out);`
- `marmot_check_network_policy`: `MarmotStatus marmot_check_network_policy(const struct MarmotNetworkPolicy *policy, enum MarmotNetworkCheckOutcome *out_outcome);`
- `marmot_clear_dismissed_relay_warnings`: `MarmotStatus marmot_clear_dismissed_relay_warnings(const struct MarmotClient *client, const char *account_ref, struct MarmotAccountRelayHealth **out);`
- `marmot_client_load_network_policy`: `MarmotStatus marmot_client_load_network_policy(const struct MarmotClient *client, struct MarmotNetworkStatus **out);`
- `marmot_client_set_network_policy`: `MarmotStatus marmot_client_set_network_policy(const struct MarmotClient *client, const struct MarmotNetworkPolicy *policy, enum MarmotNetworkPolicySave *out);`
- `marmot_dismiss_relay_warning`: `MarmotStatus marmot_dismiss_relay_warning(const struct MarmotClient *client, const char *account_ref, uint32_t kind, const char *affected_relays_fingerprint, struct MarmotAccountRelayHealth **out);`
- `marmot_load_network_policy`: `MarmotStatus marmot_load_network_policy(const char *root_path, struct MarmotNetworkStatus **out_policy);`
- `marmot_network_status`: `MarmotStatus marmot_network_status(struct MarmotNetworkStatus **out_status);`
- `marmot_network_status_free`: `void marmot_network_status_free(struct MarmotNetworkStatus *ptr);`
- `marmot_nip46_replace`: `MarmotStatus marmot_nip46_replace(const struct MarmotClient *client, const struct MarmotNip46Session *current, const struct MarmotNip46Session *replacement);`
- `marmot_notification_subscription_event_free`: `void marmot_notification_subscription_event_free(struct MarmotNotificationSubscriptionEvent *ptr);`
- `marmot_notifications_subscription_next_event`: `MarmotStatus marmot_notifications_subscription_next_event(const struct MarmotNotificationsSubscription *sub, uint32_t timeout_ms, struct MarmotNotificationSubscriptionEvent **out_event);`
- `marmot_propose_relay_repair`: `MarmotStatus marmot_propose_relay_repair(const struct MarmotClient *client, const char *account_ref, uint32_t scope, struct MarmotRelayRepairProposal **out);`
- `marmot_relay_repair_apply_outcome_free`: `void marmot_relay_repair_apply_outcome_free(struct MarmotRelayRepairApplyOutcome *ptr);`
- `marmot_relay_repair_proposal_free`: `void marmot_relay_repair_proposal_free(struct MarmotRelayRepairProposal *ptr);`
- `marmot_report_device_link_mismatch`: `MarmotStatus marmot_report_device_link_mismatch(const struct MarmotClient *client, const char *account_ref, struct MarmotDeviceLinkSnapshot **out);`
- `marmot_report_device_link_prompt_mismatch`: `MarmotStatus marmot_report_device_link_prompt_mismatch(const struct MarmotClient *client, const char *account_ref, const char *prompt_id, struct MarmotDeviceLinkSnapshot **out);`
- `marmot_set_account_selected_relays_only`: `MarmotStatus marmot_set_account_selected_relays_only(const struct MarmotClient *client, const char *account_ref, uint8_t selected_relays_only);`
- `marmot_set_chat_notification_mode`: `MarmotStatus marmot_set_chat_notification_mode(const struct MarmotClient *client, const char *account_ref, const char *group_id_hex, uint32_t mode, struct MarmotChatNotificationSettings **out);`
- `marmot_set_network_policy`: `MarmotStatus marmot_set_network_policy(const char *root_path, const char *keychain_service, const struct MarmotNetworkPolicy *policy, enum MarmotNetworkPolicySave *out_saved);`
- `marmot_submit_tagged_poll`: `MarmotStatus marmot_submit_tagged_poll(const struct MarmotClient *client, const char *account_ref, const char *group_id_hex, const char *question, const char *const *options, uintptr_t options_len, uint32_t poll_type, uint8_t has_ends_at, uint64_t ends_at, const struct MarmotStringArray *tags, uintptr_t tags_len, const char *client_token, struct MarmotLocalSendAcceptance **out);`
- `marmot_subscribe_notification_events`: `MarmotStatus marmot_subscribe_notification_events(const struct MarmotClient *client, struct MarmotNotificationsSubscription **out_sub);`

### Added exported types

- `MarmotAccountSetupDestination`
- `MarmotAccountSetupDestinationList`
- `MarmotChatNotificationMode`
- `MarmotGroupEncryptionStatus`
- `MarmotNetworkCheckOutcome`
- `MarmotNetworkMode`
- `MarmotNetworkPolicy`
- `MarmotNetworkPolicySave`
- `MarmotNetworkStatus`
- `MarmotNotificationSubscriptionEvent`
- `MarmotNotificationSubscriptionEvent_DrainedThrough_Body`
- `MarmotNotificationSubscriptionEvent_Notification_Body`
- `MarmotNotificationSubscriptionEvent_Tag`
- `MarmotRelayCapabilitiesSummary`
- `MarmotRelayNip11Status`
- `MarmotRelayRepairApplyOutcome`
- `MarmotRelayRepairEntry`
- `MarmotRelayRepairMode`
- `MarmotRelayRepairProposal`
- `MarmotRelayRepairReason`
- `MarmotRelayRepairScope`
- `MarmotRelayRepairTagChange`
- `MarmotRelayRepairTagDisposition`

## SQLite Storage Migrations

Downgrade across these migrations is unsupported. Upgrade all processes sharing an account database together and keep a pre-upgrade backup/export.

- `crates/nostr-directory/src/cache/migrations.rs`
- `crates/storage-sqlite/src/base/migrations.rs`
- `crates/storage-sqlite/src/base/migrations/0011_chat_list_avatar_url.rs`
- `crates/storage-sqlite/src/base/migrations/0072_chat_list_pages.rs`
- `crates/storage-sqlite/src/base/migrations/0073_message_draft_revisions.rs`
- `crates/storage-sqlite/src/base/migrations/0074_chat_list_invite_attention.rs`
- `crates/storage-sqlite/src/base/migrations/0076_accepted_edits.rs`
- `crates/storage-sqlite/src/base/migrations/0083_attachment_acquisition.rs`
- `crates/storage-sqlite/src/base/migrations/0084_attachment_worker_demand.rs`
- `crates/storage-sqlite/src/base/migrations/0087_attachment_automatic_history.rs`
- `crates/storage-sqlite/src/base/migrations/0088_draft_attachment_descriptors.rs`
- `crates/storage-sqlite/src/base/migrations/0097_loss_created_at_bound.rs`
- `crates/storage-sqlite/src/base/migrations/0099_attachment_preparation_deferrals.rs`
- `crates/storage-sqlite/src/base/migrations/0102_attachment_emoji_role.rs`
- `crates/storage-sqlite/src/base/migrations/0103_outgoing_attachment_upload_bodies.rs`
- `crates/storage-sqlite/src/base/migrations/0104_file_attachment_retention.rs`
- `crates/storage-sqlite/src/base/migrations/0105_file_attachment_partials.rs`
- `crates/storage-sqlite/src/base/migrations/0106_retained_attachment_chunks.rs`
- `crates/storage-sqlite/src/base/migrations/0108_account_attachment_history.rs`
- `crates/storage-sqlite/src/base/migrations/0109_attachment_storage_block.rs`
- `crates/storage-sqlite/src/base/migrations/0113_staged_media.rs`
- `crates/storage-sqlite/src/base/migrations/0114_avatar_media_files.rs`
- `crates/storage-sqlite/src/base/migrations/0115_recovery_replay_admission.rs`
- `crates/storage-sqlite/src/base/migrations/0116_attachment_keep_media.rs`
- `crates/storage-sqlite/src/base/migrations/0117_push_token_reshare_repair.rs`
- `crates/storage-sqlite/src/base/migrations/0118_push_token_gossip_state.rs`
- `crates/storage-sqlite/src/base/migrations/0119_push_snapshot_owed.rs`
- `crates/storage-sqlite/src/base/migrations/0120_member_count_accounts.rs`
- `crates/storage-sqlite/src/base/migrations/0121_drop_member_capabilities.rs`
- `crates/storage-sqlite/src/base/migrations/0122_push_join_window.rs`
- `crates/storage-sqlite/src/base/migrations/0123_recovery_coverage_ledger.rs`
- `crates/storage-sqlite/src/base/migrations/0124_recovery_attempt_cap.rs`
- `crates/storage-sqlite/src/base/migrations/0126_recovery_coverage_uncovers.rs`
- `crates/storage-sqlite/src/base/migrations/0127_recovery_units.rs`
- `crates/storage-sqlite/src/base/migrations/0128_loss_evidence_routes.rs`
- `crates/storage-sqlite/src/base/migrations/0130_recovery_coverage_remainders.rs`
- `crates/storage-sqlite/src/base/migrations/0132_loss_import_revision.rs`
- `crates/storage-sqlite/src/base/migrations/0134_recovery_recheck_revision.rs`
- `crates/storage-sqlite/src/base/migrations/0135_recovery_unit_fences.rs`
- `crates/storage-sqlite/src/base/migrations/0136_recovery_conversion.rs`
- `crates/storage-sqlite/src/base/migrations/0147_device_removed_membership.rs`
- `crates/storage-sqlite/src/base/migrations/0151_recovery_unit_saturated_second.rs`
- `crates/storage-sqlite/src/base/migrations/0152_reopened_epoch_gaps.rs`
- `crates/storage-sqlite/src/base/migrations/0153_recovery_copies.rs`
- `crates/storage-sqlite/src/base/migrations/0164_backup_ledger.rs`
- `crates/storage-sqlite/src/base/migrations/0166_blossom_history_deliveries.rs`
- `crates/storage-sqlite/src/base/migrations/0167_reaction_attachment_sources.rs`
- `crates/storage-sqlite/src/base/migrations/0168_backup_restore.rs`
- `crates/storage-sqlite/src/base/migrations/0174_heartbeat_welcome_repair.rs`
- `crates/storage-sqlite/src/base/migrations/0175_pending_ref_watermark.rs`
- `crates/storage-sqlite/src/base/migrations/0177_welcome_failure_size_class.rs`
- `crates/storage-sqlite/src/base/migrations/0179_chat_list_kind.rs`
- `crates/storage-sqlite/src/base/migrations/0200_chat_list_search_text.rs`
- `crates/storage-sqlite/src/base/migrations/0204_deleted_failed_sends.rs`
- `crates/storage-sqlite/src/base/migrations/0205_attachment_storage_readmitted.rs`
- `crates/storage-sqlite/src/base/migrations/0206_committed_rosters.rs`
- `crates/storage-sqlite/src/base/migrations/0208_nip22_comments.rs`
- `crates/storage-sqlite/src/base/migrations/0209_file_backed_draft_attachments.rs`
- `crates/storage-sqlite/src/base/migrations/0212_attachment_body_removals.rs`
- `crates/storage-sqlite/src/base/migrations/0213_epoch_gap_visit_window.rs`
- `crates/storage-sqlite/src/base/migrations/0215_released_receipt_stall_evidence.rs`
- `crates/storage-sqlite/src/base/migrations/0216_welcome_key_package_event_id.rs`
- `crates/storage-sqlite/src/base/migrations/0217_untyped_thread_messages.rs`
- `crates/storage-sqlite/src/base/migrations/0218_retired_agent_text_streams.rs`
- `crates/storage-sqlite/src/base/migrations/0219_agent_item_order.rs`
- `crates/storage-sqlite/src/base/migrations/0220_chat_activity_creation_fallback.rs`
- `crates/storage-sqlite/src/base/migrations/0223_local_deletion_invitation.rs`
- `crates/storage-sqlite/src/base/migrations/0224_epoch_gap_evidence_floor.rs`
- `crates/storage-sqlite/src/base/migrations/0226_local_submission_refused.rs`
- `crates/storage-sqlite/src/base/migrations/0227_welcome_expiry_mark.rs`
- `crates/storage-sqlite/src/base/migrations/0228_canonicalize_group_id_hex.rs`
- `crates/storage-sqlite/src/base/migrations/0229_unsealed_welcome.rs`
- `crates/storage-sqlite/src/base/migrations/0230_recovery_hot_path_indexes.rs`
- `crates/storage-sqlite/src/base/migrations/0231_link_chat_closed_count.rs`
- `crates/storage-sqlite/src/base/migrations/0232_epoch_gap_gen3.rs`
- `crates/storage-sqlite/src/base/migrations/0233_drop_gen2_recovery_tables.rs`
- `crates/storage-sqlite/src/base/migrations/0236_recovery_route_pacing.rs`
- `crates/storage-sqlite/src/base/migrations/0237_transport_fanout_schedule.rs`
- `crates/storage-sqlite/src/base/migrations/0239_multi_suite_lifecycle_and_history_keys.rs`
- `crates/storage-sqlite/src/base/migrations/0240_durable_invite_plans.rs`
- `crates/storage-sqlite/src/base/migrations/0241_drop_legacy_attachment_partials.rs`
- `crates/storage-sqlite/src/base/migrations/0243_chat_activity_anchors.rs`
- `crates/storage-sqlite/src/base/migrations/0244_sign_in_ciphersuite.rs`
- `crates/storage-sqlite/src/base/migrations/0246_widen_backup_recovery_keys.rs`
- `crates/storage-sqlite/src/base/migrations/0255_sign_in_pq_key.rs`
- `crates/storage-sqlite/src/base/migrations/0258_peer_pq_key_pin_sets.rs`
- `crates/storage-sqlite/src/base/migrations/0261_salted_push_token_fingerprints.rs`
- `crates/storage-sqlite/src/base/migrations/0262_app_event_content_scrubbed.rs`
- `crates/storage-sqlite/src/base/migrations/0265_reinit_dismissed_chat_list_scope.rs`
- `crates/storage-sqlite/src/base/migrations/0266_chat_list_write_epoch.rs`
- `crates/storage-sqlite/src/base/migrations/0267_mobile_push_gossip_resilience.rs`
- `crates/storage-sqlite/src/base/migrations/0268_chat_notification_modes.rs`
- `crates/storage-sqlite/src/base/migrations/0269_openmls_key_packages_v3.rs`
- `crates/storage-sqlite/src/base/migrations/baseline.sql`
- `crates/storage-sqlite/src/shared/migrations.rs`
