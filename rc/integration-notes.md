# MDK 0.20.0 → 0.21.0-rc.1 Integration Guide

## Scope and provenance

- **Baseline:** `v0.20.0` (`7b5f842689ba62a9554a6bde7652249f94a94666`)
- **Target:** `0.21.0-rc.1` (`5025090dc31d84b002899045e3efc825701c80eb`)
- **Classified SemVer impact:** `minor`

## Impact triggers

- UniFFI breaking ABI changes (1): changed UniFFI type `CreateGroupOptionsFfi`
- SQLite storage migrations (3): migrations.rs, 0234_chat_list_unread_mentions.rs, 0235_openmls_write_epoch.rs
- Pending changelog.d fragment contains `### Breaking changes`
- Commit trailer `Release-Impact: minor` (5): 4c39a78e2 (fix(engine,traits): fix disband shadow leaks, peel retry wakeup, strict-cutover Add parity, queue ID collision, and codec bounds (#3803) (#3920)), 09b06b859 (fix(cgka-engine): resolve replayed application retention from source epoch (#2419) (#3923)), 600e0a830 (Expose group IDs for chat folder rules (#3882))

## Storage migrations (required upgrade coordination)

This release advances the SQLite account schema. Downgrade across these migrations is unsupported; update all processes opening the account database together:

- `crates/storage-sqlite/src/base/migrations.rs`
- `crates/storage-sqlite/src/base/migrations/0234_chat_list_unread_mentions.rs`
- `crates/storage-sqlite/src/base/migrations/0235_openmls_write_epoch.rs`

## Summary of changes

### Breaking changes

- Account schema 234 adds an unread mention index. Older MDK binaries cannot open upgraded account databases.
- Account schema 235 adds `cgka_openmls_write_epoch` and triggers on protocol tables. Older MDK binaries cannot open upgraded account databases.
- `OpenMlsReplayObservation::ApplicationProcessed::retention` is now `Option<AppMessageRetentionDecision>` instead of
  `AppMessageRetentionDecision`, matching direct ingest when a late application's historical source-epoch anchor is
  unavailable rather than substituting the tip epoch's retention policy (#2419).
- `CreateGroupOptionsFfi` now includes `initialAdmins`. Update generated Swift or Kotlin bindings and the
  MarmotKit native library together, even if your app omits the new field.
- `EpochId::next` now returns `Option<EpochId>` using checked arithmetic instead of wrapping on `u64::MAX`.
- `encode_quic_varint` now returns `Result<(), String>` and rejects values above `MAX_QUIC_VARINT` (`(1 << 62) - 1`) without mutating the output buffer.

### Added

- Add `Engine::stored_outbound_welcome_outcomes` and `Engine::sent_welcome_publish_holds` to read Welcome states, deadlines, and publication holds with batched Welcome and origin-commit lookups.
- `marmot_folder_unread_mentions` and `marmot_folder_pending_sends` return group IDs for chat folder rules.
- `folderUnreadMentions` and `folderPendingSends` return group IDs for chat folder rules.
- Kotlin and Swift hosts can set initial group admins when they create a group.
  Omitting the option leaves the creator as the sole admin.
- Add default-compatible `MessageStorage::get_messages`, `MaintenanceStorage::transport_fanouts_by_ids`, and `OutboundFanoutStorage::outbound_fanouts_for_app_event` lookups for batched message reads, selected transport retries, and application-carrier checks.
- `StorageProvider::mls_group_write_generation`, the OpenMLS write generation narrowed to one group's loadable state. It defaults to `mls_write_generation`, so existing backends keep their behavior.
- `OutboundFanout::record_target_failure_at`: records a per-target publish failure using the supplied millisecond wall clock and refreshes `target_last_attempt_at_ms` when the failure is recorded and the target remains outstanding, while preserving `first_attempt_at_ms`.
- `OutboundFanout::target_endpoint`: checked accessor returning `Option<&TransportEndpoint>` for a target index.

### Changed

- Reduce Welcome publication, delivery-status, hydration, and maintenance queries as accounts grow; acknowledge published application messages and check sibling Welcome carriers without repeatedly decoding unrelated fanouts. Expired Welcome status reads fetch only their selected retry records, so unrelated malformed records do not block them.
- Direct Nostr relay connections reject hostnames that resolve to private, link-local, or other non-public addresses. The loopback opt-in remains available. SOCKS5 connections still resolve relay names at the proxy.
- For generated group IDs, save initial MLS state and its staged founding Add in one transaction. Chat-list projection skips preview lookups only when the timeline is empty. The group, Welcomes, and chat-list row are still durable before a successful detailed create returns.
- Group creation and invitations skip unused KeyPackage selection after multi-author reads and avoid saving the same relay lists twice. The lookup rechecks replacements and deletions before returning devices. An eviction marker that lost its deletion target can block a cache write without blocking a fresh relay result. Relay coverage is unchanged.
- Hosts can register up to 64 usage event schemas. Adding schemas still requires a new usage-sharing choice.
- During group creation and member adds, fresh KeyPackage lookups batch evidence writes from multi-author replies before checking each author separately. Replies with future-dated evidence still check timestamps per author. Evidence retention, relay queries, and final freshness checks are unchanged.
- Reuse KeyPackage validation for identical events during one directory lookup. Final selection still checks expiry and the latest replacement and deletion evidence.
- Reuse relay connections within a member KeyPackage lookup. Each read still checks the same relays for fresh results. Once a request has been sent, a socket failure before EOSE leaves that read incomplete.
- Disable Nagle's algorithm on outbound relay WebSockets so consecutive Nostr requests do not wait behind earlier frames.
- Loaded `MlsGroup`s are now cached per group: a write to one group's OpenMLS state no longer evicts every other group, and the cache evicts its least recently used entry at its 32-group cap instead of clearing itself. Rollbacks, snapshot restores and commits from other connections still invalidate every group.
- Reading member leaves (capability, credential and account-proof checks, Welcome and commit validation, conformance snapshots) borrows them from the loaded ratchet tree instead of round-tripping the exported tree through a JSON value.
- Candidate-branch replay looks up each path's extending commits by source epoch and groups pending messages once per search; branch selection scores each candidate once. Selection, tie-breaking and replay budget accounting are unchanged.
- KeyPackage metadata, device-tag and capability checks on one package decode and verify it once.
- The account worker's published read state is now mark-driven: a worker turn that only wakes the loop publishes
  without reading SQLite, a broadcast of a sync summary publishes once instead of once per event, and a delivery of
  application messages for already-known groups rechecks the group entries in memory without rereading the account
  answers. Plain application messages for a known group no longer reload the group's context components (a group
  whose last projection failed still takes the full projection until one succeeds), plaintext retention is pruned once
  per group per batch, the group mirror is indexed by group id, and woken retained sends are saved in one transaction.
- Blossom uploads, downloads, redirects and an account's avatar fetches reuse one connection pool per account transport
  and timeout profile, behind a dial-safety DNS resolver that vets every address before it is dialed, instead of
  building an HTTP client per request. Account transports never share connections or TLS sessions; the account-less
  `download_profile_image` pools no connection and resumes no TLS session.
- NIP-46 requests are awaited on a Tokio oneshot with a Tokio timeout; the synchronous signer entry points (including
  the account-identity proof callback) and direct group archive, forget and delete writes no longer stall a
  multi-thread runtime's workers. Subscription setup reads and the stored-group wait run on the blocking pool.
- `SqliteAccountStorage` implements `mls_group_write_generation`: a group's generation moves on writes to its own OpenMLS rows, on rollbacks, snapshot restores and other whole-store writes, and on commits from other connections, but not on another group's writes, rows no group owns, or snapshot and checkpoint capture or release. `mls_write_generation` and `past_peel_context_generation` are unchanged.
- Reduce database-open migration queries, secret-buffer and checkpoint copies, and repeated work in chat lists, directory search, receipt cleanup, and timeline reads and rebuilds. Clean OpenMLS stores skip legacy-key probes while retaining legacy import and rollback compatibility.
- Route pure UI read queries (chat list, timeline windows, attachment history, search, and emoji/sticker pickers) on file-backed WAL account databases through a dedicated read-only SQLite connection (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`) that closes before the read-write checkpoint on shutdown, avoiding lock contention with writes and compaction while preserving same-thread read-your-own-writes inside transactions.
- `canonical_event_id` streams its canonical JSON preimage into SHA-256 instead of building a `serde_json::Value`; ids are unchanged.

### Fixed

- Persist device-link Welcome-wait cancellation in an owner-only account-directory marker before withdrawing the engine expectation so a SQLite withdrawal failure or restart replays the cancellation before admitting any Welcome, and allow cancelling a surviving unjoined Welcome wait after restart.
- An account could stop sending and receiving after a send met its acknowledgement quorum while a second relay was
  still answering: that relay's send, set aside to finish in the background, was not polled until the account worker
  finished its current work, yet it kept its place in a lock the relay plane shares with every later publish and with
  incoming routing. The next publish in the same work waited behind it for good. A relay send set aside this way
  now runs as a task of its own from that moment.
- On Linux and Android, direct relay connections request immediate TCP acknowledgments to reduce stalls between reply frames. Relay coverage rules are unchanged.
- `fs-private` and the Hermes plugin diagnostics socket now use compact `.s.<...>` staging paths when binding private Unix domain sockets, avoiding `sun_path` length errors on macOS and under long `TMPDIR` or home directories.
- Stop sibling app-storage SQLite writes from wiping `MlsGroupCache` and `PastPeelContextCache` on every event by tracking committed writes to `openmls_values`, `cgka_groups`, `cgka_group_snapshots`, and `cgka_group_state_checkpoints` via `cgka_openmls_write_epoch` instead of invalidating on database-wide `PRAGMA data_version`.
- Scope multi-`#h` quiet-sweep batch saturation cooldowns to the busy route units that contributed events to a saturated reply so quiet groups on the same relay keep batching, while retaining relay-wide suppression for relay-level non-rate-limit `CLOSED` rejections.
- Allow NIP-77 debt comparison (`compare::plan_debt`) when a debt window starts before `inventory.since` as long as local inventory holds events in the owed ranges, avoiding full raw sweeps over already-seen history.
- Persist bounded post-restart deferred-peel lifecycle normalization slices inside one SQLite transaction instead of separate autocommit writes per deferred row.
- **Outbound fanout retry pacing & bounds:** Preserved sub-second `wall_clock.now_ms()` precision in frozen-fanout drive, read-back, and refusal paths; refreshed `target_last_attempt_at_ms` on recorded outstanding target failures (`record_target_failure_at`) without moving `first_attempt_at_ms` so slow (>=5s) offline failures take a full retry cooldown instead of spinning immediately; excluded active detached fanout-tail targets from `has_pending_outbound_fanouts` (`#3867`); preserved `fanout` effects in `AccountDeviceEffects::absorb_account_effects`; and eliminated `.expect()` and unchecked endpoint indexing across `marmot-session` and `cgka-traits`.
- **Group recovery batch & cooldown hardening:** Skipped expired and unroutable recovery grant records individually inside `stage_recovery_batch`, deferred persisting `commit_started_at` until commit staging succeeds so transient refusals never trigger 10-minute sibling cooldowns, and pruned expired coordinator records transactionally before capacity checks in `receive_recovery_request`.
- **KeyPackage & maintenance scheduling deadlines:** Evaluated `!device_tag_key_settled()` before returning `false` in `key_package_refresh_overdue`, and included device-group tag-key settlement, KeyPackage announcement, and 30-day `removed` slot expiry deadlines in `AccountDeviceRuntime::maintenance_due`.
- **Welcome delivery & slot lifecycle hardening:** Filtered gone groups from `CompletedWelcomePublishTask::drop_gone_groups` remaining passes and deferred starting v5 audit until `take_remaining`; gated `plan_welcome_route_lookups` retry pruning on completed Welcome store discovery; kept past-deadline Welcomes held by an active detached wave from being marked `Expired` during `withdraw_welcome`; removed the `lifecycle.is_none()` skip in `delete_slot_publication` and suppressed `refresh_at` restoration when deletion fails with `externally_exposed`; cleared all group-scoped runtime maps in `forget_group_local` and bounded `expiries_to_record`, `v5_expired_welcomes`, and `welcome_delivery_changes`; validated `RejectedSlotReasonV1::Removed` upfront in `record_removed_slot`; and committed `commit_device_group_move_made` before retiring engine private stock and sibling Welcomes in `record_device_group_move_made`.
- Group disband settlement, disband requests, and local group termination now clear group runtime shadow state without leaking entries across groups or touching unrelated sibling groups.
- Transient errors in `reingest_deferred_peel_row` now schedule confirmation and convergence replay so `Retryable` raw transport rows are not orphaned.
- Strict-cutover replay of legacy `Proposal::Add` now matches direct-ingest rejection (`MessageState::Failed`, `AuditEventKind::Rejection`, and `IngestOutcome::Rejected`) without poisoning valid sibling commits at the same epoch.
- `prepare_queued_outbound_intent` now generates collision-free queued intent IDs using cryptographic entropy plus live-queue disambiguation.
- OpenMLS replay, canonical convergence apply, and background canonical application drain now resolve message
  retention from each application's authenticated source epoch (tracking in-pass epoch transitions and pre-capturing
  late source-epoch metadata from retained anchors even when no new commits merge) and emit `None` when the
  historical anchor has been pruned (#2419).
- `reject_unsafe_group_avatar_contact_url` now rejects non-`https` URL schemes before checking the target host.
- Validated serialized `OutboundFanout` target arrays on deserialization (`target_statuses` matching `endpoints.len()` and non-empty metadata vectors matching length) so corrupt rows fail deserialization rather than panicking later on out-of-bounds access.

## Binding surface delta

- **Baseline:** `v0.20.0` (`7b5f842689ba62a9554a6bde7652249f94a94666`)
- **Target:** `5025090dc31d84b002899045e3efc825701c80eb` (classified `minor`, target `0.21.0`)

## UniFFI (`marmot-uniffi`)

### Removed or changed exported types (breaking)

- Changed `CreateGroupOptionsFfi`

### Added functions

- `Marmot::folder_pending_sends`: `pub fn folder_pending_sends(&self, account_ref: String) -> Result<Vec<String>, MarmotKitError>`
- `Marmot::folder_unread_mentions`: `pub fn folder_unread_mentions( &self, account_ref: String, ) -> Result<Vec<String>, MarmotKitError>`

## C ABI (`marmot-c`)

### Added functions

- `marmot_folder_pending_sends`: `MarmotStatus marmot_folder_pending_sends(const struct MarmotClient *client, const char *account_ref, struct MarmotStringList **out);`
- `marmot_folder_unread_mentions`: `MarmotStatus marmot_folder_unread_mentions(const struct MarmotClient *client, const char *account_ref, struct MarmotStringList **out);`

## SQLite Storage Migrations

Downgrade across these migrations is unsupported. Upgrade all processes sharing an account database together and keep a pre-upgrade backup/export.

- `crates/storage-sqlite/src/base/migrations.rs`
- `crates/storage-sqlite/src/base/migrations/0234_chat_list_unread_mentions.rs`
- `crates/storage-sqlite/src/base/migrations/0235_openmls_write_epoch.rs`
