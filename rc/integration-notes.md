# MDK 0.20.0 → 0.21.0-rc.2 Integration Guide

## Scope and provenance

- **Baseline:** `v0.20.0` (`7b5f842689ba62a9554a6bde7652249f94a94666`)
- **Target:** `0.21.0-rc.2` (`4fca0df00654826734fdfb8bcce3fa8af8725f41`)
- **Classified SemVer impact:** `minor`

## Impact triggers

- UniFFI breaking ABI changes (1): changed UniFFI type `CreateGroupOptionsFfi`
- SQLite storage migrations (5): migrations.rs, 0234_chat_list_unread_mentions.rs, 0235_openmls_write_epoch.rs, 0236_recovery_route_pacing.rs, 0237_transport_fanout_schedule.rs
- Pending changelog.d fragment contains `### Breaking changes`
- Commit trailer `Release-Impact: minor` (11): 4c39a78e2 (fix(engine,traits): fix disband shadow leaks, peel retry wakeup, strict-cutover Add parity, queue ID collision, and codec bounds (#3803) (#3920)), 09b06b859 (fix(cgka-engine): resolve replayed application retention from source epoch (#2419) (#3923)), 600e0a830 (Expose group IDs for chat folder rules (#3882))

## Storage migrations (required upgrade coordination)

This release advances the SQLite account schema. Downgrade across these migrations is unsupported; update all processes opening the account database together:

- `crates/storage-sqlite/src/base/migrations.rs`
- `crates/storage-sqlite/src/base/migrations/0234_chat_list_unread_mentions.rs`
- `crates/storage-sqlite/src/base/migrations/0235_openmls_write_epoch.rs`
- `crates/storage-sqlite/src/base/migrations/0236_recovery_route_pacing.rs`
- `crates/storage-sqlite/src/base/migrations/0237_transport_fanout_schedule.rs`

## Summary of changes

### Breaking changes

- **`wn-agent` / `AgentConnector` dev and debug modes fail closed outside literal loopback or offline setups:** Passing `--dev-allow-any-invites` (`MARMOT_AGENT_DEV_ALLOW_ANY_INVITES=1`) or `--debug-controls` (`MARMOT_AGENT_DEBUG_CONTROLS=1`) now rejects non-loopback configured/persisted relays, non-loopback group/retained routes, and discovered public relay lists unless running offline (`--no-default-relays`) or with literal loopback relays and `--allow-loopback-relays`. Container deployments and phone-test harnesses should migrate to normal fail-closed allowlists via `MARMOT_WELCOMER_ALLOWLIST` and `MARMOT_ALLOWED_USERS`.
- **`MarmotAppConfig` adds `pub loopback_only_relay_endpoints: bool`:** Because `MarmotAppConfig` is not `#[non_exhaustive]`, Rust callers constructing it via exhaustive struct literals without `..Default::default()` must add this field (defaults to `false`).
- Account schema 234 adds an unread mention index. Older MDK binaries cannot open upgraded account databases.
- Account schema 235 adds `cgka_openmls_write_epoch` and triggers on protocol tables. Older MDK binaries cannot open upgraded account databases.
- Account schema 237 adds a `schedule` column to `cgka_transport_fanout`. Older MDK binaries cannot open upgraded
  account databases.
- `OpenMlsReplayObservation::ApplicationProcessed::retention` is now `Option<AppMessageRetentionDecision>` instead of
  `AppMessageRetentionDecision`, matching direct ingest when a late application's historical source-epoch anchor is
  unavailable rather than substituting the tip epoch's retention policy (#2419).
- `CreateGroupOptionsFfi` now includes `initialAdmins`. Update generated Swift or Kotlin bindings and the
  MarmotKit native library together, even if your app omits the new field.
- Added `recheck_interval_seconds: u64` and `recheck_cooldown_skew_seconds: u64` to `RecoveryUnitPolicy` so callers configure both the periodic full-pass cadence (used to promote already-overdue units directly to a full pass when a long relay cooldown ends) and the clock-skew margin subtracted from `cooldown_since` when scoping post-cooldown re-checks. Struct literals constructing `RecoveryUnitPolicy` must set them.
- Added account-database schema migration `0236_recovery_route_pacing` creating the `WITHOUT ROWID` tables `account_recovery_route_budget` and `account_recovery_route_pacing` for durable per-route slow-group pacing and rolling-hour route budgets. Older binaries refuse schema version 236; schema downgrade is not supported.
- Added `max_broken_probes`, `slow_route_demote_streak`, `slow_route_backoff_streak`, `slow_route_backoff_base_seconds`, `slow_route_backoff_cap_seconds`, `max_route_attempts_per_hour`, and `max_route_event_bytes_per_hour` to `RecoveryUnitPolicy`. Struct literals constructing `RecoveryUnitPolicy` must set these fields.
- Updated `SqliteAppStorage::arm_due_recovery_probes(now_seconds, max_broken_probes)` and `SqliteAppStorage::pending_recovery_probes(max_broken_probes)` to accept the finite broken-unit probe cap (`backoff_step <= max_broken_probes`).
- Removed the unused Gen-2 transport reconciliation cursor methods (`transport_reconciliation_replay_cursor`, `advance_transport_reconciliation_replay_cursor`, `transport_reconciliation_route_cursor`, and `advance_transport_reconciliation_route_cursor`) from `SqliteAppStorage` (SQLite schema tables and historical migrations are unchanged).
- Added `newly_covered_seconds: u64` to `RecoveryStaged` so callers staging a recovery slice receive the newly covered second count directly from the same transaction instead of running extra coverage-range reads.
- Size checks read cached relay limits and never fetch (mdk#3499). `TransportAdapter` loses
  `size_class_over_known_limits` and `size_class_over_event_len`, and `event_size_class` becomes `event_len`, the
  event's length in bytes. It gains `warm_event_limits`, which looks up and caches the limits of the given endpoints,
  and `event_size_limits`, which returns the new `EventSizeLimits`: a cached limit per endpoint
  (`max_event_bytes`), the endpoints a publish reaches (`publish_endpoints`), and `size_class_over` to judge an event
  against them. The defaults do nothing and know no limit. `WelcomeSizeCheck::oversized_welcome` is no longer async.
- `EpochId::next` now returns `Option<EpochId>` using checked arithmetic instead of wrapping on `u64::MAX`.
- `encode_quic_varint` now returns `Result<(), String>` and rejects values above `MAX_QUIC_VARINT` (`(1 << 62) - 1`) without mutating the output buffer.

### Added

- Persist durable per-route slow-group pacing and rolling-hour route budgets (`account_recovery_route_pacing` and `account_recovery_route_budget`, schema migration `0236_recovery_route_pacing`, updated inside existing recovery transactions with `Inbox`, open conversation windows, and explicit `repair_full_history` exempt, and cleared on every post-rearm repair exit): group routes with consecutive progressing `DeadlineReached` debt quanta or moving incomplete re-check quanta demote behind healthy background groups (class 4) after 2 slow quanta, stay excluded from quiet-sweep batching, and are capped to at most 1 concurrent relay lane across relays without sleeping when idle; `NoProgress`, non-moving re-check, or low-yield (`>= 1 MiB` fetched with `< 60 s` newly covered) debt quanta additionally enter exponential backoff (`30 s` doubling to `30 min`) after 4 slow quanta; both proven and saturated fallback quiet-sweep batches attribute fetched wire bytes per route from demultiplexed events while preserving the exact single account total; and per-route caps (`600` quanta/hour or `128 MiB`/hour) pause only the offending group without tripping the account-wide breaker.
- Add `Engine::stored_outbound_welcome_outcomes` and `Engine::sent_welcome_publish_holds` to read Welcome states, deadlines, and publication holds with batched Welcome and origin-commit lookups.
- `key_package_member_id` names the account a transported KeyPackage belongs to: the recipient of the Welcome that adds it.
- `marmot_folder_unread_mentions` and `marmot_folder_pending_sends` return group IDs for chat folder rules.
- `folderUnreadMentions` and `folderPendingSends` return group IDs for chat folder rules.
- Kotlin and Swift hosts can set initial group admins when they create a group.
  Omitting the option leaves the creator as the sole admin.
- Added `SqliteAppStorage::seed_recovery_recheck_baselines` to batch-seed initial `recheck_completed_at_seconds = Some(now_seconds)` baselines via `INSERT OR IGNORE` in a single transaction without ever overwriting existing `NULL` or completed rows.
- Added `SqliteAppStorage::ensure_recovery_units_for_repair` to materialize missing `(route, relay)` rows with `recheck_completed_at_seconds = NULL` before explicit repair rearms all units or starts debt attempts for routes joining mid-repair.
- Added `RecoveryRoutePacing`, `RecoveryRoutePacingUpdate` (`Unchanged`, `DemoteOnly`, `Slow`, `Reset`), and `RecoveryRouteSchedule` plus `SqliteAppStorage::settle_recovery_unit_with_pacing`, `settle_recovery_recheck_with_pacing`, `charge_recovery_batch_bytes`, `clear_recovery_route_pacing_and_budget`, `recovery_route_schedule`, and constant-statement (2 SQL statements) bulk `recovery_route_schedules`. Per-route attempts, event bytes, and slow pacing update inside existing begin/stage/settle transactions with `Inbox` exempt, prune alongside `account_recovery_budget`, and clear on `rearm_all_recovery_units`, `clear_recovery_route_pacing_and_budget`, `forget_group_local`, and ended-route `retire_gone_recovery_units`.
- Added `SqliteAppStorage::recovery_given_up_epoch_gaps` and `SqliteAppStorage::recovery_epoch_gap_given_up` to identify parked (`exhausted = 1` / `parked_at_ms IS NOT NULL`) and user-dismissed (`retired = 1`) Gen-3 epoch-gap rows.
- Add default-compatible `MessageStorage::get_messages`, `MaintenanceStorage::transport_fanouts_by_ids`, and `OutboundFanoutStorage::outbound_fanouts_for_app_event` lookups for batched message reads, selected transport retries, and application-carrier checks.
- `StorageProvider::mls_group_write_generation`, the OpenMLS write generation narrowed to one group's loadable state. It defaults to `mls_write_generation`, so existing backends keep their behavior.
- `OutboundFanout::record_target_failure_at`: records a per-target publish failure using the supplied millisecond wall clock and refreshes `target_last_attempt_at_ms` when the failure is recorded and the target remains outstanding, while preserving `first_attempt_at_ms`.
- `OutboundFanout::target_endpoint`: checked accessor returning `Option<&TransportEndpoint>` for a target index.

### Changed

- Reduce Welcome publication, delivery-status, hydration, and maintenance queries as accounts grow; acknowledge published application messages and check sibling Welcome carriers without repeatedly decoding unrelated fanouts. Expired Welcome status reads fetch only their selected retry records, so unrelated malformed records do not block them.
- Creating a group, inviting members, and draining a queued invite look up the relays' event size limits before the change starts, not while it runs, so the change itself never waits on a relay information document (mdk#3499). A lookup that fails leaves the limit unknown, which admits the event as before; publishing still refuses it at each relay over a known limit.
- Direct Nostr relay connections reject hostnames that resolve to private, link-local, or other non-public addresses. The loopback opt-in remains available. SOCKS5 connections still resolve relay names at the proxy.
- Cap quiet timed probes on `Broken` recovery units at `RUNNER_MAX_BROKEN_PROBES = 10` failed probes (`NoProgress`, `Refused`, `Unreachable`, or `RateLimited`, ~`6.3` days of doubling retries; preempted `Unanswered` / `LocalFailure` probes preserve their grant) before going quiescent until fresh delivery loss, explicit `repair_full_history`, or retention pruning overtakes the unit.
- Reuse `settled_recovery_copies` keyed by `StorageProvider::group_write_generation().committed` across `settle_recovery_rejoins` and `recovery_runner_routes_at` so steady-state recovery turns perform zero `engine_storage.get_group` SQLite reads while immediately invalidating on group writes, carried-route changes, or settlement errors.
- Add an empty-slice fast path in `record_native_coverage_observing` that skips the no-op coverage write transaction and redundant second `adapter.replay_admission()` observation while preserving the post-read `recovery_coverage_lost_since` check for mid-observation delivery loss.
- For generated group IDs, save initial MLS state and its staged founding Add in one transaction. Chat-list projection skips preview lookups only when the timeline is empty. The group, Welcomes, and chat-list row are still durable before a successful detailed create returns.
- Group creation and invitations skip unused KeyPackage selection after multi-author reads and avoid saving the same relay lists twice. The lookup rechecks replacements and deletions before returning devices. An eviction marker that lost its deletion target can block a cache write without blocking a fresh relay result. Relay coverage is unchanged.
- Hosts can register up to 64 usage event schemas. Adding schemas still requires a new usage-sharing choice.
- During group creation and member adds, fresh KeyPackage lookups batch evidence writes from multi-author replies before checking each author separately. Replies with future-dated evidence still check timestamps per author. Evidence retention, relay queries, and final freshness checks are unchanged.
- Reuse KeyPackage validation for identical events during one directory lookup. Final selection still checks expiry and the latest replacement and deletion evidence.
- Scope `ReadState` dirtying per recovery runner turn and coalesce plain staged delivery checkpoints in `admit_staged` to eliminate unnecessary full account read-state rebuilds and per-message checkpoint writes during recovery.
- Tamed NIP-77 periodic history re-check amplification in the recovery runner (#3941):
  - Fresh debt catch-up units and newly observed `LiveBoundary`-only units seed a one-shot baseline completion timestamp (outside explicit repair) so they defer their first periodic re-check by one full interval instead of firing an immediate full-window NIP-77 comparison right after catch-up, while explicit repair still ensures and re-checks brand-new units (including routes joining mid-repair) and steady-state turns take zero SQLite write locks.
  - Post-cooldown NIP-77 re-checks after a relay cooldown longer than 1 hour now compare only `[cooldown_since - 15m, now]` while preserving the unit's full-pass deadline (so repeated scoped outage checks never postpone the 24-hour full pass, and already-overdue units promote directly to a full pass), while also preserving older in-progress resume points and already-due full passes.
  - Raised the steady-state healthy periodic NIP-77 re-check interval (`RUNNER_RECHECK_INTERVAL_SECS`) from 6 hours to 24 hours.
  - Reused one `Admission` instance across each `debt_turn` and `begin_turn` (spanning epoch-gap checks, fence recording, staging reclamation/admission, survey/planning, and trailing `live_fences`), invalidating cached snapshots only when underlying writes occur.
- Reuse relay connections within a member KeyPackage lookup. Each read still checks the same relays for fresh results. Once a request has been sent, a socket failure before EOSE leaves that read incomplete.
- Disable Nagle's algorithm on outbound relay WebSockets so consecutive Nostr requests do not wait behind earlier frames.
- Starting a chat, creating a group or inviting members no longer waits out a stalled relay once another relay has answered. A member's relay-list and KeyPackage reads stop one second after the first relay that returned records. The relay that did not answer counts as an incomplete read, never as proof that a KeyPackage is absent.
- Starting a chat, creating a group or inviting no longer asks a stalled relay for the member's relay list a second time. A relay that stalled during discovery and also appears in the member's relay list used to hold the lookup for another three seconds. The lookup still reports that read as incomplete.
- A group creation awaits nothing between writing its MLS state and making it canonical: the Welcome size check it runs is synchronous (mdk#3499).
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
- Updated `begin_recovery_unit_attempt` and `settle_recovery_unit_saturated` to seed newly created `account_recovery_units` rows with `recheck_completed_at_seconds = Some(now_seconds)` via `INSERT OR IGNORE`, while explicit re-check paths (`settle_recovery_recheck`, `record_recovery_recheck`) continue inserting `NULL`.
- Updated `make_recovery_recheck_due` to create a missing `(route, relay)` row with `recheck_completed_at_seconds = NULL` when `relay` is named, and to preserve `recheck_completed_at_seconds` when `from_seconds` is `Some(_)` so completing a scoped pass keeps the full-pass deadline intact.
- Scoped post-cooldown re-check re-arming (`cooldown_ended_tx`) to `[cooldown_since - recheck_cooldown_skew_seconds, now]` while preserving `recheck_completed_at_seconds` on not-yet-overdue units (so completing scoped passes in `record_recovery_recheck` never postpones the next full periodic pass), promoting already-overdue units directly to `(NULL, NULL)`, and preserving older in-progress resume positions (`MIN(recheck_position_seconds, from)`) and already-due full passes (`(NULL, NULL)`).
- Probing `Broken` units (`state = Broken`, `probe = 1`) that settle `Unreachable` or `RateLimited` now re-park under the same park revision and increment `backoff_step` (alongside updating relay `unreachable_streak` / cooldown) so permanently offline or rate-limiting relays hit `max_broken_probes` instead of probing indefinitely, while `Unanswered` and `LocalFailure` continue preserving the probe grant.
- Reduce database-open migration queries, secret-buffer and checkpoint copies, and repeated work in chat lists, directory search, receipt cleanup, and timeline reads and rebuilds. Clean OpenMLS stores skip legacy-key probes while retaining legacy import and rollback compatibility.
- Replaced per-unit point query loops in `SqliteAppStorage::recovery_unit_debts` and `SqliteAppStorage::recovery_recheck_owed_seconds` with constant-count bulk scans joined in memory, eliminating hundreds of per-survey SQLite statements on multi-group accounts.
- Route pure UI read queries (chat list, timeline windows, attachment history, search, and emoji/sticker pickers) on file-backed WAL account databases through a dedicated read-only SQLite connection (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`) that closes before the read-write checkpoint on shutdown, avoiding lock contention with writes and compaction while preserving same-thread read-your-own-writes inside transactions.
- `canonical_event_id` streams its canonical JSON preimage into SHA-256 instead of building a `serde_json::Value`; ids are unchanged.

### Fixed

- Persist device-link Welcome-wait cancellation in an owner-only account-directory marker before withdrawing the engine expectation so a SQLite withdrawal failure or restart replays the cancellation before admitting any Welcome, and allow cancelling a surviving unjoined Welcome wait after restart.
- Wiping an account whose independent keychain or SQLCipher database credential deletion fails after the directory wipe commits now persists an owner-only cleanup journal under `.pending-credential-cleanups/` and retries it automatically on exclusive app startup or subsequent `AccountHome` mutations once the credential store is available, instead of stranding the credential and blocking later re-import.
- An account could stop sending and receiving after a send met its acknowledgement quorum while a second relay was
  still answering: that relay's send, set aside to finish in the background, was not polled until the account worker
  finished its current work, yet it kept its place in a lock the relay plane shares with every later publish and with
  incoming routing. The next publish in the same work waited behind it for good. A relay send set aside this way
  now runs as a task of its own from that moment.
- On Linux and Android, direct relay connections request immediate TCP acknowledgments to reduce stalls between reply frames. Relay coverage rules are unchanged.
- Quiesce background `#h` offline-gap sweeps, periodic and post-cooldown NIP-77 re-checks, live `#h` frame fences, and `catching_up` status for parked (`exhausted = 1` / `NeedsDeepRepair`) and user-dismissed (`retired = 1`) `EpochGap` groups while `local_epoch <= stalled_epoch`, keeping `Inbox` replacement Welcomes and live `#h` Commits active so explicit `repair_full_history` unparks `exhausted = 1` and advancing `local_epoch > stalled_epoch` automatically resumes `#h` recovery.
- Clear orphaned `Broken` unit state during retention pruning once all `PARKED_SPAN` rows expire past the retention floor so units stop firing phantom probes on empty debt.
- Hold the final exhausting epoch-gap recovery visit open for up to one `backoff_cap_seconds` interval while a required relay with servable debt in the visit window is in transient cooldown instead of parking `NeedsDeepRepair` prematurely, while still letting an answered final visit park once that bound elapses so a permanently unreachable sibling relay cannot wedge recovery indefinitely, keeping non-final visits advancing on healthy relays, and scoping pursuit checks to `[since, ceiling]`.
- Clamp periodic NIP-77 history re-checks (`recheck::survey`, `recheck::owed`, and `recheck::begin`) to a Welcome-joined copy's non-retiring `welcome_floor` (computed dynamically from `local_copy_welcome_created_at` against `now` when `welcome <= now`) so periodic re-checks skip pre-Welcome history without writing `BeforeThisCopy` retirements, preserving full-window explicit Deep Repair and keeping `EpochGap`, loss, and clock-skewed post-Welcome commits recoverable.
- Stop discarding clean authenticated sweep pages and issuing a third identical `REQ` in `transport-nostr-adapter` when a pre-AUTH refusal returned zero events.
- Bound NIP-77 over-budget narrowing in `transport-nostr-adapter` using strided timestamp-guidance probes, Zeno-tail early stops, and direct uncertified fallback at the narrowing cap so clustered bursts no longer trigger binary-search request storms while preserving `NoFalseCertification`.
- `fs-private` and the Hermes plugin diagnostics socket now use compact `.s.<...>` staging paths when binding private Unix domain sockets, avoiding `sun_path` length errors on macOS and under long `TMPDIR` or home directories.
- `upload_media_with_client_token` and `upload_media_files_with_client_token` with `send = true` now reject an
  already-bound, rejected, or concurrently in-flight `client_token` before staging bytes or uploading to Blossom,
  preventing redundant Blossom uploads on retries that would otherwise fail post-upload admission.
- Stop sibling app-storage SQLite writes from wiping `MlsGroupCache` and `PastPeelContextCache` on every event by tracking committed writes to `openmls_values`, `cgka_groups`, `cgka_group_snapshots`, and `cgka_group_state_checkpoints` via `cgka_openmls_write_epoch` instead of invalidating on database-wide `PRAGMA data_version`.
- Scope multi-`#h` quiet-sweep batch saturation cooldowns to the busy route units that contributed events to a saturated reply so quiet groups on the same relay keep batching, while retaining relay-wide suppression for relay-level non-rate-limit `CLOSED` rejections.
- Allow NIP-77 debt comparison (`compare::plan_debt`) when a debt window starts before `inventory.since` as long as local inventory holds events in the owed ranges, avoiding full raw sweeps over already-seen history.
- Persist bounded post-restart deferred-peel lifecycle normalization slices inside one SQLite transaction instead of separate autocommit writes per deferred row.
- Stop the 15-second `AccountWorker` recovery wake loop while non-terminal epoch-gap recovery sleeps in durable runner backoff.
- A message send no longer waits for the account to decode every Welcome it still retains. Before answering, the
  read-state publish after a send listed every stored transport fanout, gift-wrapped Welcome events included, and
  kept only those of a group; after it, working out when maintenance was next due decoded them all again for their
  retry times. On a 36-group account in the large-account recovery scorecard, each cost about 60 ms per send. The
  publish now reads only group fanouts, and fanouts keep their retry schedule in a column of its own (migration 0237),
  so the median send there fell from 96 ms to 35 ms and the maintenance read from 61 ms to 4 ms (mdk#3952).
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
- Re-arm orphaned `Broken` units (`state = 1`) back to `Active` inside `prune_spans_tx` once retention pruning deletes their last remaining `PARKED_SPAN` row, eliminating phantom timed probes on empty debt.
- `reject_unsafe_group_avatar_contact_url` now rejects non-`https` URL schemes before checking the target host.
- Validated serialized `OutboundFanout` target arrays on deserialization (`target_statuses` matching `endpoints.len()` and non-empty metadata vectors matching length) so corrupt rows fail deserialization rather than panicking later on out-of-bounds access.

### Security

- Removed baked-in `MARMOT_AGENT_DEV_ALLOW_ANY_INVITES=1` and `MARMOT_AGENT_DEBUG_CONTROLS=1` defaults from `Dockerfile.openclaw-marmot`, `docker-compose.yml` phone-test services, and the Hermes container entrypoint; container entrypoints now seed `MARMOT_WELCOMER_ALLOWLIST` and enforce fail-closed allowlists by default.
- Enforced `loopback_only_relay_endpoints` across transport, discovery, publish, NIP-11, and NIP-46 remote-signer relay-safety checks when `AgentConnector` runs with `--dev-allow-any-invites` or `--debug-controls`, and blocked adding non-loopback account relays or creating groups with non-loopback relays while those modes are active.

## Binding surface delta

- **Baseline:** `v0.20.0` (`7b5f842689ba62a9554a6bde7652249f94a94666`)
- **Target:** `4fca0df00654826734fdfb8bcce3fa8af8725f41` (classified `minor`, target `0.21.0`)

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
- `crates/storage-sqlite/src/base/migrations/0236_recovery_route_pacing.rs`
- `crates/storage-sqlite/src/base/migrations/0237_transport_fanout_schedule.rs`
