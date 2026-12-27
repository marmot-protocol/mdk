# Changelog

Unreleased entries wait as fragment files in `changelog.d/` until a release folds them in here.

## 0.25.0 - 2026-12-27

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

### Changed

- Muted chats now suppress direct mention notifications as well. Mutes sync across linked devices. Clearing a mute or letting it expire restores each device's own mode. Pending group invites still notify.
- Persist parsed NIP-11 relay capability documents for root-path public relay URLs (including `payment_required`, `restricted_writes`, `max_event_tags`, `created_at_lower_limit`, bounded `supported_nips`, sanitized `name`/`software`/`version`, and negative `Unavailable`/`Malformed` outcomes) and runtime-learned `TooLarge` / `pow:` bounds in `shared.sqlite3` (`relay_nip11_cache`), lazily hydrated on warming, capability inspection, and `> 64 KiB` lookups; apply learned `TooLarge` upper bounds to tighten `> 64 KiB` publish and preflight admission without weakening unknown-limit safeguards, and add bounded proactive NIP-11 warming (`#4637`).
- `nostr-directory`: `DirectoryCache` (`app-cache.sqlite3`) now opens in bounded WAL mode (`PRAGMA journal_mode = WAL`, `PRAGMA synchronous = NORMAL`, `PRAGMA wal_autocheckpoint = 250`, `PRAGMA journal_size_limit = 1048576`), matching `SqliteSharedStorage` (`shared.sqlite3`) to avoid per-write rollback-journal fsyncs on directory, preview, availability, and relay-health cache updates.
- Lower `RATCHET_TREE_INLINE_THRESHOLD_BYTES` from 1 MiB to 64 KiB so `0xF2E1`-capable Welcomes above 64 KiB — including both post-quantum (`0x0020`) groups / `ReInit` Phase 2 successors and ordinary `0x0001` groups of modest size (typically four or more members with `0x8011` account-identity proofs) — deliver their ratchet tree via Blossom when upload endpoints are configured, falling back to inline on upload failure only when every eligible target relay explicitly advertises room.
- Unify out-of-band ratchet-tree delivery across all five Welcome producers (founding create, direct/plan invites, engine-drained queued `Invite` and `AddOwnAccountDevices` commits, `ReInit` Phase 2, and direct `AddOwnAccountDevices`) inside `marmot-session` via an injected `RatchetTreeBlobUploader` trait, replacing duplicated app-layer threshold/upload paths.
- Session-level callers requesting `OutboundRatchetTreeMode::ExternalReference` for `Invite` or empty-forwarded `AddOwnAccountDevices` while a group is unsettled now receive `SendResult::Queued` instead of an immediate `InvalidTransition` error (without an injected uploader, the queued intent drains inline and falls through normal relay size refusal checks).

### Removed

- Removed dead experiments (`experiments/relay-backend-probe`), historical/superseded architecture plans and reviews, abandoned CI measurement/experiment workflows, dead Odin install steps and markdown benchmark harnesses, `marmot-c/examples/nip46_smoke.rs`, unused simulator/campaign-runner tooling (`scenario_authoring`, `reference_subject`, `failure_corpus`, unbacked `VirtualMachine` backend), and redundant SQL DDL / repetitive seed bloat in `fuzz/`.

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

## 0.24.0 - 2026-12-17

### Breaking changes

- Added account-database schema migration `0251_app_group_reinit_continuity`, creating the `app_group_reinit_continuity` ledger and `app_group_reinit_detached` local-detach tombstone table, suppressing superseded predecessor rows in `chat_list_rows` (`list_scope = 3`, `list_unread = 0`), marking un-stitched `reinitialized != 0` rows (`list_scope = 2`), and refusing schema downgrade below version 251 (`Part of #3976`).
- Added required `reinitialized: bool` field to `storage_sqlite::StoredAccountGroupState` (`Part of #3976`).
- **Backups taken after a `ReInit` need this version to restore (`marmot-app`)**: a backup whose chats include a group a `ReInit` replaced writes a version 2 index that older versions refuse to restore. Backups without `ReInit` keep the version 1 format (`Part of #3976`).
- Added account-database schema migration `0248_group_reinit_lineage`, creating `cgka_group_reinit_lineage` and backfilling existing non-device `ReInit` pairs with durable verified-completion evidence and verified successor ciphersuites. Older binaries refuse schema version 248; schema downgrade is not supported (`Part of #3976`).
- Added required `GroupStorage` protocol-lineage methods (`record_group_reinit_lineage`, `reinit_successor`, `list_group_reinit_lineage`), `GroupReInitLineageEdge`, and `GroupAuthorityFacts.reinitialized` (`Part of #3976`).
- `marmot_app::MarmotAppConfig`: added `reinit_auto_upgrade_tiers: ReInitAutoUpgradeTiers` (re-exported from `marmot-session`), which selects the chats a device upgrades on its own: 1:1 direct messages and multi-member groups, both on by default. Struct literals must set it; `with_reinit_auto_upgrade_tiers` sets it on a built config (`Part of #3976`).
- `cgka_traits::maintenance`: added serde-defaulted `reinit_auto_upgrade: Option<ReInitAutoUpgrade>` to `GroupMaintenanceState` (a non-`#[non_exhaustive]` struct), plus `ReInitAutoUpgrade`, `ReInitAutoUpgradeStep`, and `ReInitAutoUpgradeRequest`; downstream struct literals must set the field (`Part of #3976`).
- `marmot_session::MaintenanceTiming`: added `reinit_auto_upgrade_delay_max: Duration` (15 minutes by default, zero in `MaintenanceTiming::immediate()`); struct literals must set it (`Part of #3976`).
- **Protocol types (`cgka-traits`, `cgka-engine`)**: Added `GroupReInitLineage.reinit_welcome_verified: bool` (`#[serde(default)]`) populated only on authenticated Epoch-1 `ReInit` and verified `kind 461` sibling Welcomes (`Part of #3976`).
- **SQLite schema & app storage (`storage-sqlite`)**: Added migration `0250_account_groups_reinitialized` (`account_groups.reinitialized` with historical backfill and push table retirement) and added required field `reinitialized: bool` to `StoredAccountGroup` and `ConversationAccountSnapshot` (`Part of #3976`).
- **App lifecycle (`marmot-app`)**: Added `AppGroupRecord.reinitialized: bool`, `AppGroupLifecycleState::Reinitialized` (removing the prior `Disbanded` fallback for `cgka_traits::GroupLifecycleState::Reinitialized`), and corresponding UniFFI (`AppGroupRecordFfi.reinitialized`, `GroupLifecycleStateFfi::Reinitialized`) and C ABI (`MarmotAppGroupRecord.reinitialized`, `MarmotGroupLifecycleState::Reinitialized`) types (`Part of #3976`).
- Added `lineage_hop_index: u32` (`#[serde(default)]`) to `storage_sqlite::TimelineMessageRecord` so `canonical_order_key()` preserves hop-shifted chronology when returned records stamp `group_id_hex` to the lineage head (`Part of #3976`).
- `AppError` and `MarmotKitError` gain `PeerPqKeyUnconfirmed` (C `MARMOT_STATUS_PEER_PQ_KEY_UNCONFIRMED = 138`), and `MarmotAppEvent` and `MarmotEventFfi` gain `PeerPqKeyAlertsChanged` (C `MARMOT_EVENT_PEER_PQ_KEY_ALERTS_CHANGED`). Handle them in exhaustive matches (#4157).
- Added account database migration `0254_peer_pq_key_pins` (`peer_pq_key_pins`, `peer_pq_key_alerts`, `group_leaf_pq_keys`, `group_pq_key_scans`), advancing the SQLite schema version to 254; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`).
- Add public field `account_identity_proofs_v3: BTreeMap<u16, Vec<u8>>` to `cgka_traits::storage::AccountDeviceSignerBinding` (`crates/traits/src/storage.rs`) to persist per-ciphersuite hybrid PQ (`0x8011`) proofs. Existing serialized records remain backward-compatible via `#[serde(default)]`, while Rust callers constructing `AccountDeviceSignerBinding` with struct literals must include the new field or switch to `AccountDeviceSignerBinding::new(marmot_identity)`.
- `marmot_app::ExternalAccountSigner` now also requires `AccountIdentityProofV3ClassicalSigner`: a Rust external signer must sign the local, never-published `kind 490` event behind each `0x8011` account identity proof. The UniFFI `ExternalAccountSignerFfi` and NIP-46 signers already do this through `sign_event`; a signer that allowlists event kinds must allow `kind 490` alongside `kind 450`.
- Added account database migration `0252_push_v2_state` (`push_server_kem_configs`, `group_push_tokens_v2`, `group_push_token_tombstones_v2`), advancing SQLite schema version to 252; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`).
- `marmot-app`: `MarmotAppConfig` gains the public field `require_push_v2_only`; struct literals must set it or use `..Default::default()`.
- `marmot-app`: groups that require `0x8011`, use a post-quantum ciphersuite, or run under `require_push_v2_only` reject inbound `marmot-push-v1` gossip and stop publishing v1 push records.
- `marmot-app`: every leaf now advertises `0x8013` and `0xf2e3`, so existing groups schedule one leaf-refresh SelfUpdate after upgrade and after each Welcome join.
- `cgka-engine`: removed `CgkaEngine::complete_reinit_phase2_with_ratchet_tree_mode`. `complete_reinit_phase2` builds Phase 2 with the ratchet tree inline; a tree by reference is staged with `prepare_reinit_phase2_reference`, uploaded by the caller, and committed with `commit_prepared_reinit_phase2` (or dropped with `abort_prepared_reinit_phase2`) (#4191).
- `cgka-conformance-simulator`: `HarnessClient::publish_reinit_welcomes` takes the `ReInitPhase2Output`, so it can release the Welcomes' ratchet-tree reference (#4191).
- `cgka-traits`: `ReInitAutoUpgrade` has a new `undeliverable: Option<ReInitPhase2Undeliverable>` field, the reason its last due Commit was held; struct literals must set it (#4199).
- `MarkdownInlineFfi::Link` and `MarkdownInlineFfi::Autolink` gained a required `verdict: MarkdownLinkVerdictFfi`
  field, and the C `MarmotMarkdownInline` `Link` and `Autolink` tags end with an owned `MarmotMarkdownLinkVerdict *`
  `verdict`, which changes the inline union stride. Regenerate bindings and rebuild against the matching header
  (#4222).
- `cgka-engine`: `RatchetTreeFetchInspection::Ready` gained `reinit_predecessor`, the group a `ReInit` Welcome succeeds
  (#4224).
- **Fetches for a blocked account are refused at the network call (`marmot-app`, `marmot-uniffi`, `marmot-c`)**: `Marmot::download_media` (C `marmot_download_media`) takes a required `message_id_hex`, the message that carries the reference, and fails with the new `MarmotKitError::HeldForBlockedAccount` (C `MARMOT_STATUS_HELD_FOR_BLOCKED_ACCOUNT` = 139) while the account blocks its sender; a message no hop of the chat stores, or whose tags do not carry the reference, is `MediaUnfetchable`. The block list is read right before each fetch starts; a fetch already running when the block lands may finish. `Marmot::download_profile_image` (C `marmot_download_profile_image`) takes the viewing `account_ref` and the `profile_account_id_hex` whose kind:0 carried the URL, and fails with `HeldForBlockedAccount` while that account is blocked. Rust: `MarmotAppRuntime::download_media` takes `message_id_hex: Option<&str>` (`None`, the agent connector's case, finds the message by the reference's ciphertext in the chat's attachment history and fails closed when none carries it), `MarmotAppRuntime::download_profile_image` replaces the free `marmot_app::download_profile_image`, and `AppError` gains `HeldForBlockedAccount` (`Fixes #4230`).
- **A blocked account's avatars are not fetched, whatever the host asks (`storage-sqlite`, `marmot-uniffi`, `marmot-c`)**: a blocked member's own picture and a direct chat's whose peer is blocked are skipped by the avatar claim and work schedule, which read the block list when a fetch would start, so a `request_avatar_assets` call made before or after the block no longer fetches or refreshes them. Their asset reports the new `AvatarAcquisitionStateFfi::HeldForBlockedAccount` (C `MARMOT_AVATAR_ACQUISITION_STATE_HELD_FOR_BLOCKED_ACCOUNT`); bytes already held still read. Unblocking re-admits retained work and re-queues chat avatars; a member's own avatar is fetched again once the host requests it (`Fixes #4230`).
- `cgka_engine::Engine::measure_reinit_phase2_before_commit` and `marmot_session::AccountDeviceSession::measure_reinit_phase2_before_commit` take the `ReInitAccountProofTransition` the Commit will use, and `AccountDeviceSession::prepare_reinit_commit` takes it too, so a measurement matches the Commit it precedes (#4235).
- `marmot-app`: `MarmotDeployment` gains the public field `push_server_kems: Vec<PushServerKem>`; struct literals must set it or use `..MarmotDeployment::neutral()` (`#4236`).
- `DeviceLinkPromptState`, `DeviceLinkPromptStateFfi` and C `MarmotDeviceLinkPromptState` gain `UpdateNewDevice` and `UpdateThisDevice`. `DeviceLinkEndReason`, `DeviceLinkEndReasonFfi` and C `MarmotDeviceLinkEndReason` gain `UpdateOtherDevice`. The C variants are appended, so rebuild C hosts against the matching header and library. Exhaustive `match`, `when` and `switch` callers must handle them (#4237).
- `cgka_engine::wire_format::application_message_len` (re-exported as `cgka_engine::application_message_len` and `marmot_session::application_message_len`) takes the group's ciphersuite first, so a post-quantum group's ML-DSA-44 signature is counted (#4238).
- `cgka_traits::group_recovery::MAX_GROUP_RECOVERY_KEY_PACKAGE_BYTES` is 32 KiB (was 16 KiB): a post-quantum KeyPackage from a device in an account's device group is 16,404 bytes. A peer on an older release still refuses a recovery grant that carries one (#4238).
- `marmot_forensics::AuditGroupContext` adds `ciphersuite: Option<u16>`. The struct is not `#[non_exhaustive]`, so
  Rust callers that build it with a struct literal add the field or `..Default::default()` (#4239).
- Added account database migration `0256_leaf_pq_key_incarnation` (`group_leaf_pq_keys.incarnation_epoch`), advancing the SQLite schema version to 256; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`).
- `UnrecognizedSignIn`, `UnrecognizedSignInFfi` and C `MarmotUnrecognizedSignIn` gain `other_pq_key` (appended; rebuild C hosts against the matching header and library) (#4241).
- Added account database migration `0255_sign_in_pq_key` (`account_sign_ins.pq_key_hash`), advancing the SQLite schema version to 255; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`).
- Added account database migration `0257_leaf_pq_key_held` (`group_leaf_pq_keys.held`, `group_leaf_pq_keys.signature_key_hash`), advancing the SQLite schema version to 257; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`).
- `cgka_engine::GroupLeafPqKeyInfo` (re-exported by `marmot-session`) gains `signature_key`, the leaf's MLS signature public key, and `storage_sqlite::PeerPqKeyLeaf` gains `signature_key_hash`; code that builds either with a struct literal must set the new field.
- `EngineBuilder::account_identity_proof_v3_only` no longer issues KeyPackages: every current-profile KeyPackage must carry a `0x8009` proof, so building one on such an engine fails with `EngineError::InvalidAccountIdentityProof`. Its v3-only leaves are unchanged. Keep a `0x8009` signer (`account_identity_proof_signer`) on any engine that publishes or offers KeyPackages (#4291).
- `MarmotAppEvent`, `MarmotEventFfi`, and `MarmotEvent` (`MarmotEvent_Tag`) gain `PendingExternalTreeInvitesChanged` (`#4312`). Exhaustive matches in Rust, Swift, and Kotlin must handle the new variant; in C, `MARMOT_EVENT_PENDING_EXTERNAL_TREE_INVITES_CHANGED` is appended at the end of `MarmotEvent_Tag` so existing tag values do not shift, and consumers must regenerate `marmot.h` and use the matching library.
- `storage-sqlite`: migration `0259_external_tree_invite_consent` adds `awaiting_consent` to `held_ratchet_tree_welcomes` and bumps the account database schema version to 259 (older binaries refuse upgraded databases; schema downgrade is not supported), and `HeldRatchetTreeWelcome` gains `pub awaiting_consent: bool`.
- `cgka-engine`: `RatchetTreeFetchInspection::Ready` gains `unverified_group_name` and `unverified_group_description`.
- `storage-sqlite` advances account schema version to `264` (`0264_binary_group_fanout_records`) to gate the new binary record envelopes (`MDKGR` v1, `MDKTF` v1, `MDKS` v3, `MDKPQRW` v1). Existing `0.23.0` and `0.24.0-rc.*` databases upgrade transparently on open without rewriting legacy rows, while older `0.24.0-rc.*` binaries capped at schema `263` refuse to open upgraded databases with `UnsupportedSchemaVersion`.
- **OpenMLS value encoding v3 (`storage-sqlite`)**: added no-op schema migration `0263_openmls_values_v3` so older binaries without the v3 decoder refuse to open upgraded databases cleanly (`StorageError::UnsupportedSchemaVersion`) rather than misreading `[0x00, 0x03]` rows. Downgrading a database after opening it on this release is unsupported; upgrading existing databases is automatic and lazy without rewriting tables (Part of `#4414`).
- `cgka-engine`: `RatchetTreeFetchInspection::Ready` gained `reinit_predecessor_blob_endpoints`, carrying the predecessor
  group's authenticated `encrypted-media.v2` `blossom-v1` `default_blob_endpoints` preserved on its settled `ReInit`
  tombstone (#4432).
- Added account-database schema migration `0262_app_event_content_scrubbed` (`app_events.content_scrubbed`), advancing the SQLite schema version to 262; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`) (#4433).
- `storage_sqlite::RetentionExpiryScan` gains `prunable_expired_rows: bool` to distinguish groups with eligible read expired rows from groups holding only unread expired rows; callers constructing `RetentionExpiryScan` with a struct literal must set the new field (#4433).
- Added account database migration `0258_peer_pq_key_pin_sets` (`peer_pq_key_pins` keyed by account and key, with `superseded`), advancing the SQLite schema version to 258; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`). Each existing pin becomes its account's only pinned key.
- `storage_sqlite::SqliteAppStorage::peer_pq_key_pin` is replaced by `peer_pq_key_pins`, which returns every key pinned for the account.
- `MarmotAttachmentTransferStatus` in the C ABI gains `has_policy_block_reason` and `policy_block_reason` fields (changing the struct layout; rebuild C/Swift callers against the regenerated `marmot.h` and matching library).
- `AvatarAcquisitionState`, `AvatarAcquisitionStateFfi`, and `MarmotAvatarAcquisitionState` gain the `HeldForPolicy` variant (exhaustive `switch` / `when` matches in Swift, Kotlin, and C must handle it).
- Public Rust structs `AttachmentTransferStatus` (`policy_block_reason`) and `AttachmentTransferFrame` (`row_senders`) gain new fields.
- `NativeAutomatic` mode now enforces the durable `AutomaticFetchPolicy` matrix instead of downloading every received attachment unconditionally; defaults are `images = Always`, `audio = Always`, `videos = UnmeteredOnly`, `files = Never`, `remote_avatars = Always`, `sender_audience = AllMembers`, and `host_policy = TrustedServersOnly`.
- Automatic event-preview refreshes in `nostr-directory` now drop both sender-supplied relay hints and author-advertised NIP-65 write relays, querying only configured directory relays and discovery indexers (events hosted only on external author relays now resolve to `Missing`).
- `RelayTelemetryExporter::export_once_with_app_performance` with `Some(snapshot)` now omits app and runtime histogram OTLP sums (and a non-empty snapshot baseline keeps sums omitted for that collection period) because snapshots only carry rounded millisecond sums. Callers exporting app or runtime histograms directly should switch to `RelayTelemetryExporter::export_once_with_app_performance_recorder` to keep exact sums.
- Extended exhaustive public `cgka-traits` and `marmot-app` types (`EngineError::WelcomeAuthorBlocked`, `PeelerError::{NotAddressedToThisDevice, LegacyWelcomeRejected, Storage}`, `PeeledContent::Welcome::pq_welcome`, `WelcomeMetadata::pq_wrap`, `WelcomeMetadata::key_package_ref`, `KeyPackageMetadata::welcome_wrap_key`, `Group::local_copy_welcome_created_at_is_lower_bound`, `DeferredReInitWelcome::pq_welcome`, and `MarmotAppConfig::welcome_receive_policy`) and `KeyPackageBundleStorage` / `WelcomeWrapKeySource` / `WelcomeAuthorBlockChecker` for post-quantum Welcome wrapping (#4158).
- Removed `wn-agent` (`crates/agent-connector`), `crates/agent-control`, and all host integrations and installers (`integrations/*`, Hermes/OpenClaw plugins, terminal harnesses, and the `wn-agent-v*` release track). Agent integrations have moved to [Marmot Agents](https://github.com/marmot-protocol/marmot-agents); previously published `wn-agent-v*` releases remain archived on MDK's GitHub Releases page for historical reference.
- Replaced the unsalted `marmot_app::push_token_fingerprint(platform, token_bytes)` helper with `(group_id, member_id_hex)`-salted `push_token_fingerprint(group_id, member_id_hex, platform, token_bytes) -> Result<String, AppError>` and added account-salted `local_push_token_fingerprint(member_id_hex, platform, token_bytes)` for local registration handles. UniFFI and C ABI surfaces are unchanged.

### Added

- Added batched `Marmot::refresh_profiles(account_ref, account_id_hexes)` (and C ABI `marmot_refresh_profiles`) to refresh up to 100 kind:0 profiles in one batched relay lookup using MDK-selected relays for `account_ref` and return the refreshed `CachedIdentityProjectionFfi` rows in input order (`#3692`).
- Added SQLite `ReInit` continuity stitching and state carry-over (`stitch_all_pending_reinit_continuity`, `ensure_hidden_reinit_predecessor_for_import`) across archive, pin order, notification settings, drafts + file-backed attachments, read markers/anchors, and small-state items (`Part of #3976`).
- Updated SQLite chat-list queries, filters, unread/mention reconciliation, small-state sync, revisioned drafts, local submission lookup, and stitched wipe/forget handling (`cross/wipe.rs`) to operate seamlessly across multi-hop `ReInit` chains while preserving durable anti-rollback lineage guards and preventing deleted predecessors from re-stitching (`Part of #3976`).
- **SQLite `ReInit` lineage query & origin APIs (`storage-sqlite`)**: Exported `AppReInitContinuityEdge` and added public `SqliteAppStorage::{resolve_reinit_lineage_head_hex, resolve_reinit_lineage_head_hex_rw, reinit_lineage_chain_hex, list_reinit_continuity_edges, message_origin_group_id_hex}` helpers so app/runtime callers resolve multi-hop `ReInit` heads and encrypted media source epochs without bypassing storage encapsulation (`Part of #3976`).
- **App `ReInit` continuity, `0x8010` capability advertisement & transparent resolution (`marmot-app`)**: Advertised `GROUP_REINIT_COMPONENT_ID` (`0x8010`) in default KeyPackage capabilities, wired automatic multi-hop stitching and archival carry-over (`stitch_reinit_continuity_and_sync`) into open/sync/checkpoint paths, updated `ReadState` and `MarmotAppRuntime` worker/window/subscription/local-submission paths to follow `ReInit` lineage heads transparently, rejected stale pre-reinit queued submissions, and resolved cross-hop encrypted media secrets by origin group (`Part of #3976`).
- Persisted authenticated non-device `predecessor_group_id -> successor_group_id` `ReInit` lineage edges in `storage-sqlite` and `cgka-engine` upon OpenMLS-verified `ReInit` + resumption PSK + `0x8010` validation, retaining edges across terminal local wipe and successor forget as a durable anti-rollback guard against stale Welcomes (`Part of #3976`).
- **Automatic post-quantum upgrade in the app runtime (`marmot-app`)**: devices configured for a post-quantum ciphersuite (the `supported_ciphersuites` gate, #3973) now move their direct messages and groups to it automatically through a staged `ReInit`. The upgrade's `kind 462` requests and `kind 463` offers never appear as messages, chat-list previews, unread counts or notifications, and apps cannot send them as custom kinds (`Part of #3976`).
- `marmot_session::reinit_upgrade_target`, and the `KIND_REINIT_KEY_PACKAGE_REQUEST` and `KIND_REINIT_KEY_PACKAGE_OFFER` re-exports (`Part of #3976`).
- **Automatic `ReInit` ciphersuite upgrade (`marmot-session`)**: an admin device upgrades an eligible non-device group to the strongest ciphersuite it is configured for once every leaf advertises it. After a random delay it sends a `kind 462` request; after a fresh delay, once every other leaf holds a valid `kind 463` offer, it commits the `ReInit`; once that settles, the primary creator completes Phase 2 and publishes the `G_new` Welcomes. The countdown is stored in the group's maintenance record, so it survives restart. It is cancelled or restarted when membership, capabilities, or offers change. Members answer a `kind 462` on their own. Off by default: `AccountDeviceRuntime::set_reinit_auto_upgrade_tiers` turns on 1:1 direct messages and multi-member groups separately (`ReInitAutoUpgradeTiers`). A device configured only for `0x0001` (the #3973 gate) never upgrades (`Part of #3976`).
- `cgka_engine::Engine::reinit_phase2_owed_group_ids` lists the settled `ReInit` predecessors whose Phase 2 this device still owes as primary creator (`Part of #3976`).
- **Automatic push rotation & linked-sibling `ReInit` auto-accept (`marmot-app`)**: Retired push registration queues, gossip state, and per-group token rows on reinitialized predecessors while scheduling fresh `SignedRecord` shares for verified `ReInit` successors, and automatically cleared `pending_confirmation` for verified `ReInit` Welcomes on already accepted, un-declined, non-deleted predecessors (`Part of #3976`).
- **`wn-cli`**: Reported `reinitialized` state and boolean flag in group disband status JSON (`Part of #3976`).
- Extended SQLite timeline queries, window opening/anchor recovery, edits, reactions, poll tallies/vote pages, moderation removals/reports, agent items, cache rebuilds, post-stitch cross-hop reprojection (`reproject_stitched_chain_if_needed_tx`), and `account_projection` (`GROUP_STANDING_COLUMNS`, hidden stub suppression, visible `app_messages`, and insert-order continuity) to span stitched multi-hop `ReInit` lineage chains (`Part of #3976`).
- Peer post-quantum key pinning (closes #4157): each device pins a peer account to every `ML-DSA-44` key it verifies for it together on first contact, from one KeyPackage selection it invites or the leaves of one group it joins. A later KeyPackage with a key outside that set, or without `0x8011` while the account has pinned keys, is not used to invite (an account left with none reports `InvalidKeyPackage`); an invite whose group holds such a leaf stays pending, and `accept_group_invite` fails with `PeerPqKeyUnconfirmed`, until the user confirms the key; a Commit that adds or replaces such a leaf applies and raises an alert. `peer_pq_key_alerts`, `confirm_peer_pq_key` and `dismiss_peer_pq_key_alert` (UniFFI and C too) list and answer the alerts. A peer's devices share one key once linked over a post-quantum device group (#4174); a device that never links, or links over a classical one, keeps its own key and counts as a key change unless that key was verified together on first contact: its KeyPackages are left out of invites and its leaves raise alerts.
- Add core protocol and engine support for `account-identity-proof-v3` (`0x8011`, `marmot.member.account-identity-proof.v3`) in `cgka-traits` and `cgka-engine`: canonical `AccountIdentityProofV3` / `AccountIdentityProofV3TBS` wire codecs, local `kind 490` NIP-01 proof event construction/verification, Pure FIPS 204 ML-DSA-44 signing/verification, additive `EngineBuilder` / `Engine::enable_account_identity_proof_v3` APIs, `{0x8009, 0x8011}` capability negotiation and anti-downgrade validation, and `ReInit` `0x8011` preservation and offer verification against `ReInit.extensions` (`default_group_components()` and default `EngineBuilder` remain on `{0x8009}` until PR 3.1b; Part of #4157).
- Each account now holds an account-level `ML-DSA-44` keypair from an independent 256-bit OS-CSPRNG seed (never derived from the `nsec`). The seed lives only in the account's secret store (Keychain, platform secure storage, or the local file store) and is removed with the account; if the store loses it, the next open mints a new one. Published `kind 30443` KeyPackages and new leaves carry both `0x8009` and `0x8011`, for local and external-signer accounts; an engine with no `0x8011` signer configured no longer advertises `0x8011` (Part of #4157).
- Group creation picks a ciphersuite and account-proof set that every founding device covers.
- A new classical-suite chat whose founding members all carry both proofs keeps requiring `0x8009`, so push v1 and push v2 both keep working (post-quantum-suite chats require `0x8011` and are push-v2-only); its leaves still carry `0x8011`, and an admin can require it later. A host that sets `MarmotAppConfig::require_push_v2_only` gets `0x8011`-only chats instead, with a warning when a founding member does not advertise `marmot-push-v2` (`0xf2e3`). An account's device group requires `0x8011` once every linked device carries it, so a device on an older version cannot be linked until it updates.
- Implemented **PR 3.3a** core primitives for `marmot-push-v2` and per-membership leaf instance binding (`marmot#460`, part of `marmot#413`, `#4159`):
  - `cgka-traits`: added `LEAF_INSTANCE_COMPONENT_ID` (`0x8013` / `marmot.member.leaf-instance.v1` / `LeafInstanceV1`), `PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE` (`0xf2e3` / `marmot.feature.push_notifications.v2`), `PushSignedRecordV2` canonical binary encoding, `record_digest_v2` (`SHA-256("marmot-push-record-digest-v2" || canonical_encode)`), and RFC 9420 §5.1.2 `SignContent` builder for label `"MarmotPushRecordV2"`.
  - `cgka-engine`: added `LeafNode[0x8013]` generation on founding leaves (Epoch 0 and ReInit Epoch 1), post-join `SelfUpdate` / upgrade leaf replacements, KeyPackage `0x8013`-data omission with `0x0001` advertisement, preservation across ordinary `Update` / `UpdatePath` rotations, strict prohibition in `GroupContext.app_components` required lists / `RequiredCapabilities`, anti-fork advisory tolerance on malformed `0x8013` data, and `Engine::{sign_push_record_v2, verify_push_record_v2, own_leaf_instance_id, member_leaf_instance_id, group_all_leaves_advertise_push_v2}` supporting both `0x0001` `Ed25519` and experimental `0x0020` `ML-DSA-44`.
  - `marmot-app`: added `EncryptedTokenV2` (`MLKEM768-X25519` `0x647a` / `HKDF-SHA384` / `ChaCha20Poly1305` HPKE Base Mode, fixed `2,170`-byte / `2,896`-char padded base64 layout) and strict `marmot-push-v2` wire codecs for kinds `446`, `447`, `448`, and `449` in `notifications::push_v2` (retaining runtime v2 gossip integration for PR 3.3b).
- Implemented **PR 3.3b** (`marmot-push-v2` runtime gossip, rollback-horizon tombstones, authenticated server KEM configuration, and additive bindings, closing `#4159`, `marmot#460`, part of `marmot#413`):
  - `cgka-engine`: added `CanonicalPushLeafV2`, `GroupPushV2Context`, and `Engine::group_push_v2_context`, a canonical ratchet-tree and convergence-policy snapshot of `0x8013` / `0xf2e3` / `signature_key` bindings and the rollback horizon.
  - `storage-sqlite`: added migration `0252_push_v2_state` storing authenticated `0x647a` (`MLKEM768-X25519`) server KEM keys, v2 push token records and signed removal tombstones with `inactive_since_epoch` rollback-horizon retention, branch-rewind reactivation, post-horizon purge, and stitched ReInit/forget/wipe cleanup.
  - `marmot-app`: added authenticated `set_push_server_kem_public_key`, `push_server_kem_config`, `upsert_and_share_push_registration_v2`, and `MarmotAppConfig::require_push_v2_only`; wired full v2 token gossip/announce/reshare/repair/removal (`447`/`448`/`449`), strict v2 trigger preference (`446`) without mixing v1/v2 chunks, coexistence v1 fallback & v1 retirement once all leaves advertise `0xf2e3`, `signature_key` rotation reconciliation, ReInit predecessor/successor continuity, and fail-closed `marmot-push-v1` anti-downgrade in `0x8011`, PQ ciphersuite, and `require_push_v2_only` groups.
  - `marmot-uniffi` & `marmot-c`: added additive `PushServerKemConfigFfi`, `Marmot::{push_server_kem_config, set_push_server_kem_public_key, upsert_push_registration_v2}`, `MarmotPushServerKemConfig`, and `marmot_{push_server_kem_config, push_server_kem_config_free, set_push_server_kem_public_key, upsert_push_registration_v2}` while keeping existing v1 APIs backwards-compatible.
- Linked devices now share the account's `ML-DSA-44` key. In a post-quantum device group, the device that links another sends it the account's seed (kind `478`, marmot-protocol/marmot#556), and the new device adopts it: it re-signs its `0x8011` proofs, replaces its KeyPackages and refreshes its leaves, so peers see one account key on every device. Until the seed arrives, for up to an hour after linking, the new device issues no private KeyPackages. Classical device groups never carry the seed, and backups do not either: a device that loses the seed takes it again from the device that linked it, or the account's key changes. `AccountHome::replace_pq_identity_seed`, `replace_account_identity_proof_v3_signer` on the engine, `AccountDeviceSession` and `AccountDeviceRuntime`, and `own_account_pq_pubkey` on the session and runtime expose the steps (Part of #4174).
- **Post-quantum upgrade of multi-member groups (`marmot-app`)**: a `ReInit`'s Phase 2 now puts the successor's ratchet tree on Blossom when the inline Welcome would pass 64 KiB or a relay's limit, choosing the mode the way a founding create does, and members join through the existing ratchet-tree fetch. Large post-quantum groups can therefore upgrade themselves (#4191).
- `marmot-session`: `AccountDeviceRuntime::set_reinit_phase2_by_host` and the Phase 2 steps a host drives (`take_owed_reinit_phase2`, `measure_reinit_phase2_inline_welcomes`, `prepare_reinit_phase2_reference`, `commit_prepared_reinit_phase2`, `abort_prepared_reinit_phase2`, `reinit_phase2_failed`); `AccountDeviceEffects::absorb_account_effects` is public (#4191).
- `cgka-engine`: `CgkaEngine::measure_reinit_phase2_before_commit` measures the Phase 2 Welcomes a `ReInit` would send, inline and with the ratchet tree by reference, before its Phase 1 Commit and without writing anything (#4199).
- `marmot-session`: `AccountDeviceSession::measure_reinit_phase2_before_commit` and `AccountDeviceRuntime::set_reinit_phase2_tree_by_reference` (#4199).
- `marmot_account::AccountHome::relay_list_replication` and `set_relay_list_replication` keep app-owned, owner-only bytes beside an account's other records, for the relay-list replication a generated account still owes (`#4202`).
- One link-safety verdict for every rendered Markdown link and autolink, in message text and in event text rendered
  through `parse_markdown`: inert, an in-app route, or an external canonical URL with typed confirmation reasons
  (label is not the URL, hidden characters in the label, internationalized host, IP literal, non-public host,
  userinfo, non-default port) and the display host in ASCII and Unicode form. Only `http`, `https`, `mailto` and the
  app's own routes open; `marmot_app::markdown_link_verdict` and `markdown_autolink_verdict` compute it (#4222).
- `Engine::reinit_upgrade_account_proof_transition` and `AccountDeviceSession::reinit_upgrade_account_proof_transition`: `RequireV3Only` when an upgrade to a post-quantum suite would validate with every offer carrying `0x8011`, `Preserve` otherwise (#4235).
- **Deployment push-server keys (`marmot-app`, `marmot-uniffi`)**: `MarmotDeployment::push_server_kems` (`MarmotDeploymentFfi.push_server_kems`, empty by default in Swift and Kotlin) lists each push server's `marmot-push-v2` key (`0x647a`) with its key id. A device registered with a listed server encrypts its push token to that key without calling `set_push_server_kem_public_key`, and a key set that way still wins. An entry whose key does not hash to its key id is dropped. `MarmotDeployment::white_noise()` lists White Noise's staging and production push servers (`#4236`).
- `transport_nostr_peeler::pq_welcome_event_len`: the exact kind 1059 JSON length of a kind 442 post-quantum Welcome for a given MLS Welcome length and ratchet-tree reference (#4238).
- `tests/fixtures/pq_wire_sizes.json` in `marmot-app` records measured `0x0020` KeyPackage, Commit, Welcome and kind 448 sizes at 2 to 256 members. `cgka-engine`'s `group_lifecycle` bench gains `0x0020` cases under `--features pq-ciphersuites-experimental` (#4238).
- v5 audit group contexts (`group_context` rows and a row's group record context) name the group's own MLS
  ciphersuite, so audit records can tell post-quantum groups apart. The engine context's `ciphersuite` still names
  the engine's primary suite. A v4 recorder drops the new field. The White Noise audit receiver must accept the field
  before a build that writes it ships (#4239).
- An unrecognized sign-in whose KeyPackage carries another post-quantum key than the account's, or none, is flagged `other_pq_key` (closes #4241): contacts who pinned the account's key will see a security warning until it is linked from this device, which hands it the key. The flag is set only on a device that holds the account's key in a post-quantum device group, so it stays off with existing classical device groups and classical-only configurations, where linking would not hand the key over.
- Added opt-in pre-join consent for external ratchet-tree invites whose usable locators lie outside `MarmotDeployment::new_group_media_endpoints` (`#4312`):
  - `marmot-app`: added `PendingExternalTreeInvite`, `ExternalTreeInviteHost`, `ExternalTreeInviteAcceptOutcome`, `MarmotAppEvent::PendingExternalTreeInvitesChanged`, and `MarmotAppRuntime::{pending_external_tree_invites, accept_external_tree_invite, decline_external_tree_invite}`.
  - `marmot-uniffi` and `marmot-c`: exported full Swift/Kotlin and C ABI parity (`pending_external_tree_invites`, `accept_external_tree_invite`, `decline_external_tree_invite`, `MarmotEventFfi::PendingExternalTreeInvitesChanged`, and matching `marmot_*` C wrappers and deep-free functions).
- Durable account-scoped `AutomaticFetchPolicy` (`images`, `videos`, `audio`, `files`, `remote_avatars`, `sender_audience`, `host_policy`) persisted in SQLite with UniFFI and C ABI parity (`automatic_fetch_policy`, `set_automatic_fetch_policy`, `begin_network_class_update`, `set_runtime_network_class`, `trusted_fetch_senders`, `set_trusted_fetch_sender`, `clear_trusted_fetch_senders`).
- Runtime-only `RuntimeNetworkClass` (`Unknown`, `Offline`, `Metered`, `Unmetered`, `Restricted` for OS Lockdown Mode) with race-free single-use generation fencing and cancellation-safe in-flight lease revocation on policy, trust, or network tightening.
- Typed `PolicyBlockReason` (`NetworkOrCategory`, `UntrustedSender`, `UntrustedHost`, `SizeLimit`, `Disabled`) on `AttachmentTransferStatus` when `state` is `PolicyBlocked` or `Paused` by automatic fetch policy, and `AvatarAcquisitionState::HeldForPolicy` for policy-held `RemoteImage` avatars across requests, snapshots, and subscriptions.
- `MarmotAppRuntime::begin_nip46_onboarding`, `Marmot::begin_nip46_onboarding`, and `marmot_begin_nip46_onboarding` adopt a verified `Ready` MDK-owned NIP-46 session into MDK's durable interactive multi-step onboarding flow (`OnboardingSnapshot` / `AccountSetup`) without publishing relay lists or KeyPackages upfront, preserving full restart/suspend restoration (`restore_nip46_sessions` + `nip46_resume`), `cancel_onboarding` / `recover_onboarding` session teardown, and `WaitingForSigner` / `ReconnectSigner` error mapping across all signing steps.
- Extended `0x8014` (`marmot.transport.nostr.welcome-wrap-key.v1`, `MLKEM768-X25519`) wrap-key support to `kind 463` `ReInit` offers and Epoch-1 `ReInit` Welcomes over standard NIP-59 `kind 442` (`delivery_kind = 2`), with automatic fresh offer regeneration upon `0x8014` upgrade while retaining prior unexpired offers, fail-closed `0x8014` anti-downgrade validation on `kind 463` offers and Phase-1 `ReInit` Commits, clean `i`-tagged `kind 444` fallback when a peer offer omits `0x8014`, and atomic `wrap_sk` cleanup across `G_new` install, lapse, abandonment, dismissal, removal, and local forget (#4158).
- Held early-arriving external-ratchet-tree `ReInit` Welcomes cleanly through `ReInitDeferred` in `marmot-app` until Phase-1 settlement completes and wakes pending external-tree fetches (#4158).
- Added KeyPackage-scoped `0x8014` (`marmot.transport.nostr.welcome-wrap-key.v1`, `MLKEM768-X25519`) advertising, validation (FIPS 203 modulus and low-order Curve25519 point checks), `private_key_package_metadata` / `KeyPackageRequirements::validate_private_sibling` for `kind 460` private sibling KeyPackages, local `wrap_sk` OpenMLS persistence and atomic co-deletion with `init_key`, and fail-closed anti-downgrade selection across `cgka-traits`, `storage-sqlite`, `cgka-engine`, `transport-nostr-adapter`, and `nostr-directory` (#4158).
- Added standard NIP-59 `kind 442` (`MarmotPqWelcomeV1`) post-quantum Welcome outer envelopes for published KeyPackages (`delivery_kind = 1`) with fresh ephemeral `kind 13` seals (`zero` remote-signer calls on send), embedded `0xf2e1` `RatchetTreeReferenceV1`, MLS `GroupInfo` `0x8004` relay reading, post-MLS `WelcomeAuthorBlockChecker` dismissal, opt-in `WelcomeReceivePolicy::StrictPqOnly`, and an isolated identity-free (`kp:*`) held-delivery and download sub-bound (#4158).

### Changed

- **Post-quantum on by default (`cgka-engine`, `marmot-app`, every shipped artifact)**: `cgka-engine`'s `pq-ciphersuites-experimental` feature is now a default feature, so the MarmotKit/iOS and Android bindings, the C library, and `wn`/`wnd` all operate the post-quantum MLS ciphersuite `0x0020` (X-Wing + ML-DSA-44, `draft-ietf-mls-pq-ciphersuites-08` codepoint) next to `0x0001`. `MarmotAppConfig::supported_ciphersuites` now defaults to every suite the build operates (`[0x0001, 0x0020]`) instead of `[0x0001]`. A device therefore publishes a post-quantum KeyPackage next to its classical one, founds a new chat on `0x0020` when every member supports it and on `0x0001` otherwise, upgrades the classical groups it administers once every member supports `0x0020`, and founds a new device group only at `0x0020`. Classical groups and older clients keep working. While native push is registered with a server that has no known `marmot-push-v2` key, the device still founds on `0x0001` and holds upgrades (`#4236`). Set `supported_ciphersuites` to `[0x0001]` to keep a device classical-only (`#3973`).
- **Post-quantum KeyPackages through upgrade, rotation and linking (`marmot-app`)**: opening an account publishes any missing secondary-suite KeyPackage, and on a device with no linked devices first replaces a KeyPackage that does not advertise `0x0020`, so such a device upgraded to this release offers `0x0020` once its open returns; a device with linked devices offers it from a maintenance pass once its siblings have had 15 minutes to learn the suite, and a device's KeyPackage announcement waits until its device-group tag key is set. `rotate_key_package` now also replaces each secondary-suite KeyPackage already published, since inviters consume the strongest suite's one, and `publish_key_package` sends each one already published again to the current relays, so an inviter reading only the relays set after a relay change still finds every suite. A sibling's own KeyPackage slots in every suite no longer count as returned slots, so the post-quantum one no longer raises a false new-sign-in notice. After a post-quantum link, a classical chat that already holds the new device under its classical signature key no longer gets a duplicate Add; before, the approver retried that failing Add, each time taking another of the device's private KeyPackages, and the chat stayed owed (`#3973`).
- **`ReInit` predecessor lifecycle projection & routing (`marmot-app`)**: Hid stitched superseded predecessors from `MarmotApp::groups()` and `routing_for()`, emitted `Removed` / `SnapshotRefresh` projection updates on stitch, kept exact-hop lookup guards for unjoined terminal projection, and documented the continuity behavior in UniFFI/C READMEs and API guide (`Part of #3976`).
- **Attachments follow `ReInit` continuity (`marmot-app`, `storage-sqlite`)**: Attachment history pages every hop of a stitched chat, newest hop first, under a version and cursor that restart when the chat is stitched again; the account-wide attachment history selects every hop of a selected chat and names entries by the current head. Local asset lookups, handoffs, transfer snapshots, download requests and `download_media` accept the head or any predecessor and reach the hop (and media epoch secret) each attachment was sent in. Storage usage reports a stitched chat once under its head, and removing a chat's attachments covers every hop (`Part of #3976`).
- **Backups and history follow `ReInit` continuity (`marmot-app`, `storage-sqlite`)**: An encrypted backup taken after a `ReInit` records which backed-up chat replaced which, and a history bundle sent to a newly added device for a replaced group names the chat that replaced it. Restoring that backup, or importing that history, shows the replaced group's messages in the same conversation as the current one. Backups and history bundles without `ReInit` keep their old format, and older backups still restore as before. A lineage that is broken, cyclic, contradicts the joined group's authenticated `ReInit` origin, or conflicts with a link the device already holds is refused without writing anything (`Part of #3976`).
- **`marmot-app`**: a device advertises the `ReInit` app component (`0x8010`) only while it is configured for a ciphersuite a `ReInit` may upgrade to; a default `0x0001` device no longer advertises it (`Part of #3976`).
- The `0x8011` proof adds 3,836 bytes to every KeyPackage and leaf: a KeyPackage event is about 8 KB, a one-member Add Commit about 14 KB, and an inline Welcome about 4.2 KB of MLS per member. Invite-plan size estimates now count proof-carrying leaves, and fewer members fit in one Add Commit under a tight relay limit.
- An invite now sends its ratchet tree by reference (`0xf2e1`) when its inline Welcome would pass 1 MiB (up from 64 KiB), 128 KiB where an invitee's inbox relay limit is unknown, or an invitee's known inbox relay limit; before, an invite to an existing group ignored that known limit and failed as too large. A commit may reach 128 KiB, up from 64 KiB, at a relay whose limit is unknown. Relays in practice accept far larger events (White Noise's accept 2 MiB); a relay's configured or advertised limit still caps what is sent to it.
- **Automatic post-quantum upgrade of multi-member groups (`marmot-app`)**: `MarmotAppConfig::reinit_auto_upgrade_tiers` now defaults to both tiers, still behind the `supported_ciphersuites` gate (#3973). An automatic upgrade commits its Phase 1 only when the Welcome its Phase 2 would send fits every member's relays: inline, or with the ratchet tree on Blossom when the deployment has a Blossom endpoint and every member takes the tree by reference (`0xF2E1`). Otherwise the group stays on its ciphersuite, its schedule records why, and the upgrade retries later (#4199).
- Plain anonymous directory fetches (`DirectoryRelayPlane::fetch_events`, used by profile and relay-list refreshes) now reuse healthy per-relay connections through a bounded, idle-TTL-evicted pool (`MAX_IDLE_PLAIN_CONNECTIONS`, 30 s idle timeout, `reconnect(false)`, single zero-byte redial when a reused socket closes) instead of performing a fresh DNS, Happy Eyeballs, PQ-TLS 1.3, and WebSocket handshake on every call. Idle pooled sockets and their reaper tear down on `MarmotRelayPlane::shutdown()` and drop. Both pooled and standalone plain directory reads now share one implementation and return an unresolved error when no relay sends bytes, `EOSE`, or `CLOSED` during the read rather than reporting empty results.
- **Post-quantum chats require the hybrid account proof (`0x8011`)**: a new chat on a post-quantum ciphersuite is no longer pinned to the classical `0x8009` proof, so it requires `0x8011` when every founding member carries it. The automatic upgrade to a post-quantum suite also requires `0x8011`, without `0x8009`, when every member's offer carries it; while a member has none, the upgrade still goes ahead and keeps the chat's current proof. A post-quantum chat is push-v2-only either way, so the classical pin bought no push v1 compatibility (#4235).
- **`marmot-app`**: `MarmotDeployment::white_noise()` lists White Noise's production push server's `marmot-push-v2` key, so production builds share push tokens with post-quantum groups and no longer hold new chats and automatic upgrades on a classical suite (`#4236`).
- **`marmot-app`**: a post-quantum group takes push v2 only, so while native push is registered with a server the device has no `marmot-push-v2` key for, the device founds new groups on a classical suite, holds its automatic post-quantum upgrades and offers no KeyPackage for another admin's, logging the reason `push_v2_server_kem_missing`. Post-quantum groups no longer silently lose this device's notifications (`#4236`).
- **`marmot-session`**: `AccountDeviceRuntime::set_post_quantum_upgrade_hold` lets the host hold automatic upgrades to a post-quantum suite: the device neither schedules one nor answers another admin's request for one. The first component recheck after the hold lifts schedules them again, and the admin's next request is answered (`#4236`).
- **Device groups are founded post-quantum only once post-quantum is enabled** (#4237). A device whose `supported_ciphersuites` include `0x0020` (which needs `pq-ciphersuites-experimental`) founds its device group at `0x0020` and nothing else. The group requires the v3 account proof (`0x8011`), account-devices (`0x800d`) and the roster (`0x800e`).
  - **Classical-only sign-in:** a device that offers only a `0x0001` KeyPackage is refused before anything is created or consumed. The prompt shows `UpdateNewDevice`, and the new device ends with `CannotLink`.
  - **No classical retry:** a post-quantum sign-in no longer falls back to its classical KeyPackage. If the other device refuses it before answering, the new device ends with `UpdateOtherDevice`.
  - **Device without `0x0020`:** a device asked to link with a post-quantum suite it lacks shows `UpdateThisDevice` instead of `CannotLink { missing: ["mls_ciphersuite:0x0020"] }`.
  - **Existing classical device groups** keep linking classical-only devices. They refuse post-quantum sign-ins until they are reset and relinked (marmot#562).
  - **Classical-only configuration:** a device explicitly configured with only `0x0001` in `supported_ciphersuites` (post-quantum is on by default; see #3973) founds device groups at `0x0001` as before.
- Encoded `cgka_groups`, `cgka_group_snapshots` / `cgka_group_state_checkpoints` (`MDKS` v3), `cgka_transport_fanout`, and `PqWelcomeRewrapMaterial` (inside `cgka_messages`) using compact version-prefixed binary envelopes (`MDKGR` v1, `MDKTF` v1, `MDKPQRW` v1) instead of JSON decimal byte arrays, cutting encoded record sizes by `~3.3x–3.7x` while preserving transparent read compatibility for legacy JSON and `MDKS` v2 records.
- Compacted genuinely terminal Welcome rows in `cgka_transport_fanout` to metadata-only (and stripped dead `rewrap_material` from settled `cgka_messages` rows) atomically once delivery policy is met, every target is terminal, the Welcome is `Processed`, and no `cgka_outbound_fanout` row still references it, eliminating tens of megabytes of retained Welcome payloads in large PQ groups while preserving crash-recovery, `owed-welcome`, and 24-hour secondary catch-up semantics.
- **Compact binary and deduplicated OpenMLS storage (`storage-sqlite`)**: new `openmls_values` writes use an additive v3 binary encoding (`0x00 0x03`) that stores byte slices directly instead of integer arrays and deduplicates repeated byte blobs (>= 32 bytes) within each value. On a 50-member post-quantum (`0x0020`) group with five retained past epochs, this shrinks `MessageSecrets` from ~956 KB to ~143 KB (-85%) and `Tree` by ~32%, while continuing to read legacy JSON and v2 (`0x00 0x02`) rows lazily until their next write (Part of `#4414`).
- Relaxed `ReInit` proposal validation in `cgka-engine` so an active group admin may migrate `0x8004` (`nostr_routing_v1`) relay lists during a `ReInit` while still enforcing admin authorization, `0x8004` relay-list validation, and mandatory `nostr_group_id` rotation (`#4438`).
- **Batch recovery-runner SQLite writes and skip redundant `live_fences()` rescans (`marmot-app`, `storage-sqlite`)**: Wrapped `admission::record_fences`, undecodable staged-event discards, `settle_proven_batch` (with per-route savepoints and post-commit `OpenAttempts` updates), `settle_single_debt`, `quantum::settle`'s slicing update (in a savepoint), and `OpenAttempts::refund` in enclosing SQLite transactions; updated `Admission` fence caches in-place after non-widening fence writes; short-circuited empty-staging `staged_recovery_first_seconds` scans; and skipped trailing `live_fences()` rescans in `AccountRunnerHost::begin_turn` when the fence ticket, routing version, connection serial, and `recovery_fence_revision`, route/tail inputs, and the unix second are unchanged (`Part of #4446`).
- Peer post-quantum key pins are now a set of keys per account (marmot#562). First contact pins every key that one KeyPackage selection or one group's leaves show, since a contact's devices each show their own key until they share the account's key. `confirm_peer_pq_key` adds the confirmed key to the set instead of replacing the pin, and a key the contact's devices all moved off to another pinned key is unpinned by itself. A key outside the set still raises an alert and holds invites until the user confirms it. `pinned_pq_key_hash_hex` on an alert is the key most recently pinned.
- Automatic attachment fetches now default to `TrustedServersOnly`, dialing only `MarmotDeployment::new_group_media_endpoints` by hash (and enforcing the same trusted origins on HTTP redirects); sender-chosen `imeta` locators and non-deployment group endpoints are contacted only on explicit user tap (which tries deployment endpoints, then group fallback endpoints, then sender `imeta` locators) or when opted into `AllowSenderLocators`. Automatic fetches whose blob is missing on trusted deployment endpoints while valid untrusted locators exist now stop with `PolicyBlocked(UntrustedHost)` instead of retrying.
- `RemoteImage` peer/member avatars are now gated by `AutomaticFetchPolicy` (auto-fetching only when the host is deployment-trusted — including across HTTP redirects — or the owner is in `trusted_fetch_senders` or own account, and reporting `HeldForPolicy` otherwise without disturbing cached refresh schedules), while `EncryptedGroupImage` avatars remain unaffected.
- `set_attachment_automatic_permission` and `begin_attachment_permission_update` are kept as deprecated compatibility shims for host-managed category masks while `sender_audience` and `host_policy` remain enforced on top.
- External-signer unanswered/unavailable errors during interactive onboarding (including host external signers and NIP-46 sessions) now map to `WaitingForSigner` / `SignerUnavailable` with `ReconnectSigner` and `Retry` actions, and paused KeyPackage `WaitingForSigner` checkpoints with signer error findings no longer keep a background account worker running until retried.
- Enforced strict NIP-59 `kind 1059` unwrapping across incoming gift wraps (including `kind 442`, `kind 444`, and `kind 1159`), rejecting `kind 13` seals with non-empty `tags` or inner rumors carrying a `sig` field as `PeelerError::Malformed` (#4158).
- `forget_group_local` now schedules KeyPackage rotation on the next maintenance pass (without performing network I/O during `forget_group_local` itself) whenever the active `0x8014` wrap key predates a group reset cutoff, so post-forget `kind 442` re-invites to the forgotten group obtain a fresh `0x8014` wrap key while retaining existing wrap keys for concurrent invites to other groups (#4158).
- Replaced the Odin-backed `marmot-markdown` parser and `unsafe` FFI bridge with a pure-Rust (`#![forbid(unsafe_code)]`) implementation with full AST and behavioral parity, removing the Odin compiler build prerequisite from workspace, container, and CI builds.
- Added `marmot_markdown::for_each_inline_nostr_entity` so `marmot-app` extracts NIP-27 `p`-tag mentions without allocating a full Markdown AST.
- **Automatic post-quantum upgrade of notes to self (`marmot-session`)**: a chat holding only one account's devices, such as notes to self, is now in the direct-message tier of `ReInitAutoUpgradeTiers` and upgrades by `ReInit` like a 1:1 direct message. Before, a chat of one account was in no tier and stayed on `0x0001`. On one device it has no other leaf to offer, so it commits after a single delay without a `kind 462` request. The account's device group is still never upgraded: the scheduler skips any group that requires the device roster (`0x800e`), and the engine refuses its `ReInit` too.
- MDK now builds with Rust 1.100.1 in local development, CI, and Docker builders.

### Fixed

- A failed external-signer sign-in no longer deletes or downgrades an account created or upgraded by another attempt (#2432).
- Container campaigns no longer report successful cleanup when a participant could not be removed or confirmed absent (#2436).
- **`marmot-app`**: the device that completes a `ReInit`'s Phase 2 now shows the successor chat, and receives its traffic, without reopening (`Part of #3976`).
- **`marmot-session`**: an automatic upgrade's `ReInit` Commit that its publish rolled back keeps the group's countdown instead of dropping it, and a countdown that comes due while its group is held for an epoch gap no longer wakes maintenance every 15 seconds until the hold ends (`Part of #3976`).
- **`ReInit` continuity live state and durability (`marmot-app`, `storage-sqlite`, `cgka-engine`)**: An archive whose caller stops waiting still announces `ArchiveChanged`, and mute updates name the chat's head. A crash right after a stitch no longer loses the head's push-token share or leaves one owed to a replaced hop, and a sync checkpoint with every `ReInit` edge already stitched finds that in one query. A forget whose trailing `ReInit` offer sweep fails no longer reports an error for a wipe that already happened (#4181).
- **`ReInit` stitch races and lineage mismatches (`marmot-app`, `storage-sqlite`)**: Drafts, mutes, pins and the presented chat list now resolve a chat's `ReInit` head inside the storage transaction that reads or writes it, so a stitch that commits between the lookup and the write no longer leaves a draft or mute on the hidden predecessor or names the predecessor in `PinOrderChanged`. Abandoning uploaded media and listing a chat's invite plans now cover every hop of its `ReInit` chain, a draft send retried after a stitch returns its stored acceptance, and discarding a failed send waits on the hop the send was made in (#4181).
- **`cgka-engine`**: abandoning a `ReInit`'s Phase 2 (dismissed, past its deadline, or lapsed) now deletes the staged successor's MLS state and condemns its unreleased ratchet-tree blob, instead of leaving them until another attempt (#4199).
- **`marmot-app`**: a ratchet-tree upload to Blossom (founding create, invite, sibling add, `ReInit` Phase 2) gives up on an endpoint after a minute plus a second per 64 KiB instead of the 15-minute media-file floor, so a stalled endpoint no longer holds the account worker for up to half an hour (#4199).
- **`marmot-app`**: a Blossom endpoint that no canonical `blossom-v1` locator can name (an upper-case host or a default port, for example) is no longer chosen for a ratchet-tree upload, so a group's policy falls back to the deployment's endpoints instead of uploading a tree no one can fetch (#4199).
- Inviting someone whose relay lists are on the deployment's discovery indexers but not on the app's relays no longer
  fails with `MissingMemberInboxRoute`. When the app's relays and the member's outboxes leave a member without an
  inbox route, member resolution also reads the member's relay lists on the discovery indexers. The indexers only add
  routes: a member whose inbox list is on the app's relays costs no extra read, an indexer that does not answer
  changes no verdict, and an app on a loopback relay never reads them.
- Backup restore imports history into post-quantum chats, including chats upgraded to a post-quantum suite. It used to
  look for this device's primary (Ed25519) signature key among a chat's members, which never matches in a post-quantum
  chat, so every such chat counted as one the device had not joined, and its bundles were skipped (#4233).
- **Post-quantum invites are batched to fit relays on the first try**: the invite planner sized Commits and Welcomes with classical constants, several times too small for `0x0020`, so a batch could be refused for size and split again. It now uses estimates measured for post-quantum groups (#4238).
- **Post-quantum push token lists fit the 64 KiB push budget**: kind 448 and 449 lists in a post-quantum group were split as if the group message carried a 64-byte signature, so a full list could exceed 64 KiB (#4238).
- v5 audit rows keep the ReInit and post-quantum Welcome failure categories (`reinit_predecessor_mismatch`,
  `reinit_leaf_mismatch`, `reinit_deferred`, `reinit_deferred_capacity`, `reinit_offer_lapsed`,
  `reinit_authorization_failed`, `welcome_author_blocked`, `welcome_ratchet_tree_unavailable`) instead of writing them
  as `unclassified` (#4239).
- A Commit that removes a pinned peer's leaf without `0x8011` and adds another leaf without it for the same account at the same index now raises the post-quantum downgrade alert an Add requires, instead of passing as a routine update (#4240).
- A post-quantum downgrade alert raised by a fork's losing branch, which removed a pinned peer's leaf without `0x8011` and added another for the same account at the same index, now clears when a reorg restores the earlier leaf, instead of staying until dismissed (#4272). The alert stays if the winning branch rotated that leaf's signature key.
- Member recovery now completes in post-quantum (`0x0020`) groups. The recovering device's grant carried a classical
  (`0x0001`) KeyPackage, which its own engine rejected; it now carries one in the group's ciphersuite, signed with the
  device's key for that suite (#4276).
- **Large new post-quantum groups can add members on relays that publish no size limit**: an Add in a `0x0020` group carried an UpdatePath with one 1,120-byte X-Wing ciphertext per member of a newly founded group's blank tree, so above about 55 members it passed the 128 KiB commit floor and was refused. A post-quantum Add now carries no UpdatePath unless the committer's leaf is due a refresh, so a one-invitee Add is about 22 KB at any group size. Removes and self-updates must still carry one: on such relays a newly founded group above about 66 members can't commit them until members' own self-updates fill in the tree, which they can do up to about 130 members (marmot#566). Relays with a known limit, White Noise's included, are not affected (#4282).
- **A self-update refused for its size no longer rebuilds every 15 seconds**: a maintenance self-update that every relay refused as too large was built again on each maintenance pass, forever. It now waits for another member's commit, or an hour (#4282).
- `cgka-engine` now lets `0x8011` (`account-identity-proof-v3`) data decide whether a Commit, proposal, Welcome or stored group is valid only when the parent or resulting GroupContext requires `0x8011`. Elsewhere it is opaque, as it is to v0.23.0 and earlier, so a bad or uncoupled `0x8011` leaf, a KeyPackage-level proof entry, or a `0x8011` GroupContext entry no longer makes an upgraded device drop or quarantine a group that older devices accept. `0x8014` (welcome wrap key) GroupContext and GroupInfo entries are likewise opaque on receive. The engine still refuses to send any of these, still requires the `0x8009` leaf proof, and still fully verifies every leaf when `0x8011` becomes required; activation now also removes a stray `0x8011` GroupContext entry. Peer PQ key pinning and seed use now read only a member's `0x8011` key whose proof verifies (#4287).
- A KeyPackage without a valid `0x8009` (v2) account identity proof is now rejected everywhere a KeyPackage is used, including invites, private and ReInit offers, and Adds into groups that require only `0x8011`, as the Marmot spec requires. Update and UpdatePath leaves, and a creator's initial leaf, may still omit `0x8009` in such groups (#4291).
- **Post-quantum device links are checked on both sides** (#4292, marmot#565).
  - **New device:** a new device whose confirmed KeyPackage is `0x0020` joins a device group only if the group requires the v3 account proof (`0x8011`) and account-devices (`0x800d`), even when every leaf advertises them. A refused Welcome leaves the KeyPackage and the link's wait in place for the right one.
  - **Approver:** an existing post-quantum device group that lacks either requirement takes no new link. Its prompt shows `CannotLink` with a `device_group:` entry naming each missing requirement.
  - **Both slots:** a link request is refused when the user rejected either the secondary slot it was published in or its primary slot, on this device or on a sibling through the roster. The approver checks at Answer, at Confirm, and again just before the commit, so a rejection that arrives in between stops the link.
  - Stored groups load and reopen as before.
- `marmot-markdown`: stop bare-URL autolink scanning before an unmatched `]` and flatten autolink nodes inside explicit Markdown link labels to text, so spoofed links like `[https://trusted.example](https://evil.example)` and `[www.trusted.example](https://evil.example)` parse as `Inline::Link` and run through `marmot-app`'s link-safety label-mismatch check (#4313).
- **Large post-quantum groups incur less SQLite write amplification during probes, commits, and sends (`cgka-engine`, `storage-sqlite`, `#4414`)**:
  - Speculative/read-only probes (`SnapshotRollbackGuard::contained` and `with_rewound_anchor` for replay probes, retained-anchor passes, candidate-branch sweeps, resumable slices, and historical peel context capture) now roll back via SQLite savepoints instead of writing, restoring, and `secure_delete`-zeroing ~1.8 MB rows in `cgka_group_snapshots`, while preserving the guard-snapshot fallback on backends without atomic group savepoints and open-time recovery of legacy stranded snapshots.
  - `storage-sqlite` skips `INSERT OR REPLACE` in `create_group_state_snapshot` when the newly encoded snapshot is byte-identical to the existing row (eliminating redundant rewrites of unchanged `openmls-retained-anchor-(E-1)` rows while still refreshing immediately whenever proposals, application-message ratchets, or ReInit offers changed during `E-1`), and `cgka-engine` writes `openmls-retained-anchor-E` once inside the enclosing commit/confirm transaction (also fixing pre-projected `SelfRemove` auto-commit anchor epoch alignment).
  - Commit staging (`Invite`, `RemoveMembers`, `SelfUpdate`, `UpdateGroupData`, `UpdateAppComponents`, `EnableAccountIdentityProofV3`), commit confirmation/application (including transport route indexing), and application message sends now batch their OpenMLS and Marmot persistence writes into minimal SQLite transactions.
- **Eliminated SQLite write churn on speculative probes and batched outer-layer transactions (`cgka-engine`, `cgka-traits`, `storage-sqlite`, `marmot-session`, `marmot-app`, `#4414`)**:
  - Added an in-memory copy-on-write `OverlayStorage<'a, S>` in `cgka-engine` backed by read-only snapshot/checkpoint loading (`load_group_state_snapshot_readonly` / `load_group_state_checkpoint_readonly`) inside `with_read_snapshot` (`PRAGMA query_only = ON`). All speculative/read-only probes (`replay_openmls_messages`, retained-anchor canonicalization, candidate-branch peel, resumable slices, historical source validation, past-peel context capture, leaving-gate restore checks, inline invite Welcome measurement, and ReInit Phase-2 measurement) now perform zero SQLite writes, zero `secure_delete` page zeroing, zero WAL frame growth, and leave `MlsGroupCache` warm.
  - Batched cohesive outer-layer SQLite transactions across `cgka-engine` (commit staging + `cgka_own_commit_intents`, and `confirm_published_fanout_and_retire` for settled commit fanouts), `marmot-session` (pre-marking initial app-message fanout attempts, batching `bind_sealed_welcomes` with Welcome delivery ledger inserts, coalescing simultaneously-ready multi-relay fanout updates, batching `reconcile_own_leaf_group`, and settling met Welcomes in the pass-fanout transaction), and `marmot-app` (coalescing send-intent/post-send projections, read markers, PQ key scans, reconciliation inventory, effect projection, and state checkpoints on `app_storage` while keeping secure-delete WAL checkpoints and network `.await` boundaries outside transactions).
- **Bounded live SQLite `-wal` sidecar size during active sessions (`storage-sqlite`, `marmot-app`, `#4414`)**:
  - Account databases (`session.sqlite`) now explicitly pin `PRAGMA wal_autocheckpoint = 1000` (~3.93 MiB at 4 KiB pages) and set `PRAGMA journal_size_limit = 4194304` (4 MiB) on every WAL-mode connection, so steady-state checkpoint cycles reuse the WAL file in place without `ftruncate` or extra checkpoint `fsync`s while post-burst or reader-pinned spikes shrink back to 4 MiB on the next WAL-reset commit.
  - The shared store (`shared.sqlite3`) now sets `PRAGMA wal_autocheckpoint = 250` (~0.98 MiB) and `PRAGMA journal_size_limit = 1048576` (1 MiB) when opened in WAL mode.
  - Added `SqliteAppStorage::truncate_wal_if_oversized` (inspecting `-wal` size via `symlink_metadata` without opening a descriptor) and wired it into `marmot-app` storage housekeeping (`storage_compaction::reclaim`), so an idle WAL that grew past 4 MiB with no follow-up commit still shrinks to zero without waiting on or failing against active readers.
- Scrub deleted `app_events` rows (`plaintext`, `tags_json` including `imeta` keys/nonces/locators/filenames, `message_timeline` copies, dependent `kind: 1009` edits, `imported_media_file_keys`, `encrypted_media_epoch_secret_references`, and unreferenced media files / retired epoch secrets) under `PRAGMA secure_delete = ON` + WAL checkpoint once convergence rollback eligibility (`max_rewind_commits`) has passed, or immediately on published local user delete, while preserving rollback-horizon withdrawal safety (SC-083) and blocking relay-replay or late-edit resurrection (#4433).
- Unblock group retention pruning when unread expired messages coexist with older already-read (or own sent / blocked-sender) expired messages: unread rows and their `kind IN (7, 1009, 1018)` modifiers now protect only themselves rather than freezing pruning for the entire group (#4433).
- Delete `small_state_items` and `invitation_decisions` across the head and any stitched `ReInit` predecessor hops in `forget_group_local_data`, and clear `attachment_body_removals` (preserving `high_water` so hosts trigger one full derivative-cache reconciliation without retaining forgotten group IDs) whenever the forgotten lineage had removal records (#4433).
- **Prioritize active chats with buffered live frames ahead of quiet fenced groups during reconnect recovery (`marmot-app`)**: Kept `survey.held_frames` (and explicit caller `PriorityHints::held`) in a higher recovery scheduling class than quiet `survey.fenced` routes under `WakeScope::AllDebt`, so background groups with actual live frames waiting behind a batched live-REQ fence recover ahead of quiet fenced groups while quiet-fenced open conversation windows without buffered live frames sit in Class 1 alongside `Inbox` and unfenced open windows (open windows with buffered live frames stay in Class 0). Preserved coverage fences, per-route `RecoveryRunnerPurpose::Fenced` vs `Debt` audit attribution (never mixing fenced and unfenced peers in one sweep batch), slow-route demotion, per-route quotas, and `WakeScope::HeldFramesOnly` behavior (`Part of #4446`).
- A contact of an account signed in on several devices can accept its invites again: confirming each device's key once releases them, where confirming one key used to flag the others, so an invite whose leaves carried two or more keys could never be accepted (marmot#562).
- Peer key alerts for a group this device left, was removed from, or that was disbanded or replaced by a ReInit are dropped, including those left by earlier builds. An account's KeyPackage alerts are dropped once a later selection of its KeyPackages conflicts no more (marmot#562).
- App and runtime performance histograms keep sub-millisecond precision: sums are no longer truncated per sample, samples are bucketed on their full duration, and saturated `sum_ms` snapshots cap at `u64::MAX / 1_000` ms. Sums and percentiles for fast operations rise between builds.
- **Large post-quantum groups no longer stall background recovery on every epoch (`cgka-engine`)**: a device holding messages it cannot read (for example a group's history from before it joined) retries them at each new epoch. Each retry used to re-derive the decryption context of every retained past epoch by rewinding a snapshot of the whole group state, which in a 50-member post-quantum group took seconds per epoch and delayed catch-up behind it. Cached contexts now survive an epoch change for as long as their retained snapshot's stored bytes are unchanged, so a new epoch derives only its own new context.
- **`marmot-session`**: `AccountDeviceRuntime::schedule_manual_self_update` now promotes an existing open `Periodic` maintenance obligation (such as a background leaf refresh queued after upgrade or reopen) to `Manual` priority and manual contention jitter (capping non-oversized `Jitter` deadlines to the manual window without delaying an already-earlier deadline), instead of leaving explicit manual self-updates waiting behind a 15-minute periodic delay. `PostJoin` obligations and `event_too_large` retry backoffs remain untouched.
- Starting a chat, creating a group, and inviting members spend less time on stalled relays when another relay already served the records needed to proceed. Unfinished lookups still do not count as proof that a member has no compatible KeyPackage.
- A message sent while catch-up held the account worker now goes out once the commands queued ahead of it have run.
  Before, it waited until the worker's command queue was empty, so a conversation window re-reading after every
  incoming message could hold it back until the incoming traffic stopped.

### Security

- Block outbound connections to reserved IPv6 address ranges, including the former 6bone test network.
- Changing the analytics destination or operator now pauses usage diagnostics until consent for that scope is restored or renewed (#2451).
- An invitation's ratchet tree is fetched automatically only from the deployment's own Blossom servers
  (`MarmotDeployment::new_group_media_endpoints`). Before, MDK fetched it from whatever host the Welcome named as soon
  as the Welcome arrived, before the user accepted, so anyone who could send an invite learned the recipient's IP
  address and when they were online. An invite whose tree is on any other host is now held for opt-in consent without contacting it
  (leaving the KeyPackage untouched), and discarded only when it has no usable locator. Re-add and rejoin Welcomes follow the same rule; a `ReInit` successor of an accepted
  group is further restricted to deployment servers plus the predecessor's authenticated `encrypted-media.v2` endpoints
  in #4432 (#4224).
- Ephemeral-key-signed `kind:445` group publishes, `kind:1059` (`kind:446`) push notification triggers, `kind:1059` Welcomes (`kind:442` and `kind:444`), `kind:1059` group-recovery messages, and `kind:1059` device-pairing gift wraps no longer authenticate with the sender's long-term account key via NIP-42 `AUTH` on relay challenge or `auth-required:` rejection (`#4428`). Relays rejecting ephemeral writes with `auth-required:` are reported as typed `AuthRequired` refusals instead of retrying on the signer-bound account publisher, and outbound `kind:1059` writes run on an isolated unauthenticated inbox pool so blocked inbox relays cannot stall group publishes while preserving unlinked-account publish gating.
- External NIP-56 (`kind:1984`) moderation reports no longer emit a `"block"` label distinguishing `"Block and Report"` from plain `"Report"` submissions (both emit `"report"` and share the 10-minute idempotency key), keeping private `block_user` decisions hidden from the moderation operator (`#4431`). Pre-upgrade offline-queued moderation wraps stored in the local outbox are abandoned on retry (and replaced on resubmission) instead of being published after upgrade.
- Outbound `kind:1984` moderation report rumors and `kind:1159` private group-recovery rumors now randomize `created_at` up to two days into the past via `transport_nostr_peeler::fuzzed_rumor_timestamp` (also shared by `kind:446` push notification triggers), matching the NIP-59 seal and wrap window (`#4431`). Legacy `kind:444` Welcomes keep their un-fuzzed timestamp because receivers compare it against local forget cutoffs (`kind:442` PQ Welcomes already randomize theirs).
- Automatic pre-verification external ratchet-tree fetches for `ReInit` Welcomes now dial only deployment-trusted
  Blossom servers (`MarmotDeployment::new_group_media_endpoints`) plus an accepted predecessor group's
  already-authenticated `encrypted-media.v2` `default_blob_endpoints`, and `ReInit` Phase 2 creators now upload to
  those same tombstone endpoints first (falling back to the creator's deployment servers if upload fails) so
  cross-deployment members still migrate automatically without stranding groups whose predecessor server is down.
  Unknown third-party locators are held for explicit user consent without issuing a zero-click `GET` before
  `GroupInfo.signer` is verified (#4432).
- Replaced fixed 6-hour (`21,600` s) sender-side Blossom `HEAD` custody polling over the 30-day retention window with
  low-frequency checks (a one-time early jittered check in 2–8 hours while an invitee remains unjoined, followed by
  7–14 day device-local jittered steady-state checks) that run only while at least one invitee still lacks MLS
  completion evidence, capped failed-check quick retries per scheduled slot (re-probing only failed locators within
  the full-check TTL before waiting for the next 7–14 day jittered slot), and extended receiver fetch retry backoff to
  daily long-tail attempts across the 30-day hold window so recipients recover from both early and mid-window blob
  loss without another Welcome (#4432).
- Linked-device history bundle (`kind:473`) Blossom uploads now authorize each ciphertext bundle with a fresh ephemeral upload keypair instead of the account's long-term Nostr signing key, preventing Blossom servers from correlating history transfers to an account identity and avoiding external-signer prompts during background history uploads (`#4436`).
- Strip EXIF, XMP, IPTC, comment, thumbnail, and trailing container metadata losslessly from outbound JPEG, PNG/APNG, WebP, and GIF images before encryption or upload across profile images, group avatars, chat media uploads (byte, file-backed, and draft), and composer draft staging; only a canonical non-default display `Orientation` (`2..=8`) is retained when needed so rotated photos keep their intended orientation, and malformed supported image containers fail closed. HEIC/AVIF and non-raster chat attachments pass through unchanged (`#4436`).
- Added randomized jitter windows to automatic protocol echoes and periodic beacons to reduce relay timing correlation (`#4438`): post-Welcome `kind:30443` KeyPackage replacement (`5–25 s`), post-join `kind:447` push announces including small groups of 10 or fewer members (`1–30 s` small-group floor, scaling with group size above 10), `kind:448`/`kind:449` push repair replies including rank 0 (`2–10 s` capped to half a repair slot) and inviter push snapshots (`2–20 s`), `kind:463` `ReInit` KeyPackage offers (`5–60 s`), `kind:457` device heartbeats (`61–75 min`), startup own-slot KeyPackage monitoring (`5–45 s`) and periodic sign-in check intervals, linked-device onboarding chat Adds (`1` Add per pass with a `2–10 s` cooldown), `kind:1159` group-recovery retry backoff (`±25%` around `[5, 15, 30, 60, 120] s`), and `SelfRemove` auto-commit jitter (`250–2,000 ms`).
- MDK no longer fetches a pending invitation's avatar or group image before the user accepts it or the host requests that image, so an inviter's picture server does not learn the invitee's address or activity. The same hold covers chats the account declined, left or was removed from, and direct chats with a blocked peer. Acceptance, rejoining or unblocking restores automatic fetching; `request_avatar_assets` still fetches a held target on demand.
- Scoped wire push `token_fingerprint` values per `(group_id, member_id)` (for both `marmot-push-v1` and `marmot-push-v2` updates and removals, `#4430`, `marmot#569`) and local `push_registration.token_fingerprint` values per `member_id`, eliminating cross-group, cross-account, and offline unsalted push-token correlation. Existing accounts re-share their salted fingerprints to active joined groups automatically via SQLite migration `0261`. Same-member duplicate-leaf deduplication applies between leaves sharing the same fingerprint scheme (a stale pre-upgrade leaf left behind by an earlier reinstall will not deduplicate against an upgraded salted leaf until the stale leaf is removed).
- Randomized inner `kind 446` push notification rumor `created_at` timestamps within the 48-hour NIP-59 past window for both `marmot-push-v1` and `marmot-push-v2` triggers so decrypted triggers do not stamp the exact send second of the companion `kind 445` group message (`#4430`).

## 0.23.0 - 2026-12-09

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

### Changed

- Updated `nostr-directory` KeyPackage selection, journal/deletion fencing, and follow-availability caching (directory cache migration `v6`) to deduplicate multi-suite logical devices when the primary `0x0001` slot's `LeafNode.capabilities.ciphersuites` advertises the derived secondary slot's ciphersuite, and to cascade `kind 5` `a`-tag deletions and journal address-deletion barriers from canonical primary slots to derived secondary slots (`#3974`).
- Wired device-group history keys and `kind 473` sealed history deliveries to use the device group's active ciphersuite, handling `1,216`-byte `MLKEM768-X25519` history keys and `1,204`-byte `sealed` envelopes with a `22 KiB` (`22,528`-byte) inline plaintext ceiling and dynamic Blossom fallback while leaving `0x0001` behavior unchanged (`#3975`).
- Widened `device-roster-v1` (`0x800e`) and `device-tag-v1` (`0x800f`) vector bounds from 255 to 8,192 bytes and `device-pairing` bounds (`SIGNATURE_KEY_MAX_LEN` 4,096 B, `MAX_CONTENT_LEN` 10,240 B) over existing wire formats while keeping `0x0001` encodings byte-identical (`#3975`).
- Updated `cgka-engine` device tagging to sign and verify `0x800f` tags using the device group's active MLS ciphersuite signature scheme (supporting both `Ed25519` and post-quantum schemes under `pq-ciphersuites-experimental`), and updated device pairing and device-group creation to enforce ciphersuite matching and found new device groups matching the confirmed KeyPackage's ciphersuite (`#3975`).
- Routed `SqliteAppStorage::avatar_target_presentations`, `SqliteAppStorage::is_user_blocked`, and `MarmotApp::group()` through the WAL read-only companion connection so `conversation_local_read`, `conversation_presentation`, and `subscribe_group_state` initial snapshots complete without waiting behind active read-write transactions (`#3983`).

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

### Security

- On Unix, the user-directory cache, the legacy projection import, the agent connector's allowlist store, and `wn`'s private data and log directories now create missing directories at mode 0700. As before, the allowlist directory, `wn`'s own layout and a directory passed to `--logs-dir` are tightened to 0700 if they already exist. Other existing directories keep their mode.
- The agent connector's send-idempotency store no longer follows untrusted symlinks when creating its directories on Unix.

## 0.22.0 - 2026-12-06

### Breaking changes

- Keyed `cgka-traits`'s `MaintenanceStorage::{key_package_lifecycle, put_key_package_lifecycle}` and `AccountDeviceHistoryKeyStorage::account_device_history_key` by `ciphersuite: u16`, with SQLite schema migration `0239` rebuilding `cgka_key_package_lifecycle` (primary key `ciphersuite`) and `cgka_account_device_history_keys` (primary key `(marmot_identity, ciphersuite)`); Rust storage callers and trait implementations must pass the ciphersuite wire ID (#3974).
- Shared storage schema migration `0007_key_package_evidence_indexes` bumps `shared_schema_migrations` from version 6 to version 7 to index key-package replacement, barrier, and eviction-watermark tables. Shared `shared.sqlite3` files upgraded to version 7 cannot be opened by older MDK readers (`StorageError::UnsupportedSchemaVersion`).
- Changed `transport_nostr::DirectoryRelayPlaneEvent::Record` to wrap `VerifiedDirectoryRelayEventRecord` instead of `DirectoryRelayEventRecord`, preventing callers from constructing or deserializing unverified live directory notification records (#4037).
- Upgraded `storage-sqlite`'s public `rusqlite` dependency from `0.40` to `0.41` (`CloseableConnection::new`, `open_hardened_sqlcipher`, and `ConnectionGuard`); Rust callers must update to `rusqlite 0.41` and `&mut Connection` hook/trace registrations.
- Added `EngineError::WelcomeRatchetTreeUnavailable` to non-`#[non_exhaustive]` `cgka_traits::error::EngineError` (`privacy_safe_kind() == "welcome_ratchet_tree_unavailable"`, `is_transient() == false`) so callers can keep unavailable tree-less Welcome deliveries and rejoin offers pending until their deadline without marking delivery or content deduplication state.

### Added

- Added the non-default `pq-ciphersuites-experimental` Cargo feature and multi-suite `EngineBuilder::supported_ciphersuites` configuration to `cgka-engine`, alongside explicit-suite group, KeyPackage, history-key, and signature accessors while keeping default builds and unfeatured production configurations strictly on `0x0001` (and keeping off-spec classical suites rejected) (#3974).
- Durable size-driven batched invite plans (`app_invite_plans`, `app_invite_plan_members`, migration `0240`): `MarmotAppRuntime::invite_members_with_plan`, `MarmotAppRuntime::invite_plans`, and `MarmotAppRuntime::invite_plan` persist large, mixed-limit, or queued invites in SQLite before staging batch 1, split into sequential inline `Add` Commits (keeping `initial_admins` with the batch that adds them), record typed per-invitee size, KeyPackage, authority, and bounded-retry `StageFailed` refusals without blocking valid invitees, expose `AppInvitePlanHoldReason` (`held_reason`) on uncertain publishes or catch-up gates, and resume across worker maintenance, reconnects, and restarts, while legacy `invite_members*` calls keep single-Commit atomic semantics and fail with `GroupCommitPending` when an active durable plan exists (`AppInviteMembersOutcome`, `AppInvitePlanHoldReason`).
- Additive UniFFI and C ABI durable invite plan surfaces (`Marmot::invite_members_with_plan`, `Marmot::invite_plans`, `Marmot::invite_plan`; `marmot_invite_members_with_plan`, `marmot_invite_plans`, `marmot_invite_plan`) preserving existing `invite_members*` and `marmot_invite_members*` signatures and atomic behavior.
- Added `*_with_ratchet_tree` Welcome join, ingest, rejoin-consent, trusted-removal retry, and sibling-join methods on `cgka_engine::Engine` and `PreparedRejoin` to join tree-less MLS Welcomes using a caller-supplied TLS `RatchetTreeIn`, enforcing single tree source (`inline` xor supplied) and full OpenMLS verification while leaving outbound inline Welcomes unchanged.

### Changed

- Plumbed per-group ciphersuites across `cgka-engine` group hydration, commits, self-updates, Welcome admission (including supplied ratchet trees), KeyPackage lifecycle tracking, recovery signing/validation (alongside bounded non-Ed25519 grant signatures up to `MAX_GROUP_RECOVERY_SIGNATURE_BYTES` in `cgka-traits`), and `device-tag-v1` signing so one account can concurrently operate classical and post-quantum MLS groups (#3974). Reopening an engine without a stored group's suite configured quarantines that group as `OpenMlsLoadFailed` until re-enabled.
- Extended `AccountDeviceSignerBinding` with backward-compatible per-`SignatureScheme` signing key and per-`Ciphersuite` kind-450 proof maps alongside `cgka-engine`'s lazy multi-suite `Identity` API, allowed per-`(marmot_identity, ciphersuite)` history keys to coexist independently across ciphersuites instead of refusing cross-suite rows, and audited 48-byte `SHA-384` `KeyPackageRef` (`i` tag) handling across engine, storage, session, peeler, adapter, directory, and app layers while keeping existing single-ciphersuite callers on `0x0001` (#3974).
- Isolated `cgka-engine`'s OpenMLS crypto backend behind a single internal `provider` boundary (`EngineCrypto` / `new_crypto()`), retaining `openmls_rust_crypto::RustCrypto` in production while adding dev-only cross-provider PQ KAT coverage (`openmls_libcrux_crypto` vs `openmls_rust_crypto` on `0x0052`, `0x0051`, `0x0907`) and preserving strict `0x0001` production gating.
- Updated OpenMLS to `5cd48cd6de` (`openmls#2286`, enforcing `draft-ietf-mls-extensions §4.7-4`), rejecting `AppDataUpdateProposal::remove` when the target component has no entry in `GroupContext`'s `AppDataDictionary`.
- Every outbound Welcome delivery (founding creates, group invites, member recovery, device links, and sibling Welcomes) now carries only its target recipient's `EncryptedGroupSecrets` entry rather than the full multi-invitee list, shrinking multi-recipient Welcome payloads and keeping co-device deliveries distinct while staying wire-compatible with existing receivers.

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

### Security

- Updated workspace OpenMLS dependencies to `5cd48cd6de554068a024dac3f90316deae1cb0a1` (`libcrux-ecdsa` `0.0.10`, resolving `RUSTSEC-2026-0625`) and upgraded `rusqlite` to `0.41.1`. Inside this workspace and in published MDK release artifacts (`MarmotKit`, `Marmot C`, `wn-agent`), a root `[patch.crates-io]` override for `libsqlite3-sys` resolves bundled `sqlcipher-src` `420.0.0` (SQLCipher `4.20.0` / SQLite `3.54.1`, resolving `RUSTSEC-2026-0502`); downstream Rust consumers pulling MDK as a Git dependency must add the same patch to their root `Cargo.toml` (see `docs/integration/0.22.0.md`).
- Offer TLS 1.3 post-quantum hybrid key exchange (`X25519MLKEM768`, `0x11EC`, RFC 10024) first across all outbound relay WebSocket and HTTPS clients using `rustls`, `ring`, and pure-Rust `libcrux-ml-kem`, with 1-RTT fallback to classical `X25519` for peers without post-quantum support (#3971).

## 0.21.0 - 2026-12-04

### Breaking changes

- **`wn-agent` / `AgentConnector` dev and debug modes fail closed outside literal loopback or offline setups:** Passing `--dev-allow-any-invites` (`MARMOT_AGENT_DEV_ALLOW_ANY_INVITES=1`) or `--debug-controls` (`MARMOT_AGENT_DEBUG_CONTROLS=1`) now rejects non-loopback configured/persisted relays, non-loopback group/retained routes, and discovered public relay lists unless running offline (`--no-default-relays`) or with literal loopback relays and `--allow-loopback-relays`. Container deployments and phone-test harnesses should migrate to normal fail-closed allowlists via `MARMOT_WELCOMER_ALLOWLIST` and `MARMOT_ALLOWED_USERS`.
- **`MarmotAppConfig` adds `pub loopback_only_relay_endpoints: bool`:** Because `MarmotAppConfig` is not `#[non_exhaustive]`, Rust callers constructing it via exhaustive struct literals without `..Default::default()` must add this field (defaults to `false`).
- Account schema 234 adds an unread mention index. Older MDK binaries cannot open upgraded account databases.
- Account schema 235 adds `cgka_openmls_write_epoch` and triggers on protocol tables. Older MDK binaries cannot open upgraded account databases.
- Account schema 237 adds a `schedule` column to `cgka_transport_fanout`. Older MDK binaries cannot open upgraded
  account databases.

### Added

- Persist durable per-route slow-group pacing and rolling-hour route budgets (`account_recovery_route_pacing` and `account_recovery_route_budget`, schema migration `0236_recovery_route_pacing`, updated inside existing recovery transactions with `Inbox`, open conversation windows, and explicit `repair_full_history` exempt, and cleared on every post-rearm repair exit): group routes with consecutive progressing `DeadlineReached` debt quanta or moving incomplete re-check quanta demote behind healthy background groups (class 4) after 2 slow quanta, stay excluded from quiet-sweep batching, and are capped to at most 1 concurrent relay lane across relays without sleeping when idle; `NoProgress`, non-moving re-check, or low-yield (`>= 1 MiB` fetched with `< 60 s` newly covered) debt quanta additionally enter exponential backoff (`30 s` doubling to `30 min`) after 4 slow quanta; both proven and saturated fallback quiet-sweep batches attribute fetched wire bytes per route from demultiplexed events while preserving the exact single account total; and per-route caps (`600` quanta/hour or `128 MiB`/hour) pause only the offending group without tripping the account-wide breaker.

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

### Security

- Removed baked-in `MARMOT_AGENT_DEV_ALLOW_ANY_INVITES=1` and `MARMOT_AGENT_DEBUG_CONTROLS=1` defaults from `Dockerfile.openclaw-marmot`, `docker-compose.yml` phone-test services, and the Hermes container entrypoint; container entrypoints now seed `MARMOT_WELCOMER_ALLOWLIST` and enforce fail-closed allowlists by default.
- Enforced `loopback_only_relay_endpoints` across transport, discovery, publish, NIP-11, and NIP-46 remote-signer relay-safety checks when `AgentConnector` runs with `--dev-allow-any-invites` or `--debug-controls`, and blocked adding non-loopback account relays or creating groups with non-loopback relays while those modes are active.

## 0.20.0 - 2026-12-01

### Breaking changes

- `chats_closed_to_linked_devices` (MarmotKit and C `marmot_chats_closed_to_linked_devices`) now lists the chats that
  can't take any device of this account instead of counting them. Each entry carries the chat's `group_id_hex`, a
  `reason` (`AccountDevicesOff`, `ChatRelays` or `DeviceLimitReached`) and the chat's group reason from
  `account_devices_activation` as `activation`, so Settings → Devices can group them into chats this account can turn
  on, chats waiting on an admin or on member updates, and chats at the device limit. Hosts that showed the count read
  the list's length; C hosts free it with `marmot_chat_closed_to_linked_devices_list_free`.
- The kind 477 post-link chat inventory carries a required `closed` count. Devices on earlier builds with device
  groups turned on drop pages from upgraded approvers, and upgraded devices drop theirs, so link progress shows as
  unavailable until both devices update.
- `account_devices_activation` (MarmotKit and C `marmot_account_devices_activation`) returns a readiness record instead
  of the bare reason: `activation` (the group's reason, the same for every member), `own_account` (set when this
  account's own devices hold activation back: `NeedsUpdate`, `NeedsReplacement` or `DeviceLimitExceeded`) and
  `blocking_accounts` (each account that holds it back with one reason, filled only for an active admin, so the admin
  knows whom to ask). Read `activation` where the bare reason was read; C hosts free the record with
  `marmot_account_devices_readiness_free`.
- `disbanding_blockers` (in `AppGroupMlsState`, MarmotKit `AppGroupMlsStateFfi` and `GroupManagementStateFfi`, and
  their C mirrors) now lists accounts only for an active admin; it is empty for other members. New
  `has_disbanding_blockers` and `own_account_blocks_disbanding` tell every member whether disbanding waits on member
  updates and whether this account's own devices are among them. Hosts that tested `disbanding_blockers` for
  emptiness read `has_disbanding_blockers`.
- Account SQLite schema migration `0233_drop_gen2_recovery_tables` drops the retired Gen-2
  recovery tables (`account_recovery_scopes`, `account_recovery_obligations`,
  `account_recovery_state`, `account_recovery_comparison`, `account_recovery_conversion_counts`,
  `account_recovery_conversion`) and removes the Gen-2-to-Gen-3 conversion code path; older
  binaries refuse schema 233 and downgrade is not supported. Before dropping the tables,
  unconverted pre-0.15 databases preserve live delivery-loss evidence and pending explicit
  history repairs into Gen-3 state, while legacy Gen-2 parked/dismissed/known-event/maintenance
  obligations (including parked known-event notices) are retired.
- Account SQLite schema migration `0232_epoch_gap_gen3` replaces the legacy epoch-gap rows in
  `account_recovery_obligations` and `account_recovery_epoch_gap_retries` with the native Gen-3
  `account_recovery_epoch_gaps` table and drops the dead Gen-1 `app_epoch_stall_evidence` and
  `app_group_recovery_failures` tables. Older binaries refuse schema 232; downgrade is not supported.
- Added explicit local queue-backpressure variants (`SliceReply::Busy`, `SecondReply::Busy`, `IdsReply::Busy`, `SweepEnd::LocalBusy`, `CompareEnd::LocalBusy`, `DirectoryInspectionError::LocalBusy`, and internal `FiniteEnd::Busy`) so local finite-request admission timeouts are never misclassified as relay `Unreachable`/`TimedOut` faults or silent record absence.
- `marmot_forensics::v5::Event` adds `GroupAddedLeaves` (with `AddedLeafMember`) for the new `group_added_leaves` row.
  The enum is not `#[non_exhaustive]`, so exhaustive matches add an arm.
- Rust callers can inject an `EntropySource` for engine draws and kind-445 sealing and signing (mdk#3497).
  `NostrMlsPeeler::new` takes an entropy source and a wall clock. Use `Default` for system sources.
  Pass a clock to `NostrTransportEvent::new_unsigned`, or use `new_unsigned_at` with an explicit timestamp.
- `nostr_directory::SlotPublication` adds a `complete_endpoints: Vec<TransportEndpoint>` field recording the relays that returned the winning publication and completed their read; downstream Rust callers that construct or exhaustively destructure `SlotPublication` must include or ignore `complete_endpoints`.
- Added `follows_created_at: u64` to `nostr_directory::UserDirectoryRecord` and `storage_sqlite::PublicDirectoryUserRecord`, and `created_at: u64` to `nostr_directory::FetchedFollowList`, backed by schema migrations `0004_follows_created_at` (directory cache) and `0006_directory_follows_created_at` (shared storage).
- `fs_private::create_dir_all_private` now routes Unix path creation through `prepare_directory_path`, refusing
  user-owned symlinked ancestors and world-writable aliases such as `/tmp` on macOS (allowing only trusted root-owned
  platform aliases and preserving the current directory `.` without altering its mode) (mdk#3799).
- `marmot_account::AccountHome` now rejects Windows-reserved device names (`CON`, `CONIN$`, `CONOUT$`, `PRN`, `AUX`,
  `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, and superscript variants), leading/trailing spaces, trailing dots, and
  Windows-forbidden filename characters on newly created or imported account labels across all platforms (existing Unix
  account records remain readable, updatable, and removable), `AccountHome::account_dir` now panics on unsafe
  path-traversal labels (use `try_account_dir` for untrusted input), and local-file secret reads (`secret.json`) now
  refuse group/world/executable/special permission bits with `PermissionDenied` (fix with `chmod 600`) (mdk#3799).
- Account SQLite schema advances to migration `0230_recovery_hot_path_indexes` (adding three partial hot-path indexes on `account_recovery_units`); databases upgraded to schema 230 cannot be opened by older binaries.
- `MarmotAppEventError::Json` now carries a closed `MarmotAppEventJsonError` category instead of raw parser text,
  `SecretBytes` is now a redacted-`Debug` zeroizing newtype returned by `open_history` and `open_with_recovery_key`,
  `DeviceRosterV1::leaf_tag_key` is wrapped in `Zeroizing<[u8; 32]>`, and `GroupBlossomImageV1`,
  `AppGroupImageComponent`, and `RecoveryWords` implement `Drop` and `ZeroizeOnDrop` (mdk#3796).
- Removed the retired pre-#2660 `NostrSdkRelayClient::reconcile_subscription`, `NostrTransportAdapter::record_reconciliation`, and `NostrReconciliation*` types from `transport-nostr-adapter` (along with the doc-hidden `reconcile_inbox_history` / `reconcile_group_history` wrappers on `transport-nostr`). Account history recovery uses `sweep::run_sweep` and `compare::run_comparison` over `SdkSweepRelay`.
- `storage-sqlite` now enforces `SqliteStorageOptions::cipher_compatibility` and
  `SqlCipherHardening::cipher_compatibility` (`1..=4`) after `PRAGMA key` with no silent format fallback, and rejects
  unsupported values outside `1..=4` before keying. Default `cipher_compatibility = 4` databases are unaffected; callers
  that previously created a database with a non-default value (such as `3`) produced a SQLCipher v4 file on disk and
  must reopen it with `cipher_compatibility = 4` (or migrate/rekey it offline).

### Added

- Link progress (`LinkChatProgress`, MarmotKit `LinkChatProgressFfi`, C `MarmotLinkChatProgress`) carries `closed`:
  how many of the approver's chats take no device of this account and are left out of `total`, on both the approver
  and the new device, so the new device can show "2 chats synced · 14 not ready yet". A closed chat that already
  holds the new device is not counted.
- Hosts can tell a user that their published inbox list keeps invitations sent through it from reaching them:
  `account_relay_health` lists each relay of the account's inbox and NIP-65 lists with its roles and whether the relay
  policy allows it, and raises a `Critical` warning for a published inbox list that is empty or allows no relay
  (including the fallback to the default relays, which raised nothing before), a `Warning` for refused entries beside
  allowed ones and a `Notice` for a single allowed inbox relay, in MarmotKit and C. `RelayHealthChanged` reports changes
  that come from the relay lists only, never a relay connecting or disconnecting; connection changes come from the
  existing `subscribe_relay_liveness`. It reads only held data and never dials; an inbox list MDK does not hold yet
  raises no warning.
- Bounded TLA+ safety and liveness model for Gen-3 inbound history recovery
  (`formal/liveness/InboundRecovery.tla` and `formal/liveness/verify_inbound_recovery.py`, wired
  into `just tla-liveness`), verifying coverage certification, bounded epoch-gap visits, unit
  failure caps, crash/restart resumption, and progressive uncover/parking liveness with 8
  sensitivity mutants and 4 reachability witnesses.
- C and MarmotKit can durably submit tagged text, inline replies, NIP-22 thread messages with attachments, and pack
  stickers. Retrying the same accepted request with its original client token after restart returns the original ID.
- Hosts can read whether each invite reached the invited account's inbox relays: `invite_deliveries` returns one
  durable answer per group and invited account (`Waiting`, `Sending` with the latest problem, `RelayAccepted`,
  `Undeliverable` or `Cancelled`, with device and relay counts), and `InviteDeliveryChanged` reports each change, in
  MarmotKit and C (mdk#1706). `RelayAccepted` means a relay stored the Welcome, not that the recipient received it.
  Only invites sent after the upgrade are listed; an older Welcome stays in `pending_welcome_deliveries`.
- Added `FiniteRequests::shutdown` in `transport-nostr-adapter` to reject new finite requests, retire active slots (suppressing unsent REQs and sending `CLOSE` for already-sent active requests on live clients), end active/waiting requests as `Disconnected`, and join tracked `send_msg(req)` and `CLOSE` cleanup tasks (also invoked by `NostrSdkRelayClient::shutdown`).
- A v5 audit row, `group_added_leaves`, follows each `group_baseline`: the group's accounts that hold a leaf no commit
  or Update has replaced since its Add, each with the earliest lifetime end of the KeyPackages those leaves were built
  from, in Unix seconds, and an empty list when there are none. A joiner that judges those lifetimes refuses every
  Welcome into the group once one has passed, so the row names the dormant member holding invites back. The White
  Noise audit receiver must accept the new kind before a build that writes it ships.
- Hosts can tell a user that an inbox relay refused to serve their invitations: `check_account_relays` asks each of the
  account's inbox relays once for its gift wraps, on a connection of its own, and marks a relay `Healthy` when it
  answers, `Failing` when it gives an explicit policy refusal to the account's own key (authentication refused as
  restricted, blocked or payment-required; payment required; restricted or blocked), and `Suspected` when the check
  could not verify it. A `Warning` names a failing inbox relay beside a usable one, and the existing `Critical` also
  fires once every inbox entry is refused or failing. The account worker runs the check, once at each start for an
  account whose own key signs and on request; results belong to the running account and are never stored. A check no
  relay answered changes nothing. A request while a check runs is refused at once with the new `RelayCheckRunning`
  error (MarmotKit) or `MARMOT_STATUS_RELAY_CHECK_RUNNING` (C). In MarmotKit and C.
- Added `fs_private::open_existing_regular_nofollow` to open existing regular files without following symlinks or
  blocking on FIFOs, `media_store::format::checked_file_bytes` for overflow-checked encrypted file-length calculation,
  and `marmot_account::AccountHome::try_account_dir` for fallible account-directory resolution (mdk#3799, mdk#2554).
- Added read-only, range-bounded `SqliteAppStorage::transport_reconciliation_inventory_since` and `SqliteAppStorage::transport_reconciliation_inventory_in_range` queries for NIP-77 comparison and re-check planning.
- Withdraw your vote from an open single-choice or multiple-choice poll. A withdrawal removes your selection from the tally and voter list, and you can vote again before the poll closes. Older clients do not display withdrawals.
- Added `NostrSdkRelayClient::from_builder_with_account_signer` in `transport-nostr-adapter` so authenticated publish and receive SDK clients share one factory path.

### Changed

- `account_devices_activation` gives every member, admin or not, the group-wide reason account-devices can't be
  turned on yet, so hosts can show a readiness screen to everyone while a group waits. `NotAdmin` now means every
  device is ready and the group waits only on an admin. No answer says which of an account's devices hold activation
  back, or how many. A non-admin's `enable_account_devices` in a group that something else holds back now fails with
  `AccountDevicesActivationRefused` and that reason instead of `NotGroupAdmin`.
- Linking a device now records the new device's signature key in its device-group roster entry in the Commit that adds
  it, instead of leaving the new device to write it later (marmot#521, mdk#3679). A key in an entry no longer means the
  link is made: a link counts as made once the new device's own first Commit in the device group lands. Until then the
  new device tags nothing outside the device group, and its first Commit there is a roster update writing its history
  key, or a self-update when the entry needs no change. A device refuses a device-group Welcome whose roster binds its
  entry to another key or another slot; a keyless entry from an approver that has not updated still joins. Removal,
  inactivity, sign-out, sibling chat gaps and the private KeyPackage hand-off read "made" the same way, and same-account
  sibling Adds are refused with the new `SiblingAddRefusal::LinkPending` until the sibling's link is made. Receivers
  do not enforce the new roster rules yet.
- App performance counters and timings, including maintenance spans, now require the `app-performance-telemetry` build feature. Without it, Rust, UniFFI, and C snapshots keep their shape but return zero counters, empty histograms, and no runtime series. OTLP builds without the feature still export relay metrics; product analytics is unchanged.
- An admin's device now turns on account-devices (`marmot.group.account-devices.v1`) by itself in each group that can
  take it, once every member device advertises it, after a random delay of up to 15 minutes, while device groups are on
  (`MarmotAppConfig::with_device_groups`, on by default). Admins no longer have to tap "turn on" for each group;
  `enable_account_devices` (MarmotKit and C `marmot_enable_account_devices`) still turns it on at once. It follows the
  spec change in marmot#528.
- Every device-group Commit is now held to the roster's key-binding rules (marmot#521, mdk#3679), whoever sends it:
  each added device gets a new entry, in that Commit, with its leaf's signature key; an entry's key never changes;
  a device's entry is removed only together with its leaf; a `removed` record keeps only the key its entry had; and no
  leaf changes its signature key. A Commit or proposal that breaks one is refused. Only new Commits are checked, so
  existing device groups keep working. One known interim gap: a late Commit that makes a device replay its last few
  device-group Commits re-checks them, so a link made before upgrading, by an Add that set no key, can lose to a rival
  branch while it is still among the last five Commits; that device then relinks. A device-group Welcome must record the joining device's key in its entry, and
  a device never writes its own key after its Add.
- Removing a linked device finds its device-group leaf by the key its entry carries and removes it with the entry.
  Removing the device that founded the device group now takes its leaf too, though OpenMLS built that leaf from a
  KeyPackage: the engine counts a founder's link as made.
  The fallback that also searched for a leaf tagged with a self-signed device tag is gone, from both removal and the
  cleanup of chat leaves (`Engine::own_account_self_signed_tags` is removed).
- Updated `DirectoryRelayPlane` in `transport-nostr` to track coalesced directory fetches with waiter-counted cancellation and bounded `MarmotRelayPlane::shutdown()` cleanup, and removed the unused idle `Client` from `NostrSdkDirectoryRelayFetcher::standalone()`.
- Consolidated `RecoveryRunner` backoff tables, live-tail/repair bounds, transactional settle/rearm
  writes, and `marmot-session` recipient-challenge hold evaluation onto shared helpers.
- Maintenance queues an MLS self-update as soon as it detects stale chat capabilities, instead of scheduling it up to
  five days out. The quiet period, contention jitter, and commit safety checks still apply.
- Epoch-gap return visits now uncover a progressive lookback window on required relays only
  (`24h` on visit 1, `72h` on visit 2, `7d` on visit 3, full route coverage goal on visit 4+,
  clamped by retention, route coverage goal, and rejoined-copy floor), sparing older proved
  coverage on recent stalls and best-effort relays while still reaching older missing commits
  before parking.
- `GroupCatchingUp` now lifts automatically after 24 hours or once automatic epoch-gap recovery has
  given up (parked after exhausting visits or dismissed via `dismiss_history_notice`), while keeping
  `acknowledge_group_catching_up` during the active bounded catch-up window.
- `GroupRecoveryStatus::automatic_recovery_failed` remains ABI-compatible and is now driven solely
  by non-terminal parked automatic rejoin (`GroupRejoinStatus::Parked`); parked epoch gaps remain
  surfaced via `HistoryNotice` and `history_may_be_incomplete`.
- `RelayHealthChanged` also fires when an inbox check changes a relay's state, never when one confirms it.
- The engine no longer awaits the account signer, which may be a remote NIP-46 signer (mdk#3498). Welcomes and
  recovery control are sealed and unsealed by an `InboxSealer` that `marmot-session` owns: pass one to
  `SessionConfig::new` or `SessionConfig::with_storage` (for Nostr, `NostrInboxSealer::new(signer, clock)`), and
  build `NostrMlsPeeler` without a signer. A new chat whose Welcomes cannot be sealed is still created; maintenance
  delivers already sealed Welcomes before trying the signer for unsealed ones. It marks an unsealed Welcome expired
  at its deadline without asking the signer. Prepared invites and recovery Adds bind their sealed Welcome rows
  with the first commit fanout. If an invite is dropped during sealing or preflight, maintenance attempts to roll
  it back and retries a failed rollback.
- Wake-collection runtimes and clients configured with `CursorPersistence::Frozen` (iOS Notification Service Extension and notification actions) now skip eager per-group MLS hydration on account open and reconnect, keeping lightweight routing indices active and hydrating only the specific group(s) targeted by an incoming push event, notification reply, or group query while suppressing unsolicited outbound fanout wakes, Welcome retries, and push-token gossip retries.
- Eliminated per-quantum SQLite write locks on read-only recovery budget, probe, and reconciliation-inventory lookups, added partial hot-path indexes on `account_recovery_units` (migration 0230), and removed the duplicate adapter live-count observation inside each recovery runner debt turn.
- Moved `RecoveryRunner` NIP-11 relay-capability HTTP fetches ahead of `RecoveryCreditPool` permit acquisition so slow or stalled NIP-11 fetches no longer hold scarce process-wide recovery credits across accounts or relay lanes.
- Added bounded multi-`#h` quiet-sweep batching (up to 16 overlapping group routes per relay) over `SweepRelay::fetch_group_batch_slice` so quiet group routes on the same relay certify in one `REQ` + `EOSE` round-trip when below the relay's cap, while strictly demuxing returned events by `#h` tag, preserving `OpenAttempts` and transactional settlement/refund semantics, and falling back cleanly to per-route sweeps on any capped, `more`-hinted, closed, or uncovered reply.
- Added bounded per-relay concurrency lanes (up to 3 distinct relays concurrently, strictly at most 1 in-flight quantum per relay URL) in `RecoveryRunner`'s background loop so a slow or stalled relay cannot block healthy relays in the same account, while keeping foreground explicit passes/repairs deterministic and draining/refunding in-flight lanes cleanly on shutdown.
- Refreshed `RecoveryRunner`'s per-spell reconnect-probe allowance on genuine `ConnectivityRestored` signals while keeping duplicate reconnect flaps within the same outage spell capped at one probe.
- Skip a duplicate outbox relay-list read when discovery already got a complete reply from that relay, even if another relay stalled. KeyPackage reads still follow route selection.
- Replaced dated nightly pre-releases (`*-nightly.YYYYMMDD`, `nightly-meta/latest.json`) with daily canary-gated SemVer Release Candidates (`<track>-vX.Y.Z-rc.N`, `rc-meta:rc/latest.json` schema 2, `rc/signature_delta.json`) and one-click Stable promotion (`promote-release.yml` / `just promote-rc`).
- Migrated strict directory reads (`fetch_directory_events_with_completion`) in `transport-nostr` onto chunked `FiniteRequests` using per-REQ raw-vs-admitted EVENT accounting (`raw_items == received_items`) and retired the duplicate `DirectoryWireTransport` wrapper.

### Removed

- Retired the `nightly-releases.yml` workflow and `nightly-meta/latest.json` update stream; retention continues expiring legacy `*-nightly.*` pre-releases older than 30 days.

### Fixed

- `marmot-app` account workers now track, cancel, and drain all worker-spawned async and blocking tasks (media HTTP transfers, attachment and avatar store completion, housekeeping/sweep/migration passes, retry timers, and post-create catch-up) before teardown evicts caches or removes account directories, and pass already-open storage handles instead of reopening databases in background tasks.
- `marmot-app` now acquires account teardown fences in one canonical order across `remove_account`, `deactivate_account`, and `reset_incomplete_account_setup`, preventing lock-order inversions and unfenced setup resets.
- `marmot-app` now splits host group-scoped and account-wide worker channels so parking account-wide commands at `PARKED_LIMIT` during `CheckSignIns` no longer starves group commands, and bounds in-memory deferred worker command queues with channel backpressure.
- `UnlinkedPublishGate` now caches per-account resolution without rescanning `account.json` on every call and always returns the shared account stop handle so recovery or `lift_failed_link_publish_stop` unblocks existing publishers after transient lookup errors.
- Dropping `subscribe_messages`, `subscribe_timeline_messages`, `subscribe_chats`, `subscribe_group_state`, or `subscribe_notifications` now exits its background forwarding task immediately instead of leaking broadcast receivers until runtime shutdown.
- Hardened low-level runtime hygiene in `marmot-app`: replaced unchecked mutex `.lock().unwrap()` calls in `client/sync.rs`, stopped emitting rejected or device-group-kind application messages into `SyncSummary.events`, and made reconnect `drain_deferred_hydration` cancellation-aware on shutdown.
- Batched the recovery runner's re-check survey into one storage read and reused the unit states and relay cooldowns
  already loaded by the debt survey, eliminating hundreds of per-unit SQLite lock acquisitions on every recovery step
  for accounts with many chats.
- `wn-agent` answers a control request it cannot read with an `error` response instead of closing the connection
  silently (mdk#2242): `unsupported_protocol` for a missing or wrong `marmot_agent_control`, `unknown_request` for an
  unknown `type`, and `invalid_request` for anything else, naming a missing or repeated field and echoing the request
  `id` when it could be read.
- Detached quorum-met secondary relay publishes for frozen `OutboundFanout` commits and application messages into background completion tasks in `marmot-session` and `marmot-app` instead of cancelling them at quorum, preventing spurious `publish_acknowledgement_unknown` failures, secondary relay socket teardowns, and 30-second retries.
- Migration `0233_drop_gen2_recovery_tables` cleans up any pre-PR-#3877 leaked group-route recovery
  rows and orphaned group recovery rows across Gen-3 ledger tables, advancing
  `account_recovery_coverage_uncover_state.pruned_through` and pruning relays referenced solely by
  leaked rows.
- Post-begin `debt_turn` failures in `RecoveryRunner` now refund the open unit/re-check attempt as
  `Unanswered` instead of leaving an unsettled attempt open until runner stop.
- Multi-step `RecoveryRunner` settle, reconnect, and explicit repair re-arm storage writes now run
  atomically inside `SqliteAppStorage::with_transaction`.
- An invite's or new chat's Welcome that reaches its delivery deadline (mdk#3589) now ends for good the first time MDK
  sees the deadline passed while the Welcome is owed: a device clock set back afterwards no longer makes it sendable
  again, and `redeliver_welcome` publishes nothing for it. A Welcome still staged with its unconfirmed commit is read
  by the clock until that commit resolves, so a clock set back meanwhile can let it go out once the commit confirms. Its v5 `welcome_withdrawn` row with reason `expired` and its
  `InviteDeliveryChanged` are recorded once, also when the deadline passed while the app was closed: then on the next
  start. A relay attempt that started before the deadline and fails after it no longer reports
  `WelcomeDeliveryPending`. On the first start after this upgrade, every Welcome already past its deadline is recorded
  this way.
- An invite's or new chat's Welcome that no inbox relay stores is no longer retried for weeks (mdk#3589). It has a
  delivery deadline, 7 days after it was made or its KeyPackage's expiry if sooner; after that nothing sends it, not
  the startup retry, maintenance or `redeliver_welcome`, it leaves `pending_welcome_deliveries`, and
  `invite_deliveries` reads it `Undeliverable` with what its latest attempt found. When the deadline passes while the app runs, the v5
  audit records the end as `welcome_withdrawn` with reason `expired`. A Welcome owed from before this upgrade is held to 7 days from its gift
  wrap's timestamp, so the oldest end on the first start. The startup retry no longer skips relay backoff: it asks
  only relays never asked and those whose backoff has passed. The invitee stays a member.
- Cancelling a Swift task now cancels the throwing MarmotKit call it awaits, commands and subscription receives
  alike, and releases the native references that call holds without `shutdownAndClose()` (mdk#3670). Calls whose
  work must finish, such as `shutdownAndClose()`, `removeAccount()`, `signOut()`, `signOutAndWipe()` and the `login*`
  calls, still run to completion, and the receives generated without `throws` gain throwing `nextCancellable()`
  adapters. An audit of every async export found eight whose steps could be torn by a cancel; they now keep running
  when a Kotlin or Swift caller cancels them: sign-out, sign-in, account removal, the three logins, NIP-46 signer
  removal and the audit-log switch. Overlapping audit-log switch calls end with the last stored value.
- When the app's account worker publishes a Welcome (an invite's, a new chat's, or a retry of either), the first pass
  now reaches every inbox relay of its recipient, not only the first relay that acknowledged it. Each relay is asked
  on its own. The Welcome is still marked delivered at the first acknowledgement, and the host and the account worker
  do not wait for the other relays. Their answers are recorded once all of them have answered. If the worker stops
  waiting first (at the shutdown bound, a reconnect, sign-out or unlink), nothing more is recorded: those relays stay
  owed and are retried after their backoff, and one that already stored the Welcome answers duplicate. A Welcome whose
  only acknowledgement came from a relay that accepts gift wraps but cannot serve them back no longer depends on a
  retry 30 seconds later, which a closed app never ran. `redeliver_welcome` and runtimes that publish Welcomes inline
  still stop at the first acknowledgement.
- An invite's Welcome whose recipient has no usable inbox relay no longer retries, and records a routing failure, on
  every maintenance pass while it is owed (mdk#2261, in part). Its recipient is retried 10 minutes later, then at
  doubling intervals up to 6 hours; the pacing is kept in memory, so each app start still makes one attempt. Each
  retry uses the recipient's inbox route as the account last loaded it from the local directory cache: MDK does not
  look the recipient's relay list up again, so such a Welcome still goes out only once a new list reaches the cache
  and the route table, in practice through a new invite to that person. The audit records why no route was found:
  `no_eligible_route` for an empty or unusable list, `route_resolution_failed` for no list known.
- A device linked soon after another no longer shows the account's accepted chats as invitations for up to an hour,
  where a decline turned into a leave on every device (mdk#3556). Each device broadcasts its small state to a newly
  listed device at once, and adds it to a chat only after that chat's invitation decision went out. During a relay
  outage the chat can still show as an invitation until the decision is delivered. The account database advances to
  schema 222.
- Automatic recipient rejoin in `Phase::Challenge` no longer burns `MAX_RECIPIENT_ATTEMPTS` while
  its trusted device group is held by an epoch gap; maintenance waits until the hold expires.
- A group with an empty-required retained prior route no longer skips epoch-gap return visits on its
  servable current route.
- An epoch-gap visit whose required sources all stop pursuing (broken without a live probe, retired,
  or saturated) now finishes with backoff and parks visibly instead of locking `in_progress` forever.
- Releasing a receipt for a group with an already-exhausted epoch gap no longer un-parks and flickers
  its `HistoryNotice`.
- Leaving a stalled epoch onto a `ContestedForkDeferral` now clears the superseded older
  `stalled_epoch` intent and handoff while still scheduling local convergence.
- `TransportDeferredCapacity` resource refusals emitted in both `GroupEvent` and `IngestOutcome`
  during one ingest are now observed once by the stall detector.
- Admitted finite requests in `transport-nostr-adapter` against a shared global queued-byte budget (192 MiB default, FIFO reservation with single-request exclusivity above capacity and sharing-group reservation so `FiniteRequests::sharing` reserves its shared budget once plus one private frame per active relay) so concurrent sweeps and directory reads bound queued frame memory without starving peer relays.
- Purged all route-keyed recovery ledger, unit, fence, staged-event, loss-bound, and copy tables (plus relays referenced exclusively by deleted routes) atomically when routes are deleted, terminal groups are locally deleted, or groups are forgotten locally under `secure_delete`.
- Pruned empty retired `account_recovery_units` rows and aged unreferenced `account_recovery_relays` rows during retention pruning (`prune_recovery_coverage`) so dropped relays and routes do not accumulate permanently.
- Prioritize open conversations (fenced open conversations first, then unfenced open conversations and the account inbox) ahead of background fenced groups in the history recovery runner so a batched group live-REQ fence cannot starve the active chat or incoming Welcomes.
- Unified GroupContext admin-policy (`0x8003`) and group-lifecycle (`0x800c`) validation across Legacy and Current profiles, rejected caller-supplied `0x800c` overrides during group creation and `UpdateAppComponents`, rejected joining `Disbanded` Welcomes in both profiles, and tightened wire bounds on `DeviceRosterV1::devices` and `SiblingWelcome::decode` relay lists (#3795, #2455, #2456).
- `AccountDeviceRuntime::key_package_network_maintenance_due` and `maintenance_due` no longer report KeyPackage publication work as continuously owed when zero writable KeyPackage publication endpoints are configured, while keeping private-material expiry deadlines scheduled (follow-up to #3777).
- Expired KeyPackages can now be retired from local MLS storage after their lifetime elapses, and session maintenance no longer republishes, fans out, or retains expired pending or current KeyPackages (mdk#3730).
- Fallback KeyPackage relay routing now excludes relays that the account's NIP-65 list explicitly declared as read-only when declared write relays are empty or unsafe, and persisted KeyPackage retries honor current relay policy without stranding empty-route intents (mdk#3730).
- Background KeyPackage maintenance (startup cutover, worker maintenance, KeyPackage catch-up, and automatic group-recovery recipient Challenge publication) is now deferred while interactive onboarding is unfinished, unifying invite/group recovery and KeyPackage catch-up under `maintenance_passes` (mdk#3730).
- Resend a device's current KeyPackage when a relay that previously accepted it serves the device's older KeyPackage again.
- Switched `transport-nostr`'s live directory notification forwarder from SDK first-seen `ClientNotification::Event` to per-message `ClientNotification::Message(RelayMessage::Event)` with independent supplied-bytes verification on every copy so SDK pool deduplication cannot hide later relay copies or rebuild replays.
- Guarded `nostr-directory`'s cached KeyPackage and kind-3 contact-list ingestion against older or equal-second stale replays and existing KeyPackage deletion/replacement barriers, and cleared cached `entry.key_package` entries when live kind-5 deletions or newer malformed kind-30443 replacements fence them.
- Hardened `media-store` local file handling and concurrency invariants (mdk#3799, mdk#2554): in-flight file tracking
  now uses per-file reference counts so concurrent readers and sweeps do not drop active leases prematurely, cached
  readers check a revocation generation before re-insertion (invalidated both before and after loss commits) and mark
  missing files lost on reopen without swallowing catalog errors, reopen and trim paths reject symlinks and non-regular
  files (clearing invalid wire checkpoints and continuing sweeps without opening them), writer buffers zeroize on drop
  and honor poisoned state on flush, catalog sweeps verify regular files and valid layout sizes, and file-length/offset
  math uses checked arithmetic.
- Hardened `marmot-account` account-wipe cleanup and local secret I/O (mdk#3799, mdk#819, mdk#2145): account removal
  now resolves shared-credential checks before the tombstone rename commit and unconditionally scrubs tombstoned local
  secret files and removes the tombstone directory post-commit before propagating any independent secret-store deletion
  error; Windows secret reads verify live handle linkage so scrubbed or moved-aside handles are rejected and retried;
  tombstone roots use owner-only permissions; local secret reads reject symlinks and oversized files and pre-allocate
  the bounded zeroizing buffer; and zero-scrub overwrites use bounded fixed chunks.
- Hardened `fs-private` local directory, file, and Unix socket helpers (mdk#3799): directory and file opens pass
  `O_NONBLOCK`, private file helpers verify regular files and tighten permissions before truncating, and private Unix
  socket binds serialize staging within a process so concurrent same-PID binds cannot collide.
- Odin hosts can statically link the Markdown parser without duplicate runtime symbols. The parser also builds for
  GNU Windows targets with LLVM-MinGW.
- Bounded secondary catch-up `RetryableUnavailable` retries on already-confirmed `OutboundFanout` commits and already-accepted application messages with exponential backoff (`5s` doubling up to `1h`) and a `24h` secondary catch-up retention TTL so dead secondary relays do not spin or accumulate perpetual fanout rows, while keeping below-quorum and unconfirmed (`Pending`) commits on prompt `5s` retries without ever expiring them.
- Aligned `transport-nostr-adapter` per-attempt publish timeouts (`6s` SDK OK/AUTH wait, `7s` attempt ceiling, `500ms` retry backoff, `5s` connect wait) strictly inside the `20s` outer publish deadline (`SDK_RELAY_PUBLISH_OVERALL_WAIT`), preventing second publish attempts from being aborted mid-flight on slow relays.
- Consolidated maintenance Welcome retries onto detached background Welcome waves (`WelcomeRuns`), aligned unmet Welcome retry retention to `deliver_until` (clamping to `24h` secondary catch-up only after `required_acks` is met) so `attempt_count` and hourly exponential backoff do not reset daily, and reconciled unmet Welcome targets against current inbox routing so updated or cleared kind-10050 lists take effect promptly.
- Paced due maintenance `SelfUpdate` commits to at most two per maintenance pass, prioritizing manual and post-join rotations ahead of periodic leaf-refresh backlogs so multi-group upgrades or resumes do not trigger burst commit storms.
- A finite history read whose caller stops polling it while its REQ waits to be queued no longer holds up live
  events on that relay connection. Before, the read could hold the SDK's subscription lock until it was polled
  again.
- Quiesced three permanent 15-second background wake loops: watched Welcomes held by fanout backoff, route-retry pacing, or detached publishes now schedule maintenance at their stored retry/expiry times; parked `Unrecoverable` groups and manual rejoin offers awaiting explicit confirmation no longer keep session maintenance owed; and parked (`NeedsDeepRepair`) epoch-gap demands no longer keep the 15-second recovery seam polling.
- Coalesced contiguous covered and retired spans in periodic NIP-77 recovery re-checks and clamped re-checks to a
  rejoined group's copy floor (excluding `BeforeThisCopy` spans), eliminating high-request re-check storms over
  fragmented pre-rejoin history.
- Scoped `CursorPersistence::Frozen` wake-collection recovery (such as iOS Notification Service Extension wakes)
  strictly to groups that actually hold a buffered live frame behind a fence and suppressed background epoch-gap
  backfill visits during non-repair frozen wakes, avoiding account-wide sweeps across quiet unhydrated groups.
- Reconnecting a relay now immediately clears per-unit unreachable retry waits on that relay (while keeping timed
  probes for parked broken units intact), so live-fenced groups resume history recovery and message delivery without
  stalling for the 30-second unreachable retry wait.
- Fixed a `RecoveryRunner` background multi-lane deadlock where polling per-relay lanes in-task via `FuturesUnordered` could leave a lane holding a FIFO permit on the bounded worker-turn channel while `plan_background_lanes` awaited its own turn; background lanes now run on a `tokio::task::JoinSet` (abort-on-drop, cleanly drained on shutdown and foreground passes/repairs) and `AccountRunnerHost`'s turn channel is sized to `1 + RUNNER_MAX_CONCURRENT_RELAY_LANES`.
- Fixed `SqliteAppStorage::transport_reconciliation_inventory_in_range` opening a raw nested deferred transaction when called inside `SqliteAppStorage::with_transaction`, which caused multi-group `RecoveryRunner` batch planning (`select::begin_batch`) to fail with `LocalFailure` on NIP-77 relays.
- Fixed `RecoveryRunner` background multi-lane scheduling dropping `next_due` when spawning fewer than `max_concurrent_relay_lanes` lanes so a cooling or backed-off relay now wakes on schedule even while a slower lane stays in flight.
- Engine audit error details use a closed classifier without forwarding free-form error text, projection error display
  omits raw message identifiers, symmetric key holders and group-image transfer types redact `Debug` output and erase
  keys on drop, and SQLCipher salt reads enforce a size limit without including account paths in errors (mdk#3796).
- `marmot-app`: Disappearing-message retention sweeps now query SQLite directly for groups with expiring rows instead of skipping groups whose current policy is `0` or omitting non-chat-list groups, so previously sent disappearing messages still expire after retention is turned off. `RetentionSweepReport.groups` now lists only visible groups that had expired rows at sweep time.
- `marmot-app`: Backup passes now require complete multi-relay pointer discovery before condemning blobs or replacing pointers, and bound replacement pointer timestamps (including persisted replaceable-record floors) against excessive future clock skew.
- `marmot-app`: Blossom uploads and deletions now complete host and dial-safety validation before signing BUD-01 authorization events.
- `marmot-app`: Host-facing Welcome redelivery now enforces group visibility so internal device-group Welcomes remain hidden from host redelivery calls.
- Bounded active dry-run NIP-77 comparisons in `transport-nostr-adapter` (`sync_watching_neg_cap_detailed`) by the caller's `deadline`, so a relay sending non-converging `NEG-MSG` frames that continually reset `idle_timeout` cannot hold a per-relay NEG permit indefinitely.
- Stopped the account worker from retrying epoch-pinned invitation-decision sends on every unrelated loop turn while the trusted device group is still settling a local commit or pending convergence inputs.
- Hardened `storage-sqlite` database opening, deletion, compaction, and directory/media-catalog operations: SQLCipher
  compatibility and busy-timeout pragmas now apply in the order SQLCipher requires, migration `0228` and all
  `storage-sqlite` read/write boundaries canonicalize persisted `group_id_hex` values and checkpoint scopes to lowercase
  ASCII, key-package eviction watermarks preserve stronger deletion barriers across batch evictions, read-then-write
  storage transactions acquire immediate write locks under WAL contention, media-catalog paging and compaction recovery
  handle limits, retries, and close interrupts cleanly, and secure pruning scrubs full UTF-8 byte lengths and removes
  invalidated edits targeting pruned messages.
- Swift bindings no longer deadlock when cancelling an async MarmotKit `Task` concurrently with a native `RustFuture::wake` (mdk#3821): `uniffiRustCallAsync` now dispatches native future cancellation off Swift's `onCancel` handler (avoiding lock-order inversion between `AsyncTask`'s `StatusRecordLock` and `uniffi_core::RustFuture`'s scheduler mutex) and checks `Task.isCancelled` before polling so a pre-cancelled or woken-after-cancel task does not issue another native poll.
- Shared relay-wide `observed_cap` evidence across units of the same route kind on the same relay and added timestamp-guided single-event splitting for history sweeps on relays without a published NIP-11 `max_limit`, avoiding blind halving traps on sparse chats while keeping `SliceProof` strictly evidence-based.
- Capped the recovery runner's idle sleep at 15 minutes when a future deadline is scheduled and woke the runner on `ConnectivityRestored` so mobile suspend/resume and wall-clock jumps do not leave overdue probes or retries asleep.
- Removed the redundant account-wide `require_fresh_activation()` and `prepare_transport()` teardown from post-join history collection, relying on targeted group-subscription sync and per-route family reissue (including on rejoins) so healthy inbox and unrelated group subscriptions stay intact, and fixed `observe_replay_boundary` so a fresh relay reader after `deactivate_account` + re-activation is treated as an initial session connection rather than mid-session `ReceiverLoss` while still rejecting stale frames from the deactivated reader.
- Preserved durable relay `unreachable_streak` and exponential cooldown state across bare reconnect notifications until a recovery attempt actually answers, allowing at most one bounded reconnect probe per continuous outage spell (spent as soon as the probe begins so timeouts cannot spin) so 5-second reconnect flaps cannot reset backoff, and prioritized healthy relays (`unreachable_streak == 0`) ahead of degraded relays in recovery selection.
- Switched live kind-1059 inbox delivery in `transport-nostr-adapter` from SDK first-seen `ClientNotification::Event` to per-message `ClientNotification::Message(RelayMessage::Event)` with independent supplied-bytes verification, preventing SDK pool deduplication from hiding later relay copies or replays after retired attempts or queue drops.
- Shut down authenticated publish SDK clients on eviction (once caller references drop), account deactivation, and `MarmotRelayPlane::shutdown()`, and shut down adapter-owned anonymous publish SDK clients when the last adapter clone drops or the account is deactivated (leaving held adapters usable across receive-plane shutdown); joined in-flight delivery spill writers and loss-marker persistence tasks during plane shutdown, and switched discarded NIP-46 signer transports from `disconnect()` to `shutdown()`.
- An invite's Welcome whose recipient has no usable inbox relay (no kind-10050 list known, an empty one, or none this
  device may dial) is now delivered once the recipient's list can be found, without a re-invite (mdk#2261). After each
  paced retry that finds no route (10 minutes, doubling, at most 6 hours, and once per app start), MDK looks the
  recipient's inbox relay list up again beside the account worker, at most four lookups per account at once and 30
  seconds each, and sends the Welcome as soon as the list gives a route. Whether an owed Welcome still needs the
  lookup is checked when it starts and at each worker turn. A failed lookup shows as the new `InboxLookupFailed`
  problem in `invite_deliveries`, and the next attempt that finds no route records the existing v5
  `route_resolution_failed` reason.

### Security

- Enforced the local copy history floor (`join_epoch` and `local_copy_install_epoch`) before candidate-branch buffering and across convergence graph/pass seeding, atomically retained founding epoch anchors on group creation, and gated missing-anchor unrecoverable transitions on authenticated installed-copy lineage so unverified past-epoch headers outside a healthy group's retained history are rejected as stale instead of halting the group.

## 0.19.0 - 2026-11-22

See the [release notes](docs/release/0.19.0.md) and the [0.18.0 → 0.19.0 upgrade guide](docs/integration/0.19.0.md).

### Breaking changes

- The account database advances from schema 216 to 218. Upgrade every process that opens it, including extensions.
- Draft input saves keep omitted attachments. Send an explicit removal for an attachment the user deletes.
- The retired QUIC live preview of agent text is removed (marmot-protocol/marmot#513). The `transport-quic-stream`,
  `transport-quic-broker` (`marmot-quic-broker`) and `agent-stream-compose` crates, the broker Docker image and its
  GHCR workflow are gone, and so are the agent stream APIs in `marmot-app`, UniFFI and the C bindings and `wn stream`.
  The per-crate changelogs list each removed surface. Groups that already require
  `marmot.group.agent-text-stream.quic.v1` (`0x8006`) keep working: clients still advertise and validate it.
- `wn-agent` and the Hermes and OpenClaw plugins no longer send live agent text previews over QUIC; every reply is one
  durable message. The `agent-control` v2 stream operations (`stream_begin`, `stream_append`, `stream_status`,
  `stream_progress`, `stream_finish`, `stream_finalize`, `stream_cancel`), their `stream_begun` and
  `stream_finalized` responses and the `stream_update` event are removed; `send_final` is the reply path.
  `wn-agent` drops `--insecure-local-broker` and the bootstrap `--quic-candidate(s)` flags and the `quic_candidates`
  bootstrap output, and still accepts `--no-quic` as a hidden no-op for older installers. The Hermes and OpenClaw
  installers drop `--enable-streaming` and `--quic-candidate`; OpenClaw still accepts and ignores the
  `quicCandidates`, `streaming` and `blockStreaming` keys older installers wrote, and the Hermes gateway configure
  helper drops `--streaming`, `--transport` and `--configure-global-streaming` and keeps Marmot streaming off.

### Added

- Thread views can send NIP-22 messages from Rust, MarmotKit and C. Timelines expose the thread root and parent,
  and thread messages count toward chat activity, mentions and notifications.
- Rust hosts can submit tagged text, replies, edits and custom events with a token that survives restart.

### Changed

- `wn-agent` passes NIP-22 thread messages (kind 1111 with a parent) to the agent like chat: as inbound messages whose
  reply target is the parent, with their edits and deletes, live and on replay.

### Fixed

- Update `url` to 2.5.9 for RUSTSEC-2026-0592 (#3601).
- Linked devices resend invitation answers promptly after losing a device-group fork. A sign-out held by device
  removal also stops retrying maintenance every 15 seconds.
- `wn-agent` no longer passes a message's original text and attachments to the agent when it was deleted before the
  agent caught up after a lag, including while earlier catch-up messages were still being written; the agent receives
  only the deletion.

## 0.18.0 - 2026-11-20

### Breaking changes

- Multi-device ships. Every build includes device groups and every MarmotKit,
  Marmot C and WN Agent runtime opens with them on: device linking, the
  linked-device list, sign-in review, history transfer, backups and admin
  step-down on Leave work without a special build or constructor, and a
  runtime with them on advertises the device-roster component. The `dev-device-groups` and
  `unreleased-device-pairing` Cargo features and the `--dev-device-groups`
  build flags are gone. `MarmotAppConfig::dev_device_groups` is renamed
  `device_groups` and defaults to true; `wn` and `wnd` honor
  `WN_DEVICE_GROUPS=0`. Ship the new library in every process that opens a
  root, extensions included (#3476, #3519).
- A sibling Welcome that forwards how the adding device holds a chat is
  version 3, which devices older than this release refuse (#3564).
- MarmotKit adds `MarmotKitError.GroupCommitPending`, `NoUsableRelay` and
  `ReactionNotFound`, `GroupEventKindFfi.GroupChangeNotDelivered` and
  `OnboardingActionFfi.RemoveUnusableRelays`; exhaustive switches must add
  them. `AppMessageRecordFfi.invalidated`, `OnboardingDevicePackageFfi.client`
  and `OnboardingRelayTagChangeFfi.removal_reason` are new fields without
  defaults. C adds statuses 131 to 133 and changes the layout of seven
  records. See the crate changelogs.
- Account databases migrate from schema 207 to 216 (0208 to 0216), the shared
  database from 4 to 5 (0005) and the per-account directory cache from 2 to 3,
  on first open. Older binaries refuse the upgraded databases; downgrade is
  unsupported.
- C hosts: `MarmotSelectedMessageDraftAttachment` and
  `MarmotAttachmentStorageUsage` gain fields for file-backed draft attachments
  (#3431), so their layouts changed: rebuild with the matching header and
  library. Rust hosts using `storage-sqlite` directly pass
  `StoredMessageDraftAttachmentInput`s to `save_message_draft_if_revision`.
  See the crate changelogs.

### Added

- Device-link status reports how many chats remain on each device
  (`chat_progress`) (#3543).
- `attachment_removals` (Rust, UniFFI, C) exposes durable, bounded removal
  identities for host derivative caches (#3495).
- Raw message records carry `invalidated` for rows kept only as invalidated
  tombstones (#3463).
- `start_direct_conversation_with_options` founds a direct chat with a
  disappearing-message duration in its founding state (#3432).
- NIP-22 comments (kind 1111) project as editable replies with their parent,
  media and author edits; account migration 0208 repairs retained ones
  (#3435).
- Onboarding lets users fix a relay or inbox list whose check was
  inconclusive (#3445), suggests removing declared relays that cannot serve
  their role (#3453), names the app another installation's package reports
  (#3447), and keeps a single-device acknowledgment across a long pause
  (#3444).
- The v5 audit records every invite on the sender, not only a new group's
  founding Welcomes. An invite into an existing group records
  `welcome_prepared` naming the exact KeyPackage its Welcome answers, every
  pass over the Welcome's relays records `welcome_publish_started` and
  `welcome_publish_finished` (first sends, startup retries, redeliveries and
  background retries, each with its own attempt id), and the generic publish
  rows of Welcomes name their group. Two new group-scoped kinds say how big a
  Welcome is (`welcome_event_size`) and why one will never be sent
  (`welcome_withdrawn`: withdrawn, its commit superseded, expired, or refused
  as too large with the oversized size class). A receiver must accept the new
  kinds before it gets these rows; one that rejects them loses only them, so
  repin and deploy the White Noise audit receiver before shipping. The rows
  are best-effort evidence, and a missing row proves nothing: a Welcome whose
  KeyPackage had no transport source has no `welcome_prepared`, a pass cut
  off by a worker stop may have no finished row, and a Welcome that settles
  while no process watches it has no `welcome_withdrawn`.
- A group send none of whose relays MDK may send to, such as relays at
  private-network addresses, fails as a typed no-usable-relay error, not a
  generic publish failure: `AppError::NoUsableRelay`,
  `MarmotKitError.NoUsableRelay`, `MARMOT_STATUS_NO_USABLE_RELAY` (133) and
  the CLI's `no_usable_relay` code. Nothing was sent, and a retry fails the
  same way while the group's relays stay the same (#3305).
- Rust, UniFFI, and C expose bounded availability for the selected account's direct follows (#1996).
  `follow_availability_page` reads the persisted projection without network I/O;
  `refresh_follow_availability` checks at most 100 follows and reports partial progress.
  Availability records usable KeyPackage state and freshness, not which app an account installed.
- MarmotKit and C bindings expose emoji-scoped reaction removal and a typed
  `ReactionNotFound` outcome for local no-match results. Target-wide removal
  remains available (#1963).
- The v5 audit records a pending commit going stuck, confirming without a
  relay's `OK`, or being given up (#3460). The new `pending_commit_changed` row
  says `stuck` once, at the commit's first read-back past the ten-minute bound;
  `read_back_confirmed` or `echo_confirmed` when a read or the account's own
  echo confirmed it; or `given_up` when it reached no relay and rolled back. It
  names the group and the commit by hashed references, as the commit's publish
  rows do, with seconds since the first send attempt. A receiver must accept
  the new kind before it gets these rows; one that rejects the kind loses only
  them.
- Group changes MDK gives up after their call returned are recorded until the
  user has seen them (#2332). A direct group change that answered
  `CompletionUnknown`, or a queued one that answered `AcceptedPending`, gets a
  durable record when MDK later rolls its commit back: no relay received it
  (`not_delivered`), it fits none of the group's relays (`event_too_large`), or
  every relay refused it (`refused`). Read them with
  `group_changes_not_delivered` (Rust, UniFFI, C, `wn groups
  changes-not-delivered`) and clear one with `acknowledge_change_not_delivered`.
  A direct change is also announced by the new `GroupChangeNotDelivered` group
  event; a queued one by `QueuedIntentRefused`, as before. Handle the new event
  kind and read the records on start: the events only notify. A record names
  the change by its group, commit id, kind and time only. A change staged before
  this release and given up after it is not recorded. Account migration 0210
  adds the table.
- `group_pending_commit` (Rust, UniFFI, C, `wn groups pending-commit`) reads
  the group's own commit that has not confirmed yet (#2332): `Sending` for its
  first ten minutes and while no relay may hold it, `Stuck` once some relay may
  hold it and none has acknowledged it, which MDK never gives up. It names the
  change the commit carries, when its first attempt started, and the relays
  that may hold it, are still owed it, or gave a final answer. Poll it while
  showing a stuck change.
- Usage diagnostics show where interactive onboarding stops (#3440). MDK
  itself records a new `mdk_onboarding_summary` aggregate each time an
  onboarding attempt saves a step in a blocking status. A row carries the step,
  the status, the primary and per-source issue classes, the finding context and
  a bucketed count of failing sources. It never carries an endpoint or an
  identity. Each attempt counts a distinct step, status and issue once, and only
  under usage-and-diagnostics consent. The catalogue change gives the registry
  a new revision, so users who opted in are asked to accept the expanded scope
  again. Hosts need no new calls.
- Keep composer-draft attachments up to the encrypted-media blob limit as
  files (#3431). `stage_message_draft_attachment_file` (Rust, UniFFI, C) copies
  a host file into the account's encrypted media store and adds it to the
  draft; the draft owns the copy across text-only saves and restarts, and
  saving, clearing or sending the draft releases it. Selected drafts mark such
  attachments `file_backed`; keep them through edits with
  `save_message_draft_inputs_if_revision`'s `Retained` inputs, read them with
  `read_message_draft_attachment` (1 MiB chunks) or
  `open_message_draft_attachment_handoff`, and upload them with
  `upload_message_draft_attachments`, whose references carry the staged
  bodies' descriptors and digests, before `send_message_draft`. No full-size
  buffer crosses the binding after staging. Storage usage reports the staged
  bytes as `draft_bytes`. `message_draft_attachment_if_revision` refuses a
  file-backed attachment (it still reads inline ones), and the legacy
  whole-draft read refuses a draft that holds one.

### Changed

- Idle accounts no longer wake every 15 seconds (#3258, #3361, #3568). Session
  maintenance, device pairing, the device-group passes, recovery, post-join
  work, attachments, avatars and the other maintenance jobs run when an event
  wakes them and at the deadline their data gives, and an idle maintenance
  tick takes no writer transaction (#3487). Deadlines a week or more out ride
  the hourly heartbeat's run, so they can be up to an hour late.
- WN Agent accounts run with device groups on, through the runtime's new
  default; the connector has no switch for them.
- Runtime shutdown gives Welcome waves still publishing up to 2 s before it
  cancels them, so a Welcome a create or invite just started is usually sent
  before exit (#3488). `shutdown_and_close` still closes storage first: a wave
  that settles after the close leaves its Welcome owed, and the next start
  sends it again.
- Destructive sign-out reports queued member leaves in its leave failures
  instead of counting them as left (#3539).
- A group change made while the group's own commit is pending fails with the
  new `GroupCommitPending` (Rust `AppError`, UniFFI `MarmotKitError`, C
  `MARMOT_STATUS_GROUP_COMMIT_PENDING`, CLI `group_commit_pending`) instead of
  the engine's untyped refusal (#2332). It is checked before `GroupCatchingUp`
  and `GroupCommitUndelivered`, and no acknowledgement releases it: retry once
  the commit confirms. A member's leave and invite decline fail the same way.
  Disbanding and an admin's leave are still accepted, and messages are accepted
  but wait in the queue until the commit resolves.
- `send_message_draft` (Rust, UniFFI, C) and captured-media admission match
  prepared media to the draft's attachments after the normalization an upload
  applies (#3431): a V1 upload's trimmed file name and either version's
  canonical media type now match the draft's own strings, so a correct upload
  of a draft attachment named `" clip.mp4 "` or typed `Video/MP4` sends.

### Fixed

- An invitation answered on one linked device shows as answered on the other
  within seconds instead of about a minute (#3568).
- When a device is linked to an account with two or more devices, the
  approver adds it to its chats while active and the other devices wait, so
  they no longer both add it and fork chats (#3562).
- A newly linked device no longer reads pre-join history as an epoch gap,
  which offered a needless Reset Device List and held its chats back (#3552).
- A device the user linked and then removed no longer comes back as a new
  sign-in, nor as "Rejected on another of your devices" (#3508, #3482).
- A fresh account no longer fails KeyPackage rotation or reports
  `RecoveryRequired` because an early read created its database (#3483,
  #3509).
- A refused Welcome delivery no longer drops a later delivery of the same
  Welcome as a duplicate (#3520).
- Background history fetches without a live tail, and epoch-gap visits, end
  instead of polling relays continuously, and recovery status is announced
  per route (#3541, #3548).
- The OpenClaw plugin declares its tools and ships a Doctor contract, so it
  installs and updates on OpenClaw 2026.10.10 and later (#3518).
- Emoji discovery applies its 60-set limit after deduplicating (#3494).
- A newly linked device gets each chat as the device that adds it holds it
  (#3546). A chat confirmed there from before invitation generations arrives
  confirmed instead of as an invitation from the account itself; one with an
  invitation generation settles through its shared decision, and can show as
  pending until that decision arrives (#3556). An unanswered invitation arrives
  pending from its real inviter.
  The sibling Welcome that carries this is a new version 3, which linked
  devices must both run to read.

- A relay the host-safety rule refuses no longer reads as one a send may have
  reached, or hides that a send is too large (#3305). A Welcome whose inbox
  relays it refuses, on the first attempt or a later retry, no longer counts
  toward maintenance's ambiguous-exposure total. A commit or message that every
  other group relay refused for size fails as `EventTooLarge`, as it would
  without the refused relay.
- Stop queued detached Welcomes from starting relay publication after their
  native origin loses (#3493). Parked recovery keeps its exact retry for
  canonical re-adoption; terminal loss retires it. Already-started relay I/O
  still completes.
- Continue group history recovery across partial MLS epoch advances. Retained
  unreadable messages can arm the next recovery request after local replay
  settles, without reopening the account or waiting for fresh traffic.
- Stop a retried emoji-set install from deleting emoji the user already has
  (#3464). Reinstalling the installed version keeps each image whose download
  fails, and the result's `skipped` list names only entries left without an
  image.
- Find sticker packs an imported account's relay list does not lead to.
  Sticker pack reads (discovery and installed-pack refresh in
  `sync_sticker_packs`, `fetch_sticker_pack`, `install_sticker_pack`, and
  resolving a received sticker) now query the runtime's configured relays as
  well as the account's NIP-65 relays. Packs are published to few relays, so an
  account whose relay list came from another client saw an empty pack browser
  and default-pack installs failed with `StickerNotFound`. The newest version
  of a pack among the relays that answered wins; a read that misses a relay
  can keep an older version until a later read reaches it. The installed list (kind 10031) and other
  sticker publications still go only to the account's own relays. Emoji set
  reads (`sync_emoji_sets`, `fetch_emoji_set` and the sets `user_emoji_list`
  points to) use the same relays; the account's own emoji list (kind 10030) is
  still read from its relays only. A pack's share link now names only relays
  that served the version MDK kept, never relays that were merely queried or
  hold only an older version.
- Stop onboarding's relay checks from failing healthy relays (#3439). A relay
  that closes a query with its NIP-01 `auth-required:` reason behind an
  `ERROR: ` wrapper is reported as needing authentication, not as restricting
  access, and an account that can sign authenticates to it and asks again
  instead of failing the check. A check now waits up to 8 seconds, not 3, for
  a relay to finish answering, so a slow gift-wrap inbox query on a mobile
  network no longer times out. Other relay reads keep their 3-second wait.
- Confirm a group change that stayed pending after an unclear relay answer
  once the account's own group subscription receives that exact change from
  one of the group's relays (#2332). The relay holds it, whatever it answered
  the publish, so the change confirms instead of waiting out its retries; the
  relay counts as having accepted it even after it refused a later attempt.
  A copy under another event id, or from a relay outside the group's list,
  confirms nothing.
- Confirm a group change that is still pending ten minutes after its first
  send by asking its relays for it (#2332). From then on, each retry of a
  relay that may hold the change first reads that exact change back from it,
  and a relay that returns it confirms the change. The read never signs in as
  the account, sends one request per relay, at most eight per account per relay an hour, and feeds
  nothing into message handling. Any other answer changes nothing: the relay
  is resent to as before, and nothing rolls back because a read found nothing.
- Give up a group change that reached no relay (#2332). Ten minutes after its
  first send, a pending change that no relay accepted and none may hold, with
  relays still unreached, rolls back once the device shows it is online: a
  relay refused a send made since then, or a relay answered a read of the
  change, asked at most once an hour. The unreached relays are given up, and a
  queued change is announced as `QueuedIntentRefused` with reason
  `not_delivered`. A change any relay may hold still never rolls back,
  including one stored before this release recorded that exposure, and an
  offline device keeps the change pending.
- Retire a queued group change when its commit resolves after a restart
  (#2332). The commit's stored send now names the queued change it came from,
  so a confirmation, a size refusal or giving the commit up retires that change
  instead of leaving it queued to be prepared and sent again. A change whose
  commit was stored by an earlier release is prepared once more after such a
  rollback, and its new commit carries the link.
- Prepare a queued message once across retries and restarts (#2332). A
  message sent while a group change was pending waits in the queue, and it
  was prepared and sent a second time, as a new message, when its first send
  reached no relay and a retry later did, or when the app restarted before
  its send resolved. Its stored send now names the queued message, which
  retires when the send resolves, so a retry or a restart no longer prepares
  it again; relays can still receive the same event more than once while the
  send resolves. A message whose send was stored by an earlier release can
  still be prepared once more after a restart.

## 0.17.0 - 2026-11-15

### Security

- Bump `quinn-proto` to 0.11.19 and `quinn-udp` to 0.5.16, past
  RUSTSEC-2026-0523, RUSTSEC-2026-0524 and RUSTSEC-2026-0538 (#3394). Every
  shipped artifact links them through the QUIC preview transport.
- Stop fresh undecryptable envelopes from forcing repeated history
  reconstruction (#2492, #3406). Live ingest re-derived the retained exporter
  contexts for every envelope that missed the live key, so anyone able to post
  correctly signed envelopes to a group's route could make the receiver
  rebuild past group state once per envelope. Live ingest now reuses the
  contexts that deferred sweeps and publish replay already cache, on storage
  that reports a past-peel-context generation (SQLite does; a custom provider
  keeping the default `None` still rebuilds per envelope), and each envelope
  is decoded once per ingest.

### Breaking changes

- Remove the legacy v4 whole-file audit upload. Its only receiver, the
  retired Goggles service, no longer exists; v5 OTLP delivery is now the only
  remote audit path. The manual file upload, the v4 tracker pass, the default
  tracker endpoint (`MARMOT_AUDIT_LOG_TRACKER_ENDPOINT`) and the upload
  checkpoint are gone, and startup cleanup deletes the orphaned
  `audit-upload-checkpoint.json`. The tracker config setter is replaced by a
  source-only `set_audit_log_source` across Rust, UniFFI and C, and the v5
  tracker result drops its v4 fields. Local v4 files stay listable and
  deletable until retention expires them (#3390).
- Return optional create/invite operation results with ordered per-account
  resolution outcomes across Rust, C, UniFFI, and CLI (#1813, #3375).
  Available accounts proceed in one MLS operation; unavailable accounts are
  reported individually. A nonempty roster with no available account creates
  no group or commit. Prepared-image retries retain the original report across
  restart. Stable agent-control v2 creation and invitation remain atomic:
  WN Agent still fails the request when any requested member is unavailable.
- The app performance snapshot drops `account_group_read_snapshot` (UniFFI
  `accountGroupReadSnapshot`) (#3421). Group reads answer from the published
  read state, so the startup group-read snapshot it timed no longer exists. The
  C struct's layout changed.
- A download the worker cannot start for lack of free disk now parks as
  `StorageBlocked` instead of retrying every 15 seconds as `RetryScheduled`,
  and is readmitted only while free space funds it (#3414, #3419).
- Account databases migrate from schema 201 to 207 (migrations 0202 to 0207:
  sticker-pack relay hints, prepared-image member reports, deleted failed
  sends, storage-readmitted downloads, committed rosters and commit
  refusals). Older binaries
  refuse the upgraded database; downgrade is unsupported.
- Rust hosts: a custom `TransportPeeler` takes a `PreparedGroupMessage` in
  `peel_group_message` (#3406); `GroupStorage::put_group` is replaced by
  `put_group_with_roster` and `put_group_keeping_roster`, and
  `StorageProvider` requires `CommittedRosterStorage` (#3420). See the crate
  changelogs.

### Added

- Discard a failed own send locally with `discard_failed_send` (Rust, UniFFI,
  C) instead of publishing a group delete for a message nobody received. A
  failed send the user deletes now leaves the timeline instead of staying as a
  "deleted" row that still reports failure (#3392).
- Add tagged poll and sticker sends in the runtime, UniFFI, and C bindings.
  Reply, thread, and effect context reaches peers; polls project reply links
  and previews. Existing send signatures and C ABI remain unchanged (#3408,
  #3427).
- Build a canonical Sonar sticker-pack share link offline with
  `sticker_pack_share_link` (Rust, UniFFI, C), carrying up to eight retained
  relay hints (#3283, #3373).
- Message Markdown recognizes a bare `note1`, `nevent1` or `naddr1`
  reference with a valid bech32 checksum as a `NostrUri` token, so a copied
  note id can render as an event card. Invalid checksums stay plain text
  (#3058, #3372).
- The v5 forensic audit log records what the recovery runner does for each
  group: `recovery_runner_fetched`, `recovery_runner_raced` and
  `recovery_runner_changed` (mdk#2660, #3399). The White Noise audit receiver
  accepts the new kinds.
- Record `read_state_publish` runtime telemetry: the count and duration of
  each new version of an account's published read state (mdk#3273).
- Add `durably_owned_key_packages_with_validity` to the engine, session and
  account runtime: the owned KeyPackage list with the one clock reading its
  lifetimes are judged at, the next lifetime bound ahead (a listed bundle's
  `not_after` or a not-yet-valid bundle's `not_before`), whether a stored
  bundle was skipped as undecodable, and whether a lifetime check disagreed
  with that reading. A caller may keep the list only while no write reaches
  the account database, the clock stays between that reading and the next
  bound, and the read skipped no undecodable bundle and saw no disagreement
  (mdk#3273).
- The engine keeps each group's committed roster, written in the same
  transaction as every membership change (mdk#3273, #3420).
- Add a deterministic native-host MarmotKit test recipe and Swift XCTest
  smoke against a local MockRelay (mdk#2947, #3376).

### Changed

- A group relay that refuses a confirmed own change for good (too large, or
  any other final answer) now warns until the user acknowledges it, across
  restarts (mdk#2333, #3426). Group commit delivery lists `refused_relays`
  with a cause, a refusal makes group changes fail with
  `GroupCommitUndelivered` at once, and acknowledging dismisses the group's
  refusals for good. A relay's size answer after an attempt that may have
  reached it now ends its retries once the change is confirmed.
- Account and group reads answer from the read state the account worker
  publishes at each quiescent point, on the caller's task, instead of waiting
  in the worker's queue behind a send, catch-up or convergence pass (mdk#3273,
  #3315, #3415, #3421). This covers quarantined groups, KeyPackage status and
  the owned list, maintenance policy and status, commit delivery, backup
  restore status and watch, group members and member-id pages, group MLS
  state, roster and conversation snapshots, and group app components.
- No more "history may be incomplete" notices from the coverage ledger
  (mdk#3308, #3379). Users see a notice only when MDK has evidence that
  messages are missing or after a rejoin. A broken recovery unit instead
  probes quietly an hour after it breaks, then on an interval that doubles to
  a day. Units broken before the upgrade probe right after it. If that probe
  fails, a unit that broke for lack of progress usually waits a day, because
  it keeps its earlier retry step, and one that broke on a relay refusal or in
  the coverage-ledger conversion waits an hour, then doubles up to a day.
  `UnprovenHistory` stays in the enums but is no longer emitted.
- Attachment downloads run four at a time across a runtime's accounts instead
  of one, and a host's request for an on-screen attachment moves it ahead of
  background backlog (#3417).
- The White Noise deployment drops `https://cdn.hzrd149.com` from new groups'
  media endpoints: it now refuses uploads from unlisted pubkeys. Existing
  groups keep their signed endpoint list until an admin replaces it (#3417).

### Fixed

- Stop a large group change from staying pending for good at a relay whose
  event limit is unknown (#2332, #3396). A commit over 64 KiB is no longer sent
  to such a relay, whose socket would close on the oversized frame and leave
  the commit possibly seen: it is refused before sending, and a commit every
  relay refuses rolls back as too large. A relay the device cannot connect to
  holds the commit for a retry instead of refusing it. A pending commit now
  counts as possibly seen at a relay that received it and answered
  `rate-limited:` or `auth-required:`, so a later refusal there no longer
  rolls back a commit members may have.
- The same rule covers every send, not only commits (#2332, #3396). A message
  a relay answered `rate-limited:` or `auth-required:` and then refused
  (`invalid:`, `blocked:`) no longer fails: it stays pending and keeps
  retrying, and while no relay has accepted it, later sends in its group wait
  behind it, as they already do behind a send that timed out. Such an answer
  still retries after 5 seconds, as before.
- Archive, forget and delete an external-signer account's chat through its
  running account worker, as for a local-signing account (#3318, #3393). These
  wrote storage directly while the worker kept its own copy of the account:
  its next save of the chat's record, for example after another member renamed
  the chat, unarchived it again, and after a forget or delete it kept
  answering for the removed group. An account that runs no worker still writes
  storage directly, now with worker starts held off until the write is done.
- A foreground send no longer waits behind a scheduled retry to an optional
  relay that withholds its acknowledgement (#3234, #3368). Secondary retries
  already yielded to durable admissions; they now yield to queued direct
  sends too.
- `NotificationUpdate.is_dm` follows the chat-list conversation kind for
  messages, group-state notices and invitations, including pending DM
  Welcomes (mdk#2773, #3357).
- Outgoing attachment promotion resumes when a running batch finishes after
  an attachment pass skipped it, without waiting for the maintenance tick
  (mdk#3366, mdk#3378, #3374, #3380).
- Create and invite abort on directory fetch-resource failures instead of
  reporting recipients as `Incomplete` in a successful result (#1813).
- An inbox relay that refuses NIP-77 comparison no longer brings back a
  "history may be incomplete" notice about a second after every dismissal
  (mdk#3308), and history the 30-day retention window passed before the
  runner proved it no longer raises a notice that busy groups flashed about
  once a second.
- Fail `durably_owned_key_packages` with the storage error when proving a
  stored bundle fails to read (I/O, busy, closed), instead of returning a
  partial list that reports this device's own KeyPackages as not owned.
  Bundles whose stored value does not decode are still skipped. Storage
  backends classify OpenMLS storage errors through the new
  `StorageProvider::mls_storage_failure` (mdk#3273).
- A contained rewind window on a storage provider without atomic group
  savepoints writes one snapshot, not two, so a crash no longer quarantines
  the group on the next open (mdk#3278, #3412). SQLite is unchanged.
- Every engine OpenMLS load goes through one gate that refuses a group whose
  rewind restore failed (#3280, #3395). No current entry path reached that
  state; the gate stops the next one that would.
- Timeline withdrawals report the trigger of the event that changed each row:
  a withdrawn delete of an edit reports an edit and reply-preview change, not
  a reaction, and batch withdrawals no longer attribute every row to the
  batch's first event (mdk#2843, mdk#3377, #3401, #3407).
- One-shot `wn` commands shut their runtime down before exiting, so a
  co-hosted account's recovery sweep cut by the exit no longer delays that
  account's next messages by 30 seconds (#3381).

## 0.16.0 - 2026-11-12

### Security

- Keep Hermes inbound attachment staging private from creation: use a `0700`
  directory and exclusively created `0600` files instead of copying source
  permissions and tightening them afterward. Tighten existing staging
  directories before copying new attachments (#2477).
- Move OpenMLS from the `erskingardner/openmls` fork to upstream `main`, which
  carries the fixes released in OpenMLS 0.9.1 and 0.9.2. A Welcome, GroupInfo,
  Proposal or Commit with deeply nested extensions could abort the process
  (GHSA-gc79-23g3-8g52), and a rejected private message could advance its
  sender's ratchet and block that sender's later messages (GHSA-p276-g3f3-wwgh).
  Stored groups load unchanged, and members on either build interoperate.

### Fixed

- Keep a chat receiving new messages after its account's live subscriptions
  are rebuilt (#3333). A relay's end-of-stored-events reply that arrived after
  the account had accepted the new subscriptions held the group's live
  messages until the recovery runner answered it, but only a new subscription
  generation woke the runner. The chat stopped receiving messages until
  unrelated activity woke recovery, and on an idle account nothing did.
- Joining a group while stored history is still replaying no longer records
  account-wide history loss and a needless re-sync (#3342). History that the
  new subscription asks for again is now owed to it, and loss is recorded only
  if that history does not arrive.
- Re-drive a pending leave that a rival branch blocked (#3345). When a
  convergence pass applied a branch that undid a leaving admin's step-down, or
  left the account the chat's last admin, the leave was neither staged again
  nor reported blocked until unrelated traffic arrived, so sign-out could wait
  out its full 30 s leave deadline.
- Stop waking the account worker every 10 ms for a chat the account was
  removed from (#3330). When two members committed the same removal from one
  epoch, the leftover rival kept the removed chat scheduled for convergence for
  the life of the process, wasting CPU and battery.
- A delayed generated-account setup handoff at startup or in the foreground no
  longer creates a replacement account after the original is wiped or removed
  (#3290). The handoff is bound to the original account and stops if it is
  gone; sign-out and wipe wait for foreground setup before withdrawing its
  KeyPackage, and a new create leaves signed-out and unlinked accounts alone.
- Forward Swift task cancellation to MDK's cancellable subscription receives
  (#2760). MarmotKit's Swift asset now ships `nextCancellable()` for presented
  chat lists, chat-list windows, account attention, conversation windows and
  block lists; UniFFI's generated `next()` keeps waiting after its Swift task
  is cancelled. Remove a host-owned copy of these adapters when taking the new
  asset, or Swift rejects the duplicate methods.
- Write Hermes `config.yaml`, its backup, and temporary files with mode `0600`
  during gateway configuration, regardless of the process umask. Existing
  group and other access is removed (#2481).
- Preserve explicit reply targets on standalone app and Hermes media sends,
  including durable uploads and ordered batches with or without captions.
  Validate and normalize reply ids before upload or admission, keep composer
  drafts unchanged, and reject idempotency keys reused for different reply
  targets (#859).
- Update the pinned Nostr SDK fork so a manual relay reconnect dials at once
  (#3269). A connect issued right after a disconnect could find the relay
  marked disconnected by the old connection's teardown and wait out the 5 s
  retry interval, so a reconnect could miss its 5 s bound and fail with a
  reconnect observation timeout.
- Resume v5 audit delivery of a file a receiver's `409` blocked under 0.15.0
  (#3300). 0.15.0 blocked such a file for good as partial acceptance; loading
  the cursor now clears that block as it does a 0.15.0 rejection, including a
  cursor already rewritten as version 2, resends the file's pending range, and
  retries a later `409`. Before, the file stayed blocked until age expiry
  deleted it.
- Report each relay's answer to a publish under the spelling the group or
  inbox list gave it (#3305). A relay spelled with an upper-case host or an
  explicit default port read as possibly exposed whatever it answered, so a
  group whose only relay was spelled that way never confirmed or rolled back a
  commit.
- Fetch independent directory queries up to four at a time, so KeyPackage and
  deletion reads overlap their relay waits while retaining separate event limits
  (#1813).
- Reuse notification settings, chat mutes, group records, and directory users
  across live subscription events (#1800). Track settings, mute, and group
  changes at the shared storage boundary, including engine-side forgets across
  connections. Honor timed mute expiry and skip non-notifying kinds before
  storage reads or blocking-task dispatch.
- Keep a group commit pending when a crash interrupted its send and the relay
  then refuses the retry (#2332). The interrupted send may have reached the
  relay, so a later refusal no longer rolls back a commit that members may
  have applied.
- An account that is offline or has no relays no longer repeats the full replay
  synchronization on every 15 s maintenance tick (#3238). The pass ran five
  writer transactions and woke the recovery runner each time with nothing new to
  record. It now runs once per inactive transport generation and again on
  activation.
- Quarantine a group whose read of past group state could not restore its live
  state, instead of leaving it live on that past state for the session and
  validating it as live at the next open (#3272). The group reports the new
  hydration-quarantine reason `RewindRestoreFailed`; a retry or re-join does not
  clear it, and its input is retained. The next account open tries to restore
  the live state and replays the input only if that succeeds; otherwise the
  group is quarantined again for the same reason. Opening an account now
  handles every group's interrupted rewind before ingest or a Welcome join can
  read it.
- Report each relay the host-safety rule refuses (a private or loopback
  address, a plaintext `ws://` URL, or a URL that does not parse) as never
  contacted (#3276). A commit that every other group relay refused was retried
  against it with backoff and never rolled back; it now rolls back. A Welcome
  whose recipient's inbox list includes such a relay goes to the list's other
  relays instead of failing whole. Audit records the refusal as
  `publish_attempt_failed_before_exposure`.
- Unstick a group whose deferred-peel backlog is full (#3297). Catch-up held
  the whole group behind a history event the engine could neither open nor
  store, which also held the group's live messages and the account's sync
  cursor; that event is now let go of and the rest of the group admitted. A
  quarantined group stays held. The per-group deferred-peel caps rise from
  2,048 rows and 16 MiB to 8,192 rows and 64 MiB, the account cap from 64 MiB
  to 256 MiB, and the recovery runner's account breaker from 720 to 7,200
  quanta an hour, so a first catch-up of many groups no longer pauses it.
- Keep delivering v5 audit records however many segments a device retains
  (#3300). The delivery cursor kept about 320 bytes per retained file under a 1
  MiB cap and discovery held every segment open, so at about 3,250 segments
  every pass failed before any request. Idle sealed segments are now compact
  cursor rows matched from metadata; an over-limit cursor sheds the oldest with
  a `CursorOverflow` gap. Version 1 cursors upgrade on load.
- Stop retrying v5 audit delivery silently forever (#3300). A `400`, `413` or
  `422` now halves the batch and retries the halves, and only a record the
  receiver still rejects alone is skipped, with a `ReceiverRejected` gap; `409`
  is retried instead of blocking the file for good; `401`, `403`, `404` or
  another unexpected response pauses automatic delivery until the configuration
  changes or the host runs a manual tracker update. Each attempt's outcome is
  persisted and readable.
- Record only the outcome row for a relay replay that ingest ignores as a
  duplicate or own echo (#3300). Each such message wrote about 6 KB of audit
  rows; one replay storm filled 2.4 GB of v5 segments in a week.
- Record an `ExpiredUndelivered` gap when retention deletes an audit file that
  still held undelivered data (#3300). The loss surfaced only later, as a
  generic `MissingSource` gap.
- Record a relay's size refusal in audit v5 as `relay_rejected_invalid` again
  (mdk#2334). Since 0.15.0 it was written as `unclassified`. A relay MDK did not
  send to because the event is over its known limit is recorded as
  `publish_attempt_failed_before_exposure`.
- Retire a queued group change whose commit every group relay refuses for size
  (mdk#2334). The drain rolled it back and staged it again on every pass; it is
  now dropped once and announced as `QueuedIntentRefused` with reason
  `event_too_large`.
- Stop resending an account event that is over a relay's advertised message
  limit (mdk#2334). Such a relay closed the socket, which read as a possible
  exposure, and the event was resent three times; it is no longer sent there.

### Added

- Share NIP-46 remote signer sessions across Rust, UniFFI, and C, with
  account-secret-store persistence, startup restoration, versioned permission
  approval, relay-ready pairing offers, and request-scoped cancellation (#828).
  Sign-out and wipe erase communication keys; host NIP-55 callbacks and local
  signing accounts keep their existing APIs.
  Freeing a C handle preserves the runtime-owned signer. Logout detaches the
  revoked signer after credential erasure; storage failures retain stopped,
  retryable cleanup ownership. Setup rollback restores prior callbacks and
  grant records while initial-provisioning retries retain their paired credentials.
  Native login/register adoption is runtime-owned across all bindings: caller drop
  stops waiting without cancelling admitted work. Pairing is a separate bounded,
  caller-cancellable connect call; login requires an already-verified Ready session
  and rejects other states without connecting or creating an account. Unbound pairing
  never mutates an account. Explicit session cancel/disconnect/logout interrupts
  adoption, and shutdown interrupts and settles owned work before returning.
  Adoption keeps its admission generation through binding, network waits, and
  rollback. Reconnect cannot revive retired work; rollback cannot cancel a newer generation.
  Completed accounts rebind without reopening setup; failed Native adoption restores
  prior local callbacks, records, and activation without retracting published
  KeyPackages. Legacy host login behavior and explicit sign-out cleanup are unchanged.
  Post-commit journal cleanup failures do not revoke a ready account.
  Explicit pairing can repair metadata-only interrupted credential writes.
  Local removal reports account disappearance after cancellation instead of a vault failure.
  Account deletion serializes session resume through credential erasure and removal.
  Sign-out and wipe wait for foreground setup and keep signer resume behind
  their existing account fence through credential removal.
  Unsupported relay negotiation accepts `method not found` without hiding other errors.

## 0.15.0 - 2026-11-09

### Added

- Add host-driven automatic rejoin for eligible Unrecoverable group copies,
  with bounded retries and Rust status and explicit-retry APIs. Accepted
  recovery controls are durably retained before their inbox source is
  acknowledged. Live retries preserve the handshake; quarantined coordinators
  retain publication debt without scheduling more work.

### Security

- Verify live directory events independently at MDK's relay forwarding and
  directory ingestion boundaries before forwarding or persisting profiles,
  follow edges, relay lists, or KeyPackages (mdk#2521). Reject unsigned,
  tampered, and invalidly signed records even when a producer claims prior
  verification.
- Update the pinned Nostr SDK fork to reject tampered event content and invalid
  signatures even when the event ID is in its verification cache. This ports
  upstream nostrdevkit/nostr commits `0e08c3062186fbc6665161769037873e0a981cd5`
  and `a991ff004975deaf1ef5279969ba1c6a85f79203` (#1508).
