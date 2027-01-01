# AGENTS.md - crates/marmot-app

Multi-account app runtime bridge (`MarmotApp`, `MarmotAppRuntime`) beneath `wn`, `marmot-uniffi`, and `marmot-c`. For
the human overview and host-facing API contracts (storage tiers, KeyPackage inventory, directory search, app-owned
components, full-history repair, notices, blocking, moderation) see [`README.md`](README.md); do not restate them here.

Implement shared behavior here, following [MDK's host boundary](../../docs/marmot-architecture/overview/app-core-boundary.md#host-app-boundary).

## Global rules, safety invariants, and approvals

- **Global rules and safety invariants** live in the root [`AGENTS.md`](../../AGENTS.md) — privacy-safe logging,
  `fs-private` restrictive file creation and lock release, outbound dial safety, retired-relay denylist, torn-write-free
  multi-step state changes, `#[expect(..., reason = "...")]` lint discipline, and signed commits all apply here.
- **Autonomy tiers and approval gates** live in [`docs/product-constitution.md`](../../docs/product-constitution.md)
  and root [`AGENTS.md#design-rules`](../../AGENTS.md#design-rules): stop and ask before changing a public interface,
  widening visibility, altering behavior callers rely on, or taking a Tier 1 product/API/binding decision.
- **Landing and verification rules** live in [`.agents/land-change.md`](../../.agents/land-change.md) (authoritative
  over vendored `.agents/skills/`). Read this entry point plus the nearest module `AGENTS.md` below for your change
  scope instead of scanning every subsystem.

## Where to go by change scope

Read the module `AGENTS.md` matching the files you edit (module paths inside them are relative to `crates/marmot-app/`):

| Change scope / paths | Read |
| --- | --- |
| `src/runtime/*` (orchestration, `AccountManager`, `account_worker/`, `subscriptions.rs`, `commands.rs`, presentation windows; also routes cross-cutting `account_worker` rules for `select!` fairness, Welcome waves, sign-in reads, and `relay_checks.rs`) | [`src/runtime/AGENTS.md`](src/runtime/AGENTS.md) |
| `src/runtime/onboarding.rs`, `src/runtime/onboarding/*` (`SetupState`, `AccountSetup`, generated setup, teardown fence & lock order) | [`src/runtime/onboarding/AGENTS.md`](src/runtime/onboarding/AGENTS.md) |
| `src/client/*` (`AppClient` seams, sync/cursor/ingress, routing, Welcome waves/lookups + `runtime/account_worker/{welcome_runs,welcome_route_lookups,fanout_tails}.rs`, `small_state.rs`, `invitation_decisions.rs`, published read state `A` in `read_state.rs`, `worker_fences.rs`) | [`src/client/AGENTS.md`](src/client/AGENTS.md) |
| `src/client/device_group/*`, `device_group.rs`, `device_renames.rs`, `device_security.rs`, `sign_ins.rs`, `runtime/account_worker/sign_in_reads.rs`, `device_removal.rs`, `peer_pq_keys.rs`, `compromise_warning.rs`, `account_pq_seed.rs`, `private_key_packages.rs`, `linked_device_chats.rs`, `link_chat_progress.rs`, `sibling_add_retries.rs`, `sibling_chat_gaps.rs`, `sibling_recovery.rs`, `worker_due.rs`, `device_heartbeats.rs`, `device_inactivity.rs` | [`src/client/device_group/AGENTS.md`](src/client/device_group/AGENTS.md) |
| `src/client/device_pairing.rs`, `src/client/device_pairing/*`, `src/client/device_group_moves.rs`, `src/client/sign_out.rs`, `src/unlinked_publish_gate.rs` (device pairing protocol, moves, host DTOs, live session, unlinked publish stop, sign-out through siblings) | [`src/client/device_pairing/AGENTS.md`](src/client/device_pairing/AGENTS.md) |
| `src/client/history_recovery.rs`, `src/client/history_recovery/*`, `src/client/recovery.rs` (`recovery_coverage`, `recovery_runner`, history floor, post-join fetch, history notices, epoch stall/backfill, `account_worker` `select!` fairness) | [`src/client/history_recovery/AGENTS.md`](src/client/history_recovery/AGENTS.md) |
| `src/backup_archive.rs`, `src/backup_archive/*`, `src/client/backups.rs`, `src/client/backup_writer.rs`, `src/client/backup_restore.rs`, `src/tests/device_group/backup_writer.rs`, `src/tests/device_group/backup_restore.rs` | [`src/backup_archive/AGENTS.md`](src/backup_archive/AGENTS.md) |
| `src/history_bundle.rs`, `src/history_bundle/*`, `src/history_delivery.rs`, `src/client/chat_history.rs`, `src/client/history_delivery.rs`, `src/client/history_imports.rs` | [`src/history_bundle/AGENTS.md`](src/history_bundle/AGENTS.md) |
| `src/media/*`, `src/runtime/attachment_storage.rs`, `src/runtime/account_worker/attachments.rs`, `src/runtime/draft_files.rs` | [`src/media/AGENTS.md`](src/media/AGENTS.md) |
| `src/audit_log.rs`, `src/audit_log/*`, `src/audit_export_lifecycle.rs`, `src/client/audit_v5_probe.rs`, `src/client/audit_recovery.rs`, `src/runtime/audit_*.rs`, `src/observability_tests/*` | [`src/audit_log/AGENTS.md`](src/audit_log/AGENTS.md) |
| `tests/*` (`marmot-app-tests` integration package, feature-gated tests, async `tokio::test` flavor, stack headroom, test relays) | [`tests/AGENTS.md`](tests/AGENTS.md) |
| Crate-root `src/*.rs` (`config.rs`, `deployment.rs`, `groups.rs`, `conversions.rs`, `sqlcipher.rs`, `error.rs`, `messages/intents.rs`, `relay_health.rs`, `relay_repair.rs`, `notifications.rs`, `directory_tests/`, etc.) | Crate-wide invariants and crate-root code map below |

## Crate-wide invariants

- Own the app-facing runtime that ties `AccountHome`, SQLCipher session storage, Nostr peeling, and Nostr transport
  adapter support together.
- Write an account's groups through its worker whenever it signs on one (`AccountManager::signs_on_worker`: an active
  local signer, or a signed-in external signer whose signer is registered). The worker keeps the account's state in
  memory and saves each dirty group's whole record, so a storage write beside it is undone at its next save and leaves
  its reads stale (mdk#178, mdk#3318). A worker that cannot start or answer fails the call; never fall back to a
  direct write. Archive, forget and delete write storage directly only for an account that signs on no worker, through
  `write_without_worker`, which holds the worker transaction so no worker starts during the write, reaps any worker
  still retiring in `worker_reapers` first, and fails with nothing written while one onboarding took out of the map
  is still retiring.
- Keep app-defined custom events on the `AppMessageIntent::Custom` path in `src/messages/intents.rs`: kind, tags, and
  content pass through unchanged, except NIP-22 comments (kind 1111 with a lowercase `k` tag whose value parses as
  `u64`, or a lowercase `e` tag: `cgka_traits::is_nip22_comment`) gain missing mention `p` tags. Match existing `p`
  tags by pubkey even with relay hints or extra elements; preserve supplied tags and content. Kind 1111 with neither
  remains app-defined. Thread messages are sent through `AppMessageIntent::ThreadMessage`, which places them from the
  parent's row (`src/thread_placement.rs`) for both direct sends and durable admission. The client contract is
  `docs/marmot-architecture/overview/thread-messages.md`. Kinds MDK owns
  (`is_reserved_app_event_kind`: chat, reaction, edit, delete,
  agent, group system, push token, the device-group kinds `is_device_group_kind` lists, and the `ReInit`
  KeyPackage request and offer `is_reinit_kind` lists) are rejected with `AppError::InvalidAppMessagePayload` so apps cannot forge
  protocol-owned events. Custom kinds project as standalone timeline rows under
  `TimelineUpdateTrigger::CustomEvent` (never folding onto a target message like reactions/deletes) and are queryable
  by kind through `AppMessageQuery::kinds`.
- The automatic post-quantum `ReInit` upgrade (mdk#3976) is MDK policy. `MarmotAppConfig::reinit_auto_upgrade_tiers`
  (default: both tiers) goes to the session runtime at open alongside the host's `AppRatchetTreeBlobUploader`
  (whose deployment endpoints let the runtime determine `has_deployment_ratchet_tree_upload_endpoints`; the runtime
  holds a Phase 1 Commit whose Phase 2 could not reach every member, mdk#4199); the upgrade and the `0x8010`
  capability both stay behind `supported_ciphersuites` (default: every suite the build operates, `0x0001` and
  `0x0020`, since #3973), so a device configured with no suite a `ReInit` may upgrade to advertises and upgrades
  nothing (`reinit_upgrades_configured`). `observe_event` drops kinds 462/463: no row, summary, unread count or
  notification. The device that runs Phase 2 learns of the successor only from maintenance effects, which project
  native-only; `project_created_reinit_successors` projects it and has its route subscribed.
- Out-of-band ratchet-tree delivery (`0xF2E1`) is owned by one unified Policy A coordinator in `marmot-session`
  (`runtime/ratchet_tree_delivery.rs`), backed by `AppRatchetTreeBlobUploader` injected at account open. All five
  Welcome producers (founding create, direct & invite-plan invites, engine-drained queued `Invite` and
  `AddOwnAccountDevices`, `ReInit` Phase 2, and direct `AddOwnAccountDevices`) switch to Blossom whenever a sealed
  Welcome exceeds 64 KiB (`RATCHET_TREE_INLINE_THRESHOLD_BYTES`) or a relay's known NIP-11 event/content limit (when
  all recipients support `0xF2E1` and a Blossom endpoint exists), and fall back to inline on upload failure only when
  every eligible target relay explicitly advertises room.
- Send every host group-change command through the runtime's host-change entry points
  (`send_host_change_with_audit_context`, or `confirm_host_change_without_publish_with_audit_context` for an invite),
  never `send_with_audit_context` (mdk#2332). The commit's fanout then names the change, so a rollback after the
  command returned `CompletionUnknown` is recorded for `group_changes_not_delivered`; a command sent the automatic way
  loses that record silently. Maintenance and other runtime-initiated commits stay automatic.
  `src/tests/changes_not_delivered.rs` pins the wiring.
- Admit every commit-preparing group change through `ensure_group_commit_admitted` (mdk#2332). The engine stages one
  commit at a time and refuses a second as an untyped `InvalidTransition`, so while the group's own commit is pending
  (`AccountDeviceRuntime::pending_commit`) the change fails typed, as `GroupCommitPending`, before the catching-up and
  undelivered checks spend an acknowledgement. Disband and an admin's leave are accepted in any epoch state and keep
  `ensure_group_change_admitted`. A member's own leave or decline is a Stable-only SelfRemove with no advisory gate, so
  it checks `ensure_no_pending_commit` alone; sign-out reports the engine's refusal as a leave failure, and a received
  decline waits for a quiet group.
- Keep group DTOs, component projections, and group event projection helpers in `src/groups.rs`.
  `AppCreateGroupOptions::relays` overrides founding group routing only; validate through `RelaySafetyPolicy`
  before member resolution or group mutation, and preserve app-configured relays when omitted.
  The retired agent text stream component (`0x8006`) has no typed projection: `CARRIED_OPAQUE_COMPONENTS` reads it
  from MLS into `AppGroupRecord::unknown_components`, so a group that requires it keeps it in its record.
- Keep the mechanical `storage_sqlite` `Stored*` <-> app-DTO mapper free functions (account state, groups, components,
  messages, app events, push registrations, telemetry/audit settings) in `src/conversions.rs`. They hold no `MarmotApp`
  state.
- Keep SQLCipher key derivation, per-database salt persistence, legacy-key migration/recovery, and the in-process
  v2-open probe-verdict cache (mdk#1439) in `src/sqlcipher.rs`. The verdict cache is advisory only: a durable
  migration marker or a missing verdict always re-runs the recovery probe, so the mdk#568 crash windows keep their
  self-heal. Key presentation and the passphrase KDF work factor follow the decision record in
  `docs/marmot-architecture/storage-format-v2.md`.
- The user directory is the [`nostr-directory`](../nostr-directory/AGENTS.md) crate; `src/lib.rs` re-exports its
  types at their `marmot_app::...` paths. This crate keeps the resources the directory reaches through traits:
  `src/directory_resources.rs` implements `DirectoryResources` and `DirectoryObserver` over the per-account cache
  lifecycle, label-based account resolution and product analytics, and builds the service with `directory()`;
  `src/user_blocks.rs` implements `BlockListSink`; publishing the account's own profile and follow list is
  `src/profile_publication.rs`. `directory()` builds a fresh service on each call with `DirectoryConfig` read from the
  app's configuration; anything the directory keeps between calls lives in `directory_state`, never in `directory()`.
- Classify a lower-stack error by what it is, never by its wrapper (mdk#2602). Ask `AppError::as_engine_error`, or
  `AccountError::as_engine_error` / `SessionError::as_engine_error` below it; do not match `AppError::Session(..)`
  or `AppError::Account(..)` paths. `From<SessionError>` and `From<AccountError>` recognise the external-signer
  sentinel by text, as `From<TransportAdapterError>` does, so build `AppError` from them with `?` or `From`, never
  with the variant constructor. `src/error_kind_table.rs` lists every wrapping the lower stack produces with each
  host's answer. This crate checks the sync class, privacy kind and wipe reason; `marmot-uniffi`, `marmot-c` and
  `wn-cli` check their own columns over the same rows. A new wrapping or host classifier adds rows or a column.
- Callers reach the directory through `app.directory()`, whose methods return `DirectoryError`; `MarmotApp` has no
  directory delegates. `From<DirectoryError> for AppError` in `src/error.rs` restores the variant, message and
  `privacy_safe_kind` the directory reported before it had its own type, so app paths that return `AppError` convert
  with `?`; `error::directory_error_tests` covers every variant. The CLI and bindings convert
  `DirectoryError` through `AppError` too, so their error codes don't depend on which layer failed.
- Directory tests that need a real `MarmotApp` or runtime live in `src/directory_tests/`, one module per directory
  file; tests that need only the directory live in `nostr-directory`. They reach directory internals through its
  `test-support` feature (enabled here as a dev-dependency only): gated root re-exports and `_for_test` wrappers. The
  account's own KeyPackage inventory, record merge and publish-endpoint selection stay in
  `src/key_package_records.rs`, and the group-id helpers in `src/ids.rs`; both re-export only the directory helpers
  the app's own code uses.
- Keep the crate root focused on app construction, shared state, storage/projector wiring, account relay-list helpers,
  and public re-exports.
- Never publish an account relay list from the cache alone. `ensure_local_account_relay_lists`, which every KeyPackage
  publish, setup publish and rotation runs first, leaves an open generated setup's lists to that setup (mdk#2359);
  otherwise it adopts the published lists through `resolve_account_relay_list_status_for_account_id` and publishes only
  a kind a complete read proved absent (mdk#2550).
- Never count a relay-list acknowledgement as availability (mdk#4202). Generated setup records the exact signed lists
  and their relays (`src/relay_list_replication.rs`, kept by `AccountHome::set_relay_list_replication`) before
  sending them, and finishes only once a read shows a relay the current NIP-65 list advertises serving both current
  lists. Setup owns the record while its journal exists and waits on it without an attempt limit; afterwards
  maintenance runs the pass. A confirmed setup without a readable record (pre-#4202, or damaged) finishes unverified,
  as before: do not rebuild one by signing lists from the cache. Every relay-list
  signature passes through `sign_replaceable_identity_event*`, which records it as the one owed before anything sends
  it. Never sign a list again from cached declarations where the recorded signed list will do; resend only the
  recorded event, only to a relay whose read finished without it, and change the record only under its lock.
- Keep CLI presentation out of this crate.
- Keep the Nostr user directory app-facing and pubkey-keyed. It may cache local-account links, profile metadata, follow
  lists, relay lists, and KeyPackages. Web-of-trust search may traverse the live follow graph, but traversal is bounded
  by construction: a capped search radius, a per-radius candidate cap, a per-radius fetch timeout, batched
  author-scoped fetches, and a per-search lifecycle — traversal runs only while a search
  subscription is live and stops as soon as its consumer drops. There is no background or open-ended crawl.
- Keep web-of-trust search results un-promoted. Strangers discovered by search are never written to `directory_users`
  and must never reach `directory_sync_plan` or live per-author subscriptions (mdk#418); cache them only in the
  un-promoted `directory_search_graph_users` tier, which directory sync never reads.
- Keep runtime directory subscriptions chunked and privacy-safe. Subscription identifiers must not embed raw pubkeys.
- Treat Marmot kind `30443` KeyPackages as cached last-resort packages. Normal publish should reuse the cached valid
  package and stable replaceable d-tag; expired or policy-invalid packages rotate to a fresh package ref.
- Incoming welcomes may auto-join MLS state, but app projections must preserve local confirmation state. Pending invites
  should stay visible until accepted, and decline should leave the group before archiving the local projection.
- Keep protocol engine behavior in `cgka-engine` and session ownership in `marmot-session`.
- Name no `cgka_engine` item in production code. `cgka-engine` is only a dev-dependency here, so the library build
  rejects one; engine types come through `marmot-session`'s re-exports. The crate root re-exports the lower stack's error
  types (`AccountError`, `SessionError`) and identity-proof signer types, so hosts reach them through `marmot_app`
  (mdk#2602).
- Keep `MarmotAppRuntime::shutdown_and_close` the one terminal teardown for hosts whose process can be suspended: it
  closes admission, closes every SQLite database and releases the root runtime lease first, then gives graceful worker
  cleanup a bounded budget (Welcome waves get [L3's bound](src/client/AGENTS.md#welcomes-small-state-and-invitation-decisions) there, never ahead of the close). The terminal operation must outlive cancellation of its caller. `shutdown` alone does not
  release file locks. Register every resource that can hold a lock in the root with `root_closers` while holding
  `begin_storage_open` admission (the engine's own `session.sqlite` connection included); `close_storage` closes that
  registry, not the handle caches. Closing is terminal — do not add a path that transparently reopens a database
  afterwards, and put shutdown checks at engine-step boundaries (never inside a step, which can consist of several
  storage units). See `docs/marmot-architecture/overview/local-artifact-safety.md`.
- Broadcast a projection update only after the write that produced it commits: build it inside the write's
  transaction and publish it from the worker at one of two points. Received and other summarized updates go out
  through the operation's summary once the operation returns. A local send publishes its own projection earlier,
  from the in-command `on_local_projection` callback, right after its record call has committed. A host may close
  storage the moment it shows an update. `tests/app/group_activity_reactions.rs` closes right after a live
  reaction and reads the store before any runtime starts (mdk#2345). Tests that wait on a live timeline must match the
  exact expected state: a timeline also carries its own account's changes, so "any reaction" can match a stale one.
- Keep legacy message-format promotion after account readiness and bounded to
  one small transaction per steady-state maintenance tick. Log aggregate
  progress only, retry transient contention, and halt durable decode failures
  without disabling legacy reads.
- Do not print or log account ids, group ids, relay URLs, message ids, pubkeys, payloads, ciphertext, plaintext, or key
  material.

## Code map (crate root and shared dependencies)

- Crate root `src/`: `config.rs` (`MarmotAppConfig`, collector endpoints, attachment acquisition policy),
  `deployment.rs` (`MarmotDeployment`: the deployment services, with `neutral()` and the White Noise preset; the one
  place White Noise's values are defined), `error.rs`,
  `selected_relays.rs` (the per-account choice to stay off public indexers, saved by `marmot-account`, and the preview
  of setup's destinations; `spawn_public_indexer_copy` checks the choice for every copy, `apply_selected_relays_only`
  for one-shot setup, and `onboarding_discovery` for onboarding. New indexer use for an account's own records goes through them),
  `account_context.rs` (`AccountContext`: one account's in-memory state, with its open handles in `OpenAccount`; new
  state of one account is a field there, not another map on `MarmotAppInner`. Removing the account drops it. Only state
  about what an identity publishes stays keyed by account id: one identity can be stored under two labels),
  `close_registry.rs` (terminal-close closures for runtime-owned handles outside the storage caches),
  `lock_order.rs` (runtime-enforced `StorageLockRank` / `OrderedMutex` / `OrderedRwLock` hierarchy for storage lifecycle, database open, cache, and closer locks; new `std::sync` locks in this hierarchy take a rank here, and out-of-order or same-rank blocking acquisitions panic in debug and release builds),
  `ids.rs` (group-id and admin-key helpers; it wraps the npub/nprofile/account-ref helpers in `nostr-directory`'s `ids.rs`), `drafts.rs` (encrypted per-account composer drafts),
  `chat_presentation.rs` + `chat_presentation/` (shared selected-chat presentation policy and maintenance),
  `conversation_presentation/` (C5 header, capability, and window selectors; they never subscribe, acknowledge
  reads, or fetch media), `local_submissions.rs` + `local_submissions/` (durable device-local send admission and host
  correlation; no relay I/O),
  `user_blocks.rs` (block policy and NIP-51 sync), `emoji_sets.rs` (NIP-51 emoji sets: text-only discovery,
  the account's kind-10030 list read only, installed snapshots pinned by event id and SHA-256; tests in
  `emoji_sets/tests.rs`; image bytes only from `install_emoji_set`, `fetch_emoji_set_asset` and `fetch_emoji_set_cover`,
  each bound to the shown version's event id, never from sync, and
  never write kind 10030 or put a set URL or address in a message), `image_inspect.rs` (PNG/APNG, GIF, WebP and JPEG
  header inspection and dimension/frame caps shared by stickers and emoji sets; stickers still refuse JPEG),
  `moderation_reports.rs` (private NIP-59-wrapped NIP-56 reports
  to the deployment operator: config validation, staged outbox, retry, purge; tests in
  `moderation_reports/tests.rs`), `history_notices.rs` (public notice DTOs and opaque id codec),
  `history_bundle.rs` (the history bundle's encoding, filling in chat order and sealing; tests in
  `history_bundle/tests.rs`), `history_delivery.rs` (the sealed history delivery's encoding, sealing context,
  inline limits and Blossom server rules), `backup_archive.rs` (the backup archive's blobs, head and index, the backup pointer's
  encoding and address, and retention; tests in `backup_archive/tests.rs`), `notifications.rs` (push platform, triggers, settings),
  `notification_settings.rs` (the account's notification switches, each chat's mute and mode), `push_registry.rs` (what
  the account's database keeps about push: this device's registration, the members' tokens, its part in the gossip),
  `external_signer.rs` (`ExternalAccountSigner` and the
  internal `AccountSigner`), `nostr_secret.rs` (secret-key shape classification shared with CLI/UniFFI),
  `nostr_verification.rs` (stateless public-event verification), `relay_caps.rs` (each relay's NIP-11
  `max_limit` and NIP-77 support for the history sweep, cached per relay; unknown caps on any failure), `relay_health.rs`
  (the account's relay rows and inbox warnings from its held lists, the dial policy and the worker's inbox checks; the
  query never dials. `relay_health/checks.rs` is the inbox probe (the plane's strict `inspect_inbox` read, every probe a
  future of one task) and what its answers establish; a run no relay answered establishes nothing. The account worker owns the check like its inbox-route lookups:
  `runtime/account_worker/relay_checks.rs` runs one at a time beside the loop, refuses a host check while one runs
  (`AppError::RelayCheckRunning`), and cancels and joins it on every exit that drops the client;
  `client/relay_checks.rs` builds it from the client's own signer and keeps its results on the client, so they go with
  it. The worker publishes the check state for the query on a `watch` its `ManagedAccountWorker` holds, and announces
  `RelayHealthChanged` at its relay-configuration seam and when a check ends, comparing `AccountRelayHealth::announced`,
  so neither liveness nor a confirming check moves it; it starts one check per client, local key only), `profile_pseudonyms.rs` (cosmetic display names; not a
  security primitive), `root_runtime_lease.rs` (cross-process exclusive root lease), `usage_diagnostics.rs`
  (`MarmotApp`'s usage-diagnostics consent persistence and the headless-host analytics configuration; it reaches the
  product collector only through `marmot_observability::wiring`, consent lock before state lock), `messages/`
  (`AppMessageIntent` and custom-event intents), `local_open_test_gate.rs` and
  `test_support.rs` (test-only gates/helpers, including `ManualSessionClock` / `MarmotApp::with_session_clock_for_test`
  which thread a manual wall and convergence clock into opened `AccountDeviceRuntime`s, `MarmotApp` internal wall-clock reads,
  and the relay plane, transport adapter, and SDK relay client under `test`/`test-support`), `worker_fences.rs` (named account-worker fences for tests, under
  `test-support`).
- The shared relay plane is the [`transport-nostr`](../transport-nostr/AGENTS.md) crate; name its items as
  `transport_nostr::`.
- `src/sqlcipher/open_lock.rs`: in-process same-file open exclusion (the root lease covers cross-process).
- Integration tests in `tests/` (with `tests/support/` and `tests/fixtures/`); media benchmarks in `benches/` (require
  `media-benchmarks`); `examples/usage_diagnostics_staging/`.

## Features

- `test-policy-overrides`: test-only convergence timing/rewind overrides. Never enable in app artifacts.
- `otlp-export`: OTLP protobuf encoding and HTTP push for relay telemetry (the privacy mapping stays in the default
  build); forwards to `marmot-observability/otlp-export`.
- `product-analytics-export`: product analytics export path; forwards to `marmot-observability/product-analytics-export`.
- `media-benchmarks`: internal surface for the media transport benchmarks.
- `test-support`: makes `AppClient` and `MarmotApp::client` public for tests that drive a directly owned client
  (mdk#2782), exposes `error_kind_table` and `worker_fences` to the host crates' tests and turns on
  `marmot-observability/test-support` (the diagnostics test fixtures and hooks). Enable it only as a dev-dependency. The
  integration tests in `tests/` form their own package, `marmot-app-tests` (`tests/Cargo.toml`), which turns it on; do
  not add a self dev-dependency here, because it makes the unit-test build wait for the whole library build. Unit tests
  reach the same items through `cfg(any(test, feature = "test-support"))` (and `any(test, feature =
  "app-performance-telemetry")`). Integration tests gate on the linked library's features with
  `cfg(marmot_app_feature = "...")`, never on `cfg(feature = ...)`. Hosts reach accounts through
  `MarmotAppRuntime`; `wn sync` without a daemon runs its one pass through `MarmotApp::sync_account`, whose outer error
  is the open and whose inner `SyncFailure` is the pass. Gate `AppClient` methods only tests call (and any helper or
  import only they use) with `#[cfg(any(test, feature = "test-support"))]` (or `#[cfg(test)]` for unit-test-only
  crate-internal helpers); delete a method no build calls.

## Verification

Recommended low-friction path from task start through close-out using [`scripts/verify_plan.py`](../../scripts/verify_plan.py)
(opt-in; auto-scopes private external state to the current branch under `${XDG_STATE_HOME:-$HOME/.local/state}/mdk-verify-plan/` so evidence survives `target/` and worktree removal without manual `--task`/`--state-dir` flags):

```sh
# 1. Start & plan (idempotent `plan` start boundary + commands, test owners, and manual judgments):
python3 scripts/verify_plan.py plan --start --intended-path crates/marmot-app/src/<file>.rs
# 2. Iterate on focused tests (`just flake-stress marmot-app 'test(<owner>)' 1`), commit signed, then run resumably:
python3 scripts/verify_plan.py run --resume --require-clean
# 3. Time each `review-local` round around bare skill script calls (`--cancel` if aborted; `--key <seat>` for parallel seats):
python3 scripts/verify_plan.py record --phase review --round 1 --begin
python3 scripts/verify_plan.py record --phase review --round 1 --end
# 4. After same-tree signed trailer amend (`Local-Checks:` from `metrics --json`), write PR metrics & backfill post-merge:
python3 scripts/verify_plan.py metrics --body-file /tmp/pr-body.md
python3 scripts/verify_plan.py record --phase merge --measure-target   # before removing worktree
# After worktree removal, from main checkout (`--apply` explicitly authorizes `gh pr edit` on your own merged PR):
python3 scripts/verify_plan.py record --branch <branch> --phase cleanup --target-mib 0
python3 scripts/verify_plan.py metrics --branch <branch> --post-merge --pr <n> --apply
```

Direct crate commands when iterating or checking opt-in features outside `verify_plan.py` (reconcile with [`.agents/land-change.md`](../../.agents/land-change.md)):

```sh
cargo test -p marmot-app -p marmot-app-tests
# Partial-summary cases on the production default, including live ingress:
cargo nextest run -p marmot-app-tests --test app -E 'test(/^partial_sync_summary::/)' --features test-policy-overrides
# Accelerated recovery/retry scenarios (also enabled by workspace CI):
cargo test -p marmot-app -p marmot-app-tests --features test-policy-overrides
# Opt-in OTLP exporter wire encoding and push:
cargo test -p marmot-app -p marmot-app-tests --features otlp-export
```

Reconcile these crate-specific obligations that `scripts/verify_plan.py` leaves as judgments or does not infer on its own:

- **`marmot-app-tests` package edits (`tests/`):** `marmot-app-tests` is a separate Cargo package, so `verify_plan.py`
  does not emit `marmot-app` test-owner filters or opt-in feature commands for files under `tests/`. Run the targeted
  binary and feature explicitly (`--test relay_telemetry_otlp --features otlp-export`, or
  `--test app -E 'test(/^partial_sync_summary::/)' --features test-policy-overrides`), and see [`tests/AGENTS.md`](tests/AGENTS.md).
- **Mechanical rules gate (`just agent-rules-gate`):** Run whenever you edit async test flavors, `RUST_MIN_STACK`,
  test features, `checkpointed_transport_timestamp` in `src/client/sync.rs`, host reads in `src/runtime/*.rs`, or
  `AGENTS.md` files under `crates/marmot-app/`.
- **Cross-crate `pub` API or binding changes (`--full`):** Passing `--full` to `verify_plan.py` runs per-crate Clippy
  and suppresses its `pub-api-contract` prompt. Per [`.agents/land-change.md`](../../.agents/land-change.md), any change
  to a `pub` item used by other crates still requires `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`,
  `just dependents-nextest --full`, `just android-check` (since `marmot-uniffi` depends on `marmot-app`), and
  `just binding-docs-gate` / `just c-parity-gate` when binding surfaces change — plus human approval for Tier 1 API or
  behavior changes.
- **Fast-mode slow-test un-skipping:** `just dependents-nextest` automatically re-enables slow `marmot-app` timer/multi-device
  tests for the owning paths listed in `FAST_MODE_SLOW_APP_TESTS` in [`scripts/dependents_nextest.py`](../../scripts/dependents_nextest.py),
  and runs `configuration::` in `marmot-app-tests` on `src/{config,deployment,notifications}.rs` edits.
- **Async test flavor, stack headroom, and test relays:** See [`tests/AGENTS.md`](tests/AGENTS.md) (also enforced by
  `just agent-rules-gate`).
