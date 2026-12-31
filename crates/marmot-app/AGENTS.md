# AGENTS.md - crates/marmot-app

Multi-account app runtime bridge (`MarmotApp`, `MarmotAppRuntime`) beneath `wn`, `marmot-uniffi`, and `marmot-c`. For
the human overview and host-facing API contracts (storage tiers, KeyPackage inventory, directory search, app-owned
components, full-history repair, notices, blocking, moderation) see [`README.md`](README.md); do not restate them here.

Implement shared behavior here, following [MDK's host boundary](../../docs/marmot-architecture/overview/app-core-boundary.md#host-app-boundary).

## Scope and module rules

- Own the app-facing runtime that ties `AccountHome`, SQLCipher session storage, Nostr peeling, and Nostr transport
  adapter support together.
- Keep runtime orchestration, managed account workers, and subscriptions in the `src/runtime/`
  module instead of regrowing `src/lib.rs`. The module splits along these seams: `mod.rs` (the `MarmotAppRuntime`
  orchestration core — construction/start/shutdown, shared services, lifecycle, module wiring and re-exports),
  `account_worker.rs` (the per-account worker loop, reconnect backoff, and runtime-event publishers; its boxed domain command enum lives in `account_worker/command.rs` and per-domain command dispatch in `account_worker/dispatch.rs`),
  `subscriptions.rs` (the `Runtime*Subscription` handles and the materialized-timeline window), `commands.rs`
  (`AccountManager`'s helpers that ask a worker and await its answer, and the operations that no feature file holds yet),
  `devices.rs` (linked devices, sign-ins and peer keys), `onboarding.rs` and `onboarding/` (account
  setup: durable preflight, cancellation, advisory installation detection, the usage-diagnostics pause
  observation in `onboarding/analytics.rs`, generated setup's procedures in
  `onboarding/generated_setup.rs`, and its background tasks and teardown fence in `onboarding/generated_setup_tasks.rs`), `audit_tracker.rs` (the forensic audit-log tracker's
  v5 delivery worker), `audit_otlp_delivery.rs` (the explicit one-account v5 OTLP attempt), `event_routing.rs` (pure
  `MarmotAppEvent` classification/routing helpers), `avatar.rs` (local identity-avatar demand and bounded maintenance),
  `avatar_access.rs` (bounded local native batches), `attachment_history.rs` (bounded local attachment discovery and
  shared-parser presentation), `attachment_access.rs` (read-only source-slot availability and verified local byte
  ranges), and `account_worker/attachments.rs` (durable attachment demand admission, fair background transfer capacity
  and publication into the account's media store). Other runtime modules are listed in the Code map below. Keep `mod.rs` re-exporting the
  moved public types so `crate::runtime::Item` and the `marmot_app::...` paths stay stable.
- Write each host operation that an account worker carries out in one place: as a documented `MarmotAppRuntime` method in
  the file of its feature, such as `runtime/devices.rs`. It asks the worker through the helpers in `runtime/commands.rs`
  (`send_command`, `read_command`, `read_from_state`). `AccountManager` gets no copy of it.
- Keep account setup's state out of `AccountManager` (mdk#2782). Setup's in-memory state is `SetupState`, whose
  fields are private to `runtime/onboarding/`; setup's code runs on `AccountSetup` (that state paired with an
  `AccountManager`, both borrowed: an owned manager clone was ~3 KB before `MarmotApp` became `Arc`-backed (now <600 B) and, nested under every reconcile, overflowed the
  debug tokio worker stack in the CLI daemon test; spawned tasks capture the owned pair and borrow it inside), and
  generated setup's procedures stay `MarmotAppRuntime` methods in that module tree. Hosts reach onboarding through
  `MarmotAppRuntime::account_setup()`; `AccountManager` exposes no onboarding methods.
  Helpers that only return another future return it directly: extra async wrappers hit the simulator's layout-depth limit.
  `AccountManager` holds one `SetupState` for five hooks only, each where it is called: reconcile (worker transaction
  held; it never takes it again), the teardown fence (removal and sign-out, before the worker transaction), removal
  (under the transaction, after the removal commit point), the direct-write check (under the transaction, before
  `write_without_worker` writes) and shutdown's two phases (before the invite catch-up drain; after the first reaper
  drain). A generated setup background task continues only the account it was scheduled for
  and ends once that account is removed, signed out or set up; it never resumes or creates another identity
  (whitenoise-ios#1302). Every teardown takes the fence before it touches the account, and the runtime's `sign_out`
  and `sign_out_and_wipe` take it before their first stage. The fence cancels the attempt in flight (an attempt
  inside synchronous code stops when that code returns) and holds the task; no attempt starts while any fence is
  held. When the last one drops the task checks again, so a cancelled or failed teardown leaves the account
  publishing, and `sign_in_account` schedules a setup its sign-out ended. It checks the worker gate through
  `SetupRecords`, which reads durable records only. Runtime sign-out, wipe and removal also wait for admitted
  foreground generated setup and interactive onboarding steps sharing the per-account transaction, including their
  network work. Wipe takes this fence before its network stages and passes it into local removal,
  rather than taking the foreground transaction again. Local removal takes generated preparation admission only
  after foreground setup finishes. Preparation captures the effective context with its chosen identity.
  Resolve selection once under local admission: no eligible journal means fresh creation, not another lookup.
  An existing selection uses `Continue` even if another attempt clears its journal. A cleared journal may mean
  successful completion: coalesce from current completion data, never relabel a local snapshot as network-ready.
  New setup skips signed-out and unlinked journals instead of reviving those accounts or refusing all later creates.
  Teardown rechecks the captured public key after its fence wait and rejects a label reused for another identity.
  Setup reaches workers only through the worker-lifecycle surface
  commented on `AccountManager` in `runtime/mod.rs`, each call keeping its lock state: the worker transaction is a
  tokio `Mutex` and not reentrant. A worker setup takes out of the map is reaped through setup's cancellation
  registry, never `worker_reapers`. Teardown lock order: the background setup fence, the per-account onboarding
  transaction, generated local preparation admission (removal only), the worker transaction, then the worker map.
  Local preparation never waits for the onboarding transaction. The cancellation registry precedes the per-account
  state lock.
- Write an account's groups through its worker whenever it signs on one (`AccountManager::signs_on_worker`: an active
  local signer, or a signed-in external signer whose signer is registered). The worker keeps the account's state in
  memory and saves each dirty group's whole record, so a storage write beside it is undone at its next save and leaves
  its reads stale (mdk#178, mdk#3318). A worker that cannot start or answer fails the call; never fall back to a
  direct write. Archive, forget and delete write storage directly only for an account that signs on no worker, through
  `write_without_worker`, which holds the worker transaction so no worker starts during the write, reaps any worker
  still retiring in `worker_reapers` first, and fails with nothing written while one onboarding took out of the map
  is still retiring.
- Keep app-client commands and query methods in the `src/client/` module; the crate root should construct clients but
  not absorb their behavior again. The `AppClient` inherent impl is split across the module along these seams: `mod.rs`
  (the `AppClient` struct plus the broadly-shared command/query API — key-package, group lifecycle, message/media/agent
  send commands, and the lifecycle helpers and encrypted-media helpers they share), `sync.rs` (transport sync: `sync`,
  `next_event`, `sync_sdk_relay`, `ingest_delivery`, `sync_runtime_groups`, the relay-echo/transport-cursor helpers, and
  the cursor unit tests), `projection.rs`
  (timeline/group projection accessors, the `*_for_group` component reads, the
  kind-1210 group-system row synthesis, and the local-send projection helpers), `receipts.rs` (the synchronized
  transport receipt view, release-journal consumption, and seen-index maintenance), `push.rs` (push-token registration
  and gossip, with announces and join windows in `push/announce.rs`, repair replies in `push/repair.rs`, and `kind 446`
  multi-relay trigger fan-out, opportunistic server `kind 10050` discovery, and bounded non-blocking retries in
  `push/triggers.rs`),
  `retention.rs` (the engine-owned retention sweep policy, the
  storage-answered expiry/unread scan, per-group outcome orchestration, and decision tests), `chat_history.rs` (a
  chat's history exported as sealed bundles and a sibling's bundle imported with its attachment keys, never for a device group), `history_delivery.rs` (owing from the engine's sibling adds, sending inline or through Blossom, parking, fetching and importing sealed history deliveries), `backup_writer.rs` (the backup pass: the pointer fetch, the archive upload, retention, condemned-blob deletes and takeover), `history_imports.rs` (the host surface of imported history: the per-chat state query and the device names storage resolves rows' sources against), `history_recovery/history_notices.rs` ("history may be incomplete"
  notices, their worker-owned dismissal and the notice-change baseline; the public DTOs and opaque id codec live
  in the crate-root `src/history_notices.rs`), `inbox_sealer.rs` (the account's inbox sealer: one decode per gift
  wrap, the blocked-sender policy for Welcomes, the hand-over of pairing messages, and the `PeelSlot` that tells the
  client what the wrap held), and `audit.rs` (audit-context construction, the local/observed
  `human_action` recorders, and the `ObservedHumanActionAudit` descriptor). Private items referenced across these files
  are widened to `pub(crate)`; `pub` items keep stable `marmot_app::...` paths via the crate-root re-export.
  Steady-state sync passes must not rescan full retained state (no full `MlsGroup::load` sweeps, no full
  account-projection loads; cheap per-group probes are acceptable): the encrypted-media epoch-secret warm pass
  skips authoritative (`MlsGroup::load`) component re-checks at an unchanged group epoch
  (`encrypted_media_not_required_epochs`, mdk#1380) and skips copies that have ended (mdk#2701), and the sync checkpoint skips its second
  `refresh_group_routes` when the drained prefix carried zero deliveries and clean routes. Both passes take a group's
  epoch and ended state from `client/group_facts.rs`, which rereads its record only when its change stamp moved
  (mdk#4833); the route pass still compares every group's in-memory routes. The warm pass also skips a group it settled.
  Media-secret rows do not move the stamp, so a path that records a message referring to an epoch's media secret calls
  `unsettle_media` for its group.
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
- Never project the account's device group (mdk#2628 item 3.1, `src/client/device_group.rs`). A group is one when
  `device_groups` records it or the engine says it requires the device roster (`is_device_group`). Every seam that
  could re-project a group absent from the projection checks that first and keeps only its route:
  `suppress_local_deleted_group_event` (both event loops), `refresh_group`, `reconcile_live_engine_groups` and
  `refresh_routing`. Every host surface built from engine or recovery state rather than the projection filters with
  `host_may_see_group`, which fails closed: quarantine, history notices and their changes, epoch-stall escalations,
  deferred events, recovery-status and superseded-change updates, convergence park notices, and Welcome redelivery. A
  new such surface filters too. Trust is separate from hiding. Act on a device group's roster only once `device_groups`
  says `created` or `linked`. Never judge a joined Welcome: the engine decides which Welcome joins, before the join
  (mdk#2628 D28, D30). `record_confirmed_device_link` refuses a group this device already holds, writes the
  `awaiting_welcome` row, then records the engine's `DeviceGroupWelcomeExpectation` (group, the existing device's leaf
  signature key, the confirmed `KeyPackageRef`, `WELCOME_WAIT_SECS`), deleting the row if that fails. Withdrawing a
  link and ending a wait (`withdraw_confirmed_device_link`, `end_welcome_waits` on every record and reconcile) delete
  the expectation before the row, so once either returns no Welcome under the link joins. A row a crash or failure
  leaves without its expectation admits nothing, and `end_welcome_waits` drops it at once rather than at the wait's
  end. Decide from the engine's durable group record (`stored_group`), never the live group a deferred open has not
  hydrated, and settle trust in one place (`settle_held_device_group`: the live join and the restart reconcile). A held
  device group with an `awaiting_welcome` row joined in time, whatever the row's age. A held device group with no row
  stays `untrusted`, and a group under a row that does not require the roster drops the row; neither arises through the
  engine. A routing rebuild skips a device group it has not hydrated. Managed startup prepares the route before ready.
  The founding roster lists only this device and its sign-in rejections, never the linked slot's; the
  founding Add takes the account's own device only through the confirmed `KeyPackageRef` and sets its entry, as a later
  link does (D41). Confirmed links come from device pairing; the `test-policy-overrides` hooks
  (`dev_create_device_group`, `dev_record_confirmed_device_link`, `dev_withdraw_confirmed_device_link`) stay for tests.
- Never open the session of an account that holds or is joining a device group while device groups are off
  (mdk#3012): `open_account` refuses it first (`refuse_device_group_without_support`,
  `AppError::ExperimentalDeviceGroupsRequired`), before anything hydrates, drains, subscribes or sends. Such a process
  could only refuse the group's messages, which spends them for every opener, and its drain would settle the group's
  staged commits and queued intents with no route. The check reads live engine state: a group a `device_groups` row
  names, or a link's Welcome wait the engine can still accept. A row left by a creation that never reached the engine
  or by an expired wait refuses nothing; the open's reconciliation drops it.
- Read the device roster only through `trusted_device_roster` (the trusted group's decoded roster, or none). Hosts see
  it only as `linked_devices`, this account's own devices; its errors never name the group. The device group's events
  stay hidden, so every hidden device-group event and every change of trust sets `linked_devices_changed`, which the
  worker's account-level and applied-summary seams drain into one payload-free `LinkedDevicesChanged`. Every client
  opens with it set: a client dropped before a drain (a reconnect attempt whose transport fails) takes its change with
  it, and its replacement cannot see that change. Startup and reconnect settle trust with no command after them, so a
  new seam that settles trust must reach one of those two.
- Name the device group to tag from (mdk#2628 3.1d) with `sync_device_tag_group`, which picks the same group the
  announcement does. A managed `Advance` worker calls `prepare_managed_start_authority` before it reports ready:
  settle device-group trust, establish the tag and route for the trusted group, and follow any recorded removal.
  An unreadable roster tags nothing and cannot authorize KeyPackage publication. Ordinary chats can still send.
  Settling a join, creating a group, maintenance and KeyPackage publication also refresh the tag. Under
  `CursorPersistence::Frozen` (iOS NSE / notification actions), user chats stay lazily hydrated on open and reconnect
  (0 user chats hydrated until targeted by an inbound push, send, or query), while `prepare_frozen_device_group` runs
  during open to reconcile durable device-group state, settle any held `AwaitingWelcome` join, call
  `sync_device_tag_group`, and install the hidden device-group route so sibling `SelfRemove` holds remain intact. Name it before reading
  whether the current KeyPackage still serves (`key_package_republish_falls_back`), since an untagged one is stale once
  this device tags. The founder's founding entry carries its own tag signature key; the Add that links every other
  device sets its key (marmot#521), and that device makes its first commit there in maintenance or, before a host
  KeyPackage publication, through `set_device_tag_key`, once per call, since the runtime stages no KeyPackage while
  that commit is due. Read a link as made from `runtime.made_device_links` (the leaf signing with the slot's key has
  committed since its Add, or founded the group), never from a key in its entry alone.
- The overdue-refresh warning (`key_package_refresh_overdue`) asks the runtime's announcement gate, never a copy of
  the roster. The client recomputes it after each maintenance pass; a change sets
  `key_package_refresh_overdue_changed`, which the same two seams drain into one payload-free
  `KeyPackageRefreshOverdueChanged`. It opens set, for the same reason as `linked_devices_changed`.
- Write a device entry of the roster only through the runtime's `edit_device_roster_entry` (renaming, settings, announcements).
  The sole move exception is the post-Made old-group `MarkDeviceGroupMoved`: this device's own complete-entry CAS,
  changing only status and retaining label/settings/rename id with the original group's tag. It never retargets an
  ordinary edit. The Made trust cut stays in the outer pairing drive, never nested projection/sync/recovery callbacks.
  The ordinary edit path refuses while the device group has anything of this device's in flight; surface that as `device_group_busy`.
  The engine stages a `ReplaceDeviceEntry` only while the entry is still the one the edit read, so a whole-entry
  replacement never undoes a change that lands in between. A user edit (`client/device_renames.rs`, D37/D86) writes
  a fresh rename id next to its label/settings snapshot and is kept on disk before its commit is sent. Legacy NULL settings remain
  label-only. A later human command first invokes the same recovery helper and re-reads the roster; return Busy if
  the earlier intention remains unsettled. No-op cancellation must cover every pending difference, so a label-only
  no-op cannot discard lost settings. Non-user updates preserve label, settings and the id. Maintenance reads only
  the rename id the winning roster holds (D37): one the rename wrote means applied, one its renames replaced means lost with nothing renamed
  since (made again with a fresh id), any other means another user edit stands. Never infer a rename's fate from labels
  or commit ids. Every entry is created with a fresh rename id (`fresh_rename_id`: the creator's founding entry, the
  founding Add's and every later link's), so a kept id shows up again only when a fork brings back an earlier state.
  Rejected slots (3.2's sign-in rejections, below) are written by the runtime's `reject_device_slots` instead, never as
  device entries.
- Before new automatic Adds or history transfers, `device_setting_ready` defers a target only when the relevant
  local journal flag differs and its intention has not settled or lost to another user edit. Run D37 upkeep before
  history maintenance. Apply D76's terminal destination checks only after readiness: pending edits keep existing debt,
  never extend its expiry or recreate forgotten debt. Check inline send, Blossom preparation and completion, direct
  Adds and gap Adds; founding inclusion ignores the old-chat setting. Incoming history and already handed-off carrier
  outcomes settle independently. Legacy label-only rows, equal flags and applied retained edits do not hold work.
- Recovery words for backups (`src/client/backups.rs`, mdk#2628 4.4a) live only in `Backups::words`
  as zeroized entropy, until confirmed or cancelled: never write or log the words, their entropy or the private half.
  A device that trusts no device group keeps only the key's public half (`backup_recovery_key`), and
  `create_device_group` founds the roster with it and this device writing; trusting any device group, founded or
  joined, forgets it in the trust write (`trust_device_group`), so a device that joins one leaves the group's backups
  as they are. Confirm and turn-off settle an unsettled creation first (`reconcile_device_groups`), so a creation whose
  trust write failed takes the change in its roster rather than in the kept key. In a device group, write the roster's account entry only through the runtime's
  `edit_roster_account_entry` (`ReplaceAccountEntry`, a compare-and-set over the entry this device read), and only
  while the device group takes a commit from this device. That gate stays closed while a re-issue is owed, so neither
  action answers "nothing to send" while a change of this device's may still land. Never send a backup change again
  from here, and never store what became of one (D75): the engine's re-issue and the runtime's retry are the only
  paths that commit one again, and a change whose re-issue is refused stays lost. `backup_settings` reads the roster's
  account entry as it is now, so the user sees a lost change and can make it again. The backup spec leaves the rest
  of a device's own handling local; MDK's is this. A confirm refused as `device_group_busy` (the group can't take
  the commit, its entry changed, or the engine would only queue the send: `AccountEntryUnsettled`), or failing with
  any other error, keeps the words in memory for another try with the same words from a fresh read, which finds their
  key in place if the commit went out after all; a cancel or a restart drops them, and the user starts again with new
  words. A turn-off refused as `device_group_busy` changes nothing. An
  update this device committed ends when its publication fails and the engine discards it, when branch selection
  drops it onto another account entry (its re-issue is a conflict, so it is refused at the drop), or once branch
  selection can no longer drop it. Until its publication has an outcome, and from a drop until its re-issue is
  committed or refused, the gate answers another change with `device_group_busy`.
- Write backups only through the backup pass (`src/client/backup_writer.rs`, mdk#2628 4.4b, D71, D79): prepared and
  finished on the worker, run off it on the media lane. A backup counts only once a relay accepts a pointer listing it;
  never treat an upload or a sent pointer as done. Record each blob in the ledger (`backup_run_blobs`) before its
  upload, and condemn a dropped backup's blobs before the pointer that drops it goes out. Delete a condemned blob only
  while the pointer fetched in that same pass, with every requested relay answering in full, lists no backup it belongs to,
  and only blobs condemned under the pass's own key; forget other keys' rows on a due pass. Re-check the writer and key on the worker before signing
  the pointer, and bound replacement pointer timestamps (including the persisted replaceable-record floor) against excessive future skew. Take over only through `edit_roster_account_entry` over the entry read, never resent from here (D75).
  The archive key lives only in the pass: never store or log it, the words or a blob's contents.
  Worker background admission is memory-only and defaults closed: Wi-Fi AND charging must be reported before
  `prepare_backup_pass`, including cleanup/retry passes. An admitted whole pass still runs and settles after false;
  do not interrupt its blobs or bypass the gate through generic maintenance/shared media completion. Replacement
  workers read the runtime-wide latest facts; only a new runtime defaults closed. Report through the retained shared
  watch before workers exist. Only enabled workers subscribe to changes. The finite due-pass wait joins one admitted
  flight or tries existing admission once, waits outside the serialized command lane, and signals after finish, permit
  return and flight clear. Its admission reply waits behind queued worker work, including startup catch-up, without
  the local-command response timeout; the host owns its wait budget. The completion sender stays worker-owned, never in detached HTTP work; stop closes
  pending waits. Caller cancellation detaches without cancelling a pass. FinishedAttempt is not publication success.
  This gate does not apply to manual restore or redefine lower-level AppClient APIs.
- Manual backup restore (`src/client/backup_restore.rs`, mdk#2628 4.4c, D93) owns one ephemeral account-worker job.
  Never drive `BackupPass` from its manual dispatcher: that pass deletes and publishes. Use the shared read-only
  pointer discovery and bounded media credits; retain the credit through serialized completion. Check the actual
  selected own signature-key member at content preparation and application, fail closed on unreadable/removed/DG
  state, and create no group/route/membership from catalog metadata. Hydrate only existing indexed candidates, never
  an account-wide barrier. Preserve global archive ordinals before membership/expiry filtering. Incomplete pointer
  discovery never prunes the private catalog; a positive partial view stays Partial and absence stays Unavailable.
  Dispatch waiting restore work after the shared media completion returns its permit.
  Import through the shared plaintext-history validator and its atomic content/key/provenance/projection boundary;
  `HistoryImportProvenance::Backup` never invents a roster slot. Keep the optional small-state archive unused. Words,
  entropy and archive keys stay zeroizing and job-local, drop on cancel/close/terminal completion, and never persist
  for automatic retry. The restore watch carries only aggregate status and availability wakeups after retained
  projection; a real later join can expose a cached hint, never an automatic join. Core timeline provenance is batched;
  legacy `imported_from` stays sibling-only in core and foreign DTOs. Host wrappers expose the existing job/watch;
  closing a watch never cancels a job. Keep operation token parsing in the core codec and queued confirmation answers
  in their zeroizing guard; zeroizing ownership does not imply Debug redaction or managed-host-copy erasure.
- New sign-ins (`src/client/sign_ins.rs`, mdk#2628 3.2) count only what `read_account_key_package_slots` keeps under the
  inviter's rules; a live KeyPackage from the directory subscription, or a Welcome delivery the engine finds
  `NotAddressedToThisDevice` (`ingest_delivery` in `src/client/sync.rs`; also a sibling's delivery of a Welcome this
  device already joined), only brings a check forward (`SignInNudges`):
  a KeyPackage is addressable, so the one a Welcome names is served only as its slot's newest publication. The
  first check's baseline, every slot id its read returned whether or not it counted, never a publication time, separates
  devices that were here first from new sign-ins. Only a complete read changes whether a listed sign-in is still signed
  in, and a slot holding a valid publication that is merely stale (`current_slots`) stays signed in. A read of the
  configured directory relays, when the account lists none, is never complete. Rejections are recorded locally first,
  then committed to the trusted roster through the runtime's rejected-slot write (`reject_device_slots`), behind the
  gate the runtime's own roster updates wait behind; a device with no device group keeps them until
  `create_device_group` founds the roster with them or it trusts a group it joined. A rejection is committed only while
  the roster has no entry for the slot, and never replaces one; a slot the roster holds as a device ends it, since the
  user confirmed that link. A rejection stays pending until the roster shows it. A sign-in this device dismissed is
  listed again once the roster has no entry for its slot. Every device-group event and every superseded roster update
  rechecks every rejection (`recheck_sign_in_rejections`): it ends at once a rejection of a slot the roster now holds as
  a device, so a link that branch selection drops before the next pass asks again rather than restoring `not_me`, and
  re-arms the rest. A rejection settled from another device's commit is lost when that commit loses convergence, and
  only a device that made the rejection restores it. A slot is its `d` as published, compared as bytes; one the roster
  cannot name is rejected on this device only. A rejection names the slot alone (`rejected_slot`), never its KeyPackage:
  the account key can copy any KeyPackage, a real device's included, into a slot the user rejects. A slot the trusted
  roster lists as a device is known, regardless of its published KeyPackage (D81). Hosts read the list as
  `unrecognized_sign_ins`. A slot the trusted roster records as `removed` is recorded locally at every recheck, before
  every slot read and when a read is judged (`record_sign_in_removals`), through the record's `rejected_at` plus the
  directory's future skew: its unrejected sign-in goes, and no publication through then lists it again once the record
  expires; a later one is a new sign-in. A check or answer that changes it, and every roster change
  (`note_device_roster_changed`), sets `unrecognized_sign_ins_changed`, drained at the device-group seams into one
  payload-free `UnrecognizedSignInsChanged`; every client opens with it set.
  Start fresh (D54, `start_fresh`) answers every before-this-device sign-in Not now, including baseline slots listed
  later (storage writes them as `not_now` while `started_fresh_at` is set); it never rejects and never warns.
  A check records each unrecognized slot's newest `0x8011` key hash; the list sets `other_pq_key` (mdk#4241) when it
  differs from the account's key, or is absent, only while `account_pq_key_to_hand_over` returns that key: this device
  holds it in a tagged post-quantum device group, the same test the seed upkeep sends under. Linking is the only answer;
  never add a confirm or dismiss for it.
- The own-slot check (mdk#2628 3.4, `src/client/sign_ins.rs`) rides 3.2's read: `read_account_key_package_slots` also
  reads this device's slot by `d` from every relay (`OwnSlotRead`), keeping each relay's current publication there by
  NIP-01's rule, valid or not. One whose event id is none of this device's current, pending or retained events is
  foreign (`OwnSlotForeign`); an older event of its own is a lagging relay, which fanout retry owns. `check_sign_ins`
  hands foreign ones to `replace_foreign_slot_publications`, which publishes a newer KeyPackage or, for one dated past
  the skew window, asks the relays to delete it by id (D63). It also hands over each relay whose own read finished and
  returned nothing in the slot (`OwnSlotRead::empty`), named as the lifecycle's publication targets name it, to
  `refill_emptied_slot`, which publishes a new KeyPackage when one accepted the current publication, while this
  device's trusted roster, if it has one, lists it as a device (`listed_as_device`). A failed or unfinished read never
  shows a relay empty. An incomplete own-slot read is retried within the hour. Before handing foreign ones over, it
  records in the compromise warning each valid current-profile KeyPackage of the account among them whose LeafNode
  signature key is not this device's (`ForeignOwnSlotKeyPackage`, 3.7b): this device made a KeyPackage exactly when it
  carries its signature key, which never rotates, so a backup restore, a pre-group KeyPackage or a republished copy
  never warns. Only the device that found it warns.
- Read a sign-in check's slots beside the account worker (mdk#3466, `client/sign_ins.rs`,
  `runtime/account_worker/sign_in_reads.rs`). The worker detaches its client's reads before its first pass; a directly
  owned `AppClient` reads in place (`check_sign_ins`). The look (`start_sign_in_slot_read`) borrows the client
  immutably and writes nothing; every read starts through `begin_sign_in_slot_read`, which first records the removed
  slots (above) as its own small write, and a detached due check records them in `drive_sign_ins` too, before the
  pass's session maintenance, so neither a failed read nor that pass can drop a record not saved here. The read runs in a task, and its continuation (`finish_sign_in_slot_read`) runs on the
  writer as one `Maintenance` unit against current state. It judges the read only while this device's own KeyPackages
  are as the look found them; after one change it reads once more, and after a second it records nothing and leaves
  the schedule. The scheduled check's tail, the schedule and the rejection commit, runs only while device groups are
  on and maintenance is not paused. The worker holds at most one read per client, which the scheduled check and a host
  check share. A sign-in nudge that arrives during a read waits for its continuation and then brings the next check
  forward, since the read may have started before what nudged it. A waiting host check keeps its place: each later
  command that names no existing group (`waits_behind_sign_in_check`) parks in order, up to `PARKED_LIMIT`, after
  which the worker pauses only account-wide host admissions (`WorkerInbox` sequences and routes group-scoped and
  account-wide host commands atomically under one mutex so cross-lane FIFO cannot reverse); group-scoped commands, the
  worker's own work, and its timers' retries still go ahead. Long-running units that defer commands (startup hydration,
  startup sync, catch-up, and `defer_commands_until`) likewise pause host intake at `DEFERRED_COMMAND_LIMIT` (while
  `defer_commands_until` continues honoring `PARKED_LIMIT` for account-wide commands whenever a host sign-in check holds
  its place) while worker-owned retries continue (mdk#3801). The read task keeps these:
  - T1: it holds the directory's handle, the relay plane for its endpoint filter, the account id, this device's slot
    and its telemetry step, and nothing of the client.
  - T2: it reaches the directory only through its public API: the cached relay-list read, the discovery fetch, which
    writes only through the directory's own store, and the slot fetch.
  - T3: it writes no input of the owned KeyPackage list's or the recovery answer's write count.
  - L1: before the worker replaces its client it cancels the read; a waiting host check keeps its place, and the next
    client reads again.
  - L2: shutdown, sign-out and unlink cancel the read and wait for its task (`SignInReads::end`). At runtime shutdown
    that comes after the Welcome waves' bounded wait (L3); the read gets no wait of its own. Cancellation stops it
    between stages; a relay-list read or discovery fetch already started finishes, and at the slot fetch it stops
    waiting, while the relay plane finishes the fetch it shares with any identical request. A waiting host check, and
    each parked command, gets the error a queued command gets. A worker aborted at shutdown's timeout drops its reads
    unended, and a dropped read cancels itself and aborts its task (`RunningSlotRead`).
- Cleanup after removed devices (`src/client/device_removal.rs`, mdk#2628 3.6b, mdk#2761) runs for every gone slot: one
  the trusted roster records as `removed`, read by its record's key, and, only while the device group is settled
  (stable, no convergence input left), one the roster lists no device in that has a tag signature key the engine
  remembers (`roster_tag_keys`), read by every such key. A slot with a `Moved` departure and no `removed` record is
  never gone, whichever keys it had: its device's leaves elsewhere still carry this group's tags. Never this device's
  own slot, and never discard private KeyPackages for a slot the roster lists. Leaves are found with
  `own_account_leaves_tagged_by`, never by an absent claim, under the slot's keys: an untagged leaf stays (D55).
  Removal finds the device-group leaf by its entry's key, which the Add that linked the device bound and no Commit
  changes (marmot#521, "Key binding"), removes it with the entry, and the record keeps that key. A listed device whose
  entry has no key, or whose leaf is still its Add's KeyPackage leaf, is refused as `device_link_pending`. Each cleanup pass renews,
  through `renew_roster_tag_keys`, every kept key of a slot with a `held_as_removed` key whose leaf a scanned chat
  still holds, in one step that moves only their sighting time and keeps their order, so a leftover outlives the
  30-day retention and no prune drops the key that reads it. The deciding device commits a lone `removed` record after a
  failed link's undo, with no tag signature key (marmot#520), only through the runtime's `record_removed_slot`, which
  the engine never queues or re-issues, and only while the decision is under 30 days old, the group is settled and
  quiet, this device remembers a key for the slot, and no roster state this device applied has held a `removed` record
  for the slot, as the engine's remembered keys record (`held_as_removed`, set on a slot's kept keys when its record
  keeps none): a send that went nowhere or failed is made again, a record a sibling's expiry pass or branch selection
  dropped is not, even within one pass or after a restart. A `removed` record carried into a move's destination keeps
  no tag signature key either: the destination cannot check a key from another group.
- Peer post-quantum key pinning (`src/client/peer_pq_keys.rs`, mdk#4157) runs outside MLS validation, after the
  engine applied a change: `note_peer_pq_keys` in `retain_effect_projection` scans every group a batch joined
  (`Join`) or changed (`Commit`; a group's first `Commit` scan is a silent baseline), and the four KeyPackage
  selection sites (create, invite, invite-plan batches, invite recovery) pass their picks through
  `check_selected_pq_keys`. Keep both seams on every new selection or apply path. `accept_group_invite` refuses with
  `PeerPqKeyUnconfirmed` while a leaf carries a key outside its account's pinned set. A pin is a set of keys
  (marmot#562): a peer's devices each show their own key until they share the account's seed, and nothing a peer
  sees tells a sibling's key from a substituted one, so first contact pins every key that one observation shows,
  confirming adds a key, and a key a leaf moves off to another pinned key leaves once no scanned leaf carries it. Never
  accept a new key without the user's confirmation. A group whose copy here ended (`Group::is_terminal`) is forgotten
  on the batch that ended it and, for copies that ended earlier, at each client's first maintenance pass
  (`forget_ended_pq_key_groups`). This account's own leaves and KeyPackages are never pinned: its devices share one
  key only once the seed reaches them (mdk#4174).
- The compromise warning (`src/client/compromise_warning.rs`, mdk#2628 3.7a and 3.7b, D53) is storage's
  (`account_compromise_warning_items`): every `not_me` slot in the trusted roster, plus this device's own rejected
  sign-ins, gathered with insert-or-ignore so a seen mark survives branch selection dropping and restoring an item,
  and the KeyPackages its own-slot check found (a seen one goes a KeyPackage's lifetime after it was found, when it can
  no longer be valid). Never gather `removed` slots. Gathering is lazy: a roster change (`note_device_roster_changed`)
  or a Reject answer sets `compromise_warning_gather_due`, and the next host read or publication seam gathers once.
  The first roster this device trusts from a device group goes in seen (D68: the user saw those on the devices that
  were there); its own rejections still warn. Storage takes that roster in the same transaction that makes the group
  trusted, so every trust site goes through `AppClient::trust_device_group` (storage refuses any other move into a
  trusted state): Creating to Created passes no roster rejections (a founding roster holds only the founder's), and
  AwaitingWelcome to Linked passes the roster the engine holds. Only a group trusted before migration 0148 takes its
  first gather instead. Dismiss is per
  device. An unseen rejected sign-in that neither this device nor the roster holds leaves the warning (a link ended
  it, or a branch dropped it); a seen one stays seen. Keep `CompromiseWarningReason` exhaustive so each binding maps a new reason
  explicitly; the stored reason is text with no CHECK, and an unknown one is skipped on read.
- Send and read messages between this account's devices through `src/client/device_group/messages.rs`: one
  `send_device_group_message` (`false` means it reached no relay; a feature that records the event's id first builds
  it with `device_group_event` and sends it with `send_device_group_event`), one dispatch by kind in `observe_device_group_event`
  (add a feature's kinds there), and one sender read, `sending_device`, from the sending leaf's device tag (mdk#2628
  D33), which `ensure_sent_by` checks against a payload's named sender. A message from an earlier epoch is read from that epoch's retained anchor, so one older than the retained
  anchors has no readable sender. List every kind sent only in a device group in `is_device_group_kind` (457, 458, 459, 460,
  461, 473, 475, 476, 477, 478, 479), the one list: `observe_event` drops one received in any other group before the host summary and the
  stored projection, the notification preview refuses it, and the custom path rejects it as reserved. The engine
  withdraws a message by message id alone (an own send's transport id, a received message's content id), so a kind
  whose withdrawal a feature acts on is listed in `withdrawal_handled`. Kind 477 additionally records an incoming
  carrier atomically with its page. Invalidate a matching page before acknowledging withdrawal, including when the
  bounded kind index has expired. Other withdrawals, including outgoing kind 477, are dispatched in
  `device_group_message_withdrawn`. Each such message is recorded with its kind in `device_group_messages` when sent
  (before the send; its message id is filled in from whichever drain's effects publish it, in
  `retain_effect_projection`) and when read. Records go after a week or past 4,096, so a feature also acts on a
  withdrawn message with no record, which may be of any kind.
- Share the account's `ML-DSA-44` seed with linked devices as kind 478 only through `src/client/account_pq_seed.rs`
  (mdk#4174, marmot#556), only in a post-quantum device group (`marmot_session::is_post_quantum_ciphersuite_id`); a classical one never carries it.
  A device sends it, pinned to the epoch whose tags it read, only to the active devices it linked whose leaf carries
  another `0x8011` key, only while its own leaf carries the key the seed derives and it holds the account's key itself,
  and repeats it after an hour, backing off to a day. Accept one only from the slot the own entry names in `linked_by`,
  only when the seed derives that sender's current leaf key; the founder accepts none, and a refused or failed one is
  dropped, since the sender repeats it. Adopting writes the seed through `AccountHome::replace_pq_identity_seed` before
  the engine re-signs its `0x8011` proofs, which stales the old key's KeyPackages and leaves for the existing
  replacement and leaf-refresh upkeep. While the linker's leaf carries another key, for up to an hour after
  `linked_at`, issue and hand over no private KeyPackages. The seed never reaches a log, error, audit record or
  backup.
- Hand private KeyPackages only inside the trusted device group (mdk#2628 item 3.4b, `src/client/private_key_packages.rs`).
  Read a request (459) or hand-off (460) only from that group, addressed to this device's slot, from another slot its
  roster lists, sent by a leaf whose device tag reads as that slot's, and keep a hand-off only if every KeyPackage is
  this account's, single-use, unexpired and tagged as that slot's (mdk#2628 D33, through 3.1d's tag reader; never a
  second one). Never publish one, and never fall back to a public KeyPackage when none is held. A KeyPackage this
  device has used is never kept again if a sibling hands it over again (mdk#2628 D42).
  Stash a sibling Welcome (461, mdk#2628 3.5b) only after a hand-off's checks, a relay list of one to 16 relay URLs
  distinct once parsed (`valid_sibling_welcome_relays`, which the sender's Add checks too), and a KeyPackage this
  device issued to its sender; join from the stash (migration 0160) in
  the maintenance pass, never in the synchronous dispatch, only while its carrier is still `Processed`, and drain the
  joins' events as a confirmed rejoin does. A refused or withdrawn 461 is dropped; one whose checks could not be read,
  or admitted but not stashed, fails the event's projection, which is retried. One into a chat still held active is
  held, never a rejoin offer (D72): its row keeps the chat's id, and a pass joins it, with no consent asked, only once
  that copy reads removed or unrecoverable. A held row goes only when its carrier is withdrawn, its KeyPackage is used
  or expired, the chat is forgotten or disbanded, or a full stash makes room for a new Welcome. A forget refuses only
  the carriers dated before it, so the same Welcome sent again afterwards joins, whether or not a pass held it first.
  Every call that can store or retire a rejoin offer (ingest, the retry, a confirmation, a decline, a join from the
  stash) tells the host which chats' offers changed, even when it fails after a join.
  Upkeep runs in the maintenance pass and serves siblings before asking for this device's own. Issue, hand over and
  ask for nothing until this device's own leaf reads as its slot: siblings would refuse it, and what it issued would
  be untagged.
- Send a sibling Welcome (mdk#2628 3.5b-2, `src/client/private_key_packages.rs`) only once the engine owes it, after its
  Add's Commit confirmed, as a 461 in the trusted device group while this device's leaf there is tagged: right after the
  Add and in each maintenance pass. The shared sender checks the exact device group's epoch-gap hold directly
  without scanning unrelated chats; a device-group read error defers it, and missing transport readiness leaves it owed.
  Pin each 461 to the device group's epoch and branch (`EpochPin`) whose tag was read
  (`send_device_group_event_at`), so the engine sends it there or refuses it (`AppMessageEpochUnsettled`,
  `AppMessageEpochMismatch`) before anything is encrypted, and never queues it; a refused one clears its carrier at once,
  marks `device_group_work_changed` (and arms a prompt retry on `AppMessageEpochMismatch`), stays owed, and the pass
  stops there. `device_group_due` includes sendable outbound sibling Welcomes via a strictly read-only peek
  (`peek_owed_sibling_welcomes`, respecting epoch-gap holds and in-flight carriers). Record the 461's app event id on
  the Welcome before the send. A drain that reports that 461 published marks it delivered
  (`settle_sibling_welcome_carriers`, from `retain_effect_projection`); settlement locates carried rows independently of
  new-send eligibility, so a source chat held by convergence, hydration, or a pending Commit still records its exact
  carrier's outcome without starting a new delivery; one that reports it failed, or a send that errs, leaves it owed
  for the next pass, while an all-relays-refused `Ok(false)` send backs off exponentially (`60 s -> 4 m -> 16 m -> 1 h`)
  rather than retrying every 15 s. Each carrier stays in the in-flight set until its carrier lookup and settlement
  succeed (`settle_sibling_welcome_carriers` adds every batch carrier before the fallible lookup so post-restart resumed
  fanouts stay protected across lookup failures, and removes unmatched and settled carriers once lookup and settlement
  succeed) or until the direct send caller handles `Ok(false)` (retaining the marker if clearing the stored carrier
  fails so retained refusal bookkeeping replays) or `Err` (always removing the marker so a pre-publication error cannot
  strand the Welcome), and refusal backoff is recorded once by whichever path clears the stored carrier. A carrier
  absent from that set still keeps its Welcome association while its durable
  fanout has outstanding targets; only one with no outstanding fanout is cleared for another send. Never send a
  delivered one again before D100's heartbeat boundary. `sibling_welcome_resends` owns one timing row per original
  Welcome: the latest carrier's immutable first actual accepted-publication time and prepared-carrier high-water.
  Reuse the existing 32-row retirement keyset walk to check repair. Only D35 counted heartbeat `last_active_at` for
  the current roster entry's slot and `linked_at`, at least 600 seconds after that publication time, qualifies.
  First sighting, arbitrary DG traffic and old-incarnation activity never qualify. A carrier with unknown acceptance
  time is not repaired. There is no D90/D91 per-message source-proof journal, alias recovery, local ordering clock or
  upgrade epoch cutoff. Each newly accepted carrier requires a sufficiently later heartbeat; cadence/skew remain
  best-effort limits.
  Due work reuses the engine-owned Welcome/ref/expiry/origin, consumes no KeyPackage and makes no Add or history offer.
  A current matching Update/Commit target leaf suppresses repair; the Add's tagged KeyPackage leaf alone does not.
  Reserve the actual generated carrier timestamp and engine carrier association together before handoff, using the
  row's prepared-carrier high-water; a backward clock holds new preparation, while an unexposed exact retry remains
  safe. Settlement runs before accepted-fanout projection ACK, so storage failure stays replayable. The Add spends
  its handed KeyPackage whatever happens to it: a refused or failed Add, or a queued one the drain refuses, never hands
  it back. The one exception is `SiblingAddUnsettled`, an Add that forwards its copy's invitation refused instead of
  queued (mdk#3546): the engine answers it before staging or queueing anything, so the exact claimed KeyPackage goes
  back (`return_received_private_key_package`).
- Add a newly linked device to chats (mdk#2628 3.5c, D70, `src/client/linked_device_chats.rs`) only from the device that
  approved its link, once that link is decided made, for `LINK_CHAT_ADD_SECS`, and only while the roster lists the
  device as active, linked by this device, with "add to all my chats" on, and this device has recorded no removal of its
  slot (`device_removals`) nor applied a roster state that held the slot as `removed` (`held_as_removed`, while it keeps
  that record's key). Other devices add it only through gap filling (3.5e), which holds off while this device is active
  (mdk#3537, next bullet). This pass sends no gap-fill claim (kind 458); it passes over a chat while another linked
  device holds a live claim for the new device there, whatever its slot (`approver_claim_wait`, ignoring this device's
  own claims); this device's own gap filling defers to it the same way, through that one helper, as when siblings took
  over while this device was away. Read the chats anew on each maintenance pass, in chat-list order; a chat holds the
  device when a leaf of this account carries its tag or its tag signature key. Pass over a chat while this device's commit there is queued, in flight or settling (`group_quiet`), so no Add is
  doubled. Check the Add with the engine's read-only `sibling_add_refusal` against the KeyPackage
  `next_private_key_package_for_chat` selects from compatible private stock before taking that exact record,
  so a chat that would refuse never spends one and a changed stock preference never spends another allocation.
  Each pass shares one issuer-filtered received-stock batch and authenticates its metadata once. Cache only
  time-independent capability matches by the engine's complete `KeyPackageRequirements` and signed advertisement
  class; use the current clock for ordering/expiry and full engine admission before exact claim. Refresh a batch
  when its trusted device-group pin changes or a hand-off commits genuinely new stock, including through a pending
  native projection retry. Failed/duplicate inserts do not advance the memory-only received-stock generation.
  Never retain a selection context across maintenance passes.
  `chats_closed_to_linked_devices` lists the chats that take no same-account Add at all, each with its reason, and
  the kind 477 inventory carries their count as `closed`. Add at most
  `LINK_CHAT_ADDS_PER_PASS` chats a pass.
- Report post-link chat progress from the direct Add scan through `client/link_chat_progress.rs`. Send kind 477 only
  after a complete scan. Bind its inventory to the original confirmed KeyPackageRef. On the receiver, match complete
  inventories against joined local chats and announce changes through `DeviceLinkChanged`. A published Add, Welcome,
  or history delivery cannot establish the new device's local membership.
- Fill missing sibling chat memberships in `client/sibling_chat_gaps.rs` (mdk#2628 3.5e, D82–D84), through
  kind-458 advisory claims and the existing private Add path. Claim content must match its canonical bytes; a leaving
  device neither claims nor suppresses another claimant. Claims are transient, expire from their original event time
  after ten minutes, and never authorize an Add; replay cannot extend one. A live own claim delays another local
  attempt after a terminal Add failure until that same expiry; restart can forget it. Only changed/due chats load their
  MLS trees: compare effective target keys/exclusions, each target's `linked_by` and `linked_at`, pending-setting
  readiness and claimant eligibility with the last actually scheduled inputs. A blocked sender does not consume changes; routine busy/ready cycles and device-group commits do not
  invalidate all chats. Preserve live claims and stock waiters for roster-eligible targets during a local settings
  hold. Receive and keep a sibling's authenticated claim for any linked, tagged roster target (`claim_target_is_valid`)
  even while a local admission hold, such as this device's own link still pending, excludes the target here; use only ready targets for scheduling fingerprints, new Adds and stock requests. Isolate settings-readiness
  and stock read errors per target, report the error and retry the chat while healthy siblings progress.
  Check chat quiet again before each target claim; keep original-expiry claims when readiness
  changes during publication. With no eligible target, clear pending work without enumerating chats. Hydration
  recovery wakes the recovered chat, and a hand-off wakes the chats waiting on that sibling's stock. Use the shared current-link/removal
  exclusion helper. Active and inactive siblings remain eligible with the old-chat setting on. Select compatible
  private stock before the claim and again afterward, reusing the direct burst's pass-local selection context;
  record the second selection as attempted immediately before atomically taking that exact record for the Add.
  Missing compatible stock waits without public fallback. Held stock meets the refill need only while it can serve
  the chats waiting on that sibling: a waiting chat with no compatible held stock keeps the request due, at the
  existing hourly pace, when the sibling is a ready target and its device-group leaf advertises the chat's
  requirements (engine `sibling_leaf_supports`, mdk#2883). Never ask a sibling whose leaf lacks them on that chat's
  behalf.
  Share `LINK_CHAT_ADDS_PER_PASS` with the direct post-link burst. The engine rechecks sibling presence at actual
  direct/queued preparation.
  Leave a newly linked target to its approver while that approver is active (mdk#3537, `approver_hold_until`): the
  approver's direct pass claims nothing, so a sibling's Add could fork the chat. This narrows, not closes, the race:
  claim delivery timing at the hand-off edges and devices from before this rule can still race. On a device other than the target's
  roster `linked_by`, skip the target in a chat holding a leaf of that approver (`approver_in_chat`, the tag-or-tag-key
  check), with no claim or stock spend, while that approver is Active or Inactive in the roster, the target's roster
  `linked_at` is less than `LINK_CHAT_ADD_SECS` old, and the approver's last activity, the newer of its counted
  heartbeat (`sibling_last_active`) and that `linked_at`, is less than `APPROVER_ACTIVE_SECS` (two maximum jittered
  heartbeat intervals, 150 minutes)
  old. Keep one deadline per held target (`approver_holds`) instead of scheduling its chats; when it passes, recompute
  the hold once: a newer heartbeat pushes it back, otherwise rescan every chat, as a roster change does. Devices from
  before this rule gap-fill at once. Stated limit: an approver that keeps sending heartbeats while its pass makes no
  progress holds its siblings back for up to `LINK_CHAT_ADD_SECS`.
  A chat holding a sibling only by unused Add leaves whose KeyPackages expired (engine `own_device_leaves`) is a
  copy the sibling cannot open (mdk#3042). Retire those leaves only after a heartbeat from the sibling dated past
  that expiry and another dated at least `UNUSED_ADD_ACTIVITY_SECS` later have counted, from the claimant under its
  live claim, with one same-account Remove that spends no stock and counts against the pass budget; gap filling
  then adds the sibling under a fresh claim. Any leaf of the sibling that updated or committed keeps the chat
  present. While the wait runs, keep the gap's live claims and stock waiters: another device may have finished its
  wait first. A chat refusing sibling Adds only for `AccountLeaves` still retires, since the Remove frees the place;
  the Add after it runs its own refusal check. Keep the wait memory-only; a restart or a changed expiry starts it
  again.
- Coordinate trusted device-group sibling chat healing (`kind 479`, `mdk#5252`) in `client/sibling_recovery.rs`. Manual
  resync (`request_sibling_chat_resync`), the `Unrecoverable` fast-path, and Phase 2 automatic pull-on-`NeedsDeepRepair`
  (armed only after `account_recovery_epoch_gaps` parks as `NeedsDeepRepair` plus a durable randomized 30–180 s jitter
  surfaced via `worker_due.rs`, bounded to `MAX_AUTOMATIC_EPISODES = 2` per `(group_id, stalled_epoch, local_state_token)`
  with zero restart rearm and disabled under `CursorPersistence::Frozen` / `MaintenancePasses::Frozen`) broadcast a
  read-only `Probe`, settle responses (4 s after the first corroborated reply, up to 20 s max, ranking
  `(corroborated > uncorroborated, highest epoch, lowest DeviceSlotId)`, with `already_converged` winning unless a
  corroborated sibling is strictly ahead of the probed epoch and stopping Phase 2 automatic probing cleanly), durably
  persist one self-signed `Grant` before sending (preventing duplicate grants on restart), enforce BOTH a durable 600 s
  per-`(group, target)` coordinator Commit cooldown AND a durable rolling-window per-group Commit rate cap
  (`sibling_recovery_group_commits`) plus local epoch-gap checks, reuse `SiblingWelcomeV4` + Policy A Blossom
  ratchet-tree upload/fetch, retire expired stored offers on startup and maintenance, queue scoped delta
  `KIND_HISTORY_DELIVERY` starting just before the stuck device's probed epoch once `RecoverMembers` confirms, mark only
  confirmed-missing covered fork-local own messages with `SIBLING_RECOVERY_FORK_UNDELIVERED_REASON` on install (keeping
  unverified notices presentation-only), and fall back to `#2672` NIP-59 (`kind 1159`) for `Unrecoverable` copies when
  no healthy sibling heals the group. Hybrid install consent is identical in Phase 1 and Phase 2; ordinary `kind 461`
  sibling Welcomes stay 100% D72-locked.
- Send a chat's history to a sibling only as sealed history deliveries (mdk#2628 4.2b and 4.2c, D76, D77,
  `src/history_delivery.rs` for the format, `src/client/history_delivery.rs` for both sides). Only the adder sends: the engine records each
  sibling an own confirmed Commit adds (`SiblingAddStorage`), and maintenance owes each its chat's history
  (`owe_added_siblings_history`) before sending anything, never from another trigger. Whether the sibling asks for
  history and carries a history key is read at send time; a history that cannot be sent is forgotten. Record each
  delivery's chat and receiver by app event id before its send, so a withdrawal or a later terminal publish failure
  (`history_delivery_failed`, from the retained failed-message bookkeeping) owes the history again; keep it owed
  until every delivery reached a relay. Seal only the bundle's key and hash, to the receiver's history key, with
  `delivery_context` binding the purpose, both slots and the chat. Read a delivery only in the trusted device group,
  addressed to this device, from a sibling through `ensure_sent_by`, and refuse one that does not open rather than
  park it. Import through 4.2a's `import_history_bundle`, never another path; park a delivery whose chat this device
  does not hold yet. Keep the inline budget (`INLINE_BUNDLE_MAX_PLAINTEXT`) inside the 32,768-byte content limit for
  a 256-byte chat id. A history that needs more than `MAX_INLINE_BUNDLES`, or holds an event too large for one, goes
  through Blossom as a whole, never mixed: upload its newest `MAX_BLOSSOM_BUNDLES` bundles off the worker
  (`HistoryUpload`, dispatched by `dispatch_history_blobs` on the media executor), each to the first of the chat's
  Blossom endpoints that takes it, keeping bundle keys only in memory; send its deliveries, each naming its server,
  only once every blob is uploaded. A receiver parks a Blossom delivery (refusing one whose chat could carry no
  history, as `history_chat` does) and fetches the blob off the worker once it holds the chat (`HistoryFetch`), through the dial-safe Blossom transport, bounded by the largest bundle
  ciphertext; a failed upload, send or fetch waits and tries again, and a row that fails to prepare waits alone
  rather than block the rest. A chat with no Blossom endpoint forgets such a history. Only a refusal drops a
  received delivery: any other error fails the projection so it is read again.
- Carry `ReInit` continuity through history and backups (mdk#3976): a predecessor's history travels as its own
  version-2 bundles carrying the `ReInit` links to the delivered chat, and a backup index lists the links between its
  chats only as version 2; both stay version 1, byte for byte, without links. An import checks the last link against
  the held chat's MLS `reinit_origin`, imports rows into a held predecessor only through a link this device already
  holds, and creates the others' hidden predecessors in the transaction that imports their rows
  (`import_account_app_events`), never the protocol lineage table. Restore follows this device's links before the
  index's. Never flatten a predecessor's rows into the successor's bundles: epochs restart across a `ReInit`.
- Show imported history only as facts (mdk#2628 4.2d, D78, `src/client/history_imports.rs`). A row's source device
  comes from storage (`imported_from`), its name resolved at read time from the TEMP `device_labels` table: give
  storage the roster's names (`refresh_device_labels`) wherever `LinkedDevicesChanged` is drained, and before an
  import while `linked_devices_changed` or a label refresh is pending (a new connection starts with none), never store them; never at
  client open, which must not hydrate the device group; `linked_devices` gives them too, for hosts with no worker.
  Failed roster reads or label writes retain only client-local refresh work, retried at each device-group seam and
  before an import until storage accepts the labels. Failed retries are quiet. A successful deferred refresh
  restores the existing `LinkedDevicesChanged` row-refresh cue, even if the latest import answer did not change;
  refresh before draining that cue, so the same seam announces it. Already-fresh passes do nothing.
  `chat_history_imports` lists held chats only, from parked deliveries and the latest import.
  `ChatHistoryImportsChanged` follows the answer, never a list of sources: storage's TEMP triggers count every change
  to what it reads (`app_event_imports`, cascades included; `history_deliveries_parked`; `device_labels`), and
  `take_chat_history_imports_changed` reads the answer again only when that count or the held chats moved, announcing
  only when it differs from the one last announced. Never add a flag for a new source; add its input to the count.
  Write labels only when they differ, so a refresh that changes nothing counts nothing. Drain it at the device-group
  seams, including after a history fetch completes.
- Heartbeats (mdk#2628 item 3.6, D35) live in `src/client/device_heartbeats.rs`. Send one only from the trusted
  device group, once this device's own leaf reads as its slot, at most once an hour. Record the sent time only once the
  send returns that it went out (published, unresolved or queued), and leave the record alone when it reached no one
  or failed, so a crash mid-send costs at most one extra heartbeat, never an hour's silence. Count one only when the sending leaf's tag reads as a
  sibling in the tree this device holds when it reads it (one from an earlier epoch counts for no device), never read
  its content, and date it `min(created_at, now)`. Judge `inactive` locally for the Devices screen; never write the
  roster's `inactive` status from it.
- Marking and removing inactive siblings (mdk#2628 item 3.6b-2) live in `src/client/device_inactivity.rs`, on their own
  clock. Act only on a pass that finds this device caught up: `group_quiet`, recoverable, no epoch gap open at the
  current epoch, and `group_history_proved` (ledger debt per required relay up to its live tail, parked spans included;
  never `recovery_unit_debt` or the runner's in-memory catching-up flag). Mark and clear with status-only
  `edit_device_roster_entry` edits (`rename_id` unchanged). Remove with `commit_device_removal` and never write a
  `device_removals` row: that row is permanent and re-committed after a lost fork, while D94 re-decides. At most one
  Commit per pass. The stall flag on `DeviceLinkSnapshot` changes hosts hear about only through the pairing drive's view
  comparison.
- Keep device pairing (mdk#2628 item 3.3b) in `src/client/device_pairing.rs` (host DTOs) and
  `src/client/device_pairing/live.rs` (inert when the host turns `MarmotAppConfig::device_groups` off; on by default). The Welcome peeler opens each gift wrap to the account once and hands
  pairing rumors to the `PairingInbox`; the engine still sees them refused. Pairing secrets (the code, keys and session
  ids) live only in the in-memory `marmot-pairing` sessions: never persist them, and never log them, a slot or a label.
  An existing device answers no request whose slot the roster rejects or this device rejected itself, with or without a
  device group and whether or not the roster has the rejection yet (`rejected_sign_in_here`): the prompt is `Rejected`
  and offers no Link. Link refuses one rejected since the answer (`sign_in_rejected`), so a rejected slot never reaches
  a link or the founding roster's exclusion of the linked slot.
  A device adds a sibling only after both users confirmed the code and the new device's confirmation verified, through
  exactly the confirmed `KeyPackageRef`: a first link creates the device group, a later one sends one
  `SendIntent::LinkDevice` commit, sent through `runtime.send_with_audit_context` so the runtime releases its Welcome
  only once the commit is confirmed (never split the Welcome off for app delivery). On both paths the prompt stays
  `Linking` after the commit: `decide_device_links` is the one gate for every link in `device_links`, prompt or not
  (D40). The link's Add sets the new device's `tag_signature_key` to the leaf key it adds (`leaf_signature_key_hex`,
  marmot#521). A link is `Linked` once the new device's first commit from that leaf is on the selected branch
  (`made_device_links` lists its slot): the device group is `Stable` with
  no pending convergence input. It fails when its group was never made, when the quiet roster has not listed it as
  this device's link for a whole settlement window (`MarmotApp::settlement_quiescence_ms`, in milliseconds, whose
  override only test-policy builds read), or when that commit is still absent `LINK_DEADLINE_SECS` after the entry's
  `linked_at`. A decided link never changes, and a link whose approval still waits to be retried is not decided. A
  failed link ends its prompt as `LinkFailed` with a `CannotLink` cancel. Its Welcome, found by the `KeyPackageRef`
  recorded before the commit (`welcomes_for_key_package`), is withdrawn before the failure is recorded. While the
  Welcome's deadline may be ahead (before `linked_at` plus `WELCOME_WAIT_SECS`), a failure is recorded only once that
  withdrawal succeeds: until then the link stays pending and the next drive decides it again. From then on the runtime
  refuses the Welcome, so the failure is recorded and the removal does not wait for the withdrawal. Never rely on a Welcome id written after the commit, which a crash can lose. Welcome publishers (startup
  recovery, a maintenance pass, a fanout retry) run before the gate and whether or not device groups are on, so the
  gate never guards delivery: both link paths pass the new device's wait end (`Approval::wait_ends`) to the engine as
  the Welcome's `deliver_until`, and the runtime's publish check refuses it from then on. While the roster
  lists the device as this device's link, it also removes its entry, and its leaf if the engine's tree still has one, in
  one `SendIntent::UnlinkDevice` commit; never decide the leaf from the stored member list, which a staged removal has
  already changed. A withdrawal that fails never holds the removal back. A link refused as
  `LinkDeviceUnsettled` made no commit, even while another commit resolves. Publish an undelivered Welcome again every
  few seconds until the new device's Welcome wait ends; neither its publication nor its delivery decides a link.
  `drive_unpublished_welcome_delivery`, which pairing awaits for a first link's founding Welcome, returns a
  `#[must_use]` `WelcomeDelivery`; a later link's commit Welcome is released by the confirming pass and runs as a
  detached wave, which a redelivery leaves alone while it holds that Welcome. Chat creation
  goes on either way, as the Welcome stays owed. Prompt ids are random, so an id a host kept from before a reopen names no prompt. The engine
  refuses a link or an unlink with `LinkDeviceUnsettled` rather than queue it; retry a link on each drive until a
  minute before the new device's Welcome wait ends, counted from when the new device sent its confirmation, never
  attempt it after that, and cancel it as `LinkFailed`. The existing device's confirmation names
  `own_signature_key_for_ciphersuite` for the device group's ciphersuite (matching the confirmed KeyPackage's
  ciphersuite when founding a new device group, or the existing trusted device group's ciphersuite),
  its leaf key in the device group, and the new device records it with the link (`record_confirmed_device_link`).
  Ending the new device's wait (cancel, a withdrawn link, timeout) withdraws the engine's expectation first and keeps
  the wait until that succeeds, retrying on each drive. Cancelling a Welcome wait (live or surviving post-restart)
  persists `<account_dir>/.device-link-cancel.json` (`0o600`, atomic rename) before withdrawal and reconciles it on
  every open (eager, deferred, and `Frozen`), `end_welcome_waits`, and Welcome `ingest_delivery` without rolling back
  an already-admitted join. Record each link in `device_links` before its commit, so a
  crash cannot lose it. The new device records a `device_group_joins` row before it trusts the group it joined, nudges
  its first commit there (`set_device_tag_key`) on each drive rather than waiting for maintenance, and drops the row
  once that commit landed. Removed from the device group, it forgets its copy (`forget_group_local`). The roster the
  removal left decides how: a failed link's undo leaves the slot no entry and no rejected slot, so it shows
  `Ended { LinkFailed }`; any other removal, from a group it founded or from a roster it can't read (a failed read
  included), unlinks it (D67). Whether it joined rather than founded the group comes from its trusted record's
  `Linked` trust; a group it trusts because a move into it was made (the record carries the move's KeyPackage) is left
  by ordinary unlinking (3.7d). Never decide either from the `device_group_joins` row: one catch-up can apply the
  first commit and the removal, and the row is gone once that commit lands, before a late undo can arrive (mdk#3011).
  Every ingest notes the removal as it applies it (`note_device_group_removal` in `retain_effect_projection`): it sets
  the stop flag and the account's publish stop, then `mark_account_unlinked` writes `unlinked` and `signed_out`, and
  the copy is forgotten only once that mark lands, so a failed mark is made again at the next open.
  Every publisher `relay_client_for_account_id` hands out refuses to publish once the publish stop is set
  or the record says unlinked, so nothing goes out whichever path a publish comes from; build account publishers only
  through it (`clippy.toml` bans the other ways). They also send no event over a relay's known limit
  (`transport_nostr::KnownLimitPublishClient`, mdk#2334). The engine stores a removal before the app marks it, so before it
  hands out the first publisher for an account in a process, it looks once for a stored removal no record shows (a crash
  between the two) and stops the account; only a client can tell an unlink from a failed link, so its open decides and
  lifts the stop for a failed link (`lift_failed_link_publish_stop`). The stop is in memory and otherwise cleared only
  when the account is removed. Admission stops taking input once the flag is set; the pairing drive notes a removal
  before it sends anything; the worker stops right after an ingest that unlinked it (startup and maintenance catch-ups,
  admission turns, deliveries), and the runtime then deactivates the account, making the mark again in the write that
  signs it out, and only then sends `DeviceUnlinked`, so a host that wipes and signs in again on hearing it never meets
  that deactivation. `MarmotApp::client`, `sign_in_account`, `run_due_maintenance`, both logins, a
  key import and both onboarding starts refuse an unlinked account, before anything is written or sent;
  `sign_out_and_wipe` of one skips leaving chats and deleting the slot. Signing out through siblings
  (`client/sign_out.rs`, D67(2)) is only `sign_out_and_wipe`'s: it holds a `SigningOut` mark on the app from before
  any step until the wipe returns or is dropped. While it is set the removal note does nothing (a device removed while
  signing out is not unlinked and is told nothing), the pairing drive does not run and push token gossip stops. Once
  the removal is stored (`removed_while_signing_out`), `hold_removed_sign_out_publishing` sets the account's publish
  stop, so every publish path is refused at one point. The stop stays set: a leave's send and the slot's deletion pass
  it only inside `SignOutStepPermit::run`, a task-local scoped to that step's own future, so a spawned task or a future
  polled beside it is still refused. Never lift the stop for a step. No maintenance pass runs then, and leaves drain no
  push token removal. Keep the removed device-group copy until the wipe: a sign-out that is cancelled or fails then
  leaves the removal, still held back, for the next pairing drive to note as an unlink. Each
  step runs as a worker command so deliveries settle between steps: commit the own entry as `leaving` through
  `edit_device_roster_entry`, then, once it reads `leaving` on a stable device group with no convergence input left,
  name the chats a sibling takes this device out of (they require 0x800d, the own leaf's tag reads as its slot and
  another leaf's as a listed device that is not `leaving`). One deadline, polled first, bounds all of these steps,
  the worker's start included: wait on nothing outside it and take no answer after it. Reconcile and stage 0 share
  `account_worker_eligible` for admission. Admission is not ordinary command permission: unfinished onboarding may
  run setup traffic but return typed `OnboardingRequired` to the sibling request. That refusal and excluded accounts
  sign out on their own immediately; other eligible acquisition errors and unreadable eligibility retry within the
  deadline. Runtime shutdown interrupts the wait and reports siblings
  not reached, without waiting for the deadline (mdk#2839). Never leave the device group
  itself: the account is its only admin. A sibling decides a `leaving` device's removal (`decide_leaving_siblings`)
  only on a stable device group with no pending convergence input, after its own random delay of up to 30 seconds,
  and records it as a user's removal would be, so the removal path carries it out. A later link's Welcome into that
  group is a
  first join, held by the engine to the link rather than to the forget's date. A new device never starts a link by a
  KeyPackage it already joined by (`last_consumed_key_package_ref`): the link binds its Welcome by KeyPackage alone, so
  a used one would also admit the Welcome that installed the forgotten copy. The start waits for the replacement's
  publication (`key_package_not_published`). Each drive ends by comparing linking as hosts read it with
  `DevicePairing::last_view` and sets `device_link_changed` when it differs; the client opens with that flag set, and
  the same two seams as `linked_devices_changed` drain it into `DeviceLinkChanged`.
- Small state (`src/small_state.rs` and `src/client/small_state.rs`, mdk#2628 4.3) keeps each chat's read position,
  pin, mute and archive the same on the account's devices, from the first maintenance pass after this device trusts a
  device group. A pass is one storage transaction (`sync_small_state`): a local state that differs from what this
  device last observed is its user's change, so no setter needs a hook and leaving a chat is never a change. Archives
  go through the worker's in-memory account state (`apply_sibling_archives`, one save, mdk#178) and, like pins and
  mutes from siblings, record no product outcome. Each chat a pass changes gets one chat-list update through `pending_projection_updates`. The merge rule's tie-break
  (`tie_break`), its placement of a new pin (`new_pin_index`) and the broadcast schedule (`broadcast_due`) are each one
  function; change them nowhere else. Recovery is a broadcast of every held item, with no stopping condition and
  nothing tracked per sibling but which roster devices (slot and `linked_at`) the last broadcast was made for: at start,
  daily, when the device-group tip passes the app-payload window since the last one, at once when the roster lists a
  device it was not made for, and an hour after the last when a sibling asked. A sibling Add (link pass or gap fill)
  of a chat holding a decision waits until the last broadcast was made for that sibling and the chat's decision has
  gone out since (`sibling_holds_decision`, mdk#3556), so the decision is sent ahead of the Welcome. For that to hold,
  decisions are sent before other items and a winning decision read from an update older than the last broadcast's
  tip is owed again. A decision page the session holds unacknowledged counts as sent like any other page,
  so during a relay outage the Add can go ahead before the decision lands; the device shows the chat as an invitation
  until the session's retry delivers it. Carrying the decision in the Welcome would close that window (mdk#3648).
  Each maintenance pass then sends what is owed: updates split
  to fit 32,768 bytes, each page's items marked sent only after it went out (a duplicate is harmless, a loss is not),
  and a broadcast request when owed. Updates and requests are read only from a leaf that reads, at the message's
  epoch, as a device the trusted roster lists (`ensure_small_state_sender`, mdk#3680): membership is not enough, as a
  removed device keeps its last epoch's keys for the app-message window. So a device sends none until its own leaf is
  tagged, and what it owes waits for the pass after its tag commit. Each send is pinned to the branch the tag was read
  on (`exchange.pin`), so the engine refuses one whose epoch moved or is about to, and its page stays owed, rather
  than encrypt it on a branch where that leaf is untagged. A withdrawn update owes every held item again, whoever sent
  it, and a withdrawn broadcast request owes a new one; a withdrawn message with no record in the trusted device group owes both. Invitation
  decisions it owes again go out on the worker's next turn, as a local answer does, not at the next pass (mdk#3573);
  when the engine refuses that send because the device group's epoch is still settling, they go out on the turn after.
  A winning pin for an archived chat waits, unobserved, until the chat is unarchived.
- Invitation decisions (`client/invitation_decisions.rs`, mdk#2628 4.3b/D96) are explicit per-admission intent, never
  inferred from archive/leave/delete snapshots. Explicit UserLeave (D99) records the current identified admission's
  Decline before departure effects when trusted device-group sync applies. Last-active-admin account refusal precedes
  that write; a coadmin UserLeave sends `SendIntent::StepDownAndLeave`, whose engine-recorded leave steps the account
  down before its SelfRemove, only while `MarmotApp::admin_leave_steps_down` is true. Never send the step-down from the
  app ahead of a Leave: nothing durable holds the leave between the two. Otherwise every admin UserLeave, Decline included, is refused before any
  decision write, token removal or publish, and the host calls `self_demote_admin` first (mdk#3014 interim). Unknown
  admission, no trusted device group and held MAX skip a new decision. Sign-out writes no decision; in a chat its account
  administers with another account and no other of its devices is in, it steps down before its SelfRemove whether or
  not `admin_leave_steps_down` is true (mdk#2818). Received Decline reuses owed work without a new version. Preserve the existing pending-projection guard before any received application or saved-row adoption.
  Native `InvitationAdmission` holds the original validated generation
  and local `via_welcome` association; compare that existing GroupJoined source before re-arming work, and never seed
  legacy copies from current state. A local decision/owed broadcast/necessary decline work is one durable row change
  before external effects. Remote acceptance uses existing confirmation guards and rollback, without a local human
  action. Uninstalled decisions retain value but defer work until a matching native join. A decline does not reach a
  copy this device already deleted locally; never restore its projection or act on hidden native membership. Decline uses existing
  LeaveRequest and worker maintenance; recheck current generation/winner after send preflight. Higher acceptance
  can replace unrequested intent but cannot cancel native LeaveRequest. Box the rare internal Leave future as the
  foreground owner does, to keep it out of idle maintenance frames. A known current-generation decline holds new
  direct/gap sibling Adds at candidate and final preparation; private-stock requests follow their ordinary rules. Keep claims/waiters and
  exposed work settlement independent. Reuse durable winner work to schedule the affected chat's existing gap work,
  even without an epoch change; do not put per-chat decisions in the global slot/tag eligibility fingerprint.
  `a_declined_generation_holds_automatic_adds_until_a_later_accept` owns that app/transport boundary. Kind475 invitation
  pages flush on repeated
  `(chat,item)` even for different generations and never truncate retained generations; ordinary full-broadcast and
  withdrawal ownership re-owe them. Old V1 Welcome bytes are never upgraded to V2 on retry. The source/codec/atomicity
  owners live in the existing engine private-KeyPackage, app small-state and sibling-Welcome modules; do not replay
  comparison/codec checks at the host binding layer.
- Keep outbound Welcomes on the engine's Welcome rows (mdk#2628 3.5a). The invite slot of the unpublished Welcome
  delivery (`client/welcome_waves.rs`) holds only Welcome ids, published through the runtime's
  `deliver_owed_welcomes_with_audit_context`; the founding slot keeps the create's `SessionEffects`, because a legacy
  create's `GroupCreated` work rides them. Note a Welcome a publish could not deliver in one place,
  `note_welcome_delivery_failures`, called from `remember_published_reports` (every seam that applies runtime
  effects), the device-link send, explicit `redeliver_welcome`, and link maintenance's `redeliver_welcome_internal`. Drives reuse
  those central seams; never write a pending Welcome row or queue `WelcomeDeliveryPending` directly from a drive.
  It announces each Welcome once per process (`announced_welcome_failures`). A startup retry can recover its group
  from the live retained Welcome context and then be noted through the ordinary effects recorder; a failure still
  without a group is left to `reconcile_pending_welcome_delivery_index`. The worker's projection drain
  (`publish_client_pending_projection_updates`) broadcasts the queued events, so every worker seam does.
  `note_welcome_delivery_failures` and that reconcile are the pending table's only writers; never write a row before a
  commit is exposed, since the engine stages an invite's Welcomes with its commit.
- Run Welcome waves beside the account worker (mdk#3466, `client/welcome_waves.rs`,
  `runtime/account_worker/welcome_runs.rs`). The worker detaches waves before its first pass. The writer prepares
  each wave, a task only publishes it, and the writer settles it as one `WelcomeFanout` unit on the client that
  started it; the create's route sync, warm pass and push-share retry stay on the writer. Device pairing's first link
  (its founding Welcome) and a directly owned `AppClient` await the same prepare, run and settle in place. A settle drops the results of a group
  the host no longer shows, and a `Drain` answers once every wave started before it has settled. A
  `PendingWelcomeDeliveries` read waits the same way, beside the writer, and answers with the list computed then
  (W8): a read after a create or invite sees that wave's first attempt settled, as it did when the worker published
  inline. A wave started after the worker took the read up never extends its wait. A wave returns once each of its
  passes met its Welcome's policy or heard from every relay; the relays a pass was still waiting on keep answering in
  a remaining wave (`WelcomeWaveTail::Remaining`) that the wave's task starts as it returns. The worker settles it
  like any wave, so their late answers are recorded, but no `Drain` or read waits for it; only L3's bound does. A
  remaining wave that is cancelled (L3's bound, a client replacement, a stop, an unlink, a forced teardown) records
  nothing: its relays stay owed and are retried after their backoff. A stop or an unlink first settles each wave that
  already returned, then cancels and joins the rest (`WelcomeRuns::stop`); shutdown cancels and joins what L3's bound
  left (`WelcomeRuns::cancel_and_join`); both before the audit recording closes. A
  wait answers where its last
  wave settles: on the writer, or on the replaced client before the reconnect backoff. One parked at exit gets the
  error a queued command gets. At runtime shutdown a wait whose waves settle within the bound (L3) answers with its
  result, or with a storage error once `shutdown_and_close` has closed storage; a reply's precedence over shutdown is
  not a host contract. Every task that
  runs beside the writer keeps these:
  - T1: it holds nothing of the writer's: no borrow of the client and no handle on the engine, the session, account
    storage, the published read state or the account's subscriptions. A Welcome run holds the adapter, a clock, its
    prepared attempts and the withdrawal set. The account changes only when the writer settles the task.
  - T2: it reaches existing machinery only through entry points that already run beside the writer under their own
    ownership. A Welcome run reaches relays only through the adapter's publish, and its local copy reaches the
    account only as a delivery the writer ingests. No task syncs, activates or closes subscriptions, installs a
    signer, or restarts a relay.
  - T3: it writes no input of an answer reused while an in-memory write count is unchanged (today the owned
    KeyPackage list's and the recovery answer's) unless it moves the count with it.
  - L1: it belongs to the client generation that started it. Before the worker replaces its client it cancels that
    generation's tasks and settles each on it (`WelcomeRuns::settle_all`), so no completion reaches a later client;
    an abandoned wave's Welcomes stay owed for the next client's maintenance.
  - L2: shutdown, sign-out and unlink cancel every task and wait for it before the worker returns
    (`WelcomeRuns::end`). Undelivered Welcomes stay owed.
  - L3: runtime shutdown first gives running Welcome waves one bound, `WELCOME_WAVE_SHUTDOWN_WAIT` after shutdown
    began (`RuntimeLifecycle::welcome_wave_deadline`), shared by the runtime and every worker. The worker settles
    each wave whose task ends by then (`WelcomeRuns::settle_until`); sign-out, unlink and replacement don't wait.
    Each wave counts in `MarmotApp::welcome_waves_in_flight` until its relay task ends: a create's or invite's from
    before the host hears of it, by event or reply (`AppClient::count_welcome_wave`), any other from its start.
    `shutdown` tears the relay plane down only once none counts or the bound passes. The close never waits for a wave:
    one that settles after `shutdown_and_close` closed storage leaves its Welcome owed, and the next start sends the
    same event once more.
- Look up an invited recipient's inbox list beside the account worker (mdk#2261, `client/welcome_route_lookups.rs`,
  `runtime/account_worker/welcome_route_lookups.rs`) only when the session's plan starts it
  (`plan_welcome_route_lookups`: a paced Welcome attempt found no route and an owed Welcome is still addressed to
  them), never for a Welcome that is withdrawn, expired, delivered or staged; the worker drops (aborts) a running one
  the plan stops at each loop turn. At most `LOOKUPS_PER_ACCOUNT` at once, one per recipient, each bounded by
  `LOOKUP_TIMEOUT`; none starts while maintenance is paused or cursors are frozen. The task keeps T1 and T2 (the
  directory's `resolve_account_relay_list_status_for_account_id`, from the configured directory relays, which writes
  only the directory cache). Its continuation runs on the writer: it reads the route from the cache again, installs
  it with `replace_inbox_route`, and reports the outcome to the session (`finish_welcome_route_lookup`), which keeps a
  failed lookup's cause in its pacing; only a route releases the retry and wakes maintenance. It never touches a
  Welcome's stored retry record. L1 and L2 as for the sign-in read, except that
  cancellation stops waiting at once (shutdown gives the account's work only `WELCOME_WAVE_SHUTDOWN_WAIT`); the
  next client's session owes its own lookups.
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
- Keep encrypted-media DTOs, exporter labels, and Blossom upload/download helpers in the `src/media/` module
  (`blossom.rs`, `crypto.rs`, `group_image.rs`, `host_safety.rs`, `avatar.rs` for downloaded avatar admission,
  `image_sanitize.rs` for lossless outbound EXIF/XMP/IPTC/comment/trailing container metadata stripping across JPEG,
  PNG/APNG, WebP, and GIF uploads and composer drafts, preserving only canonical non-default `Orientation` `2..=8` and
  failing closed on malformed supported image containers).
  Blossom HTTP clients are shared per transport and timeout profile (`SharedMediaClients`) and dial only through
  `VettedMediaResolver`, which serves the transport's vetted, port-free address sets (its own resolver answers a
  miss) and vets every address it returns; IP-literal hosts are vetted before a client is handed out. An account's
  avatar and profile pictures load through its own transport; the account-less `download_profile_image` uses clients
  that pool no connection and resume no TLS session. Never build a reqwest client per request or redirect, and never
  share one account transport's clients with another (mdk#3805).
  `media/attachment_resume.rs` adapts attempt-fenced checkpoints (metadata rows in storage, ciphertext in the media
  store's `.wire` files) to the shared safe HTTP path, and admits disk use through `media_store::DiskPolicy` built
  from the configured reserve. Checkpoint reads, writes and clears go through the media store's checkpoint API with
  the job's `AttachmentCheckpoint` target; never open or truncate a wire file here. Every download disk check uses
  `DiskPolicy::download_need` (worker admission, readmission and the attempt's checks share `capacity`);
  keep Range validation, protected partials and complete-body authentication separate from native progress/access.
  `media/file_transfer.rs` owns the download side's `DownloadedFileBody` (ciphertext in the job's `.wire` checkpoint,
  held open by the store's `CheckpointReader`, or one `media-staging/` file without a validator; authenticated into a
  discard sink before the receipt and decrypted by `DecryptingReader` straight into the store publish; never write a
  plaintext file for a download) and the `MediaFileTransferControl` cancellation/progress handle.
- `runtime/attachment_storage.rs` is Manage storage (mdk#2314 step 5): usage and largest-first listings across both
  body layouts, and bulk removal that is exactly explicit `Remove`. Every removal path (bulk or `control_attachment`)
  unlinks the media files its transaction released through `unlink_released` before returning; never leave that to the
  sweep. The opt-in "Keep media" setting (mdk#2314 step 10) reuses that removal, recorded as cleaned by the setting:
  its setter sweeps to completion before returning, and the worker's maintenance batch sweeps at start and hourly for
  at most `KEEP_MEDIA_SWEEP_BUDGET`, before the legacy move. Automatic demand goes through
  `request_automatic_acquisition` (which skips slots past the window); explicit requests never do.
- `media/legacy_migration.rs` moves legacy database bodies into the media store (mdk#2314 step 6): one bounded batch per
  maintenance tick, started by the account worker on the blocking pool after readiness. Each body is admitted with
  `DiskPolicy::migration_need`, published, then its rows dropped; the smallest body that does not fit pauses the move
  (reported as `Paused { needed_bytes }`, never by deleting anything), and a body that fails its digest or is malformed
  as stored is dropped so its slot shows as unavailable with download-again allowed. The per-account
  `LegacyMigrationProgress` lives in `MarmotApp` and is dropped with the account's media store.
- `media/avatar_files.rs` keeps avatar and group-image bodies in the media store's cache category (mdk#2314 step 9),
  always on the blocking pool: a fetched image is admitted with `DiskPolicy::cache_need` and published with its
  attempt settled in the same commit (no room retries the fetch later); reads take file-backed images from the store
  and report a missing or corrupt file so every owner sharing it refetches; and the maintenance tick moves images
  still held in the database into files after the attachment batch, smallest first. An identical ready file is
  attached at no space cost (the move verifies it first, since its commit drops the database copy). When the next
  image needs a new file the disk cannot take, or free space cannot be measured, the batch stops and the next tick
  tries again; never delete an owner to make room.
- `media/storage_compaction.rs` returns the account database's freed pages to the filesystem (mdk#2314 step 6) on the
  blocking pool: the one-time compaction runs only through `compaction_gate` (a quarter of the file free, the reserve
  plus two live copies free on the volume, and a live database of at most 64 MiB: the `VACUUM` copy is built in
  memory, and its final write-back cannot be interrupted, so the cap bounds how long a close can wait for it; an
  account over the cap with no legacy bodies left is logged once per process, as a power-of-two MiB bucket), at most once per worker ownership (a rolled-back one is retried, at most three times), never while a
  migration batch runs. The maintenance task (never awaited) checks the gates and only flags a due compaction: on
  the first batch of each opened database, then hourly, never again once the database is incremental (mdk#2923
  §4); the account worker awaits it from its maintenance tick only when flagged, so a tick with nothing due
  costs the worker nothing and none of its synchronous storage calls park an async thread on the held connection, and
  `Compacting` is served from a usage snapshot so hosts never wait on it. Afterwards `reclaim` runs with every
  housekeeping batch, settling any WAL truncate the storage records as owed; the first pass of each
  worker ownership truncates once on an incremental database, since a truncate owed when a process ended is recorded
  nowhere. `close_storage` calls `begin_close` on every database before closing media stores:
  a sweep blocked behind a compacting connection holds its store's sweep lock until the VACUUM, which polls the close latch, stops.
- Idle housekeeping (mdk#2923 §4, `runtime/account_worker/attachments.rs` `HousekeepingLatches`): the housekeeping
  batch spawns only while a part is owed, and finished one-time work latches from the opened database's data (no
  legacy bodies or legacy uploads, no database-held avatars, the startup truncate, an incremental database), keyed to
  `connection_serial` so another opened database derives it again. Deferred outcomes never latch: keep-media `more`
  reruns the batch on the next tick, an owed WAL truncate is retried hourly or after a media-row deletion
  (`media_cleanup_epoch` or the per-account post-commit `storage_work` counter across any account connection), and the
  compaction check runs on every batch while a migration is owed, otherwise hourly or after a deletion. The startup
  truncate runs on the first batch. Both `account_storage` and `engine_storage` install the post-commit storage-work
  observer (`SqliteAccountStorage::set_storage_work_observer`) into `AccountContext::storage_work` so committed
  `attachment_worker_demand` inserts/updates wake `AttachmentPass` and committed `media_files` / `attachment_partial`
  deletions wake `AttachmentPass` and (when maintenance is not paused) `Housekeeping`. The media sweep runs to
  completion at ownership, then only after a deletion on this connection, a per-account post-commit media deletion,
  another connection's commit (`foreign_commit_version`), a failed best-effort unlink (`MediaStore::take_sweep_owed`,
  which restarts the pass from the start, since its file may lie behind the cursor) or an unfinished batch; a new
  deletion or foreign commit arriving while a bounded pass is unfinished lets the current pass finish first and queues
  one follow-up pass from the start once it completes (preserving forward progress on busy accounts and the hourly
  limit on failed rescans; after a failed batch, the owed hourly rescan covers files in already-visited shards). A
  failed batch owes a full rescan from
  the start (`MediaStore::restart_sweep`) on the next hourly recheck, never a retry every tick. Keep new idle paths
  read-only until they find work.
- `media/handoff.rs` owns handoff leases (mdk#2314 step 4): the only plaintext attachment files MDK writes, decrypted from a
  retained body (either layout) into `<account>/handoff/<lease>/<name>` for an OS surface that needs a real file.
  Register a lease before its directory exists, delete only on explicit release or by `wipe_stale` (worker start,
  sparing this process's live leases and never following a symlink), and never sync, rename or lock these files.
  Name a copy only from `AttachmentVerification::file_name`, never from the sender's name or declared type.
- `media/attachment_type.rs` (with `attachment_type/sniff.rs`) owns what a received attachment really is (mdk#4223):
  its `AttachmentKind` from a hand-written magic table, its match against the declared type, its `AttachmentOpenClass`,
  and the display-safe and written names. Sniffing is computed when read, never persisted: it reads a 4 KiB head, for
  a ZIP its tail and a central directory of at most 256 KiB, and otherwise the last 512 bytes, so it stays a header
  read on every body. The open class follows the opener the written extension selects; the ZIP scan only ever raises
  it (an APK manifest, an app bundle). Never make a class depend on the scan finding nothing: unarchivers disagree
  about which directory a ZIP has. Keep it pure (callers supply the
  reads), add kinds without renumbering, and keep `RUNS_CODE_EXTENSIONS` the union of what the apps treat as risky.
- `runtime/draft_files.rs` owns file-backed composer-draft attachments (mdk#3431): staging a host file into the draft
  (limits, `DiskPolicy::send_need` admission and the count/size checks before any copy; cancellation and a changed
  source are checked inside the commit), ranged reads, handoffs (`HandoffBody::Staged`) and uploads, which copy the
  draft's file into an upload-owned staged file (`stage_draft_sources`) and check its digest. Every draft write that
  can drop a file-backed row (`drafts.rs` `releasing_draft_files`) unlinks the released files before returning;
  sends leave that to the sweep.
- `media/outgoing.rs` owns the send path on the media store (mdk#2314 step 3): `SendStaging` admits each body with
  `DiskPolicy::send_need` (a shortfall is `StorageError::Capacity`, which bindings surface as `StorageFull`), reserves
  an `outgoing_attachment_uploads` row and stages the body as that row's file before the first PUT; `upload_staged`
  hashes the wire ciphertext in one pass over the staged file and streams it again per server attempt with
  `EncryptingReader` (never write ciphertext or a plaintext snapshot to disk); `OutgoingUploads` releases every upload
  of a failed or dropped send (rows, then files). The worker's `promote_uploads` pass promotes owned uploads of
  confirmed messages and drops uploads whose file was lost. Keep chunks at 64 KiB and never build a whole-file `Vec`.
  An upload a commit overtook (mdk#2158) is encrypted again from its staged files at the current epoch off the worker
  (`StagedReupload`, at most `MAX_EPOCH_REUPLOADS` times, from the worker's upload completion) and rebound with
  `rebind_attachment_uploads`, which moves `group_id_hex`, `slot_json` and `source_epoch` together: the promotion and
  staged-upload joins match on all three, and checks that match on the slot alone follow it, since the slot moves too.
  The epoch is the lineage head's (`resolve_group_id`), so an upload a ReInit overtook moves to the successor
  (mdk#4194).
- Downloaded attachment bodies are retained in the account's encrypted media store (`media-store` crate,
  `MarmotApp::account_media_store`, one per account; mdk#2314). Callers pass the database handle they already hold, so
  creating a store never opens a database; creation is admitted under the storage lifecycle guard like an open. Every media store call (publish, reuse check, reads,
  sweep) runs on the blocking pool, never inline on an account worker or other async task: file I/O, hashing and AEAD
  would stall every account under UniFFI's single runtime thread. The database authorizes and locates each read
  (`retained_attachment_read`) before the store reads the file. Media stores close through `close_registry.rs`, the
  closure registry `close_storage` runs; register any other runtime-owned closeable handle there too.
- Never discard the shared `imeta` parser's verdict in a projection (mdk#1787). `parse_media_attachment` returns a
  typed `MediaAttachmentRejection` whose `kind` is judged version-first so it does not depend on field order, and
  `media_attachment_outcomes_from_tags` / `media_attachment_outcomes_from_media_json` yield ordered per-attachment
  outcomes indexed by position among the message's `imeta` tags. Bindings surface `Rejected` entries in place; tracing
  logs only aggregate counts and kinds. Keep the three download error classes distinct: `MediaAttachmentRejected`
  (structural), `MediaUnfetchable` (valid reference refused, nothing dialed: a pending invitation,
  no stored carrier, or no locator fetchable under group/client policy),
  and `MediaDownloadFailed` (transport, integrity, or decryption after a locator was selected).
- Keep the mechanical `storage_sqlite` `Stored*` <-> app-DTO mapper free functions (account state, groups, components,
  messages, app events, push registrations, telemetry/audit settings) in `src/conversions.rs`. They hold no `MarmotApp`
  state.
- Keep the forensic audit-log feature in `src/audit_log.rs`: the `AuditLog*` DTOs, the host-supplied
  `AuditLogSource` metadata, salted-hash identity derivation, and the `MarmotApp` methods for audit settings,
  recorder open/build, file enumeration, and path validation/resolution/removal. Audit-log unit tests live in its own
  `#[cfg(test)] mod tests`. Recorded rows leave the device only through v5 OTLP delivery; there is no file upload.
- Keep the bounded live v5 Welcome capture in `src/client/audit_v5_probe.rs`, and product decisions out of it. It
  records receipt/peel, app join/checkpoint, and bounded stored-group snapshots through the installed recorder; the
  sender's Welcome rows, founding and invite alike, are the account runtime's (`marmot-session`
  `runtime/welcome_audit.rs`), never the probe's; tests retain an in-memory probe for focused product-boundary
  assertions. Do not infer ACKs, recipient joins, or durable writes from another boundary. See
  `tests/audit-v5-welcome-probe.md` for historical subset measurements.
- Keep the v5-only recovery-owner and transport-cursor audit rows in `src/client/audit_recovery.rs`
  (`recovery_need_changed`, `transport_cursor_advanced`). Record at owner seams only: loss import through
  `synchronize_recovery_loss` (never call the storage import directly from client code), the notice publication seam
  and dismissal, and cursor commits after their save succeeds. The attempt and reassessment kinds went with the
  owner's grant; the recovery runner records its own turns.
  Never add a row per scheduler evaluation, per live ingest, or on the router path; the router only counts
  placements. Rows are best effort: an audit-only read that fails skips the row, never the recovery step. The
  account owner's native input goal uses cause `subscription_replay` in those existing rows, without loss
  charges or history certificates. The coverage ledger raises no notice (mdk#3308), so no `notice_shown` or
  `notice_dismissed` row carries `unproven_history` any more. `subscription_eose_repaired` remains historical decoding only. The publication seam drains the
  adapter's queued subscription refusals (`take_subscription_refusals`) into one `subscription_refused` row. Scenario
  tests live in
  `src/client/audit_recovery/scenario_tests.rs`.
- Keep the coverage-ledger recorder in `src/client/history_recovery/recovery_coverage.rs` (mdk#2660). It records at owner seams only:
  account open (`record_open_coverage_goals`), the runner's routing-change settlement, loss imports
  (`synchronize_recovery_loss`; storage un-covers the ledger inside the import transaction, and inside each receipt
  release) and native synchronization (`synchronize_native_replay`). Conversion and new loss imports are
  authoritative and fallible: `synchronize_recovery_loss` builds current routes with validated standing floors, completes conversion,
  records its per-cause aggregate `conversion` trace before the first quantum, acknowledges that report and imports
  ongoing evidence through `import_recovery_loss_to_ledger`, without creating old loss jobs. A newly armed
  epoch-gap obligation and invalidation of its group's existing ledger goals commit together through
  `arm_epoch_gap_recovery`. Invalidate only on a new obligation revision, using the durable goal bounded by retention,
  never the Welcome hint; duplicate observations preserve replacement coverage. Failed writes remain buffered for
  the existing retry seam. Wake the runner after the transaction succeeds. The native source's
  original range is durably owed before its generation may authorize a cursor seal; the seal still checks placement,
  spill and held input under the existing locks. A failed ledger write never grants that permission. Every account open widens every current route's standing goal, cursor or not; a runner
  settles routing changes and widens current routes' goals before reading debt. Both widen the ledger directly. A live boundary proves only
  what its relay's count does, once per generation: from the
  second after the oldest event counted (never before the REQ's `since`) through the second before the count's
  `requested_at`. An empty count proves nothing, and no NIP-11 limit is read: the relay pool drops some frames
  uncounted, so a count cannot show a reply was not cut, and relays are assumed to cut newest first. The one
  exception is `ReplayLiveCount::sent_nothing`: the account pool's wire tap saw no EVENT frame for the REQ before its
  EOSE, so the empty count proves from the REQ's `since` (`live_boundary_since`). Never derive it from anything but
  the wire. A count whose relay said it held events back (`ReplayLiveCount::withheld`: NIP-67 `auth`, or `more` on
  an empty reply) proves nothing and keeps no live tail. It keeps a join from owing each quiet route a sliver
  (`a_burst_of_quiet_joins_costs_recovery_linear_in_the_joins`). It also proves a quiet group's whole history, so a
  runner fixture that owes history on a quiet group either owes it through a loss (`uncover_recovery_coverage`) after
  its live REQs went out or opts out with `MarmotApp::with_unvouched_relay_replies_for_test`; tests of the wire
  proof itself never opt out. Read the
  un-cover mark before each look at the adapter and write through `record_recovery_coverage_since`; a route that
  loss imported since the last look may have reached never proves again on a generation that carries it, and loss
  that names no routes reaches every route (`LiveCoverage`); the log is read again after the look so loss imported
  during it gives no tail; when slices are written, the adapter is looked at again after the write, and a
  generation it no longer reports streaming with the same count gives none either. Past the request an open,
  healthy REQ vouches only provisionally: `LiveTails`, held in memory and never written to the ledger, because nothing
  proves when an open REQ stopped delivering. A tail starts at the count's `live_from`, which for a REQ the relay pool
  sent again is its EOSE, never the request stamp, and stands only while the adapter reports the count streaming
  (`ReplayEndpointView::streaming`: the relay client still names the connection its serial started on); a count
  that is not streaming is recorded as ended. A tail can outlive its REQ by the time the adapter takes to process
  notifications already queued for that relay, an accepted limit: a forwarder that falls behind records loss, which
  breaks it, and a tail never reaches the ledger. Read tails at every debt read; they lapse without an event. A route whose group's live frames
  the adapter's fence holds gets no live boundary until they are released, while its tail stands. Debt that drives work reads the ledger only up to
  `LiveTails::owed_until`, refreshed by `AppClient::live_tails`; without it an idle connected account owes its own
  live frames. Storage keeps a released receipt's second out of every live boundary, and a tail starts past the
  newest one on its route; only a fetch proof covers it, on its own relay. Live-boundary tests live in
  `history_recovery/recovery_coverage/live_boundary_tests.rs`. The runner's debt turns age the ledger out of the retention window
  (`prune_runner_retention`), passing the current routes and their required relays, so what they still owe below the
  floor is parked as each route's remainder and goals rise to the floor. Standing goals
  (startup history, epoch gaps) start at `standing_floor`: a group copy's Welcome time less the allowance, never below
  the window. Read that hint from durable group metadata, not the hydration-gated live accessor: runtime opens defer
  MLS hydration, and an overly early goal cannot narrow later. Propagate metadata read errors instead of treating
  them as a missing hint; validate all standing floors before widening goals. That time is only a hint: never use it to retire,
  un-cover or drop debt by itself. Periodic NIP-77 re-checks (`recheck::survey`/`owed`/`begin`) also honor it as a
  non-retiring scheduling floor (`RunnerRoute::welcome_floor`, bypassed by explicit repair when `DebtTurn::repair_until`
  is set) without retiring anything below it so `EpochGap`, loss, and clock-skewed post-Welcome commits remain
  recoverable. The one exception is a rejoin (a replacement install, mdk#2660 row 11): it decides
  the retirement, and the copy's standing floor only bounds it (`settle_recovery_rejoins`). It logs aggregate counts only.
- Keep the recovery runner in `src/client/history_recovery/recovery_runner.rs` and its `admission`, `select`, `quantum`, `compare`,
  `recheck`, `epoch_gap`, `repair`, `catch_up`, `policy`, `tails` and `host` modules (mdk#2660 phase 4). It owns every history
  fetch for every account; there is no other owner and no switch back. `prepare_runner_ownership` converts and
  imports loss and enables live fences before any subscription activates. A
  counted live REQ is held until the runner answers it (`fence_live_frames`); test fixtures that need a caught-up
  account answer it the same way. The catching-up status stays empty until a runner surveys.
  `epoch_gap` gives unresolved durable epoch gaps bounded return visits, including non-NIP-77 relays. Visits
  reopen only that group's retention-bounded goals and use ordinary quanta, credits, staging and account caps.
  A visit persists the second it began, and the background window below reaches at least it. Live fences and
  finite targets keep their normal priority and other groups continue to read their current debt.
  Every background unit without a standing tail or a retained goal end (any route, the inbox too) owes only
  through the window the drain first observed it in (`select::BackgroundWindows`, mdk#3538): its own answers
  never extend it, so slow relays cannot keep a drain from ending. The windows persist across `Idle` (including
  retry/cooldown/probe/recheck timer wakes) and routine `wake_recovery_runner` bumps (live EOSE fence tickets,
  route updates, dismissals), and clear on explicit test-only `RecoveryRunnerHandle::bump`, `ConnectivityRestored`,
  account-wide loss, or an explicit `sync()`/`repair()`; newly prioritized `PriorityHints` routes, route-scoped
  loss or released receipts (via `recovery_coverage_mark`), newly staged history (per group), lost tails, and
  reconnected relays (per relay) renew only the affected units. Suspended and given-up routes do not pin a stale
  window. Never poll a tail-less route on a timer of its own: once its window is proved, newer history there waits
  for one of those or an explicit `sync()`. Explicit passes and repairs use no window; a
  pass still stops before a healthy tail, and a repair reads through its request time.
  A separate durable budget keyed by the missing epoch survives restart: partial sweep progress and same-epoch
  ticket revisions never reset it. Complete visits without actual epoch recovery back off using the existing
  unit policy and eventually park the EpochGap visibly. Explicit repair resets the budget; a higher stalled
  epoch starts a new one. Before each debt turn, actual local epoch advancement clears resolved gaps.
  A source that failed off the admission frontier cannot block a healthy source's next visit; its range
  stays uncovered and its own unit backoff/breaker still applies. A visit completes only after at least
  one required source covered its goal and its own group's releasable staging drained. An all-source outage
  leaves the current visit in progress; unrelated staging never postpones completion. Partial progress alone ends no visit.
  Suspended groups receive no visits. Healthy periodic rechecks remain NIP-77-only. `host` is its only seat:
  the account worker spawns it with the worker, serves one of its turns each pass of its loop (as comparison
  admission gets one) and waits for the next in one select arm, and stops it on the client at every exit that still
  holds one (`SpawnedRunner::stop`), so a preempted quantum settles there but nothing is ingested on the way out.
  Whoever lets go of a runner, by a stop, an abort or a dropped in-place pass, refunds the attempts it began and never
  settled as `Unanswered` (`OpenAttempts`), through storage that is still open, and a settle whose write failed stays
  open for that refund. `shutdown_and_close` refunds only if storage is still open as the runner stops; otherwise,
  and after a crash, the charge stays until it ages out of the hour. A
  directly owned client (`MarmotApp::sync_account`, or `MarmotApp::client()` under `test-support`) runs one pass in
  place from `sync()` and from `next_event()`'s loss branch; `sync()` then reads the live frames the pass released before returning, since no worker will. Debt-turn preparation is fallible: a route-goal/retirement write failure keeps the pending route
  changes and returns its storage error without running the debt read. The existing admission/survey local-failure
  backoff schedules its retry; never add an immediate self-wake or report a successful zero-debt survey on failure.
  On an unpaused `AllDebt` survey with zero debt candidates and multiple due NIP-77 rechecks (`CachedRecheckPlan`,
  mdk#5208), background replanning reuses the remaining recheck candidates in place for up to 60 seconds instead of
  re-surveying the full account after every clean zero-staging recheck lane; any comparison-staged event
  (`compare.rs`), cap re-arming (`recheck.rs`), ended relay cooldown or `recheck_revision` mismatch, wake, hint, pause,
  relay change, fence, explicit pass, or non-clean outcome invalidates the cache immediately (ordinary fetch staging in
  `quantum.rs` clears the cache when its fetch lane joins) so admission and debt are never delayed.
  The worker never awaits a pass, the network or a credit. The host routes a fetched event through the
  adapter's installed subscriptions, which trail the routes a debt turn reads: a valid event that routes nowhere yet
  stops its slice uncovered as a local failure (`SinkStop::Unrouted`), and only an invalid one is dropped. Wake it
  through `AppTransportRouting`'s sender at the chokepoint that changes debt or routes (loss import, goal widening,
  route replacement, a released receipt, a dismissal, a group lifecycle effect), never per call site; it re-reads
  the ledger on every wake. Its own routing-change settlement widens goals without a wake because the same turn
  immediately reads the debt. Every ledger and retry-state write happens in a worker turn; the
  NIP-11 caps read runs off the worker before acquiring a process-wide `RecoveryCreditPool` permit (so slow HTTP fetches never hold scarce recovery credits across accounts or relay lanes), while the credit wait and sweep/compare I/O run off the worker and the `begin` turn reads fresh ledger state (any rare stale-caps write against a concurrent reconnect self-heals on the next reconnect or TTL refresh). Background execution runs up to `RUNNER_MAX_CONCURRENT_RELAY_LANES` distinct relays concurrently as `tokio::task::JoinSet` tasks (strictly `<= 1` quantum per relay URL, keeping lanes progressing across bounded worker-turn channels while `plan_background_lanes` runs, aborting remaining tasks on drop, and draining lanes before foreground passes/repairs); multi-`#h` quiet-sweep batching groups up to `RUNNER_MAX_QUIET_SWEEP_BATCH_ROUTES` overlapping group routes on non-NIP-77 relays with saturation cooldown suppression, strict `#h` demuxing, and per-route fallback on capped/closed/uncovered replies (refunded peers do not emit a `recovery_runner_fetched` audit row). Live
  tails are a query read fresh in each turn, never stored. A quantum's outcome comes from `quantum::classify` alone (the plan's outcome table): newly
  covered seconds settle `Advanced` before any relay verdict, a local write failure outranks both, and a deadline
  reached right after a `rate-limited:` reply settles `RateLimited`. Every event byte a required relay sends is
  charged to the account's rolling hour, cut and discarded replies included; best-effort relays and foreground
  single-group catch-up quanta (`catch_up_group`, which also preserve active shared relay cooldowns and use
  `scoped_debt_turn` without account-wide ledger pruning or unrelated housekeeping) are exempt so user-initiated
  catch-up cannot trip the shared account breaker or touch unrelated groups.
  A quantum cut by its deadline, shutdown or the pass deadline interrupts its request in flight rather than dropping
  it, so the reply it was reading is charged too (`SweepRelay::interrupt`); an interrupted request is no answer and
  never clears a rate limit. Runtime shutdown tears the relay plane down alongside the workers' runner stops, so a
  request that teardown dropped before the stop arrived settles as that shutdown's preemption (`SweepEnd::Cancelled`),
  never as the relay's `Unreachable` verdict (`preempted_by_transport_stop`).
  A comparison or re-check quantum settles through the same table: its end maps to a sweep end (`compare::verdict`).
  A re-check settles the relay and the account budget but never its unit's retry state, records pass progress only
  under the pass revision it began on (a request that makes the pass due mid-quantum wins), never un-covers, clamps to
  a rejoined route's copy floor (excluding `BeforeThisCopy` retired spans) and, outside explicit repair, to a
  Welcome-joined route's non-retiring `welcome_floor`, and coalesces contiguous covered and
  non-`BeforeThisCopy` retired spans into minimal comparison ranges while keeping late-finding attribution exact inside
  staging; it runs every 24 h after initial catch-up/baseline seeding or the last full pass, only when no debt unit is eligible, on required relays whose recorded caps show NIP-77 (fresh debt units and newly observed `LiveBoundary`-only units seed a one-shot baseline completion timestamp outside explicit repair, rejoin replacement copies keep `NULL` so the new copy gets a full pass, `repair::rearm` ensures missing required rows before `rearm_all_recovery_units`, and `select::begin_batch` ensures `NULL` for routes joining mid-repair so explicit repair always re-checks every required unit). Storage makes a relay's
  re-checks due from `cooldown_since - recheck_cooldown_skew_seconds` (15 min) in the same write that ends a cooldown longer than an hour while preserving `recheck_completed_at_seconds` so repeated scoped outage passes never postpone the 24 h full pass (promoting already-overdue units directly to a full pass, and preserving older in-progress positions and already-due full passes); do not split that into a second write. Each `debt_turn` and `begin_turn` reuses one `Admission` instance across epoch-gap checks, fence updates, staging reads, survey/planning, and trailing `live_fences`, invalidating only the affected caches when a turn actually mutates debt, fences, or staged rows.
  Each bounded admission batch checks due epoch-gap visits inside its existing planning turn when unasked work is
  allowed (`RecoveryRunnerPolicy::effective_wake_scope` == `WakeScope::AllDebt`: always in `CursorPersistence::Advance`, and in
  `CursorPersistence::Frozen` only during an explicit repair). Merely pending
  gap work adds no worker round trip; ready history continues draining within the caller's existing bound.
  Opening a visit yields to ordinary debt selection so unrelated staging cannot postpone its fetch. Updated
  frontiers still hold newer staging; nonempty or held staging alone never defers needed network work.
  Send that bounded admission batch in one worker command, stopping its attempted
  prefix on the first NoTrace/error, pending effects or self-removal; never charge every input a separate worker handoff.
  Admission releases a group's staged events oldest first below its admission frontier, never past an event the
  engine kept no trace of, except one it refused for its group's resources after a failed peel (`Admitted::Refused`;
  a quarantined group's gate refuses unopened, so its refusal stays `NoTrace` and holds): that row is let go of with
  its second still covered and its group goes on, since the engine then refused only what it could not open under any
  key the group holds, and a hold would pin the group's fetches, fence and the account cursor until a deferred
  backlog drained that a group at a fixed epoch never drains. Nothing is swept, compared or re-checked for a group admission cannot drain (held, or
  admission waiting after local failures), and a re-check gets no frontier exemption from backpressure. Only capture debt below a non-empty live count fences;
  fetched staging inside that capture keeps it fenced until admission, even after acquisition coverage completes.
  Staging outside a capture never turns empty-count or restart-gap debt into a fence. The fence is a query
  (`live_fences`) over each unit's durable capture ranges, holding through an account breaker pause and while no
  required relay serves the group and a unit still pursuing its debt owes it: through unreachable spells, cooldowns
  and deadline-cut answers, until the unit saturates (an answered quantum stopped on the first second it owes because
  its relay cannot prove it under the caps the relay published, or, with no document, because the relay refused
  the NEG-OPEN for that second before any NIP-77 reply, sent a NOTICE the SDK reads as "negentropy not supported"
  (`bad msg` with `unknown cmd`, `negentropy` or `NEG-`), or listed too many ids for it: such a relay can never
  prove the second, so holding buys nothing (mdk#3264); migration 0151 records that second, and a change in the relay's recorded caps
  clears it; a deadline cut or an inconclusive NIP-77 answer (a listed id the relay then withheld, a malformed
  exchange, or a cut one-id fetch) never saturates) or breaks (a live frame
  opened ahead of its sender's owed messages can put them past the ratchet's out-of-order window for good). A
  saturated unit leaves the frontier even after advancing, while that second is still the first it owes. A quantum
  whose proven slices an un-cover took back mid-fetch settles as unanswered: due again at once, holding its fence.
  Every debt turn first prunes the ledger to the retention floor (once per hour of floor movement per process), so a
  capture older than the window fences nothing. A wake-collection (`CursorPersistence::Frozen`) process's runner
  admits and answers fences, skips background epoch-gap visits, and fetches only for every route of a group that
  currently has a buffered live frame held behind a fence in the adapter (`ReplayAdmissionStatus::held_frames`,
  waking on `fence_held_generation` changes as well as `fence_ticket` changes; quiet groups sharing an armed batched
  live REQ fence wait for `Advance`), or for an explicit full-history repair (`WakeScope::HeldFramesOnly`, never falling back to `survey.fenced`). The runner reads live counts through its
  own `LiveCount`, never the coverage recorder's facts. `recovery_runner_live_state` (and `recovery_runner_live_counts`
  for standalone callers) maps the admitted counts into it with the adapter's fence ticket and held routes; the host
  answers `fence_live_frames` with that ticket after every successful `debt_turn`, and after a successful `begin_turn`
  whenever the unix second, fence ticket, routing version, connection serial, `SqliteAppStorage::recovery_fence_revision`,
  or route/tail fingerprint moved since the last push, or the turn invalidated fences/staging on `Admission` (per-lane `begin_batch` and
  `recheck::begin` use `begin_turn` to skip redundant account-level housekeeping and no-op trailing `live_fences()`
  rescans — any route change or rejoin arriving between survey and begin settles on the next survey turn — while still
  pushing live fences so caps-change rearming and saturation clears never leave an unfenced window).
  Runner-owned startup completes fallible conversion and `enable_live_fences` before any native input or REQ.
  The adapter fetches no history of its own; ordinary ordered ingress and count facts stay. Worker startup/reconnect and direct seating
  repeat this guard. Failed preparation leaves the runner absent and the existing paced subscription-refresh retry
  armed; the worker seats it once a preparation succeeds, even if that refresh then fails (`recovery_runner_due`).
  Imported loss releases the plane cursor fence only at the exact
  generation/writer barrier; transactional evidence reclamation follows, restoring the guard on failure. This handoff never records recovery success or coverage. The inbox is a route like a group's, compared only and never
  swept (`compare::plan_inbox`); a relay that will not compare it refuses its unit, never that relay's group
  comparisons, and admission never fences it. Explicit repair (`repair`) is one request the runner
  takes at a step boundary (`RecoveryRunner::repair` under a `PassBound`): a re-arm turn, then passes whose turns the
  waiting caller serves, until a verdict turn or the bound's stop or deadline, which settles the quantum in flight.
  Explicit repair includes history through its request time inside a healthy live tail: a relay may restore stored
  events without redelivering them on the open live REQ. Its request-local `PassBound::repair_until` changes debt
  reads only for that repair, including admission and the verdict; cancellation/drop leaves normal tail authority
  unchanged. Ordinary passes still subtract healthy live tails. The
  worker uses its normal scheduler for the initial catch-up, so commands and durable sends get turns between drain
  slices. Outside catch-up a durable send takes turns with background work and runs behind the commands queued by the
  time the loop top reads its row. A send runs only once the loop top has tied the turn to its row. While the
  admission gate is held there is no row, and a send that ran without one would pass commands queued before it was
  saved. Neither the loop top's look nor the drain's read waits for another thread, where the worker would see no
  stop. When a busy store or a held gate leaves either one unsure, an owed turn keeps its row, commands queued after
  that row keep waiting, and the look repeats after a short retry. No send drains before a look has succeeded.
  During startup hydration the reads of the outbox still wait for the store.
  A `select!` arm below the high send arm that can stay ready runs one unit and clears `submission_yield_turns` (a
  replay change takes one turn), or a queued send waits for its whole backlog. An overdue secondary retry clears it
  too, although it yields to the queued send before it tries its relay, so it can hold back the arms below it until
  the outbox is empty. Below the low send arm, an arm that yields first does not run while a queued send can
  (mdk#4187). The recovery-runner and native-admission turns at the loop top run once per pass and take no part in
  this, so each can run in every pass between two sends, usually four or five. Do not let them clear
  `submission_yield_turns`, or a full outbox and a recovery backlog leave live input no turn.
  The worker seats its recovery runner before serving queued repairs, which wait for that initial drain.
  A later successful paced preparation retry seats the runner at a loop boundary.
  Only the caller's cancel trips the bound's stop, which only preempts: the caller decides `Cancelled` first, as
  today (`serve_repair`). Verdicts are today's, never `Ok`, leave a suspended group's routes out, and need something
  judged: no covered window without a non-suspended route, each with a required relay. A verdict waits for a re-check
  only where `recheck::owed`, the survey's own predicate, owes one. Each survey publishes the routes with a required unit still catching up
  (`RunnerHost::surveyed`) into `AppTransportRouting`'s catching-up watch: the only source of the account recovery
  status and the worker's `RecoveryStatusChanged` cue. It never says which of a route's relays owe, since hosts
  see only groups and the inbox (mdk#3538). A broken unit, probing or not, is never catching up. The
  coverage ledger raises no notice: neither a broken unit's park nor a route's remainder is evidence that messages
  are missing (decided with Jeff, 2026-11-13; mdk#3308). Keep `HistoryNoticeCause::UnprovenHistory` for
  compatibility, never emitted. A broken unit probes quietly instead: every debt turn first arms the probes whose
  time passed (`arm_due_recovery_probes(now, max_broken_probes)`, in each host's `debt_turn`), a failed probe (`NoProgress`,
  `Refused`, `Unreachable`, or `RateLimited`, while `Narrowed`/`Unanswered`/`LocalFailure` preserve the probe grant) re-parks under the same
  revision on a doubling interval (`RUNNER_PROBE_BASE_SECS` to `RUNNER_PROBE_CAP_SECS`) for at most `RUNNER_MAX_BROKEN_PROBES` (10)
  failed probes before going quiescent until fresh loss, explicit repair, or retention pruning clears its last
  `PARKED_SPAN`, and the survey's `probe_due` wakes an idle runner only for uncapped, non-quiesced probes.
  Durable per-route slow-group pacing and rolling-hour budgets (`account_recovery_route_pacing`, `account_recovery_route_budget`,
  migration 0236; `Inbox`, open conversation windows `route.window`, and explicit `repair_full_history` exempt, with repair clearing
  route pacing/budget on every post-rearm exit) isolate noisy or slow-crawling groups (pacing aggregates per route across its relays):
  progressing or `Narrowed` `DeadlineReached` debt quanta and progressing incomplete high-byte/deadline re-check quanta (`DemoteOnly`) increment
  `slow_streak` to demote background routes to class 4 behind healthy class 3, exclude them from quiet-sweep `batch_peers`, and cap
  each demoted group via `InFlightLanes` to at most 1 concurrent relay lane after `RUNNER_SLOW_ROUTE_DEMOTE_STREAK = 2` without
  imposing sleep backoff (a partial reply without progress says the connection is slow, not the group, and changes nothing);
  `NoProgress`, non-moving re-check, or low-yield (`>= 1 MiB && < 60 s`) debt quanta (`Slow`) additionally
  start exponential backoff (`30 s -> 30 m`) after `RUNNER_SLOW_ROUTE_BACKOFF_STREAK = 4`; proven and saturated (`FallbackToPrimary`)
  quiet-sweep batches charge their single account total and per-route demultiplexed shares once via `charge_recovery_batch_bytes`
  (preserving the single account total even across partial sibling storage faults, and attributing saturated batch bytes to busy
  contributors instead of primary A); and per-route hourly caps (`600` quanta / `128 MiB`) pause only the offending group route
  without tripping the account breaker. Parked (`exhausted = 1` / `parked_at_ms IS NOT NULL`) and
  user-dismissed (`retired = 1`) `EpochGap` groups whose `local_epoch <= stalled_epoch` are quiesced on `#h` routes
  outside explicit repair (`given_up_groups`: zero periodic/post-cooldown NIP-77 rechecks, zero background `#h` sweeps,
  excluded from `catching_up` and `live_fences` so `Inbox` replacement Welcomes and live `#h` Commits remain unfenced;
  explicit `repair_full_history` unparks `exhausted = 1`, and advancing `local_epoch > stalled_epoch` automatically
  resumes `#h` recovery). `ledger_route_tag` stays for the runner's audit rows.
  An Unrecoverable group's routes are suspended (`RunnerRoute.unrecoverable`, read from the engine's group record
  each debt turn): never scheduled, charged, broken or probed, left out of admission so what they staged is given
  back as an unlisted route's is. A
  retained route's ceiling (`retained_route_goal_until`) caps every debt and re-check read through
  `DebtTurn::owed_until`/`checked_until`; never store it. Route-gone retirement runs only in the runner's debt turn
  (`settle_recovery_route_changes`), from drops `replace_group_routes` records once a runner tracks them; a full
  `replace` records only inbox drops, and a group left with no route is forgotten, not retired. A relay the routes
  carry again reopens only its `RouteGone` spans; do not re-arm units on a route add. Reconnects come from the relay
  pool's connection generations (`NostrSdkRelayClient::relay_connections`), diffed at each step, and an unknown caps
  read (`None`) is never evidence. A relay that connected before a runner's first look counts as reconnected only if
  the first survey that meets it finds a cooldown an earlier session stored (`note_stored_cooldowns`, mdk#4908), so a
  restart probes it once and a cooldown that starts later in the session waits. A cooling relay that has served a
  live REQ since its last failed attempt (`NostrSdkRelayClient::relays_heard`) is tried again no
  sooner than `RUNNER_HEARD_RETRY_SECS` after that attempt, whatever its stored backoff (`note_heard_relays`); every such attempt restarts that wait whatever its
  outcome, live traffic never resets the backoff, and it does not cut a rate limit's cooldown short (after a restart only
  the stored streak tells the two apart, `RelaySurveyHealth::unreachable_at`). Window hints come from the live
  conversation captures (`open_conversation_groups`). The breaker's pauses and late findings are process counters
  (`ACCOUNT_PAUSES` and `LATE_FINDINGS`, read in tests via `recovery_runner_counts`) carried only by the v5 `recovery_runner_paused` row, written through the turn's audit
  sink (`WorkerTurn::audit`). The runner's other v5 rows (`recovery_runner/audit.rs`) go through the same hook
  (`WorkerTurn::audit`, `DebtTurn::audit`, which take the MLS group a row is about): one `recovery_runner_fetched` per
  quantum that began, one `recovery_runner_changed` per unit or route transition, raced begins coalesced per route
  (`audit::Races`), and held live frames once per transition (`audit::Holds`). Never write one per survey, idle step or
  catching-up flip, never await to write one, and keep audit-only storage reads infallible for the runner (a failed
  read loses the row, not the step). Logs carry aggregates only.
- The configured audit OTLP/HTTP sender is `marmot-observability`'s `src/audit_otlp_sender.rs`, which hosts name as
  `marmot_app::audit_otlp_sender`. It accepts an owned local-delivery batch,
  checks the prepared destination, preserves each original v5 JSON body inside the restricted OTLP JSON envelope,
  and maps only complete, retryable (`409`/`429`/`5xx`) and rejected (`400`/`413`/`422`, finished as permanent)
  receiver outcomes to local finish actions. Blocked and unknown outcomes retain the prepared range. Runtime
  tracker/manual triggers and additive native bindings configure it; there is no default v5 destination.
- Keep per-account v5 delivery status in `runtime/audit_delivery_status.rs`, in its own
  `audit-otlp-delivery-v5/delivery-status.json` beside (never inside) the cursor. Each tracker attempt records its
  typed outcome there inside its own audit export admission, before its reservation drops, so status writes follow
  attempt order; never record from a separate reservation. Routine healthy outcomes rewrite it at most every 10 s. A receiver block pauses automatic
  passes for the sender fingerprint it was recorded under; a changed sender or a manual tracker update is the
  retry. Local failures keep the bounded retry timer. `audit_delivery_status` only reads these files.
- Keep process-local audit export admission in `src/audit_export_lifecycle.rs`: one active attempt per account, short
  local admission under `storage_lifecycle`, and cancellation on consent, deletion, account removal, destination change,
  or close. Never hold local guards across HTTP or wait for HTTP before releasing the root lease on terminal close.
- Record new opt-in sessions into distinct v5 files and deliver strictly validated v5 JSONL through OTLP. Historical
  v4 files are never sent anywhere; they stay listable and deletable until retention expires them. Never migrate or
  send v1-v3 or key-reveal files. On exclusive-root startup, `audit_log/legacy_cleanup.rs` deletes
  reserved v1-v3 filenames and their segments, and the retired v4 upload's `audit-upload-checkpoint.json` sidecar,
  from `accounts/` and failed-wipe `.wipe-tombstones/` remnants without reading payloads, even when recording is
  disabled. Match the frozen 32-lowercase-hex legacy engine ID,
  not the current audit ID width; pin the live layout through AccountHome-backed tests.
  Keep this after lease acquisition and before exposing the app; never traverse symlinks or delete v4/future
  filenames, names outside the reserved legacy forms, or the separate key-reveal log. Unexpected containers
  and other cleanup errors are reported with aggregate counts, are nonfatal, and retry on next open.
  Account/device names are forbidden in rows; hardware model is system-sourced, never a label.
- Automatic v5 delivery triggers use a fixed 30-second window and the size-1 coalescing queue in
  `runtime/audit_tracker.rs`. Later triggers cannot postpone that window or shorten a failure cooldown. The manual
  tracker pass is immediate. Automatic failures retry after 60 seconds, doubling up to five minutes. Without a
  configured OTLP sender no pass is scheduled. Shutdown cancels pending or in-flight automatic work; unacknowledged
  data remains on disk.
  Tests may shorten the window per runtime via `test-policy-overrides`; paused-clock tests pin the production default.
- `audit_log/retention.rs` owns the local forensic retention policy, independently of uploads and consent: a
  host-configured maximum age (1-30 days, default 30) and per-account size budget (default 256 MiB, at least 16 MiB),
  persisted in shared storage. The budget evicts the oldest sealed segments only when no delivery cursor still owes
  them (mdk#3300); undelivered data leaves only by age, recording an `ExpiredUndelivered` gap, or by explicit clear.
  Sweep metadata on exclusive-root startup and hourly across accounts and failed-wipe remnants, independent of
  account workers; check budgets on request (recording activity, delivery passes), spaced at least 30 seconds. Use a size-one candidate queue and per-file storage admission. Retire through local delivery before
  unlinking; drain directory-local cursor work, cancel only a prepared attempt owning that inode and block new
  reservations for that directory. Other uploads must remain valid; never globally fence orphan/tombstone cleanup;
  never rewrite rows or unlink the actual live inode. Serialize the weak registry with writer creation and let the
  recorder recheck metadata and protect its canonical/actual backing paths under its own lock.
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
- The recovery runner owns every history fetch (mdk#2660 phase 4); the old owner's grant, comparison job and
  epoch-gap paging are deleted (5c2a846b4 is the last commit with them), and so are its startup comparison slot,
  retry pacing and loss acknowledgment (rows 9–10). Runtime catch-ups only drain the live
  queue. Every recovery seam and every startup or explicit `sync()` flushes recovery observations, debt or not,
  which imports new loss into the ledger and wakes the runner; a directly owned client then runs one runner pass
  in place. A discarded spill row records loss evidence and the client imports it, as overflow observation does. Nothing re-subscribes to recover history, and only startup, a frozen
  wake or an unactivated client installs live subscriptions. Explicit full-history repair is one request the
  account's runner serves (`history_recovery/recovery_runner/repair.rs`). It never reports complete: history below the retained
  window is unsearched (`BelowRetentionWindow` when the window is covered), so never certify explicit history from a
  window. Repair tests live in `src/client/history_recovery/recovery_runner/repair/tests.rs`. See the README for the
  automatic-recovery and send-fairness limits.
- A dismissed "history may be incomplete" notice is the one user-authorized ending for parked recovery debt
  besides qualified completion, and never counts as coverage or a recovery success. A parked epoch-gap obligation
  retires through `retire_parked_recovery_obligation`, its own outcome; a dismissal of a ledger notice id an earlier
  release showed returns `false` and retires nothing. Loss is ledger debt, so no dismissal releases the
  delivery-loss fence: the loss import does. Notice ids are opaque and must not be logged.
- Keep an account's delivery route open when its relay notification consumer lags: charge the lag as notification
  loss with the REQ floors its SDK context reported at the lag (per route when known; record them through
  `record_account_recovery_loss_routed`), and enqueue the generation's control record. Only an
  unexpected consumer exit closes the route and sends the worker through reconnect (mdk#2070). The worker persists
  notification loss before waiting for its control record.
- AccountRecoveryOwner keeps ordered native ingress. It synchronizes borrowed source observations at lifecycle,
  checkpoint and worker-watch seams and records each REQ's original window as ledger debt
  (`synchronize_native_replay`); it holds no grant and captures nothing. Passive replay_admitted needs current-epoch full-range placement and no pending bytes/nondurable spill;
  it spends no retry credit and never qualifies history, maintenance, known-event or real loss predicates.
  Empty silence is not notification loss. No adapter/relay-plane quiet repair scheduler or alternate owner.
- Register `ReplayIngress` before activation, seeding durable group spill rows before native source release.
  Admit complete group batches through the owner's ordinary recovered-ingest path, examining at most four frames
  per turn (`MAX_NATIVE_ADMISSION_PER_TURN`, receipt skips included), never through live/spill alternation. A
  pending native range fences that group, not independent groups. Borrow each frame until ACK; cancellation or
  loan revocation leaves the frame retained. Native batches keep holding the cursor. Keep retained spill receipt
  settlement and independent-group turns.
- Move `checkpointed_transport_timestamp` only through `AppClient::seal_transport_cursor`, never straight to
  `state.last_transport_timestamp`. The seal holds adapter admission stable through the router's placement lock,
  importing any discarded replay into the existing loss fence before deciding. It returns nothing while staged,
  releasing or not-yet-placed replay, loss, or a spill hand-off is pending, and caps the commit at the
  lowest delivery a restart still fetches that is queued or taken and not yet released, and raises the restart floor
  before the save, so the router spills a delivery that arrives during the save and falls below it; before the
  account's first settled floor that is every older delivery. A live ingest promotes with its own save only when
  the owner's completed/explicitly retired native goal matches the guarded source generation and the account
  has a settled floor, and leaves the floor raised. `AppClient::finish_transport_cursor` settles the adapter
  at the sealed cursor after a drain checkpoint, settled loss, or retired notice saves successfully. This ends
  the spilling. If a save fails, the same method restores the previous cursor and undoes the seal. Keep every
  condition cursor safety relies on inside the seal: anything read before an `.await` or a save is stale by the time
  that save commits.
- With no durable transport cursor, activation requests retained history rather than inventing a recent-tail floor.
  A trusted cursor keeps its configured rewind, bounded by unresolved original native windows. All-relay EOSE
  remains separate from the owner's limited native admission; a silent peer alone must not prevent a seal once
  available replay is placed and the matching native goal is completed or explicitly retired.
- Every path that takes a delivery from the account queue calls `release_account_delivery` once its ingest returns
  `Ok`, when it skips the delivery as already held, or after a transient live-receive failure durably persists the
  delivery into `account_delivery_spill` (replacing the queue pin with a durable spill row, mdk#4018), and before the
  save that follows. Never release on an unspilled ingest error: the key must keep capping the checkpoint that failure
  runs, because newest-first replay has usually remembered a newer cursor. A new consumer of the queue that forgets to
  release holds the cursor back until the queue generation ends; one that releases early lets a failed ingest's
  checkpoint pass the delivery.
- Keep Nostr group routing sourced from `marmot.transport.nostr.routing.v1` component bytes; relay filtering may affect
  connections, but must not rewrite signed routing state. Relay endpoints pass through the `RelaySafetyPolicy`
  host-safety chokepoint (`transport-nostr`'s `src/safety.rs`) before any connect, following the one dial discipline in
  `docs/marmot-architecture/overview/dial-safety.md` (validate + pin, trust from config, loopback only under an explicit
  dev flag). Do not add an outbound relay path that bypasses it.
- Floor every history REQ at an anchor, less `HISTORY_FLOOR_CLOCK_SKEW_ALLOWANCE` (`history_floor`, ledger A14): the
  post-join maintenance REQ at the Welcome that installed the copy (`Group::local_copy_welcome_created_at`, never the
  local join time, which an offline member reaches long after the Welcome), and a retained route at the moment
  `refresh_from_group` saw it replaced (`AppPriorNostrRoute::replaced_at`). A retained route stored before switch times
  were kept is stamped by the first `load_state` that finds it, and the stamp is persisted at once
  (`stamp_unrecorded_prior_route_switches`) so later launches never move its floor forward. Keep each group's current
  route first in the routing table (`replace_group_routes` preserves the caller's order; a new lead is a change): the
  adapter reads the lead as the route that resumes from the cursor. A locally deleted group lists its current route
  first too, never its frontier copy.
- Keep the post-join history fetch's lifetime apart from the PostJoin obligation's phase (mdk#2626). The runner's
  post-join collection (`src/client/history_recovery/recovery_runner/post_join.rs`, advanced by
  `advance_post_join_maintenance_subscriptions`) keeps a copy's collection while its fetch is owed, whatever phase
  commits moved the obligation to. It ends the fetch as `Fetched` only once the coverage ledger covers the copy's
  whole requested range on its required relays, nothing of the route is staged and every source is placed; the
  deadline expires only a fetch whose range was never acquired. A collection for another copy never ends the current
  one. The fetch never moves the obligation, so self-update timing stays the obligation's own.
- Keep `MarmotAppRuntime::shutdown_and_close` the one terminal teardown for hosts whose process can be suspended: it
  closes admission, closes every SQLite database and releases the root runtime lease first, then gives graceful worker
  cleanup a bounded budget (Welcome waves get L3's bound there, never ahead of the close). The terminal operation must outlive cancellation of its caller. `shutdown` alone does not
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
- Keep local test relay code in tests; production app runtime should talk to Nostr relay URLs through the adapter.
- A test relay behaves like a relay: every injected relay client a plane reads (`ScriptedPushRelayClient`, and the
  smaller fakes such as onboarding's `Network`) answers every REQ it accepts with EOSE on each relay, sent through its
  `relay_notification_source` (a `ScriptedRelayMessages`) to the plane's own dispatch. A test that needs a relay still
  replaying, never finishing, or closing a REQ asks for it (`hold_replies`, `release_held_replies`,
  `close_subscription`) with a one-line reason. Never call the plane's adapter in place of a relay message. A relay
  connects at its first REQ unless the fixture connects it first (`connect_relays`), and the plane restarts a REQ issued
  before it heard the connection, counting it only from its EOSE; a fixture whose tests read live tails, coverage or
  debt connects its relays before the account subscribes, as a running app's are.
- Do not print or log account ids, group ids, relay URLs, message ids, pubkeys, payloads, ciphertext, plaintext, or key
  material.
- Keep the relay-telemetry export path in the relay plane (`transport-nostr`, rollup in its `src/telemetry.rs`) and
  `marmot-observability`'s `relay_telemetry_export.rs` (exporter, including the `RelayTelemetryExporter::new`
  constructor). It is
  opt-in and off by default: `RelayTelemetryExporter::new` is the single construction gate, relay-identity
  resolution requires it (through the plane's `RelayExportGate`, which the export config implements), and export
  points carry only a `relay` label. Keep the OTLP wire encoding and HTTP push behind
  the `otlp-export` feature; keep the privacy-critical mapping (`build_export_batch`) and the opt-in gate in the default
  build. Keep per-attempt collector DNS validation and pinning in `marmot-observability`'s `collector_host_safety.rs`: validate
  every address, pin reqwest, disable redirects/system proxies, and retain TLS verification. It builds every collector
  client through the `http_builder` that both `MarmotApp` constructors hand in (`hand_in_http_builder`); before that
  it builds none, so nothing dials, tests included: a test that dials hands in a builder itself. Endpoint parsers and the exporters' resolved config live in `marmot-observability`'s `export_config.rs`;
  `config.rs` keeps the settings that resolve against `MarmotServiceEndpoints`. Explicit SOCKS5 routing
  must send the validated IP rather than delegate HTTP DNS to a generic proxy. Only explicit Tor egress may use Tor
  RESOLVE; validate and pin its answer too. Build every relay client with
  `network_proxy::nostr_builder()` (in `transport-nostr`, its own `nostr_builder()`, which calls the same adapter
  builder; that crate's `clippy.toml` holds the same ban) and every HTTP client through `network_proxy::http_builder()`; `clippy.toml` rejects
  direct `nostr_sdk`/`reqwest` constructors. Only `network_proxy::routed_client_builder()` (the sole production `reqwest::Client::builder()`
  chokepoint, which `network_proxy::http_builder()` delegates to) and local test fixtures may expect that lint. Only exact `localhost` or a
  loopback IP literal is a local-test endpoint, and all its addresses must be loopback. The default build includes this
  helper so the audit OTLP sender shares it; do not feature-gate the module or introduce a second uploader. Relay
  NIP-11 fetches (`relay_caps.rs`) pin through its `pin_with` too, after the relay gate (`RelaySafetyPolicy`). See
  `docs/marmot-architecture/relay-observability.md`, `audit-logging.md`, and `overview/dial-safety.md`.
- The diagnostics exporters live in [`marmot-observability`](../marmot-observability/AGENTS.md) (mdk#2627). Its
  surface is its crate root; its other modules are private. This crate records through `Observer`'s views
  (`ProductRecorder`, `PerformanceRecorder`, `ProductOperation`), runs the collectors through
  `marmot_observability::wiring`, names everything else at the crate root, and re-exports what hosts name at their
  `marmot_app::` paths: the `product_analytics` and `audit_otlp_sender` modules, and the other types by name from the
  crate root. Hosts can name `ProductAnalytics`, `AppPerformanceTelemetry`, `ProductObservation`, `DiagnosticsPermit`
  and `AuditOtlpSender`, so do not give them new `pub` methods; add the method to a view or to `wiring`. An operation
  recorded as one product outcome runs its body through `ProductRecorder::observed` and an outcome rule
  (`success_or_failure`, `confirmed_or_failure`, `send_outcome` or its own); do not write an `_unobserved` twin beside
  it.
- Diagnostics tests that need a `MarmotApp`, its runtime or the network-proxy policy live in `src/observability_tests/`,
  one module per crate file. They reach the crate as the rest of this crate does, plus the fixtures its root
  re-exports and its `_for_test` hooks, which `marmot-observability`'s `test-support` feature (enabled here as a
  dev-dependency only) builds.

- Publish the account read state A (`src/client/read_state.rs`, mdk#3273) before anything leaves the account
  worker. Reply through `reply` or `respond_diagnosed` and send host events through `emit` with
  `Emit::Quiescent`; both publish first. An exit that cannot publish names why: `Emit::Unpublished`,
  `answer_off_quiescent` or `send_from_published`; a unit that holds the client publishes A before it starts
  (`publish_before_unit`), and what it answers meanwhile comes from that version.
  `read_state_tests::every_reply_and_event_leaves_the_worker_through_a_named_exit` fails on a new raw send.
  A publish reads only what is marked (mdk#3805). The worker loop closes its unit and publishes at the top of each
  turn, and also flushes pending marks via `publish_pending_read_state()` before native admission and before
  `read_state_deadline`/`select!` so pre-select marks do not spill into plain deliveries or pure wakes (skipping when
  only `dirty.recovery` is set and the kept recovery read still holds). Every pre-select step and select arm that may
  write opens a unit first (`open_read_state_unit`, which marks every answer and keeps the marks through the unit's own
  publishes), with two narrower paths: input admission and recovery runner turns (`RunnerTurnKind`, mdk#3941). Input
  marks narrower: a delivery or admitted native input marks a recheck (`mark_read_state_recheck`), a batch of
  application messages for mirrored groups marks their groups, and any other batch opens the unit
  (`note_effects_for_read_state`). Runner turns mark per kind (`serve_runner_turn`): `Bookkeeping` and `Begin` leave
  the unit closed and mark nothing, relying on the invariant that they write only runner-ledger tables (staging, unit
  attempts, relay caps, settle deletes) that no `ReadState` answer reads — any new writer there must preserve that or
  widen its mark; `Debt` (and `recovery_catching_up.changed()`) sets `dirty.recovery` via `mark_read_state_recovery()`;
  `Admit` marks through `note_effects_for_read_state` + `mark_read_state_recheck` (opening a full unit on structural
  effects or errors). A publish with nothing marked, no moved memory input (`MemoryInputs`), no group-mirror change
  (`GroupMirror`'s change log), both clocks inside the published window (a clock set back counts) and every kept answer
  settled reads nothing. A recovery-only mark (`dirty.recovery`), group-only mark, or recheck keeps the non-recovery
  account answers unless the KeyPackage list no longer holds; when only the recovery read moved, every scoped build
  refreshes `read_recovery()` in place and rebuilds only the group entries whose history notices changed, instead of
  falling back to a full rebuild. A failed account answer rebuilds every answer at each publish and a non-reusable
  entry is checked at each publish, until each settles. Any other new arm or step that may write opens the unit; only a
  pure wake (or a runner-ledger-only `Bookkeeping`/`Begin` turn) may leave it closed. Broadcast a written summary
  through `emit_window` (one publish, then each event reads nothing). Any client no worker loop drives keeps its unit
  open, so its publishes rebuild as before. Writers of the KeyPackage inputs off the worker stay fenced from it
  (below), which is what lets an unmarked publish skip the KeyPackage write count.
  A full build rebuilds every account answer except the owned-KeyPackage list and the recovery answer (R9).
  Those two and each group entry are reused only while the typed validity built with them holds, and reuse checks
  nothing else. A group entry (`EntryValidity`) holds while its change generation, mirror record and maintenance
  pause are unchanged, the clock is inside its commit-delivery window (from the reading that answer was computed at
  to its next deadline), and no answer failed on something other than a fact about the group (`settled_failure`)
  nor did the device-group check that hides it fail. Its recovery status adds three: the system clock inside the
  window the KeyPackage lifetimes it judged leave it in (a retained reinvite's KeyPackage past its `not_after` fails
  the status), no re-join offer left out on a load that can fail with no write (`RejoinOffers::every_offer_read`),
  and, at a publish that reads recovery afresh, its history notices equal to that read's
  (`EntryValidity::notices_hold`). The recovery answer (`RecoveryAnswer`,
  `client/history_recovery/history_notices/reuse.rs`) keeps its read (recovery notices, routing, catch-up survey)
  while the file's recovery-notice write count and the routing version are the ones read before it, the read
  succeeded, and no catch-up survey landed since; it keeps the account status built from that read while every
  group fact the status took settled and each group it asked a fact of is still in the mirror with an unchanged
  change stamp (`ChangeStamp::unchanged_since`), so no status is kept that read a group outside the mirror. An
  invitation-recovery row (a Welcome, an own-commit intent, rejoin progress, a recovery failure) moves its group's
  generation. The KeyPackage list (`KeyPackagesValidity`) holds while the file's
  KeyPackage write count (`key_package_write_count`: stored bundles and issued private KeyPackages only, so a send
  keeps it) and the engine's protocol profile are the ones read before the build, the system clock is inside the
  window from the one reading its lifetimes are judged at to its next lifetime bound (a listed `not_after` or a
  pending bundle's `not_before`), and the read fully succeeded, with no bundle skipped as undecodable and no lifetime
  check that disagrees with that reading. `ReadState::valid_until` is the earliest window end;
  a change of it alone publishes a version, and the worker loop wakes when it passes
  (`AppClient::read_state_deadline`, each bound on its own clock) and publishes at the loop top. A rebuilt entry
  whose answers equal the published ones (`GroupAnswers::same_as`, which destructures every field) keeps the
  published entry and the version. A new input of a reused answer must be in its validity or move one of
  its counts (a new table needs a `storage-sqlite` `cross/group_writes.rs` trigger). While a worker runs, write
  every input of a count-validated reuse (a group entry's generation, the KeyPackage and recovery-notice counts) on
  that worker. A commit is visible to every connection before its guard's release joins its count, so a publish
  that read the count in between would keep the answer that write made stale; the worker's own writes are released
  before it publishes. The writers of the KeyPackage and recovery-notice inputs that run off the worker run only
  while none runs, fenced by the worker transaction (`write_without_worker`) or the session guard (a signed-out
  account's KeyPackage withdrawal, onboarding's first KeyPackage, one-shot sync). Moving one of those writes off
  the worker needs a validity that closes that window first. In this crate's own tests,
  every publish that changed something, and every reused KeyPackage list, is checked against today's live reads
  (`read_state::oracle`), and at every publish, changed or not, so are the account recovery status and each mirror
  group's recovery status. The only pairs let through unequal are one where a terminal storage close landed
  between the publish and the check and one side is that close's `Closed` error, and an account status whose
  catching-up groups or inbox flag differ after a catch-up survey landed since its read (the recovery runner
  writes the survey off the worker); its notices are compared strictly. The oracle runs in this crate's unit tests
  and, through the runner's `CARGO_PKG_NAME`, its integration tests; downstream crates' tests link `test-support`
  too (feature unification) and run without it (`oracle::enabled`). Keep its proof in this crate's suites.
  The account recovery-status read retains the app's terminal-close latch and checks it after building its status:
  a visibility fact fails closed on a storage error, so a close during those facts must make this account-status
  read return `Closed`, never a successful status with groups or notices silently omitted (mdk#3451).
- The account reads that answer from A (`read_from_state` in `runtime/commands.rs`) take the worker lane's
  admission, then answer from one version on the caller's task: no I/O, no queue wait. The lane carries a
  `ReadStateReader`, paired with the worker's `ReadStateSender` at spawn. The reader checks
  `MarmotApp::storage_closed` after taking the version and before reading it (`close_storage` sets the flag before it
  closes any database), and answers `TransportClosed` once the worker's publisher is gone. A published failure is
  served only as an exact copy (`read_state::reissue`), never a lossy one; one with no copy, and any read before the
  first publish, goes to the worker's command, which stays as that fallback and records its wait under the read's
  class. A storage read counts its failure as the worker's
  `respond_diagnosed` would. `prepared_group_image_status` answers from the version's list of prepared uploads, with
  the worker's in-flight set (`UploadsInFlight`, changed only on the worker) applied at the publish; while that list
  failed, or for an upload whose record the worker's read fails on a column the list does not decode (the list's
  statement flags it: `prepared_group_image_records_unread`), the worker's read of the one row answers
  (`read_from_state_where_held`), since another row's failure does not fail it. Moving a read to A moves its row in `read_queue_tests.rs` and in
  `runtime-latency-telemetry.md`'s "Host read classes"; don't move a multi-device read (mdk#2628) without Jeff.
- The group reads (`read_group_from_state`) answer the same way, with one exception, the hydration request. When the
  version shows a named group awaiting hydration (`GroupAnswers::awaits_hydration`, only during startup's hydration
  pipeline: a reconnect publishes its reopened client only once `drain_deferred_hydration` has run), the read sends
  `HydrateGroups` for those groups and answers from the version the worker acknowledges with (`HydrationAck`), so it
  waits as long as the worker read did, and only for an unhydrated group. The request takes the queue position of a
  command accepted at that moment, deferred commands included, so it never runs ahead of an accepted forget: the main
  loop runs both in order, the hydration phase runs both at their positions (so a forget served there
  before its group's batch drops the group first; one still queued when that batch starts runs after it), and a unit
  that holds the client acknowledges it from the version published before the unit when no named group awaits hydration
  there (`acknowledge_from_published`), else defers it in order. A delete still waits for the hydration phase to end:
  its route changes need the account active in the transport, which startup sync makes it. A group that quarantined or
  is gone by then answers `UnknownGroup` from that version.
- The group recovery status (`GroupRecoveryStatus`) is the third exception, beside the hydration request and a
  failure with no exact copy: A answers it only for a group in the version's mirror. Any other id (a locally deleted
  group whose MLS state is kept, or one the engine does not store) goes to the worker's command, which answers it as
  it did before A. One mirror check in the version the read took, on the caller's task, decides; whether the answer
  failed never decides it. A mirror group's failure is served as any read's is: an exact copy (`reissue_error`
  copies the session-raised engine failures and the KeyPackage lifetime failure this status gives), or the worker's
  command when it has none.
- A read that combines groups answers from one version of A, never one joined with live rows. `group_co_members`
  takes its groups' saved-row standings and members from one version (`ReadState::co_members`), so a group not yet
  published is not in its radius yet. It judges a group by its saved `account_groups` row alone (`group_standing`),
  never by the account state's record, which a failed save leaves ahead of the row, so no answer counts a group that
  a crash after a failed save takes back. Every column the standing reads is in the row's group-write trigger
  (`cross/group_writes.rs`), so the save that changes it rebuilds the group's entry at the next publish. The
  direct-conversation lookup's candidates are stored peer-index rows, so before it reads their members from A it waits
  on the caller's task, within a diagnosed read's wait, for a version that holds every candidate whose stored row
  remains or lists it quarantined (`AccountManager::wait_for_published_groups`). Every stored group is in the first
  version published after its row commits: the account state loads every
  `account_groups` row, rows are inserted only by saving that state, forget and delete drop the row with the group,
  and `MarmotRootRuntimeLease` keeps any second writer out. The oracle checks at each publish that every stored row
  is held. A candidate forgotten or deleted since it was read is not waited for, and a wait that runs out fails with
  `AccountWorkerResponseTimedOut`, never a miss.
- A trusts a group's committed roster (mdk#3273 PR 6) only at the revision it recorded (`GroupAnswers::roster_revision`) and only while the version shows the group served (`serves_reads`: neither quarantined nor awaiting hydration) and visible to the host (`ReadState::trusted_rosters`). A SQL read joins the engine's roster tables only on those pairs (`ReadState::trusted_roster_members`, through storage-sqlite's `trusted_roster_members`), never on live revisions, so a roster written since the version was published does not match until the next publish records it. A roster write moves the group's state count (`cgka_committed_rosters` is in `cross/group_writes.rs`), and the oracle checks the recorded revision and `serves_reads` against the live reads.
- A read answered from A waits for no worker unit, so it fences nothing. Tests here and in the host crates fence the
  worker through `src/worker_fences.rs` (startup finished, startup sync took the queued commands, a worker round
  trip), never a read they pick; wn-cli's socket tests mirror the startup fence in `wait_for_daemon_worker_startup`.
  Moving a read to A, or changing how startup answers it, updates those helpers; `each_fence_waits_for_what_it_names`
  fails until it does. The account worker's own unit tests fence a held unit with
  `held_unit_took_queued_commands`, a hydration request that needs none, which a held unit acknowledges in order.

## Code map (modules not covered above)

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
- `src/runtime/`: `worker_startup.rs` (per-account startup admission and retry backoff),
  `account_worker/command.rs` (`AccountWorkerCommand` boxed domain sub-enums, mdk#3811, and `policy()`: what the worker
  asks about each command, one exhaustive table per domain),
  `account_worker/dispatch.rs` (per-domain `#[inline(never)]` worker command dispatchers, mdk#3811),
  `account_worker/recovery_credits.rs` (process-wide recovery credit pool), `account_worker/read_queue.rs` (host-read
  and mutation queue-wait telemetry: `ReadReply`, the read classes, the worker-unit gauge with its unit durations and
  over-budget counts, and the lane's A reader, mdk#3273; observes only, never reorders; and `WorkerInbox`, the
  host's channel beside the worker's own, mdk#3466;
  `account_worker/tests/writer_hold_tests.rs` pins the writer holds that step 3 of the runtime-concurrency pass
  removes; its module doc lists the holds pinned elsewhere or not at all), `account_worker/welcome_runs.rs` (the
  worker's running Welcome waves and the `Drain`s and pending-deliveries reads that wait for them, mdk#3466; `account_worker/tests/welcome_wave_tests.rs`
  owns what the worker decides of a wave), `account_worker/sign_in_reads.rs` (the worker's sign-in slot read and the
  host check that keeps its place behind it, mdk#3466; `account_worker/tests/sign_in_read_tests.rs` owns what the
  worker decides of a read), `account_worker/welcome_route_lookups.rs` (the worker's inbox lookups of route-less
  invitees, mdk#2261; `account_worker/tests/welcome_route_lookup_tests.rs`), `account_worker/push_triggers.rs`
  (bounded off-lane `kind 446` push-trigger retries and opportunistic server `kind 10050` lookups, mdk#4668),
  `conversation_window.rs`, `chat_list_window.rs`,
  `presentation.rs`, `presented_chat_list.rs`, `account_attention.rs` (presentation windows and account-switcher
  attention), `chat_list_selection.rs` (select-all IDs and revalidation), `user_blocks.rs`, `moderation.rs` (reports, admin labels and operator moderation reports),
  `local_submissions.rs`,
  `agent_publisher.rs` (host-driven agent publishing), `attachment_controls.rs`, `attachment_permission.rs`
  (runtime-only network approval; never restore it from disk).
- `src/client/`: `read_state.rs` (A, the account's published read state: its publisher and the test oracle,
  mdk#3273), `recovery.rs` (native replay ingress and the recovery seams), `history_recovery.rs` (history
  recovery's ledger side as one component, mdk#2782: `HistoryRecovery` is one `AppClient` field whose state is
  private to the subtree, so code outside it records a fact or drains an output through one of its methods, and a
  test outside it reaches the state through `test_state`; `history_recovery/recovery_coverage.rs` (the
  coverage-ledger recorder, mdk#2660), `history_recovery/recovery_runner.rs` (the per-account recovery
  runner, mdk#2660; `history_recovery/recovery_runner/host.rs` seats it on the worker or
  a direct client; `history_recovery/recovery_runner/post_join.rs` gives each joined copy a bounded collection on the same runner,
  using fresh ordinary boundary facts for grace and admitted ledger coverage for fetched completion),
  `history_recovery/epoch_stall.rs` (epoch-gap backfill detection), `history_recovery/epoch_backfill.rs` (the client's
  epoch-gap evidence: feeding the detector, arming and escalating backfill, retiring a terminal group's recovery)
  and `history_recovery/history_notices.rs`),
  `invite_plans.rs` (durable size-driven batched invite planning, sequential single-batch progression, pre-batch rechecks, and worker/restart recovery, mdk#3516 PR 4; public view DTOs in root `invite_plans.rs`), `invite_recovery.rs` (durable invitation recovery), `ratchet_tree_receive.rs` (out-of-band external ratchet-tree receive orchestration: non-consuming pre-fetch inspection, R10 budgets with in-flight reservations and per-locator byte caps, off-worker bounded Blossom fetch/cache/decrypt/join, direct rejoin tree pass-through, atomic held-to-sibling-stash transfer, bounded Decision 7 notices, off-worker rejoin confirmation with startup-hydration deferral, and `0xF2E1` capability advertisement in `app_feature_registry()`, mdk#3516 PR 3; scheduled on worker via `account_worker/schedule.rs` `Job::RatchetTreeFetch`), `welcome_waves.rs` (Welcome waves: prepare on the writer, run
  beside it, settle back on it, mdk#3466), `welcome_route_lookups.rs` (a route-less invitee's inbox lookup, begun and
  finished on the writer and run beside it, mdk#2261), `delivery_spill.rs` (worker side of the durable delivery spill),
  `audit_v5_app_update.rs` (bounded app-boundary audit rows), `sync/native_ingress.rs` (ordered native replay
  admission).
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

Background condition ownership extends `the_runtime_writes_a_due_backup`: durable pre-prepare ledger state proves
closed/default admission, held real PUT proves current-pass settlement after false, and same-runtime worker replacement retains
facts. A new runtime remains closed. The same held-PUT owner covers joining completion, detached caller cancellation,
serialized settlement after false, and worker-stop completion closure. The bounded host token codec owner lives in `client/backup_restore.rs`; wrappers own stale-token, watch-close,
DTO cache and C deep-free tests rather than duplicating history/crypto owners.
`a_due_backup_request_waits_through_startup` holds the real worker's startup FIFO and advances Tokio time past the local
admission bound only while startup is held; real held HTTP and settlement prove the caller remains attached afterward.

Manual restore owners are in `src/tests/device_group/backup_restore.rs` (the backup-writer test module's child):
current own-leaf admission before GET and serialized apply, cold indexed-chat hydration without loading unrelated chats,
incomplete pointer/catalog preservation, catalog reopen/later real join, partial prefix/manual retry,
and public worker media-capacity resumption/cancel/shutdown with real held HTTP responses. The ordinal/filter and redacted parser owners live in
`client/backup_restore.rs`; SQLite owns atomic import/key/provenance rollback and batched timeline/conversation source
hydration. Reuse existing archive-crypto, deletion/retention, unread, attachment and shared media-credit owners rather
than replaying those matrices here.

## Verification

```sh
cargo test -p marmot-app -p marmot-app-tests
# Partial-summary cases on the production default, including live ingress:
cargo nextest run -p marmot-app-tests --test app -E 'test(/^partial_sync_summary::/)' --features test-policy-overrides
# Accelerated recovery/retry scenarios (also enabled by workspace CI):
cargo test -p marmot-app -p marmot-app-tests --features test-policy-overrides
# Opt-in OTLP exporter wire encoding and push:
cargo test -p marmot-app -p marmot-app-tests --features otlp-export
```

Tests that require shortened production policy intervals must use
`#[cfg(feature = "test-policy-overrides")]`; normal test builds deliberately
ignore those configuration overrides.

Async tests in `src/` and `tests/` default to `#[tokio::test(flavor = "multi_thread", worker_threads = 2)]`, the flavor
every production binding uses; a test that needs more workers sets its own `worker_threads`. Composed whole-app
`#[test]`s run through `run_composed_app_runtime_test`, which builds the same two-worker runtime with every thread on an
8 MiB stack; a test that builds its own runtime uses `Builder::new_multi_thread()` with `worker_threads(2)` and gives
every thread its stack (`thread_stack_size`). Only a test that needs one thread stays off it:
`#[tokio::test(start_paused = true)]` for a clock paused from the start (Tokio allows that only on the current-thread
runtime), otherwise `flavor = "current_thread"`, `run_composed_app_runtime_test_on_one_thread`, or
`Builder::new_current_thread()` with a `//` comment on the line above saying why.
A debug build gives every future an async body awaits inline its own slot in that body's poll frame, so a test or
shared fixture with many large awaits can hold megabytes of the 4 MiB test thread stack. Await those through
`crate::client::boxed`, and have a shared async fixture return a boxed future, as `src/tests/device_pairing.rs` does;
never raise `RUST_MIN_STACK` instead. `clippy.toml` enforces `enum-variant-size-threshold = 128` via crate-level
`#![deny(clippy::large_enum_variant)]`, and `src/tests/stack_headroom.rs` guards key struct and debug future sizes.
When a multi-thread test waits for an effect, wait for the state it expects rather than the next event: other
tasks run between your steps, and window subscriptions keep only the latest snapshot. `Notify::notify_waiters` reaches
only waiters already registered, so a fixture signal either uses `notify_one`'s permit or the waiter `enable()`s its
`notified()` before announcing it waits.
