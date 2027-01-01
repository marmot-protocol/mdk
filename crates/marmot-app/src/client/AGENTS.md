# AGENTS.md - crates/marmot-app/src/client

`AppClient` seams, sync/ingress/cursor rules, Welcome waves, small state, invitation decisions, and published read
state `A`. For crate-wide invariants, global safety rules, Tier 1 approval gates, and full verification reconciliation
see [`../../AGENTS.md`](../../AGENTS.md). Module paths below are relative to `crates/marmot-app/`.

Nested and sibling module rules:
- Device group, roster, renames (`device_renames.rs`), security status (`device_security.rs`), sign-ins, sibling Welcomes & healing (`worker_due.rs`): [`device_group/AGENTS.md`](device_group/AGENTS.md)
- Device pairing, moves (`device_group_moves.rs`), unlinked publish stop, and sign-out through siblings (`sign_out.rs`, `../unlinked_publish_gate.rs`): [`device_pairing/AGENTS.md`](device_pairing/AGENTS.md)
- History recovery & coverage ledger: [`history_recovery/AGENTS.md`](history_recovery/AGENTS.md)
- Backups & manual restore (`backups.rs`, `backup_writer.rs`, `backup_restore.rs`): [`../backup_archive/AGENTS.md`](../backup_archive/AGENTS.md)
- Sealed history delivery & imports (`chat_history.rs`, `history_delivery.rs`, `history_imports.rs`): [`../history_bundle/AGENTS.md`](../history_bundle/AGENTS.md)
- Forensic audit capture (`audit_v5_probe.rs`, `audit_recovery.rs`): [`../audit_log/AGENTS.md`](../audit_log/AGENTS.md)
- Upload maintenance holds (`upload_holds.rs`): [`../media/AGENTS.md`](../media/AGENTS.md)
- Inbox relay checks (`relay_checks.rs`): [`../../AGENTS.md#code-map-crate-root-and-shared-dependencies`](../../AGENTS.md#code-map-crate-root-and-shared-dependencies)

## Client seams and steady-state sync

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

## Welcomes, small state, and invitation decisions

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
  - L3: runtime shutdown first gives running Welcome waves, detached fanout tails, and queued detached
    `PairingCancel` / new-device `PairingConfirm` publishes one bound, `WELCOME_WAVE_SHUTDOWN_WAIT` after shutdown
    began (`RuntimeLifecycle::welcome_wave_deadline`), shared by the runtime and every worker. The worker settles
    each wave and drains ready, unexpired `PairingCancel` and new-device `PairingConfirm` entries whose tasks end by
    then (`settle_shutdown_until`); ordinary sign-out and reconnect client replacement also give queued
    `PairingCancel` and new-device `PairingConfirm` entries the same bounded drain
    (`PairingOutboxRuns::drain_cancels_until`), while unlink and sign-out-and-wipe cancel immediately without waiting.
    Each Welcome wave, detached fanout tail, and detached client holding any unexpired `PairingCancel` or new-device
    `PairingConfirm` counts in `MarmotApp::welcome_waves_in_flight` until its relay work ends: a create's or
    invite's wave from before the host hears of it, by event or reply (`AppClient::count_welcome_wave`), any other
    wave from its start, and pairing cancellations / new-device confirmations from the moment the first
    `PairingCancel` or new-device `PairingConfirm` is pushed into `DevicePairing::outbox` until the last one settles,
    expires, is discarded during shutdown (such as an entry still in retry backoff or one whose inbox relays cannot be
    read after `shutdown_and_close` closed directory storage), or is cleared.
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
  Welcome's stored retry record. [L1 and L2 as for the sign-in read](device_group/AGENTS.md#sign-ins-removal-pq-pinning-and-compromise-warnings), except that
  cancellation stops waiting at once (shutdown gives the account's work only `WELCOME_WAVE_SHUTDOWN_WAIT`); the
  next client's session owes its own lookups.

## Sync, ingress, cursors, and routing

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

## Published read state (A) and worker fences

- Publish the account read state A (`src/client/read_state.rs`, mdk#3273) before anything leaves the account
  worker. Reply through `reply` or `respond_diagnosed` and send host events through `emit` with
  `Emit::Quiescent`; both publish first. An exit that cannot publish names why: `Emit::Unpublished`,
  `answer_off_quiescent` or `send_from_published`; a unit that holds the client publishes A before it starts
  (`publish_before_unit`), and what it answers meanwhile comes from that version.
  `read_state_tests::every_reply_and_event_leaves_the_worker_through_a_named_exit` fails on a new raw send.
  A publish reads only what is marked (mdk#3805). The worker loop closes its unit and publishes at the top of each
  turn, and also flushes pending marks via `publish_pending_read_state()` before native admission and before
  `read_state_deadline`/`select!` so pre-select marks do not spill into plain deliveries or pure wakes (skipping when
  only `dirty.recovery` is set and the kept recovery read still holds). Once runtime shutdown begins
  (`lifecycle.is_stopping()`), those direct worker-loop publishes are skipped so a full rebuild cannot block shutdown
  behind a held WAL read-only companion (mdk#5380); explicit `reply` and `Emit::Quiescent` exits still publish before
  answering or emitting. Every pre-select step and select arm that may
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
  (`AppClient::read_state_deadline`, each bound on its own clock, capped at `LONGEST_WALL_SLEEP`) or on an exponential
  retry (`15 s` doubling to `LONGEST_WALL_SLEEP`) while `unsettled` or `unsettled_account` is set, and publishes at
  the loop top. A rebuilt entry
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

## Client module map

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

## Verification notes

- Edits to `checkpointed_transport_timestamp` in `src/client/sync.rs` are checked by `marmot-app-cursor-seal`
  (`just agent-rules-gate`).
- Sync, routing, delivery, or Welcome changes that affect multi-client convergence also require `just simulator-smoke`
  (and formal-model verification when touching lifecycle/rehydration/fairness claims; see
  [`.agents/land-change.md`](../../../../.agents/land-change.md)).
