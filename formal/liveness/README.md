# Convergence lifecycle model

TLA+ model of the Marmot convergence lifecycle, checked with TLC. It owns the temporal claims — under which fairness
assumptions convergence and administrative changes eventually make progress — that the symbolic Tamarin model in
[`../tamarin`](../tamarin/) deliberately does not cover. Tamarin remains the safety, authentication, authorization, and
bounded selector-policy model; it is not stretched into a scheduler or crash/restart model.

## What is modeled

`ConvergenceLifecycle.tla` (correspondence pinned at MDK `ef619c9b5b2e31cc69f7effdcffc877fa16f5a4d`) models unequal histories, eventual input closure, freeze/settle, a durable frozen revision plus a crash-lost volatile staged revision that is rehydrated on restart, backwards wall-clock fail-closed rebasing (`RestartWithBackwardClock`), replay slice yielding (`YieldSlice`, bounded by `MaxSliceYields = 1`), bounded pass-failure parking and explicit retry/new-input reopen (`PassAttemptFail`, `ExplicitRetryParkedPass`, `ReopenParkedOnNewInput`, with `MaxPassFailures = 2` scaling production `CONVERGENCE_PASS_PARK_AFTER_FAILURES = 12`), temporary resource failure, a pending privileged administrative change with bounded supersession re-issue (`SettlePassSupersedesAdmin`, `MaxOwnCommitReissues = 2` matching `MAX_OWN_COMMIT_REISSUE_ATTEMPTS = 2` literally, plus a dedicated `MaxOwnCommitReissues = 0` configuration for losing `ReInit` commits), unbounded member self-updates while input remains open and before the collecting cutoff (`SelfUpdate`, cycling finite `revision \in {1, 2}` with no `selfUpdates < 3` step cap), pending `SelfRemove` wake preservation across settlement (`RequestSelfRemove`, `DriveSelfRemoveWake`), `Group.removed` realization and supersession (`RealizeDirectRemoval`, `SupersedeRemoval`), terminal `ReInit` Phase 1 -> Phase 2 successor handoff and next-checkpoint continuity stitching (`SettleReInitPass`, `CompleteReInitPhase2`, `StitchReInitContinuity`), and a joiner stranded on a losing branch. The only modeled repair for that joiner is a fresh-state rejoin; consumed signature state is not reused.

TLC is authoritative for temporal claims because fairness assumptions are explicit and infinite stuttering executions are part of the state space.

| File | Purpose |
| --- | --- |
| `ConvergenceLifecycle.tla` | The specification. |
| `ConvergenceLifecycle.fair.cfg` | Fair configuration (`FairRun = TRUE`, `MaxPassFailures = 2`, `MaxSliceYields = 1`, `MaxOwnCommitReissues = 2`); must satisfy every invariant and temporal property. |
| `ConvergenceLifecycle.reinit-losing.cfg` | Fair `ReInit` losing-commit configuration (`FairRun = TRUE`, `MaxPassFailures = 2`, `MaxSliceYields = 1`, `MaxOwnCommitReissues = 0`); must satisfy every invariant and temporal property with immediate abandonment on first supersession. |
| `ConvergenceLifecycle.unfair.cfg` | Fairness omitted (`FairRun = FALSE`); must produce an administrative-progress counterexample (`AdminEventuallyResolves`). |
| `verify_convergence_lifecycle.py` | Runs both fair checks (`positive`, `positive-reinit-losing`), unfair counterexample, 12 defect mutants (10 safety + 2 temporal liveness), and 11 reachability witnesses on `ConvergenceLifecycle.tla` (wired into `just tla-liveness`). |
| `counterexamples/admin-starvation.scenario.json` | Committed Scenario IR witness projected from the core `lifecycle_model.rs` base subset (see [`## Rust mirror`](#rust-mirror) below); `ConvergenceLifecycle.unfair.cfg` checks `AdminEventuallyResolves` on the extended TLC model. |

The fair configurations check ten invariants (`TypeOK`, `FrozenRevisionPartitioned`, `SettledHistoriesEqual`, `ParkedPassRequiresBudget`, `BackwardClockFailsClosed`, `OwnCommitReissueBounded`, `SelfRemoveWakePreserved`, `NoFrozenPassWhileRemoved`, `NoFrozenPassWhileReinitialized`, `ReInitContinuityRequiresTerminalPredecessor`) and six temporal properties (`InputClosureLeadsToSettlement`, `AdminEventuallyResolves`, `StrandedJoinerCanRepair`, `FrozenCrashRecovers`, `PendingLeaveEventuallyDrives`, `ReInitSuccessorEventuallyStitches`), assuming:

- convergence-relevant input eventually closes;
- input closure, delivery, restart, resource recovery, freeze, settle, joiner repair, and armed `SelfRemove` wake are strongly fair
  (if repeatedly enabled, they are eventually scheduled despite recurrent crash/resource/supersession interference), and app continuity stitching (`StitchReInitContinuity`) is weakly fair once Phase 2 has committed the successor;
- retained inputs remain available through crash and temporary exhaustion.

Note that `InputClosureLeadsToSettlement`, `AdminEventuallyResolves`, and `PendingLeaveEventuallyDrives` explicitly terminate at `passParked`, `removed`, or (for `PendingLeaveEventuallyDrives`) `Reinitialized` (unless `SupersedeRemoval` clears `removed`): a permanently failing batch parked at `MaxPassFailures`, a removed group copy, or a terminal `Reinitialized` predecessor (`settle_reinit_after_convergence` clears pending leave requests) is intentionally quiescent until an explicit retry, new selection input, or removal supersession arrives. Among the ten invariants, `FrozenRevisionPartitioned`, `SettledHistoriesEqual`, `OwnCommitReissueBounded`, `SelfRemoveWakePreserved`, `NoFrozenPassWhileRemoved`, `NoFrozenPassWhileReinitialized`, and `ReInitContinuityRequiresTerminalPredecessor` are cross-action state invariants, whereas `ParkedPassRequiresBudget` and `BackwardClockFailsClosed` are single-action guard-regression invariants (`passParked` is set only by `PassAttemptFail` and `clockDiscontinuity` is set only by `RestartWithBackwardClock`, so their mutants verify that those transitions keep their threshold and fail-closed guards rather than proving multi-step preservation). `verify_convergence_lifecycle.py` checks 11 reachability witnesses (`fair-settlement`, `parked-pass`, `removal`, `admin-abandoned`, `reinit-losing-abandoned`, `backward-clock`, `slice-yield`, `superseded-removal`, `self-remove-wake`, `reinit-phase2-stitched`, `reinit-crash-before-stitch`) proving that non-parked fair settlement as well as every modeled failure, recovery, removal, immediate `ReInit` abandonment, and Phase 1 -> Phase 2 -> continuity-stitch branch (including crash before stitch) is genuinely reachable, plus 12 named defect mutants: 10 safety mutants (`skip-rehydrate-on-restart`, `settle-without-synced-history`, `park-before-budget`, `omit-backward-clock-cutoff`, `allow-extra-reissue`, `drop-self-remove-wake-on-settle`, `allow-direct-removal-while-frozen`, `allow-reinit-reissue`, `keep-frozen-pass-on-reinit`, `phase2-before-reinit-terminal`), covering every non-trivial domain invariant, and 2 temporal liveness mutants (`drop-self-remove-fairness` violating `PendingLeaveEventuallyDrives`, and `drop-reinit-stitch-fairness` violating `ReInitSuccessorEventuallyStitches`).

The unfair configuration omits fairness. Unbounded valid self-updates while `inputOpen = TRUE` violate eventual input closure; an enabled administrative action that is never chosen violates fair scheduling. Marmot v1 makes no progress guarantee in either execution.

### Convergence lifecycle correspondence and bounds

| Model action / state | Production owner | Corresponding Rust tests |
| --- | --- | --- |
| `SelfUpdate`, `CloseInput`, `FreezePass`, `SettlePass` | `Engine::load_or_open_convergence_pass`, `admit_into_convergence_pass`, `converge_stored_openmls_messages_with_deadline` (`crates/cgka-engine/src/distributed_convergence.rs`) | `crates/cgka-engine/tests/engine/distributed_convergence.rs` |
| `PassAttemptFail`, `passParked`, `ExplicitRetryParkedPass`, `ReopenParkedOnNewInput` | `CONVERGENCE_PASS_PARK_AFTER_FAILURES` (12), `record_convergence_pass_failure`, `retry_failed_convergence_pass`, `reopen_failed_convergence_pass_on_new_input` (`distributed_convergence.rs`) | `a_failing_convergence_pass_backs_off_then_parks_after_its_budget`, `new_commit_input_reopens_a_parked_pass_and_an_application_does_not`, `an_explicit_retry_grants_one_attempt_and_a_failure_parks_again`, `a_failed_pass_keeps_its_backoff_and_park_across_a_restart` (`record_write_atomicity/convergence_pass_retry.rs`) |
| `RestartWithBackwardClock`, `BackwardClockFailsClosed` | `normalize_convergence_pass_for_runtime` (`distributed_convergence.rs:200-253`, `ConvergenceCutoffCause::ClockDiscontinuity`) | `collecting_pass_restart_preserves_remaining_window_and_backward_clock_fails_closed` (`distributed_convergence.rs`) |
| `YieldSlice`, `sliceYields` | `resolve_frozen_convergence_pass` + `canonicalize_stored_slice` (`FrozenPassResolution::Yielded`, `distributed_convergence.rs`) | `background_advance_yields_on_elapsed_budget_without_abandoning_rows` (`deferred_peel_lifecycle.rs`) |
| `SettlePassSupersedesAdmin`, `reissueAttempts`, `adminAbandoned` | `MAX_OWN_COMMIT_REISSUE_ATTEMPTS` (2), `Engine::reissue_superseded_own_commit`, `SupersededIntentOutcome::Abandoned` (`crates/cgka-engine/src/own_commit_intent.rs`) | `superseded_profile_edit_is_reissued_when_the_winner_left_the_field_alone`, `superseded_invite_reissues_with_every_device_of_the_invited_account` (`distributed_convergence.rs`) |
| `RequestSelfRemove`, `selfRemoveWakeArmed`, `DriveSelfRemoveWake` | `load_leave_request_state`, `leaving_groups`, `schedule_pending_convergence_group` (`distributed_convergence.rs:2627-2645`) | `a_restored_leave_request_that_owes_a_self_remove_wakes_its_group`, `selfremove_leave_request_reproposes_when_later_epoch_keeps_member` (`invite_leave.rs`) |
| `RealizeDirectRemoval`, `SupersedeRemoval`, `removed`, `NoFrozenPassWhileRemoved` | `Group.removed`, `prepare_convergence_cutoff_delay_ms`, `emit_convergence_events` (`distributed_convergence.rs:1-23, 334-339`) | `a_host_advance_never_converges_a_removed_copy_again`, `superseded_self_removal_clears_removed_marker_and_restores_send` (`distributed_convergence.rs`) |
| `MaxOwnCommitReissues = 0` (`ConvergenceLifecycle.reinit-losing.cfg`) | `Engine::settle_reinit_after_convergence` clearing losing `ReInit` staging without reissue (`crates/cgka-engine/src/reinit.rs:2893-2974`), `reinit_auto_upgrade.rs` | `co_admins_committing_at_once_settle_on_one_successor` (`crates/marmot-session/tests/session/runtime/reinit_auto_upgrade.rs`), `reinit_concurrent_co_admin_race_and_remove_unblock` (`crates/cgka-engine/tests/engine/multi_suite.rs`) |
| `SettleReInitPass`, `CompleteReInitPhase2`, `StitchReInitContinuity`, `NoFrozenPassWhileReinitialized`, `ReInitContinuityRequiresTerminalPredecessor`, `ReInitSuccessorEventuallyStitches` | `Engine::settle_reinit_after_convergence` (`crates/cgka-engine/src/reinit.rs:2893-3110`), `Group::is_terminal` (`crates/traits/src/group.rs:229-231`), `prepare_convergence_cutoff_delay_ms` (`distributed_convergence.rs:334-339`), `AppClient::stitch_reinit_continuity_and_sync` (`crates/marmot-app/src/client/projection.rs:1085`) | `reinit_3_member_inline_and_external_ratchet_tree_0x0001_to_0x0020`, `reinit_terminal_wipe_retains_lineage_guard_and_rejects_old_branch_welcome` (`crates/cgka-engine/tests/engine/multi_suite.rs`), `reinit_lifecycle_projection_capabilities_and_offline_snapshot_across_reopen`, `locally_created_reinit_successor_crash_between_membership_restore_and_checkpoint_stays_pending` (`crates/marmot-app/src/tests/reinit_lifecycle.rs`), `reinit_premature_protocol_edge_keeps_live_predecessor_healthy`, `reinit_pq_e2e_commit_welcome_sibling_auto_accept_and_push_rotation` (`crates/marmot-app/src/tests/reinit_continuity.rs`) |

Bounds and exclusions: `MaxPassFailures = 2` scales production `12` (`CONVERGENCE_PASS_PARK_AFTER_FAILURES`) and `MaxSliceYields = 1` bounds slice yields per frozen pass to keep TLC's temporal tableau compact; `MaxOwnCommitReissues = 2` matches production `MAX_OWN_COMMIT_REISSUE_ATTEMPTS = 2` literally. At most one crash, one resource failure, one removal (`removalOccurred`, shared across `RealizeDirectRemoval` and `DriveSelfRemoveWake`), one removal supersession (`supersededRemovalOccurred`), and one explicit parked-pass retry occur per trace. `RealizeDirectRemoval` is scoped to `phase = "collecting"`; post-settlement removal in `phase = "settled"` is modeled only through `DriveSelfRemoveWake` (an external peer removal after settlement without a pending leave request, numeric exponential backoff curves, multi-epoch graph replay, and storage byte limits remain outside this model).

In production scheduling (`group_recovery_due`, `has_retryable_rejoin_offers`, `recovery_owed_given`), `SF_vars(RepairJoiner)`
applies to enabled repair transitions only. Bounded automatic rejoin episodes that exhaust their retry budget park
(`Phase::Parked`), exhausted Gen-3 epoch gaps park (`account_recovery_epoch_gaps.exhausted = 1` / `parked_at_ms`,
projected as `NeedsDeepRepair`), and manual rejoin offers on healthy live groups wait for explicit user confirmation
(`confirm_group_rejoin` / `decline_group_rejoin`); `prepare_group_recovery`, `rejoin_retry`, and `epoch_gap::advance`
already skip those states, so the scheduler stays quiescent while they hold. A recipient `Phase::Challenge` blocked by
an active device-group hold (`EPOCH_GAP_SELF_UPDATE_HOLD_MS = 24h`) defers both attempt reservation and expiry
replacement until that finite hold lifts (sleeping cleanly until `hold_until` without spin-waking or burning attempts);
once the hold releases or reaches its 24-hour cap, the next turn immediately resumes the Challenge or renews an expired
one into a fresh `Phase::Request`, preserving finite-delay repair fairness.
A recipient `Phase::Challenge` whose grant KeyPackage cannot yet reach its suite's slot skips its grant for that turn
without failing it: in a classical group until the primary KeyPackage is announced in the device group, in a
secondary-suite (PQ) group until `secondary_publish_permitted` holds (the primary KeyPackage and this device's
device-group leaf both advertise the suite, and, before this device's first KeyPackage in the suite, the leaf has
advertised it for `SECONDARY_ADVERTISEMENT_DWELL_SECS` (15 minutes) so siblings learn the suite first;
`secondary_advertisement_dwell_ends`, `runtime/slot_announcement.rs`). Maintenance makes the advertisements true and
schedules its next wake at the dwell's end (`maintenance_due.rs`), after which the next turn grants. The dwell is a
finite hold like the device-group hold above, which the model abstracts as a not-yet-enabled grant. It is kept in
memory, so a restart starts it again: the progress claim for this case adds the assumption that the app eventually
stays up for 15 minutes. Once the device's first KeyPackage in the suite is published the dwell no longer applies. A Challenge
that outlasts them consumes its bounded attempts and expires into a fresh `Phase::Request` or parks at
`MAX_RECIPIENT_ATTEMPTS` (32), the same enabled-transition and parking abstraction as above.
Every enabled repair step still wakes maintenance immediately—a newly `Unrecoverable` group without a recovery row,
fresh evidence (`candidate_set_hash`, `native_epoch`) or a `local_state_token` change on a recipient row, stale-row
cleanup, a retryable rejoin offer on a removed or unrecoverable non-disbanded group, or an explicit `retry_group_rejoin`
/ `confirm_group_rejoin`—with the worker's `maintenance_due_dirty` re-read after every state-changing turn.
Without a periodic 15-second maintenance tick, wall-clock deadlines crossed while the process or OS is suspended run
immediately on host wakes (`catch_up_accounts`, `resume_maintenance`, reconnects) and otherwise recheck within the
existing `LONGEST_WALL_SLEEP` (15-minute) cap in `account_worker/schedule.rs` (and `ReadStatePublisher::deadline`,
which also backs off unsettled read-state retries from 15 s to `LONGEST_WALL_SLEEP`), preserving bounded eventual
progress under the model's finite-delay fairness abstraction.

Wake-collection runtimes opened with `CursorPersistence::Frozen` (iOS Notification Service Extension / notification
actions) are intentionally ephemeral read/decrypt side-processes: they run with `MaintenancePasses::Frozen` (no
`FreezePass`, `SettlePass`, cursor advancement, startup retained-send wakes, or Welcome retries), keep user chats
lazily hydrated until an inbound push, send, or query targets a group (`ensure_group_hydrated` rehydrates that group
before any engine use, while `prepare_frozen_device_group` reconciles and names the hidden device group), and scope
their `RecoveryRunner` (`fetches_unasked = false`) strictly to groups that currently hold a buffered live frame behind
a fence while skipping background epoch-gap visits unless running an explicit repair. The restart rehydration and
fair-progress guarantees in `ConvergenceLifecycle.tla`, `DeviceLinking.tla`, `OutboundFanout.tla`, and
`InboundRecovery.tla` (`BeginGapVisit`/`FinishGapVisit`, `GapEventuallyResolvesOrParks`, and unasked recovery debt)
belong to the `CursorPersistence::Advance` main app runtime, which still drains deferred hydration and runs full
reconciliation, epoch-gap visits, retained-send wakes, and Welcome retries on open and reconnect.

All restart-rehydration and recovery-availability claims in `ConvergenceLifecycle.tla`, `DeviceLinking.tla`,
`OutboundFanout.tla`, and `InboundRecovery.tla` further assume that the reopened `Engine` continues to include each
stored group's MLS ciphersuite (including the trusted device group's ciphersuite, whether Ed25519 or PQ) in
`supported_ciphersuites`. Opening storage with a stored group's ciphersuite unconfigured intentionally quarantines that
group at hydration (`GroupHydrationQuarantineReason::UnsupportedCiphersuite` in
`crates/cgka-engine/src/engine.rs::hydrate_one_stored_group`, after indexing its `transport_group_id` route per
`mdk#364`) until reopened with that suite enabled; when the trusted device group itself is quarantined or otherwise
not live, device-tag reads in other chats fail closed as `Unclaimed` until the device group is live again.

App-layer durable batched invite plans ([`crates/marmot-app/src/client/invite_plans.rs`](../../crates/marmot-app/src/client/invite_plans.rs))
sit strictly above the engine/session layer modeled in `ConvergenceLifecycle.tla`: each batch submits at most one
ordinary `SendIntent::Invite` Commit only after the prior batch confirms canonical and passes
`ensure_group_change_admitted`, reusing existing session/engine fanout, bounded supersession reissue, and restart
rehydration without introducing new engine states or epoch transitions. Scheduled maintenance passes advance at most one active
plan per group with bounded batch work (`MAX_BATCHES_PER_MAINTENANCE_PASS` /
`MAX_BATCH_ATTEMPTS_PER_MAINTENANCE_PASS`) under `MaintenancePasses::Run`, preserving
`ConvergenceLifecycle.tla` and `InboundRecovery.tla` fairness.

The automatic `ReInit` upgrade ([`crates/marmot-session/src/runtime/reinit_auto_upgrade.rs`](../../crates/marmot-session/src/runtime/reinit_auto_upgrade.rs))
also sits above the modeled layer and adds no engine state or epoch transition. Its `kind 462` request and members'
`kind 463` offers are application messages, outside the model. Its Commit is the engine's existing
`prepare_reinit_commit_with_account_proof_transition`, with the account-proof transition a read-only plan picks first
(`reinit_upgrade_account_proof_transition`, mdk#4235): staging corresponds to `adminPending = TRUE` and a winning
settlement to `SettlePass`. A losing `ReInit` is never re-issued (`settle_reinit_after_convergence` clears its staging): it is
`SettlePassSupersedesAdmin` in the model instantiated with `MaxOwnCommitReissues = 0`, where the first supersession
abandons. `ConvergenceLifecycle.reinit-losing.cfg` (checked by `verify_convergence_lifecycle.py` as
`positive-reinit-losing`, alongside `witness-reinit-losing-abandoned` and `mutant-allow-reinit-reissue`) mechanically
verifies this `MaxOwnCommitReissues = 0` instance across all invariants (`OwnCommitReissueBounded` with
`reissueAttempts = 0`) and temporal properties (`AdminEventuallyResolves`).
The scheduler's later attempt, after a fresh random delay and a fresh readiness read, is a new administrative change,
as if a user had asked again. Before staging, the Commit step measures its Phase 2 on an in-memory copy of the group
(`measure_reinit_phase2_before_commit`, mdk#4199); when Phase 2 could not reach every member nothing is staged,
`adminPending` stays `FALSE`, and the step waits for that later attempt. At most one automatic upgrade step is sent per maintenance pass
(`MAX_REINIT_AUTO_UPGRADE_SENDS_PER_PASS`), behind the same `device_group_takes_commit` gate as other maintenance
commits. Its due time is durable in `GroupMaintenanceState`, and nothing frozen depends on it. Phase 2 creates
`G_new` from a settled, terminal `G_old` (`SettleReInitPass` -> `CompleteReInitPhase2` -> `StitchReInitContinuity`),
and `NoFrozenPassWhileReinitialized` verifies that a `Reinitialized` predecessor runs no further convergence pass.

`Engine::enable_account_identity_proof_v3` ([`crates/cgka-engine/src/engine.rs`](../../crates/cgka-engine/src/engine.rs)) and its convergence/queue preflight [`Engine::preflight_settled_outbound_for_activation`](../../crates/cgka-engine/src/message_processor/mod.rs) also preserve `ConvergenceLifecycle.tla` without modifying the TLA+ model or `formal/tamarin/`:

- **Pre-`adminPending` fail-closed boundary:** when `EpochState` is not `Stable`, inbound convergence inputs remain unsettled, or an earlier outbound send is queued (`outbound_queue_reason`), activation fails closed with `EngineError::InvalidTransition` without retaining an activation intent or staging an activation commit (though preflight convergence checks may advance settleable convergence inputs or stage due maintenance before detecting an earlier queued intent; matching the non-queueing boundary of `LinkDevice`, `ReplaceAccountEntry`, and other non-queueing external-ratchet-tree sends). Unsettled `ExternalReference` `SendIntent::Invite` and empty-forwarded `SendIntent::AddOwnAccountDevices` sends do queue in `queued_outbound_intents` and are upgraded to `ExternalReference` at drain time by `marmot-session` (`runtime/ratchet_tree_delivery.rs`); when Blossom upload fails without explicit relay room for inline fallback, outbound draining for that group pauses behind a finite per-process exponential backoff (up to `QUEUED_RATCHET_TREE_UPLOAD_MAX_ATTEMPTS = 5`, ~75 s + jitter) while inbound convergence (`advance_convergence_inputs`) remains live, after which the intent durably retires with `ratchet_tree_blob_upload_failed` so `ConvergenceLifecycle.tla`'s `InputClosureLeadsToSettlement` and bounded-resolution assumptions continue to hold. No `adminPending = TRUE` transition occurs until settled; convergence still reaches settlement under `InputClosureLeadsToSettlement` (`CloseInput` -> `FreezePass` -> `SettlePass` under `Fairness`), and eventual activation across an unsettled window relies on explicit caller/host retry once settled (automatic session-driven retry belongs to follow-up PR 3.1b).
- **Accepted activation path:** once settled, `enable_account_identity_proof_v3` reads the settled group state, constructs the `APP_COMPONENTS` update requiring `0x8011` (and optionally dropping `0x8009`), and delegates to `accept_send_with_audit_context(SendIntent::UpdateAppComponents { ... }, None, SendAcceptance::PrepareWithoutQueueingAtState { .. }, OutboundRatchetTreeMode::Inline)`. That enters the existing `UpdateAppComponents` administrative-commit lifecycle modeled by `ConvergenceLifecycle.tla`: staging/publishing corresponds to `adminPending = TRUE`, winning settlement corresponds to `SettlePass` (`adminApplied = TRUE`), and concurrent-commit supersession corresponds to `SettlePassSupersedesAdmin` bounded by `MaxOwnCommitReissues = 2` (`MAX_OWN_COMMIT_REISSUE_ATTEMPTS`) via `OwnCommitBaseline::AppComponents`, terminating cleanly as `SupersededIntentOutcome::Conflict` (if the winning branch altered `APP_COMPONENTS`), `QueuedIntentRefused` (if the winner added a leaf lacking `0x8011`), or `SupersededIntentOutcome::Abandoned` (`adminAbandoned = TRUE`, preserving `OwnCommitReissueBounded` and `AdminEventuallyResolves`).

App-layer MLS `ReInit` continuity ([`crates/marmot-app/src/client/projection.rs`](../../crates/marmot-app/src/client/projection.rs)
`stitch_reinit_continuity_and_sync`) is modeled at the Phase 1 -> Phase 2 -> continuity-stitch boundary by
`SettleReInitPass`, `CompleteReInitPhase2`, and `StitchReInitContinuity` in `ConvergenceLifecycle.tla`: stitching runs
only *after* `Engine` has settled the terminal predecessor and committed the successor (`save_state_and_ack` /
`reconcile_hydrated_account_state`), either by cryptographically verifying a `ReInit` Welcome and joining via resumption
PSK, or by creating the successor locally from a settled, terminal predecessor in Phase 2
(`ReInitContinuityRequiresTerminalPredecessor`). Each stitched edge commits
its continuity row, the predecessor's `reinitialized` flag and push-state retirement, and the head's push-registration
share in one transaction. The remaining post-stitch `pending_stitch_*` work (in-memory push caches, head refresh) is
held in memory for immediate retry on the live client and is not rebuilt from the continuity rows after a restart,
where those caches start empty. An edge recorded while a client is idle or before a crash stitches at that client's
next sync, save, open, or catch-up checkpoint (`ReInitSuccessorEventuallyStitches`, exercised across crash/restart by
`witness-reinit-crash-before-stitch`), with no separate retry timer. Explicit convergence retry redirection
(`AppClient::resolve_group_id`) targets only joined, stitched successors (keeping unjoined `Reinitialized` predecessors
terminal on exact-hop inspection), and retiring a predecessor preserves `NoFrozenPassWhileReinitialized`,
`NoFrozenPassWhileRemoved`, and `SelfRemoveWakePreserved`.

## Rust mirror

The Rust mirror is
[`crates/cgka-conformance-simulator/src/lifecycle_model.rs`](../../crates/cgka-conformance-simulator/src/lifecycle_model.rs),
tested by
[`crates/cgka-conformance-simulator/tests/convergence_verification/lifecycle_model.rs`](../../crates/cgka-conformance-simulator/tests/convergence_verification/lifecycle_model.rs).
It mirrors the core pre-parking base subset (`self_updates_remaining: 3`, `collecting`/`frozen`/`settled`, crash/restart, resource failure, pending admin, and losing-joiner repair) as a trace/action-identity bridge into canonical Scenario IR — not the authority for infinite-run liveness or the extended bounds above (`SelfUpdate` cycling, pass parking/retry/reopen, backwards clock discontinuity, slice yields, 2x `OwnCommitIntent` reissue, `SelfRemove` wake, `Group.removed`), which `ConvergenceLifecycle.tla` owns. Stable ids such as `model-step-0:self_update` project into canonical Scenario IR, and a test checks that `counterexamples/admin-starvation.scenario.json` (projected from that core base subset under `StopUnfairly`) compiles to the same action sequence.

### Bounded checker comparison (#4726)

The simulator uses a depth-first search over full `LifecycleState` values. It rejects a path that ends before
`admin_applied` and a path that returns to an active ancestor without applying the change. A second path to a
completed subtree is neither. The search checks that application never regresses on an edge, so an unapplied
state cannot have an applied prefix. It follows every successful `next_state` transition, including exits from
cycles. Each failure records the action sequence and, for a cycle, the index where repetition starts.

At `b6a3ecb6a488cdd4511eff4574c9625bce61c405` a one-time comparison instrumented Stateright 0.31.0's
`spawn_bfs` adapter and the new traversal. Both started at `LifecycleState::default()` with unequal histories,
three self-updates, one crash and one resource failure. Both used `LifecycleModel::actions` and `next_state`.
The comparison checked set equality on full states and `(source, action, destination)` triples, then replayed
both checkers' discoveries against the corresponding transition rule. Counts below describe those sets.

| Single change | States | Edges | Result |
| --- | ---: | ---: | --- |
| Fair after closure | 416 | 704 | Both invariants hold, administration applies, and both stranding and fresh rejoin have witnesses. |
| Change one history on settlement | 448 | 736 | Settled histories differ. |
| Omit staging at freeze | 368 | 656 | Frozen partition fails, administration stalls, neither joiner witness remains. |
| Skip application at settlement | 416 | 704 | An unapplied terminal remains. |
| Suppress stranding | 384 | 688 | Both joiner witnesses disappear. |
| Suppress fresh repair | 400 | 688 | Stranding remains but fresh rejoin disappears. |
| Refund the crash budget at restart | 236 | 408 | Only the new checker reports the repeatable `Crash, Restart` cycle. |
| Let self-update return its source | 68 | 108 | Only the new checker reports the `SelfUpdate` loop. |

Fair closure forces settlement after freeze, so **no frozen crash** occurs in that graph. A separate safety
run without forced scheduling reached 16 crashed frozen states (644 states, 1,192 edges). Both checkers caught
loss of the durable revision (668 states, 1,216 edges) and retention of the staged copy (608 states, 1,160 edges).
`StopUnfairly` has no successor. The separate starvation trace records that stop explicitly.

The cycle results match the [documented limitation of Stateright's `eventually`](https://docs.rs/stateright/0.31.0/stateright/struct.Property.html#method.eventually).
The Rust checker adds 77 lines to the lifecycle test file including replay and negative controls. It relies on
shallow recursion at these bounds. Removing Stateright leaves the simulator's normal dependencies unchanged.
Its Linux test graph (normal, build, and dev dependencies) shrank
from 411 to 396 packages and the workspace lockfile from 632 to 622 packages (Rust 1.100.1, x86_64 Linux).
The extra cycle coverage and smaller dependency graph justify maintaining the traversal. TLC still owns
fairness. These are model mutations, not defects observed in the engine.

Run the retained checks with `cargo test --locked -p cgka-conformance-simulator --test convergence_verification lifecycle_model::`.
To compare package counts across revisions, run `cargo tree --locked -p cgka-conformance-simulator -e normal,build,dev --prefix none | sed 's/ (\*)//g' | grep -v '^\[' | sort -u | wc -l`.

## Run

Both recipes need Java. They download the pinned upstream `tla2tools.jar` v1.7.4 into `target/tla/` and verify its
SHA-256 unless `TLA2TOOLS_JAR` points to an existing jar. The jar is never committed.

```sh
# Run two independent models at a time (up to two 2 GiB JVM heaps).
just tla-liveness

# Run the same checks serially on a memory-constrained host.
TLA_JOBS=1 just tla-liveness

# Unfair model: must fail with a temporal-property violation.
just tla-liveness-counterexample
```

Each verifier runs its cases in order, with TLC state under `<model>/<timestamp>/<case>/states`
in `CARGO_TARGET_DIR` (default `target`). Each JVM extracts standard modules such as `Naturals.tla`
into its case directory so concurrent runs cannot overwrite each other’s files.
The recipe fails if a verifier fails or its
`RESULTS.json` is missing or disagrees with the case records it printed.
Both recipes run in `just convergence-verification-ci`.

## Device-linking lifecycle

`DeviceLinking.tla` is a separate, bounded model of a new device's first
link, fresh same-group retry/reset, and Device-Group Move multiplexing across
groups. Its protocol sources are
[device pairing](https://github.com/marmot-protocol/marmot/blob/98171929665451d48c1ca1cf6dd9666a38e6ec0e/features/device-pairing.md),
[device-group joining and reset](https://github.com/marmot-protocol/marmot/blob/98171929665451d48c1ca1cf6dd9666a38e6ec0e/features/device-group.md),
and device-roster key binding (`marmot#521`). It does not change their rules.
Cryptographic verification is abstracted here; the pairing role tests,
`formal/pairing/device_pairing_v1.spthy`, and independent derivation vectors
retain ownership of the actual cryptographic checks.

### Domain and claims

There is one new device, one approver per group (`TargetGroup = 1, TargetSigner = 1`
for first link; `TargetGroup = 2, TargetSigner = 2` for Move), two fresh
attempts/KeyPackageRefs, at most one crash of the new device, and at most one
rewind-restore quarantine fault (`RewindRestoreFailed`). Peer confirmations,
Adds and emitted Welcomes are retained per attempt: local retry does not cancel
peer work or erase old traffic, while `ExpireWelcomeDeadline(ref)` enforces the
#3708 / D40 delivery deadline so expired Welcomes are never released. Incoming Welcomes explore both refs, groups, signers, roster/link-profile states
(`"none"`, `"unbound"`, `"missing_link_profile"`, `"bound"`), and pre-reset-cutoff
timestamps (`preCutoff`). A `0x0020` Welcome missing required `0x8011`/`0x800d`
(`"missing_link_profile"`, `marmot#565`) is refused with
`lastRefusal = "missing_link_profile"` without consuming the waiting link or
reserved KeyPackage. After trust promotion (`PromoteTrust` or `CommitMoveMade`),
`seedHold` models the `SEED_HOLD_SECS` finite hold (`account_pq_seed.rs`,
`private_key_packages.rs`): private KeyPackage issuance (`IssuePrivateKp`) is
blocked while `seedHold = "held"` until either `AdoptPqSeed` (valid `kind 478`
from `linked_by`) or finite hold expiry (`ExpireSeedHold`) releases it. The hold
survives `Crash`/`Restart` and `StartMove` (while the original device group
remains trusted; `CommitMoveMade` re-arms `seedHold = "held"` if the move cuts
trust to the destination group), and returns to `"none"` only on `Reset` (which
discards the device-group copy and removes the trust condition that produced the
hold) or `Retry` (a fresh untrusted attempt).
`TryOtherGroupWelcome(ref)` checks D41 cross-group KeyPackage reservation by
refusing any currently expected, non-expired KeyPackage (`s.expectedRef`) while
allowing unused, unreserved refs (`ref \notin (s.consumedByOther \cup s.consumedByJoin)`)
to be genuinely consumed into `consumedByOther` for another group; `consumedByJoin`
persists across `Reset`, `Retry`, and `StartMove` so a consumed KeyPackage can
never be reused by a later link or other-group Welcome. `TryOrdinaryWelcome(preCutoff)`
models an ordinary / non-link Welcome carrying a fresh unused non-link KeyPackage
into the locally reset group (group 1) when `resetCutoff` is active: step 5f
(`group_lifecycle.rs:1970-1980`) rejects it while any stored expectation exists
for group 1 (even if expired, until withdrawn), and `resetCutoff` blocks `preCutoff`
Welcomes (`group_lifecycle.rs:1734-1749`), while `TryWelcome` keeps `AwaitedByLink(ref, group)`
so link repair bypasses `resetCutoff`. Time is abstracted to before/after expiry and
before/after reset cutoff, not numerical clock arithmetic. Histories in `admission`,
`ordinaryJoin`, `durableBeforeSend`, `recordedRef`, `retired`, `cancelPersisted`,
`joinedWhileQuarantined`, `bypassedResetCutoff`, and the peer sets are
specification monitors, not new database fields. `recordedRef` independently
remembers the current attempt's completed recording; `retired` latches
withdrawal or expiry; `cancelPersisted` latches when `Cancel` writes
`.device-link-cancel.json` while awaiting a Welcome. Neither enables an action,
and restart does not clear them. Only a fresh authenticated attempt (`Retry` or
`StartMove`) resets per-attempt monitors; old peer traffic remains indexed by
its original ref, and `consumedByJoin` / `consumedByOther` / `ordinaryJoin`
track join, cross-group, and ordinary-join outcomes across attempts.

The fair configuration checks confirmation order (`OrderedConfirm`), recording
the durable wait before publishing the new confirmation
(`DurableBeforeNewConfirm`), current-ref/group/signer/key-bound-roster/link-profile admission
(`WelcomeBound`, requiring `rosterState = "bound"` per `marmot#521` and `marmot#565`), atomic
expectation consumption (`ExpectationConsumed`), trust following a recorded join
(`TrustRequiresJoined`), Move original-trust retention until Made
(`MoveKeepsOriginalTrustUntilMade`, `MoveCutRequiresFirstCommit`), Made
requiring selected first-Commit evidence (`MadeRequiresFirstCommit`), live
expectation at admission (`AdmissionRequiresLiveExpectation`), attempt history
integrity across crash/restart (`AdmissionRespectsAttemptHistory`), durable
cancel marker protection (`DurableCancelBlocksAdmission`), D41 cross-group
exclusivity (`D41CrossGroupReserved`, asserting `(s.expected /\ ~s.expired) => s.expectedRef \notin s.consumedByOther`),
rewind-restore quarantine blocking (`QuarantineBlocksWelcome`), reset-cutoff
enforcement (`ResetCutoffEnforced == s.ordinaryJoin # "pre"`, while `TryWelcome`
retains `AwaitedByLink(ref, group)` for link repair across a reset cutoff),
Welcome delivery-deadline gating (`NoWelcomeReleasedPastDeadline`), and
private KeyPackage hold enforcement during `SEED_HOLD_SECS` (`SeedHoldBlocksPrivateKp`).

The temporal properties `WaitingEventuallyResolved == s.waiting ~> ~s.waiting`
and `SeedHoldEventuallyReleases == (s.seedHold = "held") ~> (s.seedHold # "held")`
verify that every pending Welcome wait—including a joined Device-Group Move
awaiting its first destination Commit or pre-Made failure—eventually resolves
and that every post-link account PQ seed hold releases finitely (even without
assuming `kind 478` delivery, via `WF_vars(ExpireSeedHold)`).
They assume strongly fair restart, expiry, withdrawal, orphan-row cleanup,
join recording, trust promotion, `CommitMoveMade`, and
`FailJoinedMoveBeforeMade`, plus weakly fair `ExpireSeedHold`. This means time
eventually crosses the deadline and `SEED_HOLD_SECS` and the required local
writes eventually succeed. It makes no delivery guarantee during an indefinite
outage. The unfair configuration must produce a pending-wait counterexample; it
is not counted as a model defect.

### Implementation correspondence and limits

The correspondence baseline is MDK `ef619c9b5b2e31cc69f7effdcffc877fa16f5a4d`.
Each successful store operation is abstracted as atomic only where the real
store/engine provides that boundary. The two initial writes, the Move join vs.
atomic `commit_device_group_move_made` cut, and the app trust promotion are
explicitly separate, so a crash can leave an orphan wait, a durable cancel
marker, a `Joined` move awaiting first-commit proof, or a joined first-link
group the app has not promoted yet.

| Actions | Production owner | Corresponding Rust checks |
| --- | --- | --- |
| `Answer`, `Reveal`, comparison and ordered confirmations | `marmot-pairing` role methods; app `on_new_device_linked` | `pairing_confirmations_go_in_a_fixed_order`; [`pairing_generated_schedules_preserve_confirmation_authority`](https://github.com/marmot-protocol/mdk/blob/5542e9cbdc761aa4a792746806cf9dd9f7ab65b8/crates/marmot-pairing/tests/lifecycle.rs#L32) |
| `RecordAwaiting`, `RecordExpectation`, `PrepareMove`, `PublishNewConfirm` | `AppClient::record_confirmed_device_link`, `AccountDeviceSession::prepare_device_group_move`, then `on_new_device_linked` sends | `a_waiting_row_left_without_its_expectation_is_dropped`, `a_move_keeps_old_trust_until_made_and_retries_its_atomic_cut_after_reopen` |
| Per-attempt `DeliverNewConfirm`, `ConfirmAdd`, `ExpireWelcomeDeadline`, `ReleaseWelcome` | app `approve_link`, `link_device_into_group`, `follow_link_publications`; engine `welcome_deadline.rs` (`#3708`/D40) | `a_link_commit_that_failed_in_transit_links_once_it_lands`, `a_first_links_undelivered_welcome_is_published_again_until_it_lands`, `a_founding_welcome_keeps_its_delivery_deadline`, `a_links_welcome_keeps_its_delivery_deadline` |
| `TryWelcome` (`rosterState = "bound"` vs. `"missing_link_profile"`, `preCutoff`, `AwaitedByLink`), `TryOrdinaryWelcome`, `TryOtherGroupWelcome` (`D41`) | engine `group_lifecycle.rs::validate_welcome_device_group_expectation` / `do_join_welcome` + `roster_key_binding.rs` (`marmot#521`, `marmot#565`, `D41`, `awaited_by_a_link`) | `the_link_welcome_joins_and_consumes_its_expectation`, `a_welcome_whose_roster_binds_the_new_device_elsewhere_is_refused`, `pq_device_group_welcome_requires_the_link_profile`, `receivers_hold_a_device_group_commit_to_key_binding`, `a_waiting_links_key_package_joins_no_other_group`, `a_device_that_forgot_its_device_group_joins_it_through_the_next_link` |
| `AdoptPqSeed`, `ExpireSeedHold`, `IssuePrivateKp`, `SeedHoldBlocksPrivateKp`, `SeedHoldEventuallyReleases` | app `account_pq_seed.rs` (`SEED_HOLD_SECS`, `account_pq_seed_hold`, `receive_account_pq_seed`, `adopt_account_pq_seed`) + `private_key_packages.rs` (`receive_key_package_request`, `try_sibling_key_package_upkeep`) | `a_linked_device_takes_the_account_key_and_peers_see_one_key`, `a_seed_sent_while_the_linked_device_is_closed_is_taken_after_it_reopens`, `conflicting_and_malformed_seeds_are_refused` (`crates/marmot-app/src/tests/device_pairing/account_pq_seed.rs`) |
| `FailRewindRestore`, `quarantined` | engine `interrupted_rewinds.rs` (run by `EngineBuilder::build`) / `group_lifecycle.rs::do_join_welcome` (`RewindRestoreFailed` quarantine `#3281`/`#3395`) | `a_failed_restore_refuses_a_rejoin_until_the_next_open`, `a_failed_restore_hides_a_rejoin_offer_until_the_next_open` |
| `Cancel`, `cancelMarker`, `WithdrawExpectation`, `CleanWaitingRow`, `Restart` | app `withdraw_confirmed_device_link`, `end_welcome_waits`, `reconcile_pending_device_link_cancel` (`.device-link-cancel.json`, `#3946`), startup reconciliation | `an_expired_or_withdrawn_link_joins_no_welcome`, `a_waiting_row_left_without_its_expectation_is_dropped`, `cancelling_while_joining_survives_withdrawal_failure_and_restart`, `cancel_marker_after_admission_does_not_roll_back_joined_device_group`, `cancelling_after_restart_while_awaiting_welcome_refuses_late_welcome`, `cancelling_after_restart_while_move_waiting_refuses_late_welcome` |
| `RecordJoin`, `PromoteTrust` | app `settle_held_device_group` writes the join record before changing trust | `a_join_the_app_never_saw_settles`, `a_restart_that_settles_trust_announces_it` |
| `SelectFirstCommit`, `ObserveMade`, `StartMove`, `CommitMoveMade`, `FailJoinedMoveBeforeMade` | app `own_first_commit_landed`, `link_outcome`, `drive_device_group_moves`; session `record_device_group_move_made`; sqlite `commit_device_group_move_made` | `a_link_is_made_across_a_restart_by_the_new_devices_first_commit`, `a_move_welcome_joins_without_cutting_original_trust`, `a_move_keeps_old_trust_until_made_and_retries_its_atomic_cut_after_reopen`, `a_failed_move_forgets_only_the_destination_without_restoring_old_trust` |
| `RequestReset`, `Reset`, `Retry` | app `reset_device_group_for_repair` and fresh pairing | `a_completed_link_can_disappear_from_the_approvers_selected_roster`, `a_device_whose_link_failed_links_again_into_the_same_device_group`, `a_device_that_forgot_its_device_group_joins_it_through_the_next_link` |

These are corresponding cases and production-owner checks, not a mechanically
checked refinement theorem. The model does not run Rust. The separately landed generated role
property named above covers only the in-memory exchange; app/engine tests own persistence
and MLS admission. An orderly app reopen is not a mid-write process crash.

`TrustRequiresJoined` and `MadeRequiresFirstCommit` check consistency with
modeled guards. They do not independently establish freshness across attempts:
current-attempt join and selection evidence is assumed. The native detector
and reset behavior remain outside this model.

Pending cancel survives withdrawal failures and restarts via the durable private
marker `<account_dir>/.device-link-cancel.json` (`0o600`, atomic temp write +
`sync_all` + `rename` + directory sync), persisted before
`withdraw_confirmed_device_link` runs. On every account open (`open_account`,
covering eager, deferred, and `CursorPersistence::Frozen` opens), on
`reconcile_device_groups` / `end_welcome_waits`, and before Welcome admission in
`ingest_delivery`, `reconcile_pending_device_link_cancel` replays withdrawal and
clears the marker only once withdrawal succeeds—or clears it without rolling back
admitted state if the engine already holds `stored_group` or a move already
reached `Joined`/`Made`. A crash before the marker's atomic rename and directory
sync commits behaves like a crash before `Cancel` took effect; once persisted,
cancellation does not fall back on expiry alone.

Crypto-valid code comparison and matching-session authentication are assumed.
`ConfirmAdd` abstracts successful ordinary roster admission, not a proof of
its capacity/duplicate/removal checks. Those checks, including the approver's
recheck of both slots and the link profile just before the commit (`marmot#565`,
`a_rejection_after_confirm_stops_the_link_before_its_commit`), can only keep
`ConfirmAdd` to be skipped, which the model already allows: it carries no
fairness, and the new device's wait still ends through `Expire`. The engine's
`0x0020` link-profile refusal (`marmot#565`, `pq_device_group_welcome_requires_the_link_profile`)
is modeled directly by `rosterState = "missing_link_profile"`, leaving the
waiting link and KeyPackage reservation intact while preserving `WaitingEventuallyResolved`. `Reset` means an already-admitted
explicit local reset: its busy, live-pairing, native-work and Move guards
remain assumptions owned by runtime tests. `SelectFirstCommit` abstracts the
real stable, quiet, selected matching-tag evidence; it does not verify the
detector. The abstraction can admit schedules those guards exclude, so its
reachability witnesses alone are not executable Rust traces. Full Move debt/carry
cleanup (`carry_move_rejections`, `old_group_settled`, `small_state`
bootstrap), failed-link undo, later branch loss, ordinary chat admission/data/credentials,
physical storage, clock rollback and the cryptographic implementation are
outside this model. The native reset regression owns ordinary-data preservation.
This model tracks device-group admission and D41 cross-group KP exclusion. After
a wait ends, an ordinary roster-less invitation can take the same id under normal
chat admission; the model does not guarantee that every later same-id pairing can
start or finish. The fresh-attempt and Move witnesses establish reachable
successful paths.

### Reproduce the linking checks

The existing `just tla-liveness` recipe runs the generic fair model and this
linking gate. Its existing CI invocation therefore checks both models. To run
only the linking checks, use the existing pinned TLC setup (`just _tla-tools`)
and then:

```sh
python3 formal/liveness/verify_device_linking.py --out target/device-linking
```

It requires the fair result, the unfair temporal counterexample, twenty-two named
model-mutant failures (order, durable-before-send, signer, fresh ref, roster,
roster key-binding, `0x0020` link-profile, private KP during `SEED_HOLD_SECS`,
D41 cross-group steal, Move promoting on Join, cancel marker lost on crash,
ingest skipping cancel reconciliation, quarantine admitting Welcome, Welcome
released past deadline, omitting the reset cutoff on ordinary Welcomes,
withdrawal, restart re-arming, restart clearing expiry, withdrawal retaining an
expectation, stale-ref recording, blocked cleanup, unbounded `SEED_HOLD_SECS`
without expiry fairness), and fifteen expected-failure reachability probes
(join, fresh same-group join, partial-record crash, old peer work surviving
local retry, Move made, durable cancel crash, reset cutoff bypass, quarantine
restart join, D41 cross-group refusal, `0x0020` missing-link-profile refusal,
unreserved other-group KP consumption, post-cutoff ordinary join, PQ seed
adoption, `SEED_HOLD_SECS` hold expiry, post-release private KP issuance).
Every run uses a fresh output directory and preserves source/config hashes,
commands, state counts, exit status and logs, including incomplete runs.
The per-case ceiling is 600 seconds, and TLC runs with `-lncheck final` so
temporal liveness is evaluated once over the complete reachable state graph
rather than repeating intermediate liveness passes mid-BFS; changing that
budget or skipping redundant mid-BFS passes changes no model action, property,
fairness premise or input bound. A timeout, missing named result or checker
exception fails the gate. The reachability probes and mutants are properties
of the abstract model, not production Rust mutation evidence.

The gate selects the pinned jar's built-in `MemFPSet`, one worker and a 2 GiB
heap for this small model. The default disk backend hit division by zero in
`AbstractChecker.reportSuccess` while reporting fingerprint-distance statistics
after checking the graph. Selecting the supported in-memory backend changes
no action, property, bound or tool version; failed disk-backend runs remain
failed evidence. This backend also stores fingerprints: TLC/tool correctness
and its reported collision risk remain trusted limitations.

## Outbound fanout detached secondary completion

`OutboundFanout.tla` is a bounded model of MDK's frozen `OutboundFanout` state machine with quorum-met detached
secondary relay completion, checked by `formal/liveness/verify_outbound_fanout.py` in `just tla-liveness`.

### Domain and claims

There is one frozen outbound fanout targeting two relays (`Relays = {1, 2}`) with `Quorum = 1`, `MaxAttempts = 2`,
and at most one crash. Durable SQLite fields (`status`, `exposed`, `attempts`, `mls`) survive crashes; volatile
in-memory fields (`inFlight`, `tailOwned`) reset on crash or abandonment.

- **Safety invariants (`OutboundFanout.fair.cfg`):**
  - `NoRollbackAfterExposure`: a pending MLS commit never rolls back if any relay is `Accepted`, `Attempting`, or `exposed`.
  - `ConfirmRequiresQuorum`: MLS confirms only once `AcceptedCount >= Quorum`.
  - `NoConcurrentRetryWhileDetached`: while a detached secondary tail owns relay `r` (`tailOwned[r]`), its durable status is `Attempting` and no foreground retry can race against it.
  - `DetachedOnlyAfterQuorum`: detached secondary tails exist only after quorum is met and MLS is confirmed.
  - `AbandonedOnlyAfterQuorum`: secondary-relay TTL expiration (`Abandoned`) happens only after quorum is met and MLS is confirmed; unconfirmed (`Pending`) commits NEVER abandon targets.
  - `RetireOnlyWhenSettled`: a fanout retires only after MLS resolves, every relay reaches `Accepted`, `TerminalFailed`, or `Abandoned`, and no detached tail reservation remains.
- **Liveness properties (weak fairness under `FairRun = TRUE`, violated under `FairRun = FALSE`):**
  - `DetachedTailEventuallyReleases`: every detached tail reservation eventually releases via completion, abandonment, or crash.
  - `SecondaryEventuallySettlesOrBounds`: once MLS confirms and a secondary relay is outstanding, it eventually settles (`Accepted`, `TerminalFailed`, or `Abandoned`).
  - `ConfirmedFanoutEventuallyRetires`: once MLS confirms, bounded secondary retention TTL (`ExpireSecondaryTarget`) guarantees the fanout eventually retires even if a secondary relay stays permanently dead. `ExpireSecondaryTarget` is enabled at any attempt count (including `NotAttempted`) whenever `mls = "Confirmed"` and no detached tail owns `r`, faithfully matching wall-clock 24-hour secondary retention expiry while never firing while `mls = "Pending"` or while a detached tail holds the target.
- **Sensitivity mutants and witnesses (`verify_outbound_fanout.py`):** 8 defect mutants (`rollback-exposed`, `concurrent-retry-while-detached`, `detach-before-quorum`, `expire-pending-commit`, `retire-while-tail-owned`, `leak-tail-reservation`, `stalled-detached-tail-liveness`, `no-attempting-recovery`) plus 3 reachability witnesses (`single-attempt-detached-completion`, `crash-during-detached-tail-recovery`, `secondary-ttl-expiry-retirement`).

### Implementation correspondence

| Model action / state | Production owner | Corresponding Rust tests |
| --- | --- | --- |
| `StartForegroundAttempt`, `RelayAckForeground`, `RelayFail*` | `AccountDeviceRuntime::drive_outbound_fanout` (`crates/marmot-session/src/runtime.rs`) | `crates/marmot-session/tests/session/runtime/frozen_fanout.rs` |
| `ConfirmMlsAndDetach`, `YieldConfirmedForegroundToDetached` | `drive_outbound_fanout` detaching in-flight `Sent` futures into `PreparedOutboundFanoutTail` (`crates/marmot-session/src/runtime/fanout_tails.rs`) | `quorum_met_secondary_relay_finishes_in_detached_tail_without_cancellation`, `confirmed_secondary_retry_yields_into_detached_tail` |
| `ExpireSecondaryTarget` | `OutboundFanout::abandon_secondary_targets` (`crates/traits/src/transport_adapter.rs`) + 24h secondary TTL in `drive_outbound_fanout` / `finish_outbound_fanout_tail` | `abandon_secondary_targets_only_permits_quorum_met_non_pending_fanouts`, `secondary_relays_expire_after_24h_on_confirmed_commit_and_accepted_app_message_while_pending_commit_never_expires` |
| `DetachedTailAck`, `DetachedTailFail*`, `RetireFanout` | `AccountDeviceRuntime::finish_outbound_fanout_tail` (`HeldAttemptToken` reattachment) + `FanoutTailRuns::settle` (`crates/marmot-app/src/runtime/account_worker/fanout_tails.rs`) | `quorum_met_secondary_relay_finishes_in_detached_tail_without_cancellation`, `detached_fanout_tail_terminal_rejection_ends_target_and_retires_fanout`, `app_worker_completes_quorum_secondary_relay_in_background`, `a_shutdown_begun_from_send_answer_waits_for_detached_fanout_tail` |
| `AbandonDetachedTail`, `Crash`, `Restart` | `AccountDeviceRuntime::abandon_outbound_fanout_tail` + durable `FanoutTargetStatus::Attempting` recovery | `abandoned_detached_fanout_tail_leaves_attempting_target_retryable` |

## Gen-3 inbound history recovery

`InboundRecovery.tla` is a bounded model of MDK's Gen-3 inbound recovery state machine (`RecoveryRunner` + `account_recovery_epoch_gaps` + `(route, relay)` unit/coverage ledger with 2-band progressive visit widening + rejoin copy-floor retirement + uncover fence + bounded cooldown/parking + crash/restart), checked by `formal/liveness/verify_inbound_recovery.py` in `just tla-liveness`.

### Domain and claims

This model is maintained in lockstep with `crates/marmot-app/src/client/history_recovery/recovery_runner/{epoch_gap,admission}.rs` and `crates/storage-sqlite/src/app/{recovery_units,recovery_epoch_gap}.rs`.

There is one group's active route with two required relays (`Relays = {1, 2}`), a 2-band coverage window (`Bands = {"recent", "deep"}`), and an optional rejoin copy-floor mode (`RejoinFloor`, where `"deep"` is retired as `BeforeThisCopy` and never uncovered or certified, leaving `NonRetiredBands = {"recent"}`). Visit 1 uncovers `"recent"` (mirroring `epoch_gap_visit_floor`'s 24h lookback that preserves older proved history); visit 2 widens to `NonRetiredBands` (`"recent" ∪ "deep"`, mirroring 72h -> 7d -> full route goal, clamped by `copy_floor` when `RejoinFloor = TRUE`). Bounds are `MaxUnitAttempts = 2` no-progress failures per `(route, relay)` unit before parking as `Broken`, `MaxGapVisits = 2` bounded epoch-gap visits before visible parking (`Parked` / `exhausted = 1`), `MaxUncoverGen = 4` monotonic uncover generations, at most one mid-visit released receipt (nondeterministically choosing any band `b \in NonRetiredBands` so the stale-sweep fence is exercised on both `"recent"` and `"deep"`), at most one unanswered refund, and at most one process crash. Durable SQLite fields (`unitState`, `unitFailures`, `covered[r][b]`, `uncoverGen`, `bandUncoverGen[b]`, `gapState`, `gapVisits`, `gapVisitGen`, `gapBackoff`, `finalWaitExpired` mirroring `turn.now >= visit_until_seconds + backoff_cap_seconds`, `stagedReady`) survive crashes; volatile in-memory runner fields (`openAttempt`, `attemptBand`, `attemptMark`) reset on crash. `provedAtGen`, `terminalReached`, `visitStartedAfterTerminal`, `parkedWithActiveUncovered`, `parkedWithCooldownUncovered`, and the `TrackWitnesses`-gated witness latches (`saw*`) are specification monitors that never enable actions.

- **Safety invariants (`InboundRecovery.fair.cfg` with `RejoinFloor = FALSE`, and `rejoin-floor-positive` with `RejoinFloor = TRUE`):**
  - `NoFalseCertification`: durable coverage (`covered[r][b]`) is never certified without a genuine `SweepSucceeds(r)` at the band's current `bandUncoverGen[b]` (`provedAtGen[r][b] = bandUncoverGen[b]`), and when `RejoinFloor = TRUE` the retired `BeforeThisCopy` band (`"deep"`) is never certified. Failed sweeps, unanswered refunds, and stale sweeps begun before a mid-visit uncover or released receipt cannot certify coverage.
  - `BoundedGapVisits`: epoch-gap visits never exceed `MaxGapVisits`, an active `Visiting` gap has at least one visit, and a `Parked` gap only parks once `gapVisits = MaxGapVisits`.
  - `NoVisitAfterTerminal`: once an epoch gap reaches `Resolved` or `Parked`, no automatic visit starts and no epoch-gap backoff remains armed.
  - `BoundedUnitFailures`: per-unit consecutive no-progress failures stay within `MaxUnitAttempts`, and reaching `MaxUnitAttempts` always parks the unit as `Broken` (a unit may also park immediately as `Broken` with fewer failures via `SweepRefused`, matching production `Outcome::Refused`).
  - `OpenAttemptImpliesActiveAndLive`: volatile `openAttempt[r]` entries exist only while the process is live and the unit is `Active`.
  - `NoExhaustedParkWithoutFullNonRetiredWindow`: an epoch gap never parks exhausted (`gapState = "Parked"`) with an active unproved relay left on the frontier, and either at least one active required relay genuinely proved every non-retired band during the final widened visit (`provedAtGen[r][b] >= gapVisitGen` for all `b \in NonRetiredBands`, rejecting stale pre-gap proof and partial-band sweeps) OR every required relay broke/refused (`unitState[r] = "Broken"`).
  - `StrictNoExhaustedParkWithCooldownRelay`: an epoch gap never parks exhausted (`gapState = "Parked"` / `NeedsDeepRepair`) while any required relay is still pursued in transient `Cooldown` before the bounded final-visit wait (`finalWaitExpired`, mirroring `policy.unit.backoff_cap_seconds` from durable `gap.visit_until_seconds`) elapses. Production `epoch_gap::advance` (`crates/marmot-app/src/client/history_recovery/recovery_runner/epoch_gap.rs:115-193`) paired with window-scoped `Admission::source_pursued_in_window` (`admission.rs`) enforces this wait on the final exhausting visit (`gap.visits >= break_after_no_progress`) while leaving non-final visits free to advance during a sibling cooldown so healthy relays continue progressive widening (proved reachable by `witness-non-final-visit-advances-with-cooldown-sibling`).
- **Liveness properties:**
  - Under local scheduling fairness alone (`FairRun = TRUE`, even with `RelaysEventuallyRespond = FALSE` during a permanent relay outage):
    - `OpenAttemptsEventuallySettleOrCrash`: every begun attempt eventually settles (including as `Unreachable`), refunds, or clears on crash.
    - `CrashEventuallyRecovers`: a crashed process eventually restarts and resumes from durable state without losing owed debt.
    - `DeadSiblingDoesNotWedgeAnsweredFinalVisit`: even if a required sibling relay is permanently dead (`RelaysEventuallyRespond = FALSE`), once at least one required relay answers the final visit and keeps its proof, `FinalVisitWaitExpires` guarantees the gap resolves or parks visibly instead of wedging indefinitely (proved reachable by `witness-final-visit-parks-after-dead-sibling-wait-expires`, with defect mutant `mutant-unbounded-final-visit-wait-wedges-dead-relay`).
  - Under local scheduling fairness **plus** the explicit eventual-response assumption (`FairRun = TRUE`, `RelaysEventuallyRespond = TRUE`):
    - `GapEventuallyResolvesOrParks`: every open epoch gap eventually resolves via engine admission or parks visibly (`Resolved` or `Parked`), never wedging infinitely in `Open` or `Visiting` — including when all required relays become `Broken` (stop pursuing), when a released receipt invalidates an in-flight sweep mid-visit, when `RejoinFloor = TRUE` clamps `"deep"`, or across crash/restart.
    - `UnitsEventuallySettleAfterVisit`: every active or cooling-down uncovered `(route, relay)` unit eventually obtains sweep proof across every non-retired band (`AllNonRetiredCovered(r)`) or parks at its failure cap (`Broken`).
  - **Why `RelaysEventuallyRespond` is explicit:** in production (`crates/storage-sqlite/src/app/recovery_units.rs`), `RecoveryUnitOutcome::Unreachable` and `RateLimited` move a unit to cooldown and update relay health without incrementing `no_progress` (`SweepUnreachable(r)`). While **every** required relay remains persistently unreachable (`~Answered`), production intentionally keeps those sources pursued and keeps the visit open so an offline device never falsely parks `NeedsDeepRepair`. Once at least one required relay answers the final visit, `FinalVisitWaitExpires` bounds the wait for any dead sibling to `backoff_cap_seconds`. `verify_inbound_recovery.py` includes outage negative controls (`outage-without-eventual-response-gap`, `outage-without-eventual-response-units`, with `FairRun = TRUE` and `RelaysEventuallyRespond = FALSE`) demonstrating that all-offline `GapEventuallyResolvesOrParks` and `UnitsEventuallySettleAfterVisit` require eventual relay response while safety, local liveness, and `DeadSiblingDoesNotWedgeAnsweredFinalVisit` (`outage-safety-and-local-liveness`) continue to hold.
- **Sensitivity mutants, outage controls, and witnesses (`verify_inbound_recovery.py`):** 2 positive full-liveness cases (`positive`, `rejoin-floor-positive`), 1 unfair negative control (`unfair`), 3 outage cases (`outage-safety-and-local-liveness`, `outage-without-eventual-response-gap`, `outage-without-eventual-response-units`), 15 defect mutants (`failed-sweep-certifies`, `refused-sweep-certifies`, `unreachable-sweep-certifies`, `stale-sweep-ignores-uncover`, `unanswered-sweep-certifies`, `parked-gap-revisits`, `unlimited-unit-retries`, `visit-2-fails-to-widen-deep`, `partial-band-certifies-visit`, `rejoin-floor-certifies-deep`, `final-visit-ignores-cooldown-sibling`, `all-stopped-wedges-visit`, `unbounded-final-visit-wait-wedges-dead-relay`, `no-cooldown-expiry-liveness`, `no-crash-recovery-liveness`), and 9 reachability witnesses (`progressive-uncover-resolve`, `all-stopped-park`, `stale-sweep-blocked-by-uncover`, `crash-during-visit-recovery`, `refusal-parks-immediately`, `deep-band-widen-and-park`, `rejoin-floor-clamps-deep`, `non-final-visit-advances-with-cooldown-sibling`, `final-visit-parks-after-dead-sibling-wait-expires`).

### Implementation correspondence and limits

These are corresponding production owners and Rust regression tests, not a mechanically checked refinement proof. Exact wall-clock backoff curves, multi-route interleaving including retired prior-route `since > ceiling` skipping (`epoch_gap.rs:128-133`, owned by Rust unit tests `epoch_gap_empty_retained_route_interval_does_not_certify_outage_as_answered` and `epoch_gap_visits_servable_route_despite_empty_required_retained_route`), per-second interval algebra (4-tier 24h -> 72h -> 7d -> goal abstracted to 2 bands `recent` vs `deep`), NIP-77 re-checks, and explicit user-initiated repair re-arms are abstracted out; storage and runner tests own those details. `BandsForVisit(2) = NonRetiredBands` corresponds to production `epoch_gap_visit_floor` only because production's `RUNNER_BREAK_AFTER_NO_PROGRESS` (`6` in `policy.rs:19`) is `>= 4`, guaranteeing visit 4+ opens the full route goal before exhaustion; lowering that constant below `4` would invalidate this correspondence.

- **Concurrent per-relay lanes:** `RecoveryRunner::run` executes up to `RUNNER_MAX_CONCURRENT_RELAY_LANES` (3) distinct relays concurrently on a `tokio::task::JoinSet` with `in_flight_relays` enforcing strictly `<= 1` open quantum per relay URL. `InboundRecovery.tla` permits interleaved `BeginSweep(r)` / `openAttempt[r]` across `Relays`; the dedicated `RecoveryLaneScheduling.tla` model below verifies multi-lane scheduling, `ConnectivityRestored` generation fencing, per-spell reconnect probes, deferred reconnect signals, and foreground `Pass` preemption.
- **Multi-`#h` quiet-sweep batching:** `select::begin_batch`, `quantum::run_batch`, and `quantum::stage_and_settle_batch_route` batch up to 16 overlapping quiet group routes on a single relay (excluding active epoch-gap groups and NIP-77 comparison passes). Each route in the batch still captures its own pre-I/O uncover `mark`, registers its own `OpenAttempts` entry, certifies ONLY when `slice_count_proof` proves below-cap completeness with `more = false` and `stage_recovery_slice` checks `plan.mark`, and falls back to per-route sweeps / refunds peer attempts as `Unanswered` (`settle_primary_and_refund_peers` / `OpenAttempts::refund_one`) on any cap, rate-limit, closed, unreachable, or cancelled first reply. After a proven, small and quick reply the batch goes on to its routes' next owed window (mdk#5119): each later request names only the routes that owe its window and certifies by its own `slice_count_proof`, and one that proves nothing ends the batch and leaves what was certified, all settled in the same transaction under the same attempts and marks. On saturation or truncation, `Memory::suppress_batch_units` suppresses multi-`#h` batching for `BATCH_SATURATION_COOLDOWN_SECS` only for the route units that contributed matching events (or all batch members when zero routes matched); non-rate-limit `CLOSED` rejections suppress the relay via `Memory::suppress_batch_relay`, except that batching stays enabled after a later single-route or `blocked:` reply. Both cooldowns are finite, affect only multi-`#h` grouping (never per-route eligibility), and leave certification/refund semantics and the model's multi-route interleaving abstraction unchanged, preserving `NoFalseCertification`, `OpenAttemptImpliesActiveAndLive`, and `OpenAttemptsEventuallySettleOrCrash`.

| Model action / state | Production owner | Corresponding Rust tests |
| --- | --- | --- |
| `BandsForVisit`, `RejoinFloor`, `NonRetiredBands` | `epoch_gap_visit_floor` (`crates/marmot-app/src/client/history_recovery/recovery_coverage.rs:53-78`) + `recovery_copy_floor` / `CopyFloorReason::Clamp` (`crates/storage-sqlite/src/app/recovery_copies.rs:315`, `recovery_epoch_gap.rs:558-567`) | `epoch_gap_visit_preserves_older_proved_coverage_and_best_effort_relays`, `epoch_gap_return_visits_widen_to_full_goal_window_before_parking`, `a_rejoined_copys_epoch_gap_visit_starts_at_its_floor` |
| `BeginGapVisit`, `FinishGapVisit`, `GapBackoffExpires` | `epoch_gap::advance` (`crates/marmot-app/src/client/history_recovery/recovery_runner/epoch_gap.rs`) + `Admission::source_pursued_in_window` (`admission.rs`) + `begin_recovery_epoch_gap_retry_scoped` / `finish_recovery_epoch_gap_retry` (`crates/storage-sqlite/src/app/recovery_epoch_gap.rs`) | `crates/marmot-app/src/client/history_recovery/recovery_runner/tests/epoch_gap.rs` (`final_epoch_gap_visit_waits_for_cooling_sibling_relay_before_parking`, `final_epoch_gap_visit_ignores_newer_debt_past_visit_ceiling_when_window_is_retired`); `crates/storage-sqlite/src/app/recovery_epoch_gap/tests.rs` |
| `BeginSweep`, `SweepSucceeds`, `SweepNoProgress`, `SweepRefused`, `SweepUnreachable` | `quantum::begin` / `quantum::settle`, `select::begin_batch` / `quantum::run_batch` / `quantum::stage_and_settle_batch_route`, and concurrent per-relay `LaneContext` (`crates/marmot-app/src/client/history_recovery/recovery_runner/`) + `record_recovery_coverage` / `settle_recovery_unit` (`crates/storage-sqlite/src/app/recovery_coverage.rs`, `recovery_units.rs`) | `crates/storage-sqlite/src/app/recovery_coverage.rs`; `crates/storage-sqlite/src/app/recovery_units/tests.rs`; `crates/marmot-app/src/client/history_recovery/recovery_runner/tests.rs` |
| `SweepUnanswered`, `openAttempt` | `OpenAttempts::begun` / `settled` / `refund_one` / `refund` (`crates/marmot-app/src/client/history_recovery/recovery_runner/open_attempts.rs`), `settle_primary_and_refund_peers` (`recovery_runner.rs`) | `crates/marmot-app/src/client/history_recovery/recovery_runner.rs`; `open_attempts::tests` |
| `ReleaseReceiptMidVisit`, `uncoverGen` / `bandUncoverGen` / `attemptMark` fence | `uncover_released_second_tx` + `record_recovery_coverage` subtracting uncovers > `mark` (`crates/storage-sqlite/src/app/recovery_coverage.rs`) | `a_receipt_released_during_a_fetch_keeps_its_second_owed`; `a_write_subtracts_every_loss_imported_during_its_fetch` |
| `DrainStagedResolve`, `DrainStagedStillStalled` | `admission::drain` + `clear_satisfied_epoch_gaps` (`crates/marmot-app/src/client/history_recovery/recovery_runner/admission.rs`, `crates/storage-sqlite/src/app/account_recovery/demand.rs`) | `crates/marmot-app/src/client/history_recovery/recovery_runner/tests/epoch_gap.rs` |
| `Crash`, `Restart` | Durable SQLite recovery tables + `OpenAttempts` volatile drop on crash / reopen resumption | `epoch_gap_visits_survive_reopen_and_fence_stale_or_duplicate_work`; `state_survives_a_reopen` |

### Reproduce the inbound recovery checks

```sh
just _tla-tools
python3 formal/liveness/verify_inbound_recovery.py --out target/inbound-recovery
```

## Gen-3 recovery lane scheduling, reconnect probes, and pass preemption

`RecoveryLaneScheduling.tla` is a bounded model of MDK's Gen-3 concurrent per-relay lane scheduler (`RecoveryRunner::run`, `plan_background_lanes`, `take_reconnects_with_lanes`, `apply_lane_outcome`, `drain_lanes`, `take_connectivity_restored`, `run_pass_within`, `step_within`) and per-spell reconnect probe state (`Memory::reconnect_probes`, `connectivity_restored`, `relay_reconnected`, `probe_since`, `cooldown_due`, `spend_reconnect_probe`, `settle_reconnect_probe`, `pick_many`), checked by `formal/liveness/verify_recovery_lane_scheduling.py` in `just tla-liveness`.

### Domain and claims

The reviewed production Rust correspondence revision is `39843630d17af201b0f9b5ceb4fc2da9cd7137c6`.

There are two relays (`Relays = {1, 2}`), `MaxLanes = 2` (at most one concurrent lane per relay), durable relay outage spells (`spellSince[r]`, `cooldownActive[r]`, starting in outage spell `1`; `MaxSpells = 1` in liveness runs and `MaxSpells = 2` in `second-spell-safety` and `witness-second-outage-spell-gets-fresh-probe`), `MaxConnGen = 1` (`connGen` and `seenConnGen`), `MaxReconnectSignals = 2` (`3` in `second-spell-safety` and the expired-cooldown reconnect mutant, representing eventual input closure), and `MaxPassPreemptions = 1` foreground `Pass` preemption (`drain_lanes`). Each spawned background lane snapshots `(laneProbeSince[r], laneConnGen[r])`. Queued reconnect signals (`queuedReconnect[r]`) are deferred while `InFlight(r)` is true. `probeSpentGen`, `probesInSpellGen`, and `pendingReconnect` are always-active safety monitors; `deferredWitness`, `midFlightSurvivedRelay`, `connRefreshedRelay`, and `passDrainedRelay` are pure reachability witness latches gated by `TrackWitnesses` (never enabling actions or affecting safety/liveness).

- **Safety invariants (`RecoveryLaneScheduling.fair.cfg`, `second-spell-safety`, and `outage-safety-and-local-liveness`):**
  - `TypeOK`: variable domains and structural invariants (`seenConnGen <= connGen`, `cooldownActive[r] => spellSince[r] > 0`, `probeArmed[r] => probeSpell[r] > 0`, `laneCount[r] = 0 => laneProbeSince[r] = 0 /\ laneConnGen[r] = 0`, `laneConnGen[r] <= seenConnGen`).
  - `AtMostOneLanePerRelay`: strictly `<= 1` concurrent lane per relay (`laneCount[r] <= 1`), and zero background lanes while a foreground `Pass` is serving (`passState = "Serving"`).
  - `AtMostOneProbePerSpellWithoutConnectivityRefresh`: within a single continuous outage spell (`spellSince`) and a single `ConnectivityRestored` generation (`seenConnGen`), at most one cooldown-bypassing reconnect probe quantum executes on a relay (`probesInSpellGen[r] <= 1`).
  - `NoStaleConnectivityGenClobber`: a stale lane launched before `ConnectivityRestored` (`laneConnGen < seenConnGen`) can never write a spent probe marker into the newer `seenConnGen`, nor can an old spent probe survive `TakeConnectivityRestored` (`(probeSpell[r] # 0 /\ ~probeArmed[r]) => probeSpentGen[r] = seenConnGen`).
  - `NoLostQueuedReconnectWhenIdle`: a reconnect signal that arrived (including while a relay was in flight) is never silently dropped; once the relay is idle, any unapplied reconnect remains queued in `Signals::reconnected` (`(pendingReconnect[r] /\ ~InFlight(r)) => queuedReconnect[r]`).
- **Liveness properties:**
  - Under local scheduling fairness alone (`FairRun = TRUE`, even with `RelaysEventuallyReachable = FALSE` and `RelaysEventuallyAnswer = FALSE` during a permanent outage or persistent rate-limiting):
    - `QueuedReconnectEventuallyApplies`: every queued reconnect signal is eventually applied once its relay drains (`pendingReconnect[r] ~> ~pendingReconnect[r]`).
    - `InFlightLanesEventuallyDrain`: every spawned background lane eventually completes or drains cleanly (`InFlight(r) ~> ~InFlight(r)`).
    - `PassPreemptionEventuallyCompletes`: every foreground `Pass` preemption drains active lanes and returns to background scheduling (`passState # "None" ~> passState = "None"`).
  - Under local scheduling fairness **plus** `RelaysEventuallyAnswer = TRUE` (`SF_vars(FinishLaneAnswered(r))`, stating that a reachable relay does not persistently rate-limit forever; checked even with `RelaysEventuallyReachable = FALSE` in `reachable-answer-without-reachability`):
    - `ReachableOutageEventuallySettles`: if a relay is in a durable outage spell and remains reachable, it eventually receives an answered response and settles its outage spell (`spellSince[r] = 0`) — even if a prior lane was in flight or cancelled by a foreground pass, or if earlier reachable attempts were rate-limited. `rate-limit-without-eventual-answer-reachable` (`FairRun = TRUE, RelaysEventuallyReachable = TRUE, RelaysEventuallyAnswer = FALSE`) confirms this property fails under persistent `RateLimited` (`FinishLaneRateLimited`) without `RelaysEventuallyAnswer`.
  - Under local scheduling fairness **plus** `RelaysEventuallyReachable = TRUE` **plus** `RelaysEventuallyAnswer = TRUE`:
    - `OutageEventuallySettles`: every durable outage spell eventually settles (`spellSince[r] > 0 ~> spellSince[r] = 0`). Both `outage-without-eventual-reachability` (`RelaysEventuallyReachable = FALSE, RelaysEventuallyAnswer = TRUE`) and `rate-limit-without-eventual-answer-outage` (`RelaysEventuallyReachable = TRUE, RelaysEventuallyAnswer = FALSE`) confirm that omitting either network assumption violates `OutageEventuallySettles` while safety and local liveness continue to hold.
- **Sensitivity mutants, outage/rate-limit controls, and witnesses (`verify_recovery_lane_scheduling.py`):** 2 positive cases (`positive`, `second-spell-safety`), 1 unfair negative control (`unfair`), 5 network-assumption cases (`outage-safety-and-local-liveness`, `reachable-answer-without-reachability`, `outage-without-eventual-reachability`, `rate-limit-without-eventual-answer-reachable`, `rate-limit-without-eventual-answer-outage`), 10 defect mutants (`omit-conn-gen-check-on-spend`, `conn-restored-keeps-spent-probe`, `rearm-probe-same-spell`, `clear-spent-probe-on-expired-cooldown-reconnect`, `drain-cancelled-probe-not-spent`, `spawn-ignores-in-flight`, `pass-skips-drain-lanes`, `drop-queued-reconnect-when-in-flight`, `no-cooldown-expiry-liveness`, `no-drain-lanes-liveness`), and 6 reachability witnesses (`mid-flight-conn-refresh-survives-old-lane`, `conn-restored-refreshes-spent-probe`, `deferred-reconnect-executes-after-drain`, `pass-preemption-cancels-and-drains`, `concurrent-two-relay-lanes`, `second-outage-spell-gets-fresh-probe`).

### Implementation correspondence and limits

These are corresponding production owners and Rust regression tests, not a mechanically checked refinement proof. Exact wall-clock cooldown curves, multi-`#h` batching, NIP-11 caps reads inside `take_reconnects_with_lanes`, `RecoveryCreditPool` contention, pre-`begin_batch` cancellation (`probe_spent = false`), and `JoinSet` task panics are abstracted out; runner unit tests own those details.

- **Documented production behaviors observed during modeling:**
  1. **Full-lane `ConnectivityRestored` deferral (`recovery_runner.rs:2013`):** `plan_background_lanes` (and thus `take_connectivity_restored`) runs only while `lanes.len() < max_lanes`. If all lane slots are occupied when `ConnectivityRestored` fires and an old gen-0 probe lane finishes `Unreachable` before `take_connectivity_restored` runs, `apply_lane_outcome` marks `(spell, false)` at `seen = 0` and the next `take_connectivity_restored` clears `(spell, false)` to `None` at `seen = 1` (so `NoStaleConnectivityGenClobber` still holds and the next reconnect in gen 1 arms a fresh probe, though unlike the partial-lane case an old armed probe does not carry over without a fresh reconnect or cooldown expiry).
  2. **Pre-expiry armed probe surviving an expired-cooldown failure (`select.rs:273-283, 298-303`, `recovery_runner.rs:1876, 1909-1912`):** if a reconnect arms `(spell, true)` during active cooldown, cooldown then expires before the relay is picked (`candidate.relay_cooldown = None` so `probe_since = None`), and that expired-cooldown attempt fails `Unreachable` (keeping the same `spellSince` via `COALESCE` and re-entering active cooldown), `spend_reconnect_probe(relay, None)` is a no-op and `(spell, true)` remains armed, allowing one immediate probe against the newly entered cooldown without a fresh reconnect. `AtMostOneProbePerSpellWithoutConnectivityRefresh` still holds (at most one cooldown-bypassing probe executes per spell).
  3. **Durable per-route slow-group demotion, 1-lane cap, and fail-safe quiescence (`#3941` Workstream 7; `recovery_units.rs`, `select.rs`, `recovery_runner.rs`, `epoch_gap.rs`, `admission.rs`):** no model change to `RecoveryLaneScheduling.tla` or `InboundRecovery.tla` is required because:
     - Slow-route exponential backoff is strictly bounded (`<= RUNNER_SLOW_ROUTE_BACKOFF_CAP_SECS = 30 min`) and rolling-hour route budgets (`240` quanta / `128 MiB`) roll over in `<= 60 min`, so every non-quiesced route remains eventually eligible (`route_due_at <= now`), preserving `OutageEventuallySettles` and `UnitsEventuallySettleAfterVisit`.
     - The per-group 1-lane cap (`InFlightLanes::groups` + `excluded_demoted_groups` in `select::pick_many`) is a strict restriction on multi-lane dispatch that preserves `AtMostOneLanePerRelay` while guaranteeing healthy routes in classes `0..=3` strictly outrank demoted slow routes in class `4` and never starve behind a multi-relay slow group (`Inbox` and explicit `repair_full_history` remain exempt).
     - `EpochGap` `#h` quiescence (`given_up_groups`) applies strictly to already-terminal/parked (`exhausted = 1` / `parked_at_ms IS NOT NULL`) or user-dismissed (`retired = 1`) rows while `local_epoch <= stalled_epoch` (preserving `InboundRecovery.tla`'s `NoVisitAfterTerminal` and keeping `Inbox` Welcomes and live `#h` Commits unfenced), and finite broken-unit probing (`RUNNER_MAX_BROKEN_PROBES = 10` plus `prune_spans_tx` cleanup) applies only after a unit has already transitioned to `Broken` (`unitState[r] = "Broken"`).
  4. **Early retry of a cooling relay heard on a live REQ (`#4908`; `Memory::heard_retries`, `note_heard`, `is_heard_retry`, `heard_retry_spent` in `select.rs`; `apply_lane_outcome` in `recovery_runner.rs`):** `RecoveryLaneScheduling.tla` has no action for this heard retry and needs none:
     - **Start.** `CooldownExpires(r)` is untimed: it can fire at any moment of an active cooldown. A heard retry starts only without an armed probe, so its start matches `CooldownExpires(r)` followed by `SpawnBackgroundLane(r)` with `laneProbeSince[r] = 0`, or by a foreground pass step.
     - **End.** For a required unit or a re-check, `Advanced`, `NoProgress` and `Narrowed` match `FinishLaneAnswered` (`DrainLaneAnswered` while a pass drains lanes, `PassRunStepAnswered` in a pass), and `Unreachable` and `RateLimited` match `FinishLaneUnreachable` and `FinishLaneRateLimited` (`PassRunStepCooldown` in a pass). `reachable[r]` means that the relay answers history requests, which serving a live REQ does not show. After any other end, a pass cancelling the lane included, the stored cooldown still runs as before. The model has no such lane, because `CooldownExpires(r)` ends the cooldown. It covers the relay's state as if the retry had not started.
     - **Reconnect probes.** A heard retry never arms or spends a probe marker, and like any other lane it clears one only when the relay answers. So `AtMostOneProbePerSpellWithoutConnectivityRefresh` and `NoStaleConnectivityGenClobber` hold as before for required units and re-checks. Best-effort units are not modeled: when one is answered, in this lane or any other, the marker is cleared although the stored spell goes on, so a later reconnect can arm another probe in that spell. Neither property bounds heard retries. `RUNNER_HEARD_RETRY_SECS` does, and `a_heard_relay_that_serves_no_history_is_tried_at_a_bounded_rate` and `a_heard_relay_that_refuses_history_is_not_asked_by_every_unit_in_turn` test it.
     - **Progress.** A heard retry that cools the relay down again keeps the spell, and the new cooldown stays capped at `RUNNER_COOLDOWN_CAP_SECS`. The relay is tried again when that cooldown ends. If the retry found it unreachable, not rate limited, it can be tried sooner: once it is heard after that retry, but no sooner than `RUNNER_HEARD_RETRY_SECS` after it. So `ReachableOutageEventuallySettles` and `OutageEventuallySettles` keep their assumptions.
  5. **Bounded single-group catch-up pass (`#2283`; `Request::CatchUpGroup` in `recovery_runner.rs` and `recovery_runner/catch_up.rs`):** `RecoveryLaneScheduling.tla` models foreground pass preemption via `RequestPass` -> `DrainLane*` -> `FinishDrainLanes` -> `PassRunStep*` -> `EndPass`, and `Request::CatchUpGroup` fits that exact contract with no model change required:
     - **Exclusive lane preemption & bounded termination.** `serve_request` cancels and drains all active background lanes (`drain_lanes`) before running `RecoveryRunner::catch_up_group` synchronously on the single runner task, so `AtMostOneLanePerRelay` and `InFlightLanesEventuallyDrain` hold. The catch-up loop is strictly bounded by `bound.deadline` (established at API entry and clamped to `[1 ms, 30 s]`) and `bound.stop`, guaranteeing `EndPass` (`PassPreemptionEventuallyCompletes`). Post-pass convergence settlement (`settle_group_convergence_within`) passes a yield signal driven by `bound.deadline`, `bound.stop`, and runtime shutdown so dispensable secondary relay retries yield promptly, while mandatory below-quorum / MLS confirmation follows the existing convergence boundary.
     - **Reconnect probes & cooldowns.** Each catch-up quantum calls `LaneContext::execute_catch_up` with `LaneMeta { probe_since: None, heard_retry: false, .. }`. Bypassing an active relay cooldown for the target group's routes matches `CooldownExpires(r)` followed by `PassRunStep*`: it never arms or spends a background reconnect-probe marker on failure, settles through `settle_recovery_unit_foreground` so an already-cooling relay's `cooldown_step` and `cooldown_until_seconds` are preserved on failure rather than escalated by repeated foreground taps, and settles the outage spell / clears any marker only when the relay answers (`FinishLaneAnswered` / `PassRunStepAnswered`), preserving `AtMostOneProbePerSpellWithoutConnectivityRefresh` and `NoStaleConnectivityGenClobber`.
     - **Single-group isolation, ordinary frontier, & visit-budget preservation.** `serve_request` drops only `Some(group_id)` from `self.windows` (never `self.windows.clear()`), `prepare_group_catch_up` excludes non-probing `Broken` relays and un-covers only `group_id`'s selected relays via `uncover_recovery_epoch_gap_for_catch_up_scoped` (with `probe_on_uncover_tx` filtered to the selected relays) without mutating `visits`, `in_progress`, `next_retry_at_seconds`, `visit_until_seconds`, or `exhausted` (so repeated caller catch-ups never consume the automatic epoch-gap visit budget or park the gap), foreground attempts use `begin_recovery_unit_attempt_foreground` and zero byte charges (`charged_bytes = 0`) so catch-up never trips the shared `account_recovery_budget` attempt or byte breaker and uses discovered NIP-11 caps only for the target unit without calling relay-wide `record_recovery_relay_caps`, catch-up debt turns use `scoped_debt_turn` (running `prepare_scoped_group_housekeeping` only for `group_id` without account-wide retirements), target-only admission preserves the ordinary `group.frontier()` invariant (slow relays cut by sibling fairness stay on the frontier in `cut_units` and are retried with the remaining budget rather than skipped, and target-only admission failures hold only `group_id` without tripping account-wide `admission.paused_until`), convergence settlement skips account-wide invite/auto-recovery maintenance (`advance_convergence_pass_for_catch_up`), and `clear_recovery_route_pacing_and_budget_for_routes` clears route pacing only for `group_id`'s routes, leaving unrelated groups' debt, broken/saturated units, and windows untouched.

| Model action / state | Production owner | Corresponding Rust tests |
| --- | --- | --- |
| `SpawnBackgroundLane`, `laneCount`, `laneProbeSince`, `laneConnGen` | `RecoveryRunner::plan_background_lanes`, `build_lane_request`, `select::pick_many` (`crates/marmot-app/src/client/history_recovery/recovery_runner.rs:1868-1886, 2235-2263`; `select.rs:682-845`) | `recovery_runner_per_relay_lanes_isolate_stalled_relay_and_serialize_same_relay`, `recovery_runner_partial_lane_fill_wakes_due_relay_while_slow_lane_is_in_flight`, `recovery_runner_concurrent_lanes_do_not_deadlock_on_bounded_turn_channel` |
| `SignalConnectivityRestored`, `TakeConnectivityRestored`, `seenConnGen` | `RecoveryRunnerHandle::connectivity_restored`, `RecoveryRunner::take_connectivity_restored`, `Memory::connectivity_restored` (`recovery_runner.rs:564, 2374-2381`; `select.rs:216-220`) | `recovery_runner_connectivity_restored_refreshes_reconnect_probe_allowance`, `recovery_runner_connectivity_restored_preserves_armed_reconnect_probe`, `connectivity_restored_wakes_idle_recovery_runner` |
| `RelayReconnectSignal`, `TakeReconnect`, `queuedReconnect` | `RecoveryRunnerHandle::relay_reconnected`, `take_reconnects_with_lanes`, `record_reconnected_relay`, `Memory::relay_reconnected`, `record_recovery_relay_reconnected` (`recovery_runner.rs:552, 2420-2549`; `select.rs:235-269`; `recovery_units.rs:2102-2121`) | `recovery_runner_unanswered_reconnect_probe_is_spent_and_does_not_spin`, `recovery_runner_connectivity_restored_refreshes_reconnect_probe_allowance` |
| `FinishLaneAnswered`, `FinishLaneUnreachable`, `FinishLaneRateLimited`, `CooldownExpires` | `RecoveryRunner::apply_lane_outcome`, `finish_background_lane`, `Memory::spend_reconnect_probe`, `Memory::settle_reconnect_probe`, `relay_cool_down_tx`, `relay_answered_tx` (`recovery_runner.rs:1888-1966`; `select.rs:298-314`; `recovery_units.rs:1107-1209`) | `recovery_runner_unanswered_reconnect_probe_is_spent_and_does_not_spin`, `recovery_runner_connectivity_restored_refreshes_reconnect_probe_allowance` |
| `RequestPass`, `DrainLaneCancelled`, `DrainLaneAnswered`, `FinishDrainLanes`, `PassRunStepAnswered`, `PassRunStepCooldown`, `EndPass` | `RecoveryRunner::run` (`passes.try_recv` / `passes.recv`), `drain_lanes`, `run_pass_within`, `step_within`, `catch_up_group` (`recovery_runner.rs:1968-2008, 2059-2068, 2315-2370`; `recovery_runner/catch_up.rs`) | `recovery_runner_concurrent_lanes_do_not_deadlock_on_bounded_turn_channel`, `recovery_runner_reads_a_pass_cut_during_a_rate_limit_as_preempted`, `catch_up_group_bypasses_all_backoffs_only_for_target_group_and_preserves_unrelated_window` |

### Reproduce the lane-scheduling checks

```sh
just _tla-tools
python3 formal/liveness/verify_recovery_lane_scheduling.py --out target/recovery-lane-scheduling
```

Both `verify_inbound_recovery.py` and `verify_recovery_lane_scheduling.py` run in `just tla-liveness` (and therefore in `just convergence-verification-ci`).

## Roster key-binding, Device-Group Move, and `UnlinkedPublishGate`

`RosterKeyBinding.tla` is a bounded model of MDK's device-roster key-binding validator (`marmot#521`), Device-Group Move trust cutover, foreign-key-stripped rejection carry (`marmot#520`), post-Made destination undo unlinking (`mdk#3011`), and per-account `UnlinkedPublishGate` fail-closed recovery and `SIGN_OUT_STEP` isolation (`mdk#2628` D67, `mdk#3801`), checked by `formal/liveness/verify_roster_key_binding.py` in `just tla-liveness`.

### Domain and claims

The reviewed production Rust correspondence revision is `292b59d086667a655d96380c04392173b6936818`.

There are two active roster slots (slot 1 = founder with key 1; slot 2 = linking/moving device with key 2), a previously removed third slot in `"orig"` carrying `OrigRemovedKey = 1` that Device-Group Move carries into `"dest"`, abstract signature keys `Keys = {0, 1, 2}` (`0` = absent/none), two device groups (`"orig"` and `"dest"`), at most one add-remove lifecycle for slot 2 (`everAdded2`), at most one process crash (`crashUsed`), and at most one transient storage lookup error (`transientErrUsed`). Failed-link undo vs. real unlink classification is derived directly from roster and move provenance (`IsFailedLinkUndo == storedRemoved /\ trustedGroup = "orig" /\ rejected2Reason = "none" /\ ~accountUnlinked`, matching `AppClient::removal_undid_failed_link` in `device_pairing/live.rs:2528-2570`): a failed-link undo drops the slot entry without writing a `removed` record, whereas a real unlink writes a `removed` record and any post-Made destination removal (`CommitRemoveInDestAfterMade`) always counts as a real unlink even with no `removed` record. Durable SQLite / `account.json` fields (`leaf2`, `roster2`, `bound2`, `rejected2Reason`, `rejected2Key`, `movePhase`, `trustedGroup`, `destFirstCommit`, `destCarriedRejected`, `destCarriedKey`, `storedRemoved`, `accountUnlinked`) survive crashes; volatile in-memory `AccountPublishStop` and `SIGN_OUT_STEP` fields (`gateChecked`, `gateExplicitStop`, `gateStop`, `gatePendingRecheck`, `signOutStepActive`) reset on crash. `publishedOrdinaryAfterUnlink` is a safety monitor; `publishedOrdinarySuccess`, `publishedSignOutStep`, and the `TrackWitnesses`-gated latches (`saw*`) are reachability monitors (`TrackWitnesses = FALSE` in fair/unfair/mutant runs, `TRUE` in `witness-*` runs).

- **Safety invariants (`RosterKeyBinding.fair.cfg`, 693 distinct states / 2,480 generated):**
  - `LeafKeyMatchesRoster`: slot 2's active MLS leaf signature key and keyed roster entry always agree (`leaf2 = roster2`) — rejecting non-inline new slots, added leaves without an inline keyed entry, and keyed-entry removals that leave the leaf present.
  - `SlotKeyImmutable`: once slot 2 is bound to a signature key (`bound2`), neither its leaf nor its roster entry ever mutates to a different key.
  - `RemovedRecordPreservesSlotKey`: any rejected-slot record carrying a `tag_signature_key` has reason `Removed` and keeps only its own slot's bound key (rejecting keys attached to `NotMe` or foreign/unkeyed slots).
  - `MoveTrustCutRequiresMade`: Device-Group Move keeps trust on `"orig"` through `Waiting`, `Joined`, and `Failed`, cutting trust to `"dest"` if and only if the move reaches `Made` / `Finished`.
  - `MoveMadeRequiresFirstCommit`: `CommitMoveMade` never reaches `Made` / `Finished` without selected first-own destination Commit proof (`destFirstCommit`).
  - `CarriedRejectionStripsForeignKey`: carrying the keyed source rejection (`OrigRemovedKey = 1`) from `"orig"` into `"dest"` (independently of old-group cleanup, in either `Made` or `Finished`) strips `tag_signature_key = None` (`destCarriedKey = 0`, `marmot#520`).
  - `NoOrdinaryPublishAfterUnlink`: no ordinary account publish ever succeeds once the device is unlinked — including concurrently while a scoped `SIGN_OUT_STEP` publish is active (`AttemptOrdinaryPublish` is enabled concurrently without a `~signOutStepActive` guard), after a post-Made destination undo (`CommitRemoveInDestAfterMade`), or across a crash between durable engine `group.removed` (`storedRemoved`) and durable `account.json` (`accountUnlinked`).
  - `TransientErrorFailsClosed`: while a transient storage lookup failure leaves `gatePendingRecheck = TRUE`, the shared stop stays closed (`gateStop = TRUE`) and unresolved (`~gateChecked`).
  - `ExplicitStopRequiresReason`: `gateExplicitStop` is set only when backed by durable `accountUnlinked` or `storedRemoved`.
  - `FailedLinkUndoNeverLiftsRealUnlink`: `lift_failed_link_publish_stop` (D40) never clears a real post-link unlink or a post-Made destination undo (`RealUnlinked => (~gateChecked \/ gateStop)`).
- **Liveness properties (weak fairness under `FairRun = TRUE`, violated under `FairRun = FALSE`):**
  - `TransientGateEventuallyResolves`: once a transient storage error clears, an already-handed-out `UnlinkedPublishGate` in `gatePendingRecheck` eventually resolves cleanly instead of staying permanently bricked (`mdk#3801`).
  - `MoveEventuallyResolves`: every started Device-Group Move (`Waiting`, `Joined`, or `Made`) eventually finishes cleanup (`Finished`) or fails cleanly (`Failed`), unless the account is unlinked for real. `WF_vars(FailMoveBeforeMade)` abstracts finite Welcome-wait expiry (`WELCOME_WAIT_SECS`) or destination-group failure/terminal state before `Made`.
  - `MoveCarryEventuallySettles`: once a move reaches `Made` (including after cleanup transitions `movePhase` to `Finished`), carried rejections eventually settle unless the account is unlinked for real.
  - `CrashEventuallyRecovers`: a crashed process eventually restarts.
- **Sensitivity mutants and witnesses (`verify_roster_key_binding.py`, 31 cases):** 1 positive run, 1 unfair counterexample, 20 defect mutants (17 safety: `add-leaf-without-inline-entry`, `standalone-set-new-slot`, `remove-entry-keeps-leaf`, `mutate-leaf-key`, `mutate-roster-key`, `not-me-record-attaches-key`, `removed-record-foreign-key`, `move-cuts-trust-on-join`, `move-made-without-first-commit`, `move-carries-foreign-key`, `publish-ignores-stop`, `sign-out-step-lifts-shared-stop`, `ordinary-publish-inherits-sign-out-bypass`, `restart-ignores-stored-removal`, `transient-error-fails-open`, `lift-stop-clears-real-unlink`, `dest-undo-after-made-lifts-stop`; 3 temporal liveness: `transient-gate-no-recheck-liveness`, `move-no-cleanup-liveness`, `move-no-carry-liveness`) and 9 reachability witnesses (`inline-add-and-remove`, `move-made-and-finished`, `finished-with-pending-carry`, `move-failed-keeps-orig`, `crash-between-removal-and-mark`, `transient-error-recovery`, `sign-out-step-publish`, `failed-link-undo-lifted`, `dest-undo-after-made-unlinked`).

### Implementation correspondence and limits

These are corresponding production owners and Rust regression tests, not a mechanically checked refinement proof. Multi-leaf/multi-slot rosters beyond two active slots plus one removed source slot, OpenMLS cryptographic signature verification, sibling-guidance UI dismissal, `small_state` bootstrap contents, and multi-threaded `Arc<Mutex<PublishStopState>>` memory-ordering details are abstracted out and owned by the Rust unit/integration tests below. `CarriedRejectionStripsForeignKey` and `MoveMadeRequiresFirstCommit` include single-action guard-regression coverage on `CarryRejectionToDest` and `CommitMoveMade`, while `LeafKeyMatchesRoster`, `SlotKeyImmutable`, `RemovedRecordPreservesSlotKey`, `MoveTrustCutRequiresMade`, `NoOrdinaryPublishAfterUnlink`, `TransientErrorFailsClosed`, and `FailedLinkUndoNeverLiftsRealUnlink` span multiple actions and crash/restart boundaries.

| Model action / state | Production owner | Corresponding Rust tests |
| --- | --- | --- |
| `CommitAddInline`, `StandaloneSetDeviceExisting`, `CommitLeafUpdate`, `CommitRemoveInlineAsUnlink`, `CommitRemoveInlineAsFailedLinkUndo`, `CommitSetRejectedNotMe`, `CommitRefreshRemovedRecord` | `validate_commit`, `validate_standalone_update`, `validate_standalone_leaf_update`, `validate_operations` (`crates/cgka-engine/src/roster_key_binding.rs`), `removal_undid_failed_link` (`crates/marmot-app/src/client/device_pairing/live.rs`) | `receivers_hold_a_device_group_commit_to_key_binding` (`crates/cgka-engine/tests/engine/account_devices/device_roster.rs`), `set_rejected_slot_with_key_keeps_existing_removed_slot_key_only` (`crates/cgka-engine/src/roster_key_binding.rs`) |
| `StartMove`, `JoinDestMove`, `DestFirstCommit`, `CommitMoveMade`, `CarryRejectionToDest`, `FinishMoveCleanup`, `FailMoveBeforeMade`, `CommitRemoveInDestAfterMade` | `AppClient::record_confirmed_device_link` (`crates/marmot-app/src/client/device_group.rs`), `AppClient::drive_device_group_moves` / `carry_move_rejections` / `old_group_settled` (`crates/marmot-app/src/client/device_group_moves.rs`), `accept_welcome` / `commit_device_group_move_made` (`crates/storage-sqlite/src/cross/device_group_moves.rs`) | `move_join_and_made_bookkeeping_are_atomic` (`crates/storage-sqlite/src/cross/device_group_moves.rs`), `a_move_keeps_old_trust_until_made_and_retries_its_atomic_cut_after_reopen`, `a_destination_undo_after_made_unlinks_the_moved_device`, `a_failed_move_forgets_only_the_destination_without_restoring_old_trust` (`crates/marmot-app/src/tests/device_pairing/device_group_moves.rs`) |
| `MarkAccountUnlinked`, `ResolvePublishStop`, `RetryGatePublish`, `NoteNoStoredRemovalLive`, `LiftFailedLinkPublishStop`, `AttemptOrdinaryPublish`, `AttemptOrdinaryPublishRefused`, `BeginSignOutStep`, `AttemptSignOutStepPublish`, `EndSignOutStep`, `Crash`, `Restart` | `AppClient::mark_device_unlinked` (`crates/marmot-app/src/client/device_group.rs`), `MarmotApp::resolve_publish_stop_entry`, `note_no_stored_device_group_removal`, `lift_failed_link_publish_stop`, `publish_as_sign_out_step`, `UnlinkedPublishGate` (`crates/marmot-app/src/unlinked_publish_gate.rs`) | `a_batch_is_refused_whole_while_the_stop_lifts`, `publish_gate_recovers_after_transient_error_and_caches_resolved_state`, `same_publisher_recovers_on_retry_and_clean_removal_probe_after_transient_error` (`crates/marmot-app/src/unlinked_publish_gate.rs`) |

### Reproduce the roster key-binding checks

```sh
just _tla-tools
python3 formal/liveness/verify_roster_key_binding.py --out target/roster-key-binding
```

## Backup condemnation, 7-day writer takeover, and restore safety

`BackupCondemnation.tla` is a bounded model of MDK's daily backup writer condemnation and Blossom deletion ledger, pointer publication vs. post-publish run-ledger completion, 7-day quiet-writer and immediate gone-writer takeover, and manual history-only backup restore safety (`crates/marmot-app/src/client/{backup_writer,backup_restore}.rs`, `crates/storage-sqlite/src/app/backup_ledger.rs`), checked by `formal/liveness/verify_backup_condemnation.py` in `just tla-liveness`.

### Domain and claims

The reviewed production Rust correspondence revision is `292b59d086667a655d96380c04392173b6936818`.

There are two devices (`Devices = {1, 2}`, device 1 initial writer and device 2 non-writer sibling), two recovery keys (`Keys = {1, 2}`, modeling at most one word rotation `1 -> 2`), two backups (`Backups = {1, 2}`, backup 1 initially live/listed under key 1 and backup 2 the replacement run), authoritative complete pointer state (`fullPointerListed`) versus partial-relay discovery (`relaysPartial`), per-backup condemnation and 1-hour grace generations (`condemnGen[b]`, `graceGen[b] \in 0..(MaxFaults + 1)`, i.e. `0..3` without saturation so every fresh condemnation including a third condemnation after combined publish-refusal and crash requires a new grace advance), per-backup 7-day delete retry window (`deleteWindowElapsed[b]`), 7-day quiet-writer predicate (`quietWeekElapsed`), separate pointer relay acceptance (`PublishPointerAccepted`) and durable ledger completion (`FinishBackupRunLedger`) exposing the crash window settled by `settle_runs` (`settleListed`), up to `MaxFaults = 2` injected faults per trace across crash, partial-relay outage, pointer publish refusal, and signer delete refusal, and at most one manual restore serialized with `BackupPass` on the account worker's media lane (scoped to pre-takeover/pre-rotation idle state while exercising both `{1}` and `{2}` pointers). Durable SQLite / relay / Blossom state survives crashes; volatile in-flight `BackupPass` state and ephemeral `RestoreJob` secrets wipe on crash. `everDeleted`, `deletedByKey`, `takeoverReason`, `publishedStalePointer`, `forgotWhileSignerStopped`, and `importedWhileNonMember` are safety monitors; `TrackWitnesses`-gated `saw*` latches are reachability monitors (`TrackWitnesses = FALSE` in fair/unfair/mutant runs, `TRUE` in `witness-*` runs).

- **Safety invariants (`BackupCondemnation.fair.cfg`, 213,103 distinct states / 423,274 generated):**
  - `NoDeleteWhileListed`: no blob listed in the authoritative account pointer (`fullPointerListed`) is ever deleted — covering both direct listed-blob checks and refusal of writer passes on incomplete relay discovery.
  - `CondemnedBackupNeverResurrects`: once a condemned backup's blob is deleted on Blossom (`everDeleted`), it never resurrects to `"present"` or re-enters `fullPointerListed`.
  - `NoDeleteBeforeGrace`: no condemned blob is deleted before its current condemnation generation's 1-hour `DELETE_AFTER_SECS` grace period elapses (`GraceReady(b) == condemnGen[b] > 0 /\ graceGen[b] = condemnGen[b]`), rejecting both premature first-condemnation deletes and stale-grace reuse after re-listing and re-condemnation.
  - `NoCrossKeyDelete`: a backup pass deletes only blobs condemned under its own recovery key (`deletedByKey[b] = condemnedKey[b]`), while `forget_backups_except` drops foreign-key rows without deleting foreign blobs.
  - `NoPublishAfterRoleOrKeyChange`: `finish_backup_pass` never publishes a pointer built under a stale key or after another device took over writing.
  - `TakeoverRequiresGoneOrQuietWeek`: writer takeover advances `writerEpoch` monotonically (`0 -> 1`) only when the prior writer is leaving/gone (`take_over_from_a_gone_writer`) or after a full 7-day quiet week since first observation (`take_over_a_quiet_writer`, reset on recovery-key rotation).
  - `SkippedDeletePreservedPastWindow`: a condemned blob whose delete was skipped because the signer declined/did not answer (`signerStopped`) is never forgotten merely because the 7-day `DELETE_FOR_SECS` retry window elapsed.
  - `NoImportWithoutCurrentMembership`: manual backup restore never imports a history bundle if this device loses its active own MLS leaf before fetch (`discovering`) or before apply (`restoring`).
  - `NoCatalogPruneOnPartialDiscovery`: incomplete relay discovery during manual restore never prunes the pre-existing private archive catalog (`~restoreDiscoveryComplete => 1 \in restoreCatalog`), even after `fullPointerListed` has already moved to `{2}`.
  - `RestoreSecretsClearedWhenInactive`: ephemeral restore words and archive keys are cleared immediately when restore reaches `idle`, `complete`, `partial`, `unavailable`, or `cancelled` (including on crash).
  - `PartialDiscoveryNeverComplete`: manual restore reports `Complete` only after complete relay discovery with zero skipped bundles.
- **Liveness properties (strong fairness for `TakeOverGoneWriter` and `TakeOverQuietWriter` across repeated pass activity, weak fairness for local progress under `FairRun = TRUE`, violated under `FairRun = FALSE`):**
  - `GoneWriterEventuallyTakenOver`: a leaving/gone writer is eventually taken over by its sibling.
  - `QuietWriterEventuallyTakenOverOrRefreshed`: a writer quiet for 7 days is eventually taken over unless a fresh backup or recovery-key rotation refreshes its week.
  - `CondemnedEventuallySettles`: assuming pointer relays eventually recover from transient partial outages (`WF_vars(ClearRelaysPartial)`) and time crosses the 1-hour grace and 7-day retry bounds, every condemned blob eventually settles (deleted on Blossom, forgotten when re-listed, retired after its 7-day server-failure retry window, or forgotten without deletion after recovery-key rotation).
  - `RestoreEventuallyTerminates`: every started manual restore eventually reaches a terminal phase and drops its ephemeral secrets.
  - `CrashEventuallyRecovers`: a crashed process eventually restarts.
- **Sensitivity mutants and witnesses (`verify_backup_condemnation.py`, 31 cases):** 1 positive run, 1 unfair counterexample, 16 defect mutants (13 safety: `delete-listed-blob`, `partial-discovery-allows-writer`, `resurrect-deleted-backup`, `delete-before-grace`, `stale-grace-on-recondemn`, `cross-key-delete`, `publish-after-key-or-role-change`, `takeover-before-quiet-week`, `forget-skipped-delete-past-week`, `restore-imports-non-member`, `partial-discovery-prunes-catalog`, `restore-leaks-secrets-on-finish`, `partial-discovery-claims-complete`; 3 temporal liveness: `no-gone-takeover-liveness`, `no-quiet-takeover-liveness`, `no-condemned-delete-liveness`) and 13 reachability witnesses (`replacement-and-condemned-delete`, `re-listed-not-deleted`, `re-list-re-condemn-and-delete`, `third-condemnation-and-delete`, `partial-blocked-writer`, `signer-stopped-kept-past-week`, `mid-pass-key-rotation-abandon`, `gone-takeover`, `quiet-week-takeover`, `restore-partial-catalog-kept`, `restore-skipped-lost-member`, `headless-crash-abandon`, `crash-before-finish-run-settled`).

### Implementation correspondence and limits

These are corresponding production owners and Rust regression tests, not a mechanically checked refinement proof. Numeric NIP-01 `created_at` clock-skew arithmetic (`MAX_POINTER_FUTURE_SKEW_SECS`, `replaceable_record_floors`), multi-backup retention-tier math (`backup_archive::retain`), AEAD/BIP-39 cryptography, `ReInit` lineage graph traversal, exponential retry backoff curves (`pass_retry_at`, `delete_retry_at`), the 24-hour `publish_until` (`REPUBLISH_FOR_SECS`) abandonment of a current writer's own unpublished run in `settle_runs` (owned by `a_run_that_never_counts_is_deleted_later`, while former-writer abandonment `passWriter # 1` and headless-run crash abandonment are modeled directly), and concurrent restore/takeover interleavings are abstracted out and owned by the Rust unit/integration tests below. `NoPublishAfterRoleOrKeyChange`, `SkippedDeletePreservedPastWindow`, `NoImportWithoutCurrentMembership`, and `PartialDiscoveryNeverComplete` test single-action guard regressions at settlement/import checkpoints, while `NoDeleteWhileListed`, `CondemnedBackupNeverResurrects`, `NoDeleteBeforeGrace`, `NoCrossKeyDelete`, `TakeoverRequiresGoneOrQuietWeek`, `NoCatalogPruneOnPartialDiscovery`, and `RestoreSecretsClearedWhenInactive` span multi-step pass, re-condemnation, key-rotation, crash/restart, and restore boundaries.

| Model action / state | Production owner | Corresponding Rust tests |
| --- | --- | --- |
| `PreparePass`, `FetchPointerComplete`, `FetchPointerPartialRefused`, `WriteBackupUploadBlob`, `WriteBackupRecordHeadAndCondemn`, `RepublishPendingRun`, `PublishPointerAccepted`, `FinishBackupRunLedger`, `FinishPassPublishFailed`, `FinishPassAbandonRoleOrKeyChanged` | `AppClient::prepare_backup_pass`, `read_backup_pointer`, `BackupPass::write_backup`, `listing`, `settle_runs`, `AppClient::finish_backup_pass` / `settle_backup_pass` (`crates/marmot-app/src/client/backup_writer.rs`), `begin_backup_run` / `finish_backup_run` / `abandon_backup_run` / `forget_backups_except` (`crates/storage-sqlite/src/app/backup_ledger.rs`) | `the_writer_lists_its_backup_once_a_relay_accepts_the_pointer`, `a_backup_whose_pointer_no_relay_accepts_goes_out_again`, `a_run_that_never_counts_is_deleted_later`, `partial_relay_discovery_never_condemns_deletes_or_truncates_pointer`, `new_words_mid_pass_abandon_the_run_before_its_pointer`, `a_former_writer_abandons_its_unlisted_run` (`crates/marmot-app/src/tests/device_group/backup_writer.rs`) |
| `AdvanceGrace`, `AdvanceDeleteWindow`, `ForgetReListedCondemnedBlob`, `DeleteCondemnedBlobSuccess`, `DeleteCondemnedBlobSignerStops`, `ExpireCondemnedBlobAfterWeek` | `BackupPass::delete_condemned` (`backup_writer.rs`), `condemn_backup_blobs` / `due_condemned_backup_blobs` / `defer_condemned_backup_blob` / `forget_condemned_backup_blob` (`backup_ledger.rs`) | `a_dropped_backup_is_deleted_later_unless_the_pointer_lists_it_again`, `an_unanswered_signer_stops_the_deletes_of_a_pass`, `a_skipped_delete_is_kept_past_its_week`, `a_declined_delete_neither_blocks_the_backup_nor_asks_again` (`crates/marmot-app/src/tests/device_group/backup_writer.rs`) |
| `MarkWriterLeaving`, `NoteWriter`, `AdvanceQuietWeek`, `TakeOverGoneWriter`, `TakeOverQuietWriter`, `RotateRecoveryKey` | `AppClient::take_over_a_quiet_writer`, `drive_backup_takeover`, `take_over_from_a_gone_writer`, `take_over_backups` (`backup_writer.rs`), `note_backup_writer` (`backup_ledger.rs`) | `a_sibling_takes_over_a_quiet_or_leaving_writer`, `a_writer_named_again_gets_a_fresh_week` (`crates/marmot-app/src/tests/device_group/backup_writer.rs`) |
| `BeginRestore`, `FinishRestoreDiscoveryComplete`, `FinishRestoreDiscoveryPartialWithPointer`, `FinishRestoreDiscoveryUnavailable`, `FinishRestoreBlobImport`, `FinishRestoreBlobSkipNonMember`, `CancelRestore`, `LoseChatMembership` | `AppClient::begin_backup_restore`, `prepare_backup_restore`, `finish_backup_restore`, `cancel_backup_restore`, `restore_chat_is_member` (`crates/marmot-app/src/client/backup_restore.rs`), `retain_backup_restore_archives` (`crates/storage-sqlite/src/app/backup_restore.rs`) | `incomplete_backup_pointer_views_preserve_the_private_catalog_and_report_partial`, `backup_restore_imports_only_current_memberships_and_catalog_survives_a_later_join`, `losing_own_leaf_before_fetch_or_before_apply_prevents_backup_history`, `manual_backup_restore_cancels_and_closes_while_a_blob_is_held` (`crates/marmot-app/src/tests/device_group/backup_restore.rs`) |

### Reproduce the backup condemnation checks

```sh
just _tla-tools
python3 formal/liveness/verify_backup_condemnation.py --out target/backup-condemnation
```

`verify_roster_key_binding.py` and `verify_backup_condemnation.py` both run in `just tla-liveness` (and therefore in `just convergence-verification-ci`).

## Sibling chat recovery (`KIND_SIBLING_RECOVERY = 479`)

`SiblingRecovery.tla` is a bounded model of MDK's Sibling Chat Recovery state machine (`mdk#5252`), aligned to the adopted protocol specification `marmot-protocol/marmot#574` ([`36b695e6cf2ed2b45e6aebae0ab384e34c6bfd5e`](https://github.com/marmot-protocol/marmot/blob/36b695e6cf2ed2b45e6aebae0ab384e34c6bfd5e/features/sibling-recovery.md), `features/sibling-recovery.md`, `KIND_SIBLING_RECOVERY = 479`), and checked by `formal/liveness/verify_sibling_recovery.py` in `just tla-liveness`. It models the strict four-message handshake (`probe -> offer -> grant -> recovery_welcome`), D72 `kind 461` structural isolation, probe-time durable baseline continuity and pre-grant consent, durable coordinator `(probe, offer)` context with actual-parent corroboration recheck and durable refusal, Welcome corroboration downgrade guards across all paths, separate `grant.expires_at` staging expiry vs `Lifetime.not_after` / `available_until` Welcome eligibility, cancellation without key deletion, timeout supersession with carried-forward retained signer public pairs across chained supersessions, Commit-first covered vs unrelated removal, withdrawn held carriers vs post-install withdrawals, all three post-grant `Disbanding` / `Leaving` / `Reinitializing` gate outcomes, single-winner selection, already-converged spam refusal, removed-leaf non-resurrection, crash/restart durability, and conditional liveness.

### Domain and claims

The protocol contract targeted by this model is `marmot#574` at `36b695e6cf2ed2b45e6aebae0ab384e34c6bfd5e`. All rows in the correspondence table below are implemented in Rust (`mdk#5252` Waves 1–2B); UniFFI/C ABI/CLI command surface exposure for the new pre-grant consent commands is tracked in Wave 3.

There is one requester device (`TargetGroup = 1`, `copyState \in {"usable", "unrecoverable", "removed"}`, initial stalled `(epoch = 1, branch = "fork")`, `localClean \in BOOLEAN` representing local assurance of no uncorroborated local changes on a usable copy, `chatSignerAlive \in BOOLEAN`, durable `localBaseline \in {1, 2}` bound into `probeBaseline` at probe time and never reset on grant or restart), two sibling devices (`Siblings = {1, 2}`, initialized from 18 canonical non-redundant configurations covering every asymmetric tie-break, race, mixed reply, pre-grant consent reason, quiet `Unrecoverable` chat with `epoch = null`, static removed leaf, offline sibling, and `removed` copy; with dynamic mid-episode `RemoveRequesterLeaf`, `CoordinatorSwitchToUncorrob`, `CoordinatorLoseOfferContext`, `CoordinatorRegainCorrob`, and explicit `CloseSettleWindow`), up to `MaxEpisodes = 2` probe episodes, up to `MaxGrantId = 3` grant generations (supporting chained timeout supersession `A -> B -> C` with `supersedeUsed \in 0..2`), at most one process crash (`crashUsed`), at most `MaxFaults = 2` optional episode-1 disruptions (`BreakLocalBaseline` for both intervening commit and same-epoch send, `StartPostGrantGate` for `disbanding`/`leaving`/`reinitializing`, `CancelGrant`, `ExpireGrantStaging`, `DeliverDowngradedWelcome`, `HoldWelcomeCarrier`, `DeliverUnrelatedRemoval`, `ExpirePreGrantOffer`, `CoordinatorSwitchToUncorrob`, `CoordinatorLoseOfferContext`, `RemoveRequesterLeaf`), at most one episode-killing fault (`epKillUsed`) so a persistent healthy corroborated sibling fits within `MaxEpisodes = 2`, unsolicited `kind 461` arrivals (`ReceiveUnsolicited461`), replayed `kind 479` arrivals (`ReplayEmittedWelcome`), and single-field mismatched `kind 479` arrivals (`ReceiveMismatched479` across `group`, `req_id`, `coord_slot`, `kp_ref`, `reinit_psk`, and `wrong_signer`). Durable requester state (`copyState`, `localBaseline`, `probeBaseline`, `probeCopyState`, `episode`, `attemptsUsed`, `epPhase`, `leafRemoved`, `localGate`, `gateOutcome`, `chosenOffer*`, `activeGrant*` including distinct `activeGrantAuto` and `activeGrantConfirmed`, `livePrivKeys`, `retainedPairs`, `supersededGrants`, `consumedGrants`, `pendingInstall*`), durable coordinator state (`coordCtx*`, `coordRefusedEp`), and wire state survive crashes; volatile in-memory probe settle state (`sibOffer`, `settleClosed`) resets on crash and when leaving `"probing"`. `replacedUsableVia461`, `usableReplacedWithoutValidGrant`, `badPreGrantAuto`, `badInstallConsent`, `badCoordStaging`, `badSupersession`, `badCommitFirstOrRemoval`, `badWithdrawnCarrier`, `badPostGrantGate`, `grantsIssuedNoSupersedeInEp`, `commitsInEpNoSupersede`, `commitsPerGrant`, `committedWhileConverged`, `committedWithoutLeaf`, `maxAttemptsSeen`, `wasExhausted`, `maxLocalBaselineSeen`, `trueBaselineBroken`, `everRefusedEp`, `everHealed`, `expectedRetainedPairs`, `chosenOfferExpiredLatch`, `grantKpExpiredLatch`, `corrobMissedWindow`, and `downgradedWelcomeSeen` are specification monitors never read by enabling guards; `TrackWitnesses`-gated `saw*` latches are reachability monitors (`TrackWitnesses = FALSE` in fair/unfair/mutant runs, `TRUE` in `witness-*` runs).

- **Safety invariants (`SiblingRecovery.fair.cfg`, 113,641 distinct states / 536,368 generated):**
  - `NoUnsolicitedUsableReplace`: D72 structural isolation — an unsolicited `kind 461` (`SiblingWelcome`) never replaces an active `"usable"` copy (only `"removed"` or `"unrecoverable"` copies without an active gate auto-install `461`).
  - `UsableReplaceRequiresMatchingGrant`: replacing a copy via `kind 479` (`recovery_welcome`) requires an active, unconsumed, non-superseded, non-KP-expired durable grant matching `(group_id, request_id, coordinator_slot, key_package_ref)` with valid signer and no `ReInit` resumption PSK, with `Lifetime.not_after` expiry and baseline preserved across restart and rechecked on `UserConfirmInstall`; discarding an unused grant never deletes a shared active chat signing key while the old leaf remains present.
  - `PreGrantConsentEnforced`: on a `usable` (`Stable`) copy, automatic `grant` issuance (both initial `AutoIssueGrant` and timeout `SupersedeGrant`) requires intact probe-time baseline (no intervening commit or same-epoch send), `offer.epoch > probe.epoch`, `offer.corroborated_by_other_account == TRUE`, `localClean == TRUE`, and no active gate or removal; otherwise explicit user confirmation (`UserConfirmGrant` or confirmed `SupersedeGrant`) is required before signing (and `UserConfirmGrant` never bypasses offer expiry across crash/restart).
  - `InstallConsentAndDowngradeEnforced`: automatic installation requires a genuinely auto-authorized or user-confirmed uncancelled grant, intact probe-time baseline (never reset on grant or restart; Commit-first exception applies solely to the active grant's own matching Commit), no active gate, no retained-pair removal, no `offer -> recovery_welcome` corroboration downgrade on any path (automatic grant, pre-confirmed grant, or Commit-first delivery), and for automatic usable-copy grants continued ahead/corroborated/clean assurance; otherwise fresh explicit `UserConfirmInstall` is required.
  - `CoordinatorRecheckAndRefusalDurable`: coordinator never stages after `grant.expires_at`, without durable `(probe, offer)` context, after durable refusal (`coordRefusedEp`, surviving crash/restart and later branch recovery on replay), or when a usable-copy corroborated offer's actual Commit parent is now uncorroborated.
  - `SupersessionSafety`: timeout supersession occurs only after `grant.expires_at` before observing matching Commit or Welcome, requires explicit user confirmation when the old grant retained the signer (or when `newCoord` does not satisfy automatic pre-grant consent), durably carries forward every public `(coordinator_key_hash, key_package_ref)` pair across chained supersessions (`A -> B -> C`) and restarts (checked against the independent `expectedRetainedPairs` ledger, refusing supersession if retention fails), deletes unused superseded private keys, and never installs any superseded Welcome.
  - `CommitFirstAndRemovalSafety`: Commit-first removals covered by the active grant or a carried-forward retained pair preserve `active_grant` and its private keys (verified on post-state) across restart and `grant.expires_at` (with retained-pair removals requiring fresh confirmation), `CancelGrant` and `ExpireGrantStaging` never delete active private keys, and any unrelated removal immediately discards `active_grant`, unused private keys, and `retainedPairs`.
  - `WithdrawnCarrierSafety`: withdrawing an unconsumed held `recovery_welcome` carrier (awaiting external ratchet tree) preserves `copyState`, `active_grant`, and its private keys (verified on post-state, allowing a fresh resend to complete recovery); once installed (`everHealed`), a later device-group withdrawal never undoes the join.
  - `PostGrantGateOutcomesSafe`: enforces all three post-grant `Disbanding` / `Leaving` / `Reinitializing` outcomes — (a) old leaf still present + grant expiry/discard leaves `Disbanding` and `Leaving` unchanged; (b) Commit-first covered removal + replacement install preserves `Disbanding` / `Leaving` without reopening the chat active or emitting a post-join self-update, while clearing `Reinitializing`; (c) Commit-first covered removal + grant expiry/discard without install resolves `Disbanding` with a local typed failure (`disband_failed`) and ends `Leaving` (`leave_ended`).
  - `AtMostOneLiveGrant`: single-winner selection — at most one active grant slot at any moment, at most one non-superseded commit per episode, and at most one `RecoverMembers` commit per grant ID.
  - `NoCommitWhenConverged`: already-converged spam guard — on a usable copy (`probe.epoch != null`), a sibling whose settled tip matches the probe returns `already_converged = TRUE` and never stages a Commit (while an `Unrecoverable` copy sends `epoch = null` and heals even at a quiet epoch).
  - `NoResurrectRemovedLeaf`: a coordinator lacking the requester's active leaf signing key (statically or via TOCTOU `RemoveRequesterLeaf`) never commits `RecoverMembers`.
  - `NoBudgetRearmOnRestart`: crashing and restarting never decrements `attemptsUsed` or rearms an `"exhausted"` episode budget.
  - `NoDuplicateGrantAfterCrash`: crashing and restarting preserves the durable active grant and never issues a duplicate non-superseded grant for the same episode.
- **Conditional liveness properties (weak fairness under `FairRun = TRUE`, `EventuallyHealsOrAwaitsConfirm` violated under `FairRun = FALSE`):**
  - `EventuallyHealsOrAwaitsConfirm`: a diverged requester (`usable` or `unrecoverable`) without a post-grant local gate and with a persistent healthy corroborated sibling eventually reaches `healed`, `awaiting_grant_confirm`, or `pending_install_confirm` — including across offline siblings, crashes, held-carrier withdrawals, silent coordinator refusal, single episode-1 kills, cancellations, downgrades, and chained supersessions. Because the four-message handshake has no refusal wire message, silent coordinator refusal retires strictly through requester-observable local deadlines under finite-clock fairness (`WF_vars(ExpireSilentRefusedStaging)` crossing `grant.expires_at`, then `WF_vars(ExpireUncommittedStagingExpired)` crossing `Lifetime.not_after`, then `WF_vars(RetireExpiredOrStaleGrant)`).
  - `CleanCorroboratedEventuallyHeals`: when `localClean` holds with no post-grant gate, baseline break, cancellation, Welcome downgrade, or supersession and a corroborated ahead offer arrives before `CloseSettleWindow` (`~corrobMissedWindow`), corroboration-first ranking reaches `healed` automatically (including across active-grant Commit-first delivery, crash/restart, `grant.expires_at` expiry after staging, and held-carrier withdrawal + resend).
  - `StalePendingOfferEventuallyRetires`: stale or expired pre-grant offers (`awaiting_grant_confirm`), stale/expired install prompts (`pending_install_confirm`), and KP-expired or silently coordinator-refused active grants (`granted`, including post-grant gate Outcome (c)) eventually retire/settle instead of wedging.
  - `CrashEventuallyRecovers`: a crashed process eventually restarts.
- **Sensitivity mutants and witnesses (`verify_sibling_recovery.py`, 102 cases):** 1 positive run (`113,641` distinct / `536,368` generated), 1 unfair counterexample, 59 defect mutants (54 safety covering all 14 non-`TypeOK` domain invariants: `461-replaces-usable`, `grant-skip-group-check`, `grant-skip-req-id-check`, `grant-skip-coord-slot-check`, `grant-skip-kp-ref-check`, `grant-allow-reinit-psk`, `grant-allow-wrong-signer`, `grant-allow-kp-expired`, `grant-allow-replay`, `confirm-kp-expired-install`, `confirm-stale-install-baseline`, `restart-clears-kp-expiry`, `discard-grant-deletes-chat-signer`, `auto-grant-uncorroborated`, `auto-grant-not-ahead`, `auto-grant-unclean-local`, `auto-grant-broken-baseline`, `confirm-expired-pre-grant-offer`, `restart-clears-pre-grant-expiry`, `reset-baseline-on-grant`, `reset-baseline-on-restart`, `auto-install-ignores-baseline-break`, `welcome-downgrade-auto-installs`, `cancel-allows-auto-install`, `retained-pair-auto-installs`, `coord-stage-after-corrob-loss`, `coord-stage-without-context`, `coord-replay-revives-refusal`, `coord-restart-loses-refusal`, `coord-stage-after-grant-expiry`, `supersede-skips-pre-grant-consent`, `supersede-before-staging-expiry`, `silent-supersede-reused-signer`, `supersede-drops-retained-pairs`, `supersede-drops-older-pair`, `restart-loses-retained-pairs`, `supersede-keeps-old-priv-keys`, `install-superseded-welcome`, `cancel-deletes-priv-keys`, `staging-expiry-deletes-priv-keys`, `commit-first-discards-grant`, `unrelated-removal-keeps-grant`, `withdraw-held-discards-grant`, `withdraw-undoes-install`, `gate-outcome-a-clears-gate`, `gate-outcome-b-reopens-chat`, `gate-outcome-b-keeps-reinit`, `gate-outcome-c-keeps-disband-leaving`, `racing-grants`, `duplicate-commit-same-grant`, `commit-when-converged`, `commit-without-leaf-toctou`, `restart-rearms-budget`, `crash-loses-grant`; 5 temporal liveness: `drop-commit-fairness`, `drop-silent-refusal-expiry-fairness`, `drop-withdraw-held-fairness`, `drop-retire-expired-fairness`, `ignore-corroboration-ranking`), and 41 reachability witnesses (`usable-auto-heal`, `two-sibling-race-single-winner`, `corroborated-beats-uncorroborated`, `already-converged-spam`, `unrecoverable-quiet-chat-heals`, `461-held-on-usable`, `461-installs-on-unrecoverable`, `461-installs-on-removed`, `pre-grant-confirm-uncorroborated`, `pre-grant-confirm-not-ahead`, `pre-grant-confirm-unclean-local`, `pre-grant-blocked-by-intervening-commit`, `pre-grant-blocked-by-same-epoch-send`, `post-grant-baseline-break-confirms`, `post-grant-same-epoch-send-confirms`, `coord-switch-downgrade-refused`, `coord-lost-context-refused`, `coord-refusal-survives-replay`, `welcome-downgrade-auto-confirms`, `welcome-downgrade-pre-confirmed`, `welcome-downgrade-commit-first`, `cancel-keeps-keys-and-confirms`, `staging-expiry-allows-install`, `chained-supersede-retained-commit-install`, `confirmed-uncorroborated-supersede`, `refused-supersede-no-retain`, `commit-first-auto-heal`, `unrelated-removal-discards`, `held-welcome-withdrawn`, `withdrawn-then-resend-healed`, `withdraw-after-install-stood`, `gate-outcome-a-unchanged`, `gate-outcome-b-disband-preserved`, `gate-outcome-b-leave-preserved`, `gate-outcome-b-reinit-cleared`, `gate-outcome-c-disband-failed`, `gate-outcome-c-leave-ended`, `toctou-leaf-removal-blocks-commit`, `crash-during-granted-heals`, `exhausted-survives-restart`, `offline-sibling-still-heals`).

### Implementation correspondence and limits

This is an abstract protocol/state-machine model aligned to `marmot#574` (`36b695e6`), not a mechanically checked refinement proof against Rust. Cryptographic signature verification (Ed25519 / Pure ML-DSA-44 `SiblingRecoveryGrantTBS` signatures, `0x800f` device tags, MLS Welcome decryption), Blossom external ratchet-tree blob upload/fetch (`0xf2e1`, `MLS-Exporter` key derivation), numeric clock arithmetic (`600s` expiry / `60s` skew / `not_after >= grant.expires_at + 86,400`), offer expiry between `CloseSettleWindow` and immediate `AutoIssueGrant` (offer expiry is modeled in `awaiting_grant_confirm` via `ExpirePreGrantOffer`), durable per-`(group, sender_slot)` cooldowns and rate caps, deferred coordinator branch loss/reselection within `max_rewind_commits`, `#2672` NIP-59 external-admin fallback, and optional best-effort scoped delta `kind 473` history delivery remain outside this model and belong to engine, session, and simulator tests. To keep TLC exhaustive within ~115k states, episode-1 fault families (`StartPostGrantGate`, `CancelGrant`, `HoldWelcomeCarrier`, `DeliverDowngradedWelcome`, `SupersedeGrant`, `BreakLocalBaseline`) are budgeted via `MaxFaults = 2` and non-overlapping episode-1 scopes rather than arbitrary multi-fault Cartesian products, while `Crash`/`Restart`, `DeliverCommitFirst`, and `DeliverUnrelatedRemoval` interleave across them; episode 2 exercises clean retry recovery and budget exhaustion across restart. Because honest requesters never grant to an `already_converged` offer and `sibKind` does not rewind mid-episode, `mutant-commit-when-converged` removes both the `RespondToProbe` and `CoordinatorCommit` convergence checks together (independent direct-grant refusal is owned by engine unit tests).

| Model action / state | Status | Production owner (`#5252`) | Corresponding Rust checks |
| --- | --- | --- | --- |
| `ReceiveUnsolicited461`, `NoUnsolicitedUsableReplace` | Existing | `EngineError::SiblingWelcomeHeld` / D72 (`crates/cgka-engine/src/group_lifecycle.rs`), isolated `PrivateKeyPackageKind::SiblingRecovery` (`crates/cgka-engine/src/sibling_recovery.rs`) | `kind_461_remains_d72_held_while_kind_479_auto_installs_corroborated_heal`, `recovery_key_packages_are_isolated_from_ordinary_stock_at_cap_and_bounded` (`crates/cgka-engine/tests/engine/account_devices/sibling_recovery.rs`) |
| `StartEpisode`, `RespondToProbe`, `CloseSettleWindow`, `FinishProbeNoEligible`, `BestOffer`, `AtMostOneLiveGrant`, `NoCommitWhenConverged`, `NoResurrectRemovedLeaf` | Existing | `Engine::{build_sibling_recovery_probe, evaluate_sibling_recovery_probe, stage_sibling_recovery_grant}`, `SiblingRecoveryMessage::{encode, decode}` (`crates/cgka-engine/src/sibling_recovery.rs`), `AccountDeviceRuntime::{build_sibling_recovery_probe, evaluate_sibling_recovery_probe, stage_and_publish_sibling_recovery_grant}` (`crates/marmot-session/src/runtime/sibling_recovery.rs`), `AppClient::{request_sibling_chat_resync, drive_requester_sibling_recovery, drive_coordinator_sibling_recovery}`, `best_candidate` (`crates/marmot-app/src/client/sibling_recovery.rs`) | `independent_hand_crafted_wire_fixtures_match_marmot_574_v1_schema` (`crates/cgka-engine/src/sibling_recovery.rs`); `multi_sibling_race_settle_window_picks_single_winner_and_emits_one_grant_and_commit`, `spam_induced_false_stall_at_canonical_tip_returns_already_converged_with_zero_commit`, `non_empty_tags_and_legacy_572_wire_payloads_rejected_fail_closed_with_zero_state_mutation` (`crates/marmot-app/src/tests/device_group/sibling_recovery.rs`); `already_converged_refuses_probe_grant_signing_and_staging`, `coordinator_eligibility_matrix_and_device_group_prohibition`, `coordinator_ordinary_epoch_advancement_between_offer_and_grant_succeeds`, `coordinator_refuses_removed_sibling_within_30_days_and_consumed_kp_ref`, `sibling_recovery_at_max_leaves_per_account_succeeds_without_sibling_add_full_history` (`crates/cgka-engine/tests/engine/account_devices/sibling_recovery.rs`) |
| `AutoIssueGrant`, `HoldOfferForPreGrantConfirm`, `UserConfirmGrant`, `ExpirePreGrantOffer`, `RetirePreGrantOffer`, `BreakLocalBaseline`, `PreGrantConsentEnforced` | Existing | `Engine::{invalidate_sibling_recovery_probe_baseline, sibling_recovery_usable_copy_is_clean, sign_sibling_recovery_grant}` (`crates/cgka-engine/src/sibling_recovery.rs`, `message_processor/send.rs`, `publish.rs`), `AppClient::{confirm_sibling_chat_resync, cancel_sibling_chat_resync, note_local_sibling_recovery_baseline_mutated, probe_baseline_changed, drive_requester_sibling_recovery}` (`crates/marmot-app/src/client/sibling_recovery.rs`, `client/mod.rs`, `client/invite_plans.rs`), migration `0279_sibling_recovery_pre_grant_consent` (`crates/storage-sqlite/src/app/sibling_recovery.rs`) | `conformance_case_7_pre_grant_same_epoch_send_offer_not_ahead_and_cancel_retains_keys_across_restart`, `uncorroborated_and_losing_fork_land_in_rejoin_invitations_until_confirmed`, `fork_local_own_messages_not_wire_diffed_and_preexisting_markers_preserved`, `post_probe_own_message_blocks_auto_install_and_marks_delivery_unverified`, `phase2_automatic_preserves_hybrid_consent_for_uncorroborated_fork_local_and_authored_mutation` (`crates/marmot-app/src/tests/device_group/sibling_recovery.rs`) |
| `CoordinatorCommit`, `CoordinatorRefuseStaging`, `CoordinatorSwitchToUncorrob`, `CoordinatorLoseOfferContext`, `CoordinatorRegainCorrob`, `CoordinatorReplayRefusedGrant`, `CoordinatorRecheckAndRefusalDurable` | Existing | `Engine::stage_sibling_recovery_grant` (`SiblingRecoveryStageOutcome::CorroborationLost`, `crates/cgka-engine/src/sibling_recovery.rs`), `AccountDeviceRuntime::stage_and_publish_sibling_recovery_grant` (`crates/marmot-session/src/runtime/sibling_recovery.rs`, `frozen_fanout.rs`), `AppClient::{handle_sibling_recovery_probe, handle_sibling_recovery_grant, drive_coordinator_sibling_recovery, reconcile_coordinator_commit_status}` (`crates/marmot-app/src/client/sibling_recovery.rs`), `sibling_recovery_coordinator_state` (`crates/storage-sqlite/src/app/sibling_recovery.rs`) | `corroboration_loss_refuses_staging_and_welcome_downgrade_forces_confirmation_on_all_paths`, `deferred_branch_suspends_and_resumes_recovery_welcome_until_terminal_invalidation` (`crates/cgka-engine/tests/engine/account_devices/sibling_recovery.rs`); `sibling_recovery_pre_publish_deliverability_abandons_oversized_inline_without_0xf2e1`, `all_excluded_device_group_route_fails_closed_on_live_staging_and_restarted_frozen_fanout` (`crates/marmot-session/tests/session/runtime/sibling_recovery.rs`); `conformance_case_7_coordinator_durable_context_and_silent_refusal_survive_restart_and_replay`, `post_confirmation_branch_loss_waives_coordinator_cooldown_independently_of_delta_flag` (`crates/marmot-app/src/tests/device_group/sibling_recovery.rs`) |
| `AdmitRecoveryWelcome`, `DeliverDowngradedWelcome`, `GrantMatchesWelcome`, `UserConfirmInstall`, `InstallConsentAndDowngradeEnforced` | Existing | `sibling_recovery_grant_tbs` (`crates/traits/src/sibling_recovery.rs`), `Engine::{join_sibling_recovery_welcome, clear_sibling_recovery_matching_welcome_observed}` (`crates/cgka-engine/src/sibling_recovery.rs`), `Engine::{rejoin_offers, confirm_group_rejoin}` (`crates/cgka-engine/src/group_lifecycle.rs`), `AppClient::{recheck_post_probe_own_messages, settle_sibling_recovery_join_outcome}` (`crates/marmot-app/src/client/sibling_recovery.rs`) | `normative_test_vector_0x0001_ed25519_matches_spec_verbatim`, `normative_test_vector_0x0020_mldsa44_matches_spec_verbatim_and_accepts_hedged` (`crates/cgka-engine/src/sibling_recovery.rs`); `round_trip_retained_and_fresh_signer_and_discarding_unused_retained_grant_keeps_chat_signing`, `negative_grant_and_tentative_welcome_validations_reject_without_mutating_state`, `corroboration_loss_refuses_staging_and_welcome_downgrade_forces_confirmation_on_all_paths`, `join_refuses_stale_token_mismatched_bindings_and_expired_grant` (`crates/cgka-engine/tests/engine/account_devices/sibling_recovery.rs`) |
| `CancelGrant`, `ExpireGrantStaging`, `ExpireGrantKp`, `SupersedeGrant`, `DeliverCommitFirst`, `DeliverUnrelatedRemoval`, `SupersessionSafety`, `CommitFirstAndRemovalSafety` | Existing | `Engine::{cancel_sibling_recovery_grant, discard_sibling_recovery_grant, sign_sibling_recovery_grant, resume_sibling_recovery_grant}`, `cgka_sibling_recovery_grants` (`crates/cgka-engine/src/sibling_recovery.rs`, `crates/storage-sqlite/src/base/migrations/0278_sibling_recovery_active_grants.rs`), `AppClient::{cancel_sibling_chat_resync, confirm_sibling_chat_resync, drive_requester_sibling_recovery}` (`crates/marmot-app/src/client/sibling_recovery.rs`) | `grant_expires_at_separates_staging_from_kp_not_after_release_and_install`, `cancellation_retains_private_keys_across_restart_and_requires_fresh_confirmation`, `timeout_supersession_and_chained_retained_public_pairs_conformance_case_8` (`crates/cgka-engine/tests/engine/account_devices/sibling_recovery.rs`); `unanswered_grant_after_expires_at_avoids_15s_spin_and_allows_manual_resync_supersession`, `conformance_case_7_pre_grant_same_epoch_send_offer_not_ahead_and_cancel_retains_keys_across_restart`, `delayed_recovery_welcome_after_grant_expires_at_installs_live_and_stashed` (`crates/marmot-app/src/tests/device_group/sibling_recovery.rs`) |
| `HoldWelcomeCarrier`, `WithdrawHeldWelcome`, `WithdrawAfterInstall`, `WithdrawnCarrierSafety` | Existing | `Engine::{discard_withdrawn_sibling_recovery_welcome_carrier, clear_sibling_recovery_matching_welcome_observed, stored_sibling_recovery_offer_carrier_active}` (`crates/cgka-engine/src/sibling_recovery.rs`, `group_lifecycle.rs`), `AppClient::{handle_withdrawn_sibling_recovery_welcome_carrier, reconcile_installed_sibling_recovery_episodes, reconcile_sibling_recovery_welcome_observed_after_terminal_drop}` (`crates/marmot-app/src/client/sibling_recovery.rs`, `ratchet_tree_receive.rs`) | `withdrawn_held_carrier_discards_without_mutating_grant_and_post_install_withdrawal_keeps_join`, `withdrawn_offer_carrier_rejected_on_reopen_and_confirm_while_preserving_grant_for_resend` (`crates/cgka-engine/tests/engine/account_devices/sibling_recovery.rs`); `withdrawn_awaiting_confirmation_carrier_reverts_episode_to_granted_and_resend_heals`, `withdrawn_offer_not_surfaced_or_confirmable_after_restart_while_resend_heals`, `terminal_external_blob_failure_clears_matching_welcome_observed_only_when_no_viable_delivery_survives` (`crates/marmot-app/src/tests/device_group/sibling_recovery.rs`) |
| `StartPostGrantGate`, `ApplyInstall`, `RetireExpiredOrStaleGrant`, `PostGrantGateOutcomesSafe` | Existing | Post-grant `Disbanding` / `Leaving` / `Reinitializing` gate reconciliation in `Engine` (`crates/cgka-engine/src/sibling_recovery.rs`, `group_lifecycle.rs`, `openmls_projection.rs`, `reinit.rs`), `AppClient::retire_expired_sibling_recovery_offers` (`crates/marmot-app/src/client/sibling_recovery.rs`) | `post_grant_disbanding_leaving_and_reinitializing_three_outcomes_conformance_case_7`, `installation_gate_holds_unsettled_and_refuses_terminal_even_with_confirmation`, `device_group_trust_cut_clears_live_in_memory_leaving_gate_without_reopen`, `second_convergence_advance_after_covered_removal_preserves_durable_leave_request`, `covered_removal_keeps_a_leave_that_still_waits_in_the_queue`, `covered_removal_keeps_an_admins_queued_step_down_and_leave`, `covered_removal_never_turns_an_admins_plain_leave_into_a_step_down`, `ratchet_tree_inspection_refuse_and_discard_clears_covered_grant_and_unblocks_disbanding` (`crates/cgka-engine/tests/engine/account_devices/sibling_recovery.rs`) |
| `Crash`, `Restart`, `NoBudgetRearmOnRestart`, `NoDuplicateGrantAfterCrash` | Existing | `sibling_recovery_*` SQLite tables (`crates/storage-sqlite/src/app/sibling_recovery.rs`, `worker_due.rs`), `Engine::resume_sibling_recovery_grant` (`crates/cgka-engine/src/sibling_recovery.rs`), `AppClient::{reconcile_installed_sibling_recovery_episodes, try_resume_existing_grant_for_episode, drive_automatic_needs_deep_repair_sibling_recovery, send_durable_grant}` (`crates/marmot-app/src/client/sibling_recovery.rs`) | `mid_recovery_crash_restart_preserves_grant_enforces_offer_deadline_and_persists_cooldown`, `grant_signing_crash_between_engine_and_app_write_resumes_across_restart`, `phase2_automatic_a21_budget_and_jitter_survive_restart_while_manual_resync_still_works`, `phase2_multi_device_anti_storm_chaos_enforces_cooldown_and_per_group_rate_cap_across_restart` (`crates/marmot-app/src/tests/device_group/sibling_recovery.rs`); `device_group_work_owed_excludes_expired_unsent_sibling_recovery_grant_staging` (`crates/storage-sqlite/src/app/worker_due.rs`) |

### Reproduce the sibling recovery checks

```sh
just _tla-tools
python3 formal/liveness/verify_sibling_recovery.py --out target/sibling-recovery
```

`verify_roster_key_binding.py`, `verify_backup_condemnation.py`, and `verify_sibling_recovery.py` all run in `just tla-liveness` (and therefore in `just convergence-verification-ci`).
