# Convergence lifecycle model

TLA+ model of the Marmot convergence lifecycle, checked with TLC. It owns the temporal claims — under which fairness
assumptions convergence and administrative changes eventually make progress — that the symbolic Tamarin model in
[`../tamarin`](../tamarin/) deliberately does not cover. Tamarin remains the safety, authentication, authorization, and
bounded selector-policy model; it is not stretched into a scheduler or crash/restart model.

## What is modeled

`ConvergenceLifecycle.tla` models unequal histories, eventual input closure, freeze/settle, a durable frozen revision
plus a crash-lost volatile staged revision that is rehydrated on restart, temporary resource failure, a pending
privileged administrative change, repeated member self-updates, and a joiner stranded on a losing branch. The only
modeled repair for that joiner is a fresh-state rejoin; consumed signature state is not reused.

TLC is authoritative for temporal claims because fairness assumptions are explicit and infinite stuttering executions
are part of the state space.

| File | Purpose |
| --- | --- |
| `ConvergenceLifecycle.tla` | The specification. |
| `ConvergenceLifecycle.fair.cfg` | Fair configuration; must satisfy every temporal property. |
| `ConvergenceLifecycle.unfair.cfg` | Fairness omitted; must produce an administrative-progress counterexample. |
| `counterexamples/admin-starvation.scenario.json` | That counterexample as canonical Scenario IR. |

The fair configuration assumes:

- convergence-relevant input eventually closes;
- input closure, delivery, restart, resource recovery, freeze, settle, and permitted repair actions are strongly fair
  (if repeatedly enabled, they are eventually scheduled despite recurrent crash/resource interference);
- retained inputs remain available through crash and temporary exhaustion.

The unfair configuration omits those assumptions. Infinite valid self-updates violate eventual input closure; an
enabled administrative action that is never chosen violates fair scheduling. Marmot v1 makes no progress guarantee in
either execution.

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
Every enabled repair step still wakes maintenance immediately—a newly `Unrecoverable` group without a recovery row,
fresh evidence (`candidate_set_hash`, `native_epoch`) or a `local_state_token` change on a recipient row, stale-row
cleanup, a retryable rejoin offer on a removed or unrecoverable non-disbanded group, or an explicit `retry_group_rejoin`
/ `confirm_group_rejoin`—with the worker's `session_maintenance_late` watchdog as backstop.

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

## Rust mirror

The Rust/Stateright mirror is
[`crates/cgka-conformance-simulator/src/lifecycle_model.rs`](../../crates/cgka-conformance-simulator/src/lifecycle_model.rs),
tested by
[`crates/cgka-conformance-simulator/tests/lifecycle_model.rs`](../../crates/cgka-conformance-simulator/tests/lifecycle_model.rs).
It is the trace/action-identity bridge, not the authority for infinite-run liveness. Stable ids such as
`model-step-0:self_update` project into canonical Scenario IR, and a test checks that the committed counterexample
compiles to the same action sequence.

## Run

Both recipes need Java. They download the pinned upstream `tla2tools.jar` v1.7.4 into `target/tla/` and verify its
SHA-256 unless `TLA2TOOLS_JAR` points to an existing jar. The jar is never committed.

```sh
# Fair model: must pass.
just tla-liveness

# Unfair model: must fail with a temporal-property violation.
just tla-liveness-counterexample
```

Both run in `just convergence-verification-ci`.

## Device-linking lifecycle

`DeviceLinking.tla` is a separate, bounded model of a new device's first
link and a fresh attempt under the same group id. Its protocol sources are
[device pairing](https://github.com/marmot-protocol/marmot/blob/98171929665451d48c1ca1cf6dd9666a38e6ec0e/features/device-pairing.md)
and [device-group joining and reset](https://github.com/marmot-protocol/marmot/blob/98171929665451d48c1ca1cf6dd9666a38e6ec0e/features/device-group.md).
It does not change their rules. Cryptographic verification is abstracted
here; the pairing role tests and independent derivation vectors retain
ownership of the actual implementation checks.

### Domain and claims

There is one new device, one approver, one intended group/signing key, two
fresh attempts/KeyPackageRefs, one other group/signing key for negative input,
and at most one crash of the new device. Peer confirmations, Adds and emitted
Welcomes are retained per attempt: local retry does not cancel peer work or
erase old traffic. Incoming Welcomes explore both refs, groups, signers and
required-roster flags. Time is abstracted to before/after expiry, not numerical
clock arithmetic. Histories in `admission`, `durableBeforeSend`, `recordedRef`, `retired`
and the peer sets are specification monitors, not new database fields.
`recordedRef` independently remembers the current attempt's completed recording;
`retired` latches withdrawal or expiry. Neither enables an action, and restart
does not clear them. Only a fresh authenticated attempt resets these monitors;
old traffic remains indexed by its original ref.

The fair configuration checks confirmation order, recording the durable wait
before publishing the new confirmation, current-ref/group/signer/roster
admission, atomic expectation consumption, trust following a recorded join,
and Made requiring selected first-Commit evidence. A pre-admission history
monitor checks that no admission happened without a live expectation. An
independent history invariant also forbids admission after this attempt was
withdrawn or expired and binds it to the ref recorded for this attempt.
Controls corrupting restart, withdrawal and expectation recording exercise
that invariant across actions, separately from guard-consistency checks.
`TypeOK` also checks the peer-confirmation/Add/publication provenance chain.

The temporal property is deliberately narrower than eventual successful
linking: a pending Welcome wait eventually resolves. It assumes strongly fair
restart, expiry, withdrawal, orphan-row cleanup, join recording and trust
promotion. This means time eventually crosses the deadline and the required
local writes eventually succeed. It makes no delivery guarantee during an
indefinite outage. The unfair configuration must produce a pending-wait
counterexample; it is not counted as a model defect.

### Implementation correspondence and limits

The correspondence baseline is MDK `2e0c9859c3f344b8f746d903fde9307b9a3b892d`.
Each successful store operation is abstracted as atomic only where the real
store/engine provides that boundary. The two initial writes and the later app
trust promotion are explicitly separate, so a crash can leave an orphan wait
or a joined group the app has not promoted yet.

| Actions | Production owner | Corresponding Rust checks |
| --- | --- | --- |
| `Answer`, `Reveal`, comparison and ordered confirmations | `marmot-pairing` role methods; app `on_new_device_linked` | `pairing_confirmations_go_in_a_fixed_order`; [`pairing_generated_schedules_preserve_confirmation_authority`](https://github.com/marmot-protocol/mdk/blob/5542e9cbdc761aa4a792746806cf9dd9f7ab65b8/crates/marmot-pairing/tests/lifecycle.rs#L32) (landed separately in #3018) |
| `RecordAwaiting`, `RecordExpectation`, `PublishNewConfirm` | `AppClient::record_confirmed_device_link`, then `on_new_device_linked` sends | `a_waiting_row_left_without_its_expectation_is_dropped` |
| Per-attempt `DeliverNewConfirm`, `ConfirmAdd`, `ReleaseWelcome` | app `approve_link`, `link_device_into_group`, `follow_link_publications` | `a_link_commit_that_failed_in_transit_links_once_it_lands`; `a_first_links_undelivered_welcome_is_published_again_until_it_lands` |
| `TryWelcome` | engine `group_lifecycle.rs` expectation validation and transactional consumption | `the_link_welcome_joins_and_consumes_its_expectation`; wrong-leaf, wrong-KeyPackage, reserved-id and expired/withdrawn-Welcome tests in `account_devices/device_group_welcome.rs` |
| `WithdrawExpectation`, `CleanWaitingRow`, `Restart` | app `withdraw_confirmed_device_link`, `end_welcome_waits`, startup reconciliation | `an_expired_or_withdrawn_link_joins_no_welcome`; `a_waiting_row_left_without_its_expectation_is_dropped` |
| `RecordJoin`, `PromoteTrust` | app `settle_held_device_group` writes the join record before changing trust | `a_join_the_app_never_saw_settles`; `a_restart_that_settles_trust_announces_it` |
| `SelectFirstCommit`, `ObserveMade` | app `own_first_commit_landed`, `link_outcome` and `link_verdict` | `a_link_is_made_across_a_restart_by_the_new_devices_first_commit` |
| `RequestReset`, `Reset`, `Retry` | app `reset_device_group_for_repair` and fresh pairing | `a_completed_link_can_disappear_from_the_approvers_selected_roster`; `a_device_whose_link_failed_links_again_into_the_same_device_group` |

These are corresponding cases and production-owner checks, not a mechanically
checked refinement theorem. The model does not run Rust. The separately landed generated role
property named above covers only the in-memory exchange; app/engine tests own persistence
and MLS admission. An orderly app reopen is not a mid-write process crash.

`TrustRequiresJoined` and `MadeRequiresFirstCommit` check consistency with
modeled guards. They do not independently establish freshness across attempts:
current-attempt join and selection evidence is assumed. The native detector
and reset behavior remain outside this model.

The model retains a pending cancel across restart as an overapproximation.
Production's cancel flag is volatile: a crash before withdrawal finishes can
leave the expectation usable, so its Welcome may still join or the wait may
expire. Pending-wait progress relies on fair expiry and cleanup, not durable
replay of cancellation.

Crypto-valid code comparison and matching-session authentication are assumed.
`ConfirmAdd` abstracts successful ordinary roster admission, not a proof of
its capacity/duplicate/removal checks. `Reset` means an already-admitted
explicit local reset: its busy, live-pairing, native-work and Move guards
remain assumptions owned by runtime tests. `SelectFirstCommit` abstracts the
real stable, quiet, selected matching-tag evidence; it does not verify the
detector. The abstraction can admit schedules those guards exclude, so its
reachability witnesses alone are not executable Rust traces. Full Move,
failed-link undo, later branch loss, ordinary chat admission/data/credentials,
physical storage, clock rollback and the cryptographic implementation are
outside this model. The native reset regression owns ordinary-data preservation.
This model tracks device-group admission only. After a wait ends, an ordinary
roster-less invitation can take the same id under normal chat admission; the
model does not guarantee that every later same-id pairing can start or finish.
The fresh-attempt witness establishes one reachable successful path.

### Reproduce the linking checks

The existing `just tla-liveness` recipe runs the generic fair model and this
linking gate. Its existing CI invocation therefore checks both models. To run
only the linking checks, use the existing pinned TLC setup (`just _tla-tools`)
and then:

```sh
python3 formal/liveness/verify_device_linking.py --out target/device-linking
```

It requires the fair result, the unfair temporal counterexample, eleven named
model-mutant failures (order, durable-before-send, signer, fresh ref, roster,
withdrawal, restart re-arming, restart clearing expiry, withdrawal retaining an
expectation, stale-ref recording, blocked cleanup), and four expected-failure reachability probes (join, fresh
same-group join, partial-record crash, old peer work surviving local retry).
Every run uses a fresh output directory and preserves source/config hashes,
commands, state counts, exit status and logs, including incomplete runs.
The per-case ceiling is 300 seconds; changing that budget changes no model
action, property, fairness premise or input bound. A timeout, missing named result or checker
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
| `StartForegroundAttempt`, `RelayAckForeground`, `RelayFail*` | `AccountDeviceRuntime::drive_outbound_fanout` (`crates/marmot-session/src/runtime.rs`) | `crates/marmot-session/tests/runtime/frozen_fanout.rs` |
| `ConfirmMlsAndDetach`, `YieldConfirmedForegroundToDetached` | `drive_outbound_fanout` detaching in-flight `Sent` futures into `PreparedOutboundFanoutTail` (`crates/marmot-session/src/runtime/fanout_tails.rs`) | `quorum_met_secondary_relay_finishes_in_detached_tail_without_cancellation`, `confirmed_secondary_retry_yields_into_detached_tail` |
| `ExpireSecondaryTarget` | `OutboundFanout::abandon_secondary_targets` (`crates/traits/src/transport_adapter.rs`) + 24h secondary TTL in `drive_outbound_fanout` / `finish_outbound_fanout_tail` | `abandon_secondary_targets_only_permits_quorum_met_non_pending_fanouts`, `secondary_relays_expire_after_24h_on_confirmed_commit_and_accepted_app_message_while_pending_commit_never_expires` |
| `DetachedTailAck`, `DetachedTailFail*`, `RetireFanout` | `AccountDeviceRuntime::finish_outbound_fanout_tail` (`HeldAttemptToken` reattachment) + `FanoutTailRuns::settle` (`crates/marmot-app/src/runtime/account_worker/fanout_tails.rs`) | `quorum_met_secondary_relay_finishes_in_detached_tail_without_cancellation`, `detached_fanout_tail_terminal_rejection_ends_target_and_retires_fanout`, `app_worker_completes_quorum_secondary_relay_in_background`, `a_shutdown_begun_from_send_answer_waits_for_detached_fanout_tail` |
| `AbandonDetachedTail`, `Crash`, `Restart` | `AccountDeviceRuntime::abandon_outbound_fanout_tail` + durable `FanoutTargetStatus::Attempting` recovery | `abandoned_detached_fanout_tail_leaves_attempting_target_retryable` |

## Gen-3 inbound history recovery

`InboundRecovery.tla` is a bounded model of MDK's Gen-3 inbound recovery state machine (`RecoveryRunner` + `account_recovery_epoch_gaps` + `(route, relay)` unit/coverage ledger + uncover fence + bounded cooldown/parking + crash/restart), checked by `formal/liveness/verify_inbound_recovery.py` in `just tla-liveness`.

### Domain and claims

There is one group route with two required relays (`Relays = {1, 2}`), `MaxUnitAttempts = 2` failures per `(route, relay)` unit before parking as `Broken`, `MaxGapVisits = 2` bounded epoch-gap visits before visible parking (`Parked` / `exhausted = 1`), `MaxUncoverGen = 4` monotonic uncover generations, at most one mid-visit released receipt, at most one unanswered refund, and at most one process crash. Durable SQLite fields (`unitState`, `unitFailures`, `covered`, `uncoverGen`, `gapState`, `gapVisits`, `gapVisitGen`, `gapBackoff`, `stagedReady`) survive crashes; volatile in-memory runner fields (`openAttempt`, `attemptMark`) reset on crash. `provedAtGen`, `terminalReached`, `visitStartedAfterTerminal`, and the `saw*` flags are specification monitors that never enable actions.

- **Safety invariants (`InboundRecovery.fair.cfg`):**
  - `NoFalseCertification`: durable coverage (`covered[r]`) is never certified without a genuine `SweepSucceeds(r)` at the current `uncoverGen` (`provedAtGen[r] = uncoverGen`); failed sweeps, unanswered refunds, and stale sweeps begun before a mid-visit uncover or released receipt cannot certify coverage.
  - `BoundedGapVisits`: epoch-gap visits never exceed `MaxGapVisits`, an active `Visiting` gap has at least one visit, and a `Parked` gap only parks once `gapVisits = MaxGapVisits`.
  - `NoVisitAfterTerminal`: once an epoch gap reaches `Resolved` or `Parked`, no automatic visit starts and no epoch-gap backoff remains armed.
  - `BoundedUnitFailures`: per-unit consecutive no-progress failures stay within `MaxUnitAttempts`, and reaching `MaxUnitAttempts` always parks the unit as `Broken` (a unit may also park immediately as `Broken` with fewer failures via `SweepRefused`, matching production `Outcome::Refused`).
  - `OpenAttemptImpliesActiveAndLive`: volatile `openAttempt[r]` entries exist only while the process is live and the unit is `Active`.
- **Liveness properties:**
  - Under local scheduling fairness alone (`FairRun = TRUE`, even with `RelaysEventuallyRespond = FALSE` during a permanent relay outage):
    - `OpenAttemptsEventuallySettleOrCrash`: every begun attempt eventually settles (including as `Unreachable`), refunds, or clears on crash.
    - `CrashEventuallyRecovers`: a crashed process eventually restarts and resumes from durable state without losing owed debt.
  - Under local scheduling fairness **plus** the explicit eventual-response assumption (`FairRun = TRUE`, `RelaysEventuallyRespond = TRUE`):
    - `GapEventuallyResolvesOrParks`: every open epoch gap eventually resolves via engine admission or parks visibly (`Resolved` or `Parked`), never wedging infinitely in `Open` or `Visiting` — including when all required relays become `Broken` (stop pursuing), when a released receipt invalidates an in-flight sweep mid-visit, or across crash/restart.
    - `UnitsEventuallySettleAfterVisit`: every active or cooling-down uncovered `(route, relay)` unit eventually obtains sweep proof (`covered[r]`) or parks at its failure cap (`Broken`).
  - **Why `RelaysEventuallyRespond` is explicit:** in production (`crates/storage-sqlite/src/app/recovery_units.rs`), `RecoveryUnitOutcome::Unreachable` and `RateLimited` move a unit to cooldown and update relay health without incrementing `no_progress` (`SweepUnreachable(r)`). While both required relays remain persistently unreachable, production keeps those sources pursued and keeps the visit open indefinitely. `verify_inbound_recovery.py` includes outage negative controls (`outage-without-eventual-response-gap`, `outage-without-eventual-response-units`, with `FairRun = TRUE` and `RelaysEventuallyRespond = FALSE`) demonstrating that both properties fail without eventual relay response while safety and local liveness (`outage-safety-and-local-liveness`) continue to hold.
- **Sensitivity mutants, outage controls, and witnesses (`verify_inbound_recovery.py`):** 10 defect mutants (`failed-sweep-certifies`, `refused-sweep-certifies`, `unreachable-sweep-certifies`, `stale-sweep-ignores-uncover`, `unanswered-sweep-certifies`, `parked-gap-revisits`, `unlimited-unit-retries`, `all-stopped-wedges-visit`, `no-cooldown-expiry-liveness`, `no-crash-recovery-liveness`), 3 outage cases (`outage-safety-and-local-liveness`, `outage-without-eventual-response-gap`, `outage-without-eventual-response-units`), and 5 reachability witnesses (`progressive-uncover-resolve`, `all-stopped-park`, `stale-sweep-blocked-by-uncover`, `crash-during-visit-recovery`, `refusal-parks-immediately`).

### Implementation correspondence and limits

These are corresponding production owners and Rust regression tests, not a mechanically checked refinement proof. Exact wall-clock backoff curves, multi-route interleaving, per-second interval algebra, NIP-77 re-checks, and explicit user-initiated repair re-arms are abstracted out; storage and runner tests own those details.

- **Concurrent per-relay lanes:** `RecoveryRunner::run` executes up to `RUNNER_MAX_CONCURRENT_RELAY_LANES` (3) distinct relays concurrently on a `tokio::task::JoinSet` with `in_flight_relays` enforcing strictly `<= 1` open quantum per relay URL. `InboundRecovery.tla` already permits interleaved `BeginSweep(r)` / `openAttempt[r]` across `Relays`, so concurrent distinct-relay lanes refine the model's concurrency directly; running lanes on `JoinSet` keeps them progressing while `plan_background_lanes` awaits bounded worker-turn channels, `JoinSet::drop` aborts remaining lane tasks on runner abort, and shutdown / foreground passes & repairs cancel and drain lanes cleanly before continuing.
- **Multi-`#h` quiet-sweep batching:** `select::begin_batch`, `quantum::run_batch`, and `quantum::stage_and_settle_batch_route` batch up to 16 overlapping quiet group routes on a single relay (excluding active epoch-gap groups and NIP-77 comparison passes). Each route in the batch still captures its own pre-I/O uncover `mark`, registers its own `OpenAttempts` entry, certifies ONLY when `slice_count_proof` proves below-cap completeness with `more = false` and `stage_recovery_slice` checks `plan.mark`, and falls back to per-route sweeps / refunds peer attempts as `Unanswered` (`settle_primary_and_refund_peers` / `OpenAttempts::refund_one`) on any cap, rate-limit, closed, unreachable, or cancelled reply. On saturation or truncation, `Memory::suppress_batch_units` suppresses multi-`#h` batching for `BATCH_SATURATION_COOLDOWN_SECS` only for the route units that contributed matching events (or all batch members when zero routes matched); non-rate-limit `CLOSED` rejections suppress the relay via `Memory::suppress_batch_relay`. Both cooldowns are finite, affect only multi-`#h` grouping (never per-route eligibility), and leave certification/refund semantics and the model's multi-route interleaving abstraction unchanged, preserving `NoFalseCertification`, `OpenAttemptImpliesActiveAndLive`, and `OpenAttemptsEventuallySettleOrCrash`.

| Model action / state | Production owner | Corresponding Rust tests |
| --- | --- | --- |
| `BeginGapVisit`, `FinishGapVisit`, `GapBackoffExpires` | `epoch_gap::advance` (`crates/marmot-app/src/client/history_recovery/recovery_runner/epoch_gap.rs`) + `begin_recovery_epoch_gap_retry_scoped` / `finish_recovery_epoch_gap_retry` (`crates/storage-sqlite/src/app/recovery_epoch_gap.rs`) | `crates/marmot-app/src/client/history_recovery/recovery_runner/tests/epoch_gap.rs`; `crates/storage-sqlite/src/app/recovery_epoch_gap/tests.rs` |
| `BeginSweep`, `SweepSucceeds`, `SweepNoProgress`, `SweepRefused`, `SweepUnreachable` | `quantum::begin` / `quantum::settle`, `select::begin_batch` / `quantum::run_batch` / `quantum::stage_and_settle_batch_route`, and concurrent per-relay `LaneContext` (`crates/marmot-app/src/client/history_recovery/recovery_runner/`) + `record_recovery_coverage` / `settle_recovery_unit` (`crates/storage-sqlite/src/app/recovery_coverage.rs`, `recovery_units.rs`) | `crates/storage-sqlite/src/app/recovery_coverage.rs`; `crates/storage-sqlite/src/app/recovery_units/tests.rs`; `crates/marmot-app/src/client/history_recovery/recovery_runner/tests.rs` |
| `SweepUnanswered`, `openAttempt` | `OpenAttempts::begun` / `settled` / `refund_one` / `refund` (`crates/marmot-app/src/client/history_recovery/recovery_runner/open_attempts.rs`), `settle_primary_and_refund_peers` (`recovery_runner.rs`) | `crates/marmot-app/src/client/history_recovery/recovery_runner.rs`; `open_attempts::tests` |
| `ReleaseReceiptMidVisit`, `uncoverGen` / `attemptMark` fence | `uncover_released_second_tx` + `record_recovery_coverage` subtracting uncovers > `mark` (`crates/storage-sqlite/src/app/recovery_coverage.rs`) | `a_receipt_released_during_a_fetch_keeps_its_second_owed`; `a_write_subtracts_every_loss_imported_during_its_fetch` |
| `DrainStagedResolve`, `DrainStagedStillStalled` | `admission::drain` + `clear_satisfied_epoch_gaps` (`crates/marmot-app/src/client/history_recovery/recovery_runner/admission.rs`, `crates/storage-sqlite/src/app/account_recovery/demand.rs`) | `crates/marmot-app/src/client/history_recovery/recovery_runner/tests/epoch_gap.rs` |
| `Crash`, `Restart` | Durable SQLite recovery tables + `OpenAttempts` volatile drop on crash / reopen resumption | `epoch_gap_visits_survive_reopen_and_fence_stale_or_duplicate_work`; `state_survives_a_reopen` |
