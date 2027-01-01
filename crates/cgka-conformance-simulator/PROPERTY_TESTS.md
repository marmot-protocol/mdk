# CGKA Simulator Property Tests

Property tests generate many small cases and check rules that should hold for all of them. When one fails, proptest
shrinks the input so the failing case is easier to read.

General simulator properties live in `tests/proptest_invariants.rs` and use private generators in
`tests/support/proptest_support.rs`. The independent-reference differential property stays in
`tests/convergence_verification/independent_reference_model.rs` beside the bounded policy corpus and its
model/production conversion helpers.

## Case Counts

`cargo test -p cgka-conformance-simulator` runs the normal count.

`cargo test -p cgka-conformance-simulator --features conformance-slow` raises the count for broader search.

| Property | Normal cases | Slow cases |
| --- | --- | --- |
| Candidate graph selection | 128 | 1000 |
| Canonicalization dispositions | 128 | 1000 |
| Canonicalization replay | 128 | 1000 |
| Quiescence gate | 128 | 1000 |
| Capability negotiation | 24 | 200 |
| Send/leave convergence | 24 | 1000 |
| Varied delivery convergence | 12 | 500 |
| PQ varied delivery convergence (`0x0020` + `0x8011` + `0x8014`) | 8 | 200 |
| PQ multi-device `0x800d` convergence | 6 | 120 |
| Stored convergence restart equivalence | 8 | 40 |
| PQ stored convergence restart equivalence (`0x0020` + `0x8011` + `0x8014`) | 6 | 40 |
| Group-data publish lifecycle | 12 | 200 |
| Same-id replay | 16 | 500 |
| Upgrade publish lifecycle | 8 | 200 |
| Independent reference differential | 256 | 256 |
| Nested fork settlement | 2048 | 2048 |

## Properties

### `small_shrinkable_selector_inputs_match_independent_model`

- Generates: two bounded selector candidates, witness sets, and a convergence policy from a fixed ChaCha seed.
- Checks: the type-independent reference selector and production selector choose the same branch.

### `nested_forks_settle_alike_from_every_replay_start`

- Generates: a tree of up to nine commits with app messages at any of its epochs, from a fixed ChaCha seed.
- Checks: production and the reference model select the same branch when replay starts at the root or at any state on the
  selected branch's path, and that branch is at most the witness boost shorter than the longest one.
- Why: an independently restated policy can detect selector drift without coupling expected behavior to production
  code.

### `prop_candidate_graph_selection_is_order_invariant`

- Generates: candidate branch graphs with different fork depths, tip epochs, digests, witnesses, and policies.
- Checks: the selected branch is the same across original, reversed, rotated, and sorted candidate orderings. The
  selected branch must also be eligible.
- Why: relay order and local enumeration order must not change which branch wins.

### `prop_canonicalization_dispositions_are_order_invariant`

- Generates: symbolic proposal and app-message batches with selected-branch messages, losing-branch messages, pending
  proposals, duplicates, and delivery-order variants.
- Checks: accepted apps, invalidated apps, accepted proposals, dropped proposals, and already-seen messages stay the
  same after reordering.
- Why: the convergence layer must classify messages by branch validity and message id, not by arrival order.

### `prop_canonicalization_replay_is_already_seen`

- Generates: the same symbolic batch shape as the disposition property, with every message id already in the seen set.
- Checks: replay emits no app output, no invalidations, no drops, and no accepted proposals or commits. Every replayed
  occurrence is reported as already seen.
- Why: replay should be idempotent and should not produce app-visible events twice.

### `prop_quiescence_gate_controls_settlement`

- Generates: a selected commit, a generated settlement window, and an early timestamp inside that window.
- Checks: before the window closes, convergence status stays `Syncing`. At the window boundary, the same input becomes
  `Settled`.
- Why: the engine waits for branch races to settle before it publishes queued local work.

### `prop_capability_negotiation_matches_matrix`

- Generates: feature requirement levels, invitee support matrices, and create-time required-feature choices.
- Checks: missing required support rejects group creation. Supported required features become `Available`. Optional
  unsupported features become `Unavailable`. Optional supported features become `Upgradeable`.
- Why: capability negotiation should be predictable before a group is created and while deciding if a feature can be
  enabled later.

### `prop_convergence_under_intent_sequence`

- Generates: four-client setups (three initial members plus a standby invitee) and mixed `HarnessIntent` schedules
  (`Send`, `SelfUpdate`, `UpdateGroupProfile`, `PromoteAdmin`, `Invite`, `Remove`, and `Leave` across all client
  indices `0..n_clients`) under FIFO delivery.
- Checks: non-admin privileged intents fail with `NotGroupAdmin`; active-admin `Leave` fails with
  `AdminCannotSelfRemove` unless a co-admin exists and steps down first; every live active member converges on the
  exact epoch, sorted member-id roster, group name, and admin set; continuous founding members conserve published app
  payloads; and post-convergence bidirectional app probes decrypt in every direction.
- Why: full multi-operation user and admin lifecycles should converge cleanly without membership, admin, or profile
  divergence.

### `prop_convergence_under_varied_delivery`

- Generates: four-client mixed `HarnessIntent` sequences (`Send`, `SelfUpdate`, `UpdateGroupProfile`, `PromoteAdmin`,
  `Invite`, `Remove`, `Leave`) plus a delivery profile: FIFO, reverse, or seeded random.
- Checks: after draining to quiescence, live active members converge on the same epoch, sorted member-id roster,
  group name, and admin set, post-convergence bidirectional app probes decrypt in every direction under each delivery
  policy, and continuous founding members conserve all published app payloads whenever the schedule authors zero
  competing commits (`Send`-only or non-admin `Leave` schedules).
- Why: the same multi-operation logical histories should survive realistic relay reordering without dropping app
  messages or diverging on membership, admin policy, group metadata, or key-schedule state.

### `prop_stored_convergence_restart_equivalence`

- Generates: a three-client group, a generated group-data name, and a chosen committer.
- Checks: converging stored OpenMLS messages before restart and after rebuilding the engine over the same storage
  produces the same result, epoch, group name, and member count.
- Why: durable convergence input should replay the same way after process restart.

### `prop_pq_convergence_under_varied_delivery`

- Generates: four-client native `0x0020` + `ProtocolProfile::Current` + `0x8011` + `0x8014` setups (three founding
  members plus one standby invitee), mixed `HarnessIntent` schedules, and FIFO, reverse, or seeded-random delivery.
- Checks: live members converge on epoch, roster, group name, admin policy, `0x0020` ciphersuite, required `0x8011`,
  leaf-advertised `0x8014`, canonical exporter commitment, and post-convergence bidirectional decryptability.
- Why: native post-quantum groups must satisfy the same convergence and decryptability guarantees as `0x0001` groups
  under reordered delivery.

### `prop_pq_multi_device_account_devices_convergence`

- Generates: five-device / three-account (`alice` x2, `bob` x2, `carol` x1) native `0x0020` + `0x800d` + `0x8011` +
  `0x8014` setups, `multi_device_intent_seq` schedules including `RemoveOwnAccountDevices`, and varied delivery.
- Checks: cross-account `RemoveOwnAccountDevices` fails; same-account device removals, admin removals, self-updates,
  and concurrent sends converge on exact canonical state, `0x0020` ciphersuite, required `0x800d` and `0x8011`,
  `MAX_LEAVES_PER_ACCOUNT`, and bidirectional decryptability across live devices (zero decryptability on evicted
  devices).
- Why: N:1 account-device topologies must converge without leaking keys to removed sibling leaves or violating `0x800d`
  state rules.

### `prop_pq_stored_convergence_restart_equivalence`

- Generates: a three-client native `0x0020` + `ProtocolProfile::Current` + `0x8011` + `0x8014` group, a generated
  group-data name, and a chosen committer.
- Checks: converging stored OpenMLS messages before and after restarting the engine over the same storage produces
  identical `CanonicalizationResult`, epoch, group name, member count, and `0x0020` ciphersuite.
- Why: hybrid ML-DSA-44/X-Wing state and `0x8011` proofs must hydrate and replay identically across restarts.

### `prop_group_data_update_publish_lifecycle`

- Generates: a group-data name and a publish outcome: confirm or fail.
- Checks: confirm keeps the projected epoch and group name. Fail restores the previous stable state and permits a retry.
- Why: group metadata updates must obey the same pending-publish lifecycle as other group evolutions.

### `prop_true_same_id_replay`

- Generates: a two-client group and app payload bytes.
- Checks: the first delivery processes. Injecting the exact same transport message again returns
  `Stale { AlreadySeen }`, leaves the epoch unchanged, and emits no new events.
- Why: duplicate relay delivery must be safe.

### `prop_upgrade_confirm_or_fail_round_trip`

- Generates: a two-client group and a publish outcome for an upgrade.
- Checks: confirm advances one epoch. Fail restores the prior epoch and a retry can advance normally.
- Why: pending-publish rollback must leave the group in a reusable stable state.

## Cross-Adapter Contract Tests

### `engine_app_runtime_and_process_adapters_reach_equivalent_public_state`

- Runs: one canonical three-participant IR through the engine harness, the in-process `MarmotAppRuntime` adapter, and
  three isolated app participant processes.
- Checks: explicit accepted-publication checkpoints retain the same meaning for the engine's staged transport and the
  app adapters' already-published commands; all participants agree on epoch, roster, profile, and administrator state
  after a durable restart; app-runtime and process projections retain the same application-message multiset and public
  state commitment.
- Boundary: the engine harness exposes inbound delivery events, not the app's durable local-sender projection, and its
  event window is intentionally cleared by restart. The test compares those narrower engine observations only where
  their semantics overlap. On app/process adapters, a labelled accepted acknowledgement attests that the mutation's
  production command returned after publishing; the resulting `PendingResolution { resolution: "confirmed" }` is not
  independent transport-delivery evidence on those subjects. It does not claim exact MLS-state or
  active-decryptability evidence from app/process adapters.
- Why: fixture portability and capability preflight alone do not prove that production-shaped adapters execute the
  same scenario meaning.

### `app_runtime_and_process_adapters_recover_the_same_offline_projection`

- Runs: a companion form of the same three-participant IR through the app-runtime and separate-process adapters, the
  two subjects that declare participant-connectivity and retained-history capabilities.
- Checks: Bob misses a profile commit and application message while offline, Carol durably restarts, Bob reconnects,
  every participant performs a full-history repair, and both adapters reach the same public protocol commitment,
  roster, profile, administration, and duplicate-free application-message set. Bob's app-local online, reopen, and
  catch-up diagnostics pin the offline/recovery precondition rather than inferring it only from the final projection.
- Boundary: this is public projection evidence. Adapter-local message ids, runtime event counts, database paths, and
  other execution-specific observations are deliberately not compared.

### `four_party_cross_route_recovery_app_runtime_matches_unified_route`

- Runs: the four-participant cross-route topology through both the strict retained-engine subject and the full
  `MarmotAppRuntime` adapter. The app harness's real in-memory Nostr relay associates retained events with stable
  Scenario IR action ids. After verifying every harness participant is offline, a reversible database wrapper filters
  a selected event from relay queries without tombstoning the underlying event, then exposes the same retained event
  before full-history repair. This is deliberately relay-wide rather than the strict retained-relay subject's
  per-recipient visibility model, and avoids treating process timing or a live relay race as controlled delivery.
  Action selectors cover group-message events and action-local Welcome gift wraps admitted before a successful
  serialized app command returns; publications deferred beyond that command boundary (for example, a scheduled
  self-update) are not action-addressable on this adapter.
- Checks: the retained-engine reference reaches exact canonical equality, durable accepted/invalidated/accepted commit
  dispositions, no pending work, and all twelve active decryptability edges. The app run pins the intended split at
  the intermediate checkpoint, then requires every participant to reach the reference epoch, roster, administration,
  and depth-two profile with the complete, duplicate-free probe set and no pending confirmation. Participant-local
  invalidated-row evidence still follows the losing-branch withdrawal rule without comparing opaque local ids.
- Regression: the original harness used the Nostr database's destructive `delete` operation for temporary
  invisibility. That permanently tombstoned the event id, and a later unchecked `save_event` could not restore it. The
  old runs therefore did not prove the claimed restored-input contract. The focused
  `retained_relay_control_restores_hidden_history_for_offline_repair` test now pins that contract. After route
  unification and the queued-send scheduling repair, the positive oracle rejects every previously reviewed lag,
  missing-probe, and branch-split terminal surface. The ignored
  `four_party_cross_route_recovery_app_runtime_equivalence_soak` repeats the complete retained-control/app-runtime
  trial twenty times for reviewed evidence without adding that runtime to normal CI; the post-change PR run reached
  full public equivalence in all twenty trials.
- Boundary: the app adapter exposes public protocol and application projections, not exact MLS-state commitments, the strict
  subject's durable input ledger, or active decryptability probes; those stronger retained-engine checks remain a
  control rather than an app-runtime claim.

### `four_party_cross_route_recovery_processes_match_unified_route`

- Runs: the exact same `cross-route-app-runtime-recovery/v1` Scenario IR and digest through four child processes, each
  owning one full `MarmotAppRuntime` and an isolated encrypted SQLite root. The parent owns the same reversible local
  retained-relay control used by the in-process app harness. Offline actions checkpoint the public observation and
  stop the child/runtime, so open subscriptions cannot buffer events across the intended transport disconnection;
  reconnect reopens the same durable participant root.
- Checks: exact expanded schedule and input digest, four complete public checkpoints, the controlled two-branch
  intermediate state, final epoch/roster/admin/profile agreement, the complete duplicate-free five-message set, no
  pending confirmation, participant-local losing-branch withdrawal rules, one public commitment, and a real durable
  Zeta reopen. An ignored twenty-trial soak repeats the full process route outside normal CI.
- Boundary: runner-owned local relays declare `retained_relay_control`; externally supplied relay URLs fail capability
  preflight rather than pretending the runner can hide or restore their events. The process protocol still does not
  expose exact MLS commitments, durable input dispositions, or active decryptability probes. VM execution remains
  open.

### `four_party_cross_route_recovery_containers_match_unified_route`

- Runs: the exact shared four-party Scenario IR through the distributed container backend, with one non-root OCI
  container and one encrypted durable root per participant plus the runner-owned retained relay on an isolated
  network. Zeta's scenario-owned restart removes and recreates its participant container over the same durable root.
- Checks: the manifest source digest and canonical IR digest, exact expanded schedule, controlled intermediate split,
  stable final public protocol/application projection, losing-branch withdrawal rule, one public commitment, real
  durable reopen, successful infrastructure commands, and complete cleanup.
- Evidence: the nightly and weekly/manual lanes retain the exact scenario, normalized manifest, process report,
  distributed receipt, and any failure-corpus entry under `target/cgka-distributed-container-evidence`. Encrypted
  participant roots and the opaque-token relay control plane are ephemeral and are not uploaded.
- Boundary: this reuses the process protocol's strict public oracle. It does not claim exact MLS-state commitment,
  durable input dispositions, or active decryptability from a black-box container adapter.

## Shared Generators

### `intent_seq(3, range)`

Generates weighted send and leave sequences. Sends carry generated byte payloads. Leaves use non-admin clients.

Used by the send/leave convergence properties.

### `delivery_profile()`

Generates FIFO, reverse, or seeded-random bus delivery.

Used by varied delivery convergence.

### `confirm_outcome()`

Generates `Confirm` or `Fail`, skewed toward confirm.

Used by upgrade and group-data publish lifecycle properties.

### Local Symbolic Generators

Generate candidate graphs, canonicalization batches, quiescence inputs, capability matrices, and restart cases.

Used by selector, canonicalization, capability, quiescence, and restart properties.

### `generate_stateful_chat_journey_family(seed, cases)`

Generates ordinary canonical Scenario IR v3 from a symbolic legality model rather than driving `HarnessClient`
directly. The model tracks membership, administrator authority, connectivity, profile values, epochs, and recipient
delivery. It emits membership and retained-history profiles separately so pre-admission transport retry state is not
misclassified as a no-pending failure.

The generator is deterministic by family name, independent generator version, seed, and case index, plus a separately
versioned workload profile when applicable. Existing semantic reduction minimizes a saved failing scenario after
execution. `tests/simulator/stateful_generator.rs` independently replays the legal-action preconditions, checks the complete
action vocabulary and a remove/re-invite interaction across adjacent cases, runs both profiles through the report path,
and verifies that the input fixture was saved privately before execution. Removed identities return to the legal invite
set; a re-added identity can self-update again during its new membership tenure.

### `generate_large_group_pressure_family(seed, cases)`

Generates a replay-stable large-group catalog with a separately versioned workload profile. Six consecutive arms at
each size cover application-heavy fanout, incremental growth, sparse-admin sequential commits, up to sixteen competing
committers, interleaved application/commit traffic, and administrator handoff with remove/re-add plus restart. Size
blocks are cost-ordered at 10/16/20/32/50/64/100/128/200 members; metadata retains the 16/32/64/128 anchor and
10/20/50/100/200 boundary distinction.

`tests/simulator/large_group_family.rs` pins same-seed determinism, different-seed variation, prefix stability, family
registration, every size/admin regime, non-degenerate race arms, required action interactions, profile replay
provenance, exact retained-join versus strict pending-work coverage, and bounded decryptability cohorts that preserve
late-join/re-add and roster-tail representatives. The ordinary lane executes 10-member application-heavy and
incremental-join canaries. The suite compiles all 54 catalog shapes but does not execute large/xlarge cases in the
normal PR path.

### `generate_membership_reentry_family(seed, cases)`

Generates a ten-arm, replay-stable catalog dedicated to membership departure and re-entry. Eight arms use four
clients and cover one, two, and three remove/re-add cycles; victim restarts; self-updates between cycles;
self-update/removal and self-leave/removal races; self-leave followed by re-entry; and a stale original Welcome
followed by the trusted removal commit and a fresh Welcome. The final two arms use eight clients: one lets every
incumbent stage a sibling commit for the same self-leave before any commit is delivered; the other lets only two to
four seeded early committers do so while the remaining incumbents receive the winning branch first. Both then re-add
the departed member. Every successful re-entry sends a uniquely labelled application probe, and terminal oracles
require exact canonical equivalence, survivor input closure, the precisely named retained join-commit exception for
the re-added member, and active bidirectional decryptability.

`tests/simulator/membership_reentry_family.rs` pins deterministic replay, seed variation, prefix stability, family registration,
cycle counts, and every named interaction. All ten cases execute in the ordinary test lane. Case `7` specifically
guards that a fresh re-invitation is refused non-terminally while a delayed older Welcome leaves the victim apparently
active, then replays the byte-identical Welcome successfully after the victim processes the removal from its trusted
branch. That arm requires complete pending-work closure; cases `8` and `9` pin convergence and
re-entry after wider all-incumbent and partial-impact multi-auto-committer self-leave forks.

### `generate_offline_catchup_pressure_family(seed, cases)`

Generates a replay-stable retained-relay catalog for large terminal catch-up. Bob is a founding member, goes offline
before workload generation, and reconnects only after every application and state commit has been retained. Four
cost-ordered volume blocks contain 24/96/384/1,024 application messages and 4/8/12/16 commit rounds. Six arms cover
natural and reverse history, reverse three-copy replay, natural two-copy incremental plus full repair, reverse two-copy
restart after sync but before processing, and reverse three-copy competing commit waves.

`tests/simulator/offline_catchup_family.rs` pins same-seed determinism, different-seed variation, prefix stability, registration,
profile provenance (including exact distinct-committer and retained-copy counts), every volume/recovery arm,
terminal-only reconnect, the pre-catch-up zero-delivery boundary, the post-catch-up exact-one boundary, full Bob payload
multiplicity, exact canonical equivalence, no pending work, active decryptability, and encrypted file-backed
natural/duplicate canaries. A focused file-backed 384-message natural-history regression verifies that the production
512-row limit avoids a redundant retained-history refetch. The adversarial reliability CI lane runs a feature-gated
test override that reproduces the old 256-row refetch, and an ignored 256/512/1,024 sweep records row refusals plus row
and byte high-water marks for future policy decisions. Larger catalog blocks otherwise belong in isolated manual or
scheduled campaigns.

### `cross-route-restart-permutations/v1`

This bounded current-build catalog adds one reviewed durable reopen to the shared four-party cross-route scenario.
Twelve consecutive cases cover accepted create/admin/profile publications, the branch witness, branch ingestion, and
all four participants after retained-history repair. Seeds rotate the catalog rather than changing its membership, so
shards remain deterministic and a twelve-case run has a clear completeness claim. The generated family exercises the
full app runtime and strict public projection/payload oracle. A separate exact retained-engine family uses the same
isolated child runner so panic-shaped failures do not abort later cases. The complete public seed-0 catalog passed
12/12. The first exact run passed 9/12 and exposed three early Zeta publication-boundary failures. Minimization traced
them to cross-incarnation reuse of process-local pending handles in the simulator harness. Incarnation-scoped
bookkeeping fixed that adapter defect in MDK #1465, and the exact seed-0 catalog now passes 12/12 without a production
engine change. An explicit ignored test replays the catalog through the isolated-process adapter, whose validation
binds every restart action id to a matching durable `restarted` lifecycle event.

### Public app journey contracts

The fixed inputs in `tests/app_runtime_journeys/public_app_families.rs` cover the four generator-version-4 public families (send/leave,
membership re-entry, offline recovery and admin handoff) and the two generator-version-1 pressure companions below.
Counts describe each test's loop, including repeated generation where replay equality is the assertion;
they are not independent random samples.

| Check | Generated inputs | Count and rule |
| --- | --- | --- |
| Replay, prefix and capability contract | Each of six families: seed 7, indices 0–5 twice and 0–11 once; seed 42, indices 0–5 once | 30 generations per family, 180 total (108 distinct inputs). Repeated six-case outputs must match; the six-case prefix must match the twelve-case run; seed 42 must change actual workloads. All 72 seed-7 twelve-case outputs must select the app adapter, preflight and include payload expectations for every client. |
| Capability rejection | Send/leave, seed 7, index 0 | Three variants: remove public group-state observation, add private exact-equivalence assertion, or add private no-pending-work assertion. Each must fail preflight. |
| Checkpoint validation | Admin handoff, seed 7, index 0 | Five invalid variants: empty observers, unknown member, duplicate member, observer absent from membership, or admin absent from membership. Each must fail compilation. |
| Transition/checkpoint contract | All four families, seed 7, indices 0–5 | 24 cases. Require restart coverage, family-specific transition counts and a public checkpoint before subsequent traffic; admin grants must permit an edit and revocations must reject self-promotion before normal messaging. |
| Strict socket canaries | Seed 7, index 0 for all four families, plus admin handoff indices 1–3 | Seven executions across five explicitly ignored tests; admin indices 0 and 2 cover one grant/revoke cycle, and indices 1 and 3 cover two cycles, in both restart variants. Each execution has a 360-second timeout and must complete with no expectation, invariant, weak-oracle or missing-behavior failures. |

`tests/app_runtime_journeys/public_app_families.rs` covers deterministic replay, prefix stability, seeded workload variation and full
app capability preflight for send/leave, membership re-entry, offline recovery and admin handoff. The admin family
requires a delegated profile edit between every grant and revocation, with reopen on both sides across the catalog.
Version 4 also requires a precise unauthorized self-promotion refusal after each revoke, with no public-state
change or relay publication. The socket canary executes the revoke/reopen case and rejects a generic runtime
error substituted for the expected authorization refusal.
Explicit socket canaries execute through MarmotAppRuntime and per-participant SQLCipher databases. Their terminal
oracle mutation checks reject loss, duplicate messages, wrong membership count, wrong profile, wrong admin set and
divergent epochs. The public group checkpoint also rejects a same-size wrong roster and an epoch below the logical
mutation lower bound while accepting equal extra maintenance epochs. Unsupported adapters fail capability preflight.
These checks establish public behavior, not engine-private equivalence or exhaustive asynchronous schedules.

## Public pressure companion contracts

`public_catalog_is_replayable_and_preflights_without_private_capabilities` also covers the generator-version-1
admin-churn and late-join public families: same-seed replay, different-seed workload variation, six-case prefix
stability within twelve cases, complete app capability preflight, and payload expectations for every participant.
`public_pressure_catalog_preserves_admission_history_and_commit_depth` independently reconstructs recipients at
each send across twelve cases. It pins 4/8/16 administration rounds, 4/12/36 pre-admission profile commits, two
fresh admissions, and multiple reopen boundaries. Exact expected timelines must match that reconstruction.
`public_admin_churn_strict_canary` and `public_late_join_strict_canary` are explicit real-socket acceptance tests
with loss, duplicate, profile, roster, admin and epoch mutation checks; registration alone is not execution evidence.

## Current Gaps

- Under `prop_convergence_under_varied_delivery`, exact app-payload conservation is checked only on commit-free
  schedules (`commits_authored == 0`) because losing-branch application output is legitimately invalidated when
  competing commits race under reordered delivery.
- Under `prop_convergence_under_varied_delivery`, non-continuous members targeted by a competing `Invite`, `Remove`, or
  `Leave` may remain stranded on a losing branch outside the canonical roster (a losing-branch invitee lacks key
  material for the winning branch, and symmetrically a member evicted on the winning branch cannot derive post-removal
  epoch keys to observe follow-up commits or app witnesses that made the removal branch win); the property asserts that
  no continuous founder is ever stranded and that displaced clients cannot decrypt any post-convergence canonical
  probes (`regression_removed_member_stranded_on_losing_branch_converges_live_roster`).
- `HarnessClient::tick` does not re-drive `LeaveRequest` maintenance, so a leaver whose `SelfRemove` loses a commit
  race can stay on the canonical roster with `leave_in_progress == true` and is excluded from post-convergence
  bidirectional decryptability probes; generated admin-leave sequences also exercise explicit admin step-down followed
  by `leave` rather than `SendIntent::StepDownAndLeave`.
- Partition behavior is covered by fixed scenarios and generated families. The property-test delivery profiles cover
  FIFO, reverse, and seeded random delivery.
- File-backed restart and subprocess-kill coverage exercises close/reopen and crash recovery with an intact encrypted
  database and WAL. The current cross-route catalog covers reviewed public/durable action boundaries, while the
  engine's separate crash-hook matrix covers its four internal convergence-pass phases. Recovery from genuinely
  missing or corrupted local records is still future work.


## Seeded app generator and stimulus contracts

`tests/app_runtime_journeys/app_generated_variance.rs` checks deterministic replay/prefix behavior, structural diversity
across 128 seeds for each new app recovery family, population reachability, strict capability
preflight, and rejection of missing/unexercised runtime stimuli. Diversity compares operation order
without actors or payload text. The ignored process canary runs a seeded recovery schedule with real
participant process kills and a strict public-state/history oracle. Socket interruption and listener
restoration are independently exercised over real TCP in `src/relay_fault_proxy.rs`.

### Public large-group app coverage

`tests/simulator/app_large_group.rs` checks all six 10/20/50-member bulk/staged arms at three seeds for
registration, deterministic JSON replay, prefix stability, app capability compatibility, offline-cohort
size and full-population payload expectations. It bounds the number of generated steps so payload
checks do not expand once per participant/message pair. The whole-history assertion requires IR v3.
The ignored `large_group_app_canary` selects one case using `MDK_LARGE_APP_CASE=0..5`, preserves its
input/report, and mutates every participant's message/roster/profile observations to prove oracle
sensitivity. See `SCENARIOS.md` for the production-policy command and evidence boundaries.

See [app recovery expansion](APP_RECOVERY_EXPANSION.md) for generated contracts and weekly/manual campaign selection.
The expansion contracts cover indices 0–3, publication/event/reopen capability preflight, and strict recovery evidence;
`app_runtime::tests::unknown_group_tolerance_preserves_refusal_boundary` pins the transient error wrapper boundary.
