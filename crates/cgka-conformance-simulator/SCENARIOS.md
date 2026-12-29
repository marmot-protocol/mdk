# CGKA Simulator Scenarios

This is the human registry for simulator scenarios.

The JSON manifest and report files are the machine-readable inventory. This file explains what each scenario sets up,
what trouble it introduces, and what result the engine is supposed to produce.

## Scenario Types

Portable vectors live in `vectors/*.json`. They are the cross-implementation cases.

Rust-only harness scenarios live in `tests/simulator/canonical_scenarios.rs`. They cover engine behavior that still needs direct
harness access.

Generated families live in `src/family.rs`. They produce seeded adversarial `ScenarioSpec` cases. Promote one into
`vectors/` only when it should become a stable named contract.

Report and mechanics checks live in `tests/simulator/report_runner.rs` and `tests/simulator/canonical_scenarios.rs`. They check the
simulator tooling itself.

## Portable Scenario Vectors

These are the scenarios another implementation should be able to load from JSON and run.

### `three-client-message-exchange/v1`

- File: `vectors/three-client-message-exchange.v1.json`
- Setup: Alice creates a group with Bob and Carol. Each client sends one app message.
- Pressure: none. This is the smoke path.
- Expected: all three clients stay at epoch 1 with three members. Each client receives the other two payloads.

### `publish-fail/v1`

- File: `vectors/publish-fail.v1.json`
- Setup: Alice starts creating a group with Bob.
- Pressure: the create publish is reported as failed before the group is applied.
- Expected: Alice rolls back to the stable pre-publish state. The pending operation is recorded as rolled back.

### `invite-member/v1`

- File: `vectors/invite-member.v1.json`
- Setup: Alice creates a stable group with Bob, then invites Carol.
- Pressure: normal post-create invite path.
- Expected: Carol joins, recipients advance, and the trace records the member-add observation.

### `invite-publish-fail/v1`

- File: `vectors/invite-publish-fail.v1.json`
- Setup: Alice creates a stable group with Bob, then starts inviting Carol.
- Pressure: the invite publish is reported as failed.
- Expected: Alice restores the pre-invite epoch and member set. The group remains usable.

### `group-data-update/v1`

- File: `vectors/group-data-update.v1.json`
- Setup: Alice creates a group with Bob, then updates group data.
- Pressure: normal metadata commit path.
- Expected: recipients advance one epoch, keep the same member set, and project the requested name with the preserved
  empty description. This remains the backward-compatible Scenario IR v2 name-only contract.

### `group-profile-update/v1`

- File: `vectors/group-profile-update.v1.json`
- Setup: Alice creates a group with Bob, sets only the description, then sets only the name through Scenario IR v3.
- Pressure: partial-update preservation plus full profile propagation through the normal commit, publication,
  transport, and projection path.
- Expected: both clients project the requested values, match exact canonical MLS state, actively decrypt in both
  directions, and retain no pending work. Agreement on the same stale profile fails the expected-value oracle.

### `current-profile-required-set/v1`

- File: `vectors/current-profile-required-set.v1.json`
- Setup: Alice creates a current-profile group with Bob, Bob joins from the founding Welcome, and Bob sends the
  group’s first application message.
- Contract: GroupContext requires extension `0x0006`, proposal `0x0008`, and application components `0x8003` and
  `0x8009`; `0x8003` has GroupContext state while `0x8009` is LeafNode-only.
- Expected: creation is canonical at epoch 1 without publishing or confirming an ordinary founding commit; both
  clients retain the two-member group, and Alice receives Bob’s first application message.

### `admin-policy-update/v1`

- File: `vectors/admin-policy-update.v1.json`
- Setup: Alice creates a group with Bob as a non-admin, rejects Bob's first admin-policy edit, promotes Bob, lets Bob
  make an admin-gated group-data update, and then Bob removes himself from the admin set.
- Pressure: admin-policy app-component validation, admin authorization, role convergence, and post-demotion denial.
- Expected: an empty admin policy is refused as admin depletion, non-admin updates fail, both clients observe
  Bob's promotion and later
  self-demotion, and both clients converge at epoch 4 with Alice as the sole admin.

### `group-data-fork-recovery/v1`

- File: `vectors/group-data-fork-recovery.v1.json`
- Setup: Alice and Bob both update group data from the same epoch.
- Pressure: same-epoch group-data commit race.
- Expected: distributed convergence selects one branch, reorgs the loser onto it, and both clients converge at epoch 2 with a settled convergence decision recorded.

### `concurrent-invite-fork-recovery/v1`

- File: `vectors/concurrent-invite-fork-recovery.v1.json`
- Setup: Alice and Bob both invite a different member from the same epoch.
- Pressure: same-epoch invite commit race.
- Expected: one invite branch wins branch selection, the other is parked off the canonical branch, and active clients converge on the same member set with a settled convergence decision recorded.

### `account-devices-founding/v1`

- File: `vectors/account-devices-founding.v1.json`
- Setup: an explicit topology gives Bob two devices (`bob-phone`, `bob-laptop`) and Alice one, all supporting
  `marmot.group.account-devices.v1` (0x800d). Alice creates the group with both of Bob's devices; nothing asks for
  0x800d. Bob's laptop, which is not an admin, then removes his phone (`remove_own_account_devices`).
- Pressure: the creator's rule that a new group requires 0x800d when every founding leaf supports it, the joiners'
  acceptance of that state, and a same-account Commit in the first epoch after founding.
- Expected: Alice and Bob's laptop reach the same exact state at epoch 2 with two leaves, a state that requires 0x800d
  and satisfies its rules, and nothing is left pending.

### `account-devices-activation/v1`

- File: `vectors/account-devices-activation.v1.json`
- Setup: an explicit topology gives Alice two devices (`alice-phone`, `alice-laptop`) and Bob one. Alice's devices
  support `marmot.group.account-devices.v1` (0x800d) from the start and Bob's only after Alice's phone creates the
  group, so the group does not require it. Bob gains support and self-updates, and Alice's phone sends the Commit that
  makes the group require 0x800d.
- Pressure: the activation Commit through the normal publication, transport and apply path, with two leaves of one
  account in the group.
- Expected: all three clients reach the same exact state at epoch 3, that state requires 0x800d and satisfies its
  state rules, and nothing is left pending.

### `account-devices-activation-needs-support/v1`

- File: `vectors/account-devices-activation-needs-support.v1.json`
- Setup: Alice and Bob support 0x800d and Carol doesn't. Alice's first activation attempt is refused. Carol then gains
  support and self-updates, and Alice activates again.
- Pressure: the rule that every leaf must advertise a required component, and the upgrade path through a leaf refresh.
- Expected: the first attempt is refused before staging with `account_devices_activation_refused` and changes nothing;
  after Carol's self-update the activation lands, and all three clients reach the same exact state at epoch 3, which
  requires 0x800d and satisfies its rules.

### `account-devices-activation-loses-to-unsupported-invite/v1`

- File: `vectors/account-devices-activation-loses-to-unsupported-invite.v1.json`
- Setup: Alice and Bob are both admins. Bob gains support for 0x800d after the group is created and self-updates, so
  the group doesn't require it. From the same epoch, Alice activates 0x800d while Bob invites Carol, who doesn't
  support it.
- Pressure: activation racing a branch that adds a leaf that doesn't advertise the component. Both commits are
  privileged, so the authenticated committer bytes decide the race; here Bob's invite wins.
- Expected: Alice, Bob and Carol reach the same exact state at epoch 3 with three members, a state that doesn't require
  0x800d; Alice and Bob record a settled `tip_committer` decision, Alice's losing activation leaves no pending work, and
  a fresh activation attempt is refused while Carol lacks support.

### `account-devices-activation-wins-over-unsupported-invite/v1`

- File: `vectors/account-devices-activation-wins-over-unsupported-invite.v1.json`
- Setup: the same race with the roles swapped: Bob activates 0x800d while Alice invites Carol.
- Pressure: the same race, with the activation branch winning branch selection.
- Expected: Alice and Bob reach the same exact state at epoch 3 with two members, a state that requires 0x800d and
  satisfies its rules, with a settled `tip_committer` decision. Alice's losing invite is not retried and leaves no
  pending work. As in `concurrent-invite-fork-recovery/v1`, Carol's Welcome belongs to the losing branch and Carol is
  not run.

### `account-devices-own-device-removal-loses-to-admin-remove/v1`

- File: `vectors/account-devices-own-device-removal-loses-to-admin-remove.v1.json`
- Setup: Alice's phone and laptop and Bob are in a group that requires 0x800d from its founding, with Alice an admin.
  From the same parent, the phone removes Bob, a Commit that needs an admin, while the laptop removes the phone, a
  same-account Commit (`remove_own_account_devices`).
- Pressure: two devices of one account race. Both Commits share a committer, so only their priority classes separate
  them: the Remove of Bob is `privileged` and the same-account Remove is `ordinary`, whoever commits it.
- Expected: both of Alice's devices select the Remove of Bob with a settled `tip_priority` decision and reach the same
  exact state at epoch 2 with two leaves, a state that requires 0x800d and satisfies its rules, and no pending work.
  Bob is removed and not observed. A rule that gave the same-account Commit the admin class would leave the digest to
  decide.

### `account-devices-sibling-mutual-removal-race/v1`

- File: `vectors/account-devices-sibling-mutual-removal-race.v1.json`
- Setup: Alice and Bob's two devices (`bob-phone`, `bob-laptop`) found a group requiring `0x800d`. From epoch 1,
  `bob-phone` stages `remove_own_account_devices(["bob-laptop"])` while `bob-laptop` concurrently stages
  `remove_own_account_devices(["bob-phone"])`.
- Pressure: two sibling devices of one account mutually remove each other from the same parent. Both commits share
  `ordinary` priority and the same authenticated committer identity, forcing tie-breaking down to `tip_digest`.
- Expected: Alice records a settled `tip_digest` convergence decision at epoch 2 with 2 surviving leaves, `0x800d`
  required and valid, and no pending work.

### `account-devices-leaf-limit-boundary/v1`

- File: `vectors/account-devices-leaf-limit-boundary.v1.json`
- Setup: Alice (initially without `0x800d`) creates a 22-member group with 21 devices of Bob (`bob-01`..`bob-21`).
  Alice then enables `0x800d`, refreshes her leaf, and attempts `require_account_devices`. After `bob-21` departs via
  `SelfRemove` (leaving exactly 20 Bob leaves), Alice activates `0x800d` and attempts to re-invite `bob-21`.
- Pressure: exact enforcement of `MAX_LEAVES_PER_ACCOUNT = 20` on both activation and post-activation invitations.
- Expected: activation with 21 leaves fails with `account_devices_activation_refused`; once `bob-21` departs to 20
  leaves, activation succeeds; re-inviting `bob-21` as a 21st leaf is refused with `account_devices_leaf_limit_exceeded`; Alice and `bob-01` reach exact canonical
  equivalence at epoch 4 with 21 total leaves, `0x800d` required, and no pending work.

### `pq-native-founding-and-messaging/v1`

- File: `vectors/pq-native-founding-and-messaging.v1.json`
- Setup: Alice, Bob, and Carol configure native `0x0020` (`MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`)
  with `0x8010`, `0x8011`, and `0x8014` under the `current` profile. Alice founds a native `0x0020` group, members
  exchange application messages, Bob rotates via `self_update`, and Carol sends post-rotation traffic.
- Pressure: native post-quantum founding, `0x8014` Welcome wrapping, `0x8011` hybrid proof enforcement, and key
  rotation without classical fallback.
- Expected: all three clients reach exact canonical equivalence at epoch 2 with 3 members, observe `0x0020`
  (`is_post_quantum = true`), require `0x8011`, advertise `0x8010`/`0x8011`/`0x8014`, pass bidirectional
  decryptability probes, and retain no pending work.

### `pq-reinit-0x0001-to-0x0020-convergence/v1`

- File: `vectors/pq-reinit-0x0001-to-0x0020-convergence.v1.json`
- Setup: Alice, Bob, and Carol configure primary `0x0001` with supported `[0x0001, 0x0020]` and `0x8010`/`0x8011`/
  `0x8014`. Alice founds a `0x0001` group, exchanges `kind 462`/`kind 463` ReInit KeyPackage offers for `0x0020`,
  commits and settles Phase-1 `ReInit`, completes Phase-2 successor creation, and runs a post-upgrade `self_update` and
  application message exchange.
- Pressure: full two-phase `0x8010` ciphersuite migration from classical `0x0001` to post-quantum `0x0020`.
- Expected: all three clients converge on the successor group at epoch 2 with exact canonical equivalence, observe
  `0x0020` (`is_post_quantum = true`) requiring `0x8010` and `0x8011` with `0x8014` leaf advertisement, pass active
  bidirectional decryptability, and retain no pending work.

### `cross-route-own-commit-recovery/v1`

- File: `vectors/cross-route-own-commit-recovery.v1.json`
- Setup: Zeta and Alpha author simultaneous privileged profile commits from epoch 1. Alpha's lower authenticated
  ordering key first displaces Zeta's own branch, and the ordering follows authenticated committer bytes from
  deterministic scenario identities, not lexical labels. Yankee has already applied Zeta's root and extends it, while
  Observer retains the complete competing input set without authoring either root.
- Pressure: the early ordering winner and the eventual convergence winner deliberately disagree once Zeta's branch
  becomes deeper. Zeta restarts after losing its own root and before the deeper child arrives, forcing
  commit-addressed checkpoint recovery rather than in-memory or epoch-addressed rollback.
- Expected: all four clients record a settled convergence decision at tip epoch 3 and project Zeta's depth-two branch
  name (pinned per client, so agreement is not mistaken for attribution), expose exact canonical cryptographic
  equality, retain accepted dispositions for the selected root and child plus an invalidated disposition for Alpha's
  root, have no pending work, and decrypt active application probes in all twelve directions. Alpha's epoch trace
  pins the displacement itself — it leaves the epoch-1 fork source, lands on the winner at epoch 2, and follows it to
  epoch 3 — and the focused Rust regression pins Alpha's own root carrying both withdrawal events. App-runtime,
  process, container, and VM permutations remain separate Milestone 6 evidence.

### `cross-route-retained-history-recovery/v1`

- File: `vectors/generated-inputs/cross-route-retained-history-recovery.generated-input.json`
- Subject: the saved input pins `retained_relay`; replay cannot silently substitute the fast in-process packet bus.
- Setup: the same four participants and competing source-epoch profile commits as
  `cross-route-own-commit-recovery/v1`, with an explicit one-relay deployment topology.
- Pressure: relay visibility and incremental cursors give Yankee only Zeta's root, then give Zeta Alpha's competing
  root while hiding Yankee's deeper child. Zeta restarts after being displaced. The hidden events are then made
  visible and every participant performs a full-history query, which is required because the earlier incremental
  queries advanced beyond the temporarily hidden events.
- Expected: the retained-history path reaches the same epoch-3 Zeta branch — a settled convergence decision at tip
  epoch 3 and the winning branch name pinned per client — with exact canonical cryptographic equality,
  accepted/invalidated/accepted commit dispositions, no pending work, and active decryptability in all twelve
  directions. The regression also requires all four final full-history queries to inject retained objects, so a passing
  result cannot be explained by the packet bus healing the delivery schedule. The saved input's portable outcomes own
  the state, profile, convergence-decision, epoch-trace, pending-work, and decryptability contract; the focused Rust
  regression owns the retained-injection observations, the stable commit-disposition subset, and Alpha's own-commit
  withdrawal event pair.

### `retained-relay/exact-full-history-replay-after-restart`

- File: focused Rust regression in `src/retained_relay.rs`.
- Setup: Alice creates a four-member current-profile group, Bob goes offline, and Alice publishes six sequential
  profile commits plus one application payload after each commit. Bob catches up from an incremental retained-relay
  query and then restarts over encrypted file-backed SQLite.
- Pressure: after the restart, Bob performs an exact full-history query that returns the same retained transport
  wrappers, including the first commit whose peel context is now beyond the five-commit rewind horizon.
- Expected: Bob remains at epoch 7 with the four-member roster, the round-6 profile, and all six payloads from the
  incremental catch-up. The first commit wrapper is durably deduplicated without entering `PeelDeferred`, and the
  exact pending-work projection is empty.

### `cross-route-app-runtime-recovery/v1`

- File: constructed once by `cross_route_app_runtime_recovery_public_scenario` (with an engine-exact companion) and
  executed unchanged by `four_party_cross_route_recovery_app_runtime_matches_unified_route`,
  `four_party_cross_route_recovery_processes_match_unified_route`, and
  `four_party_cross_route_recovery_containers_match_unified_route`; promotion to a portable saved input still requires
  an adapter-neutral representation of reversible retained-event staging.
- Subject: the strict half uses retained-engine exact observations; the black-box half uses the public
  `MarmotAppRuntime` commands and projections in isolated participant processes. Every participant
  has a separate encrypted SQLite root and uses a real runner-owned local Nostr relay.
- Pressure: Alpha and Observer are offline while Zeta's root is retained; Yankee ingests that root, then goes offline.
  The harness reversibly hides Zeta's root from whole-relay queries before Alpha reconnects and authors its competing
  root, hides Alpha's root before Yankee reconnects and extends Zeta's branch, restarts Zeta, restores both retained
  roots, and performs repeated full-history repair. Every harness participant must be offline before relay-wide
  hiding; the step's named clients are not a per-recipient visibility filter.
- Current result: exact retained-engine settlement passes. On the unified same-epoch route with the queued-send
  scheduling repair, the app-runtime oracle now requires the same public epoch, roster, administration, depth-two
  profile, and complete duplicate-free probe set at every participant. The prior lag, missing-probe, and two-branch
  surfaces are historical pre-unification counterexamples and now fail the test; the reviewed post-change soak reached
  full public equivalence in all twenty trials. The process adapter and scheduled container checkpoint now call one
  shared public report oracle after real child-runtime disconnect/reopen boundaries; the process twenty-trial soak
  remains opt-in. Exact external-adapter cryptographic commitment, active-decryptability, complete application
  disposition, VM execution, and per-durable-transition permutations remain open.

### `convergence-committer-selected/v1`

- File: `vectors/convergence-committer-selected.v1.json`
- Setup: Alice and Bob are both admins; each invites a different member from the same epoch. Carol is a passive observer who commits nothing.
- Pressure: two competing privileged commits reach Carol at once, so her convergence selector — not the fork-recovery seam — picks the canonical branch.
- Expected: Carol's settled `convergence_decision` selects the branch by authenticated committer identity (`tip_committer`) at tip epoch 2, with no app-witness quorum.

### `convergence-witness-selected/v1`

- File: `vectors/convergence-witness-selected.v1.json`
- Setup: Alice and Bob are both admins; each invites a different member from the same epoch. Carol is a passive
  observer. Two distinct senders post app messages on Alice's branch, and Carol delivers (applies) them before Bob's
  competing same-epoch commit reaches her.
- Pressure: Carol has already delivered the app messages on Alice's branch when Bob's competing commit arrives, forcing
  a fork reorg. The app-witness quorum must survive that reorg and override the committer tiebreak — the case that
  matches real convergence-driven traffic.
- Expected: Carol's settled `convergence_decision` selects the witnessed branch at tip epoch 2 with `witness_quorum_met`
  and an app-witness score of 2 (decisive rule `effective_commit_depth`), and each app payload is delivered exactly once
  (no re-delivery on the reorg).

### `drop-queued/v1`

- File: `vectors/drop-queued.v1.json`
- Setup: Alice creates a group with Bob, then Bob sends Alice two app messages.
- Pressure: the first queued app message is dropped before delivery; the second is delivered.
- Expected: Alice stays stable, never receives the dropped payload, receives only the delivered payload, and Alice and
  Bob end in exact canonical equivalence with no pending work.

### `queue-faults/v1`

- File: `vectors/queue-faults.v1.json`
- Setup: Alice creates a group with Bob and Carol. Bob and Carol send app messages.
- Pressure: the bus duplicates, delays, releases, and reorders queued messages.
- Expected: Alice receives each valid payload once in the expected observed order. The Rust mechanics regression for
  this shape additionally captures the strict scenario-input ledger: two ingest attempts for the duplicated Bob event, one
  application acceptance, one delivery, one deduplication, and no remaining work for that event.

### `partition-clear-leave/v1`

- File: `vectors/partition-clear-leave.v1.json`
- Setup: Alice creates a group with Bob. Bob sends while partitioned, then sends after the partition clears and leaves.
- Pressure: partition, partition repair, and self-remove.
- Expected: Alice ignores the hidden partitioned payload, receives the visible payload, and ends with Bob removed and
  no pending work.

### `delayed-past-epoch-app-message/v1`

- File: `vectors/delayed-past-epoch-app-message.v1.json`
- Setup: Alice creates a group with Bob and Carol. Bob sends an app message at epoch 1. Alice later invites David.
- Pressure: Bob's app message is delayed until Carol has advanced to epoch 2.
- Expected: Carol peels the late epoch-1 app message from retained context and emits the payload once.

### `restart-delivery-faults/v1`

- File: `vectors/restart-delivery-faults.v1.json`
- Setup: Alice creates a group with Bob and Carol. Bob sends Alice an app message.
- Pressure: Bob's message is delayed, Alice restarts, and the released message is duplicated and reordered.
- Expected: Alice hydrates the stable group after restart, receives Bob's payload once, and Alice, Bob, and Carol end
  in exact canonical equivalence with no pending work.

### `route-equivalence/v1`

- File: `vectors/route-equivalence.v1.json`
- Setup: Alice creates a group with Bob, Carol, and Dave. Alice and Bob (both admins) race same-epoch
  `UpdateGroupData` commits and both confirm publication; both commits are withheld, then Bob — the
  deterministic ordering winner — restarts before either sibling is released, so he consumes the fork over
  durable storage with a fresh engine.
- Pressure: the same depth-1 fork is resolved by every member shape — the live committer (Alice, the
  ordering loser), the restarted committer over hydrated storage (Bob), and the passive observers (Carol and
  Dave) — all through the one distributed-convergence route. Both withheld commits are released in reversed
  order before anyone consumes the sibling branch.
- Expected: all four clients converge at epoch 2 with four members, each projecting the ordering winner's branch
  (`bob branch`, pinned per client so agreement is not mistaken for attribution),
  pass exact canonical equivalence, bidirectional decryptability in every direction, and no-pending-work, and each of
  the four records a settled convergence decision at tip epoch 2. The decryptability probe runs before the terminal
  `observe_exact` — it is a mutating probe, and a later observation is what the per-client convergence-decision pins
  read. Originally authored (as Slice B of option C) to prove the pairwise fast-path and the convergence
  route agreed; flipped into the unified-route acceptance pin when the pairwise route was deleted.

### `conversation/v1`

- File: `vectors/conversation.v1.json`
- Provenance: ported from the external multi-VM harness scenario catalog (`conversation.rb`).
- Setup: Alice creates a group with Bob and Carol. Two round-robin rounds where every member sends one message per
  round. Two rounds are the minimum that pins the no-duplicate-across-rounds property; what this vector adds over
  `three-client-message-exchange/v1` is `observe_exact` and `no_pending_work`, not round count.
- Pressure: none beyond sustained turn-taking traffic. This is the transcript-completeness smoke path.
- Expected: every client holds the exact four-payload transcript of the other members with no duplicates, all clients
  converge at epoch 1 with three members, and no pending work remains.

### `latecomer-forward-secrecy/v1`

- File: `vectors/latecomer-forward-secrecy.v1.json`
- Provenance: ported from the external multi-VM harness scenario catalog (`latecomer.rb`).
- Setup: Alice and Bob chat two pre-join rounds, then Alice invites Carol mid-conversation, then all three chat two
  post-join rounds. Pre-join ciphertext does reach Carol's mailbox.
- Pressure: forward secrecy. Carol must decrypt nothing from before her join even though she holds the ciphertext.
- Expected: originals hold pre+post transcripts; Carol's exact transcript contains only post-join payloads, and
  `payload_count` assertions pin two pre-join payloads at zero for her. Carol legitimately retains one undecryptable
  pre-join input as deferred transport work, so `no_pending_work` covers the original members only.

### `leaver-removal-secrecy/v1`

- File: `vectors/leaver-removal-secrecy.v1.json`
- Provenance: ported from the external multi-VM harness scenario catalog (`leaver.rb`), minus the re-add leg.
- Setup: four members chat, Alice removes Dave, the remaining members chat a gap phase, Carol self-leaves via the
  witness-commit path, and Alice and Bob chat a tail phase. Both departed members stay bus-attached with no partition:
  the gap and tail ciphertext really lands in Dave's mailbox (and the tail ciphertext in Carol's), and both are ticked
  after each delivery, so the zero assertions run against processed ciphertext the engine had to refuse — not against
  an empty or unread mailbox.
- Pressure: post-removal and post-leave secrecy plus the admin-removal and self-leave commit paths.
- Expected: Dave decrypts none of the gap or tail payloads and Carol decrypts none of the tail payloads
  (`payload_count` zero assertions cover every post-departure payload for each departed client); Alice and Bob hold
  the full transcript minus the departed members' silence and converge at epoch 3 with two members. `no_pending_work`
  covers Alice and Bob only: like the latecomer vector's pre-join input, Dave and Carol legitimately retain their
  undecryptable post-departure inputs as deferred transport work. The original harness scenario's re-add leg (removed
  member rejoins via a fresh KeyPackage) lives in `readd-after-eviction/v1`.

### `readd-after-eviction/v1`

- File: `vectors/readd-after-eviction.v1.json`
- Setup: Alice creates a group with Bob and Carol, removes Carol, then re-invites her with a fresh KeyPackage. Carol
  sends the first post-rejoin application message.
- Pressure: the rejoin Welcome lands on stale evicted local state, and the re-add commit reaches Carol as an
  old-epoch group message whose only retained peel snapshots are from her evicted era.
- Expected: the Welcome supersedes the stale live OpenMLS state, evicted-era retained snapshots are skipped as peel
  sources instead of failing ingest with `UseAfterEviction`, and all three clients converge at epoch 3 with Carol's
  post-rejoin payload delivered. The Rust regression for this shape is
  `removed_member_rejoins_via_fresh_welcome` in `tests/simulator/canonical_scenarios.rs`.

### `incremental-growth/v1`

- File: `vectors/incremental-growth.v1.json`
- Provenance: ported from the external multi-VM harness scenario catalog (`build.rb` + `growth.rb`).
- Setup: two founders chat, then Alice grows the group one member at a time (Carol, then Dave), renaming the group and
  running a full message round after each add.
- Pressure: staged growth with a commit per phase, and cohort-era forward secrecy across two join boundaries.
- Expected: each member's exact transcript starts at their own join era (`payload_count` assertions pin earlier-era
  payloads at zero for Carol and Dave), and all four clients converge at epoch 5 with four members. `no_pending_work`
  covers the founders only: as in the latecomer vector, Carol and Dave legitimately retain their undecryptable
  pre-join inputs as deferred transport work, so including them would fail on intended behavior.

### `multigroup-isolation/v1`

- File: `vectors/multigroup-isolation.v1.json`
- Provenance: ported from the external multi-VM harness scenario catalog (`multigroup.rb` and `pairs.rb`).
- Setup: the first multi-group vector, covering the full pairwise mesh over three clients. Alice founds group `a`
  with Bob and group `b` with Carol, and Bob founds group `c` with Carol, so every client sits in exactly two groups
  and one group's creator is not Alice. All three groups exchange application traffic through `in_group`-scoped
  steps.
- Pressure: cross-group encryption boundaries under overlapping membership, including a group whose creator is not
  the shared founder.
- Expected: every foreign payload is pinned at zero — Bob never observes group-b plaintext, Carol never observes
  group-a plaintext, and Alice never observes group-c plaintext (six `payload_count` assertions, one per foreign
  edge). Observation buffers are per-client, so each client's exact `received_payloads` list spans both groups it
  belongs to; the zero-count assertions carry the isolation claim. This vector absorbed `pairwise-threads/v1`, whose
  one addition over the two-group form was the group with a non-Alice creator.

### `admin-handover/v1`

- File: `vectors/admin-handover.v1.json`
- Provenance: ported from the external multi-VM harness scenario catalog (`handover.rb`).
- Setup: Alice promotes Bob, Bob renames, Bob promotes Carol, Carol renames, Alice demotes Bob, and the demoted Bob is
  denied a further admin edit. A final all-hands message round follows.
- Pressure: multi-hop admin succession where each newly promoted member exercises its authority, then loses it.
- Expected: all clients settle on the same admin set, converge exactly (`clients_exactly_equivalent`) at epoch 6 with
  the final transcript delivered and no pending work. Complements `admin-policy-update/v1`, which covers policy
  validation on a single promotion.

### `deferred-tick-catchup/v1`

- File: `vectors/deferred-tick-catchup.v1.json`
- Provenance: ported from the external multi-VM harness scenario catalog (`reconnect.rb`, with the soak/hour offline
  essence). Named for what the steps actually do: the engine subject declares no `ParticipantConnectivity`, so no
  transport-level disconnect happens; "offline" is modelled purely as Dave not ticking while his mailbox fills.
- Setup: four members chat, Dave stops ticking (daemon down; transport keeps delivering to his mailbox), the others
  chat and Alice renames the group, then Dave ticks once and catches up on everything.
- Pressure: offline catch-up across both missed application traffic and a missed epoch-advancing commit.
- Expected: Dave's exact transcript contains every message from all three phases, and all four clients converge on
  epoch, member count, and the renamed group with no pending work. Durable-relay offline recovery (subscription
  replay from retained histories) stays in the `adversarial-reliability` generated family per `retained_relay.rs`
  doctrine; this vector models mailbox catch-up.

### `late-welcome-backfill/v1`

- File: `vectors/late-welcome-backfill.v1.json`
- Setup: Alice creates a group with Bob, invites Dave, and the group advances two epochs while Dave's Welcome is
  withheld. The commits reach Dave before he can resolve the group. After the Welcome arrives and Dave joins at the
  invite epoch, duplicates of the missed commits are released, standing in for relay redelivery.
- Pressure: pre-join traffic is dropped without a durable record (the deliberate unknown-route flood posture), so
  the post-join redelivery must not be misclassified as a duplicate of terminal input.
- Expected: Dave joins at epoch 2, applies the redelivered commits to reach epoch 4, and sends the first post-join
  application message; all three clients converge on the tip. The Rust regression for this shape is
  `late_welcome_join_catches_up_via_redelivered_commits` in `tests/simulator/canonical_scenarios.rs`, and
  `commit_missing_proposal_defers_and_applies_after_proposal_backfill` pins the sibling missing-proposal deferral.

## Incident-Replay Vectors

These vectors were synthesized from forensic exports of real incidents by the former `incident-replay` adapter (removed
with the audit service those exports came from), then verified against the simulator before they were committed. They live under `vectors/incidents/`, and
`canonical_vector_fixtures_match_generated_traces` in `tests/simulator/canonical_scenarios.rs` runs them alongside the top-level
portable vectors.

### `fork-recovery-incident/v1`

- File: `vectors/incidents/fork-recovery-incident.v1.json`
- Setup: two clients create a group, then raise competing group-data commits from the same epoch — the concurrent-fork
  shape the adapter derives from a fork-recovery incident.
- Pressure: same-epoch group-data commit race with deferred delivery (no partition needed; the commits are concurrent).
- Expected: distributed convergence resolves the race on delivery, the designated winner's branch survives, and both
  clients converge at epoch 2 with a settled convergence decision at that tip recorded as the resolution evidence.

### `membership-fork-recovery-incident/v1`

- File: `vectors/incidents/membership-fork-recovery-incident.v1.json`
- Setup: two committers create a group, then raise competing membership commits (an invite race) from the same epoch,
  with the two invitees held out by a partition — the membership-fork shape the adapter derives from a fork-recovery
  incident whose contested tip is a membership/admin commit (`member_added`/`member_removed`/`admin_added`/`admin_removed`).
- Pressure: same-epoch membership commit race with deferred delivery, resolved by the convergence selector.
- Expected: distributed convergence resolves the race on delivery and both committers converge at epoch 2 with
  `member_count == 3` — the winner-agnostic proof that exactly one branch's invite survived — and a settled
  convergence decision at that tip recorded as the resolution evidence. Unlike the group-data fork, the resolution
  expectation is winner-agnostic (no branch-name label search), because real
  observer-recorded exports cannot join a commit's publisher (`account_ref`, the observing engine) to its committer
  (`actor_member_ref`, an MLS member id).

### `convergence-incident/v1`

- File: `vectors/incidents/convergence-incident.v1.json`
- Setup: two admins create a group with a passive observer, then raise competing invite commits from the same epoch —
  the committer-decided convergence shape the adapter derives from a convergence incident.
- Pressure: two competing same-epoch branches reach the observer, whose convergence selector — not the fork-recovery
  seam — picks the canonical branch.
- Expected: the observer's settled `convergence_decision` is decided by the authenticated-committer tiebreak
  (`tip_committer`) at tip epoch 2 with no app-witness quorum. Witness-decided convergence (the real-traffic case) is a
  documented follow-up: the harness does not yet count app-message witnesses through the stored-convergence path.

## Rust-Only Harness Scenarios

These are real simulator scenarios that are still tied to Rust harness details.

### `exact_oracle_matches_full_canonical_state_after_join`

- Setup: Alice creates a group with Bob and Bob joins from the Welcome.
- Pressure: the strict conformance projection is captured independently from both live engines.
- Expected: every exact leaf/capability, required and application component, lifecycle/profile/admin field, GroupContext
  hash, and exporter commitment matches. Sentinel unit tests separately prove that different member identities or
  exporter commitments fail `ClientsExactlyEquivalent` even when epoch and member count match. Both joined clients
  also pass `NoPendingWork`.

### `exact_observation_ledgers_commit_proposal_and_application_dispositions`

- Setup: Alice and Bob settle a group, Alice publishes a group-data commit and application event, and Bob publishes a
  self-remove proposal.
- Pressure: the exact observation correlates each action through randomized transport and content-derived ids after the
  commit sender has already advanced MLS state.
- Expected: the ledger contains stable scenario ids for all three input classes, the confirmed commit and published
  application event are accepted, and the proposal exposes its exact current pending, convergence-deferred, or accepted
  disposition. Convergence-deferred proposals are reported distinctly from transport-pending input.

### `exact_oracle_projects_terminal_disband_tombstone_across_restart`

- Setup: a current-profile solo member creates a group, requests disband, and advances the normal convergence path
  until the authenticated disband commit terminalizes the group.
- Pressure: live MLS state is deleted; exact observation must use only the durable tombstone, then survive a full
  engine/storage restart.
- Expected: the tagged terminal canonical state preserves group id, epoch, actor, origin commit, commit digest, and the
  canonical former-member roster; it passes `NoPendingWork` and is byte-for-byte unchanged after restart.
- Sentinel: an engine unit test proves that device-local committer-leaf status, roster order, and duplicate roster rows
  do not change terminal equality.

### `open_convergence_pass_survives_restart_and_walks_the_backlog_to_the_tip`

- Setup: Alice and Carol settle at epoch 1, the scenario moves onto virtual time, and one inbound commit edge opens
  Carol's convergence pass at base epoch 1.
- Pressure: Carol crashes and reopens (encrypted file storage, real close/reopen) 300ms short of the pass cutoff, then
  three more commits from Alice land on the reopened engine while the recovered pass still holds the boundary.
- Expected: mid-history Carol is still at epoch 1 with Alice four epochs ahead — an active pass pins the tip across the
  crash and the backlog. The settle tick at exactly the original 1000ms deadline clears the recovered pass, and Carol
  then walks 1→2→3→4→5, one generation per quiescence window, ending exactly equivalent to Alice with no pending work.
- Reason: scenario-level companion to the stale-pass-base field incident fixed in mdk#1182, over the durable
  convergence passes mdk#1110 added. The engine tests for that fix install a `base_epoch`/tip disagreement on the
  durable record directly, because the engine keeps a single tip authority and an active pass gates every path that
  could move the tip. This scenario pins that precondition from the
  public boundary: the disagreement the incident needed never arises, and the device still converges. The timing is the
  evidence that the *same* durable pass survived the crash — a pass reopened afterwards would carry a later deadline and
  leave Carol behind.
- Not portable yet, because the multi-process subject cannot carry the contract: `process_subject_descriptor`
  deliberately does not advertise `SubjectCapability::VirtualTime`, so `AdvanceTime` fails preflight as
  `unsupported_subject_capability` and the orchestrator's `tokio::time::sleep` arm never runs — and `node_protocol`
  exposes no clock surface, so there is no subject clock for the step to move. Each node's pass deadlines would run on
  real elapsed time, which is fine for a step that only needs settling slack and wrong for one whose contract is
  landing on a boundary. Promoting this to `vectors/` needs a node-side virtual clock and a capability the process
  subject can honestly advertise.
- The manual `AdvanceTime`/`Tick` walk is a choice, not an oracle workaround. `await_quiescence` advances virtual time
  to a fixed point and settles the recovered pass whenever it comes due, which erases the exact-deadline evidence —
  with it appended, shortening the settle tick to 900ms still passes. Ticking manually costs nothing under
  `--strict-oracle`: `VirtualTimeAdvance` recommends `OracleBehavior::QuiescenceState` *or*
  `OracleBehavior::NoPendingWorkObserved` after the last `AdvanceTime`, and this scenario runs `ObserveExact` after
  its final `AdvanceTime` and asserts `NoPendingWork`.
- Mutation evidence: deleting the durable pass on reopen, or ignoring the quiescence cutoff, both turn this scenario
  red. Shortening the post-restart settle tick from 300ms to 200ms — landing at 900ms instead of the recovered pass's
  original 1000ms deadline — leaves Carol with an unresolved convergence input and one epoch behind, which is the direct
  evidence that the deadline survived the reopen rather than being re-derived. Leaving an applied pass active at its old
  base epoch (producing the incident shape live) keeps it green, because the mdk#1182 discard reopens at the tip;
  replacing that discard with the pre-mdk#1182 durable halt turns it red with Carol's canonical `convergence_status`
  stuck at `unrecoverable`.

### `bidirectional_decryptability_probe_passes_for_settled_members`

- Setup: Alice creates a settled three-member group with Bob and Carol.
- Pressure: the active probe sends one exact logical application event from each member and exercises all six directed
  sender-to-recipient edges through normal send, Nostr transport peel, MLS decrypt, and application delivery.
- Expected: all six edges deliver, the exact canonical snapshots remain equivalent, and the probe leaves no pending
  work.

### `bidirectional_decryptability_probe_exposes_asymmetric_epoch_reachability`

- Setup: Alice and Bob begin settled; Alice confirms a group-data commit whose transport object is then dropped, leaving
  Alice one epoch ahead of Bob.
- Pressure: the active probe runs in both directions.
- Expected: Bob's past-epoch event still decrypts at Alice, while Alice's future-epoch event remains
  `transport_deferred` at Bob. `ClientsBidirectionallyDecryptable` reports only the failed Alice-to-Bob edge.

### `bidirectional_decryptability_probe_rejects_a_named_nonmember`

- Setup: Alice and Bob form a group while attached client Carol is deliberately not invited.
- Pressure: Carol is included in the active probe client set.
- Expected: Carol's send is recorded as a typed failed probe and the complete directed matrix cannot pass.

### `no_pending_work_rejects_bus_queue_and_unread_mailbox`

- Setup: Bob sends an application event to Alice after a stable two-member join.
- Pressure: observe once while the transport object remains queued, then again after delivery but before Alice ingests
  her mailbox.
- Expected: the progress snapshot names `bus_queue` and `bus_mailboxes` as blockers; after Alice ticks, the exact
  snapshot is empty.

### `no_pending_work_rejects_delayed_transport_then_accepts_drained_delivery`

- Setup: Bob sends an application event to Alice and the bus moves it into a named delayed queue.
- Pressure: assert before and after release/delivery/ingest.
- Expected: `NoPendingWork` initially fails with `bus_delayed`, then passes after the logical event is delivered and all
  transport work drains.

### `no_pending_work_rejects_unconfirmed_publish`

- Setup: a stable group stages an invite without confirming publication.
- Pressure: exact observation while the engine remains in `PendingPublish`.
- Expected: `NoPendingWork` fails with an engine blocker even if public epoch/member facts otherwise look coherent.

### `no_pending_work_does_not_claim_delivery_of_dropped_application_input`

- Setup: Alice sends an application event to Bob after a stable two-member join, then a transport fault drops the queued
  object before Bob receives it.
- Pressure: compare each client's local pending-work snapshot with Bob's exact recipient ledger/output observation.
- Expected: `NoPendingWork` passes for both clients once their local work is empty, while the independent delivery
  expectation fails because Bob never observed the application input. This sentinel keeps local quiescence distinct
  from end-to-end delivery.

### `convergence_e2e_from_peeler_ingest_to_group_events`

- Setup: two admins create competing invite branches and each sends an application event on its branch; two passive
  observers ingest the real Nostr-wrapped transport objects.
- Expected: each observer delivers the selected branch event exactly once and never projects the losing event. If the
  losing transport object never peels, its ledger entry remains explicitly `transport_deferred` and pending rather than
  being falsely labeled application-accepted or losing-branch-invalidated.

### `delayed_past_epoch_app_message_peels_from_retained_anchor`

- Setup: Bob sends an epoch-1 app message. Alice advances the group by inviting David. The old app message arrives late.
- Expected: Carol processes the late app message by using retained epoch context.
- Reason: the fixed vector covers the same behavior; this test keeps byte-level storage state close.

### `add_then_self_remove_via_harness`

- Setup: Alice creates a group with Bob and Carol. Bob leaves. Alice auto-commits Bob's self-remove proposal.
- Expected: Alice, Bob, and Carol reach epoch 2, and Bob is removed from the active group.
- Reason: the direct harness asserts the auto-commit path and member state.

### `deliberate_fork_via_harness`

- Setup: Alice and Bob concurrently invite different new members while a partition hides each branch.
- Expected: one branch wins by deterministic ordering. One peer reorgs onto it, and Alice and Bob end on the same
  member set.
- Reason: the test inspects harness tick outcomes and exact membership directly.

### `failed_invite_staging_does_not_poison_fork_detection_via_harness`

- Setup: Alice's duplicate-device invite is refused before commit staging. Alice then advances to epoch 2 by
  settling Bob's commit through convergence, and a partitioned Dave later delivers a sibling commit from the same
  source epoch.
- Expected: the sibling commit is adjudicated deterministically (stale losing branch or reorg onto the winner) — never
  a fail-closed `ForkedEpoch` — and Alice's group stays usable for a follow-up invite.
- Reason: regression guard for the historical phantom fork-detection bookkeeping bug (routing no longer consults
  committer-side bookkeeping at all); mirrors the cgka-engine test
  `rejected_duplicate_invite_does_not_poison_fork_detection` at the multi-client bus level. The harness test keeps
  its historical name; duplicate-device filtering now refuses this input before staging.

### `convergence-e2e-group-events/v1`

- Replay: `scenario_report_records_convergence_e2e_group_events` uses the observer prefix of
  `convergence-e2e-delivery/v1` generator 2, seed 99, cases 2 (FIFO) and 1 (applications first).
  Alice invites David then Grace while Bob invites Eve. Both branches publish a payload.
- Expected: Carol and Frank stay at epoch 1 on the initial virtual tick. After 1,000 ms each reports one
  1→3 change, adds David and Grace, and sees only Alice’s payload. Neither retracts Bob’s parked payload.
  Stopping before the founder drain isolates the two reported changes.
- The separate equal-depth harness race (`convergence_e2e_from_peeler_ingest_to_group_events`) checks
  the winning identity at epoch 2, input dispositions and quiescence.

### `welcome_before_commit_rejects_commit_echo_cleanly_via_harness`

- Setup: Bob is already in Alice's group. Alice invites Carol. Carol receives the welcome and the group-message echo
  together.
- Expected: Carol processes the welcome and retains the pre-join group wrapper as transport-deferred until it can be
  peeled or a local resource policy releases it.
- Reason: the trace format does not yet record stale classifications as portable expectations.

### `seven_member_future_epoch_backlog_queues_send_and_regenerates_after_restart`

- Setup: Alice creates a seven-member group. One observer misses Alice's self-update commit but receives 47
  future-epoch application wrappers, then originates an application of its own.
- Pressure: the observer's outbound preflight reaches the four-row foreground deferred-peel limit, restarts with both
  the backlog and queued intent durable, and later receives the withheld epoch-advance commit.
- Expected: accepting the observer's outbound intent emits no wire, reports the bounded foreground outcome, and leaves
  exactly one queued intent. Restart preserves that state. Delivering the missing commit peels the complete backlog,
  advances the observer, and regenerates its queued application for publication; its durable intent remains until the
  harness reports publication acceptance.
- Reason: this is production-shaped Nostr-wrapper and multi-client coverage; the 250ms blocked-peeler timing boundary
  remains a deterministic engine integration test rather than a portable protocol assertion.

### Asymmetric relay release (`tests/simulator/asymmetric_relay_release.rs`)

- Setup: Carol is offline while Alice and Bob produce history. Relay A holds every event except a chosen set that only
  relay B holds. Carol is released on A's coverage, ingesting A's events oldest first, and B's events arrive afterwards.
- Pressure: B's late events are an older application message, an older sender generation, a run from one sender, a
  commit A lacks, a rival commit at the same epoch, or the longer branch of a partition fork.
- Expected: a late application message opens up to five epochs back and not six; a late sender message opens up to 99
  generations behind that sender's last decrypted message and not 100; every A event behind a commit only B holds is
  deferred and opens once the commit arrives (the test defers eight, marmot-app's stall-backfill threshold when written;
  the app layer itself is not exercised); a late rival commit,
  and a fork whose losing branch is five commits deep, are adjudicated as the online members did.
- Sweeps: ignored tests walk each window and assert where it flips, including the sender ratchet's 1,000-generation
  forward distance, the deferred-peel row cap (with `test-policy-overrides`), and chain recovery stranding events 32
  epochs above a gap commit. Run them with
  `cargo test -p cgka-conformance-simulator --features test-policy-overrides --test simulator asymmetric_relay_release:: -- --ignored`.
- Reason: these windows decide whether the recovery runner can release a held group on one relay's coverage (#2660).

## Generated Scenario Families

Generated cases are deterministic for a fixed family name, independent generator version, seed, and case index, plus
a separately versioned workload profile when applicable. They are run directly as generated coverage.
A generated case becomes a vector only when we want it to be a stable named contract: for example, when it caught a
regression, covers a new semantic edge, or is the smallest readable example of a behavior.

### `cross-route-restart-permutations/v1`

- Generator: `generate_cross_route_restart_permutation_family` (generator version `1`).
- Setup: the shared current-build four-party cross-route topology creates simultaneous competing profile branches,
  grows the selected branch, carries an application witness, repairs retained history, and sends a terminal probe from
  every participant.
- Pressure: twelve catalog entries add one durable reopen after each reviewed publication/ingest boundary and after
  retained-history repair for each participant. A seed rotates the catalog order; twelve consecutive cases cover it.
- Expected: the app-runtime subject reaches epoch 5 with the exact four-member roster, three-member admin set,
  depth-two selected profile, and an order-insensitive multiset containing exactly one copy of every witness/probe
  payload. The explicit retained-engine form
  additionally requires exact private state, no pending work, and all twelve decryptability directions. The process
  form binds every restart action to a matching durable lifecycle event and applies the shared strict public oracle.
- Replay: the isolated family runner saves the complete selected input before execution and retains reports, fixture
  candidates, process measurements, and failure capsules per case. The exact retained-engine companion is registered
  separately as `cross-route-exact-restart-permutations/v1`, ensuring a panic in one private-state case cannot stop
  the rest of the catalog. Public and exact inputs use distinct scenario-name prefixes. The complete public seed-0
  execution passes 12/12. The first exact execution passed 9/12 and exposed three early-publication failures;
  minimization traced all three to the simulator carrying process-local pending handles across engine incarnations.
  MDK #1465 scoped that bookkeeping to the issuing incarnation, and the exact seed-0 catalog now passes 12/12 without
  changing production engine or protocol behavior. The original failures remain historical discovery evidence, not
  allowed results.

### `membership-reentry/v1`

- Generator: `generate_membership_reentry_family` (generator version `1`).
- Setup: the first eight arms use four clients; the final two use eight. A non-admin identity departs and rejoins
  through fresh KeyPackages. Seeded cases vary the victim, delivery order, and partial-impact committer count without
  changing the ten-arm catalog.
- Pressure: the catalog guarantees one clean cycle, two cycles, three cycles with victim restarts, self-updates between
  cycles, a same-epoch self-update/removal race, self-leave followed by re-entry, self-leave racing administrative
  removal, delivery of a withheld original Welcome followed by the trusted removal commit and a fresh re-invitation,
  a wider self-leave for which every incumbent stages a sibling commit before any commit delivery, and
  the corresponding partial-impact timing in which only two to four incumbents commit before the winning branch
  reaches the rest.
- Expected: every successful re-entry immediately sends an application probe. The terminal oracle requires exact
  canonical equivalence, the final complete roster at the exact epoch, no pending work for survivors, exactly the
  documented retained join-commit exception for the re-added member, and active decryptability in every direction.
- Status: all ten arms are ordinary executable regressions. The stale-original-Welcome arm at case `7` explicitly
  observes the fresh re-invitation's non-terminal refusal while the stale view is active, then replays a byte-identical
  Welcome after trusted removal and requires exact convergence with no pending work.
  Cases `8` and `9` require convergence and re-entry after all-incumbent and partial-impact multi-auto-committer
  self-leave forks, respectively.

### `chat-journey/v1`

- Generator: `generate_stateful_chat_journey_family` (generator version `2`). Version 2 makes removed identities legal
  fresh re-invitation candidates and guarantees the remove/re-invite interaction in each eight-case rotation.
- Setup: a four-participant legality model emits canonical IR v3 while tracking the roster, administrator set,
  connectivity, epoch, group profile, and application deliveries.
- Profiles: even case indices generate late-invite membership journeys on the engine subject; odd indices generate
  retained-history offline/catch-up journeys whose participants all joined at epoch 1.
- Pressure: every case contains application traffic and a profile update, while adjacent cases rotate invites,
  removals, admin changes, self-updates, restarts, offline windows, and reconnect repair.
- Expected: the modeled terminal epoch, roster size, group profile, admin set, and per-client deliveries match;
  surviving clients have exact canonical agreement and active bidirectional decryptability. Retained-history cases
  additionally reach global quiescence and no pending work for every survivor. Late-join cases do not falsely require
  the invitee's valid pre-admission transport retry rows to disappear.
- Replay: before action zero the report runner saves an owner-only, versioned generated-case input containing the
  selected subject adapter and expectations. `--generated-input FILE` reexecutes it through the same report path; the
  ordinary report, promotable vector candidate, and any failure capsule remain separate artifacts.

### Public app journey families

`public-app-send-leave/v1`, `public-app-membership-reentry/v1`, `public-app-offline-recovery/v1`,
and `public-app-admin-handoff/v1`
use `generate_public_app_journey_case` (generator version `4`) and the shared stateful journey model.
They default to `AppRuntimeHarness`: public Marmot app operations, real local Nostr relay sockets, and separate
SQLCipher databases. Existing engine families and private oracles are unchanged.

- **Send/leave:** seed chooses the departing member; even indices reopen it before leaving. The remaining admin
  must process departure, update the profile, and exchange fresh messages among all survivors. The departed member's
  exact history excludes later traffic.
- **Membership re-entry:** even/odd indices remove and freshly invite the same member once/twice. Traffic while
  absent must remain absent after re-entry; traffic before departure must persist. Indices 0/1 modulo 4 reopen the
  removed participant before the fresh invitation. The returning member sends after each admission.
- **Offline recovery:** indices modulo 3 select 4/8/12 offline messages with 1/2/3 interleaved profile changes;
  indices 3 through 5 modulo 6 repeat the offline/reconnect cycle. Bob remains offline for each entire batch.
- **Admin handoff:** seed chooses a non-founder who is granted admin rights, edits the group profile, then loses
  admin rights while retaining membership and messaging. Even/odd indices run one/two grant-revoke cycles;
  indices 0/1 modulo 4 reopen the delegate before exercising the grant, while 2/3 reopen after revocation.
  After every revocation (including reopen), the delegate attempts to promote itself and must receive
  `not_group_admin` without a relay publication or public-state change, then still sends an ordinary message.
  The final profile must match the delegate's edit and the final admin set must contain only the founder.
- **Shared oracle:** bounded checkpoints require all online members to agree on epoch, exact roster identities,
  admin identities and expected profile, with an epoch lower bound covering the requested mutations. Automatic app
  maintenance may advance beyond that lower bound. Visible payload-count
  checkpoints, exact terminal payload multisets for all four participants, expected active profile/admin state,
  fresh sends by every survivor, and history persistence across reopen followed by another send. These are serialized
  recovery journeys, not crash races or a proof of engine-private quiescence. Real relay timing is not seed-controlled.
- **Maintained tests:** `tests/app_runtime_journeys/public_app_families.rs` pins determinism, prefix stability, required interactions,
  capability rejection for private assertions, and explicit socket canaries whose oracles reject missing/duplicate
  messages and incorrect public state. Run and campaign commands are in `APP_PATH_COVERAGE.md`.

### `send-leave/v1`

See also the separate public companions below; they do not replace this engine oracle.

- Generator: `generate_send_leave_family` (generator version `2`)
- Setup: three clients start in one group. The generator emits app sends and self-remove leaves.
- Expected: remaining live members converge on exact canonical state after a final global drain and report no pending
  work. The current leave shapes intentionally expose retained proposal/schedule work as a strict failure.

### `convergence-e2e-delivery/v1`

- Generator: `generate_convergence_e2e_delivery_family` (generator version `2`).
- Setup: the real-peeler invite-fork scenario runs with generated delivery mutations, then a settle tail delivers and
  ticks the founders, accepts outstanding outbound work, runs an active bidirectional decryptability probe, and
  observes the founders exactly.
- Pressure: duplicate, delay, release, and reorder before observer clients tick.
- Replay: `convergence_e2e_delivery_family_runs_generated_variants` checks all 12 seed 99 inputs
  against single-case regeneration. It executes each distinct schedule once, including its expectations.
  The first representatives are 0 (release), 1 (reverse), 2 (FIFO), 4 (duplicate then reverse),
  6 (duplicate) and 7 (deliver before release).
- Expected: the mid-schedule observation stays branch-dependent, and so does the selected branch itself — app-witness
  scoring can hand the win to either committer depending on the delivery schedule, and the losing branch's commits
  deliberately remain reconsiderable deferred candidates on non-committing clients. The generated expectations
  therefore pin the schedule-invariant claims: every scripted accepted acknowledgement confirms, the founders converge
  and are exactly equivalent, and post-selection application traffic decrypts in every founder direction. Final
  epoch/member-count and a whole-roster no-pending-work claim are deliberately not asserted.

### `admin-churn/v1`

- Generator: `generate_admin_churn_family` (generator version `2`). In version 2 alice starts as the only admin, so
  every promotion is a change: setting what the group holds sends no commit.
- Provenance: ported from the external multi-VM harness scenario catalog (`cheeky.rb`, `committy.rb`, `crashy.rb`
  essences, without their wall-clock scheduling).
- Setup: the family rotates through four arms.
- Expected: each arm carries semantic expectations for convergence, exact transcripts, and pending work, then performs
  the final drain with exact-state assertions.

#### Admin-Churn Arm `0`: Seeded Sequential Churn

- Setup: four members, all promoted to admin. Four rounds where a seeded admin either renames or toggles a non-founder
  in or out of the admin set, with a full message round after each commit.
- Pressure: sustained admin-set and metadata churn with traffic between commits.
- Expected: all clients converge at the deterministic final epoch with exact per-client transcripts.

#### Admin-Churn Arm `1`: Competing Admin-Policy Commits

- Setup: two admins race admin-policy commits from the same epoch; the delivery order of the two commits is drawn from
  the seed. After the race settles, an admin retained under both candidate outcomes pins the admin set with a
  follow-up policy commit.
- Pressure: same-epoch admin-authority race, the admin-set analog of the chaos group-data fork.
- Expected: the race winner stays schedule-dependent and unasserted, but authority is enforced afterward: the
  retained admin's pinning commit must succeed, both non-admins' privileged updates must be rejected in place
  (`not_group_admin`), and every client observes the pinned admin set. All clients converge two epochs past the race
  with exact post-race probe transcripts.

#### Admin-Churn Arm `2`: Restart Between Publish and Delivery

- Setup: a seeded admin publishes a rename commit and restarts before delivery; every member then sends into the
  recovered group.
- Pressure: crash-shaped interruption between commit publish and delivery.
- Expected: the restarted client hydrates the stable group, its post-restart send lands everywhere, and all clients
  converge with exact transcripts.

#### Admin-Churn Arm `3`: Latecomer Under Commit Pressure

- Setup: the founder keeps rename pressure up, then invites a fourth member and publishes another rename before the
  delivery round that completes the join, so the welcome and the next commit travel in the same flight; all four then
  exchange traffic. Pre-join traffic is partitioned away from the latecomer's process (ciphertext-exposure forward
  secrecy is the `latecomer-forward-secrecy/v1` vector's job).
- Pressure: a join genuinely racing sustained commit pressure.
- Expected: the latecomer never observes pre-join plaintext (zero-count assertions), every member holds its exact
  transcript (founders carry pre-join and post-join traffic), and every client converges. The strict pending-work
  assertion is scoped to the founders, and the joiner carries a
  `no_pending_work_except_retained_join_commit` assertion: a welcome-joined member currently retains exactly its own
  join commit as a permanently deferred transport input, and any other pending work still fails the case. The
  retained join commit itself is tracked as a harness coverage gap.
### Public admin churn and late joining after commit history

`public-app-admin-churn/v1` and `public-app-late-join/v1` use
`generate_public_app_pressure_case` (generator version `1`). Both select the full app runtime, real local Nostr
relay and per-participant SQLCipher databases. They are public companions to the serialized administration and
latecomer motifs in `admin-churn/v1`; the original engine scenarios and private assertions retain their meaning.

- **Admin churn:** indices modulo three select 4/8/16 rounds of alternating profile and admin-policy changes,
  after an initial delegation. Seeds choose the delegate, authorized editor, policy target and message sender.
  Every round includes a message, with a participant reopen halfway through the workload.
- **Late join:** two founders accumulate 4/12/36 profile commits and one message per four commits before inviting
  the other participants individually. Each admission is followed by another profile commit and a joiner send.
  Indices 0–2 reopen the founder before admission; indices 3–5 reopen each joiner after admission. The largest
  arm starts admission after a long history; a fresh Welcome must establish the current state. This is serialized admission after commit
  pressure, not a claim to reproduce the engine arm's forced same-flight Welcome/commit delivery or a commit race.

Every mutation must reach the modeled roster, admins and profile jointly among the online members. All active
members send after the workload; complete histories must persist across another reopen. The late joiners' exact
payload multisets exclude all pre-admission messages, including the first joiner's send at the second joiner.
The adapter can catch up an account before it has a group projection, while explicit observation of a missing
group remains an error. These companions do not claim private MLS equivalence, internal input closure, or forced
relay ordering. Socket timing and cryptographic randomness are not controlled by the seed.

The six-case catalogs repeat at higher indices; distinct seeds vary legal actors and join order. Use a 900-second
isolated-worker deadline for the 36-commit history. The ordinary generator tests check replay/prefix stability,
capability preflight, exact admission histories and workload depth. Explicit strict socket canaries include the
same loss/duplication/state oracle mutations as the original public families.

### `bounded-convergence-pressure/v1`

- Generator: `generate_bounded_convergence_pressure_family` (generator version `2`). Version 2 adds the confirmed
  pending-resolution expectations the strict oracle requires for the labelled publication acknowledgements; scenario
  steps are unchanged.
- Setup: four clients, Alice and Bob admins. Both admins race same-epoch `update_group_data` commits and both confirm
  publication; each rival commit is withheld, then released in a seed-derived order so every member ingests the fork.
- Pressure: **finite** and deliberately so. One application send per client is issued after the rival branch is ingested
  — inside the quiescence window the committers wait out — then one committer restarts mid-resolution and a further send
  follows. The settled tail applies exactly three self-updates, one profile commit, and one admin-policy commit, ordered
  by seed.
- Time discipline: an explicit `advance_time` before the race activates controlled virtual time, so the quiescence
  window is a real deadline rather than the far-future tick shortcut. Every settle from that point on is
  `await_quiescence`; the bare ticks that remain deliberately wake participants *without* settling them.
- Expected: eventual quiescence, exact canonical equivalence and no pending work across all four clients, the pinned
  post-race group profile and admin set, and bidirectional decryptability. The decryptability probe runs before the
  terminal `observe_exact` for the reason given in the `route-equivalence/v1` row. Bounded queue behavior is a
  `scenario_inputs_pending` resource assertion at peak pressure; bounded time is the `await_quiescence` watchdog budget
  itself, whose `TimedOut` status is a failure — no separate metric is invented.
- Scope fence: the campaign claims eventual quiescence for **bounded** input only. It makes no progress claim under an
  unbounded self-update stream (reliability plan PDR-2/L3), which is a deliberate non-guarantee.
- Status: `bounded_convergence_pressure_family_generates_the_declared_campaign_shape` gates the generator in CI. The
  runnable gate `bounded_convergence_pressure_family_settles_every_seeded_permutation` passes since mdk#1472 (the
  engine re-arms the queued-intent drain when a pass closes and no longer re-prepares an in-flight regenerated
  intent). It runs in the nightly lane; the PR smoke lane excludes it as one of the multi-minute generated batches.

### `large-group-pressure/v1`

- Generator: `generate_large_group_pressure_family` (generator version `2`, workload-profile version `1`). Version 2
  leaves out Incremental Growth's final admin assignment when the founders already are those admins: setting what the
  group holds sends no commit.
- Size curve: six consecutive cases share one size, ordered by execution cost at 10, 16, 20, 32, 50, 64, 100, 128,
  and 200 members. Metadata distinguishes the 16/32/64/128 anchors from the 10/20/50/100/200 boundaries. A complete
  size/arm catalog is therefore 54 cases; larger case counts repeat the stable catalog under new seeded choices.
- Administrator curve: every six-case size block covers founder-only, three-admin, approximately 10%, approximately
  50%, and all-member administrator populations. Administrator population and active committer width are separate:
  a dense administrator group can still run a two- or eight-committer workload. Regimes rotate across arms by size,
  while the competing and mixed arms never receive founder-only because their contract requires an actual race.
- Workload metadata: every generated input and report records size tier, member count, initial/final admin counts,
  committer mode/count, authored application count, workload commit count, traffic profile, formation, and disruption.
  Authored application count is distinct from recipient fanout: one 200-member send round creates 39,800 directed
  recipient deliveries before the active probe.
- Oracle: every case requires exact canonical equivalence across every live member and pins the final member count,
  administrator policy, group profile, input closure, and active decryptability. Exact application payload multisets
  are checked on a deterministic cohort of at most six clients containing representatives of the founder, admin,
  committer, ordinary-member, late-join/re-add, and roster-tail roles. Priority roles are selected before the cohort is
  roster-ordered, so truncation cannot silently discard the re-added or tail representative. This bounds probe cost
  without weakening whole-group state and pending-work checks.
- Join boundary: incremental-growth and remove/re-add arms name the existing welcome-join harness condition directly.
  Every late joiner must retain exactly its own transport-deferred join commit and no other pending work; all other
  clients must have no pending work.

The six arms are:

1. **Bulk Application Fanout** — bulk create, one authored message per member, and two sequential profile commits.
2. **Incremental Growth** — four founding members, bounded invite batches, final admin assignment, checkpoint traffic,
   and a final profile commit.
3. **Sparse-Admin Sequential** — sequential profile commits interspersed with traffic plus a non-admin authorization
   rejection whenever the selected admin regime leaves a non-admin.
4. **Competing Commits** — up to sixteen active admins race same-epoch profile commits under seeded reorder and one
   duplicate, followed by commit-heavy application traffic and a canonical pinning commit.
5. **Mixed Interleaved** — application traffic before and after a seeded multi-admin commit wave, followed by a
   canonical pinning commit.
6. **Admin Handoff / Churn / Restart** — the founder hands authority to a successor, the successor removes a member,
   restarts before delivery settles, re-adds the member, and verifies the rejoined non-admin cannot mutate policy.

`mid_size_application_heavy_canary_passes_strict_oracles` and
`mid_size_incremental_join_canary_passes_strict_oracles` are the ordinary 10-member executable gates; the latter
exercises the retained-join pending-work condition. Generator tests compile the complete 54-case catalog without
executing the expensive large/xlarge cases. Run 32/64-member blocks in nightly isolated workers and keep
128/200-member execution scheduled or manual until measured budgets justify wider promotion.

A refused engine create remains a serializable subject-step failure. Default regressions inject that refusal through a
test-only peeler wrapper in `subject::tests`. The real 64-member bulk case `8001/30` is an opt-in positive regression
for extended NIP-44 wrapping:

```sh
cargo test -p cgka-conformance-simulator --locked --bin cgka-conformance-campaign -- \
  --ignored --exact tests::large_group_pressure_8001_30_passes_extended_nip44
```

That fixture persists `GeneratedScenarioInputV1` first, then replays it with the campaign worker
(`--worker --input FILE --storage file --out NEW_DIR`) and checks the strict report and fixture candidate.
Do not commit generated replay artifacts or checkpoints.

### `pq-large-group-pressure/v1`

- Generator: `generate_pq_large_group_pressure_family` (generator version `2`, workload-profile version `1`; version 2
  as above).
- Setup: mirrors the six-arm cost-ordered size/admin/traffic catalog of `large-group-pressure/v1` under
  `ProtocolProfile::Current` with every member configured for native `0x0020`
  (`MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`), `0x8010`, `0x8011`, and `0x8014` before founding.
  Keeping it as a separate versioned family preserves `large-group-pressure/v1` case hashes unchanged.
- Pressure: ML-DSA-44 / X-Wing wire sizes, ratchet-tree thresholds, `0x8014` Welcome wrapping, `0x8011` hybrid identity
  proof enforcement, and multi-member fanout and churn under native `0x0020`.
- Expected: exact canonical equivalence across every live member, `0x0020` (`is_post_quantum = true`) observed with
  `0x8011` required and `0x8010`/`0x8011`/`0x8014` advertised, exact payload multisets on the representative cohort,
  active bidirectional decryptability, and exact pending-work closure. Ordinary executable canaries run the 10- and
  16-member arms in `tests/simulator/pq_pressure_and_chaos.rs`, with a 32-member arm available as an explicit ignored
  stress test.

### `convergence-chaos/v1`

- Generator: `generate_convergence_chaos_family` (generator version `6`).
- Setup: the family rotates through the case classes below.
- Expected: each case carries semantic expectations for convergence, rollback, payload delivery, or recovery, then
  performs a final global drain with exact-state and pending-work assertions.
- Seed behavior: the rollback (`2`) and storm shapes (`6`, `7`, `8`, `9`) draw their delivery schedule from the seed,
  so distinct seeds exercise distinct adversarial orderings. Convergence, rollback, and payload-set expectations are
  invariant under delivery schedule, so they stay fixed while coverage grows with the seed. The remaining shapes are
  pure functions of the case index.

#### Chaos Class `0`: Invite Fork

- Setup: Alice creates a group with Bob. Alice invites David while Bob invites Eve.
- Pressure: same-epoch invite race under restricted delivery.
- Expected: Alice and Bob converge at epoch 2 with one added member and one recovery observation.

#### Chaos Class `1`: Group-Data Fork

- Setup: Alice and Bob both update group data at epoch 1.
- Pressure: same-epoch metadata commit race.
- Expected: both clients converge at epoch 2 and record recovery from one losing branch.

#### Chaos Class `2`: Rollback Queue Faults

- Setup: Alice rolls back a group-data update. Bob sends several app messages after the rollback.
- Pressure: a seed-driven delivery reorder of the post-rollback messages, plus a duplicated and delayed copy of one app
  message released after Alice has already processed the original.
- Expected: Alice remains at epoch 1 and receives Bob's post-rollback payloads once each, in the seed-driven delivery
  order (the released app duplicate is deduped). Definite publication failure retracts the undelivered commit before
  local rollback, so Bob remains at epoch 1 and the strict final drain observes exact equivalence.

#### Chaos Class `3`: Partition Leave

- Setup: Bob sends while partitioned, sends again after heal, then leaves.
- Pressure: partition, heal, and self-remove.
- Expected: Alice receives only the post-heal payload and ends with Bob removed.

#### Chaos Class `4`: Delayed Past-Epoch App

- Setup: Bob's epoch-1 app message is delayed while Alice invites David.
- Pressure: late app delivery after an epoch advance, followed by controlled virtual-time advancement past the durable
  local deferred-peel residence deadline.
- Expected: Carol accepts the late app payload from retained context. David receives no historical payload; his opaque
  pre-join wrapper is released as `resource_refused` without terminal dedup, and strict pending work reaches zero.

#### Chaos Class `5`: Stable Queue Faults

- Setup: Bob and Carol send to Alice.
- Pressure: duplicate, delay, release, and reorder on stable app messages.
- Expected: Alice receives each valid payload once.

#### Chaos Class `6`: Large Message Storm

- Setup: Alice creates a 21-member group. Every other member sends.
- Pressure: large group plus a seed-driven app-message delivery reorder.
- Expected: Alice observes all expected payloads and stays at epoch 1 with 21 members.

#### Chaos Class `7`: Large Partitioned Storm

- Setup: Alice creates a 25-member group. Other members send while only Alice is allowed by the partition.
- Pressure: large group with partitioned delivery and a seed-driven reorder.
- Expected: Alice observes the expected payloads and keeps 25 members.

#### Chaos Class `8`: Large Commit Storm

- Setup: Alice creates a 21-member group. Eight members race group-data commits.
- Pressure: multi-committer same-epoch commit storm plus a seed-driven duplicate and reorder.
- Expected: the committers converge at epoch 2 with 21 members and the same branch-sensitive group name. Group-data
  commits change only the group name, so the convergence oracle compares the observed name (not just epoch and member
  count) to reject a permanent fork where committers settle on competing branches.

#### Chaos Class `9`: Mixed Large Storm

- Setup: Alice creates a 21-member group. Members send app messages, then eight members race group-data commits.
- Pressure: large app-message load (seed-driven reorder) followed by a commit storm with a seed-driven duplicate and reorder.
- Expected: the committers converge at epoch 2 with 21 members and the same branch-sensitive group name (see Chaos Class
  `8`). The application phase is not cleared: every observed committer must retain the exact seed-ordered payload set
  addressed to it, so the later commit storm cannot hide a dropped, duplicated, or unaccounted application message.

#### Chaos Class `10`: Restart Delivery Faults

- Setup: Bob sends to Alice, the message is delayed, Alice restarts, then delivery is duplicated and reordered.
- Pressure: restart plus delayed duplicate delivery.
- Expected: Alice hydrates from storage and receives Bob's payload once.
- Fixed vector: `restart-delivery-faults/v1`.

## Tooling And Report Checks

### Adversarial Reliability Catalog

`adversarial-reliability/v1` (generator version `4`) rotates through twelve deterministic workload shapes: retained-history offline floods;
sustained app/proposal/commit traffic; self-update versus admin progress; a named unrecoverable losing-branch invite;
unequal relay reconciliation; restart boundaries plus the engine's real SIGKILL durable-phase matrix; multi-group noisy
neighbors; replay-budget exhaustion; shared-account multi-device witnesses; full-engine app-witness A/B selection;
mixed-binary compatibility with mixed-policy preflight rejection; and clock, scheduler, timestamp, and cursor attacks.
The app-witness case pins the exact payload multiplicity for each candidate branch but deliberately does not claim an
order between messages from different senders; those `PayloadCount` asserts are strict-oracle evidence for
`AppMessage`. Scenarios that inject a transport reorder continue to pin ordered `received_payloads` explicitly.

The normal test target runs small headline regressions. The multi-round sustained case is ignored by default and is
invoked explicitly; the report CLI runs any number of seeded cases with either in-memory or encrypted file-backed
SQLite. Test-only feature `test-policy-overrides` exposes the zero replay-budget repair and witness-disabled paired
engine experiments. Production builds cannot select either override.

The app-witness “multi-parent” sentinel means one MLS commit consuming multiple standalone proposal dependencies
atomically. MLS still has exactly one prior group-state parent; the campaign does not claim that incompatible MLS state
branches can be merged.

### Offline Catch-up Pressure Catalog

`offline-catchup-pressure/v1` (generator version `1`, workload-profile version `1`) keeps Bob, a founding group member,
offline until the terminal phase while Alice, Carol, and David publish a retained application/commit backlog. Four
cost-ordered six-arm blocks contain 24/96/384/1,024 application messages interleaved with 4/8/12/16 commit rounds.
The competing-wave arm publishes two same-epoch group-state commits per round.

Each block covers natural full-history recovery, reverse full history, reverse history with three returned copies,
natural two-copy incremental followed by full repair, reverse two-copy restart after history sync but before
processing, and reverse three-copy competing commit waves. A pre-reconnect assertion proves Bob has not received the
first backlog payload; the terminal phase requires the last payload exactly once, the complete backlog payload multiset
exactly once, exact canonical equality, no pending work, and active bidirectional decryptability involving Bob. The
family always selects the retained-relay subject so reconnect means a durable history query rather than healing an
in-memory packet partition. Capacity-refused retained inputs schedule bounded complete-history redelivery on later
ticks; strict pending-work closure includes that obligation, and unchanged full-refusal retries fail with a typed
resource error instead of spinning.

`four_and_eight_competing_wave_cases_converge_with_file_backed_storage` pins the lower four-round control and the
eight-round `seed=9101`, `case_index=11` regression from mdk#1671. The latter requires a selected path that spans
several epochs to leave every intermediate retained anchor available to the next frozen convergence generation.

`tests/simulator/offline_catchup_regression.rs` replays a fixed 368-message reduction and the original 1,024-message workload
from generator 1, seed 17001, case 19, retaining all 16 commit rounds. Each uses `ProtocolProfile::Current` and
encrypted file-backed storage, with reverse history and a natural-order control. The smaller reverse case previously
stranded 125 messages after state converged because commit replay ran before the retained peel generation completed.
The larger case also exercises capacity refusal: background engine work yields after epoch advancement and the
retained-relay scheduler retries refused history before draining further epochs. The input and full payload
multiplicity, exact state, fresh decryption probes, and no-pending-work assertions remain unchanged. Current founding
acknowledgement omits only the Legacy pending-create filter and expectation. The shared test builder in
`tests/support/offline_catchup.rs` reproduces both checkpoint inputs exactly, with hashes over the complete
serialized metadata, actions and expected outcomes. The expanded JSON is retained in checkpoint `9282a643`;
the large public app journey also writes `backlog-input.json` alongside its run evidence. Set
`MDK_OFFLINE_REGRESSION_ARTIFACTS` to retain expanded inputs and full engine reports in fresh private directories.
The active decryptability probe drains bounded transport turns for messages published during convergence and
requires publication evidence plus exact recipient delivery. Queued admission alone remains a failed probe.
Run with `cargo test --release --locked -p cgka-conformance-simulator --test simulator offline_catchup_regression::`.
This engine-and-retained-relay regression does not establish app queue, SDK delivery, or relay pagination behavior.

### `pq-offline-catchup-pressure/v1`

- Generator: `generate_pq_offline_catchup_pressure_family` (generator version `1`, workload-profile version `1`).
- Setup: mirrors the four-tier, six-arm `offline-catchup-pressure/v1` retained-relay catalog under
  `ProtocolProfile::Current` with every member configured for native `0x0020`, `0x8010`, `0x8011`, and `0x8014`, while
  keeping `offline-catchup-pressure/v1` case hashes untouched.
- Pressure: offline retained-relay catch-up over larger ML-DSA-44/X-Wing envelopes, reverse-order multi-copy
  redelivery, competing commit waves, and `E3` deferred-peel byte budgets across encrypted file-backed restarts.
- Expected: Bob receives the full backlog payload multiset exactly once, converges to exact canonical equality with no
  pending work, observes `0x0020` (`is_post_quantum = true`) with `0x8011` required, and passes active bidirectional
  decryptability. Ordinary file-backed executable canaries in `tests/simulator/pq_pressure_and_chaos.rs` exercise the
  smoke-24 natural, reverse-3x-duplicate, and competing-waves arms.

### General Simulator Integrity Checks

These tests keep the simulator machinery honest.

- `canonical_vector_fixtures_match_generated_traces` checks that every top-level JSON scenario vector still matches its
  expected trace or semantic outcomes.
- `tests/simulator/report_runner.rs` checks CLI parsing, report JSON writing, fixture-candidate and restrictive failure-capsule
  writing, exact transport capture, and pass/fail summaries.
- `tests/simulator/failure_capsules.rs` checks the v1 schema/round trip, owner-only artifact modes, portable synthetic promotion,
  and exact recipient-checkpoint plus captured-commit replay. Omitting the captured commit must change the fingerprint.
- `src/oracle.rs` and `tests/simulator/report_runner.rs` check that reports name their stimuli, expected behavior classes,
  observed behavior classes, and weak-oracle warnings.
- `virtual_time_is_capability_gated_serializable_and_dispatched` checks that `advance_time` round-trips through the
  portable scenario format, fails preflight for adapters without `virtual_time`, and dispatches the exact elapsed time.
- `engine_subject_virtual_time_is_shared_while_participant_wakes_are_selected` checks two real durable disband passes:
  a tick at 999 ms settles neither; at 1,000 ms Alice settles while unticked Bob stays live; Bob then settles on a later
  tick without another time advance.
- `structural_progress_is_stable_sanitized_and_names_publication_work` checks stable tokens for unchanged structure,
  exact outbound/transport work visibility, and the absence of identifiers and payload fields.
- `fixed_point_reports_manual_ack_blocker_then_settles`, `fixed_point_advances_exactly_to_engine_wake`, and
  `fixed_point_names_withheld_transport_without_spinning` check typed publication/withholding blockers and exact
  virtual-time advancement against real OpenMLS/SQLite subjects.
- `fixed_point_is_invariant_to_same_horizon_batch_partitioning` delivers the same competing commits in one frozen batch
  or two completed convergence passes, requires the same semantic canonical result, and diagnoses retention/anchor
  assumption violations separately from a result mismatch.
- `unchanged_runnable_work_times_out_without_becoming_quiescent` and
  `virtual_time_budget_is_a_watchdog_not_a_quiescence_definition` pin terminal timeout artifacts and ensure watchdogs
  cannot manufacture success.
- `outbound_poll_is_non_destructive_and_acknowledgement_is_idempotent` checks exact application artifacts, repeatable
  polling, same-outcome acknowledgement replay, transport delivery, and disappearance after resolution;
  `outbound_poll_preserves_emission_order_past_single_digit_handles` guards deterministic ordering under a burst.
- `pending_publication_identity_is_scoped_by_client` forces equal per-engine pending counters on two participants and
  proves one client's acceptance or rollback cannot resolve, suppress, or remove the other's publication.
- `evolution_commit_acknowledgement_and_welcome_outcome_are_independent` and
  `no_endpoint_commit_outcome_rolls_back_the_complete_unexposed_publication` check that accepted commits advance local
  state independently of Welcome delivery, while definite unexposed commit failure atomically retracts and rolls back
  the complete publication.
- `accepted_welcome_blocks_later_definite_commit_failure` treats transport acceptance as exposure evidence: it preserves
  the accepted Welcome outcome and leaves the state-bearing commit acknowledgeable instead of partially rolling back.
- `create_confirms_on_first_welcome_acceptance_and_keeps_other_welcomes_independent` checks creation acknowledgement
  semantics, `empty_creation_confirms_without_synthetic_outbound_work` covers creation with nothing to
  publish, and `scheduled_group_evolution_waits_for_public_outbound_acknowledgement` proves timer-produced evolution
  work stays pending until the public acknowledgement arrives.
- `regenerated_queued_intent_retries_then_retires_through_outbound_acknowledgement` proves a queued application is
  re-armed after definite failure, regenerated with a fresh artifact, and retired only after transport acceptance.
- `no_endpoint_outcome_is_rejected_after_recipient_exposure` prevents a caller from claiming definite non-publication
  after an artifact reached a recipient mailbox;
  `exposed_welcome_prevents_partial_commit_retraction_and_rollback` applies the same rule to the complete
  commit/Welcome publication so a failed rollback cannot partially mutate transport state.
- `completed_minimizer_removes_irrelevant_message_storm_and_reproduces` deterministically checks that completed
  reduction removes an entire irrelevant application-message storm and retains the synthetic failure trigger.
- `failing_generated_case_records_bounded_minimization_outcome` checks the engine-backed semantic failure identity and
  replays any best-so-far reduced case. The minimized case remains diagnostic metadata; fixture candidates retain the
  original executed scenario so they cannot silently reproduce a different terminal state under the same broad
  failure kind.
- `expensive_reproducer_exhausts_the_minimization_budget_after_the_original_run` checks that one completed synthetic
  reproduction followed by an expensive trial stops at the per-trial budget with `budget_exhausted`.
- `minimization_budget_exhaustion_preserves_the_original_failure_artifacts` checks that bounded reduction retains the
  original failure kind in the report and portable capsule and keeps the original fixture candidate durable.
- `cleanup_removes_only_temporaries_owned_by_the_reaped_worker` checks that campaign cleanup removes report and
  sensitive-capsule replacement files for the exact worker PID without touching another worker's files.
- `interrupted_minimization_preserves_original_artifacts_and_summary_phase` launches the real worker path, waits for
  durable original failure artifacts, reaps it during minimization, and records `pending` plus a `minimization` timeout
  phase in the process summary schema.
- `failed_campaign_capsule_contains_a_replayable_tick_witness` checks that a real report campaign exports a sensitive
  recipient checkpoint plus exact mailbox bytes and that both the replay API and report CLI reproduce its fingerprint.
- `tests/simulator/generated_policy_cases.rs` checks that Tamarin-derived branch selector cases match the Rust selector across
  candidate orderings.

## Public app-path acceptance journeys

`tests/app_runtime_journeys/main.rs` starts the public-runtime companion coverage with creation/bidirectional messaging,
profile edits, late join, removal, reopen/continued messaging, and a 12-message offline catch-up. Each uses a real
local Nostr relay, encrypted participant databases, exact public payload multisets, shared public state, fresh
messaging, and recipient restart persistence. These are ordinary smoke tests.

The same file maintains `public_app_1024_message_backlog_recovers_completely`, an explicitly ignored slow
full-recovery regression using all sends and 16 profile updates from the pinned 1,024-message input. It uses native
relay order and public app operations, not the engine fixture's forced reverse schedule or private oracles. Skipping
it is not a passing catch-up result. Its companion
`public_app_1024_message_backlog_with_extra_epochs_recovers_completely` prepends two public profile updates
while the recipient is offline, pinning the workload that exposed released transport objects being suppressed
by app deduplication (#1721). Both run in the required public recovery CI job.
`public_app_large_account_recovery_scorecard` is the report-only #1945 companion. It uses one account in 36 groups
(one with 51 members), about 11,000 retained kind-445 events on two relay endpoints, and one hidden-then-restored older
commit. After a cold restart it records latency, traffic and recovery time under live traffic, and asserts only that,
within 600 seconds, the commit is applied and the later messages decrypt, and that every gap chat message is present
exactly once. Bob's recovery runner owns the history debt, with both native backward pagers off.

`large_account_send::public_app_sends_during_large_account_startup_and_recovery` reopens 396 groups on three local
relays. A send after local readiness and another during bounded group history requests must each publish within five
seconds. The relay must observe another history request after the second send. Run it explicitly:
`cargo nextest run -p cgka-conformance-simulator --test app_runtime_journeys --run-ignored only -E 'test(public_app_sends_during_large_account_startup_and_recovery)'`.

`public_app_runner_stalled_relay_does_not_loop` and `public_app_runner_finishes_five_thousand_owed_events` are
the recovery-runner proofs. In the first, one relay endpoint never answers history while live traffic flows; the
account must recover from the other endpoint, and attempts on the stalled one must thin out. That entry forces a
sender's own-leaf maintenance commit while bob is stopped; `public_app_runner_stalled_relay_does_not_loop_bob_current`
forces all members to agree on the epoch before bob stops. Both preserve the same exact-timeline, live-delivery and
attempt bounds, and save the case/epochs and whether the epoch-stall arm fired. In the owed-history journey, 5,000
owed events and a quiet group must finish exactly after a restart, with no history window asked twice during that
restart recovery. Reconnect re-proof also rejects repeated windows. Positive runner work and zero native paging
requests establish runner-only attribution.
`public_app_runner_orders_six_thousand_backlog_messages_before_live_input` preserves the captured three-sender
6,000-event failure with competing live traffic and exact history after a full reopen. Busy-group live admission
waits for older captured history to drain; request deadlines never authorize jumping past it. The upgrade journey additionally requires nonzero conversion before the
first attempt. The per-REQ fence journey uses two restarts with both groups packed together: counted raw reply then
empty raw reply, a 12-second history stall and a 30-second low-volume completion bound. Before the empty reply, Alice
removes Bob from a third group, so his newest group event, which sets the saved cursor, leaves the packed REQ. First
live visibility requires the complete known backlog; empty counts must not hold live input. These remain explicit
slow manual proofs.

Commands, limits, and remaining coverage gaps are in
[`APP_PATH_COVERAGE.md`](APP_PATH_COVERAGE.md).

`tests/app_runtime_journeys/app_runtime_interaction_journeys.rs` adds interaction journeys the serialized public families cannot express:
two groups on one device (traffic, a removal, and a reopen must not leak across groups, and the second invitation of the
same member exercises a fresh KeyPackage), two admins saving different profile fields at the same instant, an invite
racing a rename, a member removed while its device is closed (it must learn the removal from relay history, keep
its pre-removal history exactly, have its own sends refused, and rejoin without gaining messages sent during its
absence), and a voluntary leave from a four-member group.
`AppRuntimeHarness::race_mutations` issues the concurrent commands.

The default forms run in the ordinary crate test and gate only what the product delivers today: members settle on one
public state, at least one racing edit is present in that settled state (measured on the projection, never on the
command's return value), fresh traffic flows in every direction, history survives reopen, and survivors apply a leave
within 30 seconds without an unrelated commit or timer, after the SelfRemove deadline scheduling correction (#1736).
Journey 08 also requires a profile edit the runtime reported as saved to reach the settled state when the winner left
its field untouched; a same-field race is reported to the host as a conflict (#1734).
The opt-in strict form of journey 09 chooses the losing inviter identity and requires automatic fresh-material recovery,
recipient-confirmed rejoin, and matching public membership/name plus fresh bidirectional messages. The rejoin offer
survives reopen before consent, and its accepted projection survives reopen after consent (#1735). Real-socket scheduling
cannot guarantee both mutations use the same epoch; a missed race is inconclusive evidence, so the strict diagnostic
is excluded from required CI. The deterministic engine recovery regression remains required.
The manual self-update journey runs with zeroed maintenance windows when built with `test-policy-overrides`
(`just simulator-fast-maintenance`) and is ignored in ordinary builds, where the protocol's quiet window and jitter
run on real time.
The simultaneous self-update journey (`large_group_self_updates`, same recipe) releases four members' post-join rotations
at one instant, again and again until all four have rotated, in a 20-member group whose other maintenance is held. The
group must end exactly four epochs later while the relay admitted more than four commits: some rotations lost a race,
and each still landed once. Chat and a profile change then reach every member.
The automatic post-quantum upgrade journey (`app_reinit_auto_upgrade`, mdk#3976) moves a direct message and a
three-member group from `0x0001` to `0x0020` once every device has the gate on, with both co-admins running their passes together
in the group (the session suite owns the deterministic two-commit race); it checks one successor per chat, unchanged chat lists and unread counts, no kind 462/463 in any
timeline, and messaging afterwards (`just simulator-pq-auto-upgrade`; see `APP_PATH_COVERAGE.md`).

## Byte Fixtures

The `vectors/byte-fixtures/` files are conformance artifacts, but they are not simulator scenarios. They check byte
encoding and validation for app-component data such as Nostr routing component state and updates, and transport wire
formats such as a gift-wrapped Welcome whose NIP-44 layers need the extended length prefix.

Keep those in the vector manifest. Add them here only if they become runnable `ScenarioSpec` fixtures.

### `public-app-backlog-recovery/v1`

- Generator version: `2`; app-runtime subject; six bounded catalog arms per seed. Intermediate projection checks
  are batched at commit/recovery boundaries; version-1 saved inputs retain per-send checks.
- Setup: four founding members with distinct SQLCipher stores and a real local Nostr relay; Bob goes offline.
- Cases 0/1/2: 64/128/256 messages, with profile commits every 16 messages and administrator changes every 32.
- Cases 3/4/5: the same sizes with a reopen between the first repair request and the terminal recovery checks.
- Oracle: exact public payload multiset for every member, expected roster/admin/profile plus common epoch,
  fresh messages from every member, and full history after another recipient reopen. No exact/private engine
  oracle is removed from another family; this companion owns its public expectations.
- Canaries: `public_backlog_recovery_strict_canary` and `public_backlog_recovery_restart_strict_canary` also mutate
  observed messages, member counts, admin sets, profile and epoch to check the oracle rejects incorrect outcomes.
- Fixed companions: `public_app_13_offline_removal_then_rejoin_preserves_history` combines offline eviction,
  send refusal and fresh admission without exposing exclusion-period history;
  `public_app_14_two_groups_recover_without_starving_live_traffic` checks live traffic in one group throughout
  another group's backlog, membership/profile change and recovery.
- Entry point and exact execution/evidence boundaries: [unified app campaign](APP_PATH_COVERAGE.md#unified-public-app-campaign).


### Seeded app runtime faults and mixed recovery

`public-app-stateful-recovery/v1` (generator version 2) emits bounded legal mixed histories for
3–6 accounts, one device per account and one shared real local relay. Seed and case index drive the
population, offline participant, shuffled operation motifs, additional motifs, message-burst lengths,
admin/profile authors, removal/re-invitation targets, one/two offline intervals and recovery boundaries.
Every case includes membership changes while another participant is offline, an orderly reopen,
simultaneously released disjoint profile edits, and a real relay socket interruption. Sends can be
batched without per-message catch-up barriers. Recovery either requests full history, reopens after a
repair request, or issues fresh traffic before explicit repair. The latter two specify operation
boundaries; they do not claim recovery was still partial at the interruption.

The symbolic model pins intermediate public membership/admin/profile state and terminal exact message
multisets for every participant, including periods outside membership. Concurrent name/description
edits must both be accepted and both survive; a refusal is reported as
`concurrent_profiles_not_all_accepted`, not silently treated as a successful race. The shared relay
proxy closes established TCP connections, rejects new connections for a seeded 50–500 ms, then
restores service. App runtimes remain alive. A zero-connection interruption is explicitly inconclusive
(`relay_interruption_not_exercised`). Typed `stimulus_observations` retain action IDs, socket counts,
running-runtime counts and every concurrent caller's acceptance/refusal. Report validation rejects
missing stimulus evidence as well as wrong public outcomes.

`public-app-recovery-schedules/v1` (generator version 2) preserves the four-party unequal-history and
competing-branch contract while combining 2–4 reviewed additional restart boundaries with seeded
recipient request/wakeup ordering and history-repair waves. It uses the same exact expected final
profile, membership, administrator set and five-message multiset as the cross-route regression.
It runs through the app adapter and the existing isolated-process adapter. In the process adapter,
`restart_client` kills a running participant process group (or reopens an already stopped participant)
and relaunches the same SQLCipher root; the
explicit process canary validates actual `killed`/`restarted` lifecycle evidence and public outcomes.

These are sampled schedules, not six-entry catalogs. Tests compare 128 seeds after discarding actor
names and payload values, require at least 100 distinct operation sequences per family, verify
prefix/replay stability, all four population sizes and capability preflight. Older family generators
remain unchanged so their saved inputs retain their original meaning. New APIs do not add arbitrary
packet reordering, separate relay histories, process crashes inside database writes, or virtual time
to the public app adapter. Transport interruptions currently affect the shared relay as a whole.

### `public-app-large-group/v1`

Generator version 2 is a dedicated public-app companion to the engine pressure catalog. Six indexed
cases cover bulk/staged formation at 10 (0/1), 20 (2/3) and 50 (4/5) account-device participants.
Each participant has a production `MarmotAppRuntime`, a separate SQLCipher database and real sockets
to the harness-owned local Nostr relay. These are requested test sizes, not certified capacity limits.
The existing engine pressure family and its private oracles remain unchanged.

Bulk formation invites everyone in one create. Staged formation starts with four members and grows
in seeded batches of 3–5 invitees. Formation failures remain failures; the runner never silently
switches a bulk case to staged joins or relaxes relay/event-size bounds. Seeds shuffle formation and
sender order, select the offline cohort, removal target and second administrator, and vary burst size.
Each case includes one message from every member, a 20% offline cohort, admin/profile changes,
removal and re-invitation of another member, traffic during exclusion, full cohort history repair,
two orderly database reopens and fresh traffic from the founder, recovered and re-invited members.

At 10 and 20 participants, post-join self-updates run on their production deadlines alongside the script. At 50 the
harness holds them (`AppRuntimeHarness::new_for_scenario`), so the script's own steps are the only commits. When several
come due together the group forks, and each participant replays every branch; 50 participants doing that on one machine
measures the machine, and a scripted catch-up ran past its limit on slower runners. The forks have their own journey,
`large_group_self_updates` (`just simulator-fast-maintenance`).

Every member must agree on the exact public roster, administrators and profile, with a common epoch
at or above the logical mutation floor. Every participant's exact visible payload multiset is checked,
including exclusion-period privacy. The v3 `public_payload_multiset` assertion reads one snapshot per
participant/checkpoint rather than a snapshot for every payload. This bounds harness observation work
without sampling away participant histories. Terminal trace expectations independently pin the same
histories. Reopens here are orderly app shutdown/reopen; this family does not claim abrupt process kills.

The unified campaign includes all six cases with a 1,800-second per-case budget. For a selected case
without rerunning earlier indices, use the explicit canary below. Use a new private artifact directory
every time. Keep production policy enabled (release, no `test-policy-overrides`).

```sh
MDK_LARGE_APP_CASE=0 MDK_APP_JOURNEY_ARTIFACTS="$PWD/target/large-app-10-bulk-1" \
  cargo test --release --locked -p cgka-conformance-simulator --test simulator \
  app_large_group::large_group_app_canary -- --ignored --exact --nocapture
```

Change the index to 1–5 for the other size/formation cases. The canary saves the exact input and report,
then checks that missing/duplicate payloads and incorrect roster/profile observations for every
participant fail the public oracle. It also tests the whole-history predicate against the real runtime.
A 200-member app case is deliberately outside this initial catalog.

Large-app generator version 2 adds a verified exclusion-period delivery checkpoint before re-inviting
the removed member. Version 1 could submit a queued message before re-invitation but publish it after
re-entry, making its exclusion-history expectation ambiguous. Saved version-1 inputs remain replayable.
Set `MDK_SCENARIO_PROGRESS=1` to trace action numbers/types during long runs; the large-group canary
installs the progress subscriber automatically. Other runners must enable the
`cgka_conformance_simulator::progress=debug` tracing target. Logs omit payloads and participant
identities. `MDK_REPLAY_SLICE_DIAGNOSTICS=1` adds aggregate reconstruction slice timing and history-drain
verdicts, delivery counts, and end-of-stored-events coverage to the canary. It does not change policy or deadlines.
Canary failure reports are saved before bounded cleanup, and extra oracle
mutation queries are performed only after successful workloads.
Set `MDK_RETAIN_FAILED_APP_FIXTURE=1` to retain stopped synthetic app roots on failure. After successful cleanup,
`retained-fixture/manifest.json` names the retained private roots and `relay-publications.json` preserves admitted
relay events. These artifacts and roots contain sensitive replay material; keep them private, never commit them,
and use copies for subsequent diagnosis. Retention does not claim a checkpoint taken before the failed action.

The ignored `diagnose_retained_app_replay` test can reopen one stopped synthetic app fixture for a short reconstruction
observation. Set `MDK_RETAINED_APP_ROOT` to a private copy containing the `replay-diagnostic-fixture` marker. It uses
normal runtime policy and a new local relay; it mutates that copy and is diagnostic evidence, not a full scenario pass.

See [app recovery expansion](APP_RECOVERY_EXPANSION.md) for generated contracts and weekly/manual campaign selection.
