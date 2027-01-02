# Distributed Convergence

**Status:** implemented engine architecture. This is the MDK model for converging one MLS group state from unordered
multi-relay input.

The engine contract that packages this model as a state-machine operation lives in
[`cgka-engine-canonicalization-contract.md`](./cgka-engine-canonicalization-contract.md).

## Problem

Marmot commits are the consensus log. Every honest client that receives the same set of valid messages should select the
same commit sequence and reach the same MLS epoch and group state.

Application messages are not part of the consensus log. They are processed in the epoch they belong to, then the
application orders payloads with its own message timestamp. Application messages can still witness that a branch was
used by real group members.

The hard case is a returning client that fetches a bag of messages from several relays:

- some commits are from the live branch,
- some commits are from branches the group later abandoned,
- some valid commits may have been created offline and published late,
- relay order and local arrival order are not correctness inputs.

The engine must choose a canonical branch from protocol evidence, not from Nostr `created_at`, outer event ids, or local
first-seen time.

## Pipeline Boundary

The transport adapter may buffer relay output, retry fetches, and make an early best-effort ordering pass. That ordering
is advisory. The peeler turns transport events into protocol messages and hands those messages to the engine.

The engine owns the authoritative ordering decision for commits. It may hold a short convergence buffer while relay
input quiesces, then canonicalizes stored commits, proposals, and app-message witnesses before mutating the live
`MlsGroup`. Accepted application messages and invalidation records are then available for the application layer to
render, hide, mark, or otherwise handle.

The surrounding inbound plumbing — storage ordering surfaces, runtime lag-recovery, convergence scheduling, transport
routing, and off-critical-path I/O — is governed by the five boundary contracts in
[`overview/marmot-app-runtime.md`](./overview/marmot-app-runtime.md) ("Inbound / Convergence Boundary Contracts").
Branch selection itself (below) is unchanged by those.

## Shape

The engine keeps a bounded candidate-state graph. The live `MlsGroup` is a materialized view of the selected branch.

```mermaid
flowchart LR
    A["Finalized anchor<br/>oldest retained state"] --> B["Candidate state<br/>epoch N"]
    B --> C["Candidate state<br/>epoch N+1"]
    B --> D["Competing state<br/>epoch N+1"]
    C --> E["Selected tip"]
    D --> F["Losing branch<br/>messages invalidated"]
```

Graph terms:

- **Finalized anchor:** oldest retained group state usable as a rollback parent. The engine stores this as an epoch
  snapshot of both Marmot metadata and OpenMLS group state.
- **Candidate state:** materialized MLS state at an epoch, derived by applying valid commits from the anchor.
- **Edge:** commit that validates against exactly one parent candidate state.
- **Commit depth:** number of valid commits from fork epoch to branch tip.
- **App witness:** valid app message that decrypts against a candidate state.

Edges are discovered by replay. A v0.1 commit does not need an explicit parent pointer.

## Retained Anchors

The retained anchor is the oldest epoch from which the engine may rebuild a candidate branch. Implementations MUST
retain epoch snapshots for the current tip and every epoch inside `max_rewind_commits` of the group's
`high_water_tip_epoch`. They MUST prune older retained anchors as soon as that epoch moves past them.

`high_water_tip_epoch` is the highest tip a settled pass found eligible, on the winning or a losing branch, or that this
device's own confirmed commit reached. It never falls, also not across a restart. The canonical tip can: a branch with a
witness quorum beats one that is a commit longer. Measured from that lower tip, an epoch that was already pruned would be
back inside the horizon, and one late commit from it would halt the group as `MissingRetainedAnchor`. So eligibility,
admission, the send gate, pruning and application expiry are all measured from `high_water_tip_epoch`
(`cgka_group_high_water_tips`, outside group snapshots). Only the tip says what the group's state is: reported epochs and
the future-epoch check use it. A group stored before the field existed gets it when it is first loaded, from its tip and
from the losing branches that an earlier pass resolved, never from unresolved input
(`openmls_projection::initial_high_water_tip`). A commit that the older build had admitted from below the raised horizon
is retired then.

Known gap: MDK does not meet this part of the specification's conformance case 10. For each losing branch's states inside
the horizon, the specification also keeps what it takes to authenticate a late child and the branch's `fork_epoch`, so
that a child of a branch whose fork left the horizon is stale at once. MDK keeps no state of losing branches, so it admits
such a commit like any other in-horizon commit: it can open a pass, and outbound work waits until that pass settles. The
pass never applies it. It stays `ConvergenceDeferred`, which gates nothing, until that epoch leaves the horizon.

A Commit can arrive before its parent when both are on a side branch. The state that MDK holds for the Commit's source
epoch is then another branch's, and it refuses the Commit's membership tag. That is no verdict on the Commit: it stays
`ConvergenceDeferred` until a pass holds its parent or the epoch leaves the horizon. OpenMLS checks the tag before
anything else that depends on the group state, so every later failure comes from the real parent and is final
(`app_components::is_foreign_parent_error`). A replay remembers in memory which states are not a waiting Commit's
parent (`ForeignParents`) and does not try those pairs again. Only while proposals are pending does it still make one try
per state, because that try also judges them.

Late commits are handled by their source epoch:

- If the commit source epoch is at or after the retained anchor, the engine may roll back to that retained snapshot,
  replay candidate paths, and select the canonical branch.
- If the required retained snapshot is missing, canonicalization returns `MissingRetainedAnchor` and leaves group state
  and message state unchanged.
- If the commit source epoch is older than the retained anchor, the commit is dropped with `BeyondAnchor` and persisted
  as invalidated.

An anchor for epoch E MUST capture the state of E **as the device left E**, including proposals received at E. A rival
commit may name its proposals by reference, and once the branch this device adopted merges, that proposal is consumed
locally and stops being a canonicalization input — the anchor is then its only surviving record. An anchor captured
before those proposals arrived restores a proposal store the rival's references cannot resolve, so a rival that should
win selection instead fails to replay and the device silently keeps whichever branch reached it first.

This rule is the local storage boundary for the forward-secrecy tradeoff. A client cannot be forced to replay commits
older than the pinned protocol policy says it will retain.

## Convergence Status

```mermaid
stateDiagram-v2
    [*] --> Settled
    Settled --> Syncing: reconnect / relay dump starts
    Syncing --> Resolving: relay input quiesces
    Resolving --> Settled: selected branch applied
    Resolving --> Blocked: repair or retained material required
    Syncing --> Syncing: queue outbound intents
```

During `Syncing`, `Resolving`, or `Blocked`, outbound app messages and group changes are queued as local intents. A
send made after the group settles still queues while an earlier intent waits for the drain, so a sender's application
messages are prepared in the order they were made and its generations follow its send order (mdk#2842). Only the
fairness attempt after a pass, a requested disband and the engine's own maintenance commits let a group change go
ahead of them.
App-message intents are encrypted after convergence settles against the selected canonical state. Commit intents are
regenerated after convergence settles because any pending MLS state
created before sync may have been based on a stale epoch.

The application drives this lifecycle through `advance_convergence(group_id)`. That call runs the convergence pass
against the engine's monotonic clock and, when convergence is settled, returns regenerated `SendResult`s for queued
local work. A regenerated group evolution pauses draining until its publish lifecycle is resolved; timer ticks in that
pending-publish window return no work.

## Frozen pass boundary

Each group owns an independent durable pass. Retaining a message is not itself admission: the engine opens or extends a
pass only while that group is stable and the input can participate inside the current replay horizon.

A delivered application enters a pass only when it can weigh on the result (mdk#2330). Every candidate forks at the
pass's replay start (the lowest source epoch among unresolved commits below the tip, otherwise the tip), and an
application witnesses a candidate only from an epoch strictly after its fork. One at or below the replay start is probed
on the shared base state, so it decrypts on every candidate or on none: it can neither change the selection nor be
withdrawn by it, and the pass leaves it out. When an admitted commit forks below the replay start, the collecting pass
takes the delivered applications between the old and new start back in before it freezes. Replay still decrypts a
delivered application to step its sender's receive ratchet, which a pending application of the same epoch can need
(OpenMLS refuses a generation more than 1,000 ahead), so a pass holding a pending application from another member at
or below the replay start keeps every delivered application of that epoch.

A collecting pass persists:

- its generation and base epoch;
- its opening time and quiescence deadline in millisecond wall-clock terms;
- the immutable absolute deadline;
- every admitted message id and SHA-256 digest of its peeled MLS bytes; and
- its collecting, frozen, resolving, or completed phase.

Process-local monotonic deadlines are in-memory scheduling state derived from
those durable wall-clock terms. They are stored only to identify and schedule
the current clock domain and are never authoritative after restart.

The cutoff is:

```text
min(last_selection_relevant_input + 1000ms,
    pass_opened + 5000ms)
```

At the cutoff, the engine verifies the persisted payload digests and freezes the exact membership set. Candidate
materialization and replay receive only those members. A message retained after the cutoff remains stored for the next
generation; it cannot alter the frozen result. Missing dependencies likewise remain eligible for a later generation
instead of reopening the current one.

Monotonic deadlines are never trusted across process restart. The engine rebases a collecting pass from its persisted
millisecond wall deadlines. An elapsed deadline becomes immediately due, and a backwards wall-clock discontinuity
fails closed to an immediate cutoff. Frozen and resolving passes resume their exact persisted membership without
re-enumerating storage.

A pass is scheduling state for one base epoch, the group's `high_water_tip_epoch` when it opened. A pass whose base
epoch disagrees with it is discarded, and the next generation opens there (`convergence_pass_discarded`). This is a
repair path, not a steady-state transition: neither epoch moves underneath an open pass, because an active pass gates outbound work and an
inbound commit inside the rewind horizon re-enters convergence instead of applying directly. What it repairs is
inherited scheduling state — a base epoch stamped from the durable group record while the tip was read from the epoch
manager, two authorities for one epoch that can split across a restart — so an inherited base can sit either behind or
ahead of the current one, and both directions are discarded regardless of pass phase. The pass holds no canonical state of its
own, so its members reseed from retained storage.
`stale_pass_base_epoch_reopens_at_the_current_tip_instead_of_halting`,
`frozen_stale_pass_base_epoch_reopens_at_the_current_tip_instead_of_halting`, and
`future_pass_base_epoch_reopens_at_the_current_tip_instead_of_halting` pin that rule. Only a frozen member that no
longer matches the record it was admitted from is an integrity failure, and that alone halts the group
`Unrecoverable`.

The runtime arms one timer deadline per group. Scheduling traffic for one group cannot postpone another group's earlier
cutoff. After a completed pass, one persisted, already-queued admin group-state intent receives one preparation attempt
before an inbound-only follow-up generation. In a group that requires `marmot.group.account-devices.v1`, a queued
same-account intent (adding or removing the sender's own devices) receives the same attempt. App messages, leave work,
self-updates, and automatic maintenance do not consume that slot; a failed preparation cannot hold it indefinitely.

## Branch Selection

Only eligible branches are scored.

```text
eligible =
  pass_base_epoch - branch.fork_epoch <= max_rewind_commits
```

`pass_base_epoch` is the group's `high_water_tip_epoch` when the pass opened (see [Retained Anchors](#retained-anchors)).

`fork_epoch` is the epoch a pass replays its candidates from. It decides eligibility, never a score, because it differs
between members: one that was offline, or still retains an older rival that lost, replays from further back than a member
that joined later. Commits and app messages that branches share after it are no evidence for one of them.

So a pass settles the latest split among the eligible branches first. It compares only the branches that part there,
counting depth and witnesses from that split, keeps the winner, and repeats with the next older split until one branch is
left (`select_latest_split_first`, mdk#5127). A branch that wins this way also wins for every member whose replay starts
somewhere on its path. It is at most `max_witness_override_depth` commits shorter than the longest branch, but need not
beat every other branch directly.

Witness score counts distinct senders per epoch:

```text
app_witness_score =
  sum over epochs:
    min(distinct_valid_app_senders_at_epoch,
        witness_quorum_senders_per_epoch)
```

A branch meets witness quorum when at least `witness_quorum_senders_per_epoch` distinct senders produced valid app
messages on at least `witness_quorum_epochs` branch epochs.

```text
effective_commit_depth =
  valid_commit_depth
  + (witness_quorum_met ? max_witness_override_depth : 0)
```

The branches that part at one split are compared in this order:

1. Higher `effective_commit_depth`.
2. Witness quorum beats no quorum.
3. Higher `app_witness_score`.
4. Prefer a `Privileged` tip commit over an `Ordinary` one.
5. Lower authenticated tip committer account id.
6. Lower tip commit digest.

A tip is `Privileged` exactly when its Commit needs an admin committer (`cgka_engine::commit_class`). Self-updates,
SelfRemove-only Commits and, in a group that requires `marmot.group.account-devices.v1`, Commits that only add or remove
the committer's own account's leaves are `Ordinary`, whoever commits them.

`valid_commit_depth` remains a score diagnostic and an input to effective depth. It has no separate comparison step:
when effective depth and quorum status tie, raw depth is necessarily tied as well, while the sum does not saturate
`u64`, which no v1 epoch reaches.

The conformance scenario
`app_witness_score_beats_priority_after_depth_and_quorum_ties` pins the adjacency between rules 3 and 4.

```mermaid
flowchart TD
    A["Message bag"] --> B["Build candidate states by MLS replay"]
    B --> C["Drop branches outside rewind horizon"]
    C --> S["Take the latest split"]
    S --> D["Count depth and distinct app witnesses per epoch from that split"]
    D --> E["Apply bounded quorum boost"]
    E --> F["Compare effective depth, quorum, witness score, priority, committer, digest"]
    F -->|"branches left"| S
    F -->|"one branch left"| G["Materialize selected branch"]
    F --> H["Park non-selected eligible branches; invalidate what cannot be revisited"]
```

This lets a broadly used live branch beat a private branch that is only a few commits longer. It does not let app
traffic defeat an arbitrarily longer valid branch. Counting distinct senders per epoch prevents one sender from winning
with message volume.

## Policy

The adopted v1 convergence policy is pinned by the protocol:

```text
convergence_policy = {
  max_rewind_commits: 5,
  app_payload_past_epoch_limit: 5,
  settlement_quiescence_ms: 1000,
  max_convergence_pass_ms: 5000,
  witness_quorum_senders_per_epoch: 2,
  witness_quorum_epochs: 1,
  max_witness_override_depth: 1,
}
```

These are protocol constants, not group state or local preferences. `max_witness_override_depth` remains bounded by
`max_rewind_commits`, so the witness-quorum boost can never push a branch past the rollback horizon.
`max_rewind_commits` also bounds snapshot retention, making the forward-secrecy cost explicit. A future policy change
requires a new app component behind a required capability; v1 clients MUST NOT negotiate or accept alternate values.
The canonical definition lives in the adopted Marmot
[`protocol-core/convergence.md`](https://github.com/marmot-protocol/marmot/blob/master/protocol-core/convergence.md).

## Examples

### Equal-depth fork

Two branches both have depth 2. One branch has app witnesses from more distinct members. The witnessed branch wins
before priority, committer, and digest tie-breaks.

### Withheld private branch

The live branch has 3 commits and witness quorum. A private branch later publishes 4 commits from the same fork. Under
the pinned v1 `max_witness_override_depth = 1`, the live branch receives a bounded boost and wins the tie:

```text
live:     depth 3 + quorum boost 1 = effective 4
private:  depth 4 + quorum boost 0 = effective 4
winner:   live branch, because quorum beats no quorum
```

### Longer valid branch

The live branch has 3 commits plus quorum boost 1. A competing branch has 5 valid commits. The longer branch wins:

```text
live:      effective 4
competing: effective 5
winner:    competing branch
```

The quorum boost protects against short private branch dumps. It is not a way for application traffic to overrule any
valid branch.

## Current Implementation

The executable policy model lives in
[`crates/cgka-engine/src/convergence.rs`](../../crates/cgka-engine/src/convergence.rs). The model tests live in
`crates/cgka-conformance-simulator/tests/simulator/candidate_state_graph.rs`.
The executable canonicalization contract model lives in
[`crates/cgka-engine/src/canonicalization.rs`](../../crates/cgka-engine/src/canonicalization.rs). That model takes
finished candidate branches, calls the branch selector and gives every message a disposition. The OpenMLS projection
layer builds the candidate paths from stored commit bytes, probes them from retained snapshots, applies the selected
path, and persists message dispositions.

Those tests cover:

- equal-depth fork resolved by app witnesses,
- quorum overriding a small commit-depth lead,
- quorum failing to override a larger commit-depth lead,
- distinct senders counted per epoch,
- stale branch rejected by rewind horizon,
- digest as final tie-break.

Engine integration and OpenMLS conformance tests also cover:

- multi-commit path reconstruction from stored commits,
- child commit pending until its parent arrives,
- late same-epoch commits replayed from a retained anchor,
- missing retained anchor reported without mutation,
- a late commit from a pruned epoch after the tip fell (`high_water_tip.rs`),
- retained anchor pruning by `max_rewind_commits`,
- stale commits older than the retained anchor invalidated,
- retained-anchor replay and stale invalidation after engine rebuild,
- source-epoch application authentication before each advancing commit, including one-pass versus split-pass delivery
  equivalence at the six-advance app-retention boundary
  (`retained_application_delivery_is_invariant_to_convergence_pass_partition`),
- contested-fork delivery of late applications from retained common pre-fork history
  (`contested_fork_delivers_late_pre_fork_application`),
- delayed past-epoch application messages peeled from retained epoch contexts,
- peeler-ingest to `GroupEvent` output across multiple in-memory clients using the real Nostr peeler over an in-memory
  bus. This proves selected branch epoch/member events plus branch-aware retry for future-epoch raw transport messages:
  once canonical selection applies a branch, observers retry deferred outer messages and emit only the payload that
  decrypts on the selected branch.

## Formal Verification

Tamarin is a good fit for the security-adjacent part of this model if we keep the first model small.

The initial scaffold lives in
[`formal/tamarin/distributed_convergence_v0.spthy`](../../formal/tamarin/distributed_convergence_v0.spthy). It models
the selector boundary only: two honest clients, the same valid candidate set, a projection of the pinned policy containing
only the selector-relevant rewind and quorum fields, and deterministic branch selection. Scores are represented as bounded
symbolic classes so the model can prove the comparison order without modeling MLS internals.

Model first:

- commits as signed facts with `group`, `source_epoch`, `tip_epoch`, `sender`, and `digest`;
- app witnesses as authenticated facts tied to a branch epoch and sender;
- a bounded policy fact containing rewind horizon and quorum thresholds;
- adversary control over delivery order, withholding, duplication, and replay;
- honest clients applying the same deterministic `select` relation.

Initial lemmas:

1. **Deterministic convergence:** two honest clients with the same valid input set and policy select the same branch.
2. **Rewind bound:** no selected branch forks earlier than `max_rewind_commits`.
3. **Bounded witness override:** app witnesses cannot override more than `max_witness_override_depth` commits.
4. **Spam resistance:** multiple app witnesses from the same sender in one epoch count once.
5. **Outbound gate:** outbound intents queue while convergence is syncing and release only after the settlement gate
   opens.
6. **Three-branch convergence:** clients that enumerate the same three candidate branches in different orders select the
   same winner.
7. **Late withheld commit rejection:** a branch published after the retained anchor is rejected when its rewind distance
   exceeds policy.
8. **Bounded policy seeds:** generated-family seed cases select the expected winner and reason.
9. **Loaded policy boundary:** selected and applied branches require a loaded convergence policy, and retained anchors
   are computed from that policy's rewind value.
10. **Retained-anchor replay:** a branch at or after an available retained anchor can be replayed and applied from that
    anchor.
11. **Anchor failure dispositions:** missing retained anchors report `MissingRetainedAnchor` without applying, while
    commits older than the retained anchor are invalidated with `BeyondAnchor` and are never selected or applied.
12. **Canonical app output:** accepted app messages become application-visible only after their canonical branch is
    applied; an app message on a non-selected branch is never delivered as normal output. While that branch is still
    eligible the implementation parks the app message (`NonSelectedEligibleBranch`) alongside its commits and
    proposals, so a later pass adopting the branch delivers it — and for a locally authored `Sent` message, the engine
    announces `AppMessageInvalidated { reason: LosingBranch }` once on parking so the author's timeline withdraws it
    while keeping its witness in `ConvergenceDeferred` for revival; terminal invalidation (`EpochInvalidated`) is
    reserved for an app message no branch it decrypts on can reconsider, and for one a reorg takes back after delivery. The v0 Tamarin
    model still encodes the older unconditional withdrawal in `Invalidate_Losing_Branch_App`; aligning it with rule 14's
    eligible/ineligible split — and with it the `commit_application_app_output_executable` and
    `delivery_order_robustness_executable` reachability lemmas — is tracked as a follow-up.
13. **Welcome/commit handoff:** a welcome-derived join lands the recipient at the post-commit epoch; the matching commit
    arriving afterward is `AlreadyAtEpoch` and does not trigger convergence selection or fork recovery. A stale
    same-source commit is fork-shaped only when the local client previously committed from that source epoch.
14. **Proposal disposition:** a proposal is accepted only when a canonical branch consumes it; proposals that belong
    only to an eligible losing branch are deferred for reconsideration in a later pass.
15. **Delivery-order robustness:** reordered, duplicate, and delayed peeled delivery yields the same canonical branch,
    creates only one pending input per logical message, emits selected-branch app output once per client, and emits
    losing-branch invalidation dispositions once.

The v0 model currently verifies deterministic selection, eligible-only selection, score-order justifications,
stale-rewind rejection derived from anchor/distance facts, sender/epoch witness dedupe, queued outbound gating,
three-branch permutations, late withheld publication after anchor, loaded-policy requirements, retained-anchor replay,
missing-anchor no-mutation, `BeyondAnchor` invalidation, canonical app output, losing-branch app invalidation
disposition, one-shot app output/disposition emission, welcome/commit handoff, proposal disposition, delivery-order
robustness, generated bounded seed cases, and executable traces for each modeled scenario. The bounded seed source is
[`formal/tamarin/policy_cases.json`](../../formal/tamarin/policy_cases.json); `cgka-policy-casegen` emits matching
Tamarin seed rules from the same file that Rust selector tests consume.

The proof-to-test workflow is documented in [`formal/tamarin/README.md`](../../formal/tamarin/README.md). Tamarin
captures the abstract convergence design; Rust unit, property, and scenario tests check that the implementation follows
it.

Leave full MLS cryptography abstract in the first model. Tamarin should reason about ordering, eligibility, and
adversarial message scheduling. The Rust tests and OpenMLS integration cover implementation details.
