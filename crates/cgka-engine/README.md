# cgka-engine

OpenMLS-backed implementation of the [`CgkaEngine`](../traits/src/engine.rs) trait — the local group state machine
for Marmot. Read this if you are building on the engine directly or changing how groups evolve, converge, or recover.

The engine sits above OpenMLS, governs commit sequencing, adjudicates forks through distributed convergence, enforces
MIP-03 admin rules, and returns typed outcomes for every ingest path.

Call the engine directly, for example `engine.send(intent)?`. Network I/O and account-inbox signing stay with the
caller.

Every build may advertise the adopted device roster. `marmot-app` advertises it unless the host turns device groups
off (`MarmotAppConfig::device_groups`, on by default).
See [device linking](../cli/README.md#device-linking).

## Contents

- [What this crate does](#what-this-crate-does)
- [KeyPackage validation before membership changes](#keypackage-validation-before-membership-changes)
- [Promoting state-bearing app components](#promoting-state-bearing-app-components)
- [Background recovery](#background-recovery)
- [Tests and measurements](#tests-and-measurements)
- [Reading order](#reading-order)
- [Status](#status)

## What this crate does

- Wraps `MlsGroup` for each joined group and manages its `EpochState` lifecycle (`Stable`, `PendingPublish`, `Merging`,
  `Recovering`, `Unrecoverable`, `Disbanded`).
- Translates `SendIntent`s (app message, invite, remove members, leave, self-update, update app components, update
  group data) into MLS commits or messages. Group creation and capability upgrade are separate trait calls
  (`create_group`, `upgrade_group_capabilities`). Inbound `TransportMessage`s become typed `IngestOutcome`s and
  `GroupEvent`s.
- Stages local group changes publish-before-apply: the caller publishes, then confirms or reports failure.
- Reads sender Welcome states and deadlines with `stored_outbound_welcome_outcomes`, including for stored groups
  that are not hydrated, and detached publication holds with `sent_welcome_publish_holds`. Both batch the retained
  Welcome and origin-commit reads; publication holds still require a live group.
- Stores inbound payloads as typed raw-transport or peeled-OpenMLS records so peel-deferred messages can be retried
  without polluting convergence replay.
- Resolves same-epoch forks deterministically through stored-message distributed convergence.
- Retains a small, configurable OpenMLS past-epoch window for delayed application messages.
- Answers `feature_status` and `upgradeable_capabilities` from every current leaf of the ratchet tree, so each device
  of an account counts on its own.
- Stages SelfRemove-only commits for eligible remaining members, keeps durable local leave requests gated, and
  re-proposes stale SelfRemove proposals for newer epochs.

It does **not** do transport (plug in a `TransportPeeler`), persistence beyond `StorageProvider` (pair with
[`storage-sqlite`](../storage-sqlite/README.md); tests use its in-memory mode), CLI, FFI, or application logic.

## KeyPackage validation before membership changes

Create and Invite validate transported KeyPackages through OpenMLS and the Marmot identity/profile checks before
adding members. They also reject LeafNode capabilities that explicitly advertise RFC 9420 section 7.2 default
extension or proposal types. Unknown capability values remain accepted for protocol extensibility.

This is an explicit admission policy beyond the
[RFC 9420 section 7.3 validation checks](https://www.rfc-editor.org/rfc/rfc9420.html#section-7.3): OpenMLS accepts
these advertisements, but MDK keeps known nonconforming signed leaves out of new membership state. An inviter cannot
repair a signed advertisement, so Create/Invite to a peer still publishing an affected package fails with
`InvalidKeyPackageCapabilities` until that peer publishes a conforming package. The refusal carries an authenticated
member id for typed callers and identity-free diagnostic text, and is classified as an expected refusal rather than a
resource failure.

Peers whose published packages carry the former default-capability advertisement must generate a fresh package with
the corrected client. The account runtime records a per-account-device generator revision, and MarmotApp attempts a
one-time fresh publication on activation after upgrading; offline or signing failures remain retryable, and the
revision advances only with an acknowledged replacement. This cannot repair packages on peers that have not upgraded.

The check does not change local private-bundle retention or historical Welcome processing. Directory metadata can still
describe an older package; that does not make it eligible for a new membership operation.

## Promoting state-bearing app components

`upgrade_group_capabilities` only promotes state-bearing app components whose optional state already exists in the
GroupContext. Use two published commits:

1. send `SendIntent::UpdateAppComponents` to install the optional component state, then confirm that commit was
   published;
2. call `upgrade_group_capabilities`, then publish and confirm its promotion commit.

The upgrade fails closed without staging a commit when required state is missing. MDK does not currently expose an
atomic require-and-populate API.

## Voluntary sibling departures

When this device applies a sibling's authenticated SelfRemove, its local group record keeps that sibling's slot for
this membership. Private sibling Add admission refuses it with `SiblingAddRefusal::SiblingLeft` before preparing an
Add; another KeyPackage does not bypass the hold. Ordinary Remove is independent. A selected leaf that reads as the
slot again clears the hold, and a fresh Welcome starts a new membership. A selected return ends the local hold even
if a later branch no longer contains that return. Selecting an authenticated SelfRemove again records the departure
again. This uses existing group snapshots and transactions, with no additional table or wire item. Unclaimed tags identify no slot; genuine source-roster storage
errors on a live device group keep the commit retryable rather than consume a recognized departure without its record.
An unavailable device group supplies no attribution context and does not block a chat's Commit. A departure applied
without a readable sibling tag establishes no new hold; later repair does not promise retroactive attribution.

## Background recovery

**Historical envelope recovery.** Live ingest, deferred sweeps, and confirmation replay share each group's
retained-anchor exporter contexts. Fresh undecryptable envelopes derive each eligible context once while
tracked state remains unchanged; every candidate still requires its own outer AEAD attempt. Canonical changes
and other storage writes only demote cached contexts: one is reused once its anchor's stored bytes still match
the snapshot fingerprint it was derived from, so a new epoch derives only its new anchor. Snapshot replacement
changes that fingerprint, pruning drops the entry, and restart drops the memory-only cache. Cache size is bounded
by retained anchors, and backends without `past_peel_context_generation` tracking do not reuse contexts across
inputs.
Tracking backends derive each missing context in a short exclusive transaction, restore live state, and publish
the cache entry before another writer can change its source. A failed restore rolls that operation back without
quarantining the group. Nontracking backends retain the uncached committing recovery path.
An unchanged sweep or a changed candidate graph alone does not discard historical contexts. A decryption miss
still permits future-epoch recovery; it does not establish a terminal verdict or bypass deferred-capacity limits.

**Experimental sibling Welcome delivery.** A retained sibling Welcome records the exact confirmed Add that produced
it, or canonical creation for a founding sibling (mdk#2628 3.5d).
Before a new carrier is created, owed-work and carrier transitions check
that origin from stored state. A deferred Add holds delivery because its branch may be selected again; terminal
invalidation or a terminal chat retires the old Welcome. The association and terminal condition survive restart.
An already handed-off carrier finishes under its transport's publication rules and may arrive after branch loss.
Exact existing-carrier outcomes still settle while its origin is held. Older development rows without an origin
are retired rather than guessed and have no automatic upgrade recovery. If the chat already holds that sibling,
another Add is refused and cannot recreate the missing Welcome.

If the origin check observes the source chat as `Unrecoverable`, it permanently retires that sibling Welcome.
Repairing the chat later does not make the retired Welcome owed again. While the sibling's Add leaf remains installed,
another automatic Add is refused, so ordinary Welcome repair cannot reconstruct the missing delivery. Already
handed-off transport traffic and completed joins retain their existing behavior.

**Delivered Welcome repair.** The app uses the target's authenticated heartbeat activity for its current
roster incarnation once that activity is at least ten minutes after the latest carrier's actual first accepted
publication. The engine still checks the retained origin, selected target-device participation, expiry and current
carrier before rearming the exact Welcome. A tagged KeyPackage leaf alone is not participation. Unknown publication
time holds repair. `sibling_welcome_resend_has_ended` also checks unarmed work and durably terminalizes expiry before
its timing/high-water metadata is retired, so a backward clock cannot make the original sendable again. No per-message
source proof journal, historical source-recovery pass or local observation clock is needed for this repair.

**Resumable candidate reconstruction.** Live convergence and background deferred peeling retain candidate-search
progress between calls. Each evaluator slice admits at most 32 probes and observes the caller's cooperative time
budget; a started probe always finishes. Live state is restored before the evaluator returns pending work, and
selection and input dispositions are published only after the complete search and application-witness replay finish.
Scratch progress is memory-only and tied to the exact inputs, group state, retained snapshots, policy, and pass
generation. SQLCipher fingerprints live canonical/OpenMLS state and retained snapshots/checkpoints, so unrelated app
writes through another connection do not discard progress; other tracking backends use strict MLS-write-generation
equality, and backends without mutation tracking evaluate in one call. Invalidation or restart discards scratch work
while durable input remains available. A proposal rejected after a commit was found to wait for it discards nothing:
that commit stays deferred, and the next pass drops it. Explicit-time convergence entry points and foreground preflight
have no slice limit: selection and deferred peeling go on with the retained progress and finish in that call.

**Own-commit recovery.** Selection and application reconstruct confirmed local commits through the same
commit-addressed checkpoints, including local commits after remote commits. Before restoring a checkpoint, replay
authenticates its public commit against the reconstructed source state and checks the checkpoint's resulting epoch
and authenticator. This also covers pathless public commits. Own private commits are refused: OpenMLS's
`OwnPrivateMessage` classification does not authenticate their content or source context. Bounded background
advances can settle retained public branches without reopening the engine. A missing own checkpoint blocks
reconstruction; the convergence coordinator reports a durable `Unrecoverable` halt rather than silently losing that
branch. Recovery still requires retained source state; neither a checkpoint nor a peer's higher epoch recovers pruned
keys.

An installed own checkpoint can rewind an application sender ratchet that already reached a peer. Canonical apply
therefore retains an epoch-authenticator-bound Manual maintenance obligation. Before encrypting another application
in that epoch, the engine stages a normal SelfUpdate through automatic publication and retains the application in
the bounded outbound queue. Only confirmed epoch advancement permits regeneration; failed publication, ordinary
maintenance phase changes, and reopening cannot release the restored epoch's gate. An already-owned queued
admin/same-account preparation attempt keeps its fairness priority. The rotation does not consume an outbound queue
slot, and a full queue still refuses additional applications. Markers expire only after their epochs leave the same
retained-checkpoint horizon; ordinary traffic and already-applied prefixes do not create new markers. Backends without
maintenance storage refuse own-checkpoint installation and roll back the selected apply rather than expose a reused
sender generation.

**Buffered application handoff.** A frozen convergence batch can advance one epoch beyond its admission ceiling.
Already-unwrapped applications at that new tip remain durable input even when no commit can open another pass.
Background advancement drains them against the stable canonical state after convergence and deferred peeling finish,
sharing the 64-row allowance and cooperative 500 ms background budget; a started MLS operation completes before
yielding, and once reached the drain processes at least one candidate. This is scheduling work, not branch ambiguity:
it opens no convergence pass, gates no foreground send, and consumes no queued-intent fairness slot.
`prepare_convergence_cutoff_delay_ms` reports remaining work ready independently of `has_pending_convergence_inputs`,
which keeps its branch-ambiguity safety-gate meaning. An advance may report branch settlement while application work
remains. Future-epoch input waits for canonical state to advance.

The drain uses the same OpenMLS sender/payload validation and source-state retention decision as canonical replay.
Direct ingestion and replay attribute applications using the authenticated source-epoch credential carried by OpenMLS,
so a later removal or leaf reuse cannot erase or substitute the original author: a valid, retained application authored
before removal can still be delivered after the sender is removed, without authorizing that sender in a later epoch.
Proposals and commits keep live-tree authorization, and the inner app author must still match the credential. Ratchet
writes, the terminal input disposition, and pending app output commit in one storage transaction, so crash recovery
either retries an untouched input or recovers its durable app output, and never reopens a processed or terminally
invalidated input.

## Tests and measurements

```sh
cargo test -p cgka-engine
```

These tests cover the engine boundary with one or a few `Engine<SqliteAccountStorage>` instances over in-memory
SQLite and a mock peeler: command validation, snapshot persistence, processed-message idempotency, restart behavior,
and the exact outputs of a single engine call. [`tests/AGENTS.md`](tests/AGENTS.md) maps the files.

The engine takes its time from the builder, so a test moves time instead of sleeping.
`EngineBuilder::monotonic_clock` sets the clock that times budgets such as the 500 ms background convergence budget,
`maintenance_sources` sets the wall clock that dates stored records, and `convergence_clock` sets the convergence
scheduler's clock. An engine built without them runs on the system clocks.

Multi-client behavior is covered by the [conformance simulator](../cgka-conformance-simulator/README.md), which drives
real engines through an in-memory transport bus with the Nostr peeler and checks they converge after realistic delivery
faults. Use this crate's tests to prove an engine method does the right thing; use the simulator to prove many engines still
agree after the world gets messy.

**Speculative replay transactions and resumable reconstruction.** Regression, crash, and paired measurement runs:

```sh
cargo test --locked -p cgka-engine --lib replay_transaction_preserves
cargo test --locked -p cgka-engine --features test-policy-overrides,test-conformance-snapshot --lib resumable_
cargo test --locked -p cgka-engine --features test-crash-hooks,test-policy-overrides --test crash_recovery_sqlite
cargo test --locked -p cgka-engine --lib replay_transaction_measurement -- --ignored --nocapture
cargo test --locked --release -p cgka-engine --config 'profile.release.package.cgka-engine.debug-assertions=true' --lib replay_transaction_measurement -- --ignored --nocapture
cargo test --locked --release -p cgka-engine --config 'profile.release.package.cgka-engine.debug-assertions=true' --lib candidate_reconstruction_measurement -- --ignored --nocapture
```

The replay-transaction measurement alternates the previous unbatched probe body and transactional replay on identical
20-member inputs over encrypted file storage with production WAL/FULL defaults, three candidate probes per sample, and
checks restoration. The reconstruction measurement varies group size, fork width, and history depth, comparing sliced
and uninterrupted search. Neither has a timing threshold; they are microbenchmarks (the simulator's 50-member public
app canary measures runtime contention). The optimized commands keep engine debug assertions because legacy-profile
test helpers require them; production app measurements should use a normal release build.

**Negative application-discovery scan.** The drain's stopping visitor bounds returned candidates, but a negative query
still reads and decodes every retained pending non-application record:

```sh
cargo test -p cgka-engine --release --locked \
  --config profile.release.package.cgka-engine.debug-assertions=true \
  --lib measure_negative_application_discovery_prefix -- --ignored --nocapture
```

The synthetic fixture copies one valid commit into distinct pending rows, takes ten negative-query samples per size,
then adds an unseen old application and verifies its `BeyondAnchor` disposition even with an expired drain allowance.
It does not model distinct commit histories, network behavior, or app end-to-end latency. A local run on 2026-09-14
(593-byte payloads):

| Pending commit rows | Decoded rows per negative query | Mean query time | Late-arrival drain time |
| --- | --- | --- | --- |
| 0 | 0 | 0.025 ms | 0.225 ms |
| 100 | 100 | 0.271 ms | 0.698 ms |
| 1,000 | 1,000 | 2.402 ms | 5.084 ms |
| 10,000 | 10,000 | 33.178 ms | 66.962 ms |

These are diagnostic samples, not thresholds. The late-arrival drain visits `2 * rows + 1` records (discover the
candidate, then check for remaining work). A content-kind index or invalidation-safe classifier/cache remains open
performance work; it must preserve late arrivals, payload replacement, restart, foreign-connection writes, and terminal
dispositions.

**Canonical apply cost with stored history.** Alice's file-backed SQLCipher ledger grows with Bob's application
messages; at each size Bob makes five self-update commits and each is timed from Alice's ingest until her epoch matches:

```sh
cargo test -p cgka-engine --release --test engine apply_history_cost:: -- --ignored --nocapture
APPLY_AGE_COMMITS=6 cargo test -p cgka-engine --release --test engine apply_history_cost:: -- --ignored --nocapture
```

`APPLY_AGE_COMMITS=6` ages the history below the five-commit rewind horizon first, the common case for a long-lived
group. Medians of ten commits (two runs) on an Apple M4 Max on 2026-10-15, before and after mdk#2326 replaced the full
pre-apply snapshot (about 570 bytes per stored message) with a savepoint:

| Messages | Ingest to converged, before | After | Applying pass, before | After |
| ---: | ---: | ---: | ---: | ---: |
| 1,000 | 11.3 ms | 7.5 ms | 9.5 ms | 6.5 ms |
| 5,000 | 98.8 ms | 34.6 ms | 77.7 ms | 27.6 ms |
| 20,000 | 373 ms | 109 ms | 296 ms | 60.2 ms |
| 50,000 | 994 ms | 288 ms | 752 ms | 81.7 ms |

With all 50,000 messages inside the horizon, ingest to converged went from 5.2 s to 2.5 s. Most of what remains is
each pass decoding every in-horizon message (mdk#2330). These are diagnostic samples, not thresholds; single commits
at one size vary by up to 4x.

## Reading order

1. [Target architecture](../../docs/marmot-architecture/overview/target-architecture.md)
2. [Engine spec](../../docs/marmot-architecture/cgka-engine-spec.md)
3. [Post-peeling canonicalization contract](../../docs/marmot-architecture/cgka-engine-canonicalization-contract.md)
4. [Branch selection and distributed convergence](../../docs/marmot-architecture/distributed-convergence.md)
5. [`AGENTS.md`](AGENTS.md) — module map, design deviations, and invariants

For the Marmot app-component model used by new groups, see
[marmot-protocol/marmot](https://github.com/marmot-protocol/marmot) and [`src/app_components.rs`](src/app_components.rs).

## Status

Single internal consumer; not semver-stable. Versioned with the workspace. For host-app ownership and released
changes, see [`app-core-boundary.md`](../../docs/marmot-architecture/overview/app-core-boundary.md) and
[`docs/integration/README.md`](../../docs/integration/README.md).

Invitation-decision metadata is captured on successful native creation/join in all builds, including ordinary chats
with device groups disabled: it serializes/hashes the validated admission context and persists its local association.
It adds no per-message observation work. Custom `GroupStorage` providers must implement the transactional
`invitation_admission` and `put_invitation_admission` methods; an older unidentified copy is never seeded from its
current epoch. Experimental sibling-Welcome V2 inheritance requires updated receivers; retained V1 bodies stay V1.
V3 adds the Add's `ForwardedInvitation` (the original inviter, and confirmation for an unidentified copy), reported
on `GroupJoined.forwarded`; it is sent only when something is forwarded and also requires updated receivers.
