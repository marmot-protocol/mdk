# AGENTS.md — cgka-engine tests

Three tiers, each owning a different correctness question. The crate's tests are Tier 2; Tiers 1 and 3 live in sibling
crates and are listed here for navigation.

## Tier 1 — In-crate unit tests (other crates)

**Where:** `crates/traits/src/engine_state.rs::tests`, `crates/traits/tests/snapshots.rs`,
`crates/storage-sqlite/src/**::tests`. **What they prove:**
pure-data-structure correctness — state-machine transitions, storage round-trips, snapshot/rollback, JSON shape
stability of cross-boundary value types. No engine, no MLS.

```sh
cargo test -p cgka-traits
cargo test -p storage-sqlite
```

For deliberate JSON changes, follow the [traits verification steps](../../traits/AGENTS.md#verification).

## Tier 2 — Engine integration tests (3 binaries)

Consolidated into 3 integration harnesses: `engine/main.rs` (25 modules sharing `support/mod.rs`), standalone `convergence_policy_pin.rs` (non-`test-policy-overrides` pin), and standalone `crash_recovery_sqlite.rs` (`test-crash-hooks` + `debug_assertions`, `current_exe()`, `engine-recovery` nextest group).

**What they prove:** real OpenMLS-backed engine behavior across one or more engine instances using a pass-through
`MockPeeler`. Most files use in-memory `Engine<SqliteAccountStorage>` opened with `in_memory_for_test()`, which skips
SQLCipher's per-allocation memory locking; `engine/sqlite_storage.rs` keeps the encrypted file-backed backend on the same rail.

**Transport visibility.** The pass-through `MockPeeler` gives every test client perfect cross-branch visibility, which
production does not have: a real transport seals a group message under the sender's current-epoch exporter secret and
carries no epoch hint, so a device that never entered that epoch state reads opaque bytes. Tests whose subject is
*what a device can see* must opt into `support::epoch_sealed_peeler::EpochSealedPeeler`, which models that sealing
(`tests/engine/epoch_sealed_transport.rs` owns the resulting behaviors). Reach for it whenever a scenario turns on branch- or
epoch-scoped readability; `MockPeeler` stays right for everything else.

**Account inbox.** The engine never seals or unseals Welcomes; the session does (mdk#3498). Tests stand in for it with
`support::raw_inbox`: `seal_and_bind` a sender's `OutboundWelcome`s where a test first delivers, joins or reads the
id of one, and deliver with `ingest_raw` / `join_raw`, which finish an `InboxSealed` delivery with `raw_unseal`.

- **File:** `engine/scaffold.rs`
  - **Owns:** `EngineBuilder` validation and empty-engine behavior

- **File:** `engine/group_creation.rs`
  - **Owns:** Fresh KeyPackage, create, join welcome, confirm; a late second Welcome-write failure cleans
    group/message/route rows in both profiles and permits same-engine retry and recipient joins; creator component admission,
    exact-length and staged-source exporter assembly, and snapshot-name privacy.
    Pure exporter prefix, overlength and unknown-label policy belongs in `../src/group_context_view.rs::tests`

  `failed_legacy_founding_preserves_an_existing_live_route` owns failed creation with an already-live routing handle:
  a real second-Welcome write fault preserves the original durable mapping and genuine peer traffic, including after
  encrypted reopen.

- **File:** `engine/ingest.rs`
  - **Owns:** Every `StaleReason` variant; send(AppMessage) round-trip, exact buffered-malformed retirement, and
    encrypted own-echo persistence. The pure canonical-disposition/public-outcome mapper is pinned in
    `../src/message_processor/ingest.rs::tests`

- **File:** `engine/invite_leave.rs`
  - **Owns:** Invite, MIP-03 SelfRemove auto-commit, auto-publish confirm/fail
    and preservation of the earlier peer-Leave deadline after an unrelated pending self-update fails publication.

  `observed_selfremove_proposal_delays_commit_then_retains_outbound_app_messages` owns due automatic maintenance
  before a public send prepares its wire, plus pre-due sendability and ordered retained sends after confirmation.

  A Welcome into a forgotten group, judged by the delivery's authenticated time and sender, and the rule that a refused
  delivery leaves the same Welcome joinable (mdk#3514): `WelcomeSeals::unseal` surfaces the sender and time a gift
  wrap authenticates for the deliveries a test seals with `WelcomeSeals`, and nothing for any other.

- **File:** `engine/invite_leave/admin_leave.rs`
  - **Owns:** `StepDownAndLeave`: an admin's leave request is durable before anything is published and the re-drive
    stages its step-down, then its SelfRemove; a refused step-down is staged again; the last active admin is refused
    with nothing recorded; a member's call is a plain Leave; a pass that selects a branch blocking the leave schedules
    its re-drive. The rest of the re-drive across branches stays in `engine/invite_leave.rs` and marmot-app's
    `rival_branch_leave`.

- **File:** `engine/invite_leave/recovery_batch.rs`
  - **Owns:** Atomic native recovery for two and 32 distinct recipients, exact artifacts and pending references
    through encrypted reopen, ACK-gated Welcome release, recipient authenticators, and malformed recovery-artifact
    quarantine. Source/authority/refusal cases remain in `engine/invite_leave.rs`; crash ownership remains in
    `crash_recovery_sqlite.rs`.

- **File:** `engine/capabilities.rs`
  - **Owns:** `feature_status` and `upgradeable_capabilities` read from every leaf (several devices per account
    included), KeyPackage-based `constructable_capabilities`, capability matrix. Pure OpenMLS carrier codecs live in
    `../src/wire_format/tests/application_data_wire.rs`

- **File:** `engine/capabilities/leaf_advertisement.rs`
  - **Owns:** Own-leaf re-advertisement on self-update (peer acceptance), and staleness reported only while a refresh
    would change the leaf

- **File:** `engine/fork_detection.rs`
  - **Owns:** Same-epoch fork resolution through the unified distributed-convergence route (committer, observer,
    and restarted-committer shapes) plus the missing-anchor fail-closed halt

- **File:** `engine/deferred_peel_lifecycle.rs` (test-policy builds only)
  - **Owns:** Durable deferred retry lifecycles, generation barriers, capacity limits, live historical-context reuse and invalidation,
    foreground budgets, and background work/time budgets with restart and eventual-completion checks. The time
    budget runs out on a manual monotonic clock that each peel moves forward (`EngineBuilder::monotonic_clock`,
    mdk#3496); those tests do not sleep. Also the
    publish-cycle replay's cost: rows it keeps parked are not lineage-classified, and a replay or a canonical advance
    re-derives only retained anchors whose bytes changed, never once per row. A retry that re-defers a row at a new epoch records no
    `peel_deferred -> peel_deferred` audit row. Returned peeler infrastructure faults preserve raw bytes, return
    deferred capacity and retry through confirmation replay. One-probe public advances must retain the engine's peel
    continuation, leave live state alone between slices and eventually deliver the real rival application exactly once.
    Readiness leaves complete retained rows untouched and reports no cutoff while their real group is seeded
    but unhydrated or already quarantined; ordinary hydration preserves the original residence deadline.

  `generation_close_failure_keeps_recovered_content_retryable_after_reopen` owns completed-sweep and
  unchanged-context generation-close faults after actual recovery: propagate the real delete error, retain the
  recovered Commit, opaque application bytes and host wake, preserve generation/progress across encrypted reopen,
  then apply and deliver the same input exactly once after healing. Its frozen-clock rebase changes only the
  incarnation id; moving-clock residence rebasing stays with the existing residence/restart owner.

- **File:** `engine/distributed_convergence.rs`
  - **Owns:** Stored-message convergence, stale classification, retained-anchor behavior, and the canonical
    application handoff after catch-up (horizon boundary, restart, bounded turns, and independent send gate).
    Also frozen admission role/source integrity through public advance, superseded own-removal recovery (remaining
    targets or already satisfied), and fresh-material reinvite recovery across real forks, paced lookup, admin grants,
    and genuine replacement-Welcome offers.

- **File:** `engine/distributed_convergence/historical_application_sender.rs`
  - **Owns:** Source-epoch application attribution after removal, replacement leaf reuse, and rejoin; direct
    ingestion and buffered replay after restart, duplicate suppression, and forged replacement-author rejection.

- **File:** `engine/distributed_convergence/delivered_witnesses.rs`
  - **Owns:** Which delivered applications a convergence pass holds (mdk#2330): inert ones at or below the witness
    floor are left out, a lower-epoch rival admitted mid-pass takes them back, a pending application keeps its
    epoch's delivered ones for its sender's receive ratchet, and SQLite's content-filtered listing leaves out exactly
    what the engine's own projection of real messages would.

- **File:** `engine/distributed_convergence/fork_epoch_scoring.rs`
  - **Owns:** A late fork whose branches share commits after the replay start (mdk#5127): members that were online,
    offline, retained an older losing rival or joined later settle alike, and trunk applications decide nothing. The
    sealed-transport case is the simulator's `simulator/fork_epoch_scoring.rs`.

- **File:** `engine/distributed_convergence/high_water_tip.rs`
  - **Owns:** Every retention limit follows the highest epoch the group has settled, not the current tip (marmot#593,
    marmot#601): after a witnessed branch wins with a lower tip, each pass order and a restart end alike, a branch or
    application that was already too old stays so, and an updated group starts from resolved branches only.

- **File:** `engine/distributed_convergence/orphan_side_branch.rs`
  - **Owns:** A commit that arrives before its parent on a side branch: every arrival order settles on the same branch,
    with and without restarts; the parent's own refusal is still final; and a forged orphan holds back no send and no
    message and expires by the horizon (mdk#962). Under sealed transport such a commit cannot be opened yet, which is
    `engine/epoch_sealed_transport.rs`.

- **File:** `engine/distributed_convergence/phantom_own_commit_branch.rs`
  - **Owns:** An own-commit checkpoint never restores after a sibling of the parent it was built on (mdk#2657): a
    parked own commit and the canonical rival at its epoch yield one branch per tip commit, and a pass whose tie
    would pick the phantom still applies on its first attempt. Also an ignored measurement of host advances and
    wall time to the first delivered message over a widened group.

- **File:** `engine/distributed_convergence/queued_send_order.rs`
  - **Owns:** A send made once the group settles, while sends queued during convergence still wait for the drain,
    is queued behind them, so the sender's generations follow its send order and a member reading the history in
    `created_at` order decrypts every message (mdk#2842). Each other intent kind keeps that order behind a queued
    row: a member's leave goes out after its queued message, and so does an admin's `StepDownAndLeave`, whose leave
    request the drain records only on reaching it, blocked if the account has become the last active admin meanwhile; an
    invite or a removal is committed after the committer's queued message (the invitee never reads it, the removed
    member does), and a message made behind a queued group change is encrypted after it. Also an epoch-pinned send
    behind a queued one is refused, not queued; a drained intent awaiting its outcome holds no later send; and a queued
    change the settled state already holds is retired at drain, so it holds no later send. The device-group refusals
    behind a queued row are in `account_devices/link_device.rs` and `account_devices/device_roster.rs`.

  `queued_send_order::a_leave_behind_a_queued_message_goes_out_after_it` also owns the Leaving gate that closes
  within one drain: the prepared App/Leave prefix returns while a later accepted app stays queued.

- **File:** `engine/distributed_convergence/refused_queued_intents.rs`
  - **Owns:** A queued admin change the settled state refuses (the sender was demoted while it waited) is retired and
    announced as `GroupEvent::QueuedIntentRefused` for each admin intent kind, the work queued behind it still drains,
    and no later drain prepares it again (mdk#2694). The storage-held counterpart lives in `engine/record_write_atomicity.rs`.
    A retired kind-1200 agent stream start queued before an upgrade is retired the same way, never published.

- **File:** `engine/distributed_convergence/encrypted_media_source_secret.rs`
  - **Owns:** A replayed media application carries its source-epoch encrypted-media secret on `MessageReceived`
    even when the same pass advances past the anchor horizon and prunes that epoch's retained anchor.

- **File:** `engine/distributed_convergence/replay_source_epoch_retention.rs`
  - **Owns:** Delayed and replayed applications pin disappearing-message retention from their authenticated
    source epoch across in-pass commits, canonical applies (including `!has_new_commits`), standalone replay, and
    background application drain, and emit `retention: None` when the historical source anchor is pruned (mdk#2419).

- **File:** `convergence_policy_pin.rs`
  - **Owns:** Default-build pinned v1 policy rejection (mdk#970). Run
    `just test-convergence-policy-pin` without `test-policy-overrides`; the broader integration
    matrix enables that feature explicitly for settlement/rewind fixtures.

- **File:** `engine/mip03_guards.rs`
  - **Owns:** Ordinary commit/proposal admission and admin policy guards, own SelfRemove echo filtering,
    admin-not-last and admin-self-remove, and that a send refuses an own commit the other members' replay would
    refuse, while a departure refused that way holds up no other send. Direct target-side auto-committer decision
    proof remains a gap.

- **File:** `engine/publish_lifecycle.rs`
  - **Owns:** Explicit publish-before-apply lifecycle for local group evolution
    Its `late_descriptor` module owns failed SelfUpdate Prepared and final Disband request writes: complete sent/native/protocol rollback, encrypted reopen, and real preparation/confirmation retry (mdk#3170).
    Its `change_not_delivered` module owns which direct rollbacks are recorded (mdk#2332): a host change on a later
    pass is recorded and announced, the staging pass and an automatic commit are not, and a record outlives a later
    confirmed commit until deleted. The queued-intent record and its atomicity with the retirement belong to
    `engine/record_write_atomicity.rs`.

- **File:** `engine/pending_commit_recovery.rs`
  - **Owns:** Crash-during-publish recovery at session open — `hydrate_all_stored_groups` detects a surviving
    `PendingCommit`, clears it, and surfaces `GroupEvent::PendingCommitRecovered` (mdk#150). Its `recovery_mirror`
    module owns rollback and retry after the corrected mirror write fails, keeping the complete staged Welcome,
    pending MLS state and group record in one durable unit (mdk#2422).

- **File:** `engine/record_write_atomicity.rs`
  - **Owns:** Group-projection atomicity under injected record write failures (mdk#333, mdk#794), one test per
    seam that projects the record. Ordinary Current-profile Invite and member removal own rollback of staged
    Commit/content-marker and applicable Welcome artifacts on a late group-projection failure, with independent
    MLS reads, encrypted reopen and real recipient join/removal on retry (mdk#3071, mdk#3127). The existing group-data
    and automatic SelfRemove projection-failure owners also compare complete sent rows, preserving their generic
    fault-provider, native/proposal/snapshot cleanup and real successful retry.
    `auto_commit_record_write_failure_leaves_no_torn_group_record` also owns the due peer-SelfRemove wakeup and
    fresh pending-work notification after a returned staging error, followed by same-proposal automatic retry;
    do not replace that retry with a new explicit removal command. No torn record,
    orphaned pending publish, leaked snapshot, stale stored proposal, or epoch split between the record and the epoch
    manager; the group stays usable, and an apply the fault abandoned hands its still-retained winning commit back to
    stored convergence so it is eventually applied. `record_write_atomicity/application_receive_retry.rs` owns
    receive-state/output rollback and retry after a direct application's pending-output write fails (mdk#2872), including
    encrypted close/reopen and the following sender generation. A historical peel context is derived once per candidate
    generation rather than once per bounded slice. A failed canonical apply rolls back inside a caller
    transaction that still commits, without a full pre-apply snapshot (mdk#2326). A reorg onto a legacy full anchor
    keeps live rows, queued intents and pending app output (mdk#2330). A queued intent held by a storage failure
    stays queued (mdk#2694), and a queued `NoChange` whose retirement fails waits for the next drain while the pass
    keeps what it prepared (mdk#2842). A blocked leave's failed marker write stays owed and a Cancel whose read fails
    keeps the request for a retry (mdk#3014). An admin's queued `StepDownAndLeave` becomes its leave request and leaves
    the queue in one transaction, so a failed delete leaves neither behind and a later Cancel holds (mdk#3014).
    `a_failed_retryable_transition_keeps_the_row_and_its_account_capacity` owns a rejected
    `Retryable` write after a peeler fault retaining the row and its charged account capacity;
    `deferred_release_keeps_refusal_when_group_lookup_is_unavailable` owns an unavailable group lookup preserving
    the release refusal while freeing the row (mdk#3176, mdk#3179). Normal old-copy release stays in
    `engine/epoch_sealed_transport.rs`, and eventual peeler-fault recovery stays in `engine/deferred_peel_lifecycle.rs`.
    `record_write_atomicity/convergence_pass_retry.rs`: a
    frozen batch whose apply keeps failing backs off and parks after its budget, reopens on a commit or a
    current-epoch proposal it does not hold, including one a direct-path peel rewrote into an older row, but not on
    application traffic or input beyond its horizon, reseeds nothing on loads with no new input, takes one explicit
    retry (none for a quarantined group, whose park reads as none), and keeps its count, delay and park across a
    restart; a rejected final Completed-pass write restores independent encrypted canonical rows before reopen
    and retries the same generation; with `test-conformance-snapshot`, structural progress reports the backoff as a wake, the park as idle,
    a due SelfRemove auto-commit behind either as waiting, and new input as runnable (mdk#2684)

  `late_welcome_anchor_failure_restores_complete_join_across_reopen` owns the final joined-anchor write after
  consumed keys, processed Welcome, dedup, pending GroupJoined and maintenance writes: independent encrypted rows,
  failure/success reopens, exact same-Welcome retry and durable output all remain atomic.

  `native_replay_storage_failure_retains_the_authenticated_commit_for_retry` owns native merge backend propagation;
  `native_proposal_store_failure_retains_the_authenticated_branch_for_retry` owns native proposal-queue writes;
  `native_private_message_storage_failure_retains_the_authenticated_branch_for_retry` owns native private-message
  ratchet persistence and its Storage error class. Conditional SQL faults retain genuine admitted input and charge
  retry. All three keep encrypted reopen and healing the same input; the latter two compare complete native rows
  through an independent connection, and private processing proves exact once public/durable output and duplicate
  suppression. The other typed message-processing callers rely on the shared error-classifier proof, not separate
  per-caller storage-fault witnesses. Genuine validation failures keep their existing input-rejection behavior.

  `deferred_account_reconstruction_retries_after_partial_scan_failure` owns a late account-usage read failure:
  a healed same-engine retry rebuilds the complete byte total and refuses overflow without changing retained rows.

- **File:** `engine/apply_history_cost.rs`
  - **Owns:** Ignored regression benchmark for canonical-apply cost against stored message history (mdk#2326). Run in
    release with `--ignored --nocapture`; it reports timings and never asserts a threshold

- **File:** `engine/hydration_quarantine.rs`
  - **Owns:** Group hydration-quarantine path — `GroupHydrationQuarantineReason` classification on session open.
    `hydration_recovers_interrupted_candidate_branch_probe` preserves the recovery image and live work when restore is
    refused; `hydration_recovers_the_outermost_of_two_nested_interrupted_guards` refuses outer restoration when nested
    cleanup fails, retaining both images and live work. Both fixtures check the `RewindRestoreFailed` quarantine, a
    refused public retry after the private refusal is disarmed, and recovery at a same-storage rebuild.
    `hydration_quarantine/rewind_restore_fault.rs` owns a group that a crash of an older version left on an anchor
    (mdk#3272). While its live state cannot be restored it is quarantined as `RewindRestoreFailed`, announced once: reads,
    sends, the settle API, the pass and the sweep are refused, so are a retry and a re-join, a stored rejoin offer is
    hidden and its confirm refused, and ingest is retained whatever the anchor record reads. The next open restores the
    live image and replays the input. An engine reopened without hydration ingests and answers a Welcome on live state,
    not on an anchor record that reads removed.
    The same file owns that reading a past state changes nothing: a peel context or a pass whose anchor cannot be read
    leaves the exact native/group state and the group live, and a sweep over rival branches writes no snapshot. It also
    coordinates a foreign writer through SQLite's busy handler, then checks that replacing an anchor invalidates the
    warmed context.

- **File:** `engine/two_phase_hydration.rs`
  - **Owns:** mdk#1161 two-phase hydration — cheap-pass seeding vs `GroupNotHydrated` gating, `ensure_hydrated`
    promotion and quarantine parity, cheap-pass idempotency, durable transport-route seeding, the bounded ingest
    route backfill (missing and stale-stamped route sets), eager full hydration of unrecoverable groups, and
    retention-window route retirement across rotation and restart. `unknown_route_backfill_probes_at_most_four_pending_groups`
    owns the per-message four-group bound; `failed_route_backfill_retries_after_group_context_is_repaired` owns
    an unsuccessful native route probe remaining eligible after encrypted context repair on the same engine (mdk#3187)

- **File:** `engine/sqlite_storage.rs`
  - **Owns:** SQLCipher-backed `Engine<SqliteAccountStorage>` create + confirm smoke, sender-ratchet migration,
    history-key continuity, safe-export source/puncture persistence, local-forget atomicity and restart behavior, and
    a re-join offer left out on a failed MLS load, which `rejoin_offers` reports as an incomplete listing

- **File:** `engine/supplied_ratchet_tree.rs`
  - **Owns:** Supplied ratchet tree Welcome joins (marmot-protocol/mdk#3516 Rules `R1`, `R3`, `R4`): direct join,
    unsealed ingest, and audited-context ingest with a caller-supplied TLS `RatchetTreeIn`, keeping outbound Welcomes
    inline (`use_ratchet_tree_extension(true)`), strict single-source enforcement (refusing dual sources and neither
    source without consuming the KeyPackage or marking `WelcomeContentId`), OpenMLS integrity verification across
    malformed/truncated/trailing/wrong-epoch/unrelated-group/tampered trees, local-reset date and sender isolation,
    SQLite rollback of non-last-resort private KeyPackages on sibling Welcome refusals, and tree-less rejoin consent
    and trusted-removal retry.

- **File:** `engine/pq_provider_kats.rs`
  - **Owns:** Cross-provider PQ known-answer tests (`openmls_libcrux_crypto` vs `openmls_rust_crypto` across HPKE
    `X-Wing`/`ML-KEM-768`/`ML-KEM-1024`, `ML-DSA-44/65/87`, and MLS Welcome/Commit/Application round-trips on
    `draft-08` `0x0020`/`0x0021`/`0x0022`), explicit `draft-08` codepoint pins rejecting retired `0x0052`/`0x0051`/`0x0907`,
    the `0x0001` non-strict Ed25519 divergence guard explaining Config A retention, and the
    strict classical-only `[0x0001]` outbound and inbound KeyPackage, Welcome, and group-creation gate (engine builds
    enable OpenMLS `draft-ietf-mls-pq-ciphersuites` unconditionally on the RustCrypto provider;
    `EngineBuilder::supported_ciphersuites` controls runtime activation, while `openmls_libcrux_crypto` stays test-only)

- **File:** `engine/multi_suite.rs`
  - **Owns:** Multi-suite `EngineBuilder::supported_ciphersuites` opt-in, strict laziness on default `[0x0001]` builds,
    concurrent `0x0001` + PQ group/KeyPackage/history-key lifecycle persistence
    across encrypted SQLite restart (including both inline and `join_welcome_with_ratchet_tree` PQ joins and
    `device-tag-v1` coexistence), and unconfigured-suite refusals without consuming KeyPackages or poisoning
    `WelcomeContentId` (`#3974` Phase A2); also covers `0x0020` `ML-DSA-44` `PushSignedRecordV2` signing/verification
    and `0x0001 -> 0x0020` `ReInit` `0x8013` freshness/isolation (`#4159`);
    also that a `0x0020` link's Welcome joins only a device group requiring `0x8011` and `0x800d` (mdk#4292)

- **File:** `engine/push_v2.rs`
  - **Owns:** `0x8013` (`LeafInstanceV1`) omission in `kind 30443` / `kind 460` KeyPackages, Epoch-0 / post-join
    `SelfUpdate` / upgrade leaf installation, preservation across `UpdateGroupData`, removal + re-add same-slot
    isolation, `0xf2e3` leaf advertisement & extension upgrade, non-requireability in `GroupContext` / `RequiredCapabilities`,
    anti-fork advisory tolerance on malformed `LeafNode[0x8013]`, and `PushSignedRecordV2` signing/verification matrix (`#4159`)

- **File:** `crash_recovery_sqlite.rs`
  - **Owns:** Debug-feature-gated subprocess-kill coverage at retained-anchor rewind and historical-apply transaction
    boundaries. Reopens encrypted SQLite, observes the pre-hydration state, then verifies that live state is there and no
    convergence snapshot is left. The historical apply is one storage unit and peel contexts are read in memory, so their
    kills strand no snapshot. The `legacy_*` cases leave what an older version did when it died on an anchor, and the
    next open restores it. Candidate replay kills after temporary processing and restoration
    also verify exact pre-probe group state, epoch authenticator, snapshots, input ledger and queued work before
    hydration, both standalone and inside an outer transaction.
    Resumable selection and peeling also kill after historical rewind and after a restored slice; reopening must
    recover live state and queued work, discard scratch progress, and select the same winning branch.
    Its `orphan_pending` module kills recovery after clearing an orphan pending commit and checks the complete
    original MLS, group and message rows survive together before hydration retries (mdk#2422).
    Every parent spawns and waits through `spawn_crash_child` / `CrashChild::kill_when_ready`; the ready bound is
    120 s (`MDK_CGKA_CRASH_READY_TIMEOUT_SECS` overrides). Keep child fixture peers on the migrated in-memory template
    so setup cost does not eat that bound on loaded CI runners.

- **File:** `engine/update_group_data.rs`
  - **Owns:** Group profile `AppDataUpdate` commits and convergence-side Marmot record refresh

- **File:** `engine/account_identity_proof_v3.rs`
  - **Owns:** Hybrid post-quantum `0x8011` (`account-identity-proof-v3`, `kind 490` + Pure FIPS 204 `ML-DSA-44`) lifecycle end-to-end: `{0x8011}` vs `{0x8009}` creation negotiation & fallback, `{0x8009} -> {0x8009, 0x8011} -> {0x8011}` activation and `0x8009` drop, replacement-leaf `0x8009` data omission vs added KeyPackage strictness, anti-downgrade, invalid locations (`GroupContext`, `GroupInfo`, `KeyPackage` dict, `AppDataUpdate`, `AppEphemeral`, `SafeAAD`) once `0x8011` is required, requirement gating (unrequired `0x8011` data is opaque on receive and never vetoes a v2 transition or reaches pinning; activation strips a stray GroupContext entry), durable v3 proof reuse vs PQ key rotation on restart, and `ReInit` preservation/transition + stale offer eviction/validation.

- **File:** `engine/account_devices.rs`
  - **Owns:** The `marmot.group.account-devices.v1` (0x800d) rules in groups that require it: no data, support, the
    per-account leaf limit, never un-require, and Welcome acceptance. Each rule is checked by the committer, by replay
    of a raw OpenMLS commit, at ingest for standalone proposals, and by the joiner of a raw OpenMLS Welcome, which
    applies the state rules and the GroupInfo rule and accepts a Welcome from its own account; before activation, and on
    the legacy profile, 0x800d data stays unknown data and only an admin's Welcome joins. Also same-account Commits
    (mdk#2628 item 2.1c): which shapes a non-admin may commit, from both sides; the stamp's priority equal to replay's
    for every class; and races settled the same way on every client. Also that the builder accepts 0x800d and still
    refuses protocol ids the engine does not implement. Its `found_group(.., false, ..)` founds with a member that
    does not advertise 0x800d and then removes it, because creation requires 0x800d whenever every founder advertises
    it. The stored history-key suite refusal is also here: both public reads reject the actual mismatched stored key
    without replacing it. Valid encrypted history-key continuity remains in `engine/sqlite_storage.rs`.

- **File:** `engine/account_devices/creation.rs`
  - **Owns:** Creating a group (mdk#2628 item 2.3): the founding state requires 0x800d exactly when the creator's leaf
    and every founding KeyPackage advertise it, without the host asking; a founding Add over the leaf limit is refused
    with no group, Welcome or event left; invitees join the requiring group, a non-admin member then adds and removes
    its own devices, and a device that does not advertise 0x800d cannot be added later, from both sides.

- **File:** `engine/account_devices/activation.rs`
  - **Owns:** Turning account-devices on in an existing group (mdk#2628 item 2.4), `EnableAccountDevices`: an admin's
    Commit that every member accepts; each refusal (not an admin, already required, a leaf without support or with data
    under the id, an account over the leaf limit) comes before staging with the same aggregate reason the eligibility
    read gives; a stray GroupContext entry is removed; a pending standalone Add of a device without support stays out
    of the Commit. The legacy refusal is in `engine/account_devices.rs`'s legacy test.

- **File:** `engine/account_devices/device_roster.rs`
  - **Owns:** `marmot.account.device-roster.v1` (0x800e, mdk#2628 item 3.1): a device group holds its roster from
    creation; a roster update is a diff every member applies to the parent's roster, and a committer that writes the
    update's bytes as the state is dropped; the roster's own invariants, one tag signature key per device included; every leaf is one
    account, at creation, on invite, on replay and at join; the roster is required from creation or never, for
    Commits and standalone proposals; and outside a device group roster bytes are unknown data. A device entry
    replacement (`ReplaceDeviceEntry`) never lands on an entry that changed since it was read: not from its own
    send's settlement, a rival branch at the same epoch, or the drain, and a lost one is re-issued only while its
    entry is untouched (`DeviceEntryChanged`). An account entry replacement (`ReplaceAccountEntry`, 4.4a) holds to
    the same rules for the account entry (`AccountEntryChanged`), and a send of one is refused rather than queued
    while the group settles or behind a queued intent (`AccountEntryUnsettled`). The
    `Parts::app_data_state` override in `engine/account_devices.rs` lets a crafted Commit write resulting bytes of its own.
    Its `device_roster/replay_backend.rs` child owns apply-only departure-record backend classification, complete native/protocol
    rollback with explicit pass retry progress, and encrypted reopen with the same retained Commit (#3171).

- **File:** `engine/account_devices/link_device.rs`
  - **Owns:** The link Commit (mdk#2628 item 3.3b), `LinkDevice`: one privileged admin Commit that adds the linked
    device and sets its roster entry, accepted by every member, with the device joining through its Welcome. Each
    refusal leaves the group as it was: not a device group, another account's KeyPackage, a device already in the
    group, a KeyPackage without the group's required components, an update that doesn't set exactly one device entry,
    an entry not for a new slot or not announcing the KeyPackage, a roster the link would leave invalid. Also the
    sender rule refusing any own device-group Commit that takes an Add from the proposal store, and
    `LinkDeviceUnsettled` instead of a queued link while convergence is unsettled, an own Commit is in flight, or an
    intent waits in the queue. Its undo, `UnlinkDevice` (D40): one privileged Commit removing the linked leaf and its
    entry, which the removed device sees as its removal; refused for another leaf than one other leaf of the account,
    an update that doesn't remove exactly one listed entry, a `removed` record that keeps another key than the entry's
    tag signature key, any `removed` record while the removed leaf is still its link's KeyPackage leaf and did not
    found the group, so a pending link is never recorded as `removed` (mdk#3679) while the founder is, or
    while an own Commit is in flight or an intent waits in the queue. A device it removed that forgot its copy joins again through the next link's Welcome, which no forget
    cutoff dates.

  `account_devices/staging_atomicity.rs` owns late LinkDevice, AddOwnAccountDevices and UnlinkDevice projection
  faults before a pending ref is exposed: real SQLCipher faults after outbound staging, complete independent prior
  rows restored, physical failure/success reopens, same-KeyPackage retry with actual transport/sibling joins for
  additions and an accepted removal for Unlink (mdk#3106, mdk#3127).

- **File:** `engine/account_devices/device_group_welcome.rs`
  - **Owns:** Which Welcome a new device joins its device group through (mdk#2628 D28, D30): only the one a stored
    expectation names, from the existing device's leaf and before the wait ends, which the join consumes. A
    device-group Welcome no link expects, a forged one from another leaf, a chat Welcome under the reserved id, and a
    Welcome after the wait or a withdrawal are refused before the join, and a refused forgery leaves the real Welcome
    able to join. Also that this engine signs every leaf of a device with its one signature key (an implementation
    fact, not a protocol rule, mdk#2628 D33), which lets a first link's Confirm name the creator's key before the
    group exists.

- **File:** `engine/account_devices/device_tag.rs`
  - **Owns:** `marmot.member.device-tag.v1` (0x800f, mdk#2628 item 3.1d) through the engine: a member leaf whose tag
    verifies under a roster device's key reads as that device, in the current tree only, or, read at an epoch, in the
    tree of that epoch (a past one from its own retained anchor, writing nothing; one with no anchor reads nothing); a
    tag that doesn't open never invalidates a Commit; another account's leaf is unclaimed; a Commit, standalone
    proposal or Welcome that requires 0x800f is rejected; a GroupContext entry under it is unknown data the engine
    never writes. Producing them:
    a joined device tags the UpdatePath of its first device-group Commit after its Add, whose entry the Add already
    keyed; every KeyPackage it then builds carries a fresh tag, and an untagged or no longer matching one is stale;
    only the entry at its own slot tags, so a device holding another slot, whose entry carries another key, tags
    nothing; a founder tags its
    founding leaf from the roster it founds, from its own entry only; each kind of own Commit tags a leaf that needs a
    tag, and the members accept it; a leaf whose tag reads as its own keeps it; without a named device group nothing is
    tagged; naming a seeded group hydrates it, and a quarantined one tags nothing while a tagged KeyPackage stays
    current. The remembered-key query reads the actual current LeafNode, with untagged, wrong-slot and wrong-key
    controls. The tag crypto and the spec vector are unit-tested in `src/device_tag.rs`.

- **File:** `engine/account_devices/private_key_packages.rs`
  - **Owns:** Private KeyPackages (mdk#2628 item 3.4b) through the engine: issued ones keep their keys in the same
    transaction as their records and stay out of the KeyPackage inventory; a request stops earlier records counting
    without deleting their keys, is answered once, and past the per-sibling cap is answered with the newest ones handed over again (D42); records that no longer
    advertise this client's capabilities stop counting; an ordinary Welcome never consumes one; and a hand-off keeps
    only KeyPackages tagged as its sender's slot (D33). A sibling
    Welcome (3.5b) consumes only the private KeyPackage it names, issued to its sender, and one back into a chat still
    held active is held, writing nothing, until that copy reads removed or unrecoverable. One carried no later than a
    local forget is refused for that carrier alone, so the same Welcome in a later carrier joins.
    Failed private issuance is checked with a real second-insertion SQLCipher fault after earlier stock and bundle
    writes, complete independent rows, two physical encrypted reopens and a healed retry. Keep those boundaries.

- **File:** `engine/account_devices/send_intents.rs`
  - **Owns:** The same-account send intents (mdk#2628 item 2.1e), `AddOwnAccountDevices` and
    `RemoveOwnAccountDevices`: the committer's Commit is classified same-account, stamped `ordinary`, carries its
    proposals by value and leaves the proposal store alone; each refusal publishes and changes nothing; every member
    and sibling accepts, an added sibling joins through its sibling Welcome and a removed one sees its removal; restart
    treats them like an Invite and a removal; and fair scheduling gives a queued one the attempt an admin intent gets,
    never a self-update or a Leave, and only while the group requires 0x800d. A refused queued same-account Add is
    retired and announced exactly once without blocking the self-update behind it; this queue-progress proof does
    not pin which validation layer refused it. Same-account leaf-limit refusal with a valid tagged sender and private
    KeyPackage is owned by `sibling_welcomes.rs`.

- **File:** `engine/account_devices/sibling_welcomes.rs`
  - **Owns:** The sibling Welcome a same-account Add owes (mdk#2628 3.5b-2): owed only once its Commit confirms, and
    failed by a rollback or a restart before it; one carrier at a time, and only that carrier delivers or fails it; owed
    no more once its KeyPackage expires or its chat is disbanded; every refusal (a published KeyPackage, this device's
    own slot, a slot named twice, a tag that reads as another slot, a last-resort KeyPackage, an untagged adder, a chat
    that names no relays or one relay spelled two ways) writes nothing; and an Add sent while convergence is pending is
    refused before the queue when its sibling checks fail, and refused at drain as `QueuedIntentRefused` when they fail
    by then. A sibling that lands through another adder while its Add waits is refused at drain, before a direct
    retry, and by the advisory check; distinct MLS signers exercise authenticated slot presence in both signer orientations
    (mdk#2628 3.5e). The separate pre-link case creates its chat before device-group tagging, then removes and re-adds
    the actual untagged sibling. Keep both tagged orientations and the untagged fallback. The queue-presence case
    uses one production-read convergence clock across buffering, ordinary send and its later explicit advances
    (mdk#2892). The read-only pre-check a host runs before it takes a KeyPackage
    (`sibling_add_refusal`, `chat_sibling_add_refusal`, 3.5c) names the same refusals, the chat's requirements and the account's leaf limit
    included, and passes the valid Add, writing nothing. A delivered sibling Welcome writes the forensic state row an
    invite Welcome writes, through `device_roster.rs`'s `recorded_roster_device_on`.

  The sibling-Welcome owner also covers 3.5f: a real losing Add holds its Welcome across reopen instead of becoming
  sendable or terminal from a lost event, missing origin evidence and a settling chat hold delivery, terminal origin
  invalidation stays retired after reopen, and legacy development rows with no provable origin are not handed off
  after reopen. Exact delivered carrier outcomes settle even while held. The pure origin-disposition table lives in `src/own_account_devices.rs`; stored bytes and legacy
  compatibility live in `cgka-traits` `message::stored_payload_codec_tests`.
  The engine cases also pin the carried list's exact row/carrier and Ready/Held/Withdrawn visibility across
  reconstruction. App effects dispatch remains in the app's held-carrier journey.

- **File:** `engine/account_devices/sibling_recovery.rs`
  - **Owns:** Phase 1 sibling device-group healing (`kind 479`, `mdk#5252`): D72 structural preservation on `kind 461` plus `PrivateKeyPackageKind::SiblingRecovery` isolation from `kind 460` at-cap reissuance and retention bounds, `#2672` `sign_group_recovery` usable-copy refusal, `AlreadyConverged` refusal vs same-epoch `Unrecoverable` heal, coordinator eligibility matrix (device group prohibition, `account-devices.v1` non-admin vs admin, removed/absent leaf, `self_removed_sibling_slots`), durable other-account application-message corroboration across encrypted SQLite reopen and fail-closed convergence branch-rewind clearing (ignoring unacknowledged losing-branch `pending_application_events`), durable `StagedSiblingRecoveryWelcome`/`OutboundSiblingRecoveryWelcome` coordinator restart before and after confirm for inline and `ExternalReference` modes, PQ `0x8014` advertised sibling recovery, hybrid consent (`Installed` with matching live/stored `GroupJoined.explicitly_confirmed` and idempotent redelivery vs `AwaitingConfirmation` -> `confirm_group_rejoin` / `decline_group_rejoin` / `PreparedRejoin` with persisted grant token and expiry enforcement), pre-fork shared commit preservation (no spurious `OwnCommitIntent` re-issue, owed invite drop, or blob condemnation) alongside taller-fork superseded commit retirement, stale `local_state_token` and mismatched grant/expiry refusals, `Unrecoverable` auto-install, and `SiblingWelcomeV4` external ratchet-tree fetch/join round-trip.

- **File:** `engine/account_devices/ratchet_tree_release.rs`
  - **Owns:** How long the ratchet-tree blob of a same-account Add or a recovery Commit stays available: each delivery's
    own full period from its release, a held one keeping the blob past the first deadline and an encrypted restart, the
    unchanged deadline of a delivery sent again or stored before deliveries had their own, and custody ending with the
    Commit or with the last delivery that could still leave. The same rule for transport Welcomes is in
    `engine/ratchet_tree_reference.rs`.

- **File:** `engine/account_devices/tagged_siblings.rs`
  - **Owns:** No tests. Its fixtures (`tagged_devices`, `tag_devices`, `found_routed_group`,
    `found_group_routed_with`, `handed`, `assert_joins_from`) are how the same-account tests in
    `sibling_welcomes.rs`, `send_intents.rs`, `creation.rs` and `device_tag.rs` add a sibling: tagged devices, a chat
    that names relays, optionally with further leaves of an account, and a join through the sibling Welcome the Add
    owes.

- **File:** `engine/epoch_sealed_transport.rs`
  - **Owns:** Engine behavior under production transport visibility via `support::epoch_sealed_peeler` — the sealing
    model's own semantics, the fork shapes that only appear when post-fork traffic on an unadopted branch is
    unreadable, and `Group::local_copy_welcome_created_at`: the join-time clamp, and the quiet release of a deferred
    row older than this copy's Welcome (retained and released exactly as any other, minus the
    `TransportObjectResourceRefused` announcement) while unopenable traffic from an epoch ahead keeps its deferred
    retry. The predicate's own margin is a `cgka-traits` unit test

- **File:** `engine/audit_log.rs`
  - **Owns:** Append-only forensic audit log wiring — recorder install, JSONL round-trip, and
    the in-flight operation context: later rows do not inherit an ended operation's context.
    `ignored_replays_record_only_their_outcome` owns the inbound row set: a duplicate or own-echo replay writes only
    its `ingest_outcome`, with the delivery's transport context, while a processed message keeps
    `transport_received` → `ingest_entry` → `ingest_outcome` (mdk#3300). The app path's single row per replay is
    marmot-app's `ignored_relay_replays_add_only_their_outcome_row`.
    `an_audit_log_that_is_off_costs_no_storage_calls` owns that data only the log needs is not read while it is off.
    Default construction with successful wrong-recipient ingest belongs in `engine/ingest.rs`

`record_write_atomicity/application_receive_retry.rs` also owns committed stored-message audit evidence: real
receive-output and second sent-row failures leave no state transition in the actual V5 log, retry/reopen retain
truthful transitions, and a public Welcome-state mutation waits for an external caller's outermost transaction.
Keep the independent SQLCipher row reads and reopens in the file-backed cases.

```sh
cargo test -p cgka-engine
cargo test -p cgka-engine --features test-policy-overrides   # suites that install custom policies
```

The default build pins the v1 convergence policy. CI runs the workspace with the `test-features` list in the root
`Justfile` (`wn-cli/test-policy-overrides,cgka-engine/test-policy-overrides,cgka-engine/test-crash-hooks`).

## Benchmarks

`benches/group_lifecycle.rs` (criterion) measures engine CPU + storage cost over in-memory SQLite with a pass-through
peeler. Groups: `retained_anchor_snapshot`, `create_group` (1/8/32 invitees, retention on/off), `join_welcome`,
`join_welcome_large_group`, `send_app_message`, `deferred_outbound_preflight`, `ingest_app_message`,
`rejoin_welcome_with_history`, `canonical_advance_with_history`. Run:

```sh
cargo bench -p cgka-engine --bench group_lifecycle
```

These benches are the measurement rail for engine-lifecycle performance work; extend them when a
change claims a lifecycle speedup.

## Tier 3 — Simulator scenarios + proptest

**Where:** `crates/cgka-conformance-simulator/tests/`. Multi-client convergence under a deterministic in-memory bus.
File map: [`../../cgka-conformance-simulator/tests/AGENTS.md`](../../cgka-conformance-simulator/tests/AGENTS.md).
Core files: `simulator/canonical_scenarios.rs` (scripted + portable scenarios, `ScenarioSpec`, vector fixtures, scheduled
faults), `proptest_invariants.rs` (property tests), `simulator/canonicalization_contract.rs`, `simulator/candidate_state_graph.rs`.

```sh
cargo test -p cgka-conformance-simulator --test <harness> [<module>::]  # the harness/module you changed
just simulator-smoke                                     # PR-lane selection
```

`--features conformance-slow` is the pre-release pass; run it locally only when asked.

## Workspace-wide

For broad storage/engine changes, run CI's workspace lint once (root `AGENTS.md` Verification) and let GitHub CI run
the dependents' tests. Run `cargo test --workspace` locally only when asked.

## When adding a new test

- New `EpochState` transition → unit test in `crates/traits/src/engine_state.rs::tests` first; add an integration test
  only if the engine is involved in the transition.
- New `StaleReason` variant → add a case to `tests/engine/ingest.rs` and a dedicated assertion that the typed variant fires.
  A variant a scenario can only reach under a real transport's epoch sealing belongs in
  `tests/engine/epoch_sealed_transport.rs` instead, because the pass-through `MockPeeler` peels everything.
- New capability requirement type → extend `tests/engine/capabilities.rs` and the simulator capability property so fixed
  examples and generated matrices agree.
- New MIP-03 rule → add to `tests/engine/mip03_guards.rs`. These tests assert at the engine boundary, not via the harness.
- Multi-client convergence question → harness scenario in
  `crates/cgka-conformance-simulator/tests/simulator/canonical_scenarios.rs`. If it should hold for _any_ sequence of intents,
  encode as a proptest in `proptest_invariants.rs`.
- Cross-implementation or reportable scenario → prefer `ScenarioSpec` / JSON fixtures in
  `crates/cgka-conformance-simulator/vectors/`, and use `cgka-conformance-simulator-report` for generated report
  artifacts.

## In-crate unit tests

Engine-behavior assertions need an `Engine<S>` and a storage backend, so they live in `tests/*.rs` using
`storage-sqlite` in-memory mode (encrypted file-backed only when the test needs it). Pure-data logic (state
transitions, diff helpers, policy ordering, codecs, caches) uses in-crate `#[cfg(test)]` modules; `src/` has many, and
`src/openmls_projection/tests/` and `src/message_processor/tests/` hold `--lib` replay and measurement tests.

D100 heartbeat timing, current incarnation, unknown legacy time, immutable carrier generations and restart are owned
by SQLite's `cross::sibling_welcome_resends` tests. App orchestration's real heartbeat/lost-Welcome owner proves
unchanged private stock and chat epoch, retained bytes and actual target join. Generic tag/source-epoch and native
admission owners remain independent of repair; D90 source-proof/alias/recovery-only tests retire with that machinery.

`account_devices/device_tag.rs::device_group_proposal_profile_read_failure_keeps_native_receive_retryable`
owns rollback on a real proposal-admission profile read failure: file-backed SQL trigger, independent group/MLS reads,
wrapper absence and exact retry. Propagate storage errors inside native acceptance; only actual policy
`InvalidTransition` remains the outer terminal rejection path.

`account_devices/sibling_welcomes.rs::sibling_welcome_expiry_is_terminal_before_timing_and_highwater_retire` owns
terminal expiry before metadata retirement, exact late-outcome handling and clock-rollback re-registration rejection.
The existing participation owner also proves rearm audit events follow outer commit/savepoint rollback discipline.

History and backup label interoperability stays in the source-local crypto tests. Open and seal through raw HPKE
with literal encoded label/context bytes in both directions; an oracle built from the production label or context
helper cannot detect a consistently wrong encoding. Preserve the fixed derivation and device-tag vectors.
