# AGENTS.md - crates/marmot-session

Agent map for the account-device runtime and session crate. Overview and test coverage: [`README.md`](README.md). Test
placement: [`tests/AGENTS.md`](tests/AGENTS.md).

## Scope

Owns the account-device layer between `marmot-app` and the engine. `AccountDeviceRuntime` coordinates one session with a
pluggable `TransportAdapter`: transport account activation, transport routing policy, KeyPackage publication, durable
maintenance, and publish confirmation/rollback. `AccountDeviceSession` wires `Engine<SqliteAccountStorage>` into an
app-facing session lifecycle (`SessionConfig`, `SessionEffects` / `PublishWork`).

It must not own MLS internals, transport event parsing, SQLCipher key derivation, account homes or signing-key storage
(those are `marmot-account`'s), UI projection, notifications, real relay auth, or transport-specific relay discovery.

## Layout

`src/lib.rs` is a thin facade: crate docs, `mod` declarations, and `pub use` re-exports. Every public item has a
`marmot_session::Item` path. Source is split into focused modules:

- `session.rs` — `SessionConfig`, `AccountDeviceSession`, `SessionEffects` / `PublishWork`, `SessionError`, and the
  engine items the session's API exposes, re-exported under their engine names. The module is private, and the root
  re-exports `AccountDeviceSession` and `IngestEffects` only under `test-support`.
- `error.rs` — `AccountError` and the `AccountResult` alias.
  `AccountError::as_engine_error` finds the engine error whether the runtime met it directly or through the session;
  ask it instead of matching `Engine(..)` or `Session(..)`.
- `key_package.rs` — `KeyPackagePublisher` trait, `KeyPackagePublication`, and `NoopKeyPackagePublisher`.
- `routing.rs` — `TransportRoutingPolicy` trait, `TransportRoutingError`, and `StaticTransportRouting`.
- `recovery_key.rs` — `seal_to_recovery_key` without a session (mdk#2628 4.4b): the engine's sealing under the
  engine's own stateless crypto provider, for a backup written off the account worker.
- `runtime.rs` — `AccountDeviceRuntime` struct, constructors, local group wipe (`forget_group_local`,
  `forget_group_chain_local`), shared runtime constants, public effect/status aggregates (`AccountDeviceEffects`,
  `AccountIngestEffects`, `PublishFailure`, `PendingResolution`, `OversizedEvent`, `PendingCommit`, `UndeliveredCommit`),
  and module wiring for the private `src/runtime/` submodules:
  - `runtime/frozen_fanout.rs` — frozen `OutboundFanout` staging, publication, echo/read-back confirmation, unsent
    pending-commit abandonment, MLS settlement, secondary relay retry scheduling, and pending/undelivered commit
    status (`pending_commit`, `undelivered_commit*`, `outbound_fanout_retry_delay_ms`).
    Frozen `OutboundFanout` retries keep below-quorum and unconfirmed (`FanoutMlsState::Pending(_)`)
    `RetryableUnavailable` targets on prompt `5s` retries (never expiring `Pending` commits), while already-confirmed
    commits and accepted application messages use bounded exponential backoff (`5s -> 10s -> 20s -> ... -> 1h`) for
    `RetryableUnavailable` secondary catch-up targets, (`30s -> 60s -> ... -> 1h`) for `PossiblyExposed`, and a 24h
    secondary catch-up retention TTL measured from first acceptance (`OutboundFanout::abandon_secondary_targets`).
    Below quorum the `PossiblyExposed` backoff counts unanswered sends in a row (mdk#4837). Do not make a send due
    because the account's relay connection came back: a relay could then link an anonymous send to the account.
    Opening the account's client and a host connectivity signal still do; a relay causes neither by dropping it.
    A message that gives way (push-token gossip, `OutboundFanout::gives_way`) goes out after its group's other
    retained events, is no barrier for them or for queued sends, and ends its relay wait for a waiting send at any
    quorum.
  - `runtime/legacy_fanout.rs` — legacy `DurableTransportFanout` publication, Welcome publish task types
    (`PreparedWelcomePublishTask`, `CompletedWelcomePublishTask`), and pre-`#2255` evolution retry helpers
    (`legacy_evolution_fanout`, `prepare_legacy_publish`, `finish_prepared_legacy_publish`,
    `retry_confirmed_transport_fanouts`, `mark_transport_fanout_evolution_confirmed`). Kept intact while Welcome
    delivery and the C ABI still depend on `DurableTransportFanout`.
  - `runtime/key_package_lifecycle.rs` — KeyPackage catch-up planning (`KeyPackageCatchUpPlan`), preparation,
    publication, generator upgrades, rotation, retry, expiry sweeps, and slot withdrawal.
  - `runtime/maintenance_runner.rs` — maintenance pass orchestration (`run_due_maintenance_holding`), `MaintenanceTiming`,
    `MaintenanceActivity`, obligation scheduling, quiet/jitter windows, own-leaf rotation reconciliation, and
    supersession recovery.
  - `runtime/group_mutations.rs` — group creation, host sends, invite size probing, prepared-commit handoff/rollback
    (`PreparedSessionCommit`, `PreparedSessionSend`), convergence advancement, delivery ingest, and session effect
    queue publication.
  - `runtime/query_state.rs` — session-forwarded read-only state queries, crypto/history/recovery helpers, hydration
    and rejoin forwards, transport activation, and the lent ratchet-tree custody view.
  - `runtime/tests.rs` — unit tests for `AccountDeviceRuntime` (includes `runtime/query_work_tests.rs`).
  - `runtime/fanout_tails.rs` — detached background completion for quorum-met `OutboundFanout` secondary relays.
    With `set_detached_outbound_fanout_tails(true)`, `drive_outbound_fanout` moves still-in-flight secondary relay
    futures into a `PreparedOutboundFanoutTail` once quorum is met and MLS is no longer `Pending`, reserving their
    target indices in memory while durable SQLite status stays `Attempting`. Foreground retries and retry delays skip
    reserved indices so no concurrent retry races an in-flight send; `finish_outbound_fanout_tail` reconciles late
    receipts without counting a new attempt, applies the 24h secondary retention TTL if expired, and retires settled
    fanouts, while `abandon_outbound_fanout_tail` (or process restart) drops only the reservation so durable
    `Attempting` targets retry with exposure preserved (`formal/liveness/OutboundFanout.tla`).
  - `runtime/slot_announcement.rs` — the slot-announcement gate (mdk#2628 3.4): while the host names a device group,
    no KeyPackage reaches this device's slot until this device's own roster entry there names it. Maintenance
    announces first.
  - `runtime/own_slot.rs` — the own-slot check's runtime half (mdk#2628 3.4): the host hands over publications in this
    device's slot that it did not make. `slot_publication_superseded` is the one test of whether a publication of this
    device's own still stands there; every step that stages, publishes, resends or republishes asks it. One dated past
    the skew window is deleted by id (D63) and never outranked, so it never holds back a refresh. A relay the host read
    as serving nothing in the slot, though it accepted the current publication, gets a new KeyPackage
    (`refill_emptied_slot`) once that publication is a day old, so one that keeps nothing costs one a day.
  - `runtime/device_roster.rs` — this device's reads and writes of its device group's roster: its slot, the merged
    roster, the gate its roster commits wait behind (`device_group_takes_commit`: not stable, held, quarantined,
    settling, or a change of this device's still queued, unconfirmed or owed a re-issue that maintenance has not yet
    re-derived; public, so the host judges a lost rename, and answers a backup change, only once its commits there have
    an outcome), and the sends. The runtime's roster-writing steps use these rather than
    their own copies. Device entries have one write path (`edit_device_roster_entry`, mdk#2628 3.4, 3.6): one
    `SetDevice` commit replacing one device entry with an edit applied to the roster as read now, sent as
    `SendIntent::ReplaceDeviceEntry` naming the entry it read. Label/settings changes must supply a present fresh
    rename id (D86); other edits must preserve it. Validate before staging, and never generate an id behind a caller's
    write-ahead journal. The engine stages it only while the slot still holds
    that entry, so an entry is never replaced from a stale read (`DeviceEntryChanged` maps to `Busy`). Announcements,
    the tag signature key and the host's device edits all go through it; don't add another general device-entry commit.
    The sole D102 exception is the completed move's explicit old-group `MarkDeviceGroupMoved`, an own complete-entry
    CAS changing only status, preserving label/settings/rename id and the original group's tag; it is not a generic
    entry writer. `set_device_tag_key_in_group_holding` still uses the existing entry-edit path for the destination's
    first own key Commit and never changes the globally named group. Only the outer App pairing drive authorizes the
    session's present-proof Made transaction, not generic sync/projection/recovery callbacks. Each
    announcement also writes the host's `DeviceSelfReport` (this device's client and platform) and this device's
    history key (4.1) into its own entry; the tag-key commit carries the history key too. Only this device's own
    entry ever gets its history key. The account entry (backup writer and recovery key, 4.4a) has one write path
    too, `edit_roster_account_entry`, sent as `SendIntent::ReplaceAccountEntry` naming the entry it read
    (`AccountEntryChanged` and `AccountEntryUnsettled` map to `Busy`).
    `send_device_roster_update` carries rejected-slot operations only.
  - `runtime/device_tag_key.rs` — this device's tag signature key (mdk#2628 3.1d): the host names the device group to
    tag from (`set_device_tag_group`). The Add that linked this device set its MLS signature key in its entry
    (marmot#521). Maintenance, and the host before each KeyPackage publication (`set_device_tag_key_holding`), make
    this device's first commit there while `made_device_links` does not list its slot: through
    `edit_device_roster_entry` like the announcement, writing its history key, or a self-update when the entry needs
    no change. It never writes a key: no Commit changes one ("Key binding"), so an entry with no key or another key
    leaves this device untagged (`entry_key_not_own`). No KeyPackage is staged, announced or
    published while that commit is due, and a staged one that no longer advertises what this device would build is
    replaced. The engine tags only from the entry at this device's slot. A refresh held back this way
    counts toward `key_package_refresh_overdue` like one held back by its announcement.
  - `runtime/account_devices_activation.rs` — automatic account-devices activation (marmot#528), on only while the
    host turns it on (`set_account_devices_auto_activation`; `marmot-app` follows device groups). The component
    recheck reads each live group's eligibility from the engine (`account_devices_activation_refusal`: `None` means
    this account is an active admin and the group can take it); that read does not see a removed, disbanded or
    unrecoverable copy, so the step drops those first. An eligible group that can take a commit from this device now
    (`device_group_takes_commit`, so never while its own activation is pending) gets an in-memory wall-clock due time
    up to `MaintenanceTiming::account_devices_activation_delay_max` away, reported by `maintenance_due` (a held
    group's at its hold's end, a departing group's only after the departure). A group with a due time is read every
    pass and loses it once refused. The pass's last step sends one due activation per pass as an automatic
    `SendIntent::EnableAccountDevices` behind the same gate and no pending departure. A sent, failed, given-up or lost
    activation keeps no due time, so the group draws a new delay when a recheck finds it eligible and free again; a
    restart draws one too.
  - `runtime/reinit_auto_upgrade.rs` — automatic `ReInit` ciphersuite upgrade (mdk#3976, marmot#546), on only for
    the tiers the host turns on (`set_reinit_auto_upgrade_tiers`: chats of one or two accounts, i.e. notes to self and
    1:1 DMs; multi-member groups). The target is the strongest configured suite the group may upgrade to, so the
    default `[0x0001]` upgrades nothing. The device group (roster `0x800e` required) is never scheduled, whatever the
    tiers, and the engine refuses its `ReInit` too. A note to self on one device has no other leaf to offer, so it
    goes straight to the Commit countdown. Unlike account-devices activation, the countdown is durable: it lives in
    `GroupMaintenanceState::reinit_auto_upgrade`, written before the `kind 462` goes out, and survives restart.
    The pure `next_reinit_auto_upgrade` owns the state machine: request offers a random delay after every leaf
    advertises the target, commit a new delay after every other leaf holds an offer, and restart or cancel when
    either changes. Each send reads readiness again. A Commit its publish rolls back leaves no staged request, so the
    send reads the group again and it keeps a countdown; a group its caller holds is due when that hold ends.
    A due Commit first measures its Phase 2 (`measure_reinit_phase2_before_commit`, a dry run on an in-memory
    copy) and holds, recording `ReInitAutoUpgrade::undeliverable` and retrying a new delay later, unless the Welcome
    Phase 2 would send fits every member's relays' known limits. It chooses as the unified Policy A coordinator
    (`runtime/ratchet_tree_delivery.rs`) does: by reference when every offer takes `0xF2E1`, the injected
    `RatchetTreeBlobUploader` has a deployment endpoint (`has_deployment_ratchet_tree_upload_endpoints`), and the
    inline Welcome passes 64 KiB (`ratchet_tree_inline_threshold_bytes`) or a relay's limit; inline otherwise.
    The by-reference Welcome is measured with the largest reference Phase 2 can attach (mdk#4199).
    `reinit_upgrade_target` is the same target rule for the app's capability gate. Members answer a `kind 462` from
    `note_reinit_events` (in memory: a lost answer is asked again). Phase 2 is ungated: the primary creator of any
    settled `ReInit` completes it from the engine tombstone (`reinit_phase2_owed_group_ids`) directly in session
    maintenance via `complete_reinit_phase2`, which uploads to predecessor then deployment Blossom endpoints when
    Policy A selects external delivery and falls back to inline on upload failure only when every eligible inbox relay
    explicitly advertises room. A failure leaves the Phase 2 owed for the next pass.
  - `runtime/ratchet_tree_delivery.rs` — single unified Policy A (64 KiB) Welcome tree-delivery coordinator across all
    five Welcome producers (founding create, direct/invite-plan invites, engine-drained queued `Invite` and
    `AddOwnAccountDevices`, `ReInit` Phase 2, and direct `AddOwnAccountDevices`), using an optional
    `Arc<dyn RatchetTreeBlobUploader>` injected by the host. Drained queued uploads track bounded exponential backoff
    (`queued_ratchet_tree_upload_retry_delay_ms`) and retire with `ratchet_tree_blob_upload_failed` after 5 consecutive
    failures when no relay explicitly admits inline fallback.
  - `runtime/removed_slot_expiry.rs` — maintenance drops `removed` slot records 30 days after their `rejected_at`, by
    this device's clock (device-roster-v1.md), in one roster update after the KeyPackage steps. `not_me` records stay.
  - `runtime/sibling_recovery.rs` — trusted device-group sibling chat healing (`kind 479`, `mdk#5252`): runtime
    forwards to the engine's probe/grant/welcome methods, Policy A Blossom ratchet-tree upload for coordinator
    `RecoverMembers` commits, retirement of expired stored sibling-recovery offers, and `#2672` deferral while the
    `Unrecoverable` device-group fast-path runs first.
  - `runtime/sign_in_rejection.rs` — the host's rejected sign-ins (mdk#2628 3.2) as `not_me` rejected slots, in one
    roster update behind the same gate (`reject_device_slots`), which refuses a `removed` record. The lone `removed`
    record a deciding device makes after a failed link's undo (mdk#2761) goes only through `record_removed_slot`, as
    `SendIntent::RecordRemovedSlot`, which the engine never queues or re-issues. A slot the merged roster already
    holds, as a device or a rejected slot, is left out: a rejection never replaces an entry.
  - `runtime/welcome_audit.rs` — the sender's v5 Welcome rows for every retained Nostr Welcome, each built from the
    Welcome's stored row (`Engine::outbound_welcome_audit_facts`), never from a caller's context. `welcome_prepared`
    and `welcome_event_size` use the still-unsealed local row for a deferred commit, or the sealed row otherwise.
    `note_retained_welcomes` starts the watch after binding. A size refusal records `welcome_withdrawn` only for rows
    its rollback moved from `Sent` to `Failed`, with each Welcome's verdict, and stops their watches. The watcher
    records the same event when a Welcome it already watches settles undelivered. One started/finished pair per relay
    pass. Start a pass (`V5WelcomePass::start`) only where the transport is called, after the last hold check, so a
    stopped attempt records nothing. Every row of a Welcome carries `welcome_audit_operation_id`.
  - `runtime/welcome_pow.rs` — NIP-13 proof-of-work difficulty pre-check (`target_welcome_pow_difficulty`, bounded by
    `MAX_WELCOME_POW_DIFFICULTY = 22`) and reactive retry on `pow:` relay refusals (`publish_welcome_with_pow_retry`,
    re-wrapping persisted kind-13 seals via `InboxSealer::rewrap_welcome_with_pow` without re-invoking the account
    signer, persisting the highest mined wrap onto `DurableTransportFanout::pow_message`, and feeding actual mined
    outer event ids back to v5 Welcome audit).
  - `runtime/welcome_relays.rs` — a Welcome pass's per-relay requests, the result they join into, and the
    remaining pass of the relays still answering when the pass was done (see `runtime/welcome_delivery.rs`).
  - `runtime/welcome_delivery.rs` — outbound Welcome delivery (mdk#2628 3.5a). The engine's Welcome row is the
    obligation, and every publish reads it first (`welcome_hold`): a withdrawn Welcome never goes out again, a staged
    one waits for its commit, and no Welcome goes out from its `deliver_until` on, by this runtime's wall clock: a
    device link's (mdk#2628 D40), or an invite's or founding create's, the engine's window from its staging
    (mdk#3589). A Welcome past its deadline is not owed: the startup pass, `outstanding_welcome_deliveries` and the
    pending list (`welcome_delivery_index`) leave it out. A batch checks that deadline again before it starts each relay attempt, so a
    detached wave prepared earlier does not send it late. The attempt that meets a Welcome's policy marks it delivered
    (`settle_met_welcome`, from `finish_prepared_legacy_publish`, maintenance's retry, or the preparation that finds it
    already met) before its v5 finished row; never mark it elsewhere. An expired Welcome is never sent again, but it may
    still close as delivered: a detached pass started before the deadline may be acknowledged, and a saved relay acceptance that
    meets its policy is marked (`expired_welcome_may_still_close`, `welcome_still_owes_met_policy`). Only once neither
    can does the watcher mark it expired (`expire_welcome`, `Engine::expire_sent_welcome`) and maintenance drop its
    retry record. The mark is durable and written first; the delivery notice, the `welcome_withdrawn` (`expired`) row
    and the mark's recorded flag follow, so each expiry is recorded once whether the deadline passed while running or
    while stopped: the startup pass itself marks and records every Welcome past its deadline and every mark a stop left
    unrecorded, leaving to maintenance only what it cannot do now (the search for unrecorded marks reads only rows
    with no OpenMLS message, skips and logs a group it cannot read, and reads that group again on each pass until it
    reads; it never stops a pass) (a stop between the row and the flag records the row
    again, same operation id). `redeliver_welcome` marks one it finds past its deadline the same way; any other pass
    that finds the deadline passed refuses by clock and leaves the mark to the next maintenance pass. Marked, it is never published again
    at any clock, `redeliver_welcome` publishes nothing for it, and a late acknowledgement cannot mark it delivered;
    the watcher never marks while a detached wave holds it, and withdrawing a Welcome past its deadline marks it
    expired only when no detached wave holds it and no saved acceptance or unreadable retry record may still deliver it. An attempt that ends past the deadline reports no `WelcomeDeliveryFailure`. The runtime watches the Welcomes it stages, and those the startup pass (or else the first
    maintenance pass) finds staged or owed; a group skipped because it was not live is read again on each pass until it
    is. A Welcome stays watched until its row is settled. Maintenance publishes each watched Welcome that is owed and
    that no attempt record (stored fanout or detached wave) holds, so one whose fanout expired goes out again on the
    next pass, as the startup pass would send it. The startup pass keeps each relay's backoff: it asks again only a
    relay never asked or one whose backoff has passed; only `redeliver_welcome` skips it. One whose publish found no route waits for its recipient's paced
    retry (`runtime/welcome_routes.rs`).
    Whichever attempt meets a Welcome's acknowledgement policy marks it delivered, maintenance's retry of its stored
    fanout included. A host that names Welcomes by id (the app's invite drive) publishes them through
    `deliver_owed_welcomes_with_audit_context`, which sends only those the engine says are owed now.
    With `set_detached_welcome_waves` on (the app's account worker, mdk#3466), every Welcome wave with a relay
    attempt to make is prepared and reserved on the runtime, and left for the host to run beside it
    (`take_prepared_welcome_tasks`): a founding create's, a host's owed Welcomes, the confirming pass's released
    ones, maintenance's retry of stored Welcome fanouts (`retry_confirmed_transport_fanouts`), maintenance's watched
    release and the startup retry. Unmet Welcome retry records keep `bounded_until` aligned to `deliver_until` (and
    legacy 24h rows are extended rather than deleted) so `attempt_count` and hourly exponential backoff do not reset
    daily; once a Welcome meets `required_acks`, `bounded_until` clamps to 24h for secondary inbox catch-up. The task holds the adapter, clock and prepared
    attempts, plus the session-owned Welcome holds and native-selection gate. Each queued adapter start waits for native
    selection to finish and checks its current hold; already-started I/O continues. The host finishes it in input
    order (`finish_welcome_publish_task`), after dropping the
    results of a group it no longer shows (`CompletedWelcomePublishTask::drop_gone_groups`), or abandons it
    (`abandon_welcome_publish_task`), which releases only the reservation. A pass with more inbox relays than its
    goal asks each relay with its own request (`runtime/welcome_relays.rs`), since the transport may answer one
    request at its goal and drop the other relays' answers. The pass is done once its answers meet its goal or every
    relay answered; a detached wave returns then, and the relays still answering go on as a task of their own
    (`CompletedWelcomePublishTask::take_remaining`), which takes their reservations. Its finish records their answers
    on the Welcome's fanout without counting another attempt (it counts and dates one only if the first pass's record
    was never saved), under its own started/finished pair. Left untaken, cancelled or abandoned, it records nothing
    (its pass has a started row and no finished row) and those relays are retried after their backoff, as before. Prepare has already stored each
    Welcome's exact signed bytes and endpoint snapshot as a transport fanout, with no relay attempt on any endpoint,
    and the Welcome stays owed, so the next maintenance pass retries that fanout. Every other publish path treats a reserved id as held by its wave. A pending
    create's first Welcome and `redeliver_welcome` still publish inline; a redelivery of a Welcome a wave holds
    publishes nothing and records no failure, since that Welcome is in flight.
    A confirmed recovery Welcome also waits while its native origin is `ConvergenceDeferred`: keep its exact bytes,
    watch and retry fanout, including across reopen and missed events. Only terminal origin loss retires that debt;
    native re-adoption can make it owed again under its original deadline. `tests/session/runtime/hydrated_welcome.rs` owns
    encrypted recovery continuation, unrelated-group cancellation, parked retry retention and terminal pruning.
  - `runtime/welcome_outcomes.rs` — the sender's view of each outbound Welcome's delivery (mdk#1706). Never store a
    Welcome's state: `welcome_delivery_outcomes` derives it on every read from the engine's stored row
    (`stored_outbound_welcome_status`, which needs no live group). The ledger, `cgka_welcome_delivery_ledger`, keeps only
    what nothing else holds: the Welcome's invite (group, recipient, origin commit) and its attempt counts, which
    outlive the 24-hour retry record. A relay pass writes its counts in the same transaction as the retry record, in
    `put_pass_fanout`, the one place every pass saves it; a route failure, which saves no retry record, writes them
    alone. A record is made only when this runtime stages or creates an invite's Welcomes (`watch_welcomes`), all of
    an invite's in one transaction; every other step only updates an existing record, so a Welcome from before the
    upgrade never gets one, is never listed, and is delivered as before. There is no reconcile, recovery or adoption
    pass. The newest invite per group and recipient is the one first recorded last, chosen before retention
    (`INVITE_DELIVERY_RETENTION_SECS`). Each seam that changes
    a Welcome's delivery queues its `(group, recipient)` for `take_welcome_delivery_changes`, so the app re-reads only
    those answers after a turn; an unqueued change only delays the host's notice.
  - `runtime/welcome_routes.rs` — Welcomes whose recipient has no inbox route (mdk#2261). A publish that finds none
    stores no retry record, so the runtime paces the recipient in memory (10 minutes, doubling, at most 6 hours) and
    maintenance leaves its owed Welcomes alone until then; explicit publishes are not held, and each retry asks the
    routing policy again. A held pass writes nothing, the Welcome's delivery record included, so that record counts
    one route failure per paced attempt. The policy's `MissingInboxRouteCause` maps to the v5 `welcome_publish_not_started` reason
    (`no_eligible_route` for an empty or unusable list, `route_resolution_failed` for none known or after a failed
    lookup); add no reason for it. Route discovery stays with the host: each paced attempt that finds no route owes it
    one lookup of the recipient, which `plan_welcome_route_lookups` starts only while an owed Welcome is addressed to
    them and stops once none is. The host reports each outcome (`finish_welcome_route_lookup`): a route releases the
    retry so the next pass sends it; otherwise the pacing stays, the outcome is kept with it, and each route-less owed
    Welcome's record shows it at once (`InboxLookupFailed` after a failed lookup, else `NoInboxRelays`), with no
    attempt counted.
  - `runtime/private_key_packages.rs` — issue, list, mark and discard private KeyPackages (mdk#2628 3.4b), and join a
    chat from a sibling Welcome the app admitted (3.5b); like a confirmed rejoin, that join's events wait for the
    caller's drain. It also lists the sibling Welcomes this device owes and records a carrier's outcome on one
    (3.5b-2), for the app's 461 sender. A live retry keeps its carrier association even when the app reports an
    ambiguous send failure (3.5f); already-handed-off fanout finishes under the ordinary transport contract.
    Carried-row settlement is separate from Ready-filtered new-send eligibility, so exact carrier outcomes settle
    even while the originating chat is unhydrated, deferred, or settling.
    Delivered-Welcome repair reserves the actual generated carrier timestamp/id and attaches its engine association
    through the named storage cross transaction on this session's own connection, never under the app cache's SQL
    lock. A failed reservation or readiness callback commits neither owner. Already accepted, unprojected fanouts
    and outstanding targets keep their association; new repair cannot bypass them. First accepted publication is
    durably observed with its fanout before projection; an old accepted row with unknown timing stays unknown.
    The request and hand-off checks read device tags through `member_device_tag_claim_at`.
- `time.rs` — injectable wall clock, monotonic clock, and entropy. Re-exports `SystemMonotonicClock` from the
  engine and `SystemWallClock` and `OsEntropy` from `cgka_traits`. Persist wall-clock values and long-lived sampled
  jitter; short in-process decorrelation delays that safely resample on restart (such as 5–25 s post-Welcome
  KeyPackage replacement and 5–60 s `ReInit` offer response jitter) stay in memory, and monotonic time is used only
  for in-process windows and timeouts.

Tests: `tests/session/runtime.rs` plus `tests/session/runtime/` (frozen fanout, KeyPackage generator upgrade, component migration,
multi-device Welcome delivery, Welcome withdrawal, staged and owed Welcome delivery), and the session's
`tests/session/session_lifecycle.rs` and `tests/session/nostr_stack.rs` (including `tests/session/nostr_stack/chaos.rs`).

## Rules

### Session

- Keep SQLCipher keys app-provided. Do not add key derivation or recovery here.
- Keep transport-specific code out. Inject a `TransportPeeler` and an `InboxSealer`; Nostr crates are dev-dependencies
  only. The session seals a commit's Welcomes and binds them with its first fanout. Preparing an invite or a recovery
  Add exposes the sealed bytes to the caller without replacing the unsealed rows before that write. A size refusal
  binds rejected invite Welcomes for the audit before retiring them without publication. If a call drops before
  handing off its prepared commit or writing the fanout, maintenance attempts the rollback and retries a failure.
  The session unseals inbox deliveries the engine stops at `InboxSealed` (mdk#3498); an unsealed external-tree
  Welcome (`PeeledContent::Welcome { ratchet_tree_reference: Some(_), .. }`) is handed back on
  `IngestEffects::deferred_ratchet_tree_welcome` with `left_object_unpersisted: true` before any KeyPackage
  consumption or network fetch, so the app can run non-consuming `inspect_*_welcome_for_ratchet_tree_fetch`
  checks and finish through `*_with_ratchet_tree` or `settle_rejected_*` after bounded Blossom retrieval. A founding Welcome that fails
  to seal stays out of `PublishWork::FoundingGroupCreated` without failing the create. Maintenance drives already
  sealed Welcomes before asking the signer for the ones still owed.
- Surface engine effects as app events plus publishable transport work.
- Own detached Welcome admission in the session. Every native-selection entry point, including roster sends and
  direct session calls, excludes queued adapter starts until its Welcome holds are refreshed.
- `open` validates profile and convergence policy before opening storage or hydrating; keep new open-time checks
  ahead of any durable mutation.
- `SessionConfig::with_storage` runs the session on a host-opened connection so the host can close it at a known
  instant (mdk#2323). `open` must not open a second connection in that case.
- Keep storage-only legacy-format promotion explicit and host-scheduled after readiness; do not add it to the
  session-open critical path or widen the generic engine storage API for it.
- Every `SessionError` is an engine error. A storage failure the session meets itself converts to
  `EngineError::Storage`, so hosts classify it as they do the engine's own (mdk#2602). Callers ask
  `SessionError::as_engine_error`, not the variant.
- Keep account records (KeyPackage lifecycle, group maintenance, obligations, group evolutions, durable transport
  fanouts, periodic policy) on the session's own storage handle, not behind engine forwards. A group-scoped one calls
  `Engine::check_group_live` before touching storage, so a quarantined group still fails with `UnknownGroup` and an
  unhydrated one with `GroupNotHydrated` (mdk#2602, rule 4). Writes that must commit with OpenMLS state (KeyPackage
  staging and promotion) stay engine transactions.
- Keep one audit recorder per account-device: `open` wraps the configured recorder in a `SharedRecorder`, builds the
  engine with a clone, and writes the open-time `recorder_health` row through it. Do not add audit pass-through
  methods; the runtime and the host record, rotate and finish through their own clones (mdk#2602, rule 5).
- Re-export, under its engine name, each engine item a host names alongside the session: the configuration and signer
  types, the group-authority types, the KeyPackage metadata and inventory helpers, and the application message size
  model. Hosts name these through this crate, never `cgka_engine` (mdk#2602).
- Prefer behavior tests over internal state assertions.

### Runtime

- Keep the crate transport-generic. Nostr-specific publication belongs behind an injected boundary or in a
  transport-specific crate.
- Treat `StaticTransportRouting` as a test/simple harness implementation. A production Nostr routing policy should
  derive account inbox routes, KeyPackage publication routes, and group routes from Nostr/account state and the
  `marmot.transport.nostr.routing.v1` app component.
- Treat `KeyPackagePublisher` as provisional. The likely production direction is to move KeyPackage publication into the
  transport adapter family rather than keeping it as a separate app-core-owned publisher.
- Keep `AccountDeviceSession` as the owner of engine state.
- Keep the session private (mdk#2602). The root re-exports `AccountDeviceSession`, and any session type that only the
  session's own API hands out, only under `test-support`; a session type the runtime's public API, the facade or
  `marmot-app`'s production build names stays public. A session method the normal build never calls is deleted, unless
  tests call it through the re-export: then gate it, and any import only it uses, with
  `#[cfg(any(test, feature = "test-support"))]` (or `#[cfg(feature = "test-support")]` when no unit test calls it).
- Keep `AccountDeviceRuntime` the only production way to the session (mdk#2602). Hosts open it with
  `AccountDeviceRuntime::open`, which opens the session before it builds the host's transport. A session method a host
  needs becomes a runtime forward with the session's exact signature: same return type, error type and generics.
  Engine calls that belong together, and that both layers would only pass on, do not get a forward each: the engine
  puts them on one borrowed view, and the session and the runtime each lend it with one method, as
  `ratchet_tree_custody()` does. Leave a call out of the view if a layer adds something to it.
  Code a host hands the session to gets `group_authority_view()`, not the session. `session()`, `session_mut()` and
  `new` exist only under the `test-support` feature, which this crate's tests and `marmot-app` enable as a
  dev-dependency; never enable it in a normal dependency.
- Confirm pending work only after the adapter reports enough acknowledgements. A pending commit's relay also
  acknowledges it by serving its exact event: the account's own subscription receiving that event from a target
  (`acknowledge_own_echo`, mdk#2332) ends the target `Accepted` from any status, and so does a read-back: from
  `PENDING_COMMIT_READ_BACK_AFTER_MS` after the commit's first send attempt, each due retry of a target that may hold
  it reads the event back first (`read_back_pending_commit`). Only the exact frozen event from a target counts. Any
  other read answer changes no status, bit or schedule; the target is resent to as before. Nothing rolls back for want
  of an echo, or because a read found nothing. A confirmed commit's owed relays, and every other fanout, are never read.
- Give up a pending commit that no relay may hold (mdk#2332). From `PENDING_COMMIT_READ_BACK_AFTER_MS` after its first
  send attempt, a pending group commit that no target accepted and none may hold (`OutboundFanout::possible_exposure`,
  which reads a row stored before the exposure bit by its stored status), with some targets still outstanding, rolls
  back once the device shows it is online: a target refused it definitively in an attempt started since then, or a
  target answered a read of it (`abandon_unsent_pending_commit`, at most once per
  `PENDING_COMMIT_REACHABILITY_READ_INTERVAL_MS`, stored as `reachability_read_at_ms`). The outstanding targets end
  `Abandoned` and a queued intent is retired as `not_delivered` (`publish_not_delivered`); a drained commit's fanout
  names its queued intent from staging on (`set_queued_intent`), so that holds after a restart. A read only tells an online
  device; the exposure record alone decides, and `validate_successor_of` and the engine both refuse an abandonment of a
  fanout a relay may hold (mdk#1577). A read that returns the event confirms. Offline, nothing changes — except for an
  unexposed (`accepted_targets == 0 && !possible_exposure`) sibling-recovery Commit whose `Lifetime.not_after` has
  passed (`marmot#574`), which rolls back immediately (condemning any uploaded external ratchet-tree blob) even offline
  or before the read-back bound.
- Audit each of these pending-commit changes once, as a v5 `pending_commit_changed` row (mdk#3460): `stuck` at a
  commit's first read-back, kept on the stored fanout (`record_stuck`) before the read is sent; `read_back_confirmed` or
  `echo_confirmed` where `resolve_outbound_fanout_mls` confirms a commit with no relay's `OK` among its stored
  acknowledgements (`confirmed_without_ok`), whichever process stored them; `given_up` after
  `abandon_unsent_pending_commit` rolls one back. Rows name the commit by message id only.
- Pass `RollbackPass::Staging` only from the drive inside the call that staged the commit
  (`publish_one_with_post_confirmation_welcomes`), and `RollbackPass::Later` from every resume (mdk#2332). A rollback
  on a later pass of a host's change is recorded as not delivered, because its caller already returned. Host group
  changes come in through `send_host_change_with_audit_context` and
  `confirm_host_change_without_publish_with_audit_context`, and staging stores the change's kind on the fanout
  (`set_host_change`) before the first send; every other send is automatic and is never recorded. Records are read
  and acknowledged through `group_changes_not_delivered` and `acknowledge_change_not_delivered`.
- Read a pending commit's state from its fanout alone (`AccountDeviceRuntime::pending_commit`, mdk#2332): `Stuck` is
  past `PENDING_COMMIT_READ_BACK_AFTER_MS` from the first attempt, no target accepted and some may hold it, which is
  exactly when `abandon_unsent_pending_commit` never runs; `Sending` is everything else. Keep the read and those
  give-up rules on the same predicates (`first_attempt_at_ms`, `target_may_hold_event`), so a commit the host sees as
  `Stuck` is never rolled back.
- Never let a durable maintenance record depend on an engine event alone. Engine events are in-memory, and this layer
  consumes them *after* awaiting the batch's relay publishes, so the loss window is network-wide. `GroupStateInvalidated`
  retires a `DurableGroupEvolution`, and `run_due_maintenance` re-derives that same retirement from the commit's stored
  disposition (`ConvergenceDeferred`/`EpochInvalidated`) so a lost announcement cannot strand it. Both paths go through
  `mark_evolution_superseded`; keep it the sole writer of `SupersededByConvergence`, and keep the derivation forward-only
  — nothing here un-marks a supersession on re-adoption. A supersession never revives a `Failed` obligation: that phase
  is a terminal verdict (`local_member_removed` is the live one), and re-arming it would send a `SelfUpdate` into a group
  the device has left, once per tick, uncounted by `MaintenanceRunSummary.failures`. `Complete` is deliberately not
  guarded — a withdrawn commit un-completing the obligation it satisfied is the PCS re-arm this layer owes. A pending
  leave or disband is not a terminal verdict: `run_due_maintenance` leaves the group's obligation untouched while
  either is in progress, and `maintenance_due` does not report it, since both can resolve with the device still a
  member.
- The same two reconcilers also hand a withdrawn own commit's intent back to the engine
  (`reissue_superseded_own_commit` on the event path, `reissue_superseded_own_commits_from_state` in
  `run_due_maintenance`) and return the engine's `SupersededIntentReport`s in `AccountDeviceEffects::superseded_intents`.
  Every seam that produces effects must carry them through (`extend`/`absorb`); `marmot-app` turns each report into one
  `MarmotAppEvent::GroupChangeSuperseded`, so a report dropped here is a saved change the user is never told was lost
  (mdk#1734).
- Roll back pending work when publication fails before any external exposure is possible. Once publication intent is
  durable and a relay may have accepted work, retain the journaled state and retry the exact or replaceable publication
  instead.

### Logs

- Do not log account ids, group ids, relay URLs, message ids, pubkeys, payloads, ciphertext, plaintext, or key material.
- Give every event explicit `target` and `method` fields (`docs/marmot-architecture/overview/observability.md`). Each
  target is `marmot_session::<module>`, the module that emits the event: `marmot_session::session` or
  `marmot_session::runtime` today.

## Verification

```sh
cargo test -p marmot-session
```

Device groups need no feature. Policy-test timing overrides must not enter host artifacts.
