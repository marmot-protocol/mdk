//! Inbound ingest and outbound send routing for [`Engine`].
//!
//! Inbound messages are peeled, classified, stored, and either applied or
//! buffered for convergence. Outbound intents are checked against local epoch
//! state and unresolved convergence inputs before any OpenMLS mutation.
//!
//! Classifiable ingest exclusions and local-state blocks return typed ordinary
//! outcomes. `Err` is reserved for storage, peeler, serialization, and
//! OpenMLS failures.

mod application_replay;
#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "tests read stored records directly to assert what the engine persisted"
)]
#[path = "tests/application_replay.rs"]
mod application_replay_tests;
mod ingest;
mod send;
mod store;

/// Closed, aggregate-only explanations for retaining outbound work.
#[derive(Clone, Copy)]
enum OutboundQueueReason {
    ResolvingLocalPublish,
    ConvergencePending,
    ForegroundBudgetExhausted,
    SelfRemoveAutoCommit,
    ReplayRotation,
    EarlierIntentQueued,
    ExplicitQueueRequest,
}

impl OutboundQueueReason {
    fn trace(self) {
        let reason = match self {
            Self::ResolvingLocalPublish => "resolving_local_publish",
            Self::ConvergencePending => "convergence_pending",
            Self::ForegroundBudgetExhausted => "foreground_budget_exhausted",
            Self::SelfRemoveAutoCommit => "self_remove_auto_commit",
            Self::ReplayRotation => "replay_rotation",
            Self::EarlierIntentQueued => "earlier_intent_queued",
            Self::ExplicitQueueRequest => "explicit_queue_request",
        };
        tracing::debug!(
            target: "cgka_engine::message_processor",
            method = "queue_outbound_intent",
            queue_reason = reason,
            "outbound intent durably queued"
        );
    }
}

pub(crate) use ingest::avatar_component_snapshot;
pub(crate) use store::fail_deferred_peel_rows_in_terminal_group;
#[cfg(feature = "test-conformance-snapshot")]
pub(crate) use store::normalized_deferred_peel_lifecycle;
pub(crate) use store::transition_staged_invite_welcomes;
pub(crate) use store::welcome_local_id;

pub(crate) enum SendQueuePolicy {
    AllowQueueing,
    RejectIfUnsettledOrStateChanged {
        expected_epoch: u64,
        expected_confirmation_tag: openmls::messages::ConfirmationTag,
    },
}

enum OutboundAdmission {
    RecordDisband(GroupId),
    RecordAdminLeave(GroupId),
    ExistingLeaveRequest {
        group_id: GroupId,
        request: LeaveRequest,
    },
    ExistingQueuedLeave {
        group_id: GroupId,
        intent_id: MessageId,
    },
    Prepare(SendIntent),
    Retain {
        group_id: GroupId,
        intent: SendIntent,
        reason: OutboundQueueReason,
    },
}

use crate::convergence_input::{ClassifiedConvergenceInput, ConvergenceInputContext};
use crate::engine::{Engine, ScheduledSelfRemoveAutoCommit};
use crate::engine_metrics::DeferredPeelCapacityResource;
use crate::openmls_projection::decode_openmls_wire_projection;
use crate::queued_intent_refusal::QueuedPreparationFailure;
use cgka_traits::engine::{GroupEvent, GroupStateChange, SendIntent, SendResult};
use cgka_traits::engine_state::EpochState;
use cgka_traits::error::{EngineError, PeelerError};
use cgka_traits::ingest::{
    DeferralLineage, InboundResourceLimit, IngestOutcome, InputRejectionCategory, LocalIngestState,
    PeeledMessage,
};
use cgka_traits::message::{
    DeferredMessageMetadata, MessageRecord, MessageState, StoredMessagePayload,
};
use cgka_traits::storage::{
    DeferredPeelGeneration, LeaveBlockReason, LeaveRequest, OpenMlsContentFilter,
    QueuedOutboundIntent, StorageError, StorageProvider,
};
use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

/// Committed terminal cleanup awaiting in-memory reconciliation.
#[must_use = "finish local termination only after its storage transaction commits"]
pub(crate) struct LocalGroupTermination {
    queued: Vec<QueuedOutboundIntent>,
    retired: Vec<DeferredMessageMetadata>,
    voluntary: bool,
    disbanded: bool,
    newly_removed: bool,
}

/// Persist the entire terminal transition inside the caller's transaction.
/// No engine events, caches, or capacity counters change before commit.
pub(crate) fn prepare_local_group_termination<S: StorageProvider>(
    storage: &S,
    mut record: cgka_traits::group::Group,
) -> Result<LocalGroupTermination, EngineError> {
    let voluntary = storage.leave_request(&record.id)?.is_some();
    let newly_removed = !record.removed;
    if record.disbanded.is_none() {
        record.removed = true;
        storage.put_group_keeping_roster(&record)?;
    }
    let group_id = &record.id;
    storage.delete_deferred_peel_generation(group_id)?;
    let queued = storage.list_queued_outbound_intents(group_id)?;
    for intent in &queued {
        storage.delete_queued_outbound_intent(&intent.id)?;
    }
    let retired = fail_deferred_peel_rows_in_terminal_group(storage, group_id)?;
    storage.clear_leave_request(group_id)?;
    Ok(LocalGroupTermination {
        queued,
        retired,
        voluntary,
        disbanded: record.disbanded.is_some(),
        newly_removed,
    })
}

pub(crate) const MAX_CONVERGENCE_REPROCESSING_PASSES: usize = 16;
pub(crate) const SELF_REMOVE_AUTO_COMMIT_JITTER_MIN_MS: u64 = 250;
pub(crate) const SELF_REMOVE_AUTO_COMMIT_JITTER_SPAN_MS: u64 = 1_750;

// Retained commits supply fork context even when their state cannot gate sends.
const GATE_CLASSIFIER_STATES: [MessageState; 5] = [
    MessageState::Sent,
    MessageState::Created,
    MessageState::Retryable,
    MessageState::ConvergenceDeferred,
    MessageState::Processed,
];

/// Retry budget for a `PeelDeferred` row (mdk#339). Its unit is one distinct
/// *live* peel context — the group's live epoch plus its retained anchor set —
/// that this row failed to peel under (`live_context_attempts`, not the
/// per-re-peel `distinct_context_attempts` beside it). The same transport id
/// remains eligible if the transport delivers it again afterwards.
///
/// A live group advances its epoch on every commit, so a genuinely dead row is
/// released after trailing 32 epochs — far past `max_rewind_commits` (pinned at
/// 5 in v1), where it is terminal on horizon grounds regardless. On a pinned
/// live context the budget stops bounding a row at all; residence and the
/// per-group caps do. See `crates/cgka-engine/AGENTS.md`.
pub const MAX_DEFERRED_PEEL_ATTEMPTS: u32 = 32;

/// Maximum local residence for an opaque transport object. This is deliberately
/// conservative: it bounds storage across stable contexts and restarts without
/// turning elapsed time into a protocol-validity claim.
pub const MAX_DEFERRED_PEEL_RESIDENCE_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

/// Per-group cap on retained `PeelDeferred` rows (mdk#339). Raw
/// transport ids are attacker-controllable (a fresh wrap yields a fresh id),
/// so without a cap a peer flooding undecryptable group-routed events grows
/// the durable store without bound. At the cap, new undecryptable input is
/// dropped unpersisted (transport redelivery is the recovery path once the
/// backlog drains).
///
/// Sized for a full-history recovery of a long-lived group: everything from
/// epochs this device no longer holds keys for lands here, and a group whose
/// epoch does not move frees no row until residence ends (E2, E8), so a cap
/// below that history refuses all of the group's later undecryptable input.
pub const MAX_PEEL_DEFERRED_ROWS_PER_GROUP: usize = 8192;

/// In-memory per-group bound on refused deliveries remembered after a
/// deferred-peel capacity refusal (mdk#3591).
///
/// Field audits of stalled ~200-member groups saw ~100–900 distinct events
/// redelivered hundreds of times while a group sat at capacity under unchanged
/// state. Each entry is a fixed `[u8; 32]` SHA-256 digest of the full
/// `TransportMessage` (so variable-length `MessageId`s never grow entry size
/// and a smaller or modified same-id delivery misses and re-evaluates): 2,048
/// entries covers more than 2x the largest observed backlog while strictly
/// bounding worst-case per-stalled-group memory at ~200 KiB (and allocating
/// nothing for groups that are not at capacity). Strictly in-memory and never
/// persisted; dropped whenever peel state or capacity changes.
pub(crate) const MAX_CAPACITY_REFUSED_IDS_PER_GROUP: usize = 2_048;

/// Maximum encoded `PeelDeferred` payload bytes retained for one group.
///
/// Row count alone is not a meaningful storage bound because the opaque
/// transport payload is variable-length. This budget deliberately counts the
/// exact encoded [`StoredMessagePayload`] bytes written to `MessageRecord`, so
/// transport framing overhead is included and every storage backend applies
/// the same policy.
pub const MAX_PEEL_DEFERRED_BYTES_PER_GROUP: usize = 64 * 1024 * 1024;

/// Maximum encoded `PeelDeferred` payload bytes retained across one
/// account-device database.
///
/// The per-group byte budget prevents one routing id from consuming the
/// account, while this wider budget prevents the same flood from being spread
/// across many known groups. One engine owns one account-device database, so
/// this is the natural aggregate resource boundary. Kept at four groups' worth,
/// so one group at its own cap never refuses every other group's input.
pub const MAX_PEEL_DEFERRED_BYTES_PER_ACCOUNT: usize = 256 * 1024 * 1024;

/// Per-group cap on retained outbound intents (mdk#1246). Unlike the
/// deferred-peel cap above, these rows are not peer-mintable — every one
/// originates from a local `send` — so this bounds a runaway local sender
/// rather than a flood. It is enforced in `queue_outbound_intent`, the sole
/// insertion point for the queue, so it covers every path that retains: a group
/// resolving a locally staged publication, a `Stable` group whose convergence
/// inputs have not settled, and the offline outbox — `queue_app_message`, which
/// the app calls when the account is not active (mdk#1158). The last is the one
/// a user drives directly: 256 sends into one group across a single offline
/// stretch, and the 257th is refused rather than queued.
///
/// The first of those can hold indefinitely — a publication whose exposure is
/// ambiguous is never rolled back, and the transport fanout row that would
/// retry it is retired at `TRANSPORT_FANOUT_RETENTION_SECS` — so without a cap
/// a programmatic sender grows the durable store without bound while every
/// call still reports `SendResult::Queued`.
///
/// Too low refuses a legitimate burst against a group that would have
/// recovered in seconds; too high lets the queue's marginal durable footprint
/// (each row duplicates an app-projection row the app wrote before the engine
/// was called) grow past what a mobile device can absorb. 256 sits far above
/// any plausible human burst across a stall. This locally originated queue has
/// a different threat model from peer-mintable deferred transport input and is
/// therefore intentionally independent of the deferred-peel limits above.
///
/// At the cap the send is refused with
/// [`EngineError::QueuedOutboundAtCapacity`](cgka_traits::error::EngineError::QueuedOutboundAtCapacity)
/// so the caller learns its message was not accepted. Retention never silently
/// drops work it already accepted — that is the difference from the
/// deferred-peel cap, which may drop because transport redelivery is its
/// recovery path.
///
/// Capacity is reclaimed on confirmation, not on drain. A drained row is
/// deleted by `confirm_queued_outbound_intent` — or, for a group-state
/// intent, inside `confirm_published` — or when its preparation leaves
/// nothing to publish: the settled state refused it (mdk#2694) or already
/// holds the change (mdk#2842; a failed delete leaves it for the next drain).
/// A payload that was prepared and published but never acknowledged still
/// holds its slot and stays in flight.
/// A definite retry of an attempt that stored no fanout clears that in-flight
/// association so the next drain re-prepares it; a message or proposal whose
/// fanout is stored stays in flight while the fanout retries its exact event
/// (mdk#2332). A group whose transport keeps failing therefore sits at the
/// cap: nothing frees a slot until a publish is accepted by at least one
/// endpoint or refused by every one.
pub const MAX_QUEUED_OUTBOUND_INTENTS_PER_GROUP: usize = 256;

/// Shared background allowance for deferred-peel attempts and retained
/// canonical application processing. A large historical backlog is worked
/// through in slices instead of holding a convergence drain hostage (mdk#339).
/// Foreground preflight retains its separate, smaller deferred-peel allowance.
pub(crate) const MAX_DEFERRED_ROWS_PER_SWEEP: usize = 64;

/// Raw transport rows one REMOVED group copy retains for its own re-join,
/// as a newest-wins ring (`Engine::retain_transport_message_refused_while_removed`).
///
/// A removed copy refuses every inbound message, and nothing in production
/// re-fetches a refused id: the relay SDK marks an event seen on first arrival
/// whatever the engine answered, the app's epoch-gap backfill is unfloored, the
/// transport cursor is account-wide and advances anyway, and the join path arms
/// no fetch. So the bytes in hand are the device's only copy of every commit
/// published between a re-add Welcome's minting and its arrival, and they are
/// kept rather than dropped. This bounds two costs of keeping them: the storage
/// one removed copy holds (~2 KiB per raw event, so ~0.5 MiB here), and the
/// synchronous work `replay_buffered_messages` does at the re-join, which
/// materializes every retained row.
///
/// RAW rows only. Content-derived `Retryable` rows of the same group are
/// neither counted against this bound nor eligible for eviction; see
/// `Engine::evict_oldest_retained_row_past_the_removed_ring` for why counting
/// them would reintroduce unbounded raw growth.
///
/// The cliff: more than this many refused messages between the Welcome's
/// minting and its arrival evicts the OLDEST raced commit, and the chain cannot
/// apply past that gap. Newest-wins is what makes the bound survivable — a
/// commit published before the Welcome was minted is below this copy's install
/// epoch and terminalizes stale anyway, so only the newest rows are the ones
/// worth keeping. An evicted row is RELEASED, not failed
/// (`MessageStorage::release_message_for_replay`), which un-sees the id rather
/// than recording a terminal dedup verdict: a redelivery of that exact event
/// would be processed. Do not read that as automatic recovery — while the copy
/// stays removed nothing re-fetches it (#1768 drops epoch-gap backfill intents
/// for groups this device is terminal in), so the honest claim is that the id
/// is left recoverable, by a targeted group reconciliation after a re-join,
/// rather than recovered.
///
/// Per group, with no account-level ceiling — unlike
/// [`MAX_PEEL_DEFERRED_BYTES_PER_ACCOUNT`], which bounds a resource an attacker
/// can aim at from any group. This one is bounded by the number of groups this
/// device has been removed from, and each of those windows is short: #1768
/// prunes a terminal group from routing, so post-removal traffic stops arriving
/// rather than continuing indefinitely. That is also why the ring's O(bound)
/// scan per refused message is affordable.
///
/// Four times [`MAX_DEFERRED_ROWS_PER_SWEEP`], which #1843 reused as the
/// re-join's replay budget for legacy `Failed` rows: the same budget, with
/// headroom, because a live ring competes for slots with the group's ordinary
/// chatter during the race window while that legacy repair did not. It stays
/// far inside the per-group deferred-peel cap
/// ([`MAX_PEEL_DEFERRED_ROWS_PER_GROUP`]) that the un-decryptable share of a
/// replayed ring lands in.
pub(crate) const MAX_RETAINED_ROWS_PER_REMOVED_GROUP: usize = 4 * MAX_DEFERRED_ROWS_PER_SWEEP;

/// Cooperative budget for one background convergence call, on the engine's
/// monotonic clock. Stop only between complete row/MLS operations; never
/// cancel a live snapshot rollback guard.
pub const BACKGROUND_CONVERGENCE_BUDGET_MS: u64 = 500;

/// Secondary scheduling bound inside candidate reconstruction. This does not
/// reset or replace the cumulative replay budget for the frozen input graph.
pub(crate) const BACKGROUND_CONVERGENCE_REPLAY_PROBES_PER_SLICE: usize = 32;

/// Cooperative deadline in milliseconds for deferred-history work in one
/// foreground outbound preflight (mdk#1176). The engine checks its monotonic
/// clock before starting another row. An admitted row can finish after the
/// deadline, so this is not a cap on total send latency.
pub const FOREGROUND_DEFERRED_PEEL_BUDGET_MS: u64 = 250;
/// Maximum deferred-row attempts admitted to one foreground outbound
/// preflight (mdk#1176).
pub const MAX_FOREGROUND_DEFERRED_ROWS: usize = 4;

/// Upper bound on candidate branch states materialized as peel contexts in one
/// deferred-peel sweep (`Engine::candidate_branch_peel_with_deadline`).
///
/// A bound is required because nothing else caps the branch COUNT: one extra
/// message posts one extra branch, `max_rewind_commits` bounds a path's LENGTH,
/// and the pass's own `ReplayBudget` grows with the commit count
/// (`commits × (max_rewind + 1) × 4 + 32`), so width alone never exhausts it.
///
/// Each context costs one bounded replay of its branch, and each is then
/// offered to at most [`MAX_DEFERRED_ROWS_PER_SWEEP`] retained rows, so one
/// sweep's worst case is `8 × 64` symmetric AEAD attempts on top of 8 replays —
/// negligible next to the convergence pass itself, and reached only when a
/// contested graph and a deferred backlog coincide.
///
/// Capping is safe because the kept subset is content-derived: candidates are
/// ranked by tip epoch, then by path-digest branch id, so every peer holding
/// the same evidence keeps the same branches. Branch *selection* is not capped
/// — a branch past this prefix can still win a pass, and peels natively once
/// adopted.
pub(crate) const MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS: usize = 8;

/// Per-group deferred-peel retry lifecycle state (mdk#339). Held on the
/// engine in `Engine::deferred_peel`; in-memory by design (see the field doc).
#[derive(Default)]
pub(crate) struct DeferredPeelGroupState {
    /// Monotonic sweep counter used to report aggregate sweep progress.
    sweep_count: u64,
    /// Examined rows in the current confirmation retry sweep. Preserve storage's
    /// arrival order while skipping a deferred prefix on subsequent slices.
    /// Pruned against retained rows each slice and cleared when the sweep ends.
    pub(crate) confirmation_replay_visited: HashSet<MessageId>,
    /// Cached count of retained `PeelDeferred` rows backing the flood cap.
    /// Refreshed from storage whenever a sweep loads the complete backlog
    /// (neither resumed from cursor nor truncated); adjusted at the deferral
    /// and terminal transition sites in between.
    deferred_rows: usize,
    /// Encoded payload bytes held by those rows.
    deferred_bytes: usize,
    /// Exact retained ids and encoded lengths make replacement and retirement
    /// accounting idempotent across nested ingest/replay paths.
    deferred_payload_bytes_by_id: HashMap<MessageId, usize>,
    /// Whether a cap-exceeded `Rejection` has already been audited for the
    /// current cap-full episode. Raw transport ids are attacker-controlled,
    /// so a sustained flood past the cap would otherwise emit one audit write
    /// per rejected message; this suppresses the repeats until the backlog
    /// drops back below the cap and re-arms.
    cap_rejection_audited: bool,
    /// Bounded in-memory set of fixed 32-byte delivery digests already refused
    /// for deferred-peel capacity under unchanged group peel state and capacity
    /// (mdk#3591). Lazily allocated only while a group is actually refusing at
    /// capacity, and dropped on invalidation so healthy groups keep zero
    /// overhead.
    capacity_refusal_cache: Option<CapacityRefusalCache>,
    /// Scheduling hint after an unretained capacity refusal. While this
    /// backlog drains, background work returns to transport between epochs.
    /// This neither owns the refused input nor gates convergence on its return.
    yield_for_transport_redelivery: bool,
    /// Candidate branch contexts for one exact process-local generation.
    ///
    /// These contexts contain exporter-derived secret material. The cache is
    /// deliberately nested in engine memory: it is never serialized, audited,
    /// logged, or copied into durable generation state, and process restart
    /// drops it naturally.
    candidate_cache: Option<DeferredPeelCandidateCacheEntry>,
    /// Retained-anchor contexts shared by live ingest, sweeps and confirmation
    /// replay. Unlike candidate contexts these survive an unchanged sweep or
    /// commit-graph turnover. Reuse without a storage read requires the
    /// unchanged storage write generation. A canonical change or a moved
    /// generation only demotes entries: each is reused again once its anchor's
    /// stored bytes still match the fingerprint it was derived from, so a new
    /// epoch derives only its new anchor rather than every retained one.
    /// Same-name anchor replacement changes that fingerprint. A released
    /// anchor's entry is dropped at the group's next lookup and is never
    /// reused after the release; entries are never persisted.
    past_peel_contexts: Option<Arc<crate::message_processor::ingest::PastPeelContextCache>>,
    /// Per-row verdicts backing `stored_convergence_commit_edges`: the
    /// stored payload's hash, plus the commit's `(source_epoch, digest)` or
    /// `None` for a row that is not an MLS-wire commit. A row id CAN map to different payload bytes
    /// over its lifetime — `persist_stored_message_payload` overwrites a
    /// same-id row stored under a different payload variant (e.g. RawTransport
    /// re-persisted as OpenMlsWire, #369) — so each reuse revalidates the
    /// cheap payload hash and only then skips the decode + TLS parse. Rebuilt
    /// to the currently listed rows on every use, so it cannot outgrow the
    /// group's stored history.
    commit_digest_memo: HashMap<MessageId, ([u8; 32], Option<CommitEdge>)>,
    /// Bounded, generation-scoped continuation for `retry_deferred_peels`
    /// (mdk#5205). Cleared on context/epoch invalidation, overwrite, or
    /// residence expiry.
    retry_continuation: Option<DeferredPeelRetryContinuation>,
    /// Bounded, generation-scoped continuation for multi-slice restart/legacy
    /// lifecycle normalization (mdk#5205). Avoids rescanning already-normalized
    /// pages across slices and ensures slow-preparation slices finish
    /// normalizing trailing pages before peeling.
    normalization_continuation: Option<DeferredPeelNormalizationContinuation>,
}

#[derive(Clone, Debug)]
struct DeferredPeelNormalizationContinuation {
    clock_instance_id: u64,
    storage_generation: Option<(u64, u64)>,
    after_order: (u64, u64),
}

#[derive(Clone, Debug)]
struct DeferredPeelRetryContinuation {
    context_fingerprint: [u8; 32],
    clock_instance_id: u64,
    storage_generation: (u64, u64),
    after_order: (u64, u64),
    earliest_residence_deadline_ms: Option<u64>,
}

pub(crate) struct PreparedDeferredPeelPayload {
    pub(crate) previous_payload_bytes: Option<usize>,
    pub(crate) encoded_payload: Vec<u8>,
}

pub(crate) enum DeferredPeelPayloadPreparationError {
    Storage(StorageError),
    CodecLimit,
}

fn previous_deferred_payload_bytes(
    stored: Result<MessageRecord, StorageError>,
) -> Result<Option<usize>, StorageError> {
    match stored {
        Ok(record) if record.state == MessageState::PeelDeferred => Ok(Some(record.payload.len())),
        Ok(_) | Err(StorageError::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Durable proposal rows at `source_epoch` whose SelfRemove auto-commit
/// wakeup a restart or Cancel rebuilds. Replay performs the authenticated
/// SelfRemove/type/authorization checks before staging.
fn self_remove_auto_commit_candidates(
    records: &[MessageRecord],
    source_epoch: EpochId,
) -> Vec<MessageId> {
    records
        .iter()
        .filter(|record| {
            record.epoch == source_epoch
                && matches!(
                    record.state,
                    MessageState::Created
                        | MessageState::Retryable
                        | MessageState::ConvergenceDeferred
                        | MessageState::Processed
                )
                && decode_openmls_wire_projection(&record.payload).is_some_and(|(_, projection)| {
                    projection.kind == crate::openmls_projection::OpenMlsContentKind::Proposal
                        && projection.source_epoch == Some(source_epoch.0)
                })
        })
        .map(|record| record.id.clone())
        .collect()
}

/// `(source_epoch, digest)` of one stored commit in the convergence graph.
type CommitEdge = (u64, [u8; 32]);

/// The two nested peel contexts of a group, hashed in one walk.
///
/// `live` is what this device can offer a deferred row out of its own state:
/// the group's live epoch and the retained anchor set. `full` adds the stored
/// commit graph that candidate branch contexts are derived from, so it moves
/// on every newly stored commit. Re-peeling under an unchanged `full` is
/// guaranteed wasted work, which is why the sweep gate keys on it; the retry
/// budget keys on `live`, because a deepening commit graph is a device
/// crawling towards a row, not a chance it has spent. Both are charged: the
/// re-peel is real work and stays visible as `distinct_context_attempts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DeferredPeelContext {
    live: [u8; 32],
    full: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CapacityRefusalStamp {
    epoch: EpochId,
    mls_group_generation: u64,
    global_invalidation_gen: u64,
}

struct CapacityRefusalCache {
    stamp: CapacityRefusalStamp,
    /// When `Some(gen)`, at least one cached delivery was refused for
    /// `BytesPerAccount` at `account_byte_release_gen == gen`; any later
    /// account-wide byte release invalidates this cache. When `None`, every
    /// cached delivery was refused on a group-local limit (`RowsPerGroup` or
    /// `BytesPerGroup`), so unrelated groups releasing rows leave this cache
    /// intact.
    account_byte_release_gen: Option<u64>,
    /// Snapshot-aware account-wide generation at which `anchor_fingerprints`
    /// were last verified. While `past_peel_context_generation()` matches,
    /// lookups skip snapshot metadata reads completely.
    past_peel_generation: u64,
    /// Sorted `(snapshot_name, fingerprint)` pairs for retained past-epoch
    /// anchors (`source_epoch < epoch`). When `past_peel_context_generation()`
    /// moves due to another group's write, matching fingerprints rebase
    /// `past_peel_generation` without dropping this group's cached refusals.
    anchor_fingerprints: Vec<(String, [u8; 32])>,
    /// Fixed-width SHA-256 digests of refused `TransportMessage` deliveries
    /// (`capacity_refusal_key`), giving a strict per-group memory byte bound
    /// regardless of `MessageId` length while ensuring smaller or altered
    /// same-id deliveries miss and re-evaluate.
    keys: crate::bounded_id_set::BoundedIdSet<[u8; 32]>,
}

impl CapacityRefusalCache {
    fn account_capacity_valid(&self, current_account_byte_release_gen: u64) -> bool {
        self.account_byte_release_gen
            .is_none_or(|generation| generation == current_account_byte_release_gen)
    }

    fn note_refusal_resource(
        &mut self,
        resource: DeferredPeelCapacityResource,
        current_account_byte_release_gen: u64,
    ) {
        if resource == DeferredPeelCapacityResource::BytesPerAccount {
            self.account_byte_release_gen = Some(current_account_byte_release_gen);
        }
    }
}

/// Fixed-width digest identifying one exact transport delivery in
/// `CapacityRefusalCache` (mdk#3591).
///
/// Exhaustively destructures `TransportMessage` so any delivery with a smaller
/// or different payload, `causal_deps`, timestamp, source, or envelope under
/// the same `MessageId` produces a distinct key and re-evaluates normally,
/// while keeping every cached entry fixed at 32 bytes regardless of
/// variable-length `MessageId` byte sizes.
fn capacity_refusal_key(msg: &TransportMessage) -> [u8; 32] {
    let TransportMessage {
        id,
        payload,
        timestamp,
        causal_deps,
        source,
        envelope,
    } = msg;
    let mut hasher = Sha256::new();
    hasher.update(b"cgka-engine-capacity-refusal-key/v1");
    let update_bytes = |hasher: &mut Sha256, bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    };
    update_bytes(&mut hasher, id.as_slice());
    update_bytes(&mut hasher, payload.as_slice());
    hasher.update(timestamp.0.to_be_bytes());
    hasher.update((causal_deps.len() as u64).to_be_bytes());
    for dep in causal_deps {
        update_bytes(&mut hasher, dep.as_slice());
    }
    update_bytes(&mut hasher, source.0.as_bytes());
    match envelope {
        cgka_traits::transport::TransportEnvelope::GroupMessage { transport_group_id } => {
            hasher.update([0u8]);
            update_bytes(&mut hasher, transport_group_id.as_slice());
        }
        cgka_traits::transport::TransportEnvelope::Welcome { recipient } => {
            hasher.update([1u8]);
            update_bytes(&mut hasher, recipient.as_slice());
        }
    }
    hasher.finalize().into()
}

struct DeferredPeelCandidateCacheEntry {
    context_fingerprint: [u8; 32],
    /// Exact durable barrier generation observed after enumeration. `None` is
    /// also meaningful and must match on reuse.
    durable_generation_fingerprint: Option<[u8; 32]>,
    /// Pending proposals may be folded into candidate replay paths, but merely
    /// staging a proposal cannot change the epoch, exporter secret, or
    /// transport route captured by `GroupContextSnapshot`. If that snapshot
    /// ever gains proposal-dependent state, this cache key must gain the same
    /// dependency.
    peel: Arc<crate::openmls_projection::CandidateBranchPeel>,
}

struct DeferredPeelCandidateEnumerationFailure {
    error: EngineError,
    replay_probe_count: u64,
}

impl DeferredPeelGroupState {
    fn capacity_refusal(
        &self,
        incoming_rows: usize,
        incoming_bytes: usize,
        row_limit: usize,
        byte_limit: usize,
    ) -> Option<DeferredPeelCapacityResource> {
        if incoming_rows > 0 && self.deferred_rows.saturating_add(incoming_rows) > row_limit {
            Some(DeferredPeelCapacityResource::RowsPerGroup)
        } else if incoming_bytes > 0
            && self.deferred_bytes.saturating_add(incoming_bytes) > byte_limit
        {
            Some(DeferredPeelCapacityResource::BytesPerGroup)
        } else {
            None
        }
    }

    fn note_row_persisted(&mut self, id: MessageId, payload_bytes: usize) -> Option<usize> {
        let previous = self.deferred_payload_bytes_by_id.insert(id, payload_bytes);
        match previous {
            Some(previous) => {
                self.deferred_bytes = self
                    .deferred_bytes
                    .saturating_sub(previous)
                    .saturating_add(payload_bytes);
            }
            None => {
                self.deferred_rows = self.deferred_rows.saturating_add(1);
                self.deferred_bytes = self.deferred_bytes.saturating_add(payload_bytes);
            }
        }
        previous
    }
}

#[derive(Default)]
pub(crate) struct DeferredPeelAccountState {
    /// Account-wide `PeelDeferred` bytes, in the sense the account cap is
    /// meant to bound: bytes *awaiting a sweep*.
    ///
    /// The total sums only groups the deferred-peel sweep will actually enter.
    /// Rows in a group it refuses at the door — see
    /// [`Engine::deferred_peel_sweep_is_blocked`] — are parked, not queued: no
    /// sweep will ever drain them, so charging them would let one stuck group
    /// spend the whole account budget and refuse inbound traffic for every
    /// healthy group on the device.
    ///
    /// Four sites share that rule and must keep agreeing:
    /// [`Engine::ensure_peel_deferred_usage_initialized`] reconstructs the sum,
    /// [`Engine::note_peel_deferred_row_persisted`] adds each later row,
    /// [`Engine::peel_deferred_capacity_refusal`] measures admission against it,
    /// and `Engine::enter_hydration_quarantine` / `leave_hydration_quarantine`
    /// move a group's bytes out and back as quarantine is established or
    /// lifted. The reconstruction is lazy and a quarantine is established
    /// during per-group hydration, so those two orders must agree.
    ///
    /// The bound this relaxes: on-disk `PeelDeferred` bytes may exceed the
    /// account cap by at most one per-group cap per un-sweepable group, since
    /// an un-sweepable group cannot grow past its own per-group cap.
    ///
    /// Those quarantine moves are keyed on the whole predicate, not on the
    /// quarantine alone, so a group that is also halted moves no bytes in
    /// either direction.
    ///
    /// One approximation remains. `Unrecoverable` transitions are raw record
    /// writes with no such hook, so a group halted mid-session keeps the charge
    /// it already had, and a group halted before the reconstruction that later
    /// repairs drains rows it was never charged for. Both are bounded by that
    /// group's per-group cap and end at the next open, which recomputes the
    /// total — as does `Engine::forget_group_local`.
    ///
    /// Membership is keyed on the group's state when each write happens, never
    /// at retire time: a sweep that enters a `Stable` group and halts it
    /// part-way through must still decrement the rows the reconstruction
    /// charged, so the retire path is deliberately ungated.
    bytes: usize,
    counted: bool,
    /// Monotonic counter bumped whenever any group releases or shrinks
    /// deferred-peel bytes (row retirement, shrinking replacement, quarantine
    /// discharge, or usage shrink). Only invalidates refusal caches that
    /// depend on account-wide byte capacity (`BytesPerAccount`).
    account_byte_release_gen: u64,
    /// Monotonic counter bumped on account-wide resets or limit changes
    /// (`reset_for_recount`, `set_deferred_peel_limits_for_tests`).
    /// Invalidates every group's refusal cache in O(1) without scanning
    /// `Engine::deferred_peel`.
    global_invalidation_gen: u64,
}

impl DeferredPeelAccountState {
    fn reconcile_group_bytes(&mut self, previous_bytes: usize, current_bytes: usize) {
        if self.counted {
            self.bytes = self
                .bytes
                .saturating_sub(previous_bytes)
                .saturating_add(current_bytes);
        }
    }

    pub(crate) fn note_account_bytes_released(&mut self) {
        self.account_byte_release_gen = self.account_byte_release_gen.wrapping_add(1);
    }

    pub(crate) fn note_global_limits_changed(&mut self) {
        self.global_invalidation_gen = self.global_invalidation_gen.wrapping_add(1);
    }

    pub(crate) fn reset_for_recount(&mut self) {
        self.bytes = 0;
        self.counted = false;
        self.note_global_limits_changed();
    }

    #[cfg(test)]
    pub(crate) fn tracked_bytes(&self) -> usize {
        self.bytes
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeferredPeelWorkStatus {
    Complete,
    Pending,
    BudgetExhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdvanceConvergenceStatus {
    Settled,
    Pending,
    ForegroundBudgetExhausted,
}

#[derive(Clone, Copy, Debug)]
struct DeferredPeelWorkResult {
    status: DeferredPeelWorkStatus,
    progressed: usize,
}

impl DeferredPeelWorkResult {
    const fn complete() -> Self {
        Self {
            status: DeferredPeelWorkStatus::Complete,
            progressed: 0,
        }
    }
}

/// Readings of the engine's monotonic clock come in as `now`.
struct ForegroundPeelBudget {
    remaining_time: Duration,
    phase_started: Option<Duration>,
    budget_ms: u64,
    rows_remaining: usize,
}

impl ForegroundPeelBudget {
    fn new(budget_ms: u64, rows: usize) -> Self {
        Self {
            remaining_time: Duration::from_millis(budget_ms),
            phase_started: None,
            budget_ms,
            rows_remaining: rows,
        }
    }

    fn start_phase(&mut self, now: Duration) {
        debug_assert!(self.phase_started.is_none());
        self.phase_started = Some(now);
    }

    fn finish_phase(&mut self, now: Duration) {
        if let Some(started) = self.phase_started.take() {
            self.remaining_time = self
                .remaining_time
                .saturating_sub(now.saturating_sub(started));
        }
    }

    fn time_exhausted(&self, now: Duration) -> bool {
        self.phase_started
            .map_or(Duration::ZERO, |started| now.saturating_sub(started))
            >= self.remaining_time
    }

    fn exhausted(&self, now: Duration) -> bool {
        self.rows_remaining == 0 || self.time_exhausted(now)
    }

    fn consume_row(&mut self) {
        self.rows_remaining = self.rows_remaining.saturating_sub(1);
    }
}

/// `now` and a background `deadline` are readings of the engine's monotonic
/// clock.
enum DeferredPeelExecution<'a> {
    Foreground(&'a mut ForegroundPeelBudget),
    Background {
        deadline: Option<Duration>,
        rows_remaining: usize,
    },
}

impl DeferredPeelExecution<'_> {
    fn start_phase(&mut self, now: Duration) {
        if let Self::Foreground(budget) = self {
            budget.start_phase(now);
        }
    }

    fn finish_phase(&mut self, now: Duration) {
        if let Self::Foreground(budget) = self {
            budget.finish_phase(now);
        }
    }

    fn row_limit(&self) -> usize {
        match self {
            Self::Foreground(budget) => budget.rows_remaining,
            Self::Background { rows_remaining, .. } => *rows_remaining,
        }
    }

    fn time_exhausted(&self, now: Duration) -> bool {
        match self {
            Self::Foreground(budget) => budget.time_exhausted(now),
            Self::Background { deadline, .. } => deadline.is_some_and(|deadline| now >= deadline),
        }
    }

    fn exhausted(&self, now: Duration) -> bool {
        match self {
            Self::Foreground(budget) => budget.exhausted(now),
            Self::Background {
                deadline,
                rows_remaining,
            } => *rows_remaining == 0 || deadline.is_some_and(|deadline| now >= deadline),
        }
    }

    fn consume_row(&mut self) {
        match self {
            Self::Foreground(budget) => budget.consume_row(),
            Self::Background { rows_remaining, .. } => {
                *rows_remaining = rows_remaining.saturating_sub(1)
            }
        }
    }

    fn replay_deadline(&self) -> Option<Duration> {
        match self {
            Self::Background { deadline, .. } => *deadline,
            Self::Foreground(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MaintenanceGate {
    Clear,
    StagedCommit,
    LeaveGated,
}

#[derive(Clone, Copy)]
enum LeaveGateCheck {
    Required,
    DrainComplete,
}

/// What one pass over a durable leave request did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeaveRedrive {
    /// Nothing to do on this pass.
    Idle,
    /// A fresh SelfRemove proposal is on its way out.
    Proposed,
    /// The account was an admin again; the Commit that steps it down is staged.
    SteppedDown,
}

/// Whether recording an admin's leave must replace a queued intent.
enum AdminLeaveEntry {
    Send,
    Prepare,
}

/// What an `UpdateAppComponents` Commit does with proposals pending in the
/// OpenMLS proposal store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingProposals {
    /// Commit them too, as an ordinary admin Commit does.
    Consume,
    /// Leave them in the store; the Commit carries only its own updates.
    Keep,
}

/// Where a durable leave request stands on a `Stable` epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeaveStep {
    /// The selected branch keeps this account an admin and another active
    /// admin remains: take it off the admin list first.
    StepDown,
    /// No SelfRemove has been proposed at this epoch yet.
    SelfRemove,
    /// This epoch's SelfRemove is out; a member's Commit finishes the leave.
    AwaitingCommit,
    /// Nothing this client sends can move the leave forward.
    Blocked(LeaveBlockReason),
}

impl LeaveStep {
    /// Whether the drain would stage something for the leave now.
    pub(crate) fn is_owed(self) -> bool {
        matches!(self, Self::StepDown | Self::SelfRemove)
    }

    pub(crate) fn blocked(self) -> Option<LeaveBlockReason> {
        match self {
            Self::Blocked(reason) => Some(reason),
            Self::StepDown | Self::SelfRemove | Self::AwaitingCommit => None,
        }
    }
}

struct FairnessReservation {
    available: bool,
    account_devices_required: bool,
}

impl FairnessReservation {
    fn load<S: StorageProvider>(
        engine: &Engine<S>,
        group_id: &GroupId,
        queued: &[QueuedOutboundIntent],
    ) -> Result<Self, EngineError> {
        let available = engine
            .storage
            .convergence_pass(group_id)?
            .is_some_and(|pass| {
                pass.phase == cgka_traits::ConvergencePassPhase::Completed
                    && pass.fairness_slot_available
            });
        let account_devices_required =
            available && engine.fair_scheduling_requires_account_devices(group_id, queued)?;
        Ok(Self {
            available,
            account_devices_required,
        })
    }

    fn is_available(&self) -> bool {
        self.available
    }

    fn permits(&self, intent: &SendIntent) -> bool {
        !self.available || is_fair_scheduled_intent(intent, self.account_devices_required)
    }

    fn consume_if_dormant<S: StorageProvider>(
        &mut self,
        engine: &mut Engine<S>,
        group_id: &GroupId,
    ) -> Result<(), EngineError> {
        if self.available && !engine.has_unresolved_convergence_inputs(group_id)? {
            // The slot orders local group-state work before an inbound-only
            // follow-up pass. With no such inbound work, normal queue draining
            // proceeds and the dormant slot must not leak into a later pass.
            self.consume(engine, group_id)?;
        }
        Ok(())
    }

    fn observe_hold<S: StorageProvider>(
        &self,
        engine: &mut Engine<S>,
        queued: &[QueuedOutboundIntent],
    ) {
        if self.available
            && queued.iter().any(|record| {
                is_fair_scheduled_intent(&record.intent, self.account_devices_required)
            })
        {
            // Diagnostic only: the completed-pass boundary is being held for a
            // queued admin or same-account intent while retained inbound waits.
            engine.engine_metrics.note_admin_reservation_hold();
        }
    }

    fn consume_attempt<S: StorageProvider>(
        &mut self,
        engine: &mut Engine<S>,
        group_id: &GroupId,
        prepared: bool,
    ) -> Result<(), EngineError> {
        engine
            .engine_metrics
            .note_admin_reservation_attempt(prepared);
        self.consume(engine, group_id)
    }

    fn consume_ungranted<S: StorageProvider>(
        &mut self,
        engine: &mut Engine<S>,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        if !self.available {
            return Ok(false);
        }
        self.consume(engine, group_id)?;
        Ok(true)
    }

    fn consume<S: StorageProvider>(
        &mut self,
        engine: &mut Engine<S>,
        group_id: &GroupId,
    ) -> Result<(), EngineError> {
        engine.consume_convergence_fairness_slot(group_id)?;
        self.available = false;
        Ok(())
    }
}

/// What [`Engine::recorded_ingest`] already knows about an inbound message.
pub(crate) enum RecordedIngest {
    /// Storage or the hot dedup cache already answers it.
    Outcome(IngestOutcome),
    /// The hot sent cache names it as this engine's own send. Ingest records
    /// the echo and answers `OwnEcho`.
    SentEcho,
}

impl RecordedIngest {
    /// Whether ingest will answer it as a replay this engine already holds.
    pub(crate) fn is_ignored_replay(&self) -> bool {
        match self {
            Self::Outcome(outcome) => is_ignored_replay(outcome),
            Self::SentEcho => true,
        }
    }
}

/// `Ignored { Duplicate | OwnEcho }`: a replay of a message this engine
/// already holds or sent.
pub(crate) fn is_ignored_replay(outcome: &IngestOutcome) -> bool {
    matches!(
        outcome,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate | InputRejectionCategory::OwnEcho,
        }
    )
}

fn refused_transition(from: &'static str, to: &'static str, reason: &'static str) -> EngineError {
    EngineError::InvalidTransition(cgka_traits::engine_state::InvalidTransition {
        from,
        to,
        reason,
    })
}

impl<S: StorageProvider> Engine<S> {
    fn require_stable_send(
        &self,
        group_id: &GroupId,
        to: &'static str,
        reason: &'static str,
    ) -> Result<(), EngineError> {
        if let Some(state) = self.epoch_manager.state(group_id)
            && !state.is_stable()
        {
            return Err(refused_transition(state.name(), to, reason));
        }
        Ok(())
    }

    fn check_outbound_copy(
        &mut self,
        group_id: &GroupId,
        group: Option<&cgka_traits::group::Group>,
        intent: &SendIntent,
    ) -> Result<(), EngineError> {
        if group.is_some_and(|group| group.removed) {
            return Err(refused_transition(
                "Removed",
                crate::audit_helpers::send_intent_kind_str(intent),
                "local group copy is marked removed (self-evicted)",
            ));
        }
        if self.sync_unrecoverable_halt_from_record(group_id, group) {
            // mdk#1177: typed, not `InvalidTransition`. A halted group is a
            // durable condition whose only exit is another member's repair
            // Welcome, so the host has something to tell the user and act on —
            // that is not an engine bug, which is what `InvalidTransition`
            // denotes.
            return Err(EngineError::GroupUnrecoverableRepairRequired {
                group_id: group_id.clone(),
            });
        }
        Ok(())
    }

    fn pending_terminal_transition(
        &self,
        group_id: &GroupId,
        intent: &SendIntent,
    ) -> Result<Option<EngineError>, EngineError> {
        let (from, reason) = if self.disbanding_in_progress(group_id)? {
            ("Disbanding", "disband requested or awaiting convergence")
        } else if self.reinitializing_in_progress(group_id)? {
            ("Reinitializing", "reinit staged or awaiting convergence")
        } else {
            return Ok(None);
        };
        Ok(Some(refused_transition(
            from,
            crate::audit_helpers::send_intent_kind_str(intent),
            reason,
        )))
    }

    pub(crate) fn strict_cutover_rejects_legacy_group_addition(
        &self,
        group_id: &GroupId,
        has_addition: bool,
    ) -> Result<(), EngineError> {
        if has_addition
            && self.new_protocol_profile == cgka_traits::group::ProtocolProfile::Current
            && self.live_group_record(group_id)?.protocol_profile
                == cgka_traits::group::ProtocolProfile::Legacy
        {
            return Err(refused_transition(
                "LegacyProfile",
                "AddMember",
                "strict cutover forbids adding members to legacy groups",
            ));
        }
        Ok(())
    }

    /// The dedup / own-echo prefix of [`Self::do_ingest`]: reads only, so the
    /// audit seam can learn before writing a row that the message is a replay.
    pub(crate) fn recorded_ingest(
        &self,
        msg: &TransportMessage,
    ) -> Result<Option<RecordedIngest>, EngineError> {
        // Storage is consulted before the hot cache so a restarted engine can
        // classify replayed transport messages the same way as a running
        // process.
        if let Some(outcome) = self.recorded_message_outcome(&msg.id)? {
            return Ok(Some(RecordedIngest::Outcome(outcome)));
        }
        // In-memory fallback for messages produced before the durable record
        // is visible to this path.
        if self.seen_message_ids.contains(&msg.id) {
            return Ok(Some(RecordedIngest::Outcome(IngestOutcome::Ignored {
                category: InputRejectionCategory::Duplicate,
            })));
        }
        if self.sent_message_ids.contains(&msg.id) {
            return Ok(Some(RecordedIngest::SentEcho));
        }
        Ok(None)
    }

    /// Inbound pipeline. Never panics; every classifiable stale case returns
    /// a typed `StaleReason` inside `Ok(IngestOutcome::Stale { .. })`.
    /// `recorded` is [`Self::recorded_ingest`] for `msg`, read just before.
    pub(crate) fn do_ingest(
        &mut self,
        msg: &TransportMessage,
        recorded: Result<Option<RecordedIngest>, EngineError>,
        unsealed: Option<Result<PeeledMessage, PeelerError>>,
        ratchet_tree: Option<&[u8]>,
    ) -> Result<IngestOutcome, EngineError> {
        // Clear a marker left by a panic in an earlier ingest; only
        // the current call may suppress its own seen-cache insertion.
        self.retryable_unpersisted_ingest_id = None;
        self.last_ingest_left_object_unpersisted = false;
        match recorded? {
            Some(RecordedIngest::Outcome(outcome)) => return Ok(outcome),
            Some(RecordedIngest::SentEcho) => {
                let group_id = record_group_id(msg);
                self.persist_transport_message_for_existing_group(
                    msg,
                    &group_id,
                    EpochId(0),
                    MessageState::Sent,
                )?;
                return Ok(IngestOutcome::Ignored {
                    category: InputRejectionCategory::OwnEcho,
                });
            }
            None => {}
        }

        let outcome = match (&msg.envelope, unsealed) {
            (TransportEnvelope::Welcome { recipient }, None) => self.ingest_welcome(recipient),
            (TransportEnvelope::Welcome { recipient }, Some(unsealed)) => {
                match self.ingest_welcome(recipient) {
                    IngestOutcome::InboxSealed => {
                        self.ingest_welcome_unsealed(msg, unsealed, ratchet_tree)?
                    }
                    ignored => ignored,
                }
            }
            (TransportEnvelope::GroupMessage { transport_group_id }, None) => {
                self.ingest_group_message(msg, transport_group_id)?
            }
            (TransportEnvelope::GroupMessage { .. }, Some(_)) => {
                return Err(EngineError::Peeler(PeelerError::Malformed(
                    "unsealed result for a group message".into(),
                )));
            }
        };

        let retryable_unpersisted = self
            .retryable_unpersisted_ingest_id
            .take()
            .is_some_and(|id| id == msg.id);
        // One fact, one place: the flag that suppresses this engine's own
        // seen-cache insertion is also what it reports to callers holding a
        // dedup index of their own.
        self.last_ingest_left_object_unpersisted = retryable_unpersisted;
        // A sealed inbox delivery stays unseen until its unsealed result
        // comes back.
        if !retryable_unpersisted
            && !matches!(
                outcome,
                IngestOutcome::LocalState {
                    state: cgka_traits::ingest::LocalIngestState::RejoinConfirmationRequired,
                } | IngestOutcome::InboxSealed
            )
            && self.should_remember_ingested_message(&msg.id)?
        {
            // Successful group-message peel seams persist exact wrapper ids
            // with their canonical content admission before reaching this
            // epilogue. Keep only the bounded hot-process fallback here: doing
            // a broad durable write would let attacker-controlled malformed
            // wrappers churn the exceptional ingress-marker pool.
            self.seen_message_ids.insert(msg.id.clone());
        }
        Ok(outcome)
    }

    /// Refuse `0x8011` activation unless `group_id` is hydrated, live, `Stable`,
    /// settled with respect to convergence inputs, and free of earlier queued
    /// outbound work so activation reads settled state and uses normal send ordering.
    ///
    /// Because rejected calls do not retain a queued intent or enter `adminPending`,
    /// convergence settlement progresses normally and callers retry once settled;
    /// accepted calls immediately hand off to `SendIntent::UpdateAppComponents`
    /// under `formal/liveness/ConvergenceLifecycle.tla`.
    pub(crate) fn preflight_settled_outbound_for_activation(
        &mut self,
        group_id: &GroupId,
    ) -> Result<(), EngineError> {
        let probe = SendIntent::UpdateAppComponents {
            group_id: group_id.clone(),
            updates: Vec::new(),
        };
        let group_id = self.validate_send_acceptance(&probe)?;
        self.resume_unfinished_staging_cleanup(&group_id)?;
        self.require_stable_send(
            &group_id,
            "EnableAccountIdentityProofV3",
            "account identity proof v3 activation requires Stable",
        )?;
        if self.outbound_queue_reason(&group_id, &probe)?.is_some() {
            return Err(refused_transition(
                "Unsettled",
                "EnableAccountIdentityProofV3",
                "account identity proof v3 activation requires settled convergence with no earlier queued outbound work",
            ));
        }
        // Settling inbound convergence inputs above can leave the group terminal,
        // evicted, or non-Stable before `enable_account_identity_proof_v3` reads state.
        let group_id = self.validate_send_acceptance(&probe)?;
        self.require_stable_send(
            &group_id,
            "EnableAccountIdentityProofV3",
            "account identity proof v3 activation requires Stable after convergence settlement",
        )
    }

    pub(crate) fn do_send_with_ratchet_tree_mode_and_queue_policy(
        &mut self,
        intent: SendIntent,
        ratchet_tree_mode: cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode,
        queue_policy: SendQueuePolicy,
    ) -> Result<SendResult, EngineError> {
        match self.admit_outbound_send(intent, ratchet_tree_mode, queue_policy)? {
            OutboundAdmission::RecordDisband(group_id) => self.do_request_disband(group_id),
            OutboundAdmission::RecordAdminLeave(group_id) => {
                self.record_admin_leave_request(group_id, AdminLeaveEntry::Send)
            }
            OutboundAdmission::ExistingLeaveRequest { group_id, request } => {
                self.schedule_pending_convergence_group(&group_id);
                Ok(SendResult::LeaveRequested { request })
            }
            OutboundAdmission::ExistingQueuedLeave {
                group_id,
                intent_id,
            } => Ok(SendResult::Queued {
                group_id,
                intent_id,
            }),
            OutboundAdmission::Retain {
                group_id,
                intent,
                reason,
            } => self.retain_outbound_intent(group_id, intent, reason),
            OutboundAdmission::Prepare(intent) => {
                let prepare_started = self.monotonic.elapsed();
                let result = self.do_send_ready_with_ratchet_tree_mode(intent, ratchet_tree_mode);
                self.engine_metrics
                    .note_outbound_wire_prepare_ms(self.elapsed_ms_since(prepare_started));
                result
            }
        }
    }

    /// Decide the next writer action in gate order. A refusal returns its
    /// typed error; preparation still checks the selected MLS state.
    fn admit_outbound_send(
        &mut self,
        intent: SendIntent,
        ratchet_tree_mode: cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode,
        queue_policy: SendQueuePolicy,
    ) -> Result<OutboundAdmission, EngineError> {
        let group_id = self.validate_send_acceptance(&intent)?;
        self.resume_unfinished_staging_cleanup(&group_id)?;
        // Disband can be recorded while a publish owns the group or the
        // ordinary send path is halted.
        if matches!(intent, SendIntent::Disband { .. }) {
            return Ok(OutboundAdmission::RecordDisband(group_id));
        }

        let mut intent = match intent {
            SendIntent::StepDownAndLeave {
                group_id: leave_group,
            } => {
                if let Some(request) = self.load_leave_request_state(&group_id)? {
                    return Ok(OutboundAdmission::ExistingLeaveRequest { group_id, request });
                }
                // A queued leave answers a repeat even if the admin list changed.
                if let Some(record) = self
                    .storage
                    .list_queued_outbound_intents(&group_id)?
                    .into_iter()
                    .find(|record| matches!(record.intent, SendIntent::StepDownAndLeave { .. }))
                {
                    return Ok(OutboundAdmission::ExistingQueuedLeave {
                        group_id,
                        intent_id: record.id,
                    });
                }
                let authority = self.capture_group_authority_facts(&group_id)?;
                if authority.is_admin {
                    if authority.admin_count < 2 {
                        return Err(EngineError::AdminDepletion { group_id });
                    }
                    // A recorded leave would gate the drain and strand
                    // intents that still precede it.
                    if self.has_queued_intent_awaiting_preparation(&group_id)? {
                        return Ok(OutboundAdmission::Retain {
                            group_id,
                            intent: SendIntent::StepDownAndLeave {
                                group_id: leave_group,
                            },
                            reason: OutboundQueueReason::EarlierIntentQueued,
                        });
                    }
                    return Ok(OutboundAdmission::RecordAdminLeave(group_id));
                }
                SendIntent::Leave {
                    group_id: leave_group,
                }
            }
            intent => intent,
        };
        if let Some(reason) = self.outbound_queue_reason(&group_id, &intent)? {
            if matches!(
                queue_policy,
                SendQueuePolicy::RejectIfUnsettledOrStateChanged { .. }
            ) {
                return Err(refused_transition(
                    "Unsettled",
                    "EnableAccountIdentityProofV3",
                    "account identity proof v3 activation requires settled convergence without queueing",
                ));
            }
            if ratchet_tree_mode
                == cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode::ExternalReference
                && !matches!(
                    &intent,
                    SendIntent::Invite { .. } | SendIntent::AddOwnAccountDevices { .. }
                )
            {
                return Err(refused_transition(
                    "Unsettled",
                    crate::audit_helpers::send_intent_kind_str(&intent),
                    "external ratchet tree commit requires Stable without queueing",
                ));
            }
            if matches!(&intent, SendIntent::RecoverMembers { .. }) {
                return Err(EngineError::GroupRecoveryUnsettled { group_id });
            }
            // Retention re-encrypts the payload under the drain-time epoch.
            // A payload pinned to one epoch (an encrypted-media reference,
            // whose key the recipient derives from the delivering message's
            // epoch) would then ship unreadable, so refuse it here with a
            // typed answer instead of parking a doomed message.
            if let SendIntent::AppMessage {
                expected_epoch: Some(expected),
                ..
            } = &intent
            {
                return Err(EngineError::AppMessageEpochUnsettled {
                    expected: expected.epoch,
                });
            }
            // A link never waits in the queue (device-group.md, "Linking a
            // device"): the new device stops waiting for its Welcome, and a
            // link drained after that would add a device that never joins.
            // The caller retries while the new device still waits. Its undo
            // is not queued either: the app decides it from the roster it
            // read, and retries it until it lands. Nor is a removed slot's
            // lone record, which only its caller makes again (mdk#2761).
            if matches!(
                &intent,
                SendIntent::LinkDevice { .. }
                    | SendIntent::UnlinkDevice { .. }
                    | SendIntent::RecordRemovedSlot { .. }
                    | SendIntent::ImportDeviceGroupRejections { .. }
            ) {
                return Err(EngineError::LinkDeviceUnsettled { group_id });
            }
            // Nor does an account entry replacement: the app answers a backup
            // change only once it went out or was refused (D75), and a queued
            // one could be refused at drain after the user was told it was
            // made, with the words already forgotten. The caller retries. A
            // re-issue after a lost fork is queued by the engine itself, not
            // here.
            if matches!(&intent, SendIntent::ReplaceAccountEntry { .. }) {
                return Err(EngineError::AccountEntryUnsettled { group_id });
            }
            // Nor does a same-account Add that forwards its copy's invitation:
            // the copy could change before the drain (mdk#3546). Gap filling
            // retries with the copy as it then stands. One that forwards
            // nothing for this copy queues as exactly that, so a repair before
            // the drain cannot revive a confirmation its generation dropped.
            if let SendIntent::AddOwnAccountDevices { forwarded, .. } = &mut intent {
                let generation = self
                    .storage
                    .invitation_admission(&group_id)?
                    .map(|admission| admission.generation);
                if !crate::own_account_devices::sent_forwarded(forwarded, generation).is_empty() {
                    return Err(EngineError::SiblingAddUnsettled { group_id });
                }
                *forwarded = Default::default();
            }
            // An activation the current state already refuses is answered now,
            // not accepted and then refused at drain.
            if matches!(&intent, SendIntent::EnableAccountDevices { .. }) {
                self.check_account_devices_activation(&group_id)?;
            }
            // So is a KeyPackage it carries; see `check_queued_key_packages`.
            self.check_queued_key_packages(&intent)?;
            // And a same-account Add's siblings; see `check_queued_sibling_add`.
            self.check_queued_sibling_add(&intent)?;
            return Ok(OutboundAdmission::Retain {
                group_id,
                intent,
                reason,
            });
        }

        if let SendQueuePolicy::RejectIfUnsettledOrStateChanged {
            expected_epoch,
            expected_confirmation_tag,
        } = queue_policy
        {
            let matches_snapshot = self.with_mls_group(&group_id, |current| {
                Ok(current.epoch().as_u64() == expected_epoch
                    && current.confirmation_tag() == &expected_confirmation_tag)
            })?;
            if !matches_snapshot {
                return Err(refused_transition(
                    "Unsettled",
                    "EnableAccountIdentityProofV3",
                    "group state changed before account identity proof v3 activation staged",
                ));
            }
        }

        Ok(OutboundAdmission::Prepare(intent))
    }

    pub(crate) fn do_queue_app_message(
        &mut self,
        group_id: GroupId,
        payload: Vec<u8>,
        only_to_members: Option<Vec<MemberId>>,
    ) -> Result<SendResult, EngineError> {
        let intent = SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members,
        };
        self.validate_send_acceptance(&intent)?;
        // Same retention boundary as `send`: a publication this client staged
        // holds the payload, every other non-`Stable` state refuses it.
        //
        // For the two terminal states this is defense in depth —
        // `validate_send_acceptance` above already refused them, `Unrecoverable`
        // through the durable halt sync (which consults the in-memory map first)
        // and `Disbanded` through the write-once tombstone written in the same
        // transaction that purges the queue. Re-checking the epoch state catches
        // a divergence between it and those durable markers rather than trusting
        // one of the two.
        if let Some(state) = self.epoch_manager.state(&group_id)
            && !state.is_stable()
            && !state.is_resolving_local_publish()
        {
            return Err(refused_transition(
                state.name(),
                "queue_app_message",
                "queue_app_message requires Stable or an unresolved local publish",
            ));
        }
        self.retain_outbound_intent(group_id, intent, OutboundQueueReason::ExplicitQueueRequest)
    }

    fn retain_outbound_intent(
        &mut self,
        group_id: GroupId,
        intent: SendIntent,
        reason: OutboundQueueReason,
    ) -> Result<SendResult, EngineError> {
        let queued = self.queue_outbound_intent(group_id, intent, 0)?;
        reason.trace();
        Ok(queued)
    }

    fn validate_send_acceptance(&mut self, intent: &SendIntent) -> Result<GroupId, EngineError> {
        let group_id = crate::audit_helpers::send_intent_group_id(intent);
        // A send targeting a seeded-but-unhydrated group promotes it first
        // (mdk#1161); a hydration failure quarantines it and falls through to
        // the gate below as UnknownGroup.
        let _ = self.ensure_hydrated(&group_id);
        // Quarantine gate: a group frozen by hydration quarantine must not
        // stage, queue, or publish anything — a confirm would set_stable and
        // silently un-quarantine it out of band (mdk#364).
        self.ensure_group_live(&group_id)?;
        if self.storage.disband_tombstone(&group_id)?.is_some()
            || self.has_reinit_tombstone(&group_id)?
        {
            if matches!(intent, SendIntent::RecoverMembers { .. }) {
                return Err(EngineError::NotAMember { group_id });
            }
            let from = if self.storage.disband_tombstone(&group_id)?.is_some() {
                "Disbanded"
            } else {
                "Reinitialized"
            };
            return Err(EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from,
                    to: crate::audit_helpers::send_intent_kind_str(intent),
                    reason: if from == "Disbanded" {
                        "Disbanded is terminal"
                    } else {
                        "Reinitialized is terminal"
                    },
                },
            ));
        }
        // Caller UpdateAppComponents must not mutate the engine-owned lifecycle
        // component (0x800c); refuse before queueing as well as on direct send.
        if let SendIntent::UpdateAppComponents { updates, .. } = intent
            && updates.iter().any(|update| {
                update.component_id == cgka_traits::app_components::GROUP_LIFECYCLE_COMPONENT_ID
            })
        {
            return Err(EngineError::Other(
                "group lifecycle component cannot be updated through UpdateAppComponents; \
                 use EnableDisbanding or Disband"
                    .into(),
            ));
        }
        // Disband has its own durable acceptance gates and intentionally
        // remains available while the ordinary send lifecycle is paused.
        if matches!(intent, SendIntent::Disband { .. }) {
            return Ok(group_id);
        }
        // Strict cutover freezes membership growth in legacy groups. Existing
        // members may continue messaging and applying other group changes, but
        // no add (including a re-add) may be staged or queued.
        // One record read serves this gate and the two terminal gates below.
        let group = self.stored_group_record(&group_id)?;
        if matches!(intent, SendIntent::RecoverMembers { .. })
            && group.as_ref().is_some_and(|group| group.is_terminal())
        {
            return Err(EngineError::NotAMember { group_id });
        }
        if self.new_protocol_profile == cgka_traits::group::ProtocolProfile::Current
            && matches!(
                intent,
                SendIntent::Invite { .. } | SendIntent::RecoverMembers { .. }
            )
        {
            // An Invite needs the record to read its profile; an unknown group
            // fails here with the storage error the direct read used to raise.
            let Some(group) = group.as_ref() else {
                return Err(EngineError::Storage(StorageError::NotFound));
            };
            if group.protocol_profile == cgka_traits::group::ProtocolProfile::Legacy {
                if matches!(intent, SendIntent::RecoverMembers { .. }) {
                    return Err(EngineError::GroupRecoverySourceMismatch { group_id });
                }
                return Err(refused_transition(
                    "LegacyProfile",
                    "Invite",
                    "strict cutover forbids adding members to legacy groups",
                ));
            }
        }
        // Terminal gate before queueing: a local copy marked removed (realized
        // self-eviction) must never accept or queue outbound work. Checked
        // again in `do_send_ready` so queued-intent drains for a copy removed
        // after queueing hit the same deterministic error. Disband reaches the
        // tombstone gate above first, so the message below stays accurate.
        self.check_outbound_copy(&group_id, group.as_ref(), intent)?;
        // Recovery replaces a leaf through an Add, but a device group admits
        // new leaves only through LinkDevice. Refuse permanently before any
        // settlement gate or transition to Preparing, as the source read does.
        if matches!(intent, SendIntent::RecoverMembers { .. })
            && group.is_some()
            && self.with_mls_group(
                &group_id,
                crate::app_components::group_requires_device_roster,
            )?
        {
            return Err(EngineError::GroupRecoverySourceMismatch { group_id });
        }
        if let Some(error) = self.pending_terminal_transition(&group_id, intent)? {
            if matches!(intent, SendIntent::RecoverMembers { .. }) {
                return Err(EngineError::GroupRecoveryUnsettled { group_id });
            }
            return Err(error);
        }
        if !matches!(
            intent,
            SendIntent::Leave { .. } | SendIntent::StepDownAndLeave { .. }
        ) && self.leave_in_progress(&group_id)?
        {
            if matches!(intent, SendIntent::RecoverMembers { .. }) {
                return Err(EngineError::GroupRecoveryUnsettled { group_id });
            }
            return Err(refused_transition(
                "Leaving",
                crate::audit_helpers::send_intent_kind_str(intent),
                "leave requested",
            ));
        }
        if matches!(intent, SendIntent::RecoverMembers { .. })
            && !self
                .epoch_manager
                .state(&group_id)
                .is_some_and(|state| state.is_stable())
        {
            return Err(EngineError::GroupRecoveryUnsettled { group_id });
        }
        // device-group.md, "Linking a device": a device joins the device
        // group only through `LinkDevice`. The sender rule in
        // `validate_own_commit` refuses every other own Commit that
        // adds a leaf there; this answers an Invite or a same-account Add
        // before anything is queued, with a reason that names it.
        let adds_devices = match intent {
            SendIntent::Invite { key_packages, .. } => !key_packages.is_empty(),
            SendIntent::AddOwnAccountDevices { siblings, .. } => !siblings.is_empty(),
            _ => false,
        };
        if adds_devices
            && group.is_some()
            && self.with_mls_group(
                &group_id,
                crate::app_components::group_requires_device_roster,
            )?
        {
            return Err(refused_transition(
                "DeviceGroup",
                crate::audit_helpers::send_intent_kind_str(intent),
                "a device joins the device group only through LinkDevice",
            ));
        }
        Ok(group_id)
    }

    /// When a background convergence slice that starts now must yield, on
    /// the monotonic clock.
    pub(crate) fn background_slice_deadline(&self) -> Duration {
        self.monotonic
            .elapsed()
            .saturating_add(Duration::from_millis(BACKGROUND_CONVERGENCE_BUDGET_MS))
    }

    pub(crate) fn advance_convergence_and_drain_queued(
        &mut self,
        group_id: &GroupId,
    ) -> Result<Vec<SendResult>, EngineError> {
        self.converge_and_drain_with_deadline(
            group_id,
            self.convergence_now_ms(),
            Some(self.background_slice_deadline()),
        )
    }

    /// Explicit-time drain: background work has a deterministic row allowance.
    /// Queued outbound preflight retains its separate foreground budget.
    pub fn converge_and_drain_queued_outbound_intents(
        &mut self,
        group_id: &GroupId,
        now_ms: u64,
    ) -> Result<Vec<SendResult>, EngineError> {
        self.converge_and_drain_with_deadline(group_id, now_ms, None)
    }

    fn converge_and_drain_with_deadline(
        &mut self,
        group_id: &GroupId,
        now_ms: u64,
        deadline: Option<Duration>,
    ) -> Result<Vec<SendResult>, EngineError> {
        if !self.prepare_convergence_input_advance(group_id)? {
            return Ok(Vec::new());
        }
        self.resume_unfinished_staging_cleanup(group_id)?;

        // This entry point belongs to background recovery even when output is
        // queued. Borrowing a send's four-row preflight allowance here makes
        // queued maintenance throttle the worker's entire deferred generation.
        // The generation/fairness barriers still settle before output drains;
        // each queued intent retains its foreground preflight below.
        let settled = self.advance_convergence_inputs_with_deadline(group_id, now_ms, deadline)?;
        if !settled {
            return Ok(Vec::new());
        }
        if let Some(result) = self.prepare_pending_disband(group_id)? {
            return Ok(vec![result]);
        }

        let queued = self.storage.list_queued_outbound_intents(group_id)?;
        let mut drained = Vec::new();
        let mut reservation = FairnessReservation::load(self, group_id, &queued)?;
        reservation.consume_if_dormant(self, group_id)?;
        reservation.observe_hold(self, &queued);
        // A persisted fairness slot orders one already-queued admin or
        // same-account evolution before automatic SelfRemove or
        // leave-maintenance mutation.
        if !reservation.is_available()
            && self.run_drain_maintenance(group_id, now_ms, LeaveGateCheck::Required)?
                != MaintenanceGate::Clear
        {
            return Ok(Vec::new());
        }
        let named = self.intents_named_by_stored_fanouts(group_id, &queued)?;
        for record in queued {
            // A regenerated intent the host has not yet confirmed or retired
            // is still the host's obligation: re-preparing it would publish
            // the same logical message twice (mdk#1472, mdk#2332).
            if self.queued_outbound_intent_in_flight(group_id, &record.id)
                || named.contains(&record.id)
            {
                continue;
            }
            if !reservation.permits(&record.intent) {
                continue;
            }
            if !reservation.is_available()
                && self.advance_foreground_inputs(group_id, now_ms)?
                    != AdvanceConvergenceStatus::Settled
            {
                break;
            }
            if !reservation.is_available()
                && self.run_drain_maintenance(group_id, now_ms, LeaveGateCheck::Required)?
                    != MaintenanceGate::Clear
            {
                break;
            }
            self.engine_metrics
                .note_queued_outbound_wait_ms(now_ms.saturating_sub(record.created_at_ms));
            let prepare_started = self.monotonic.elapsed();
            let prepared = self.do_send_ready_with_reissue_attempts(
                record.intent.clone(),
                record.reissue_attempts,
            );
            self.engine_metrics
                .note_outbound_wire_prepare_ms(self.elapsed_ms_since(prepare_started));
            let result = match prepared {
                Ok(result) => result,
                Err(error) => {
                    let held = match self.queued_preparation_failure(group_id, &error) {
                        QueuedPreparationFailure::RetireRefused => {
                            self.retire_refused_queued_intent(&record, &error)?;
                            None
                        }
                        QueuedPreparationFailure::Hold => Some(error),
                    };
                    if reservation.is_available() {
                        // The protocol grants one preparation attempt, not an
                        // indefinite reservation. Consume the slot and let
                        // retained inbound work proceed.
                        reservation.consume_attempt(self, group_id, false)?;
                        break;
                    }
                    if let Some(error) = held {
                        return Err(error);
                    }
                    continue;
                }
            };
            // The queued path bypasses the public send entry point. Record
            // preparation only once a real transport artifact exists, using
            // the same logical identity retained in the queued payload.
            if self.recorder.is_enabled()
                && let SendResult::ApplicationMessage {
                    group_id,
                    app_event_id,
                    ..
                } = &result
            {
                self.audit_group_with_context(
                    group_id,
                    marmot_forensics::AuditEventContext {
                        operation_id: Some(marmot_forensics::application_send_operation_id(
                            group_id.as_slice(),
                            app_event_id,
                        )),
                        ..Default::default()
                    },
                    crate::audit_helpers::send_outcome_event("app_message".into(), &result),
                );
            }
            // A prepared artifact is in flight. Publication settlement still
            // owns its durable row.
            let ends_pass = match &result {
                SendResult::ApplicationMessage { msg, .. } | SendResult::Proposal { msg } => {
                    self.queued_intent_by_message
                        .insert(msg.id.clone(), (record.group_id, record.id));
                    false
                }
                SendResult::GroupEvolution { pending, .. } => {
                    self.epoch_manager.link_queued_intent(*pending, record.id);
                    true
                }
                SendResult::NoChange { .. } => {
                    !self.retire_unchanged_queued_intent(group_id, &record.id)
                }
                // Recording an admin's leave already retired its queued row
                // in the request transaction.
                SendResult::LeaveRequested { .. }
                | SendResult::GroupCreated { .. }
                | SendResult::FoundingGroupCreated { .. }
                | SendResult::DisbandRequested { .. }
                | SendResult::Queued { .. } => false,
            };
            drained.push(result);
            if reservation.is_available() {
                reservation.consume_attempt(self, group_id, true)?;
                if self.has_unresolved_convergence_inputs(group_id)? {
                    break;
                }
            }
            if ends_pass {
                break;
            }
        }
        if reservation.consume_ungranted(self, group_id)? {
            // No already-queued admin or same-account intent was eligible for
            // the fairness attempt. Do not let unrelated app/leave/maintenance
            // work hold the next inbound generation indefinitely.
            if self.run_drain_maintenance(group_id, now_ms, LeaveGateCheck::DrainComplete)?
                == MaintenanceGate::StagedCommit
            {
                return Ok(drained);
            }
        }
        Ok(drained)
    }

    /// Whether the row is gone. If not, the pass has to end, so that the row
    /// goes first in the next drain too: sent after a later edit, it would undo
    /// that edit. Returning the error would hide other prepared output.
    fn retire_unchanged_queued_intent(
        &mut self,
        group_id: &GroupId,
        intent_id: &MessageId,
    ) -> bool {
        let retired = self
            .storage
            .delete_queued_outbound_intent(intent_id)
            .is_ok();
        if !retired {
            tracing::warn!(
                target: "cgka_engine::message_processor",
                method = "converge_and_drain_with_deadline",
                error_kind = "queued_no_change_retirement",
                "could not retire a queued intent that drained to no change"
            );
            self.schedule_pending_convergence_group(group_id);
        }
        retired
    }

    fn prepare_convergence_input_advance(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        // Advancing a seeded-but-unhydrated group promotes it first
        // (mdk#1161); a hydration failure quarantines it and the gate below
        // reports UnknownGroup.
        let _ = self.ensure_hydrated(group_id);
        // Quarantined groups vanish from every live surface; convergence and
        // queued-intent drains must not touch their state (mdk#364).
        self.ensure_group_live(group_id)?;
        // An advance can be invoked directly without session-open hydration.
        // Synchronize the durable halt before convergence or queued work can
        // run so restart never bypasses `Unrecoverable`.
        let group = self.stored_group_record(group_id)?;
        if self.sync_unrecoverable_halt_from_record(group_id, group.as_ref()) {
            return Ok(false);
        }
        // Terminal: a terminal copy must never publish, and the terminal-copy
        // gate in `do_send_ready` would turn every queued record into a
        // permanent drain error that the app retries forever. Discard the
        // queue, retire the deferred-peel backlog, and report nothing to
        // drain. This gate is also what keeps the sweep away from a *removed*
        // copy, which stays `Stable` — so it owes the retirement itself, and
        // it is the only recovery if a crash lands between a marker site's
        // record write and its own purge. The marker sites (realization,
        // commit-apply seam, convergence reorg, disband settle) purge both at
        // the moment the copy becomes terminal.
        if group.is_some_and(|group| group.is_terminal()) {
            self.discard_queued_outbound_intents_for_removed_group(group_id)?;
            return Ok(false);
        }
        Ok(self
            .epoch_manager
            .state(group_id)
            .is_none_or(EpochState::is_stable))
    }

    fn run_drain_maintenance(
        &mut self,
        group_id: &GroupId,
        now_ms: u64,
        leave_gate_check: LeaveGateCheck,
    ) -> Result<MaintenanceGate, EngineError> {
        if self.stage_due_self_remove_auto_commit(group_id, now_ms)? {
            return Ok(MaintenanceGate::StagedCommit);
        }
        if self.try_auto_repropose_leave_request(group_id) == LeaveRedrive::SteppedDown {
            return Ok(MaintenanceGate::StagedCommit);
        }
        if matches!(leave_gate_check, LeaveGateCheck::Required)
            && self.load_leave_request_state(group_id)?.is_some()
        {
            return Ok(MaintenanceGate::LeaveGated);
        }
        if self.stage_replay_rotation(group_id)? {
            return Ok(MaintenanceGate::StagedCommit);
        }
        Ok(MaintenanceGate::Clear)
    }

    fn consume_convergence_fairness_slot(&mut self, group_id: &GroupId) -> Result<(), EngineError> {
        if let Some(mut pass) = self.storage.convergence_pass(group_id)? {
            pass.fairness_slot_available = false;
            self.storage.put_convergence_pass(&pass)?;
        }
        // The reservation attempt is over (spec: "the scheduler proceeds").
        // Schedule the group so the next retained inbound generation opens on
        // the next runtime drain instead of one full scheduler cycle later.
        self.schedule_pending_convergence_group(group_id);
        Ok(())
    }

    fn outbound_queue_reason(
        &mut self,
        group_id: &GroupId,
        intent: &SendIntent,
    ) -> Result<Option<OutboundQueueReason>, EngineError> {
        if let Some(state) = self.epoch_manager.state(group_id)
            && !state.is_stable()
        {
            // A publication this client staged owes its exit to a transport
            // outcome and then a local merge, both of which can take minutes
            // when relays misbehave. Retain application payloads across that
            // window so a stalled group operation cannot make a user's message
            // vanish; the drain re-prepares them from whatever canonical state
            // the group lands on.
            //
            // Group-state intents keep the strict `Stable` requirement: a
            // second staged evolution has no epoch to apply to, and the
            // per-intent guards in `do_send_ready` report that as the illegal
            // transition it is. `Recovering` and the terminal states retain
            // nothing — see `EpochState::is_resolving_local_publish`.
            //
            // The terminal states never reach this branch: `do_send` runs
            // `validate_send_acceptance` first, and its durable halt and
            // tombstone gates already refused them. They are excluded here too
            // because `is_resolving_local_publish` does not match them — the
            // same shape as the `Stable`-only re-check in
            // `converge_and_drain_queued_outbound_intents`.
            return Ok((matches!(intent, SendIntent::AppMessage { .. })
                && state.is_resolving_local_publish())
            .then_some(OutboundQueueReason::ResolvingLocalPublish));
        }

        let now_ms = self.convergence_now_ms();
        // Authenticated convergence and every row not yet tested under the
        // current complete peel-context fingerprint are safety-critical even
        // when older outbound work is already queued. The retry path skips
        // rows whose durable fingerprint is unchanged, so an existing queue
        // still outranks historical-only maintenance without broadening that
        // exemption to newly arrived or changed-context rows.
        match self.advance_foreground_inputs(group_id, now_ms)? {
            AdvanceConvergenceStatus::Settled => {}
            AdvanceConvergenceStatus::Pending => {
                return Ok(Some(OutboundQueueReason::ConvergencePending));
            }
            AdvanceConvergenceStatus::ForegroundBudgetExhausted => {
                return Ok(Some(OutboundQueueReason::ForegroundBudgetExhausted));
            }
        }
        if matches!(intent, SendIntent::AppMessage { .. })
            && self.needs_replay_rotation(group_id)?
        {
            let queued = self.storage.list_queued_outbound_intents(group_id)?;
            if queued.len() >= MAX_QUEUED_OUTBOUND_INTENTS_PER_GROUP {
                return Err(EngineError::QueuedOutboundAtCapacity {
                    group_id: group_id.clone(),
                });
            }
            // An already-owned admin/same-account attempt still precedes
            // automatic maintenance. Its eventual Commit also changes epochs;
            // until confirmation no application may use the restored ratchet.
            // Epoch-pinned sends are refused, so leave their publication to
            // the scheduled drain instead of stranding effects on the error.
            if matches!(
                intent,
                SendIntent::AppMessage {
                    expected_epoch: None,
                    ..
                }
            ) && !FairnessReservation::load(self, group_id, &queued)?.is_available()
            {
                self.stage_replay_rotation(group_id)?;
            }
            self.schedule_pending_convergence_group(group_id);
            return Ok(Some(OutboundQueueReason::ReplayRotation));
        }
        if self.stage_due_self_remove_auto_commit(group_id, now_ms)? {
            return Ok(Some(OutboundQueueReason::SelfRemoveAutoCommit));
        }
        // A send never goes ahead of one queued earlier for the same group
        // (mdk#2842). Prepared now, an application message would take the
        // sender's next generation while the queued ones wait for the
        // scheduled drain, so their generations would run against send order.
        // A member reading the group's history in `created_at` order, which
        // is send order across seconds (not inside one, mdk#3036), would then
        // reach the drained messages first and could step that sender's
        // ratchet past its out-of-order window, losing the messages that went
        // ahead. A group change going ahead would apply before a message sent
        // ahead of it. So this send queues behind them, or is refused by the
        // intents that never queue, and the drain prepares all of them in
        // queue order.
        Ok(self
            .has_queued_intent_awaiting_preparation(group_id)?
            .then_some(OutboundQueueReason::EarlierIntentQueued))
    }

    /// Advance bounded foreground convergence before staging a standalone
    /// `ReInit` Commit. Returns `Ok(true)` once convergence is settled and no
    /// unresolved convergence inputs remain; `Ok(false)` while a pass or
    /// unresolved input still awaits resolution.
    pub(crate) fn preflight_convergence_for_staging(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        let now_ms = self.convergence_now_ms();
        Ok(
            self.advance_foreground_inputs(group_id, now_ms)? == AdvanceConvergenceStatus::Settled
                && !self.has_pending_convergence_inputs(group_id)?
                && self
                    .epoch_manager
                    .state(group_id)
                    .is_none_or(EpochState::is_stable),
        )
    }

    /// Whether an intent queued for `group_id` still waits for the drain to
    /// prepare it. One the drain prepared and the host has not yet confirmed
    /// or retried is in flight, not waiting: its generation is already taken.
    pub fn has_queued_intent_awaiting_preparation(
        &self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        let queued = self.storage.list_queued_outbound_intents(group_id)?;
        let named = self.intents_named_by_stored_fanouts(group_id, &queued)?;
        Ok(queued.iter().any(|record| {
            !self.queued_outbound_intent_in_flight(group_id, &record.id)
                && !named.contains(&record.id)
        }))
    }

    /// The queued intents a stored application-message or proposal fanout of
    /// this group names (mdk#2332). The fanout is the durable record that the
    /// intent was prepared and sent, so the intent is in flight until the
    /// fanout resolves and retires it, whatever this engine's memory holds:
    /// after a restart, a Welcome that made the group live without hydrating
    /// it, or a retirement that failed. Read only when some queued intent is
    /// not already in flight in memory.
    fn intents_named_by_stored_fanouts(
        &self,
        group_id: &GroupId,
        queued: &[QueuedOutboundIntent],
    ) -> Result<HashSet<MessageId>, EngineError> {
        if queued
            .iter()
            .all(|record| self.queued_outbound_intent_in_flight(group_id, &record.id))
        {
            return Ok(HashSet::new());
        }
        Ok(self
            .storage
            .list_outbound_fanouts_for_group(group_id)?
            .into_iter()
            .filter(|fanout| {
                matches!(
                    fanout.mls_state(),
                    cgka_traits::FanoutMlsState::NotApplicable
                )
            })
            .filter_map(|fanout| fanout.queued_intent_id().cloned())
            .collect())
    }

    /// Settle authenticated input and give current-fingerprint deferred rows
    /// their bounded foreground opportunity before regenerating queued output.
    /// Rows already tested under the unchanged fingerprint are skipped, so
    /// historical-only maintenance remains behind the queue.
    fn advance_foreground_inputs(
        &mut self,
        group_id: &GroupId,
        now_ms: u64,
    ) -> Result<AdvanceConvergenceStatus, EngineError> {
        let mut budget = ForegroundPeelBudget::new(
            self.foreground_deferred_peel_budget_ms,
            self.foreground_deferred_peel_rows,
        );
        self.advance_convergence_inputs_with_execution(
            group_id,
            now_ms,
            DeferredPeelExecution::Foreground(&mut budget),
        )
    }

    /// Whether a durable queued intent was already regenerated, in this
    /// process, into an artifact the host has not yet confirmed or retired.
    /// The association lives from regeneration until
    /// `confirm_regenerated_queued_intent`, `retry_regenerated_queued_intent`,
    /// `retire_drained_queued_intent`, or a publish rollback clears it. The
    /// drain also treats an intent a stored fanout names as in flight (see
    /// `intents_named_by_stored_fanouts`).
    fn queued_outbound_intent_in_flight(&self, group_id: &GroupId, intent_id: &MessageId) -> bool {
        self.queued_intent_by_message
            .values()
            .any(|(queued_group_id, queued_intent_id)| {
                queued_group_id == group_id && queued_intent_id == intent_id
            })
            || self
                .epoch_manager
                .publications_of(group_id)
                .any(|publication| publication.queued_intent.as_ref() == Some(intent_id))
    }

    pub(crate) fn schedule_pending_convergence_group(&mut self, group_id: &GroupId) {
        self.pending_convergence_groups.insert(group_id.clone());
    }

    /// Read the durable queued intent a regenerated artifact carries. The
    /// association is non-destructive: it stays readable until the host
    /// confirms or retries the intent, so a later drain can see the intent
    /// is still in flight and must not regenerate it again (mdk#1472).
    pub fn regenerated_queued_intent_for_message(
        &self,
        message_id: &MessageId,
    ) -> Option<(GroupId, MessageId)> {
        self.queued_intent_by_message.get(message_id).cloned()
    }

    pub fn confirm_regenerated_queued_intent(
        &mut self,
        intent_id: &MessageId,
    ) -> Result<(), EngineError> {
        self.storage.delete_queued_outbound_intent(intent_id)?;
        self.queued_intent_by_message
            .retain(|_, (_, queued_intent_id)| queued_intent_id != intent_id);
        self.epoch_manager.unlink_queued_intent(intent_id);
        Ok(())
    }

    /// Retire the queued intent a drained application message or proposal
    /// was prepared from, once the event resolved: a relay accepted it, or
    /// every relay refused it for good (mdk#2332). The event's fanout names
    /// the intent, and later passes over it retire it again, so an intent
    /// already retired counts as retired.
    pub fn retire_drained_queued_intent(
        &mut self,
        group_id: &GroupId,
        intent_id: &MessageId,
    ) -> Result<(), EngineError> {
        if self.is_queued_outbound_intent(group_id, intent_id)? {
            self.storage.delete_queued_outbound_intent(intent_id)?;
        }
        self.queued_intent_by_message
            .retain(|_, (_, queued_intent_id)| queued_intent_id != intent_id);
        Ok(())
    }

    /// Re-arm a regenerated intent whose publication reached no endpoint.
    /// Clearing the in-flight association lets the next drain regenerate a
    /// fresh artifact; the durable intent row is untouched.
    pub fn retry_regenerated_queued_intent(&mut self, group_id: &GroupId, intent_id: &MessageId) {
        self.queued_intent_by_message
            .retain(|_, (_, queued_intent_id)| queued_intent_id != intent_id);
        self.epoch_manager.unlink_queued_intent(intent_id);
        self.schedule_pending_convergence_group(group_id);
    }

    pub(crate) fn schedule_self_remove_auto_commit(
        &mut self,
        group_id: &GroupId,
        proposal_id: &MessageId,
        source_epoch: EpochId,
        now_ms: u64,
    ) -> Result<(), EngineError> {
        if self.load_leave_request_state(group_id)?.is_some() {
            return Ok(());
        }
        self.insert_self_remove_auto_commit_schedule(group_id, proposal_id, source_epoch, now_ms);
        Ok(())
    }

    /// [`Self::schedule_self_remove_auto_commit`] for a caller that already
    /// knows this account holds no leave request. Infallible, so it can run
    /// after a durable step.
    fn insert_self_remove_auto_commit_schedule(
        &mut self,
        group_id: &GroupId,
        proposal_id: &MessageId,
        source_epoch: EpochId,
        now_ms: u64,
    ) {
        let due_at_ms =
            now_ms.saturating_add(self.self_remove_auto_commit_jitter_ms(group_id, proposal_id));
        if self
            .scheduled_self_remove_auto_commits
            .get(proposal_id)
            .is_none_or(|existing| existing.due_at_ms > due_at_ms)
        {
            let scheduled = ScheduledSelfRemoveAutoCommit {
                group_id: group_id.clone(),
                proposal_id: proposal_id.clone(),
                source_epoch,
                due_at_ms,
            };
            self.scheduled_self_remove_auto_commits
                .insert(proposal_id.clone(), scheduled);
        }
        self.schedule_pending_convergence_group(group_id);
    }

    pub(crate) fn drop_self_remove_auto_commit_schedules_for_group(&mut self, group_id: &GroupId) {
        self.scheduled_self_remove_auto_commits
            .retain(|_, scheduled| &scheduled.group_id != group_id);
    }

    /// [`Self::insert_self_remove_auto_commit_schedule`] for all of `proposals`.
    pub(crate) fn insert_self_remove_auto_commit_schedules(
        &mut self,
        group_id: &GroupId,
        proposals: &[MessageId],
        source_epoch: EpochId,
    ) {
        let now_ms = self.convergence_now_ms();
        for proposal_id in proposals {
            self.insert_self_remove_auto_commit_schedule(
                group_id,
                proposal_id,
                source_epoch,
                now_ms,
            );
        }
    }

    /// The proposals whose SelfRemove auto-commit a publish rollback to
    /// `source_epoch` has to schedule again. None while this account is
    /// itself leaving.
    pub(crate) fn self_remove_auto_commits_to_restore(
        &mut self,
        group_id: &GroupId,
        source_epoch: EpochId,
    ) -> Result<Vec<MessageId>, EngineError> {
        if self.load_leave_request_state(group_id)?.is_some() {
            return Ok(Vec::new());
        }
        let records = self.storage.list_messages(group_id, source_epoch)?;
        Ok(self_remove_auto_commit_candidates(&records, source_epoch))
    }

    /// Rebuild the in-memory jitter edges for durable current-epoch proposal
    /// rows. Replay performs the authenticated SelfRemove/type/authorization
    /// checks before staging; this scan only restores wakeups lost at restart.
    /// It takes an already-fetched horizon-scoped record list, so session-open
    /// hydration can share one
    /// [`cgka_traits::storage::MessageStorage::load_group_hydration_messages`]
    /// read across every work-detection pass (mdk#1161, mdk#4517).
    pub(crate) fn restore_self_remove_auto_commit_schedules_in_records(
        &mut self,
        group_id: &GroupId,
        source_epoch: EpochId,
        now_ms: u64,
        records: &[MessageRecord],
    ) -> Result<bool, EngineError> {
        let proposals = self_remove_auto_commit_candidates(records, source_epoch);
        for proposal_id in &proposals {
            self.schedule_self_remove_auto_commit(group_id, proposal_id, source_epoch, now_ms)?;
        }
        Ok(!proposals.is_empty())
    }

    fn self_remove_auto_commit_jitter_ms(
        &self,
        group_id: &GroupId,
        proposal_id: &MessageId,
    ) -> u64 {
        let mut hasher = Sha256::new();
        hasher.update(b"marmot-selfremove-auto-commit-jitter/v1");
        hasher.update(self.identity.self_id().as_slice());
        hasher.update(group_id.as_slice());
        hasher.update(proposal_id.as_slice());
        let digest = hasher.finalize();
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&digest[..8]);
        SELF_REMOVE_AUTO_COMMIT_JITTER_MIN_MS
            + (u64::from_be_bytes(bytes) % (SELF_REMOVE_AUTO_COMMIT_JITTER_SPAN_MS + 1))
    }

    /// Drive stored OpenMLS inputs to stability, retrying raw transport
    /// records after each stable branch selection. This is the branch-aware
    /// path for future-epoch application messages and deeper branch commits:
    /// opaque transport bytes do not participate in canonicalization until a
    /// selected branch gives the peeler the epoch context needed to unwrap
    /// them.
    pub fn advance_convergence_inputs(&mut self, group_id: &GroupId) -> Result<bool, EngineError> {
        if !self.prepare_convergence_input_advance(group_id)? {
            return Ok(false);
        }
        let now_ms = self.convergence_now_ms();
        self.advance_convergence_inputs_with_deadline(
            group_id,
            now_ms,
            Some(self.background_slice_deadline()),
        )
    }

    /// Drive stored OpenMLS inputs to stability at an explicit monotonic time.
    ///
    /// This lower-level form is used by deterministic harnesses. Hosts should
    /// normally call [`Self::advance_convergence_inputs`] so the engine owns
    /// the convergence clock and applies its cooperative time budget. This
    /// form shares the same row allowance but never consults elapsed time:
    /// `false` leaves durable work for a later deterministic tick.
    pub fn advance_convergence_inputs_until_settled(
        &mut self,
        group_id: &GroupId,
        now_ms: u64,
    ) -> Result<bool, EngineError> {
        self.advance_convergence_inputs_with_deadline(group_id, now_ms, None)
    }

    fn advance_convergence_inputs_with_deadline(
        &mut self,
        group_id: &GroupId,
        now_ms: u64,
        deadline: Option<Duration>,
    ) -> Result<bool, EngineError> {
        let mut execution = DeferredPeelExecution::Background {
            deadline,
            rows_remaining: MAX_DEFERRED_ROWS_PER_SWEEP,
        };
        if !self.retry_pending_confirmation_replay(group_id, &mut execution)? {
            return Ok(false);
        }
        Ok(matches!(
            self.advance_convergence_inputs_with_execution(group_id, now_ms, execution)?,
            AdvanceConvergenceStatus::Settled
        ))
    }

    /// Retry raw input whose replay failed after confirmation, rollback, or join.
    /// Background drain and inputs-only entry points share this before later work; the
    /// terminal/pending gates still own whether the retained input may run.
    fn retry_pending_confirmation_replay(
        &mut self,
        group_id: &GroupId,
        execution: &mut DeferredPeelExecution<'_>,
    ) -> Result<bool, EngineError> {
        if !self.pending_confirmation_replays.contains(group_id) {
            return Ok(true);
        }
        if !self.prepare_convergence_input_advance(group_id)? {
            return Ok(false);
        }
        match self.replay_buffered_messages_with_execution(group_id, Some(execution)) {
            Ok(true) => {}
            Ok(false) => {
                self.schedule_pending_convergence_group(group_id);
                return Ok(false);
            }
            Err(error) => {
                self.schedule_pending_convergence_group(group_id);
                return Err(error);
            }
        }
        self.pending_confirmation_replays.remove(group_id);
        // Replayed input can terminate the copy or stage a new publish.
        self.prepare_convergence_input_advance(group_id)
    }

    fn advance_convergence_inputs_with_execution(
        &mut self,
        group_id: &GroupId,
        now_ms: u64,
        mut execution: DeferredPeelExecution<'_>,
    ) -> Result<AdvanceConvergenceStatus, EngineError> {
        let record_outbound_phases = matches!(&execution, DeferredPeelExecution::Foreground(_));
        // Promote a seeded-but-unhydrated group before reading its stored
        // inputs (mdk#1161). A failed promotion quarantines the group and
        // MUST propagate — continuing would read convergence state for a
        // group validation just rejected and could report it settled.
        // Already-quarantined groups keep their pre-existing semantics
        // (`ensure_hydrated` no-ops; converge reports the blocked run).
        self.ensure_hydrated(group_id)?;
        let initial_epoch = self.live_group_record(group_id)?.epoch;
        let yield_for_transport_redelivery = self
            .deferred_peel
            .get(group_id)
            .is_some_and(|state| state.yield_for_transport_redelivery);
        for _ in 0..MAX_CONVERGENCE_REPROCESSING_PASSES {
            if matches!(execution, DeferredPeelExecution::Background { .. })
                && execution.exhausted(self.monotonic.elapsed())
            {
                self.schedule_pending_convergence_group(group_id);
                return Ok(AdvanceConvergenceStatus::Pending);
            }
            // A background quantum must return to transport admission after
            // advancing the epoch. Capacity-refused input is still owned by
            // the transport: sweeping the admitted suffix all the way to its
            // tip can prune the context needed by that missing prefix before
            // the caller gets another opportunity to redeliver it.
            if yield_for_transport_redelivery
                && matches!(execution, DeferredPeelExecution::Background { .. })
                && self.live_group_record(group_id)?.epoch != initial_epoch
            {
                self.schedule_pending_convergence_group(group_id);
                return Ok(AdvanceConvergenceStatus::Pending);
            }
            let peel_generation_active = self.storage.deferred_peel_generation(group_id)?.is_some();
            // On a contested commit graph, an unattempted `PeelDeferred` row
            // can carry a rival commit or app witness that swings branch
            // selection (for example, letting a witnessed `SelfUpdate` beat an
            // un-witnessed `RemoveMembers`). Run the deferred-peel sweep
            // before converging so selection sees those witnesses instead of
            // freezing on a blind prefix and permanently removing this device.
            let converge_first = self.has_unresolved_convergence_inputs(group_id)?
                && !peel_generation_active
                && !self.has_unattempted_contested_deferred_peels(group_id)?;
            if converge_first {
                let convergence_started = self.monotonic.elapsed();
                let result = self
                    .converge_stored_openmls_messages_with_deadline(
                        group_id,
                        crate::convergence_clock::ConvergenceTime {
                            monotonic_ms: now_ms,
                            wall_ms: self.convergence_now().wall_ms,
                        },
                        execution.replay_deadline(),
                    )
                    .map_err(|e| EngineError::Backend(format!("converge inputs: {e}")))?;
                if record_outbound_phases {
                    self.engine_metrics.note_outbound_required_convergence_ms(
                        self.elapsed_ms_since(convergence_started),
                    );
                }
                if result.convergence_status != crate::canonicalization::ConvergenceStatus::Settled
                {
                    return Ok(AdvanceConvergenceStatus::Pending);
                }
            }

            execution.start_phase(self.monotonic.elapsed());
            let peel = self.retry_deferred_peels_with_execution(group_id, &mut execution);
            execution.finish_phase(self.monotonic.elapsed());
            let peel = peel?;
            if peel.status == DeferredPeelWorkStatus::BudgetExhausted {
                self.schedule_pending_convergence_group(group_id);
                return Ok(if record_outbound_phases {
                    AdvanceConvergenceStatus::ForegroundBudgetExhausted
                } else {
                    AdvanceConvergenceStatus::Pending
                });
            }
            if converge_first {
                // A completed frozen batch grants one queued user intent before
                // an inbound-only follow-up pass. Retry one deferred-peel sweep
                // first so newly available canonical context is visible. Return
                // to the drain only when that durable slot actually exists.
                let fairness_slot_available =
                    self.storage
                        .convergence_pass(group_id)?
                        .is_some_and(|pass| {
                            pass.phase == cgka_traits::ConvergencePassPhase::Completed
                                && pass.fairness_slot_available
                        });
                if fairness_slot_available && peel.status == DeferredPeelWorkStatus::Complete {
                    return Ok(AdvanceConvergenceStatus::Settled);
                }
            } else if peel.status == DeferredPeelWorkStatus::Complete
                && !self.has_unresolved_convergence_inputs(group_id)?
                && self.storage.deferred_peel_generation(group_id)?.is_none()
            {
                return self.drain_canonical_applications(group_id, &mut execution);
            }
        }

        Ok(AdvanceConvergenceStatus::Pending)
    }

    pub(crate) fn has_unresolved_convergence_inputs(
        &self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        if self.has_unresolved_non_record_convergence_state(group_id)? {
            return Ok(true);
        }
        let group = match self.live_group_record(group_id) {
            Ok(group) => group,
            // A quarantined group's record is refused, and like a group with
            // no record it has no input this device can resolve until it
            // returns.
            Err(EngineError::Storage(StorageError::NotFound) | EngineError::UnknownGroup(_)) => {
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        let (anchor, ceiling) = self.convergence_gate_horizon(&group);
        // Indexed fast path: `any_gating_convergence_input` can only report a
        // gate when some retained row is in an outbound-gating state
        // (`ClassifiedConvergenceInput::can_gate_outbound`). This runs on
        // every send, so answer the common no-gating-work case with one
        // existence probe instead of listing and decoding the group's whole
        // retained window.
        if !self.storage.has_messages_in_states(
            group_id,
            &crate::convergence_input::OUTBOUND_GATING_STATES,
            EpochId(anchor),
        )? {
            return Ok(false);
        }
        // A delivered application neither gates nor adds a commit edge, so
        // storage need not hand back the group's delivered history.
        let records = self.storage.list_openmls_messages_in_states(
            group_id,
            &GATE_CLASSIFIER_STATES,
            EpochId(anchor),
            OpenMlsContentFilter::WithoutProcessedApplications,
        )?;
        Ok(self.any_gating_convergence_input(anchor, ceiling, &records))
    }

    pub(crate) fn has_unresolved_non_record_convergence_state(
        &self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        if let Some(pass) = self.storage.convergence_pass(group_id)?
            && pass.is_active()
            && self.convergence_pass_gates_outbound(&pass)
        {
            return Ok(true);
        }
        Ok(self.disband_candidate_pending(group_id)? || self.reinit_candidate_pending(group_id)?)
    }

    /// The convergence horizon is bounded on BOTH sides (mdk#736). The past
    /// side (`anchor`) drops inputs older than the retained-anchor window.
    /// The future side (`ceiling`) is symmetric: a convergence input more
    /// than `max_rewind_commits` epochs ahead of the current tip cannot chain
    /// from the tip yet (the candidate-path BFS in `openmls_projection` only
    /// extends `source_epoch == tip_epoch`), so it is not *resolvable
    /// convergence work* and must not gate outbound sends. Without the
    /// ceiling, a single member could forge one far-future-epoch (e.g. 2^63)
    /// plaintext message whose buffered `Created` row is never materialized
    /// and never given a terminal disposition, permanently gating every send
    /// for the whole group. The row is left in storage (not dropped here), so
    /// it gates again correctly once the tip advances into `[anchor, ceiling]`.
    pub(crate) fn convergence_gate_horizon(&self, group: &cgka_traits::group::Group) -> (u64, u64) {
        let rewind = self.convergence_policy.convergence.max_rewind_commits;
        (
            crate::openmls_projection::effective_retained_anchor_epoch(
                group,
                group.epoch.0.saturating_sub(rewind),
            ),
            group.epoch.0.saturating_add(rewind),
        )
    }

    pub(crate) fn any_gating_convergence_input(
        &self,
        anchor: u64,
        ceiling: u64,
        records: &[MessageRecord],
    ) -> bool {
        let mut skipped_non_resolvable: usize = 0;
        let mut classified = Vec::new();
        for record in records {
            // Below the anchor: callers fetching from `anchor` never produce
            // such rows; callers that clamp the scan floor to `group.epoch`
            // (or pass a wider slice) filter here instead.
            if record.epoch.0 < anchor {
                continue;
            }
            // Defensively filter if a caller passes a slice that was not
            // pre-filtered to `GATE_CLASSIFIER_STATES`.
            if !GATE_CLASSIFIER_STATES.contains(&record.state) {
                continue;
            }
            // Fail OPEN, not closed (mdk#736): a row we cannot decode, is not an
            // openmls-wire payload, or cannot be projected is NOT resolvable
            // convergence work — treating it as "unresolved" would let a single
            // corrupt/garbage row permanently gate sends with no recovery path.
            // Such a row simply does not contribute to the send gate; the
            // convergence horizon (`openmls_projection`) is responsible for
            // assigning it a terminal disposition. Count the skips so sustained
            // abuse (an insider spraying undecodable rows) is visible in audits
            // without spamming a log line per row (mdk#752 review).
            let Some((_message, projection)) = decode_openmls_wire_projection(&record.payload)
            else {
                skipped_non_resolvable += 1;
                continue;
            };
            // Beyond the convergence horizon on either side: unreachable from
            // the current copy's history or tip, so not gating work.
            let Some(source_epoch) = projection.source_epoch else {
                skipped_non_resolvable += 1;
                continue;
            };
            if source_epoch < anchor || source_epoch > ceiling {
                continue;
            }
            let Some(input) = ClassifiedConvergenceInput::from_projection(
                projection.kind,
                source_epoch,
                record.state,
                projection.message_digest,
            ) else {
                continue;
            };
            classified.push(input);
        }
        let context = ConvergenceInputContext::from_inputs(classified.iter().copied());
        // An unresolved commit always gates because it can advance or replace
        // canonical state. An application message gates only when retained
        // competing commit edges make it a potential branch-selection witness;
        // unresolved delivery by itself does not make group state ambiguous.
        // Proposals remain dependencies and do not gate independently.
        if classified
            .into_iter()
            .any(|input| context.gates_outbound(input))
        {
            return true;
        }
        // Reached only when nothing gates: surface any fail-open skips so an
        // insider spraying undecodable rows (which no longer wedges the gate but
        // still costs a scan) is visible in forensic audits. Aggregate count
        // only — no ids, epochs, or payloads (observability privacy invariant).
        if skipped_non_resolvable > 0 {
            tracing::debug!(
                target: "cgka_engine::message_processor",
                method = "has_unresolved_convergence_inputs",
                skipped_non_resolvable,
                "skipped non-resolvable convergence rows (fail-open)"
            );
        }
        false
    }

    /// Branch-ambiguity safety gate shared with outbound admission. Canonical
    /// application backlog is independent background work, reported through
    /// `prepare_convergence_cutoff_delay_ms` and the hydration wake queue.
    pub fn has_pending_convergence_inputs(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        self.has_unresolved_convergence_inputs(group_id)
    }

    /// Milliseconds until the earliest scheduled SelfRemove auto-commit for
    /// this group is due: `Some(0)` once it is due, `None` when nothing is
    /// scheduled or the group cannot stage one right now (quarantined,
    /// unhydrated, removed, epoch not `Stable`, or this device is itself leaving).
    ///
    /// Runtime schedulers must keep a wakeup armed while this is `Some`, but
    /// only use this deadline when no active convergence pass or outbound
    /// publication retry blocks staging new work. The schedule is in-memory
    /// engine state rather than a convergence input, so
    /// a group whose only pending work is a peer's leave otherwise reads as
    /// idle, and the removal waits for an unrelated commit to run convergence
    /// (mdk#1736). A convergence advance or an outbound send that reaches the
    /// due schedule stages the commit.
    pub fn scheduled_self_remove_auto_commit_delay_ms(
        &mut self,
        group_id: &GroupId,
    ) -> Result<Option<u64>, EngineError> {
        if self.quarantined_reason(group_id).is_some()
            || self.unhydrated_groups.contains(group_id)
            || self
                .epoch_manager
                .state(group_id)
                .is_some_and(|state| !state.is_stable())
            || self.load_leave_request_state(group_id)?.is_some()
        {
            return Ok(None);
        }
        let now_ms = self.convergence_now_ms();
        let delay = self
            .scheduled_self_remove_auto_commits
            .values()
            .filter(|scheduled| &scheduled.group_id == group_id)
            .map(|scheduled| scheduled.due_at_ms.saturating_sub(now_ms))
            .min();
        if delay.is_some()
            && self
                .stored_group_record(group_id)?
                .is_none_or(|group| group.is_terminal())
        {
            // Input-only convergence can realize our eviction while fanout
            // blocks the outbound drain. Removed copies exit that drain before
            // maintenance, so a stale timer would otherwise stay due forever.
            self.drop_self_remove_auto_commit_schedules_for_group(group_id);
            return Ok(None);
        }
        Ok(delay)
    }

    /// Whether this intent is still queued for the group: not yet retired.
    pub fn is_queued_outbound_intent(
        &self,
        group_id: &GroupId,
        intent_id: &MessageId,
    ) -> Result<bool, EngineError> {
        Ok(self
            .storage
            .list_queued_outbound_intents(group_id)?
            .iter()
            .any(|record| &record.id == intent_id))
    }

    /// Whether durable queued outbound intents exist for this group. Runtime
    /// schedulers must keep a wakeup armed while any remain: the scheduled
    /// drain is what regenerates and publishes them (and, on an inactive
    /// transport, what triggers reactivation).
    pub fn has_queued_outbound_intents(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        Ok(!self
            .storage
            .list_queued_outbound_intents(group_id)?
            .is_empty())
    }

    /// Whether this group's durable leave request owes its next step: a fresh
    /// step-down or a SelfRemove the drain would stage now (see
    /// `next_leave_step`). Runtime schedulers must keep a wakeup armed while
    /// this holds. The request is neither a queued outbound intent nor a
    /// convergence input, so once the step-down a leave staged has merged, a
    /// quiet group otherwise reads as idle and its SelfRemove is never sent.
    /// A stored blocked marker the selected branch no longer matches is owed
    /// too, so a marker write that failed is retried rather than left stale.
    pub fn leave_redrive_owed(&mut self, group_id: &GroupId) -> Result<bool, EngineError> {
        if self.quarantined_reason(group_id).is_some() || self.unhydrated_groups.contains(group_id)
        {
            return Ok(false);
        }
        let Some(request) = self.load_leave_request_state(group_id)? else {
            return Ok(false);
        };
        if let Some(state) = self.epoch_manager.state(group_id)
            && !state.is_stable()
        {
            return Ok(false);
        }
        let Some(group) = self.stored_group_record(group_id)? else {
            return Ok(false);
        };
        if !crate::identity::local_copy_is_member(&group, self.identity.self_id()) {
            return Ok(false);
        }
        let step = self.next_leave_step(group_id, &request, group.epoch)?;
        Ok(step.is_owed() || request.blocked != step.blocked())
    }

    /// Why this group's durable leave request is blocked, as the leave
    /// re-drive last recorded it (see `next_leave_step`). `None` when there is
    /// no leave request or it can still move forward. Hosts show a blocked
    /// leave with a Cancel action instead of as leaving. A quarantined group
    /// reads as `UnknownGroup` and a seeded one as `GroupNotHydrated`, as on
    /// every group-state accessor.
    pub fn leave_blocked(
        &mut self,
        group_id: &GroupId,
    ) -> Result<Option<LeaveBlockReason>, EngineError> {
        self.ensure_group_live(group_id)?;
        Ok(self
            .load_leave_request_state(group_id)?
            .and_then(|request| request.blocked))
    }

    /// Cancel a blocked leave, on this device only (member-departure.md,
    /// "Behavior"). Allowed only while the selected branch makes this
    /// account the last active admin on a `Stable`, settled group (no
    /// unresolved convergence input), re-checked here rather than read from
    /// the stored marker. On that state no member can commit a SelfRemove of
    /// this account: an admin's SelfRemove is never authorized. So clearing
    /// the request is true, and the account is its last admin again. Any
    /// other state is refused with `LeaveNotBlocked`. Cancel withdraws
    /// nothing already published: a later selected branch that removes the
    /// account still applies. A shared Decline is left as it is.
    ///
    /// Every read comes before the one durable step, clearing the request,
    /// so a failed Cancel changes nothing and can be retried.
    pub fn cancel_leave(&mut self, group_id: &GroupId) -> Result<(), EngineError> {
        let _ = self.ensure_hydrated(group_id);
        self.ensure_group_live(group_id)?;
        let not_blocked = || EngineError::LeaveNotBlocked {
            group_id: group_id.clone(),
        };
        let Some(request) = self.load_leave_request_state(group_id)? else {
            return Err(not_blocked());
        };
        if let Some(state) = self.epoch_manager.state(group_id)
            && !state.is_stable()
        {
            return Err(not_blocked());
        }
        if self.has_pending_convergence_inputs(group_id)? {
            return Err(not_blocked());
        }
        let Some(group) = self.stored_group_record(group_id)? else {
            return Err(not_blocked());
        };
        if !crate::identity::local_copy_is_member(&group, self.identity.self_id())
            || self
                .next_leave_step(group_id, &request, group.epoch)?
                .blocked()
                .is_none()
        {
            return Err(not_blocked());
        }
        // A leaving account drops its auto-commit schedules for other
        // members' SelfRemoves; restore them as hydration would, so a co-admin
        // that left meanwhile is not left waiting on this account.
        let records = self.storage.list_messages(group_id, group.epoch)?;
        let proposals = self_remove_auto_commit_candidates(&records, group.epoch);
        self.clear_leave_request_state(group_id)?;
        self.insert_self_remove_auto_commit_schedules(group_id, &proposals, group.epoch);
        tracing::info!(
            target: "cgka_engine::leave_request",
            method = "cancel_leave",
            "blocked leave request cancelled"
        );
        Ok(())
    }

    fn note_foreground_deferred_phase(
        &mut self,
        started: Duration,
        budget_ms: Option<u64>,
        rows_attempted: usize,
        backlog: usize,
        outcome: crate::engine_metrics::DeferredPeelMetricOutcome,
    ) {
        tracing::debug!(
            target: "cgka_engine::message_processor",
            method = "retry_deferred_peels",
            phase = "slice_complete",
            foreground = budget_ms.is_some(),
            rows_attempted = rows_attempted as u64,
            backlog = backlog as u64,
            duration_ms = self.elapsed_ms_since(started),
            outcome = ?outcome,
            "deferred-peel slice outcome"
        );
        if let Some(budget_ms) = budget_ms {
            self.engine_metrics.note_outbound_deferred_peel(
                self.elapsed_ms_since(started),
                rows_attempted,
                backlog,
                outcome,
                Some(budget_ms),
            );
        }
    }

    /// Re-attempt retained `PeelDeferred` rows in a scheduler/background
    /// slice. Foreground outbound preflight uses the same lifecycle through
    /// [`Self::retry_deferred_peels_with_execution`] with the stricter
    /// 250 ms/four-attempt budget (mdk#1176).
    pub fn retry_deferred_peels(&mut self, group_id: &GroupId) -> Result<usize, EngineError> {
        let mut execution = DeferredPeelExecution::Background {
            deadline: None,
            rows_remaining: MAX_DEFERRED_ROWS_PER_SWEEP,
        };
        Ok(self
            .retry_deferred_peels_with_execution(group_id, &mut execution)?
            .progressed)
    }

    /// Whether the deferred-peel sweep refuses to enter this group for a
    /// reason that outlives the sweep attempt.
    ///
    /// Two reasons, both durable and both needing an explicit repair before a
    /// sweep can ever run again:
    ///
    /// - A hydration quarantine leaves no `epoch_manager` entry at all, so the
    ///   `Stable` gate below would fall through and re-ingest retained rows
    ///   against the very state validation rejected (mdk#364). The rows replay
    ///   once repair clears the quarantine.
    /// - A durable `Unrecoverable` halt freezes the group until an
    ///   authenticated repair Welcome, and the `Stable` gate refuses it for as
    ///   long as the halt lasts.
    ///
    /// Rows retained behind either gate are parked, not queued, which is why
    /// [`DeferredPeelAccountState::bytes`] leaves them out of the account
    /// total. Transient non-`Stable` states are deliberately excluded: they
    /// resolve on their own, so their rows really are awaiting a sweep.
    ///
    /// Deliberately reads only the in-memory state the sweep itself reads, so
    /// the prediction and the refusal cannot disagree. The two legs reach that
    /// state differently, and only the halt is settled before ingest:
    ///
    /// - a durable `Unrecoverable` halt is restored into the epoch map by the
    ///   session-open cheap pass (`Engine::hydrate_stable_groups_from_storage`),
    ///   with [`Self::sync_unrecoverable_halt_from_record`] as the syncing form
    ///   for paths that run without it;
    /// - a hydration quarantine is established only inside per-group hydration,
    ///   which under `defer_group_hydration` can run after the account
    ///   reconstruction. `Engine::enter_hydration_quarantine` moves the group's
    ///   bytes out of the account total at that moment (and
    ///   `leave_hydration_quarantine` back in), so the ordering cannot change
    ///   the total.
    pub(crate) fn deferred_peel_sweep_is_blocked(&self, group_id: &GroupId) -> bool {
        self.quarantined_groups.contains_key(group_id)
            || self.epoch_manager.is_unrecoverable(group_id)
    }

    fn retry_deferred_peels_with_execution(
        &mut self,
        group_id: &GroupId,
        execution: &mut DeferredPeelExecution<'_>,
    ) -> Result<DeferredPeelWorkResult, EngineError> {
        let sweep_started = self.monotonic.elapsed();
        // The background deadline is cooperative: a started row always finishes.
        // Give a slice that started with available time the same guarantee when
        // its synchronous preparation uses the quantum. Otherwise a slow storage
        // read repeats forever without ever reaching one durable row attempt.
        // Foreground preflight and already-expired slices retain strict checks.
        let mut finish_one_background_row =
            matches!(execution, DeferredPeelExecution::Background { .. })
                && !execution.exhausted(self.monotonic.elapsed());
        self.engine_metrics.note_deferred_peel_sweep();
        let foreground_budget_ms = match execution {
            DeferredPeelExecution::Foreground(budget) => Some(budget.budget_ms),
            DeferredPeelExecution::Background { .. } => None,
        };
        use crate::engine_metrics::DeferredPeelMetricOutcome as Outcome;
        let tracked_backlog = |engine: &Self, page_len: usize| {
            let tracked = engine
                .deferred_peel
                .get(group_id)
                .map_or(0, |state| state.deferred_rows);
            if foreground_budget_ms.is_some() && !engine.deferred_peel_account.counted {
                engine
                    .storage
                    .count_deferred_messages(group_id)
                    .unwrap_or(tracked)
                    .max(tracked)
                    .max(page_len)
            } else {
                tracked.max(page_len)
            }
        };
        let note = |engine: &mut Self, attempted, page_len, outcome| -> usize {
            let backlog = tracked_backlog(engine, page_len);
            engine.note_foreground_deferred_phase(
                sweep_started,
                foreground_budget_ms,
                attempted,
                backlog,
                outcome,
            );
            backlog
        };
        let exhausted = |engine: &mut Self, page_len| {
            note(engine, 0, page_len, Outcome::BudgetExhausted);
            DeferredPeelWorkResult {
                status: DeferredPeelWorkStatus::BudgetExhausted,
                progressed: 0,
            }
        };
        let normalization_pending_exit = |engine: &mut Self, page_len, is_exhausted| {
            engine.schedule_pending_convergence_group(group_id);
            if foreground_budget_ms.is_some() && is_exhausted {
                return exhausted(engine, page_len);
            }
            note(engine, 0, page_len, Outcome::NormalizationPending);
            DeferredPeelWorkResult {
                status: DeferredPeelWorkStatus::Pending,
                progressed: 0,
            }
        };
        let status_for = |incomplete: bool| {
            if !incomplete {
                DeferredPeelWorkStatus::Complete
            } else if foreground_budget_ms.is_some() {
                DeferredPeelWorkStatus::BudgetExhausted
            } else {
                DeferredPeelWorkStatus::Pending
            }
        };
        let note_finished = |engine: &mut Self, attempted, backlog, status| -> usize {
            let outcome = if status == DeferredPeelWorkStatus::BudgetExhausted {
                Outcome::BudgetExhausted
            } else {
                Outcome::Completed
            };
            note(engine, attempted, backlog, outcome)
        };
        // Durably blocked: quarantined or halted Unrecoverable. This is the
        // same question `ensure_peel_deferred_usage_initialized` asks when it
        // decides whose rows the account budget is bounding.
        // A seeded-but-unhydrated group holds a provisional Stable entry, so
        // the gate below would fall through and re-ingest retained rows
        // against unvalidated state (mdk#1161). Skip; the sweep after
        // `ensure_hydrated` promotes the group picks the rows up.
        if self.deferred_peel_sweep_is_blocked(group_id)
            || self.unhydrated_groups.contains(group_id)
            || self
                .epoch_manager
                .state(group_id)
                .is_some_and(|state| !matches!(state, EpochState::Stable { .. }))
        {
            self.note_foreground_deferred_phase(
                sweep_started,
                foreground_budget_ms,
                0,
                0,
                Outcome::Completed,
            );
            return Ok(DeferredPeelWorkResult::complete());
        }

        let now = self.convergence_now();
        let row_limit = execution.row_limit();
        // Use a fixed minimum page size so narrow foreground allowances
        // (e.g. 4 rows) do not take hundreds of tiny queries to skip an
        // already-attempted prefix (mdk#5205).
        let scan_page_rows = MAX_DEFERRED_ROWS_PER_SWEEP.max(row_limit);
        let page_limit = scan_page_rows.saturating_add(1);
        let clock_id = self.convergence_clock_instance_id;
        let expired = |lifecycle: &cgka_traits::message::DeferredPeelLifecycle| {
            lifecycle.clock_instance_id == clock_id
                && now.monotonic_ms >= lifecycle.residence_deadline_monotonic_ms
        };
        let storage_gen_before = self.storage.deferred_peel_metadata_generation()?;
        let saved_continuation = self
            .deferred_peel
            .get(group_id)
            .and_then(|state| state.retry_continuation.clone());
        let mut preloaded_context = None;
        let mut cursor: Option<(u64, u64)> = None;
        let mut earliest_residence_deadline_ms: Option<u64> = None;
        let mut resumed_from_cursor = false;
        if let Some(cont) = saved_continuation {
            let gen_matches = storage_gen_before.is_some_and(|g| g == cont.storage_generation);
            let clock_matches = cont.clock_instance_id == clock_id;
            let not_expired = cont
                .earliest_residence_deadline_ms
                .is_none_or(|deadline| now.monotonic_ms < deadline);
            if gen_matches && clock_matches && not_expired {
                let context = self.deferred_peel_context(group_id)?;
                if context.full == cont.context_fingerprint {
                    resumed_from_cursor = true;
                    cursor = Some(cont.after_order);
                    earliest_residence_deadline_ms = cont.earliest_residence_deadline_ms;
                    preloaded_context = Some(context);
                }
            }
        }
        if !resumed_from_cursor && let Some(state) = self.deferred_peel.get_mut(group_id) {
            state.retry_continuation = None;
        }

        // If a prior slice paused mid-normalization (for example, after restart
        // rebasing or legacy migration on a >64-row backlog), resume directly
        // at the saved normalization cursor so trailing pages normalize in O(1)
        // per slice before any row is peeled.
        let active_norm_cursor = self
            .deferred_peel
            .get(group_id)
            .and_then(|state| state.normalization_continuation.as_ref())
            .filter(|cont| {
                cont.clock_instance_id == clock_id && storage_gen_before == cont.storage_generation
            })
            .map(|cont| cont.after_order);
        if active_norm_cursor.is_none()
            && let Some(state) = self.deferred_peel.get_mut(group_id)
        {
            state.normalization_continuation = None;
        }
        if let Some(mut norm_cursor) = active_norm_cursor {
            let mut to_persist = Vec::new();
            let mut normalization_pending = false;
            let mut last_norm_page_len = 0usize;
            let mut read_any_page = false;
            while !normalization_pending && to_persist.len() < row_limit {
                if execution.exhausted(self.monotonic.elapsed())
                    && (!finish_one_background_row || !to_persist.is_empty() || read_any_page)
                {
                    normalization_pending = true;
                    break;
                }
                let extra_page = self.storage.list_deferred_message_metadata_page(
                    group_id,
                    Some(norm_cursor),
                    page_limit,
                )?;
                read_any_page = true;
                if extra_page.is_empty() {
                    break;
                }
                let extra_has_more = extra_page.len() > scan_page_rows;
                let usable = extra_page.len().min(scan_page_rows);
                last_norm_page_len = usable;
                let page_tail = extra_page
                    .get(usable.saturating_sub(1))
                    .map(|(order, _)| *order);
                let mut extra_deferred: Vec<DeferredMessageMetadata> = extra_page
                    .into_iter()
                    .take(usable)
                    .map(|(_, m)| m)
                    .collect();
                let page_pending = self.collect_normalized_deferred_peel_lifecycles(
                    &mut extra_deferred,
                    now,
                    row_limit,
                    &mut to_persist,
                );
                if page_pending {
                    normalization_pending = true;
                    break;
                }
                if let Some(tail) = page_tail {
                    norm_cursor = tail;
                }
                if !extra_has_more {
                    break;
                }
                if to_persist.len() >= row_limit {
                    normalization_pending = true;
                    break;
                }
            }
            let normalized_total = to_persist.len();
            if !self.persist_normalized_deferred_peel_lifecycles(group_id, &to_persist)? {
                if let Some(state) = self.deferred_peel.get_mut(group_id) {
                    state.retry_continuation = None;
                    state.normalization_continuation = None;
                }
                let is_exhausted = execution.exhausted(self.monotonic.elapsed());
                return Ok(normalization_pending_exit(
                    self,
                    last_norm_page_len,
                    is_exhausted,
                ));
            }
            let normalization_rows = if matches!(
                execution,
                DeferredPeelExecution::Background {
                    deadline: Some(_),
                    ..
                }
            ) {
                normalized_total
            } else {
                0
            };
            for _ in 0..normalization_rows {
                execution.consume_row();
            }
            if normalization_rows > 0 {
                finish_one_background_row = false;
            }
            if normalization_pending {
                if self.storage.deferred_peel_metadata_generation()? == storage_gen_before {
                    self.deferred_peel
                        .entry(group_id.clone())
                        .or_default()
                        .normalization_continuation = Some(DeferredPeelNormalizationContinuation {
                        clock_instance_id: clock_id,
                        storage_generation: storage_gen_before,
                        after_order: norm_cursor,
                    });
                } else if let Some(state) = self.deferred_peel.get_mut(group_id) {
                    state.normalization_continuation = None;
                }
                let is_exhausted = execution.exhausted(self.monotonic.elapsed());
                return Ok(normalization_pending_exit(
                    self,
                    last_norm_page_len,
                    is_exhausted,
                ));
            }
            if let Some(state) = self.deferred_peel.get_mut(group_id) {
                state.normalization_continuation = None;
            }
            if execution.exhausted(self.monotonic.elapsed()) && !finish_one_background_row {
                return Ok(exhausted(self, last_norm_page_len));
            }
        }
        let row_limit = execution.row_limit();

        // Prepare from a bounded page of metadata; payload reads belong only to
        // selected rows (mdk#5205). Truncate the 1-row lookahead BEFORE
        // normalization so a lookahead row is never normalized twice across
        // consecutive pages.
        let mut page = self
            .storage
            .list_deferred_message_metadata_page(group_id, cursor, page_limit)?;
        let mut has_more_after_page = page.len() > scan_page_rows;
        if has_more_after_page {
            page.truncate(scan_page_rows);
        }
        let mut orders: Vec<(u64, u64)> = page.iter().map(|(order, _)| *order).collect();
        let mut deferred: Vec<DeferredMessageMetadata> =
            page.drain(..).map(|(_, metadata)| metadata).collect();
        tracing::debug!(
            target: "cgka_engine::message_processor",
            method = "retry_deferred_peels",
            phase = "metadata_loaded",
            backlog = deferred.len() as u64,
            duration_ms = self.elapsed_ms_since(sweep_started),
            budget_exhausted = execution.exhausted(self.monotonic.elapsed()),
            "deferred-peel preparation"
        );
        if execution.exhausted(self.monotonic.elapsed()) && !finish_one_background_row {
            return Ok(exhausted(self, deferred.len()));
        }

        // Collect the bounded normalization batch across pages first, then
        // persist the entire slice in ONE transaction (preserving slice-level
        // atomicity even when normalization spans a page boundary).
        let mut to_persist = Vec::new();
        let mut normalization_pending = self.collect_normalized_deferred_peel_lifecycles(
            &mut deferred,
            now,
            row_limit,
            &mut to_persist,
        );
        let mut norm_cursor_to_save: Option<(u64, u64)> = None;
        if !normalization_pending && !to_persist.is_empty() && has_more_after_page {
            let mut norm_cursor = orders.last().copied();
            if to_persist.len() >= row_limit {
                normalization_pending = true;
                norm_cursor_to_save = norm_cursor;
            } else {
                while !normalization_pending && to_persist.len() < row_limit {
                    if execution.exhausted(self.monotonic.elapsed()) {
                        normalization_pending = true;
                        norm_cursor_to_save = norm_cursor;
                        break;
                    }
                    let extra_page = self.storage.list_deferred_message_metadata_page(
                        group_id,
                        norm_cursor,
                        page_limit,
                    )?;
                    if extra_page.is_empty() {
                        break;
                    }
                    let extra_has_more = extra_page.len() > scan_page_rows;
                    let usable = extra_page.len().min(scan_page_rows);
                    let page_tail = extra_page
                        .get(usable.saturating_sub(1))
                        .map(|(order, _)| *order);
                    let mut extra_deferred: Vec<DeferredMessageMetadata> = extra_page
                        .into_iter()
                        .take(usable)
                        .map(|(_, m)| m)
                        .collect();
                    let page_pending = self.collect_normalized_deferred_peel_lifecycles(
                        &mut extra_deferred,
                        now,
                        row_limit,
                        &mut to_persist,
                    );
                    if page_pending {
                        normalization_pending = true;
                        norm_cursor_to_save = norm_cursor;
                        break;
                    }
                    norm_cursor = page_tail.or(norm_cursor);
                    if !extra_has_more {
                        break;
                    }
                    if to_persist.len() >= row_limit {
                        normalization_pending = true;
                        norm_cursor_to_save = norm_cursor;
                        break;
                    }
                }
            }
        }
        let normalized_total = to_persist.len();
        if !self.persist_normalized_deferred_peel_lifecycles(group_id, &to_persist)? {
            // A concurrent writer replaced or transitioned a listed row before
            // normalization committed. Drop any continuation cursor, keep the
            // generation barrier armed, and reschedule instead of acting on
            // stale page metadata (mdk#5205/#5206).
            if let Some(state) = self.deferred_peel.get_mut(group_id) {
                state.retry_continuation = None;
                state.normalization_continuation = None;
            }
            let is_exhausted = execution.exhausted(self.monotonic.elapsed());
            return Ok(normalization_pending_exit(
                self,
                deferred.len(),
                is_exhausted,
            ));
        }
        let mut any_cas_miss = false;
        // Charge normalization only to the wall-clock worker's allowance.
        // Deterministic retries retain their existing normalize-then-peel slice;
        // foreground preflight retains its independent strict budget behavior.
        let normalization_rows = if matches!(
            execution,
            DeferredPeelExecution::Background {
                deadline: Some(_),
                ..
            }
        ) {
            to_persist.len()
        } else {
            0
        };
        for _ in 0..normalization_rows {
            execution.consume_row();
        }
        if normalization_rows > 0 {
            // Durable normalization is useful bounded progress too; do not
            // grant an additional row past the deadline after making it.
            finish_one_background_row = false;
        }
        if normalization_pending {
            // Legacy initialization and restart rebasing are durable writes,
            // so migrate them in the same bounded slices as peel attempts.
            // The pending edge keeps the scheduler advancing the backlog.
            if let Some(after_order) = norm_cursor_to_save
                && self.storage.deferred_peel_metadata_generation()? == storage_gen_before
            {
                self.deferred_peel
                    .entry(group_id.clone())
                    .or_default()
                    .normalization_continuation = Some(DeferredPeelNormalizationContinuation {
                    clock_instance_id: clock_id,
                    storage_generation: storage_gen_before,
                    after_order,
                });
            }
            let is_exhausted = execution.exhausted(self.monotonic.elapsed());
            return Ok(normalization_pending_exit(
                self,
                deferred.len(),
                is_exhausted,
            ));
        }

        if execution.exhausted(self.monotonic.elapsed()) && !finish_one_background_row {
            return Ok(exhausted(self, deferred.len()));
        }
        let row_limit = execution.row_limit();

        // Residence expiry is independent of peel-context changes. Evict
        // already-expired rows immediately when they have already failed in the
        // current peel context (so a permanently stable group still releases
        // opaque state with zero peel work); if a newer peel context has
        // arrived, let the main sweep loop give them one bounded peel attempt
        // first so an unlocking commit landing at the deadline is never
        // silently discarded.
        let due_any = deferred
            .iter()
            .any(|row| row.deferred_peel.as_ref().is_some_and(expired));
        let mut cached_context = match preloaded_context {
            Some(context) => Some(context),
            None => due_any
                .then(|| self.deferred_peel_context(group_id))
                .transpose()?,
        };
        let mut due = deferred
            .iter()
            .filter(|row| {
                row.deferred_peel.as_ref().is_some_and(|lifecycle| {
                    expired(lifecycle)
                        && cached_context.as_ref().is_some_and(|context| {
                            lifecycle.last_context_fingerprint == Some(context.full)
                        })
                })
            })
            .take(row_limit)
            .peekable();
        if due.peek().is_some() {
            let mut released = 0;
            for metadata in due {
                if execution.exhausted(self.monotonic.elapsed()) && !finish_one_background_row {
                    break;
                }
                finish_one_background_row = false;
                execution.consume_row();
                let record = match self.storage.get_message(&metadata.id) {
                    Ok(record) => record,
                    Err(StorageError::NotFound) => continue,
                    Err(error) => return Err(error.into()),
                };
                if record.state == MessageState::PeelDeferred
                    && record.epoch == metadata.epoch
                    && record.deferred_peel == metadata.deferred_peel
                    && self.release_deferred_peel_row(
                        &record,
                        InboundResourceLimit::TransportDeferredResidenceBudget,
                        crate::message_disposition::MessageDisposition::ResidenceBudgetRefused,
                    )?
                {
                    released += 1;
                }
            }

            let incomplete = has_more_after_page
                || deferred.len() > released
                || (released > 0 && self.storage.deferred_peel_generation(group_id)?.is_some());
            if incomplete {
                self.schedule_pending_convergence_group(group_id);
            }
            let status = status_for(incomplete);
            note_finished(self, released, deferred.len(), status);
            return Ok(DeferredPeelWorkResult {
                status,
                progressed: released,
            });
        }

        // Refresh exact group usage whenever this slice loaded the complete
        // backlog (not a resumed cursor or truncated page).
        if !resumed_from_cursor && !has_more_after_page {
            self.refresh_peel_deferred_group_usage(group_id, &deferred);
            if deferred.is_empty() {
                if let Some(state) = self.deferred_peel.get_mut(group_id) {
                    state.yield_for_transport_redelivery = false;
                    state.retry_continuation = None;
                }
                self.clear_peel_candidates(group_id);
                if self.storage.deferred_peel_generation(group_id)?.is_some() {
                    if self.storage.delete_deferred_peel_generation_if_tail_empty(
                        group_id,
                        storage_gen_before,
                        None,
                    )? {
                        self.converge_stored_openmls_messages_with_deadline(
                            group_id,
                            now,
                            execution.replay_deadline(),
                        )
                        .map_err(|error| {
                            EngineError::Backend(format!(
                                "converge completed peel generation: {error}"
                            ))
                        })?;
                    } else {
                        self.schedule_pending_convergence_group(group_id);
                        note(self, 0, 0, Outcome::Unchanged);
                        return Ok(DeferredPeelWorkResult {
                            status: DeferredPeelWorkStatus::Pending,
                            progressed: 0,
                        });
                    }
                }
                note(self, 0, 0, Outcome::Completed);
                return Ok(DeferredPeelWorkResult::complete());
            }
        }

        let context = match cached_context.take() {
            Some(context) => context,
            None => self.deferred_peel_context(group_id)?,
        };
        tracing::debug!(
            target: "cgka_engine::message_processor",
            method = "retry_deferred_peels",
            phase = "fingerprint_loaded",
            backlog = deferred.len() as u64,
            duration_ms = self.elapsed_ms_since(sweep_started),
            budget_exhausted = execution.exhausted(self.monotonic.elapsed()),
            "deferred-peel preparation"
        );

        let note_residence_deadline =
            |earliest: &mut Option<u64>, record: &DeferredMessageMetadata| {
                if let Some(lifecycle) = record.deferred_peel.as_ref()
                    && lifecycle.clock_instance_id == clock_id
                {
                    *earliest = Some(match *earliest {
                        Some(current) => current.min(lifecycle.residence_deadline_monotonic_ms),
                        None => lifecycle.residence_deadline_monotonic_ms,
                    });
                }
            };

        // If the first page contained only already-attempted rows (for example,
        // after a restart mid-generation) and more rows follow, advance page by
        // page in bounded chunks until we find unattempted work or hit the tail.
        // Accumulate any lifecycle normalizations across scanned pages under
        // one shared `row_limit` allowance and commit them in ONE transaction.
        let mut last_scanned_order = cursor;
        let loop_norm_budget = row_limit.saturating_sub(normalized_total);
        let mut loop_norm_persist = Vec::new();
        loop {
            let has_unattempted = deferred.iter().any(|record| {
                record.deferred_peel.as_ref().is_none_or(|lifecycle| {
                    lifecycle.last_context_fingerprint != Some(context.full)
                })
            });
            if has_unattempted || !has_more_after_page {
                break;
            }
            for record in &deferred {
                note_residence_deadline(&mut earliest_residence_deadline_ms, record);
            }
            last_scanned_order = orders.last().copied().or(last_scanned_order);
            if execution.exhausted(self.monotonic.elapsed())
                && (!finish_one_background_row
                    || (last_scanned_order.is_some() && storage_gen_before.is_some()))
            {
                if !self
                    .persist_normalized_deferred_peel_lifecycles(group_id, &loop_norm_persist)?
                {
                    if let Some(state) = self.deferred_peel.get_mut(group_id) {
                        state.retry_continuation = None;
                    }
                    let is_exhausted = execution.exhausted(self.monotonic.elapsed());
                    return Ok(normalization_pending_exit(
                        self,
                        deferred.len(),
                        is_exhausted,
                    ));
                }
                let gen_after = self.storage.deferred_peel_metadata_generation()?;
                if let (Some(after_order), Some(gen_token)) =
                    (last_scanned_order, storage_gen_before)
                    && gen_after == Some(gen_token)
                {
                    self.deferred_peel
                        .entry(group_id.clone())
                        .or_default()
                        .retry_continuation = Some(DeferredPeelRetryContinuation {
                        context_fingerprint: context.full,
                        clock_instance_id: clock_id,
                        storage_generation: gen_token,
                        after_order,
                        earliest_residence_deadline_ms,
                    });
                } else if let Some(state) = self.deferred_peel.get_mut(group_id) {
                    state.retry_continuation = None;
                }
                return Ok(exhausted(self, deferred.len()));
            }
            let mut next_page = self.storage.list_deferred_message_metadata_page(
                group_id,
                last_scanned_order,
                page_limit,
            )?;
            has_more_after_page = next_page.len() > scan_page_rows;
            if has_more_after_page {
                next_page.truncate(scan_page_rows);
            }
            orders = next_page.iter().map(|(order, _)| *order).collect();
            deferred = next_page.drain(..).map(|(_, metadata)| metadata).collect();
            let before_count = loop_norm_persist.len();
            let norm_pending = self.collect_normalized_deferred_peel_lifecycles(
                &mut deferred,
                now,
                loop_norm_budget,
                &mut loop_norm_persist,
            );
            let added_norm_count = loop_norm_persist.len() - before_count;
            if matches!(
                execution,
                DeferredPeelExecution::Background {
                    deadline: Some(_),
                    ..
                }
            ) {
                for _ in 0..added_norm_count {
                    execution.consume_row();
                }
                if added_norm_count > 0 {
                    finish_one_background_row = false;
                }
            }
            if norm_pending {
                if !self
                    .persist_normalized_deferred_peel_lifecycles(group_id, &loop_norm_persist)?
                {
                    if let Some(state) = self.deferred_peel.get_mut(group_id) {
                        state.retry_continuation = None;
                    }
                    let is_exhausted = execution.exhausted(self.monotonic.elapsed());
                    return Ok(normalization_pending_exit(
                        self,
                        deferred.len(),
                        is_exhausted,
                    ));
                }
                let gen_after = self.storage.deferred_peel_metadata_generation()?;
                if let (Some(after_order), Some(gen_token)) =
                    (last_scanned_order, storage_gen_before)
                    && gen_after == Some(gen_token)
                {
                    self.deferred_peel
                        .entry(group_id.clone())
                        .or_default()
                        .retry_continuation = Some(DeferredPeelRetryContinuation {
                        context_fingerprint: context.full,
                        clock_instance_id: clock_id,
                        storage_generation: gen_token,
                        after_order,
                        earliest_residence_deadline_ms,
                    });
                } else if let Some(state) = self.deferred_peel.get_mut(group_id) {
                    state.retry_continuation = None;
                }
                let is_exhausted = execution.exhausted(self.monotonic.elapsed());
                return Ok(normalization_pending_exit(
                    self,
                    deferred.len(),
                    is_exhausted,
                ));
            }
            let expired_in_page: Vec<_> = deferred
                .iter()
                .filter(|row| {
                    row.deferred_peel.as_ref().is_some_and(|lifecycle| {
                        expired(lifecycle)
                            && lifecycle.last_context_fingerprint == Some(context.full)
                    })
                })
                .take(row_limit)
                .cloned()
                .collect();
            if !expired_in_page.is_empty() {
                if !self
                    .persist_normalized_deferred_peel_lifecycles(group_id, &loop_norm_persist)?
                {
                    if let Some(state) = self.deferred_peel.get_mut(group_id) {
                        state.retry_continuation = None;
                    }
                    let is_exhausted = execution.exhausted(self.monotonic.elapsed());
                    return Ok(normalization_pending_exit(
                        self,
                        deferred.len(),
                        is_exhausted,
                    ));
                }
                let mut released = 0;
                for metadata in expired_in_page {
                    if execution.exhausted(self.monotonic.elapsed()) && !finish_one_background_row {
                        break;
                    }
                    finish_one_background_row = false;
                    execution.consume_row();
                    let record = match self.storage.get_message(&metadata.id) {
                        Ok(record) => record,
                        Err(StorageError::NotFound) => continue,
                        Err(error) => return Err(error.into()),
                    };
                    if record.state == MessageState::PeelDeferred
                        && record.epoch == metadata.epoch
                        && record.deferred_peel == metadata.deferred_peel
                        && self.release_deferred_peel_row(
                            &record,
                            InboundResourceLimit::TransportDeferredResidenceBudget,
                            crate::message_disposition::MessageDisposition::ResidenceBudgetRefused,
                        )?
                    {
                        released += 1;
                    }
                }
                let incomplete = has_more_after_page
                    || deferred.len() > released
                    || (released > 0 && self.storage.deferred_peel_generation(group_id)?.is_some());
                if incomplete {
                    self.schedule_pending_convergence_group(group_id);
                }
                let status = status_for(incomplete);
                note_finished(self, released, deferred.len(), status);
                return Ok(DeferredPeelWorkResult {
                    status,
                    progressed: released,
                });
            }
        }
        if !self.persist_normalized_deferred_peel_lifecycles(group_id, &loop_norm_persist)? {
            if let Some(state) = self.deferred_peel.get_mut(group_id) {
                state.retry_continuation = None;
            }
            let is_exhausted = execution.exhausted(self.monotonic.elapsed());
            return Ok(normalization_pending_exit(
                self,
                deferred.len(),
                is_exhausted,
            ));
        }

        let total = deferred.len();
        let any_unattempted = deferred.iter().any(|record| {
            record
                .deferred_peel
                .as_ref()
                .is_none_or(|lifecycle| lifecycle.last_context_fingerprint != Some(context.full))
        });
        if !any_unattempted {
            if foreground_budget_ms.is_some() && execution.time_exhausted(self.monotonic.elapsed())
            {
                self.schedule_pending_convergence_group(group_id);
                return Ok(exhausted(self, total));
            }
            for record in &deferred {
                note_residence_deadline(&mut earliest_residence_deadline_ms, record);
            }
            let tail_order = orders.last().copied().or(last_scanned_order);
            let gen_after = self.storage.deferred_peel_metadata_generation()?;
            let gen_changed =
                any_cas_miss || (storage_gen_before.is_some() && gen_after != storage_gen_before);
            if gen_changed {
                if let Some(state) = self.deferred_peel.get_mut(group_id) {
                    state.retry_continuation = None;
                }
                // A deferred row was overwritten or modified while we scanned;
                // retain the generation barrier and schedule another sweep so
                // every row is verified against `context.full` before converging.
                self.schedule_pending_convergence_group(group_id);
                note(self, 0, total, Outcome::Unchanged);
                return Ok(DeferredPeelWorkResult {
                    status: DeferredPeelWorkStatus::Pending,
                    progressed: 0,
                });
            }
            if let (Some(after_order), Some(gen_token)) = (tail_order, storage_gen_before) {
                self.deferred_peel
                    .entry(group_id.clone())
                    .or_default()
                    .retry_continuation = Some(DeferredPeelRetryContinuation {
                    context_fingerprint: context.full,
                    clock_instance_id: clock_id,
                    storage_generation: gen_token,
                    after_order,
                    earliest_residence_deadline_ms,
                });
            } else if let Some(state) = self.deferred_peel.get_mut(group_id) {
                state.retry_continuation = None;
            }
            self.clear_peel_candidates(group_id);
            if self.storage.deferred_peel_generation(group_id)?.is_some() {
                if self.storage.delete_deferred_peel_generation_if_tail_empty(
                    group_id,
                    storage_gen_before,
                    tail_order,
                )? {
                    self.converge_stored_openmls_messages_with_deadline(
                        group_id,
                        now,
                        execution.replay_deadline(),
                    )
                    .map_err(|error| {
                        EngineError::Backend(format!("converge swept batch: {error}"))
                    })?;
                } else {
                    if let Some(state) = self.deferred_peel.get_mut(group_id) {
                        state.retry_continuation = None;
                    }
                    self.schedule_pending_convergence_group(group_id);
                    note(self, 0, total, Outcome::Unchanged);
                    return Ok(DeferredPeelWorkResult {
                        status: DeferredPeelWorkStatus::Pending,
                        progressed: 0,
                    });
                }
            }
            tracing::debug!(
                target: "cgka_engine::message_processor",
                method = "retry_deferred_peels",
                "skipping deferred-peel sweep: peel context unchanged"
            );
            note(self, 0, total, Outcome::Unchanged);
            return Ok(DeferredPeelWorkResult::complete());
        }

        let retry_budget = self.deferred_peel_retry_budget;
        self.deferred_peel
            .entry(group_id.clone())
            .or_default()
            .sweep_count += 1;

        if execution.exhausted(self.monotonic.elapsed()) && !finish_one_background_row {
            return Ok(exhausted(self, total));
        }

        // Candidate branch states are part of this group's peel context, not a
        // separate mechanism: post-fork traffic is sealed under the SENDER's
        // branch state, so a rival branch's later commits and app messages are
        // opaque to every device that adopted a different branch. Materializing
        // each candidate branch produces the context that reads its traffic, so
        // depth and app witnesses can be counted over evidence this device has
        // not adopted instead of each committer scoring only its own branch.
        //
        // Empty for an uncontested graph, so a group without competing commits
        // pays only the seeding scan. Nothing read here is trusted: the bytes
        // re-enter through ordinary ingest and only the next pass's OpenMLS
        // replay authenticates them. A peel that fails is silence.
        let durable_generation_fingerprint = self
            .storage
            .deferred_peel_generation(group_id)?
            .map(|generation| generation.context_fingerprint);
        let cached = self
            .deferred_peel
            .get(group_id)
            .and_then(|state| state.candidate_cache.as_ref())
            .filter(|cached| {
                cached.context_fingerprint == context.full
                    && cached.durable_generation_fingerprint == durable_generation_fingerprint
            })
            .map(|cached| Arc::clone(&cached.peel));
        let (peel, candidate_cache_hit) = if let Some(peel) = cached {
            self.engine_metrics.note_deferred_peel_candidate_cache_hit();
            (peel, true)
        } else {
            self.clear_completed_candidate_cache(group_id);
            self.engine_metrics
                .note_deferred_peel_candidate_cache_miss();
            let candidate_enumeration_started = self.monotonic.elapsed();
            let enumerated =
                self.candidate_branch_peel_with_deadline(group_id, execution.replay_deadline());
            let enumerated = match enumerated {
                Ok(Some(peel)) => peel,
                Ok(None) => {
                    self.schedule_pending_convergence_group(group_id);
                    return Ok(exhausted(self, total));
                }
                Err(failure) => {
                    self.engine_metrics
                        .note_deferred_peel_candidate_enumeration(
                            self.elapsed_ms_since(candidate_enumeration_started),
                            std::iter::empty(),
                            failure.replay_probe_count,
                        );
                    note(self, 0, total, Outcome::Error);
                    return Err(failure.error);
                }
            };
            let candidate_enumeration_ms = self.elapsed_ms_since(candidate_enumeration_started);
            self.engine_metrics
                .note_deferred_peel_candidate_enumeration(
                    candidate_enumeration_ms,
                    enumerated.contexts.iter().map(|context| context.depth),
                    enumerated.replay_probe_count,
                );
            tracing::info!(
                target: "cgka_engine::message_processor",
                method = "candidate_branch_peel",
                candidate_contexts = enumerated.contexts.len() as u64,
                max_candidate_context_depth = enumerated
                    .contexts
                    .iter()
                    .map(|context| context.depth)
                    .max()
                    .unwrap_or(0),
                replay_probes = enumerated.replay_probe_count,
                candidate_enumeration_ms,
                "deferred-peel candidate enumeration"
            );
            // Even an uncontested backlog is one evidence set. Advancing a
            // recovered commit before all raw rows have tried this context can
            // prune the only state that decrypts the rest of its epoch. Keep
            // the barrier durable across bounded slices and restarts; the
            // completed generation below releases it before convergence.
            self.storage
                .put_deferred_peel_generation(&DeferredPeelGeneration {
                    group_id: group_id.clone(),
                    context_fingerprint: context.full,
                })?;
            let cached_generation_fingerprint = Some(context.full);
            let enumerated = Arc::new(enumerated);
            self.deferred_peel
                .entry(group_id.clone())
                .or_default()
                .candidate_cache = Some(DeferredPeelCandidateCacheEntry {
                context_fingerprint: context.full,
                durable_generation_fingerprint: cached_generation_fingerprint,
                peel: Arc::clone(&enumerated),
            });
            (enumerated, false)
        };
        tracing::debug!(
            target: "cgka_engine::message_processor",
            method = "candidate_branch_peel_cache",
            cache_hit = candidate_cache_hit,
            "deferred-peel candidate cache lookup"
        );
        let past_contexts = self.past_peel_contexts(group_id);
        let sweep = crate::message_processor::ingest::DeferredPeelSweep::over_branches(&peel)
            .with_past_contexts(Some(&past_contexts));
        let preparation_ms = self.elapsed_ms_since(sweep_started);

        let mut progressed = 0usize;
        let mut terminal = 0usize;
        let mut attempted = 0usize;
        let mut hit_row_limit = false;
        let mut removed_from_deferred = false;
        let mut timed_out = false;
        let mut contexts_invalidated = false;
        let mut last_finished_order = last_scanned_order;
        for (order_key, metadata) in orders.into_iter().zip(deferred) {
            if metadata
                .deferred_peel
                .as_ref()
                .is_some_and(|lifecycle| lifecycle.last_context_fingerprint == Some(context.full))
            {
                note_residence_deadline(&mut earliest_residence_deadline_ms, &metadata);
                last_finished_order = Some(order_key);
                continue;
            }
            if attempted >= row_limit {
                hit_row_limit = true;
                has_more_after_page = true;
                break;
            }
            if execution.exhausted(self.monotonic.elapsed()) && !finish_one_background_row {
                timed_out = true;
                break;
            }
            // A row can itself advance or replace canonical state. Those
            // transition sites synchronously invalidate the map entry; do not
            // keep offering the slice's local Arc to later rows after that.
            // Their lifecycle remains untouched for the next fingerprint.
            if !self
                .deferred_peel
                .get(group_id)
                .and_then(|state| state.candidate_cache.as_ref())
                .is_some_and(|cached| Arc::ptr_eq(&cached.peel, &peel))
            {
                contexts_invalidated = true;
                break;
            }
            let record = match self.storage.get_message(&metadata.id) {
                Ok(record) => record,
                Err(StorageError::NotFound) => {
                    any_cas_miss = true;
                    continue;
                }
                Err(error) => {
                    note(self, attempted, total, Outcome::Error);
                    return Err(error.into());
                }
            };
            let Some(lifecycle) = record.deferred_peel.as_ref().filter(|lifecycle| {
                record.state == MessageState::PeelDeferred
                    && record.group_id == *group_id
                    && record.epoch == metadata.epoch
                    && metadata.deferred_peel.as_ref() == Some(*lifecycle)
            }) else {
                any_cas_miss = true;
                continue;
            };
            finish_one_background_row = false;
            let residence_expired = expired(lifecycle);
            let over_retry_budget = lifecycle.live_context_attempts >= retry_budget;
            execution.consume_row();
            attempted += 1;
            let result = match self.reingest_deferred_peel_row(group_id, &record, sweep) {
                Ok(result) => result,
                Err(error) => {
                    note(self, attempted, total, Outcome::Error);
                    return Err(error);
                }
            };
            if result {
                progressed += 1;
                removed_from_deferred = true;
                last_finished_order = Some(order_key);
                continue;
            }
            // Give a newly arrived peel context one bounded attempt before
            // deleting a row at the residence or retry cutoff so a commit that
            // unlocks the row on the cutoff sweep is never silently discarded.
            if residence_expired || over_retry_budget {
                let (resource, disposition) = if residence_expired {
                    (
                        InboundResourceLimit::TransportDeferredResidenceBudget,
                        crate::message_disposition::MessageDisposition::ResidenceBudgetRefused,
                    )
                } else {
                    (
                        InboundResourceLimit::TransportDeferredRetryBudget,
                        crate::message_disposition::MessageDisposition::RetryBudgetRefused,
                    )
                };
                if self.release_deferred_peel_row(&record, resource, disposition)? {
                    terminal += 1;
                    removed_from_deferred = true;
                    last_finished_order = Some(order_key);
                } else {
                    match self.storage.get_message(&record.id) {
                        Ok(current) if current.state == MessageState::PeelDeferred => {
                            // Row was replaced in place while evaluated: keep
                            // cursor behind and force a fresh rescan.
                            any_cas_miss = true;
                            break;
                        }
                        Ok(_) | Err(StorageError::NotFound) => {
                            removed_from_deferred = true;
                            last_finished_order = Some(order_key);
                        }
                        Err(_) => {
                            timed_out = true;
                            break;
                        }
                    }
                }
                continue;
            }

            // A definitive no-progress result consumes this distinct context.
            // Compare-and-swap only the lifecycle column against the previously
            // read value, epoch, and payload; on CAS miss (concurrent
            // overwrite), mark `any_cas_miss` so the generation barrier stays
            // armed and a fresh sweep rescans (mdk#5206).
            let mut updated_lifecycle = lifecycle.clone();
            updated_lifecycle.distinct_context_attempts = updated_lifecycle
                .distinct_context_attempts
                .saturating_add(1);
            updated_lifecycle.last_context_fingerprint = Some(context.full);
            // A deepened commit graph is this device crawling towards the
            // row, not a chance it has spent. Only a live context it has
            // not already failed under costs the row budget.
            if updated_lifecycle.last_live_context_fingerprint != Some(context.live) {
                updated_lifecycle.live_context_attempts =
                    updated_lifecycle.live_context_attempts.saturating_add(1);
                updated_lifecycle.last_live_context_fingerprint = Some(context.live);
            }
            updated_lifecycle.wall_high_water_ms =
                updated_lifecycle.wall_high_water_ms.max(now.wall_ms);
            if !self.storage.update_deferred_peel_lifecycle(
                &record.id,
                group_id,
                record.epoch,
                Some(record.payload.as_slice()),
                record.deferred_peel.as_ref(),
                &updated_lifecycle,
            )? {
                any_cas_miss = true;
            }
            if updated_lifecycle.clock_instance_id == clock_id {
                earliest_residence_deadline_ms = Some(match earliest_residence_deadline_ms {
                    Some(current) => current.min(updated_lifecycle.residence_deadline_monotonic_ms),
                    None => updated_lifecycle.residence_deadline_monotonic_ms,
                });
            }
            last_finished_order = Some(order_key);
        }

        let mut final_fingerprint = self.deferred_peel_context(group_id)?.full;
        let mut storage_gen_after = self.storage.deferred_peel_metadata_generation()?;
        let mut gen_changed = any_cas_miss
            || (storage_gen_before.is_some() && storage_gen_after != storage_gen_before);
        let mut context_changed =
            contexts_invalidated || final_fingerprint != context.full || gen_changed;

        // When a foreground slice finished the current page cleanly under an
        // unchanged context without hitting the row limit or time budget and
        // more pages follow (or rows left the deferred set on a backend without
        // a stable generation token, where index-based cursors can shift),
        // scan trailing pages (or restart from the beginning on cursor shift)
        // within the remaining time budget so an already-attempted backlog
        // completes the generation and preserves the foreground handoff when
        // no work remains (mdk#5205).
        let mut cursor_shifted_unverified = storage_gen_before.is_none() && removed_from_deferred;
        if matches!(execution, DeferredPeelExecution::Foreground(_))
            && !context_changed
            && !timed_out
            && !hit_row_limit
            && (has_more_after_page || cursor_shifted_unverified)
        {
            let mut scanned_tail = false;
            let mut tail_cursor = if cursor_shifted_unverified {
                None
            } else {
                last_finished_order
            };
            loop {
                if execution.time_exhausted(self.monotonic.elapsed()) {
                    timed_out = true;
                    break;
                }
                let mut next_page = self.storage.list_deferred_message_metadata_page(
                    group_id,
                    tail_cursor,
                    page_limit,
                )?;
                scanned_tail = true;
                if execution.time_exhausted(self.monotonic.elapsed()) {
                    timed_out = true;
                    break;
                }
                if next_page.is_empty() {
                    last_finished_order = tail_cursor;
                    has_more_after_page = false;
                    cursor_shifted_unverified = false;
                    break;
                }
                let next_has_more = next_page.len() > scan_page_rows;
                if next_has_more {
                    next_page.truncate(scan_page_rows);
                }
                let all_already_attempted = next_page.iter().all(|(_, metadata)| {
                    metadata.deferred_peel.as_ref().is_some_and(|lifecycle| {
                        lifecycle.clock_instance_id == clock_id
                            && lifecycle.last_context_fingerprint == Some(context.full)
                            && !expired(lifecycle)
                    })
                });
                if !all_already_attempted {
                    has_more_after_page = true;
                    break;
                }
                for (_, metadata) in &next_page {
                    note_residence_deadline(&mut earliest_residence_deadline_ms, metadata);
                }
                tail_cursor = next_page.last().map(|(order, _)| *order).or(tail_cursor);
                if !cursor_shifted_unverified {
                    last_finished_order = tail_cursor;
                }
                if !next_has_more {
                    last_finished_order = tail_cursor;
                    has_more_after_page = false;
                    cursor_shifted_unverified = false;
                    break;
                }
            }
            if scanned_tail {
                storage_gen_after = self.storage.deferred_peel_metadata_generation()?;
                gen_changed = any_cas_miss
                    || (storage_gen_before.is_some() && storage_gen_after != storage_gen_before);
                if gen_changed {
                    final_fingerprint = self.deferred_peel_context(group_id)?.full;
                    context_changed = true;
                }
            }
        }

        // Recheck the foreground deadline before starting completion work
        // (tail probing, clearing the durable generation barrier, or running
        // convergence). A final metadata read or post-loop fingerprint check
        // that exhausts the budget must leave the barrier armed and yield so
        // the caller queues the intent instead of preparing wire bytes.
        if foreground_budget_ms.is_some() && execution.time_exhausted(self.monotonic.elapsed()) {
            timed_out = true;
        }

        let mut has_remaining = if timed_out {
            true
        } else if context_changed {
            !self
                .storage
                .list_deferred_message_metadata_page(group_id, None, 1)?
                .is_empty()
        } else if has_more_after_page {
            true
        } else if cursor_shifted_unverified {
            // A row left the deferred set on a backend without a stable
            // generation token, so `last_finished_order` may have shifted under
            // index-based pagination. Keep the barrier armed unless the group's
            // deferred set is now completely empty.
            !self
                .storage
                .list_deferred_message_metadata_page(group_id, None, 1)?
                .is_empty()
        } else {
            !self
                .storage
                .list_deferred_message_metadata_page(group_id, last_finished_order, 1)?
                .is_empty()
        };

        if !timed_out
            && foreground_budget_ms.is_some()
            && execution.time_exhausted(self.monotonic.elapsed())
        {
            timed_out = true;
            has_remaining = true;
        }

        // If the slice emptied the group's entire deferred backlog, clear the
        // continuation so subsequent drains hit the empty-backlog fast path
        // before computing `deferred_peel_context` (mdk#5205).
        let group_now_empty = !has_remaining
            && removed_from_deferred
            && self
                .storage
                .list_deferred_message_metadata_page(group_id, None, 1)?
                .is_empty();
        if !timed_out
            && foreground_budget_ms.is_some()
            && execution.time_exhausted(self.monotonic.elapsed())
        {
            timed_out = true;
            has_remaining = true;
        }
        if context_changed || group_now_empty {
            if let Some(state) = self.deferred_peel.get_mut(group_id) {
                state.retry_continuation = None;
                if group_now_empty {
                    state.yield_for_transport_redelivery = false;
                }
            }
            if contexts_invalidated || final_fingerprint != context.full {
                self.clear_peel_candidates(group_id);
            }
        } else if let (Some(after_order), Some(gen_token)) =
            (last_finished_order, storage_gen_before)
        {
            self.deferred_peel
                .entry(group_id.clone())
                .or_default()
                .retry_continuation = Some(DeferredPeelRetryContinuation {
                context_fingerprint: final_fingerprint,
                clock_instance_id: clock_id,
                storage_generation: gen_token,
                after_order,
                earliest_residence_deadline_ms,
            });
        }
        if let Some(mut generation) = self.storage.deferred_peel_generation(group_id)? {
            if generation.context_fingerprint != final_fingerprint {
                generation.context_fingerprint = final_fingerprint;
                self.storage.put_deferred_peel_generation(&generation)?;
            }
            if !has_remaining {
                // Atomically verify the storage generation and tail inside one
                // transaction before removing the barrier so a concurrent
                // deferred write landing after the tail check keeps the barrier
                // armed.
                let expected_gen = if context_changed {
                    None
                } else {
                    storage_gen_before
                };
                let tail_cursor = if context_changed || group_now_empty {
                    None
                } else {
                    last_finished_order
                };
                if self.storage.delete_deferred_peel_generation_if_tail_empty(
                    group_id,
                    expected_gen,
                    tail_cursor,
                )? {
                    self.clear_peel_candidates(group_id);
                    // Reingest records admission time while the sweep runs.
                    // Its completion cannot settle with the pre-sweep instant:
                    // even a zero-quiescence pass would then appear not yet due.
                    let completed_at = self.convergence_now();
                    self.converge_stored_openmls_messages_with_deadline(
                        group_id,
                        completed_at,
                        execution.replay_deadline(),
                    )
                    .map_err(|error| {
                        EngineError::Backend(format!("converge swept batch: {error}"))
                    })?;
                } else {
                    has_remaining = true;
                    if let Some(state) = self.deferred_peel.get_mut(group_id) {
                        state.retry_continuation = None;
                    }
                }
            }
        }

        let incomplete = timed_out || has_remaining;
        if incomplete {
            self.schedule_pending_convergence_group(group_id);
        }
        let status = status_for(incomplete);
        let duration_ms = self.elapsed_ms_since(sweep_started);
        let queue_depth = self
            .deferred_peel
            .get(group_id)
            .map_or(0, |state| state.deferred_rows) as u64;
        let authoritative_backlog = note_finished(self, attempted, total, status);
        tracing::info!(
            target: "cgka_engine::message_processor",
            method = "retry_deferred_peels",
            rows_attempted = attempted as u64,
            backlog = authoritative_backlog as u64,
            progressed = progressed as u64,
            terminal = terminal as u64,
            contested = peel.contested,
            branch_contexts = peel.contexts.len() as u64,
            candidate_cache_hit,
            queue_depth,
            sweep_duration_ms = duration_ms,
            preparation_ms,
            timed_out,
            budget_exhausted = status == DeferredPeelWorkStatus::BudgetExhausted,
            contexts_invalidated,
            "deferred-peel retry sweep"
        );
        Ok(DeferredPeelWorkResult { status, progressed })
    }

    /// What the engine can soundly claim about why a transport-deferred object
    /// is unreadable.
    ///
    /// This is a claim about the GROUP, never about the message. At the
    /// deferral point the object failed to decrypt under the live context,
    /// every retained snapshot, and every candidate branch a sweep had
    /// materialized, so nothing observable separates one unreadable object
    /// from another — the per-message discriminator the success path derives
    /// from `recovered_from_candidate_branch` simply does not exist here.
    /// What remains sayable is the shape of the stored commit graph, and that
    /// is the fact deciding which recovery can help: a fork whose rival commit
    /// is already retained cannot be fixed by fetching more relay history,
    /// while a gap whose commit never arrived can — and the second case is
    /// indistinguishable from no fork at all, which is precisely why the
    /// uncontested answer is the one that admits a backfill.
    ///
    /// Uses the sweep's own replay-free contested predicate over the same
    /// retained-anchor window branch enumeration uses, so this label and the
    /// branch work it describes cannot disagree.
    ///
    /// Deliberately unmemoized. A cached verdict would have to be validated
    /// against `deferred_peel_context` to be trustworthy — the
    /// candidate cache beside it is safe precisely because it is self-validating
    /// that way — and that fingerprint folds `stored_convergence_commit_digests`,
    /// which is the same full stored-message scan this probe is. So a correct
    /// cache costs what it saves, while an uncorroborated one buys speed with
    /// exactly the wrong error: a stale verdict here reads `Uncontested` on a
    /// group that has since forked, which is the inversion this whole
    /// discriminator exists to prevent.
    ///
    /// The scan is paid only for a live-ingest deferral. Internal retry sweeps
    /// return an unclassified deferral: their caller only maintains the retry
    /// lifecycle, so no lineage claim escapes that boundary. Live classifications
    /// always read the current graph, including commits retained by earlier
    /// sweeps; no cached verdict can become stale after graph mutation.
    /// The live scan is bounded by where it sits.
    /// It runs only after the per-group retained-row cap has admitted the row
    /// (`has_peel_deferred_capacity`), so a flood of attacker-minted
    /// undecryptable input is answered `ResourceRefused` without ever reaching
    /// here; and it runs on the seam that already pays a durable message write
    /// plus a forensic audit write for the same object.
    pub(crate) fn deferral_lineage(
        &mut self,
        group_id: &GroupId,
    ) -> Result<DeferralLineage, EngineError> {
        self.engine_metrics.note_deferred_lineage_classification();
        Ok(if self.commit_graph_is_contested(group_id)? {
            DeferralLineage::ContestedFork
        } else {
            DeferralLineage::Uncontested
        })
    }

    fn commit_edges_are_contested_for_group(
        &self,
        group_id: &GroupId,
        edges: &[CommitEdge],
    ) -> Result<bool, EngineError> {
        let group = self.live_group_record(group_id)?;
        let (floor, _) = self.convergence_gate_horizon(&group);
        Ok(crate::openmls_projection::commit_edges_are_contested(
            edges
                .iter()
                .copied()
                .filter(|(source_epoch, _)| *source_epoch >= floor),
        ))
    }

    fn commit_graph_is_contested(&mut self, group_id: &GroupId) -> Result<bool, EngineError> {
        let edges = self.stored_convergence_commit_edges(group_id)?;
        self.commit_edges_are_contested_for_group(group_id, &edges)
    }

    /// True when the group is eligible for immediate contested-fork convergence
    /// and holds at least one `PeelDeferred` row that has not yet been tried
    /// under the current commit graph and anchor context.
    pub(crate) fn has_unattempted_contested_deferred_peels(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        self.has_unattempted_contested_deferred_peels_with_incoming(group_id, None, None)
    }

    /// Variant of [`Self::has_unattempted_contested_deferred_peels`] that
    /// folds in an about-to-be-stored convergence record (`incoming_commit_edge`
    /// and optional `replacing_message_id`) before its atomic write commits,
    /// without polluting `commit_digest_memo`.
    pub(crate) fn has_unattempted_contested_deferred_peels_with_incoming(
        &mut self,
        group_id: &GroupId,
        incoming_commit_edge: Option<(u64, [u8; 32])>,
        replacing_message_id: Option<&MessageId>,
    ) -> Result<bool, EngineError> {
        if self.deferred_peel_sweep_is_blocked(group_id)
            || self.unhydrated_groups.contains(group_id)
            || self
                .epoch_manager
                .state(group_id)
                .is_some_and(|state| !state.is_stable())
        {
            return Ok(false);
        }
        match self.live_group_record(group_id) {
            Ok(group) if group.is_terminal() => return Ok(false),
            Ok(_) => {}
            Err(EngineError::UnknownGroup(_))
            | Err(EngineError::Storage(StorageError::NotFound)) => {
                return Ok(false);
            }
            Err(error) => return Err(error),
        }
        // Keep a frozen/resolving pass or a failed pass waiting on retry
        // backoff unblocked; delayed peel gating only applies before freeze.
        if self
            .storage
            .convergence_pass(group_id)?
            .is_some_and(|pass| {
                pass.is_active()
                    && (pass.phase != cgka_traits::ConvergencePassPhase::Collecting
                        || pass.retry.is_some())
            })
        {
            return Ok(false);
        }
        let probe_limit = if replacing_message_id.is_some() { 2 } else { 1 };
        let has_any_deferred = self
            .storage
            .list_deferred_message_metadata_page(group_id, None, probe_limit)?
            .into_iter()
            .any(|(_, record)| replacing_message_id.is_none_or(|id| &record.id != id));
        if !has_any_deferred {
            return Ok(false);
        }
        let mut edges = self.stored_convergence_commit_edges(group_id)?;
        if let Some(edge) = incoming_commit_edge {
            edges.push(edge);
        }
        if !self.commit_edges_are_contested_for_group(group_id, &edges)? {
            return Ok(false);
        }
        let context = self.deferred_peel_context_for_edges(group_id, &edges)?;
        let clock_id = self.convergence_clock_instance_id;
        let storage_gen = self.storage.deferred_peel_metadata_generation()?;
        let mut cursor = self
            .deferred_peel
            .get(group_id)
            .and_then(|state| state.retry_continuation.as_ref())
            .filter(|cont| {
                storage_gen.is_some_and(|g| g == cont.storage_generation)
                    && cont.clock_instance_id == clock_id
                    && cont.context_fingerprint == context.full
            })
            .map(|cont| cont.after_order);
        let page_rows = MAX_DEFERRED_ROWS_PER_SWEEP;
        let page_limit = page_rows.saturating_add(1);
        loop {
            let mut page = self
                .storage
                .list_deferred_message_metadata_page(group_id, cursor, page_limit)?;
            if page.is_empty() {
                return Ok(false);
            }
            let has_more = page.len() > page_rows;
            if has_more {
                page.truncate(page_rows);
            }
            let last_order = page.last().map(|(order, _)| *order);
            if page.into_iter().any(|(_, record)| {
                replacing_message_id.is_none_or(|id| &record.id != id)
                    && record.deferred_peel.as_ref().is_none_or(|lifecycle| {
                        lifecycle.last_context_fingerprint != Some(context.full)
                    })
            }) {
                return Ok(true);
            }
            if !has_more {
                return Ok(false);
            }
            cursor = last_order;
        }
    }

    /// Classify this group's convergence graph as contested or not, and
    /// materialize the candidate branches it offers. `None` means that
    /// `deadline` came first; without one the survey always finishes.
    fn candidate_branch_peel_with_deadline(
        &mut self,
        group_id: &GroupId,
        deadline: Option<Duration>,
    ) -> Result<
        Option<crate::openmls_projection::CandidateBranchPeel>,
        DeferredPeelCandidateEnumerationFailure,
    > {
        let group = self.live_group_record(group_id).map_err(|error| {
            DeferredPeelCandidateEnumerationFailure {
                error,
                replay_probe_count: 0,
            }
        })?;
        let max_rewind = self.convergence_policy.convergence.max_rewind_commits;
        let anchor = group.epoch.0.saturating_sub(max_rewind);
        let profile = crate::openmls_projection::ReplayProfilePolicy {
            reject_legacy_group_additions: self.new_protocol_profile
                == cgka_traits::group::ProtocolProfile::Current,
        };
        let mut slice = match deadline {
            Some(deadline) => crate::openmls_projection::ReplaySlice::new(
                self.monotonic.as_ref(),
                deadline,
                self.replay_slice_probe_limit,
            ),
            None => crate::openmls_projection::ReplaySlice::unlimited(),
        };
        let mut continuation = self.peel_replays.remove(group_id);
        let survey = crate::openmls_projection::candidate_peel_slice(
            self.storage.as_ref(),
            group_id,
            anchor,
            max_rewind,
            profile,
            MAX_CANDIDATE_BRANCH_PEEL_CONTEXTS,
            &mut continuation,
            &mut slice,
        )
        .map_err(|failure| DeferredPeelCandidateEnumerationFailure {
            error: EngineError::Backend(format!("candidate branch peel: {}", failure.error)),
            replay_probe_count: failure.replay_probe_count,
        })?;
        if let Some(continuation) = continuation {
            self.peel_replays.insert(group_id.clone(), continuation);
        }
        Ok(survey)
    }

    /// Re-ingest one retained raw-transport row and settle its retry lifecycle
    /// from whatever ingest decided. Returns whether the row made progress —
    /// i.e. left the retry lifecycle.
    ///
    /// Split out from the sweep loop so the retire/keep rules read as one
    /// rulebook rather than as control flow; the caller owns retry-budget
    /// accounting.
    fn reingest_deferred_peel_row(
        &mut self,
        group_id: &GroupId,
        record: &MessageRecord,
        sweep: crate::message_processor::ingest::DeferredPeelSweep<'_>,
    ) -> Result<bool, EngineError> {
        use ingest::GroupMessageIngestOutcome::{Deferred, Outcome};

        let stored_payload = StoredMessagePayload::decode(&record.payload)
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
        let Some(msg) = stored_payload.as_raw_transport() else {
            return Ok(false);
        };
        let sweep = if record.state == MessageState::PeelDeferred
            && record.group_id == *group_id
            && record.deferred_peel.is_some()
        {
            sweep.with_retained_row(Some(record))
        } else {
            sweep
        };
        match self.ingest_group_message_from_sweep(msg, group_id.as_slice(), sweep) {
            // The live caller classifies lineage for recovery evidence. A
            // sweep consumes only retention/progress, so its opaque result
            // deliberately carries no lineage and does not scan stored history.
            Ok(Deferred(_)) | Ok(Outcome(IngestOutcome::TransportDeferred { .. })) => Ok(false),
            // A refusal names a local resource bound, never a verdict on the
            // message, so NO resource may retire this row: the terminal arm
            // below would answer `Duplicate` to every later redelivery of an id
            // this device never opened. Defense-in-depth — this row already
            // holds its slot, so `has_peel_deferred_capacity` charges it no row
            // and no byte and admits it — but the rule is the refusal's, not the
            // resource's, so the arm is written for all of them. The row keeps
            // `PeelDeferred` and its cap slot, and the next sweep re-attempts it.
            Ok(Outcome(IngestOutcome::ResourceRefused { .. })) => Ok(false),
            Ok(Outcome(IngestOutcome::LocalState {
                state: LocalIngestState::Quarantined,
            })) => {
                // Defense-in-depth: the gates above should keep this from
                // running for a quarantined group at all, but if a row still
                // classifies Quarantined it must keep its PeelDeferred state —
                // the catch-all arm below would retire the replay buffer.
                Ok(false)
            }
            Ok(Outcome(IngestOutcome::Buffered { .. })) => {
                // Nothing to stamp: ingest owns wrapper retirement, and the one
                // `Buffered` site that retires nothing parked a row nobody
                // opened. See AGENTS.md, "a `Buffered` outcome never lets the
                // caller retire the wrapper". Read the row once: its state says
                // both whether the slot came back and whether this made progress.
                let current = self.stored_message_state(&record.id)?;
                self.release_cap_slot_if_row_left_peel_deferred(record, current);
                Ok(!store::row_state_is_awaiting_retry(current))
            }
            Ok(Outcome(IngestOutcome::GroupRecovery { .. }))
            | Ok(Outcome(IngestOutcome::InboxSealed)) => Err(EngineError::Peeler(
                PeelerError::Malformed("group retry returned account control".into()),
            )),
            Ok(Outcome(IngestOutcome::LocalState {
                state: LocalIngestState::Removed,
            })) => {
                // Same rule as `replay_buffered_messages`: refused on our own
                // removal before any peel. Neither the record gate nor the
                // realizing arm re-stamps a row that already exists, so this
                // one keeps `PeelDeferred` — and its cap slot — rather than
                // becoming a `Processed` graph input for a message this device
                // never applied. Defense in depth: the sweep's production door
                // refuses a terminal group, and the sites that set `removed`
                // retire the deferred backlog (and its cap slots) in the same
                // transaction.
                Ok(false)
            }
            Ok(Outcome(
                IngestOutcome::Processed
                | IngestOutcome::Stale { .. }
                | IngestOutcome::Ignored { .. }
                | IngestOutcome::LocalState { .. }
                | IngestOutcome::Rejected { .. },
            )) => {
                // Direct apply records the processed transport id without updating the raw
                // row. A rejection may already have retired it. Keep either verdict and
                // retire only a wrapper that still awaits retry (as in replay_buffered_messages).
                if self.raw_transport_row_awaiting_retry(&record.id)? {
                    self.update_stored_message_state(&record.id, MessageState::Processed)?;
                }
                // The cap-slot release stays outside the guard: the row has left
                // the retry lifecycle regardless of who terminalized it.
                self.note_peel_deferred_row_retired(record);
                Ok(true)
            }
            Err(error @ EngineError::ForkedEpoch { .. }) => {
                self.update_stored_message_state(&record.id, MessageState::EpochInvalidated)?;
                self.note_peel_deferred_row_retired(record);
                Err(error)
            }
            Err(e) => {
                self.update_stored_message_state(&record.id, MessageState::Retryable)?;
                self.note_peel_deferred_row_retired(record);
                self.pending_confirmation_replays.insert(group_id.clone());
                self.schedule_pending_convergence_group(group_id);
                Err(e)
            }
        }
    }

    /// Return the remaining time until the earliest durable deferred-peel
    /// residence deadline. Legacy rows receive a fresh conservative deadline;
    /// process-local monotonic deadlines are rebased after restart.
    pub fn deferred_peel_cutoff_delay_ms(
        &mut self,
        group_id: &GroupId,
    ) -> Result<Option<u64>, EngineError> {
        if self.quarantined_reason(group_id).is_some() {
            return Ok(None);
        }
        // A seeded-but-unhydrated group holds a provisional Stable entry, so
        // the state gate below would fall through and persist deferred-peel
        // lifecycle normalization against unvalidated state (mdk#1161). No
        // deadline yet; the scheduler re-asks after hydration promotes it.
        if self.unhydrated_groups.contains(group_id) {
            return Ok(None);
        }
        if let Some(state) = self.epoch_manager.state(group_id)
            && !matches!(state, EpochState::Stable { .. })
        {
            return Ok(None);
        }
        // A failed batch runs before any sweep, so its retry time is the wake
        // (mdk#2684). Reporting rows ready meanwhile would spin the host on an
        // advance that waits for that batch. A deferred-peel generation still
        // sweeps first and keeps its own readiness.
        if self.storage.deferred_peel_generation(group_id)?.is_none()
            && self
                .storage
                .convergence_pass(group_id)?
                .is_some_and(|pass| pass.is_active() && pass.retry.is_some())
        {
            return Ok(None);
        }
        let now = self.convergence_now();
        let clock_id = self.convergence_clock_instance_id;
        let storage_gen_before = self.storage.deferred_peel_metadata_generation()?;
        let page_rows = MAX_DEFERRED_ROWS_PER_SWEEP;
        let page_limit = page_rows.saturating_add(1);

        // Reuse the saved continuation when neither storage nor peel context
        // moved: during active draining this checks the next bounded page and
        // returns `Some(0)` immediately; once settled it hits EOF in one probe
        // without rescanning already-attempted rows (mdk#5205).
        let saved_continuation = self
            .deferred_peel
            .get(group_id)
            .and_then(|state| state.retry_continuation.clone());
        let mut cursor: Option<(u64, u64)> = None;
        let mut earliest_deadline_ms: Option<u64> = None;
        let mut fingerprint: Option<[u8; 32]> = None;
        let mut resumed_from_cursor = false;
        if let Some(cont) = saved_continuation {
            let gen_matches = storage_gen_before.is_some_and(|g| g == cont.storage_generation);
            let clock_matches = cont.clock_instance_id == clock_id;
            if gen_matches && clock_matches {
                let fp = self.deferred_peel_context(group_id)?.full;
                fingerprint = Some(fp);
                if fp == cont.context_fingerprint {
                    resumed_from_cursor = true;
                    cursor = Some(cont.after_order);
                    earliest_deadline_ms = cont.earliest_residence_deadline_ms;
                }
            }
        }
        if !resumed_from_cursor && let Some(state) = self.deferred_peel.get_mut(group_id) {
            state.retry_continuation = None;
        }

        let mut to_persist = Vec::new();
        let mut last_scanned_order = cursor;
        loop {
            let mut page = self.storage.list_deferred_message_metadata_page(
                group_id,
                last_scanned_order,
                page_limit,
            )?;
            if page.is_empty() {
                break;
            }
            let has_more = page.len() > page_rows;
            if has_more {
                page.truncate(page_rows);
            }
            let page_last_order = page.last().map(|(order, _)| *order);
            let mut deferred: Vec<DeferredMessageMetadata> =
                page.drain(..).map(|(_, metadata)| metadata).collect();
            let normalization_pending = self.collect_normalized_deferred_peel_lifecycles(
                &mut deferred,
                now,
                MAX_DEFERRED_ROWS_PER_SWEEP,
                &mut to_persist,
            );
            let fp = match fingerprint {
                Some(fp) => fp,
                None => {
                    let fp = self.deferred_peel_context(group_id)?.full;
                    fingerprint = Some(fp);
                    fp
                }
            };
            // A background advance may yield with raw rows that have never
            // tried the new epoch or candidate graph. Their next wake is retry
            // work, not residence expiry. Stop at the first page with
            // unattempted or unnormalized work instead of scanning to EOF.
            let has_unattempted = deferred.iter().any(|record| {
                record
                    .deferred_peel
                    .as_ref()
                    .is_none_or(|lifecycle| lifecycle.last_context_fingerprint != Some(fp))
            });
            if normalization_pending || has_unattempted {
                if !self.persist_normalized_deferred_peel_lifecycles(group_id, &to_persist)?
                    && let Some(state) = self.deferred_peel.get_mut(group_id)
                {
                    state.retry_continuation = None;
                }
                return Ok(Some(0));
            }
            for record in &deferred {
                let deadline = record
                    .deferred_peel
                    .as_ref()
                    .expect("deferred lifecycle normalized")
                    .residence_deadline_monotonic_ms;
                earliest_deadline_ms = Some(match earliest_deadline_ms {
                    Some(current) => current.min(deadline),
                    None => deadline,
                });
            }
            last_scanned_order = page_last_order.or(last_scanned_order);
            if !has_more {
                break;
            }
        }
        if !self.persist_normalized_deferred_peel_lifecycles(group_id, &to_persist)? {
            if let Some(state) = self.deferred_peel.get_mut(group_id) {
                state.retry_continuation = None;
            }
            return Ok(Some(0));
        }
        let gen_after = self.storage.deferred_peel_metadata_generation()?;
        let gen_changed = storage_gen_before.is_some() && gen_after != storage_gen_before;
        if gen_changed {
            if let Some(state) = self.deferred_peel.get_mut(group_id) {
                state.retry_continuation = None;
            }
            return Ok(Some(0));
        }
        if let (Some(fp), Some(after_order), Some(gen_token)) =
            (fingerprint, last_scanned_order, storage_gen_before)
        {
            self.deferred_peel
                .entry(group_id.clone())
                .or_default()
                .retry_continuation = Some(DeferredPeelRetryContinuation {
                context_fingerprint: fp,
                clock_instance_id: clock_id,
                storage_generation: gen_token,
                after_order,
                earliest_residence_deadline_ms: earliest_deadline_ms,
            });
        }
        // An active generation barrier still gates convergence and canonical
        // application delivery even when no unattempted deferred rows remain
        // (for example, when a background slice spent its last budget unit just
        // before an already-attempted tail page). Schedule an immediate
        // completion pass so the sweep's atomic tail check clears the barrier
        // and resumes delivery.
        if self.storage.deferred_peel_generation(group_id)?.is_some() {
            return Ok(Some(0));
        }
        Ok(earliest_deadline_ms.map(|deadline| deadline.saturating_sub(now.monotonic_ms)))
    }

    /// Both halves of a deferred peel's context, from one storage walk.
    ///
    /// Anchors enter this by NAME, not by content — reading every anchor blob
    /// per fingerprint would cost more than the peels it saves. Historical
    /// context cache reuse separately checks storage's write generation.
    fn deferred_peel_context(
        &mut self,
        group_id: &GroupId,
    ) -> Result<DeferredPeelContext, EngineError> {
        let edges = self.stored_convergence_commit_edges(group_id)?;
        self.deferred_peel_context_for_edges(group_id, &edges)
    }

    fn deferred_peel_context_for_edges(
        &self,
        group_id: &GroupId,
        edges: &[CommitEdge],
    ) -> Result<DeferredPeelContext, EngineError> {
        let epoch = self.epoch_manager.epoch(group_id).unwrap_or_default();
        let mut names: Vec<String> = self
            .available_past_peel_snapshots(group_id)?
            .into_iter()
            .map(|(snapshot_epoch, name)| format!("{}:{name}", snapshot_epoch.0))
            .collect();
        names.sort();
        let mut hasher = Sha256::new();
        hasher.update(b"cgka-engine-deferred-peel-context/v1");
        hasher.update(epoch.0.to_be_bytes());
        for name in names {
            hasher.update((name.len() as u64).to_be_bytes());
            hasher.update(name.as_bytes());
        }
        // Everything hashed so far is the live half; fork it before the
        // commit graph so the budget's unit costs no second storage walk.
        let mut live = [0u8; 32];
        live.copy_from_slice(&hasher.clone().finalize());
        // The stored commit graph is part of the peel context too: candidate
        // branch states are derived from it, so a newly retained rival commit
        // adds a readable context even though the live epoch and the retained
        // anchor set are both unchanged. Without this term the gate would stay
        // armed exactly where it must not — on a device holding its own branch
        // while a rival branch's traffic sits unreadable.
        let digests: BTreeSet<[u8; 32]> = edges
            .iter()
            .map(|(_source_epoch, digest)| *digest)
            .collect();
        for digest in digests {
            hasher.update(digest);
        }
        let mut full = [0u8; 32];
        full.copy_from_slice(&hasher.finalize());
        Ok(DeferredPeelContext { live, full })
    }

    /// `(source_epoch, digest)` of the stored commits that can contribute to
    /// this group's convergence graph, in listing order.
    ///
    /// The fingerprint gate computes this set at least twice per sweep and
    /// the deferral-lineage probe once per deferred message, so a row's
    /// decode + TLS parse + digest is remembered in
    /// `DeferredPeelGroupState::commit_digest_memo` and paid once per stored
    /// payload version instead of once per computation. State membership is
    /// re-read from the fresh listing every call, and each reuse revalidates
    /// the payload hash; only the payload verdict is memoized.
    fn stored_convergence_commit_edges(
        &mut self,
        group_id: &GroupId,
    ) -> Result<Vec<CommitEdge>, EngineError> {
        let records = self.storage.list_openmls_messages_in_states(
            group_id,
            &crate::openmls_projection::OPENMLS_COMMIT_INPUT_STATES,
            EpochId(0),
            OpenMlsContentFilter::Commits,
        )?;
        let mut memo = std::mem::take(
            &mut self
                .deferred_peel
                .entry(group_id.clone())
                .or_default()
                .commit_digest_memo,
        );
        let mut next_memo = HashMap::with_capacity(records.len());
        let mut edges = Vec::new();
        for record in records {
            // The memo entry is valid only for the payload bytes it was
            // computed from: a same-id row can be overwritten under a
            // different payload variant (RawTransport re-persisted as
            // OpenMlsWire, #369), which must re-classify.
            let payload_hash: [u8; 32] = Sha256::digest(&record.payload).into();
            let verdict = match memo.remove(&record.id) {
                Some((memo_hash, verdict)) if memo_hash == payload_hash => verdict,
                _ => decode_openmls_wire_projection(&record.payload)
                    .filter(|(_message, projection)| {
                        projection.kind == crate::openmls_projection::OpenMlsContentKind::Commit
                    })
                    .and_then(|(_message, projection)| {
                        Some((projection.source_epoch?, projection.message_digest))
                    }),
            };
            if let Some(edge) = verdict {
                edges.push(edge);
            }
            next_memo.insert(record.id, (payload_hash, verdict));
        }
        self.deferred_peel
            .entry(group_id.clone())
            .or_default()
            .commit_digest_memo = next_memo;
        Ok(edges)
    }

    /// Reconstruct exact deferred-peel usage across this account on the first
    /// capacity-sensitive ingest. State-filtered reads avoid decoding unrelated
    /// history, and the result is maintained incrementally for the rest of the
    /// engine incarnation.
    pub(crate) fn ensure_peel_deferred_usage_initialized(&mut self) -> Result<(), EngineError> {
        if self.deferred_peel_account.counted {
            return Ok(());
        }

        let mut account_bytes = 0_usize;
        let mut peak_group_rows = 0_usize;
        let mut peak_group_bytes = 0_usize;
        for group_id in self.storage.list_groups()? {
            let records = self.storage.list_messages_in_states(
                &group_id,
                &[MessageState::PeelDeferred],
                EpochId(0),
            )?;
            let rows = records.len();
            let bytes = records.iter().fold(0_usize, |sum, record| {
                sum.saturating_add(record.payload.len())
            });
            // Per-group state is reconstructed for every group; only the
            // account total is scoped to sweepable ones.
            let sweep_is_blocked = self.deferred_peel_sweep_is_blocked(&group_id);
            let state = self.deferred_peel.entry(group_id).or_default();
            state.deferred_rows = rows;
            state.deferred_bytes = bytes;
            state.deferred_payload_bytes_by_id = records
                .into_iter()
                .map(|record| {
                    let payload_bytes = record.payload.len();
                    (record.id, payload_bytes)
                })
                .collect();
            if !sweep_is_blocked {
                account_bytes = account_bytes.saturating_add(bytes);
            }
            // `peak_group_*` stay account-wide on purpose: a blocked group's
            // rows are real per-group usage and still bind its per-group cap,
            // even though nothing is waiting to sweep them. The third metric,
            // `deferred_peel_peak_bytes_per_account`, instead receives
            // `account_bytes` below, so it reports the sweepable-scoped total
            // the cap is actually compared against.
            peak_group_rows = peak_group_rows.max(rows);
            peak_group_bytes = peak_group_bytes.max(bytes);
        }
        self.deferred_peel_account.bytes = account_bytes;
        self.deferred_peel_account.counted = true;
        self.engine_metrics.note_deferred_peel_usage(
            peak_group_rows,
            peak_group_bytes,
            account_bytes,
        );
        Ok(())
    }

    /// Stop counting one group's retained rows toward the account total because
    /// it just stopped being sweepable, and its inverse. Together these keep a
    /// quarantine transition exact in both directions without a second copy of
    /// the membership rule: the amount moved is always the per-group state the
    /// reconstruction would have used.
    ///
    /// Both no-op before the reconstruction has run — an uncounted total is
    /// rebuilt from the predicate anyway — and for a group with no retained
    /// rows.
    pub(crate) fn discharge_deferred_peel_account_for_group(&mut self, group_id: &GroupId) {
        let bytes = self.charged_deferred_peel_bytes(group_id);
        if bytes > 0 {
            self.deferred_peel_account.bytes =
                self.deferred_peel_account.bytes.saturating_sub(bytes);
            self.deferred_peel_account.note_account_bytes_released();
        }
    }

    /// Inverse of [`Self::discharge_deferred_peel_account_for_group`].
    pub(crate) fn recharge_deferred_peel_account_for_group(&mut self, group_id: &GroupId) {
        let bytes = self.charged_deferred_peel_bytes(group_id);
        self.deferred_peel_account.bytes = self.deferred_peel_account.bytes.saturating_add(bytes);
    }

    // Reads the durable halt marker of a group entering or leaving quarantine,
    // which the gated read refuses (see clippy.toml). After a failed rewind
    // restore it is the anchor's record: a halted group never enters a rewind
    // window, and a window that halts the group writes the marker.
    #[expect(
        clippy::disallowed_methods,
        reason = "counts a quarantined group's charged bytes, which the gated read refuses"
    )]
    fn charged_deferred_peel_bytes(&self, group_id: &GroupId) -> usize {
        if !self.deferred_peel_account.counted {
            return 0;
        }
        // A group that is *also* halted contributes nothing either way: the
        // reconstruction and the per-row add both skipped it for the halt, and
        // lifting its quarantine leaves the sweep refusing it just the same. So
        // the amount a quarantine transition moves is keyed on the rest of the
        // predicate, not on the quarantine alone.
        //
        // The durable marker is the fallback because `Engine::ensure_hydrated`
        // retracts the provisional epoch entry before re-deriving it, so the
        // in-memory halt is absent for exactly the window in which a failed
        // hydration lands a quarantine. A storage error here can only move
        // bytes that the next reconstruction puts back.
        if self.epoch_manager.is_unrecoverable(group_id)
            || self
                .storage
                .get_group(group_id)
                .is_ok_and(|group| group.unrecoverable)
        {
            return 0;
        }
        self.deferred_peel
            .get(group_id)
            .map_or(0, |state| state.deferred_bytes)
    }

    /// Refresh one group's cached usage from a durable row enumeration. This
    /// also reconciles the account total when it has already been initialized.
    fn refresh_peel_deferred_group_usage(
        &mut self,
        group_id: &GroupId,
        records: &[DeferredMessageMetadata],
    ) {
        let rows = records.len();
        let bytes = records.iter().fold(0_usize, |sum, record| {
            sum.saturating_add(record.payload_len)
        });
        let state = self.deferred_peel.entry(group_id.clone()).or_default();
        let previous_rows = state.deferred_rows;
        let previous_bytes = state.deferred_bytes;
        state.deferred_rows = rows;
        state.deferred_bytes = bytes;
        if rows < previous_rows || bytes < previous_bytes {
            state.capacity_refusal_cache = None;
        }
        state.deferred_payload_bytes_by_id = records
            .iter()
            .map(|record| (record.id.clone(), record.payload_len))
            .collect();
        // Incremental deferral already charges a group that started retaining
        // rows after the account-wide reconstruction. Always reconcile the
        // cached contribution as a delta; treating that group as previously
        // uncounted would add its bytes a second time on its first sweep.
        self.deferred_peel_account
            .reconcile_group_bytes(previous_bytes, bytes);
        if bytes < previous_bytes {
            self.deferred_peel_account.note_account_bytes_released();
        }
        self.engine_metrics
            .note_deferred_peel_usage(rows, bytes, self.deferred_peel_account.bytes);
    }

    /// Check row, per-group byte, and account-wide byte capacity for one
    /// `PeelDeferred` write. Returns `Ok(None)` when there is capacity, or
    /// `Ok(Some(resource))` naming the first limit exceeded.
    /// `previous_payload_bytes` is present when this is a replacement of an
    /// already-retained id, in which case only growth is charged and no row
    /// slot is consumed.
    pub(crate) fn peel_deferred_capacity_refusal(
        &mut self,
        group_id: &GroupId,
        previous_payload_bytes: Option<usize>,
        incoming_payload_bytes: usize,
    ) -> Result<Option<DeferredPeelCapacityResource>, EngineError> {
        self.ensure_peel_deferred_usage_initialized()?;
        let incoming_rows = usize::from(previous_payload_bytes.is_none());
        let additional_bytes =
            incoming_payload_bytes.saturating_sub(previous_payload_bytes.unwrap_or_default());
        // Read before the `deferred_peel` borrow below. A blocked group's rows
        // never enter the account total, so measuring its inbound against that
        // total would let live groups' backlog decide whether a parked group
        // may retain anything — the account-wide refusal this rule removes,
        // arriving from the admission side instead. Its per-group cap, checked
        // below, is its bound.
        let charges_account = !self.deferred_peel_sweep_is_blocked(group_id);
        let state = self.deferred_peel.entry(group_id.clone()).or_default();
        let account_has_capacity = additional_bytes == 0
            || !charges_account
            || self
                .deferred_peel_account
                .bytes
                .saturating_add(additional_bytes)
                <= self.deferred_peel_account_byte_limit;
        let refusal = state
            .capacity_refusal(
                incoming_rows,
                additional_bytes,
                self.deferred_peel_row_limit,
                self.deferred_peel_group_byte_limit,
            )
            .or_else(|| {
                (!account_has_capacity).then_some(DeferredPeelCapacityResource::BytesPerAccount)
            });
        if let Some(resource) = refusal {
            self.engine_metrics
                .note_deferred_peel_capacity_refusal(resource);
        }
        Ok(refusal)
    }

    /// Prepare the exact bytes that admission measures and persistence writes.
    /// Encoding bounds are a local retention limit, not an internal drain
    /// failure, so callers translate codec failure to the typed capacity
    /// refusal path.
    pub(crate) fn prepare_deferred_peel_payload(
        &self,
        msg: &TransportMessage,
    ) -> Result<PreparedDeferredPeelPayload, DeferredPeelPayloadPreparationError> {
        let previous_payload_bytes =
            previous_deferred_payload_bytes(self.storage.get_message(&msg.id))
                .map_err(DeferredPeelPayloadPreparationError::Storage)?;
        let encoded_payload = StoredMessagePayload::raw_transport(msg.clone())
            .encode()
            .map_err(|_| DeferredPeelPayloadPreparationError::CodecLimit)?;
        Ok(PreparedDeferredPeelPayload {
            previous_payload_bytes,
            encoded_payload,
        })
    }

    fn past_peel_anchor_fingerprints(
        &self,
        group_id: &GroupId,
        current_epoch: EpochId,
    ) -> Option<Vec<(String, [u8; 32])>> {
        let snapshots = self.available_past_peel_snapshots(group_id).ok()?;
        let mut anchors = Vec::new();
        for (source_epoch, snapshot_name) in snapshots {
            if source_epoch >= current_epoch {
                continue;
            }
            // Fail closed if any retained anchor lacks a content fingerprint:
            // without it we cannot detect a same-name anchor replacement.
            let fingerprint = self
                .storage
                .group_snapshot_fingerprint(group_id, &snapshot_name)
                .ok()??;
            anchors.push((snapshot_name, fingerprint));
        }
        anchors.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        Some(anchors)
    }

    pub(super) fn is_cached_capacity_refusal(
        &mut self,
        group_id: &GroupId,
        msg: &TransportMessage,
        current_epoch: EpochId,
        pre_mls_group_gen: Option<u64>,
        pre_past_peel_gen: Option<u64>,
    ) -> bool {
        // Take the cache once so every early `return false` drops it
        // automatically, and healthy groups (`None`) pay zero storage reads or
        // digest hashing.
        let Some(mut cache) = self
            .deferred_peel
            .get_mut(group_id)
            .and_then(|state| state.capacity_refusal_cache.take())
        else {
            return false;
        };

        let (Some(mls_group_gen), Some(current_past_gen)) = (pre_mls_group_gen, pre_past_peel_gen)
        else {
            return false;
        };

        let current_stamp = CapacityRefusalStamp {
            epoch: current_epoch,
            mls_group_generation: mls_group_gen,
            global_invalidation_gen: self.deferred_peel_account.global_invalidation_gen,
        };
        if cache.stamp != current_stamp
            || !cache.account_capacity_valid(self.deferred_peel_account.account_byte_release_gen)
        {
            return false;
        }

        if current_past_gen != cache.past_peel_generation {
            // Another group's write or a local snapshot mutation moved the
            // account-wide `past_peel_context_generation`. Revalidate this
            // group's retained-anchor fingerprints coherently and rebase on
            // match; otherwise drop the cache so the event peels normally.
            let Ok(before) = self.storage.past_peel_context_generation() else {
                return false;
            };
            let Some(current_anchors) = self.past_peel_anchor_fingerprints(group_id, current_epoch)
            else {
                return false;
            };
            if self.storage.past_peel_context_generation().ok() != Some(before)
                || self.storage.mls_group_write_generation(group_id) != Some(mls_group_gen)
                || cache.anchor_fingerprints != current_anchors
            {
                return false;
            }
            cache.past_peel_generation = before;
        }

        let hit = cache.keys.contains(&capacity_refusal_key(msg));
        if let Some(state) = self.deferred_peel.get_mut(group_id) {
            state.capacity_refusal_cache = Some(cache);
        }
        hit
    }

    pub(super) fn remember_capacity_refusal(
        &mut self,
        group_id: &GroupId,
        msg: &TransportMessage,
        current_epoch: EpochId,
        pre_mls_group_gen: Option<u64>,
        pre_past_peel_gen: Option<u64>,
        refused_resource: DeferredPeelCapacityResource,
    ) {
        // Without both storage generations, validity across out-of-band or
        // snapshot writes cannot be proven; fail closed and skip caching.
        let (Some(pre_group_gen), Some(pre_past_gen)) = (pre_mls_group_gen, pre_past_peel_gen)
        else {
            return;
        };
        // Cache only when neither the group's OpenMLS state nor any snapshot
        // generation moved between loading `MlsGroup` and recording this refusal.
        if self.storage.mls_group_write_generation(group_id) != Some(pre_group_gen)
            || self.storage.past_peel_context_generation().ok() != Some(pre_past_gen)
        {
            return;
        }
        let stamp = CapacityRefusalStamp {
            epoch: current_epoch,
            mls_group_generation: pre_group_gen,
            global_invalidation_gen: self.deferred_peel_account.global_invalidation_gen,
        };
        let account_byte_release_gen = self.deferred_peel_account.account_byte_release_gen;
        let key = capacity_refusal_key(msg);
        // Reuse already-verified anchor fingerprints when generations and
        // account-capacity validity still match, avoiding re-reading and
        // hashing snapshot blobs on every newly refused delivery.
        if let Some(cache) = self
            .deferred_peel
            .get_mut(group_id)
            .and_then(|state| state.capacity_refusal_cache.as_mut())
            && cache.stamp == stamp
            && cache.past_peel_generation == pre_past_gen
            && cache.account_capacity_valid(account_byte_release_gen)
        {
            cache.note_refusal_resource(refused_resource, account_byte_release_gen);
            cache.keys.insert(key);
            return;
        }
        let Some(anchor_fingerprints) = self.past_peel_anchor_fingerprints(group_id, current_epoch)
        else {
            return;
        };
        if self.storage.mls_group_write_generation(group_id) != Some(pre_group_gen)
            || self.storage.past_peel_context_generation().ok() != Some(pre_past_gen)
        {
            return;
        }
        let state = self.deferred_peel.entry(group_id.clone()).or_default();
        match state.capacity_refusal_cache.as_mut() {
            Some(cache)
                if cache.stamp == stamp
                    && cache.anchor_fingerprints == anchor_fingerprints
                    && cache.account_capacity_valid(account_byte_release_gen) =>
            {
                cache.past_peel_generation = pre_past_gen;
                cache.note_refusal_resource(refused_resource, account_byte_release_gen);
                cache.keys.insert(key);
            }
            _ => {
                let mut keys = crate::bounded_id_set::BoundedIdSet::with_capacity(
                    MAX_CAPACITY_REFUSED_IDS_PER_GROUP,
                );
                keys.insert(key);
                state.capacity_refusal_cache = Some(CapacityRefusalCache {
                    stamp,
                    account_byte_release_gen: (refused_resource
                        == DeferredPeelCapacityResource::BytesPerAccount)
                        .then_some(account_byte_release_gen),
                    past_peel_generation: pre_past_gen,
                    anchor_fingerprints,
                    keys,
                });
            }
        }
    }

    pub(crate) fn peel_deferred_capacity_refused(
        &mut self,
        group_id: &GroupId,
        message_id: &MessageId,
    ) -> IngestOutcome {
        self.retryable_unpersisted_ingest_id = Some(message_id.clone());
        self.deferred_peel
            .entry(group_id.clone())
            .or_default()
            .yield_for_transport_redelivery = true;
        if self.should_audit_peel_deferred_cap_rejection(group_id) {
            self.audit_group(
                group_id,
                marmot_forensics::AuditEventKind::Rejection {
                    msg_id: hex::encode(message_id.as_slice()),
                    reason: crate::message_disposition::MessageDisposition::DeferredCapacityRefused
                        .tag()
                        .to_string(),
                },
            );
        }
        IngestOutcome::ResourceRefused {
            group_id: group_id.clone(),
            resource: InboundResourceLimit::TransportDeferredCapacity,
        }
    }

    pub(crate) fn note_peel_deferred_row_persisted(
        &mut self,
        group_id: &GroupId,
        message_id: &MessageId,
        payload_bytes: usize,
    ) {
        // The account total sums only sweepable groups, so this add has to skip
        // exactly the groups `ensure_peel_deferred_usage_initialized` skips —
        // ingest keeps retaining rows for a quarantined group, and charging
        // them would let the account creep back up one retained row at a time.
        // The per-group add below is unconditional: the per-group cap is the
        // only thing bounding a blocked group's backlog.
        let charges_account = !self.deferred_peel_sweep_is_blocked(group_id);
        let (group_rows, group_bytes) = {
            let state = self.deferred_peel.entry(group_id.clone()).or_default();
            match state.note_row_persisted(message_id.clone(), payload_bytes) {
                Some(previous) => {
                    if payload_bytes < previous {
                        state.capacity_refusal_cache = None;
                    }
                    if charges_account && self.deferred_peel_account.counted {
                        self.deferred_peel_account.bytes = self
                            .deferred_peel_account
                            .bytes
                            .saturating_sub(previous)
                            .saturating_add(payload_bytes);
                    }
                    if payload_bytes < previous {
                        self.deferred_peel_account.note_account_bytes_released();
                    }
                }
                None => {
                    if charges_account && self.deferred_peel_account.counted {
                        self.deferred_peel_account.bytes = self
                            .deferred_peel_account
                            .bytes
                            .saturating_add(payload_bytes);
                    }
                }
            }
            (state.deferred_rows, state.deferred_bytes)
        };
        self.engine_metrics.note_deferred_peel_usage(
            group_rows,
            group_bytes,
            self.deferred_peel_account.bytes,
        );
    }

    /// Drop exporter-bearing candidate contexts for one group. The aggregate
    /// metric deliberately records only that stale work was discarded; the
    /// group, fingerprint, generation, and branch identities never leave
    /// engine memory.
    pub(crate) fn invalidate_deferred_peel_candidate_cache(&mut self, group_id: &GroupId) {
        if let Some(state) = self.deferred_peel.get_mut(group_id) {
            state.capacity_refusal_cache = None;
            state.retry_continuation = None;
            if !state
                .past_peel_contexts
                .as_ref()
                .is_some_and(|contexts| contexts.demote().is_ok())
            {
                state.past_peel_contexts = None;
            }
        }
        self.clear_peel_candidates(group_id);
    }

    fn clear_peel_candidates(&mut self, group_id: &GroupId) {
        let canonical_pending = self.canonical_replays.contains_key(group_id);
        let peel_pending = self.peel_replays.contains_key(group_id);
        if canonical_pending || peel_pending {
            tracing::debug!(
                target: "cgka_engine::replay_slice",
                method = "invalidate_deferred_peel_candidate_cache",
                canonical_pending,
                peel_pending,
                "discarding candidate continuations"
            );
        }
        self.canonical_replays.remove(group_id);
        self.peel_replays.remove(group_id);
        self.clear_completed_candidate_cache(group_id);
    }

    fn clear_completed_candidate_cache(&mut self, group_id: &GroupId) {
        let invalidated = self
            .deferred_peel
            .get_mut(group_id)
            .is_some_and(|state| state.candidate_cache.take().is_some());
        if invalidated {
            self.engine_metrics
                .note_deferred_peel_candidate_cache_invalidation();
            tracing::debug!(
                target: "cgka_engine::message_processor",
                method = "invalidate_deferred_peel_candidate_cache",
                "invalidated deferred-peel candidate cache"
            );
        }
    }

    /// The group's retained-anchor peel contexts, until the next invalidation.
    fn past_peel_contexts(
        &mut self,
        group_id: &GroupId,
    ) -> Arc<crate::message_processor::ingest::PastPeelContextCache> {
        let state = self.deferred_peel.entry(group_id.clone()).or_default();
        Arc::clone(state.past_peel_contexts.get_or_insert_default())
    }

    /// Bookkeeping for a row leaving `PeelDeferred` (applied, reclassified,
    /// invalidated, or terminally failed): release its flood-cap slot and its
    /// attempt-tracking entry. Once the backlog drops back below the cap, the
    /// cap-rejection audit re-arms so a fresh cap-full episode is recorded
    /// once more.
    pub(crate) fn note_peel_deferred_row_retired(&mut self, record: &MessageRecord) {
        self.note_peel_deferred_row_retired_by_id(&record.group_id, &record.id);
    }

    /// Release the flood-cap slot of a row that has left `PeelDeferred`, given
    /// its state before re-ingest and `current` after.
    ///
    /// The slot belongs to the STATE, not to whoever stamped it. On the direct
    /// path (wrapper and content share one id) a content row replaces a
    /// `PeelDeferred` raw row under that id without going through
    /// [`Self::retire_raw_wrapper`], so keying the release on the transition is
    /// the only way it fires for both shapes.
    fn release_cap_slot_if_row_left_peel_deferred(
        &mut self,
        record: &MessageRecord,
        current: Option<MessageState>,
    ) {
        if record.state == MessageState::PeelDeferred && current != Some(MessageState::PeelDeferred)
        {
            self.note_peel_deferred_row_retired(record);
        }
    }

    /// [`Self::note_peel_deferred_row_retired`] keyed by the only two fields
    /// it reads, for callers holding metadata rather than a whole record (the
    /// payload bytes come from `deferred_payload_bytes_by_id`, not the row).
    pub(crate) fn note_peel_deferred_row_retired_by_id(
        &mut self,
        group_id: &GroupId,
        id: &MessageId,
    ) {
        let account_was_full = self.deferred_peel_account.counted
            && self.deferred_peel_account.bytes >= self.deferred_peel_account_byte_limit;
        let local_reopened = if let Some(state) = self.deferred_peel.get_mut(group_id) {
            let Some(payload_bytes) = state.deferred_payload_bytes_by_id.remove(id) else {
                return;
            };
            state.capacity_refusal_cache = None;
            state.deferred_rows = state.deferred_rows.saturating_sub(1);
            state.deferred_bytes = state.deferred_bytes.saturating_sub(payload_bytes);
            if self.deferred_peel_account.counted {
                self.deferred_peel_account.bytes = self
                    .deferred_peel_account
                    .bytes
                    .saturating_sub(payload_bytes);
            }
            self.deferred_peel_account.note_account_bytes_released();
            state.deferred_rows < self.deferred_peel_row_limit
                && state.deferred_bytes < self.deferred_peel_group_byte_limit
                && self.deferred_peel_account.bytes < self.deferred_peel_account_byte_limit
        } else {
            false
        };
        let account_reopened = account_was_full
            && self.deferred_peel_account.bytes < self.deferred_peel_account_byte_limit;
        if account_reopened {
            // The account limit is shared by every group. Releasing bytes in
            // one group starts a fresh capacity episode for any other group
            // that was previously refused while the aggregate was full.
            for state in self.deferred_peel.values_mut() {
                state.cap_rejection_audited = false;
            }
        } else if local_reopened && let Some(state) = self.deferred_peel.get_mut(group_id) {
            state.cap_rejection_audited = false;
        }
    }

    /// Whether a cap-exceeded `Rejection` should be audited now: `true` only
    /// the first time the cap is hit for the current cap-full episode, so a
    /// sustained attacker flood past the cap does not emit one audit write
    /// per rejected message (mdk#339). Re-arms via
    /// [`Self::note_peel_deferred_row_retired`] once the backlog drains.
    pub(crate) fn should_audit_peel_deferred_cap_rejection(&mut self, group_id: &GroupId) -> bool {
        let state = self.deferred_peel.entry(group_id.clone()).or_default();
        if state.cap_rejection_audited {
            return false;
        }
        state.cap_rejection_audited = true;
        true
    }

    /// Discard every queued outbound intent for a group whose local copy is
    /// marked removed. A removed copy must never prepare or publish anything
    /// (member-departure.md, "Realizing removal"), so a durably queued intent
    /// — e.g. one accepted mid-convergence just before the removal was
    /// realized — is terminally unsendable: leaving it queued would make every
    /// later drain re-fail it through the removed-copy send gate forever. The
    /// marker and queue deletion commit together. A newly removed copy or a
    /// nonempty discarded queue emits device-local termination so the app can
    /// withdraw pending work; an already removed empty copy remains silent.
    /// Each discarded intent leaves a forensic `Rejection` audit row plus an
    /// aggregate trace line. Returns the number discarded.
    pub(crate) fn discard_queued_outbound_intents_for_removed_group(
        &mut self,
        group_id: &GroupId,
    ) -> Result<usize, EngineError> {
        self.discard_queued_outbound_intents_with_termination(group_id, false)
    }

    /// Announce a new local termination even with an empty queue; steady-state
    /// terminal advances must remain silent so they cannot re-arm app work.
    pub(crate) fn discard_queued_outbound_intents_with_termination(
        &mut self,
        group_id: &GroupId,
        announce_transition: bool,
    ) -> Result<usize, EngineError> {
        let prepared = self.storage.with_transaction(|storage| {
            let record = self.live_group_record_in(storage, group_id)?;
            prepare_local_group_termination(storage, record)
        })?;
        Ok(self.finish_local_group_termination(group_id, prepared, announce_transition))
    }

    /// Publish terminal effects and reconcile derived state after durable commit.
    pub(crate) fn finish_local_group_termination(
        &mut self,
        group_id: &GroupId,
        prepared: LocalGroupTermination,
        announce_transition: bool,
    ) -> usize {
        let LocalGroupTermination {
            queued,
            retired,
            voluntary,
            disbanded,
            newly_removed,
        } = prepared;
        self.drop_self_remove_auto_commit_schedules_for_group(group_id);
        self.invalidate_deferred_peel_candidate_cache(group_id);
        self.leave_requests.remove(group_id);
        self.leaving_groups.remove(group_id);
        self.pending_confirmation_replays.remove(group_id);
        self.valid_proposal_groups.remove(group_id);
        self.queued_intent_by_message
            .retain(|_, (queued_group, _)| queued_group != group_id);
        self.epoch_manager.unlink_queued_intents_of(group_id);
        self.epoch_manager.unlink_host_changes_of(group_id);
        self.release_retired_deferred_peel_rows(&retired);
        if !disbanded && (announce_transition || newly_removed || !queued.is_empty()) {
            self.events_buf
                .push_back(cgka_traits::engine::GroupEvent::LocalGroupCopyTerminated {
                    group_id: group_id.clone(),
                    voluntary,
                });
        }
        if queued.is_empty() {
            return 0;
        }
        for record in &queued {
            self.audit_group(
                group_id,
                marmot_forensics::AuditEventKind::Rejection {
                    msg_id: hex::encode(record.id.as_slice()),
                    reason: "queued_outbound_intent_discarded_group_removed".to_string(),
                },
            );
        }
        // Privacy-safe: aggregate count only, no group ids or intent contents
        // (observability.md).
        tracing::info!(
            target: "cgka_engine::message_processor",
            method = "discard_queued_outbound_intents_for_removed_group",
            discarded = queued.len(),
            "discarded queued outbound intents for a removed group copy"
        );
        queued.len()
    }

    pub(crate) fn queue_outbound_intent(
        &mut self,
        group_id: GroupId,
        intent: SendIntent,
        reissue_attempts: u32,
    ) -> Result<SendResult, EngineError> {
        let queue_started = self.monotonic.elapsed();
        let record =
            self.prepare_queued_outbound_intent(group_id.clone(), intent, reissue_attempts)?;
        let intent_id = record.id.clone();
        self.storage.put_queued_outbound_intent(&record)?;
        // The drain is what releases this row, so writing it and arming the
        // drain are one step — see `has_queued_outbound_intents`. `Stable` is
        // the drain's own precondition: a group held by a publish or a halt
        // gets its arm from the seam that ends the hold
        // (`schedule_drain_for_retained_outbound_intents`), and arming into the
        // hold would only spend the schedule on a drain that returns early.
        if self
            .epoch_manager
            .state(&group_id)
            .is_some_and(EpochState::is_stable)
        {
            self.schedule_pending_convergence_group(&group_id);
        }
        let result = SendResult::Queued {
            group_id,
            intent_id,
        };
        self.engine_metrics
            .note_outbound_queue_accept_ms(self.elapsed_ms_since(queue_started));
        Ok(result)
    }

    /// Prepare a queue row without changing storage or the scheduler, so a
    /// caller can transfer another durable intent into the queue atomically.
    pub(crate) fn prepare_queued_outbound_intent(
        &self,
        group_id: GroupId,
        intent: SendIntent,
        reissue_attempts: u32,
    ) -> Result<QueuedOutboundIntent, EngineError> {
        if matches!(&intent, SendIntent::RecoverMembers { .. }) {
            return Err(EngineError::GroupRecoveryUnsettled { group_id });
        }
        let created_at_ms = self.convergence_now_ms();
        let existing = self.storage.list_queued_outbound_intents(&group_id)?;
        // Refuse before serializing or writing anything. The caller persists
        // the prepared row, so a refusal leaves nothing to compensate.
        if existing.len() >= MAX_QUEUED_OUTBOUND_INTENTS_PER_GROUP {
            return Err(EngineError::QueuedOutboundAtCapacity { group_id });
        }
        let intent_bytes =
            serde_json::to_vec(&intent).map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
        let mut nonce = [0u8; 16];
        self.entropy.fill_bytes(&mut nonce);
        let mut disambiguator = 0u64;
        let intent_id = loop {
            let mut hasher = Sha256::new();
            hasher.update(b"marmot-queued-outbound-intent/v2");
            hasher.update(group_id.as_slice());
            hasher.update(self.identity.self_id().as_slice());
            hasher.update(created_at_ms.to_be_bytes());
            hasher.update(nonce);
            hasher.update(disambiguator.to_be_bytes());
            hasher.update(&intent_bytes);
            let candidate = MessageId::new(hasher.finalize().to_vec());
            if !existing.iter().any(|queued| queued.id == candidate) {
                break candidate;
            }
            disambiguator += 1;
        };
        Ok(QueuedOutboundIntent {
            id: intent_id,
            group_id,
            intent,
            created_at_ms,
            reissue_attempts,
        })
    }

    /// Queue a `GroupStateChanged` event for the application to synthesize into
    /// a durable kind-1210 group system row. `origin_commit_id` carries the
    /// transport id of the commit that produced this change (when attributable),
    /// so the row can be invalidated by origin commit if that commit later loses
    /// a fork. Reorg-driven re-derivations that cannot resolve a single commit
    /// pass `None`.
    pub(crate) fn push_group_state_change(
        &mut self,
        group_id: &GroupId,
        epoch: EpochId,
        actor: Option<MemberId>,
        change: GroupStateChange,
        origin_commit_id: Option<MessageId>,
    ) {
        self.audit_group(
            group_id,
            crate::audit_helpers::group_state_changed_event(
                epoch,
                actor.as_ref(),
                &change,
                origin_commit_id.as_ref(),
            ),
        );
        self.events_buf.push_back(GroupEvent::GroupStateChanged {
            group_id: group_id.clone(),
            epoch,
            actor,
            change,
            origin_commit_id,
        });
    }

    /// Replay the input that a publication or a removal held back. The change
    /// that lets it in is already durable, so a replay that fails is retained
    /// work with a wake of its own, never a failure of that change.
    pub(crate) fn replay_buffered_messages(&mut self, group_id: &GroupId) {
        self.deferred_peel
            .entry(group_id.clone())
            .or_default()
            .confirmation_replay_visited
            .clear();
        match self.replay_buffered_messages_with_execution(group_id, None) {
            Ok(_) => {
                self.pending_confirmation_replays.remove(group_id);
            }
            Err(error) => {
                self.pending_confirmation_replays.insert(group_id.clone());
                self.schedule_pending_convergence_group(group_id);
                tracing::warn!(
                    target: "cgka_engine::message_processor",
                    method = "replay_buffered_messages",
                    error_code = "buffered_replay_failed",
                    transient = error.is_transient(),
                    "buffered inbound replay deferred"
                );
            }
        }
    }

    /// Replay complete input operations within the caller's shared background allowance.
    /// Synchronous publication and rejoin callers pass no budget.
    fn replay_buffered_messages_with_execution(
        &mut self,
        group_id: &GroupId,
        mut execution: Option<&mut DeferredPeelExecution<'_>>,
    ) -> Result<bool, EngineError> {
        use ingest::GroupMessageIngestOutcome::{Deferred, Outcome};

        if execution
            .as_ref()
            .is_some_and(|budget| budget.exhausted(self.monotonic.elapsed()))
        {
            return Ok(false);
        }
        // Only states the loop below can act on; the storage backend skips
        // fetching and decoding terminal/record-only rows entirely, which
        // keeps a re-join from re-parsing the group's whole message history.
        let mut records = self.storage.list_messages_in_states(
            group_id,
            &[
                MessageState::Created,
                MessageState::Retryable,
                MessageState::PeelDeferred,
            ],
            EpochId(0),
        )?;
        if execution.is_some() {
            let retained_ids: HashSet<_> = records.iter().map(|record| &record.id).collect();
            let visited = &mut self
                .deferred_peel
                .entry(group_id.clone())
                .or_default()
                .confirmation_replay_visited;
            visited.retain(|id| retained_ids.contains(id));
            records.retain(|record| !visited.contains(&record.id));
        }
        for (index, record) in records.into_iter().enumerate() {
            if let Some(budget) = execution.as_mut() {
                // Admission above reserves one complete row: preparation may
                // consume the deadline, but must not cause endless empty turns.
                if index != 0 && budget.exhausted(self.monotonic.elapsed()) {
                    return Ok(false);
                }
                budget.consume_row();
            }
            if !matches!(
                record.state,
                MessageState::Created | MessageState::Retryable | MessageState::PeelDeferred
            ) {
                continue;
            }
            let stored_payload = StoredMessagePayload::decode(&record.payload)
                .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
            let Some(msg) = stored_payload.as_raw_transport() else {
                if execution.is_some() {
                    self.deferred_peel
                        .entry(group_id.clone())
                        .or_default()
                        .confirmation_replay_visited
                        .insert(record.id);
                }
                continue;
            };
            let was_peel_deferred = record.state == MessageState::PeelDeferred;
            // Fetched per row: a row that applies invalidates the contexts,
            // and the rows behind it must not be offered stale ones.
            let past_contexts = self.past_peel_contexts(group_id);
            match self.ingest_group_message_from_sweep(
                msg,
                group_id.as_slice(),
                ingest::DeferredPeelSweep::REPLAY.with_past_contexts(Some(&past_contexts)),
            ) {
                Ok(
                    Deferred(_)
                    | Outcome(
                        IngestOutcome::Buffered { .. }
                        | IngestOutcome::LocalState {
                            state: LocalIngestState::Quarantined,
                        }
                        | IngestOutcome::Ignored {
                            category: InputRejectionCategory::UnknownGroup,
                        },
                    ),
                ) => {
                    // Leave the row in its retry state so a later pass
                    // re-attempts it.
                    //
                    // `Buffered`: not the caller's to retire — see AGENTS.md,
                    // "a `Buffered` outcome never lets the caller retire the
                    // wrapper". `Deferred`: still un-peelable, or a
                    // terminal-after-peel path inside ingest already settled the row
                    // (`mark_raw_transport_message_failed_if_awaiting_retry`,
                    // `PeelDeferred`/`Retryable` alike). `Quarantined`: the group
                    // is frozen; the row replays once repair clears it.
                    // `UnknownGroup`: no local group matches yet — `ingest`
                    // deliberately re-buffered the row `Retryable` because a later
                    // welcome may create the group, so terminalizing it here would
                    // drop a recoverable message.
                    //
                    // The cap slot is the one thing this arm still owes: a row
                    // that left `PeelDeferred` without going through
                    // `retire_raw_wrapper` (the direct path, where wrapper and
                    // content share an id) has no other release site.
                    let current = self.stored_message_state(&record.id)?;
                    self.release_cap_slot_if_row_left_peel_deferred(&record, current);
                }
                Ok(Outcome(IngestOutcome::LocalState {
                    state: LocalIngestState::Removed,
                })) => {
                    // Refused on our own removal before any peel — either on the
                    // durable record or by the realizing arm that writes that
                    // marker. Both retain the input, and neither re-stamps a row
                    // that already exists, so this one is exactly as retained.
                    // Leave it and stop: the record is terminal from here, so
                    // every row behind this one gets the same refusal.
                    //
                    // Never relabel it `Processed`: `recorded_message_outcome`
                    // answers `Duplicate` for every terminal state, so retiring a
                    // row nothing ever opened makes its id permanently
                    // undeliverable — redelivery is the only way these bytes
                    // arrive again. Retained is also the useful
                    // state: a commit published after our removal is the "raced
                    // ahead of the re-add Welcome" case, and this replay runs
                    // again from `do_join_welcome`. Nothing spins on it meanwhile
                    // (`prepare_convergence_input_advance`'s terminal gate is the
                    // convergence door, and the send gates refuse a removed copy),
                    // and a `PeelDeferred` row's cap slot was already returned
                    // when the removal retired the deferred backlog.
                    break;
                }
                Ok(Outcome(IngestOutcome::ResourceRefused { .. })) => {
                    // Refused for lack of room, not on the message's merits: the
                    // group's deferred-peel cap had no slot for this row right
                    // now. Leave it exactly as ingest found it — still awaiting
                    // retry, still the redelivery source — and release nothing:
                    // only a `PeelDeferred` row holds a cap slot, and such a row
                    // cannot be refused here, because re-ingesting an already
                    // retained row asks `has_peel_deferred_capacity` for no
                    // additional rows or bytes.
                    //
                    // Never relabel it `Processed`, for the same reason as the
                    // `Removed` arm above: `recorded_message_outcome` answers
                    // `Duplicate` for every terminal state, so a row retired here
                    // would be dead for this device forever — the one thing
                    // `IngestOutcome::ResourceRefused` promises a local resource
                    // bound must never do.
                    //
                    // Continue rather than stop: the cap bounds only rows that
                    // need parking, so a later row may still peel and apply. This
                    // replay runs again on every publish cycle, so the retry cost
                    // stays bounded by the rows still retained.
                }
                Ok(Outcome(_)) => {
                    // Terminal reclassification of the raw wrapper: the content-
                    // derived row now carries the real verdict — applied
                    // (`Processed`), a same-epoch fork the incumbent won
                    // (`AlreadyAtEpoch`, content row `EpochInvalidated`), a
                    // duplicate (`Ignored { category: Duplicate }`), or our own
                    // echo (`Ignored { category: OwnEcho }`). Retire the raw
                    // wrapper so it leaves the retry lifecycle instead of being
                    // re-peeled on every subsequent publish-cycle replay — but
                    // ONLY while it is still awaiting retry. `record.state` is
                    // the pre-ingest snapshot; `ingest_group_message` may have
                    // already committed a terminal state to this same row
                    // during the call, and that ingest-committed verdict is
                    // authoritative. Our own eviction does NOT arrive here: it
                    // has its own arm above, which keeps the row retained
                    // rather than sweeping a never-applied message back into
                    // canonicalization. Re-read the row and retire only a state
                    // ingest left awaiting retry.
                    if self.raw_transport_row_awaiting_retry(&record.id)? {
                        self.update_stored_message_state(&record.id, MessageState::Processed)?;
                    }
                    // Only a `PeelDeferred` row holds a flood-cap slot (mdk#339);
                    // its accounting tracks the original deferred count, so release
                    // the slot whenever the row leaves the retry lifecycle — whether
                    // this arm retired it or ingest already terminalized it.
                    if was_peel_deferred {
                        self.note_peel_deferred_row_retired(&record);
                    }
                }
                Err(error @ EngineError::ForkedEpoch { .. }) => {
                    self.update_stored_message_state(&record.id, MessageState::EpochInvalidated)?;
                    if was_peel_deferred {
                        self.note_peel_deferred_row_retired(&record);
                    }
                    return Err(error);
                }
                Err(e) => {
                    self.update_stored_message_state(&record.id, MessageState::Retryable)?;
                    if was_peel_deferred {
                        self.note_peel_deferred_row_retired(&record);
                    }
                    return Err(e);
                }
            }
            if execution.is_some() {
                self.deferred_peel
                    .entry(group_id.clone())
                    .or_default()
                    .confirmation_replay_visited
                    .insert(record.id);
            }
        }
        self.deferred_peel
            .entry(group_id.clone())
            .or_default()
            .confirmation_replay_visited
            .clear();
        Ok(true)
    }
}

fn record_group_id(msg: &TransportMessage) -> GroupId {
    match &msg.envelope {
        TransportEnvelope::GroupMessage { transport_group_id } => {
            GroupId::new(transport_group_id.clone())
        }
        TransportEnvelope::Welcome { .. } => GroupId::new(Vec::new()),
    }
}

/// Canonical, content-derived duplicate-detection / replay id for a recovered
/// MLS message.
///
/// Per foundation/wire-envelopes.md and protocol-core/inbound-processing.md the
/// dedup id MUST be stable for the carried protocol bytes and MUST NOT depend on
/// the transport event id. This hashes the peeled MLS wire bytes with the same
/// `SHA-256(mls_bytes)` convention `CommitOrderingKey::from_commit_bytes` uses
/// for fork ordering, so the same MLS message re-wrapped in a fresh transport
/// envelope maps to one id, independent of the outer ephemeral key / nonce.
pub(crate) fn content_dedup_id(mls_bytes: &[u8]) -> MessageId {
    MessageId::new(Sha256::digest(mls_bytes).to_vec())
}

pub(crate) fn route_wrapped_group_message(
    msg: TransportMessage,
    ctx: &cgka_traits::group_context::GroupContextSnapshot,
) -> TransportMessage {
    let Some(transport_group_id) = ctx.transport_group_id().map(ToOwned::to_owned) else {
        return msg;
    };
    TransportMessage {
        envelope: TransportEnvelope::GroupMessage { transport_group_id },
        ..msg
    }
}

/// Single classification chokepoint for the convergence.md one-attempt
/// reservation (marmot#375, mdk#2628 D6): only a local group-state evolution
/// that needs admin or same-account authority may hold the completed-pass
/// boundary open. A same-account intent counts only while the group requires
/// account-devices (`account_devices_required`), so a group that does not
/// require it reserves the slot for exactly the admin kinds. Self-updates,
/// leaves and queued application messages must never park pass admission.
pub(crate) fn is_fair_scheduled_intent(
    intent: &SendIntent,
    account_devices_required: bool,
) -> bool {
    match intent {
        SendIntent::Invite { .. }
        | SendIntent::RecoverMembers { .. }
        | SendIntent::RemoveMembers { .. }
        | SendIntent::UpdateAppComponents { .. }
        | SendIntent::ReplaceDeviceEntry { .. }
        | SendIntent::ReplaceAccountEntry { .. }
        | SendIntent::UpdateGroupData { .. }
        | SendIntent::EnableDisbanding { .. }
        | SendIntent::EnableAccountDevices { .. }
        | SendIntent::LinkDevice { .. }
        | SendIntent::UnlinkDevice { .. }
        | SendIntent::RecordRemovedSlot { .. }
        | SendIntent::ImportDeviceGroupRejections { .. }
        | SendIntent::MarkDeviceGroupMoved { .. }
        | SendIntent::Disband { .. } => true,
        SendIntent::AddOwnAccountDevices { .. } | SendIntent::RemoveOwnAccountDevices { .. } => {
            account_devices_required
        }
        SendIntent::AppMessage { .. }
        | SendIntent::Leave { .. }
        | SendIntent::StepDownAndLeave { .. }
        | SendIntent::SelfUpdate { .. } => false,
    }
}

impl<S: StorageProvider> Engine<S> {
    /// The `account_devices_required` answer [`is_fair_scheduled_intent`]
    /// needs for `queued`. The group is read only when a same-account intent
    /// is queued, so other queues never pay for it.
    pub(crate) fn fair_scheduling_requires_account_devices(
        &self,
        group_id: &GroupId,
        queued: &[QueuedOutboundIntent],
    ) -> Result<bool, EngineError> {
        if !queued.iter().any(|record| {
            matches!(
                record.intent,
                SendIntent::AddOwnAccountDevices { .. }
                    | SendIntent::RemoveOwnAccountDevices { .. }
            )
        }) {
            return Ok(false);
        }
        self.with_mls_group(
            group_id,
            crate::app_components::group_requires_account_devices,
        )
    }
}

#[cfg(test)]
fn create_replay_group(
    engine: &mut Engine<storage_sqlite::SqliteAccountStorage>,
    name: &str,
) -> GroupId {
    use cgka_traits::engine::{CgkaEngine, CreateGroupRequest};
    let (group_id, created) = engine
        .create_group(CreateGroupRequest {
            name: name.into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    if let SendResult::GroupCreated { pending, .. } = created {
        engine.confirm_published(pending).unwrap();
    }
    group_id
}

#[cfg(test)]
fn application_row(
    engine: &mut Engine<storage_sqlite::SqliteAccountStorage>,
    group: &GroupId,
    id: MessageId,
    text: &str,
) -> MessageRecord {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
    use cgka_traits::engine::CgkaEngine;
    let payload = MarmotAppEvent::new(
        hex::encode(engine.self_id().as_slice()),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        text,
    )
    .encode()
    .unwrap();
    let SendResult::ApplicationMessage { mut msg, .. } = engine
        .send(SendIntent::AppMessage {
            expected_epoch: None,
            only_to_members: None,
            group_id: group.clone(),
            payload,
        })
        .unwrap()
    else {
        panic!("application");
    };
    msg.id = id.clone();
    MessageRecord {
        id,
        group_id: group.clone(),
        epoch: engine.epoch(group).unwrap(),
        state: MessageState::Created,
        payload: StoredMessagePayload::openmls_wire(msg).encode().unwrap(),
        deferred_peel: None,
    }
}

#[cfg(test)]
mod deferred_peel_accounting_tests {
    use super::*;
    use cgka_traits::engine::CgkaEngine;
    use cgka_traits::storage::MessageStorage;
    use cgka_traits::transport::{Timestamp, TransportSource};

    fn replay_engine(name: &str) -> (Engine<storage_sqlite::SqliteAccountStorage>, GroupId) {
        let mut engine = crate::distributed_convergence::tests::test_engine();
        let group = create_replay_group(&mut engine, name);
        (engine, group)
    }

    fn raw_record(
        group_id: &GroupId,
        id: MessageId,
        byte: u8,
        transport_group_id: Vec<u8>,
        state: MessageState,
    ) -> MessageRecord {
        MessageRecord {
            id: id.clone(),
            group_id: group_id.clone(),
            epoch: EpochId(0),
            state,
            payload: StoredMessagePayload::raw_transport(TransportMessage {
                id,
                payload: vec![byte],
                timestamp: Timestamp(1),
                causal_deps: vec![],
                source: TransportSource("test".into()),
                envelope: TransportEnvelope::GroupMessage { transport_group_id },
            })
            .encode()
            .unwrap(),
            deferred_peel: None,
        }
    }

    #[test]
    fn zero_budget_advance_preserves_row_and_rearms_recovery() {
        let (mut engine, group_id) = replay_engine("zero-budget recovery");
        let id = MessageId::new(vec![0x71; 32]);
        let record = raw_record(
            &group_id,
            id.clone(),
            0x42,
            vec![0x31; 32],
            MessageState::PeelDeferred,
        );
        engine.storage.put_message(&record).unwrap();
        engine.pending_confirmation_replays.insert(group_id.clone());
        for (deadline, rows_remaining) in [(Some(Duration::ZERO), 64), (None, 0)] {
            let mut execution = DeferredPeelExecution::Background {
                deadline,
                rows_remaining,
            };
            assert!(
                !engine
                    .retry_pending_confirmation_replay(&group_id, &mut execution)
                    .unwrap()
            );
            assert!(engine.pending_confirmation_replays.contains(&group_id));
            assert_eq!(engine.storage.get_message(&id).unwrap(), record);
            assert!(
                engine
                    .drain_pending_convergence_groups()
                    .contains(&group_id)
            );
        }
        let status = engine
            .advance_convergence_inputs_with_execution(
                &group_id,
                0,
                DeferredPeelExecution::Background {
                    deadline: Some(Duration::ZERO),
                    rows_remaining: MAX_DEFERRED_ROWS_PER_SWEEP,
                },
            )
            .unwrap();
        assert!(matches!(status, AdvanceConvergenceStatus::Pending));
        assert_eq!(engine.storage.get_message(&id).unwrap(), record);
        assert!(
            engine
                .drain_pending_convergence_groups()
                .contains(&group_id)
        );
        assert_eq!(
            engine.deferred_peel_cutoff_delay_ms(&group_id).unwrap(),
            Some(0)
        );
        assert_eq!(
            engine
                .storage
                .get_message(&id)
                .unwrap()
                .deferred_peel
                .unwrap()
                .distinct_context_attempts,
            0
        );
    }

    /// A permanently opaque prefix must not monopolize every confirmation retry slice.
    #[test]
    fn confirmation_retry_resumes_after_deferred_prefix() {
        use cgka_traits::error::PeelerError;
        use cgka_traits::group_context::GroupContextSnapshot;
        use cgka_traits::ingest::PeeledMessage;
        use cgka_traits::peeler::TransportPeeler;
        use cgka_traits::transport::EncryptedPayload;
        struct OpaquePeeler;
        impl TransportPeeler for OpaquePeeler {
            fn peel_group_message(
                &self,
                _: &cgka_traits::peeler::PreparedGroupMessage<'_>,
                _: &GroupContextSnapshot,
            ) -> Result<PeeledMessage, PeelerError> {
                Err(PeelerError::DecryptFailed)
            }
            fn wrap_group_message(
                &self,
                _: &EncryptedPayload,
                _: &GroupContextSnapshot,
            ) -> Result<TransportMessage, PeelerError> {
                unreachable!()
            }
        }
        let (mut engine, group_id) = replay_engine("confirmation retry fairness");
        engine.peeler = std::sync::Arc::new(OpaquePeeler);
        let mut ids = Vec::new();
        for index in 0..65u8 {
            let id = MessageId::new(vec![255 - index; 32]);
            let record = raw_record(
                &group_id,
                id,
                index,
                group_id.as_slice().to_vec(),
                MessageState::Retryable,
            );
            engine.storage.put_message(&record).unwrap();
            ids.push(record.id);
        }
        engine.pending_confirmation_replays.insert(group_id.clone());
        let mut execution = DeferredPeelExecution::Background {
            deadline: None,
            rows_remaining: 64,
        };
        assert!(
            !engine
                .retry_pending_confirmation_replay(&group_id, &mut execution)
                .unwrap()
        );
        assert_eq!(execution.row_limit(), 0);
        assert!(engine.pending_confirmation_replays.contains(&group_id));
        assert!(
            engine
                .drain_pending_convergence_groups()
                .contains(&group_id)
        );
        for id in &ids[..64] {
            assert_eq!(
                engine.storage.get_message(id).unwrap().state,
                MessageState::PeelDeferred
            );
        }
        assert_eq!(
            engine.storage.get_message(&ids[64]).unwrap().state,
            MessageState::Retryable
        );
        let mut execution = DeferredPeelExecution::Background {
            deadline: None,
            rows_remaining: 64,
        };
        assert!(
            engine
                .retry_pending_confirmation_replay(&group_id, &mut execution)
                .unwrap()
        );
        assert_eq!(
            execution.row_limit(),
            63,
            "only the remaining suffix spends the shared allowance"
        );
        assert_eq!(
            engine.storage.get_message(&ids[64]).unwrap().state,
            MessageState::PeelDeferred
        );
        assert!(!engine.pending_confirmation_replays.contains(&group_id));

        #[cfg(feature = "test-conformance-snapshot")]
        {
            // Keep the 65 now-opaque rows and extend the same fairness fixture
            // beyond the simulator's eight 64-row drain rounds. Every row is
            // already PeelDeferred, so visiting it does not alter durable state.
            for index in 65..1_024u32 {
                let id = MessageId::new(index.to_be_bytes().to_vec());
                let record = raw_record(
                    &group_id,
                    id,
                    0x42,
                    group_id.as_slice().to_vec(),
                    MessageState::PeelDeferred,
                );
                engine.storage.put_message(&record).unwrap();
            }
            engine.pending_confirmation_replays.insert(group_id.clone());
            engine.schedule_pending_convergence_group(&group_id);
            let initial = engine
                .conformance_structural_progress_snapshot(&group_id)
                .unwrap();
            assert_eq!(initial.confirmation_replay_completed_rows, 0);
            assert_eq!(
                initial.pending_work.stored_transport_deferred_messages,
                1_024
            );
            for slice in 1..=8 {
                assert!(
                    !engine
                        .advance_convergence_inputs_until_settled(&group_id, 0)
                        .unwrap()
                );
                let current = engine
                    .conformance_structural_progress_snapshot(&group_id)
                    .unwrap();
                assert_eq!(current.confirmation_replay_completed_rows, slice * 64);
                assert_eq!(current.current_epoch, initial.current_epoch);
                assert_eq!(current.lifecycle, initial.lifecycle);
                assert_eq!(current.pending_work, initial.pending_work);
                assert_eq!(
                    current.deferred_peel_completed_context_attempts,
                    initial.deferred_peel_completed_context_attempts
                );
                assert_eq!(current.pass_generation, initial.pass_generation);
                assert_eq!(current.pass_phase, initial.pass_phase);
                assert_eq!(
                    current.terminal_unrecoverable,
                    initial.terminal_unrecoverable
                );
            }
            // Retiring a visited row must not report that
            // row as completed retained work; the existing pending counts also
            // witness these durable transitions.
            let visited = engine
                .deferred_peel
                .get(&group_id)
                .unwrap()
                .confirmation_replay_visited
                .iter()
                .min_by(|left, right| left.as_slice().cmp(right.as_slice()))
                .unwrap()
                .clone();
            engine
                .update_stored_message_state(&visited, MessageState::Failed)
                .unwrap();
            let after_retirement = engine
                .conformance_structural_progress_snapshot(&group_id)
                .unwrap();
            assert_eq!(after_retirement.confirmation_replay_completed_rows, 511);
            assert_eq!(
                after_retirement
                    .pending_work
                    .stored_transport_deferred_messages,
                1_023
            );
            let mut arriving = engine.storage.get_message(&ids[1]).unwrap();
            arriving.id = MessageId::new(u32::MAX.to_be_bytes().to_vec());
            let mut transport = StoredMessagePayload::decode(&arriving.payload)
                .unwrap()
                .as_raw_transport()
                .unwrap()
                .clone();
            transport.id = arriving.id.clone();
            arriving.payload = StoredMessagePayload::raw_transport(transport)
                .encode()
                .unwrap();
            engine.storage.put_message(&arriving).unwrap();
            let after_arrival = engine
                .conformance_structural_progress_snapshot(&group_id)
                .unwrap();
            assert_eq!(after_arrival.confirmation_replay_completed_rows, 511);
            assert_eq!(
                after_arrival
                    .pending_work
                    .stored_transport_deferred_messages,
                1_024
            );
            for _ in 0..=1_024 / MAX_DEFERRED_ROWS_PER_SWEEP {
                if !engine.pending_confirmation_replays.contains(&group_id) {
                    break;
                }
                let mut execution = DeferredPeelExecution::Background {
                    deadline: None,
                    rows_remaining: MAX_DEFERRED_ROWS_PER_SWEEP,
                };
                engine
                    .retry_pending_confirmation_replay(&group_id, &mut execution)
                    .unwrap();
            }
            assert!(!engine.pending_confirmation_replays.contains(&group_id));
            assert_eq!(
                engine
                    .conformance_structural_progress_snapshot(&group_id)
                    .unwrap()
                    .confirmation_replay_completed_rows,
                0
            );
        }
    }

    #[test]
    fn canonical_application_drain_finishes_one_unit_after_time_or_rows_are_spent() {
        for rows_remaining in [0, 64] {
            let (mut engine, group_id) = replay_engine("spent application allowance");
            let mut ids = Vec::new();
            for index in 0..3 {
                // Treat the ciphertext as inbound: an own sender ratchet cannot
                // decrypt it. Each selected row must still become terminal.
                let id = MessageId::new(vec![index + 0x80; 32]);
                let row = application_row(&mut engine, &group_id, id, &format!("unit-{index}"));
                engine.storage.put_message(&row).unwrap();
                ids.push(row.id);
            }
            for remaining in (0..3).rev() {
                let mut execution = DeferredPeelExecution::Background {
                    deadline: Some(Duration::ZERO),
                    rows_remaining,
                };
                engine
                    .drain_canonical_applications(&group_id, &mut execution)
                    .unwrap();
                assert_eq!(
                    ids.iter()
                        .filter(|id| engine.storage.get_message(id).unwrap().state
                            == MessageState::Created)
                        .count(),
                    remaining
                );
                assert_eq!(
                    engine
                        .has_pending_canonical_applications(&group_id)
                        .unwrap(),
                    remaining != 0
                );
            }
        }
    }

    #[test]
    fn capacity_check_does_not_consume_slot_before_persist() {
        let mut state = DeferredPeelGroupState::default();

        assert!(state.capacity_refusal(1, 10, 2, 20).is_none());
        assert_eq!(
            state.deferred_rows, 0,
            "a failed write must consume no slot"
        );

        state.note_row_persisted(MessageId::new(vec![1]), 10);
        assert_eq!(state.deferred_rows, 1);
        assert_eq!(state.deferred_bytes, 10);
        assert!(
            state.capacity_refusal(0, 0, 0, 0).is_none(),
            "same-size exact-id retries stay eligible after a limit is lowered"
        );
        assert_eq!(
            state.capacity_refusal(0, 1, 0, 0),
            Some(DeferredPeelCapacityResource::BytesPerGroup)
        );
    }

    #[test]
    fn deferred_payload_lookup_propagates_storage_failure() {
        let result = previous_deferred_payload_bytes(Err(StorageError::Busy(
            "injected get_message failure".into(),
        )));
        assert!(matches!(result, Err(StorageError::Busy(_))));
    }

    fn sample_refusal_message(group_id: &GroupId, id: MessageId) -> TransportMessage {
        TransportMessage {
            id,
            payload: b"undecryptable-ciphertext".to_vec(),
            timestamp: cgka_traits::transport::Timestamp(1_700_000_000),
            causal_deps: Vec::new(),
            source: cgka_traits::transport::TransportSource("test".into()),
            envelope: cgka_traits::transport::TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
        }
    }

    #[test]
    fn capacity_refusal_cache_stays_strictly_bounded_per_group() {
        let (mut engine, group_id) = replay_engine("capacity refusal cache bound");
        let epoch = EpochId(1);
        let mls_gen = engine.storage.mls_group_write_generation(&group_id);
        let past_gen = engine.storage.past_peel_context_generation().ok();
        assert!(mls_gen.is_some() && past_gen.is_some());
        let overflow_count = 16;
        let total = MAX_CAPACITY_REFUSED_IDS_PER_GROUP + overflow_count;

        // Exercise oversized variable-length MessageIds (4 KiB each): each
        // cached entry is a fixed 32-byte digest rather than a copy of the
        // variable-length MessageId, so memory stays strictly byte-bounded.
        let make_msg = |i: usize| {
            let mut raw_id = vec![0xA5u8; 4_096];
            raw_id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            sample_refusal_message(&group_id, MessageId::new(raw_id))
        };

        for i in 0..total {
            let msg = make_msg(i);
            engine.remember_capacity_refusal(
                &group_id,
                &msg,
                epoch,
                mls_gen,
                past_gen,
                DeferredPeelCapacityResource::RowsPerGroup,
            );
            let cached = engine
                .deferred_peel
                .get(&group_id)
                .and_then(|state| state.capacity_refusal_cache.as_ref())
                .expect("capacity refusal cache populated");
            assert!(
                cached.keys.len() <= MAX_CAPACITY_REFUSED_IDS_PER_GROUP,
                "cache length must never exceed MAX_CAPACITY_REFUSED_IDS_PER_GROUP"
            );
        }

        let cached = engine
            .deferred_peel
            .get(&group_id)
            .and_then(|state| state.capacity_refusal_cache.as_ref())
            .expect("capacity refusal cache populated");
        assert_eq!(cached.keys.len(), MAX_CAPACITY_REFUSED_IDS_PER_GROUP);
        assert_eq!(cached.keys.capacity(), MAX_CAPACITY_REFUSED_IDS_PER_GROUP);
        for key in cached.keys.iter() {
            assert_eq!(std::mem::size_of_val(key), 32);
        }

        // Oldest entries were evicted FIFO while the newest entries still hit.
        for i in 0..overflow_count {
            let evicted = make_msg(i);
            assert!(
                !engine.is_cached_capacity_refusal(&group_id, &evicted, epoch, mls_gen, past_gen),
                "evicted entry {i} must miss"
            );
        }
        for i in overflow_count..total {
            let retained = make_msg(i);
            assert!(
                engine.is_cached_capacity_refusal(&group_id, &retained, epoch, mls_gen, past_gen),
                "retained entry {i} must hit"
            );
        }

        // Same MessageId with altered causal_deps or payload must produce a
        // distinct digest and miss the cache.
        let mut smaller_deps = make_msg(total - 1);
        smaller_deps.causal_deps.push(MessageId::new(vec![1; 32]));
        assert!(!engine.is_cached_capacity_refusal(
            &group_id,
            &smaller_deps,
            epoch,
            mls_gen,
            past_gen
        ));
        let mut altered_payload = make_msg(total - 1);
        altered_payload.payload = b"different-ciphertext".to_vec();
        assert!(!engine.is_cached_capacity_refusal(
            &group_id,
            &altered_payload,
            epoch,
            mls_gen,
            past_gen
        ));

        // Invalidating the group drops the allocation immediately.
        engine.invalidate_deferred_peel_candidate_cache(&group_id);
        assert!(
            engine
                .deferred_peel
                .get(&group_id)
                .and_then(|state| state.capacity_refusal_cache.as_ref())
                .is_none(),
            "invalidation must drop the refusal cache immediately"
        );
    }

    #[test]
    fn capacity_refusal_cache_fails_closed_without_coherent_storage_generations() {
        let (mut engine, group_id) = replay_engine("capacity refusal cache fail closed");
        let epoch = EpochId(1);
        let msg = sample_refusal_message(&group_id, MessageId::new(b"refused-id".to_vec()));
        let mls_gen = engine.storage.mls_group_write_generation(&group_id);
        let past_gen = engine.storage.past_peel_context_generation().ok();

        // Unavailable generation (`None`) must never cache or match `None == None`.
        engine.remember_capacity_refusal(
            &group_id,
            &msg,
            epoch,
            None,
            past_gen,
            DeferredPeelCapacityResource::RowsPerGroup,
        );
        engine.remember_capacity_refusal(
            &group_id,
            &msg,
            epoch,
            mls_gen,
            None,
            DeferredPeelCapacityResource::RowsPerGroup,
        );
        engine.remember_capacity_refusal(
            &group_id,
            &msg,
            epoch,
            None,
            None,
            DeferredPeelCapacityResource::RowsPerGroup,
        );
        assert!(
            engine
                .deferred_peel
                .get(&group_id)
                .and_then(|state| state.capacity_refusal_cache.as_ref())
                .is_none(),
            "untracked storage generations must disable caching"
        );
        assert!(!engine.is_cached_capacity_refusal(&group_id, &msg, epoch, None, None));

        // Stale pre-peel generation (simulating a concurrent write between
        // load and refusal recording) must not associate the old peel with the
        // new generation.
        let stale_mls_gen = mls_gen.map(|generation| generation.wrapping_sub(1));
        let stale_past_gen = past_gen.map(|generation| generation.wrapping_sub(1));
        engine.remember_capacity_refusal(
            &group_id,
            &msg,
            epoch,
            stale_mls_gen,
            past_gen,
            DeferredPeelCapacityResource::RowsPerGroup,
        );
        engine.remember_capacity_refusal(
            &group_id,
            &msg,
            epoch,
            mls_gen,
            stale_past_gen,
            DeferredPeelCapacityResource::RowsPerGroup,
        );
        assert!(
            engine
                .deferred_peel
                .get(&group_id)
                .and_then(|state| state.capacity_refusal_cache.as_ref())
                .is_none(),
            "mismatched pre/post generations must refuse to cache"
        );

        // Coherent generations cache normally, and dropping to `None` clears.
        engine.remember_capacity_refusal(
            &group_id,
            &msg,
            epoch,
            mls_gen,
            past_gen,
            DeferredPeelCapacityResource::RowsPerGroup,
        );
        assert!(engine.is_cached_capacity_refusal(&group_id, &msg, epoch, mls_gen, past_gen));
        assert!(!engine.is_cached_capacity_refusal(&group_id, &msg, epoch, None, past_gen));
        assert!(
            engine
                .deferred_peel
                .get(&group_id)
                .and_then(|state| state.capacity_refusal_cache.as_ref())
                .is_none(),
            "losing storage generation must drop any cached refusals"
        );
    }

    #[test]
    fn capacity_refusal_cache_invalidates_on_recount_and_quarantine_discharge() {
        let (mut engine, group_id) = replay_engine("capacity refusal cache account release");
        let other_group = GroupId::new(vec![0xAB; 16]);
        let epoch = EpochId(1);
        let msg = sample_refusal_message(&group_id, MessageId::new(b"refused-id".to_vec()));
        let mls_gen = engine.storage.mls_group_write_generation(&group_id);
        let past_gen = engine.storage.past_peel_context_generation().ok();

        // Direct `reset_for_recount()` invalidates via `global_invalidation_gen`
        // for any refusal resource, even when storage generations are unchanged.
        engine.remember_capacity_refusal(
            &group_id,
            &msg,
            epoch,
            mls_gen,
            past_gen,
            DeferredPeelCapacityResource::RowsPerGroup,
        );
        assert!(engine.is_cached_capacity_refusal(&group_id, &msg, epoch, mls_gen, past_gen));
        engine.deferred_peel_account.reset_for_recount();
        assert!(
            !engine.is_cached_capacity_refusal(&group_id, &msg, epoch, mls_gen, past_gen),
            "reset_for_recount must invalidate cached refusals via global_invalidation_gen"
        );

        // Quarantine discharge of another group holding charged account bytes
        // leaves a group-local (`RowsPerGroup`) cache intact, while
        // invalidating a `BytesPerAccount` cache via `account_byte_release_gen`.
        engine.deferred_peel_account.counted = true;
        engine.note_peel_deferred_row_persisted(&other_group, &MessageId::new(vec![7]), 512);
        engine.remember_capacity_refusal(
            &group_id,
            &msg,
            epoch,
            mls_gen,
            past_gen,
            DeferredPeelCapacityResource::RowsPerGroup,
        );
        engine.discharge_deferred_peel_account_for_group(&other_group);
        assert!(
            engine.is_cached_capacity_refusal(&group_id, &msg, epoch, mls_gen, past_gen),
            "discharging another group's account bytes must NOT flush a RowsPerGroup cache"
        );

        engine.note_peel_deferred_row_persisted(&other_group, &MessageId::new(vec![8]), 512);
        engine.remember_capacity_refusal(
            &group_id,
            &msg,
            epoch,
            mls_gen,
            past_gen,
            DeferredPeelCapacityResource::BytesPerAccount,
        );
        assert!(engine.is_cached_capacity_refusal(&group_id, &msg, epoch, mls_gen, past_gen));
        engine.discharge_deferred_peel_account_for_group(&other_group);
        assert!(
            !engine.is_cached_capacity_refusal(&group_id, &msg, epoch, mls_gen, past_gen),
            "discharging another group's account bytes must invalidate a BytesPerAccount cache"
        );
    }
}
