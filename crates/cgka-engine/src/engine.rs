//! [`Engine<S>`] is the OpenMLS-backed [`CgkaEngine`] implementation.
//!
//! Generic over `S: cgka_traits::StorageProvider`. Holds the engine's OpenMLS
//! crypto + rand provider ([`crate::provider::EngineCrypto`]), materializing
//! an `EngineOpenMlsProvider` on demand per MLS call.
//!
//! This file owns construction, trait dispatch, event drains, and small
//! read-only helpers. Group creation, ingest/send, publish lifecycle,
//! convergence, and capability logic live in focused sibling modules.

use crate::bounded_id_set::{BoundedIdSet, DEDUP_CACHE_CAPACITY};
use crate::convergence_clock::{ConvergenceClock, ConvergenceTime, SystemConvergenceClock};
use crate::feature_registry::FeatureRegistry;
use crate::identity::Identity;
pub use crate::own_account_devices::{OwedSiblingWelcome, SiblingWelcomeResendOutcome};
use crate::provider::{EngineCrypto, new_crypto};
use crate::queued_intent_refusal::QueuedIntentRetirement;
use cgka_traits::OutboundFanout;
use cgka_traits::app_components::{
    AppComponentId, AppComponentSet, DeviceRosterV1, DeviceTagClaim, default_group_components,
};
use cgka_traits::capabilities::{Feature, FeatureStatus, GroupCapabilities};
use cgka_traits::engine::{
    AutoPublish, CgkaEngine, CreateGroupRequest, EpochPin, GroupEvent,
    GroupHydrationQuarantineReason, GroupStateChange, KeyPackage, SealedWelcome, SendIntent,
    SendResult,
};
use cgka_traits::engine_state::{PendingStateRef, StagedCommitHandle};
use cgka_traits::error::EngineError;
use cgka_traits::group::{Group, Member, ProtocolProfile};
use cgka_traits::group_context::GroupContext;
use cgka_traits::ingest::IngestOutcome;
use cgka_traits::maintenance::{EntropySource, MonotonicClock, WallClock};
use cgka_traits::message::{
    MessageRecord, MessageState, StoredMessagePayload, UnsealedWelcomeOrigin, WelcomeExpiry,
};
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeBlobState, PendingRatchetTreeRef, RatchetTreeCustodyPolicy,
};
use cgka_traits::storage::{
    LeaveRequest, OpenMlsContentFilter, RosterTagKey, StorageError, StorageProvider,
};
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage};
use cgka_traits::types::MessageId;
use cgka_traits::types::{EpochId, GroupId, MemberId};
pub use cgka_traits::{OsEntropy, SystemWallClock};
use marmot_forensics::{
    AuditEngineContext, AuditEventContext, AuditEventKind, AuditGroupContext, AuditRecord,
    ForensicRecorder, NoopRecorder,
};
use openmls::prelude::{ProcessedMessageContent, Proposal};
pub use openmls_traits::types::Ciphersuite;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tls_codec::Serialize as _;
use web_time::Instant;

/// Unsealed owed Welcome paired with any unreleased external ratchet-tree
/// reference attached when its Commit was staged.
pub type UnsealedOwedWelcome = (
    cgka_traits::engine::OutboundWelcome,
    Option<PendingRatchetTreeRef>,
);

/// Live ratchet-tree leaf summary for `0x8011` PQ key pinning and readiness
/// inspection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupLeafPqKeyInfo {
    pub leaf_index: u32,
    pub member_id: MemberId,
    pub device_slot: Option<cgka_traits::app_components::DeviceSlotId>,
    pub pq_pubkey: Option<Vec<u8>>,
    pub carries_v2: bool,
    pub carries_v3: bool,
    pub advertises_push_v2: bool,
    /// The epoch this leaf's slot was last filled, by an Add or this device's
    /// join. An Update keeps it; a Commit that removes the leaf and adds
    /// another at the same index starts a new one.
    pub incarnation_epoch: u64,
    /// The leaf's MLS signature public key. Only its own private key signs
    /// a leaf with it, so two Adds at the same index and epoch on competing
    /// branches show different ones unless they are the same device's.
    pub signature_key: Vec<u8>,
}

/// Default ciphersuite. MLS-1.0 mandatory-to-implement; TLS-ish naming.
pub const DEFAULT_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

const TRACKED_WELCOME_STATES: &[MessageState] = &[
    MessageState::Sent,
    MessageState::Processed,
    MessageState::Failed,
];

struct StoredWelcomeBatch {
    records: HashMap<MessageId, (MessageRecord, Option<StoredMessagePayload>)>,
    origins: HashMap<MessageId, MessageRecord>,
}

impl StoredWelcomeBatch {
    fn origin_state(
        &self,
        group: &GroupId,
        payload: Option<&StoredMessagePayload>,
    ) -> MessageState {
        let origin = match payload {
            Some(StoredMessagePayload::OutboundWelcome {
                origin_commit_id: Some(origin),
                ..
            })
            | Some(StoredMessagePayload::UnsealedWelcome {
                origin: UnsealedWelcomeOrigin::ConfirmedCommit(origin),
                ..
            }) => origin,
            _ => return MessageState::Processed,
        };
        welcome_origin_state_from_record(group, self.origins.get(origin))
    }
}

fn welcome_origin_state_from_record(
    group: &GroupId,
    record: Option<&MessageRecord>,
) -> MessageState {
    match record {
        Some(record) if record.group_id != *group => MessageState::Failed,
        Some(record) => record.state,
        None => MessageState::Sent,
    }
}

/// Event-buffer capacity the engine keeps between drains. A background replay
/// slice processes at most one sweep of rows, and each row can emit a received
/// message plus an invalidation, so this bound covers a routine slice. A larger
/// backlog is handed to the caller instead of being retained (mdk#3585).
const RETAINED_EVENT_CAPACITY: usize = 2 * crate::message_processor::MAX_DEFERRED_ROWS_PER_SWEEP;

/// Retained Welcome obligations and the IDs needed to reconcile their projections.
#[derive(Debug, Default)]
pub struct WelcomeDeliveryIndex {
    /// Delivery-aware Welcomes still awaiting acknowledgement.
    pub outstanding: Vec<(GroupId, TransportMessage)>,
    /// Delivery-aware and staged Welcome IDs, including completed and canceled ones.
    pub tracked_ids: Vec<MessageId>,
}

/// The Welcomes [`Engine::unrecorded_welcome_expiries`] found, and the groups
/// it could not read now.
#[derive(Debug, Default)]
pub struct UnrecordedWelcomeExpiries {
    pub ids: Vec<MessageId>,
    pub unread_groups: Vec<GroupId>,
}

/// Owed Welcomes and staged Welcome ids from one pass over the message store.
#[derive(Debug, Default)]
pub struct OutboundWelcomeWork {
    /// Delivery-aware Welcomes still awaiting acknowledgement, as
    /// [`Engine::outstanding_sent_welcomes`] lists them.
    pub owed: Vec<(GroupId, TransportMessage)>,
    /// Welcomes waiting for a Commit: staged with an unconfirmed one, or
    /// holding while their retained origin is temporarily unavailable.
    pub staged: Vec<MessageId>,
    /// Groups not read because they are not live or their rows could not be
    /// read. [`Engine::outbound_welcome_work_in`] can retry one group.
    pub unread_groups: Vec<GroupId>,
}

enum WelcomeScan {
    Strict,
    RetryUnread,
}

/// Where one retained outbound Welcome stands for delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboundWelcomeStatus {
    /// Not deliverable yet: its Commit is unconfirmed or unavailable, or its
    /// group is not live (unhydrated or quarantined).
    Waiting,
    /// Owed and deliverable now.
    Owed {
        group_id: GroupId,
        message: TransportMessage,
    },
    /// Its delivery deadline has passed undelivered, so nothing may publish
    /// it, but it is not marked expired yet ([`Engine::expire_sent_welcome`]):
    /// an acknowledgement already received may still deliver it. A clock set
    /// back before the deadline reads it as before.
    PastDeadline,
    /// Nothing is left to send, for the reason given.
    Settled(WelcomeSettlement),
}

/// Why an outbound Welcome has nothing left to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WelcomeSettlement {
    /// It met its delivery policy.
    Delivered,
    /// It was withdrawn, or retired with its staged commit when that commit
    /// was rolled back.
    Withdrawn,
    /// Its commit lost to another branch, whether or not convergence has
    /// retired its row yet.
    CommitSuperseded,
    /// It was marked expired ([`Engine::expire_sent_welcome`]): its delivery
    /// deadline passed undelivered while its commit was canonical or still
    /// pending. No clock value changes that.
    Expired,
    /// No retained delivery-aware Welcome has this id.
    Untracked,
}

/// What the sender's audit reads of one retained outbound Welcome, staged or
/// not, in any state. It holds no Welcome bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundWelcomeAuditFacts {
    pub group_id: GroupId,
    /// The Welcome's transport message id.
    pub id: MessageId,
    /// The transport that wrapped it.
    pub source: cgka_traits::transport::TransportSource,
    pub recipient: MemberId,
    /// The commit it was staged with; a founding Welcome has none.
    pub origin_commit_id: Option<MessageId>,
    /// The transport event of the KeyPackage it answers, when recorded.
    pub key_package_event_id: Option<MessageId>,
    pub state: MessageState,
}

/// What [`Engine::withdraw_sent_welcome`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WelcomeWithdrawal {
    /// The Welcome was still owed, or staged with its commit, and is now
    /// withdrawn: nothing publishes it again.
    Withdrawn,
    /// The Welcome already met its delivery policy; there is nothing to stop.
    AlreadyDelivered,
    /// The Welcome was already withdrawn, or retired with its staged commit.
    AlreadyWithdrawn,
}

#[derive(Clone)]
enum SendAcceptance {
    Prepare,
    PrepareWithoutQueueingAtState {
        expected_epoch: u64,
        expected_confirmation_tag: openmls::messages::ConfirmationTag,
    },
    QueueAppMessage,
}

/// Whether an ingest call still owes its delivery's entry audit row, or the
/// delivery's sealed first half already wrote it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IngestEntry {
    Unrecorded,
    Recorded,
}

/// Result of [`Engine::begin_ingest_with_audit_context`].
#[expect(
    clippy::large_enum_variant,
    reason = "keep the pending context inline; no per-delivery allocation"
)]
pub enum AuditedIngest<'msg> {
    Complete(IngestOutcome),
    InboxSealed(PendingInboxIngest<'msg>),
}

impl AuditedIngest<'_> {
    fn into_outcome(self) -> IngestOutcome {
        match self {
            Self::Complete(outcome) => outcome,
            Self::InboxSealed(_) => IngestOutcome::InboxSealed,
        }
    }
}

/// Owns one delivery's audit context while the caller unseals its message.
pub struct PendingInboxIngest<'msg> {
    msg: &'msg TransportMessage,
    context: AuditEventContext,
    recorder: Weak<dyn ForensicRecorder>,
}

/// Keeps the audit context installed for one local operation. Dropping the
/// scope clears it on every exit so no later operation inherits the context.
struct OperationAuditScope<'a, S: StorageProvider> {
    engine: &'a mut Engine<S>,
}

impl<'a, S: StorageProvider> OperationAuditScope<'a, S> {
    fn enter(engine: &'a mut Engine<S>, context: AuditEventContext) -> Self {
        engine.current_audit_context = Some(context);
        Self { engine }
    }
}

impl<S: StorageProvider> std::ops::Deref for OperationAuditScope<'_, S> {
    type Target = Engine<S>;

    fn deref(&self) -> &Engine<S> {
        self.engine
    }
}

impl<S: StorageProvider> std::ops::DerefMut for OperationAuditScope<'_, S> {
    fn deref_mut(&mut self) -> &mut Engine<S> {
        self.engine
    }
}

impl<S: StorageProvider> Drop for OperationAuditScope<'_, S> {
    fn drop(&mut self) {
        self.engine.current_audit_context = None;
    }
}

/// Production monotonic clock: time since this value was made.
#[derive(Debug)]
pub struct SystemMonotonicClock {
    origin: Instant,
}

#[expect(clippy::disallowed_methods, reason = "the system clock implementation")]
impl Default for SystemMonotonicClock {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl MonotonicClock for SystemMonotonicClock {
    fn elapsed(&self) -> Duration {
        self.origin.elapsed()
    }
}

fn hydration_quarantine_reason_tag(reason: GroupHydrationQuarantineReason) -> &'static str {
    match reason {
        GroupHydrationQuarantineReason::OpenMlsLoadFailed => "openmls_load_failed",
        GroupHydrationQuarantineReason::OpenMlsGroupMissing => "openmls_group_missing",
        GroupHydrationQuarantineReason::MemberValidationFailed => "member_validation_failed",
        GroupHydrationQuarantineReason::GroupRecordLoadFailed => "group_record_load_failed",
        GroupHydrationQuarantineReason::PendingCommitRecoveryFailed => {
            "pending_commit_recovery_failed"
        }
        GroupHydrationQuarantineReason::RewindRestoreFailed => "rewind_restore_failed",
        GroupHydrationQuarantineReason::UnsupportedCiphersuite => "unsupported_ciphersuite",
    }
}

pub(crate) fn hydration_quarantine_group_digest(group_id: &GroupId) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot-hydration-quarantine-group/v1");
    hasher.update(group_id.as_slice());
    hex::encode(hasher.finalize())
}

/// The lifetime of the KeyPackage `leaf` was built from, while it is still
/// the leaf an Add put in the tree; `None` once an Update or Commit replaced
/// it. RFC 9420 section 7.2: source discriminants are KeyPackage=1,
/// Update=2, Commit=3, and only a KeyPackage source carries a `Lifetime`.
/// This fork exposes the source accessor but not its enum path, so the
/// source is read from its TLS encoding rather than from Debug text.
pub(crate) fn add_leaf_lifetime(
    leaf: &openmls::prelude::LeafNode,
) -> Result<Option<openmls::prelude::Lifetime>, EngineError> {
    use tls_codec::Deserialize as _;
    let source = leaf
        .leaf_node_source()
        .tls_serialize_detached()
        .map_err(|_| EngineError::Other("selected leaf source unavailable".into()))?;
    match source.split_first() {
        Some((1, lifetime)) => openmls::prelude::Lifetime::tls_deserialize_exact(lifetime)
            .map(Some)
            .map_err(|_| EngineError::Other("selected leaf lifetime unavailable".into())),
        Some((2 | 3, _)) => Ok(None),
        _ => Err(EngineError::Other("unknown selected leaf source".into())),
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ScheduledSelfRemoveAutoCommit {
    pub(crate) group_id: GroupId,
    pub(crate) proposal_id: MessageId,
    pub(crate) source_epoch: EpochId,
    pub(crate) due_at_ms: u64,
}

/// Coordinates authenticated group evolution, durable replay and native events
/// over the caller-provided storage backend and transport peeler.
pub struct Engine<S: StorageProvider> {
    pub(crate) storage: Arc<S>,
    pub(crate) crypto: EngineCrypto,
    pub(crate) identity: Identity,
    pub(crate) registry: FeatureRegistry,
    pub(crate) supported_app_components: AppComponentSet,
    /// The device group whose roster this device tags its KeyPackages and
    /// leaves from; the host sets it once it trusts that group
    /// ([`Self::set_device_tag_group`]).
    pub(crate) device_tag_group: Option<GroupId>,
    /// Profile emitted by newly created KeyPackages and groups. Existing
    /// groups retain their independently persisted/wire-classified profile.
    pub(crate) new_protocol_profile: ProtocolProfile,
    pub(crate) peeler: Arc<dyn TransportPeeler>,
    pub(crate) ciphersuite: Ciphersuite,
    pub(crate) supported_ciphersuites: Vec<Ciphersuite>,
    pub(crate) max_past_epochs: usize,
    pub(crate) wall_clock: Arc<dyn WallClock>,
    /// Times every in-process budget, deadline and duration metric. Its
    /// readings mean nothing after a restart and are never persisted.
    pub(crate) monotonic: Arc<dyn MonotonicClock>,
    pub(crate) entropy: Arc<dyn EntropySource>,

    /// Per-group state-machine owner. Every transition, pending-ref
    /// allocation, and fork-detection marker flows through this struct.
    pub(crate) epoch_manager: crate::epoch_manager::EpochManager,
    pub(crate) mls_group_cache: crate::mls_group_cache::MlsGroupCache,

    /// Storage-layer identity of the origin commit behind each in-flight
    /// pending publish, so `do_confirm_published` can mark the sent commit
    /// row `Processed` (and key its own-commit checkpoint) and
    /// `do_publish_failed` can drop the entry again.
    pub(crate) pending_origin_commits: HashMap<PendingStateRef, MessageId>,

    pub(crate) events_buf: VecDeque<GroupEvent>,
    pub(crate) authority_recovery_cursor: Option<MessageId>,
    pub(crate) authority_recovery_attempts: HashMap<MessageId, [u8; 32]>,
    pub(crate) authority_recovery_seen: HashSet<MessageId>,
    pub(crate) auto_publish_buf: VecDeque<AutoPublish>,
    /// Standalone proposal messages produced by engine-maintained lifecycle
    /// work. Unlike `auto_publish_buf`, these do not have a pending commit ref.
    pub(crate) auto_proposal_buf: VecDeque<TransportMessage>,
    /// Authenticated standalone proposals accepted during ingest. This
    /// internal signal lets the account scheduler reset its quiet window
    /// without exposing proposals as user-visible group events.
    pub(crate) valid_proposal_groups: HashSet<GroupId>,
    /// MessageIds the engine has ingested. Backs the typed duplicate exclusion.
    ///
    /// Bounded hot-process cache behind storage-backed duplicate evidence:
    /// `do_ingest` consults durable processed transport ids, bounded ingress
    /// markers, and the `MessageRecord` store before checking this cache.
    pub(crate) seen_message_ids: BoundedIdSet<MessageId>,

    /// One-shot marker for a cap-dropped, unpersisted ingest. The outer
    /// `do_ingest` epilogue must not promote that retryable id into the
    /// terminal `seen_message_ids` cache.
    pub(crate) retryable_unpersisted_ingest_id: Option<MessageId>,
    /// Whether the last completed `ingest` left its transport object with no
    /// durable trace, so only relay redelivery can present it again. See
    /// [`Engine::last_ingest_left_object_unpersisted`].
    pub(crate) last_ingest_left_object_unpersisted: bool,

    /// MessageIds this engine has produced via `send` or `create_group` /
    /// `invite`. Backs the typed own-echo exclusion when a message we produced
    /// bounces back via ingest before we filter it client-side.
    ///
    /// Bounded hot-process cache; see `seen_message_ids` above.
    pub(crate) sent_message_ids: BoundedIdSet<MessageId>,

    /// Durable leave requests keyed by group. This is the source of truth for
    /// a user's request to leave across epoch changes and restarts.
    pub(crate) leave_requests: HashMap<GroupId, LeaveRequest>,

    /// Fast runtime gate for groups where the local member must not produce
    /// further outbound group traffic while a leave request is outstanding.
    pub(crate) leaving_groups: HashSet<GroupId>,

    /// Delayed SelfRemove auto-commit attempts keyed by the standalone
    /// proposal's content-derived message id. These are re-checked against live
    /// storage before staging so unrelated commits can invalidate them without
    /// producing a commit storm.
    pub(crate) scheduled_self_remove_auto_commits:
        HashMap<MessageId, ScheduledSelfRemoveAutoCommit>,

    /// Groups the application should feed through its convergence timer even
    /// when the triggering input was processed (for example, a delayed
    /// SelfRemove auto-commit schedule) rather than returned as
    /// `IngestOutcome::Buffered`.
    pub(crate) pending_convergence_groups: HashSet<GroupId>,

    /// Session-only retries for inbound replay that failed after durable
    /// publish confirmation, rollback, or Welcome join. The input rows remain durable; this marker
    /// avoids scanning every group on ordinary convergence advancement.
    pub(crate) pending_confirmation_replays: HashSet<GroupId>,

    /// Queued intents regenerated into standalone publish work. The session
    /// reads these associations when it builds `PublishWork`, then deletes
    /// the durable intent only after the transport reports acceptance. An
    /// intent present here is in flight: the drain must not regenerate it a
    /// second time until the host confirms or retries it (mdk#1472).
    pub(crate) queued_intent_by_message: HashMap<MessageId, (GroupId, MessageId)>,

    /// Queued group evolutions stay associated with their pending publish so
    /// confirm can delete the durable intent in the same transaction as the
    /// MLS merge. Publish failure drops only this in-memory association and
    /// leaves the intent queued for retry.
    pub(crate) queued_intent_by_pending: HashMap<PendingStateRef, (GroupId, MessageId)>,

    /// Pending commits a host asked for directly, by the intent's stable kind
    /// (mdk#2332), until each resolves. The session names the kind on the
    /// commit's frozen fanout as it stages it, and the rollback reads it from
    /// there, so a restart needs nothing from this map.
    pub(crate) host_change_by_pending: HashMap<PendingStateRef, (GroupId, &'static str)>,

    pub(crate) convergence_policy: crate::canonicalization::CanonicalizationPolicy,
    /// Test-only selection experiment switch. It is always true in production;
    /// only the feature-gated builder method can disable witness admission.
    #[cfg(feature = "test-policy-overrides")]
    pub(crate) admit_app_witnesses: bool,
    /// Optional hard replay-probe ceiling for explicit exhaustion campaigns.
    /// Production construction cannot set it.
    #[cfg(feature = "test-policy-overrides")]
    pub(crate) replay_probe_budget_override: Option<u64>,
    #[cfg(feature = "test-conformance-snapshot")]
    pub(crate) conformance_replay_probe_count: u64,
    pub(crate) convergence_clock: Arc<dyn ConvergenceClock>,
    /// Identifies the process-local monotonic clock domain persisted in active
    /// convergence passes. A mismatch on hydration forces deadline rebasing
    /// from the required millisecond wall clock.
    pub(crate) convergence_clock_instance_id: u64,
    pub(crate) welcome_author_block_checker:
        Option<Arc<dyn cgka_traits::peeler::WelcomeAuthorBlockChecker>>,

    /// Diagnostic post-settle reorg telemetry. Recorded at the convergence
    /// apply site and exposed via [`Engine::engine_metrics`]. Never an input to
    /// convergence or branch selection.
    pub(crate) engine_metrics: crate::engine_metrics::EngineMetrics,

    /// Forensic audit-log recorder, installed at build. Defaults to
    /// [`NoopRecorder`] when the engine is built without one. Engine call
    /// sites emit typed events at every state-relevant decision point so a
    /// later analyzer can reconstruct what each device saw and decided. The
    /// engine only records: the layer that built it owns the log's file,
    /// rotation and end, through a shared handle it keeps (`marmot-session`
    /// passes a clone of its `marmot_forensics::SharedRecorder`).
    pub(crate) recorder: Arc<dyn ForensicRecorder>,
    pub(crate) audit_operation_counter: u64,
    /// Audit context for the in-flight local operation. The send and
    /// create-group `*_with_audit_context` entry points set this through an
    /// [`OperationAuditScope`] around their `do_*` call so the secondary rows
    /// those emit (e.g. `message_state_changed`, `group_context`) inherit the
    /// operation's `human_action` instead of landing context-free. `None`
    /// outside a human-initiated operation. The scope clears it on return
    /// or unwind.
    pub(crate) current_audit_context: Option<AuditEventContext>,

    /// Stored groups that failed session-open hydration and were skipped so the
    /// rest of the account could open (mdk#151 / #417). Keyed by group
    /// id with the coarse recovery reason, this is the engine-side source of
    /// truth the application reads to surface a per-group recovery flow
    /// (mdk#426) distinct from healthy or archived groups. Entries are
    /// added by [`Self::quarantine_stored_group_on_hydrate`] and removed by a
    /// successful [`Self::retry_hydrate_quarantined_group`].
    pub(crate) quarantined_groups: HashMap<GroupId, GroupHydrationQuarantineReason>,

    /// Groups whose committing rewind window failed to restore live state
    /// this session and that [`Self::quarantine_failed_rewinds`] has not yet
    /// quarantined (mdk#3272). A guard cannot reach the engine, so it records
    /// the failure here; [`Self::quarantined_reason`] reads it as a
    /// `RewindRestoreFailed` quarantine until the move.
    pub(crate) rewinds: crate::snapshot_guard::Rewinds,

    /// Groups whose [`crate::pending_commit_guard::PendingCommitCleanupGuard`]
    /// could not finish its atomic OpenMLS cleanup transaction on `Drop`
    /// (mdk#3794). Normal engine retry, send, and convergence entry points
    /// resume that cleanup before reading or mutating the group.
    pub(crate) unfinished_staging_cleanups: crate::pending_commit_guard::UnfinishedStagingCleanups,

    /// Groups seeded by the session-open cheap pass whose full per-group
    /// hydration (MLS load, validation, pending-commit recovery) has not run
    /// yet (mdk#1161). The seed grants each group a provisional
    /// `Stable(record.epoch)` epoch entry — so `live_group_ids` (which drops a
    /// copy this device was removed from regardless) and the app projection
    /// keep listing it — while [`Self::ensure_group_live`] fails closed with
    /// [`EngineError::GroupNotHydrated`] on every gated surface.
    /// Membership leaves this set only through [`Self::ensure_hydrated`]:
    /// success promotes the group to live, failure moves it to
    /// [`Self::quarantined_groups`] exactly like an open-time quarantine.
    pub(crate) unhydrated_groups: HashSet<GroupId>,

    /// Seeded, non-disbanded groups with no durable transport-route row yet
    /// (records predating migration 0043, or a provider without a route
    /// store). While non-empty, a routing-index miss cannot be trusted:
    /// ingest backfills these groups' routes on demand — each group leaves
    /// this set permanently after one MLS load, preserving mdk#740's
    /// attacker-paced-scan bound in amortized form.
    pub(crate) route_backfill_pending: HashSet<GroupId>,

    /// Authoritative `transport_group_id -> GroupId` resolver for inbound
    /// routing (#740). A Nostr-routed group's `transport_group_id`
    /// (`nostr_group_id`) differs from its MLS group id, so the direct
    /// `get_group` lookup in `group_id_for_transport_group_id` misses on the
    /// normal production path; this index answers that in O(1) instead of the
    /// former O(groups) scan that deserialized EVERY joined `MlsGroup` — a scan
    /// that ran BEFORE payload authentication, so an unauthenticated peer could
    /// flood unknown `transport_group_id`s to force attacker-paced CPU + storage
    /// I/O. Populated for every group at hydration
    /// ([`Self::hydrate_one_stored_group`]) and establishment (`do_create_group`
    /// / `do_join_welcome`); a `transport_group_id` is immutable for a group's
    /// maintenance is needed for a static route. A `transport_group_id` CAN
    /// change via a Nostr routing-component update commit (rotation); every
    /// commit-apply site therefore calls [`Self::reindex_transport_group_id`],
    /// which additively inserts the new id while leaving the prior id in place
    /// for the rotation overlap window (this map is intentionally many-to-one).
    /// Leaving retains the group record. Local forgetting deletes it and removes
    /// every corresponding index entry in `forget_group_local`. A stale entry
    /// is also self-correcting: callers load the resolved group and drop missing
    /// groups as unknown rather than retaining their traffic.
    pub(crate) transport_group_id_index: HashMap<Vec<u8>, GroupId>,

    /// Per-group deferred-peel performance state: aggregate sweep count and
    /// cached row-count/cap bookkeeping. Correctness-critical completion and
    /// residence bookkeeping lives durably on each MessageRecord.
    pub(crate) deferred_peel: HashMap<GroupId, crate::message_processor::DeferredPeelGroupState>,
    /// Memory-only progress. No snapshot guard or transaction survives a slice.
    pub(crate) canonical_replays: HashMap<GroupId, crate::openmls_projection::CanonicalReplay>,
    pub(crate) peel_replays: HashMap<GroupId, crate::openmls_projection::PeelReplay>,
    pub(crate) replay_slice_probe_limit: usize,
    /// Account-wide half of the deferred-peel byte budget. Reconstructed from
    /// durable rows on the first capacity-sensitive ingest and maintained with
    /// the per-group cache afterwards.
    pub(crate) deferred_peel_account: crate::message_processor::DeferredPeelAccountState,
    pub(crate) deferred_peel_row_limit: usize,
    pub(crate) deferred_peel_group_byte_limit: usize,
    pub(crate) deferred_peel_account_byte_limit: usize,

    /// Retry budget before a `PeelDeferred` row is resource-refused and
    /// released without terminal deduplication. Field (not a const) so tests
    /// can exhaust it quickly via [`Self::set_deferred_peel_retry_budget`].
    pub(crate) deferred_peel_retry_budget: u32,
    /// Durable local residence budget for a `PeelDeferred` row. Field (not a
    /// const) so deterministic tests can advance a short deadline.
    pub(crate) deferred_peel_residence_ms: u64,
    /// Foreground-only deferred-history allowance (mdk#1176). Kept as fields
    /// so deterministic tests can use a short deadline without changing the
    /// production contract.
    pub(crate) foreground_deferred_peel_budget_ms: u64,
    pub(crate) foreground_deferred_peel_rows: usize,
    /// In-memory O(1) index of stored `PendingWelcome` ids that carry
    /// `reinit_deferred: Some(...)`, avoiding a `list_welcomes()` table scan on
    /// every ingested message's dedup check.
    pub(crate) deferred_reinit_welcome_ids: HashSet<MessageId>,
    /// Predecessor/candidate group ids that currently hold live un-erased `ReInit`
    /// guard state (`Group::reinitialized` with `!resumption_psk_erased` or
    /// `GroupMaintenanceState::reinit_candidates`). `None` before hydration in
    /// raw unit-test fixtures; `Some(set)` after `hydrate_stable_groups_from_storage`.
    pub(crate) reinit_guard_groups: Option<HashSet<GroupId>>,
    /// Group ids settled into `Reinitialized`, avoiding a full `Group` JSON read
    /// on every ingest/send check. `None` before hydration in raw unit-test
    /// fixtures; `Some(set)` after `hydrate_stable_groups_from_storage`.
    pub(crate) reinitialized_group_ids: Option<HashSet<GroupId>>,
    pub(crate) ratchet_tree_custody_policy: RatchetTreeCustodyPolicy,
    /// Predecessors whose external-tree Phase 2 has a live
    /// `PreparedReInitPhase2`, which holds the strong side. Phase 2 of one is
    /// refused while it lives, so another attempt cannot discard its staged
    /// state, nor its later drop delete a successor that attempt committed.
    pub(crate) reinit_phase2_in_flight: HashMap<GroupId, std::sync::Weak<()>>,
}

// ── Builder ─────────────────────────────────────────────────────────────────

/// Construction-time wiring for [`Engine`].
pub struct EngineBuilder<S: StorageProvider> {
    storage: S,
    identity_bytes: Option<Vec<u8>>,
    account_identity_proof_signer:
        Option<Arc<dyn crate::account_identity_proof::AccountIdentityProofSigner>>,
    account_identity_proof_v3_signer:
        Option<Arc<dyn crate::account_identity_proof::AccountIdentityProofV3Signer>>,
    account_identity_proof_v3_only: bool,
    registry: FeatureRegistry,
    supported_app_components: AppComponentSet,
    new_protocol_profile: ProtocolProfile,
    allow_legacy_compatibility_profile: bool,
    peeler: Option<Box<dyn TransportPeeler>>,
    ciphersuite: Ciphersuite,
    supported_ciphersuites: Vec<Ciphersuite>,
    supported_ciphersuite_ids: Vec<u16>,
    max_past_epochs: usize,
    wall_clock: Arc<dyn WallClock>,
    monotonic: Arc<dyn MonotonicClock>,
    entropy: Arc<dyn EntropySource>,
    convergence_clock: Arc<dyn ConvergenceClock>,
    #[cfg(feature = "test-policy-overrides")]
    admit_app_witnesses: bool,
    #[cfg(feature = "test-policy-overrides")]
    replay_probe_budget_override: Option<u64>,
    #[cfg(feature = "test-policy-overrides")]
    deferred_peel_limits_override: Option<(usize, usize, usize)>,
    recorder: Option<Box<dyn ForensicRecorder>>,
    welcome_author_block_checker: Option<Arc<dyn cgka_traits::peeler::WelcomeAuthorBlockChecker>>,
}

impl<S: StorageProvider> EngineBuilder<S> {
    pub fn new(storage: S) -> Self {
        Self {
            storage,
            identity_bytes: None,
            account_identity_proof_signer: None,
            account_identity_proof_v3_signer: None,
            account_identity_proof_v3_only: false,
            registry: FeatureRegistry::new(),
            supported_app_components: AppComponentSet::new(default_group_components()),
            new_protocol_profile: ProtocolProfile::Current,
            allow_legacy_compatibility_profile: false,
            peeler: None,
            ciphersuite: DEFAULT_CIPHERSUITE,
            supported_ciphersuites: Vec::new(),
            supported_ciphersuite_ids: Vec::new(),
            max_past_epochs: crate::wire_format::DEFAULT_MAX_PAST_EPOCHS,
            wall_clock: Arc::new(SystemWallClock),
            monotonic: Arc::new(SystemMonotonicClock::default()),
            entropy: Arc::new(OsEntropy),
            convergence_clock: Arc::new(SystemConvergenceClock::default()),
            #[cfg(feature = "test-policy-overrides")]
            admit_app_witnesses: true,
            #[cfg(feature = "test-policy-overrides")]
            replay_probe_budget_override: None,
            #[cfg(feature = "test-policy-overrides")]
            deferred_peel_limits_override: None,
            recorder: None,
            welcome_author_block_checker: None,
        }
    }

    pub fn identity(mut self, bytes: Vec<u8>) -> Self {
        self.identity_bytes = Some(bytes);
        self
    }

    pub fn account_identity_proof_signer(
        mut self,
        signer: Arc<dyn crate::account_identity_proof::AccountIdentityProofSigner>,
    ) -> Self {
        self.account_identity_proof_signer = Some(signer);
        self
    }

    /// Supply a hybrid `0x8011` (`account-identity-proof-v3`) signer for this
    /// engine's KeyPackages and leaves.
    pub fn account_identity_proof_v3_signer(
        mut self,
        signer: Arc<dyn crate::account_identity_proof::AccountIdentityProofV3Signer>,
    ) -> Self {
        self.account_identity_proof_v3_signer = Some(signer);
        self
    }

    /// Emit `{0x8011}`-only leaves without minting `0x8009` proofs.
    /// Requires [`Self::account_identity_proof_v3_signer`] and `ProtocolProfile::Current`.
    ///
    /// Such an engine issues no KeyPackages: every current-profile KeyPackage
    /// must carry `0x8009`, so building one fails with
    /// `EngineError::InvalidAccountIdentityProof`.
    ///
    /// Cutover note: enabling this removes `0x8009` from the engine's supported
    /// capabilities (`self_supported_capabilities`), so Welcomes for groups that
    /// require `0x8009` (even when addressed to an older dual-proof KeyPackage
    /// minted before restarting in V3-only mode) are rejected with
    /// `EngineError::MissingRequiredCapabilities`, and inline Welcome
    /// deliveries mark their wrapper message ID seen. Hosts expecting Welcomes
    /// into `{0x8009}` groups must remain in dual mode until V2 KeyPackages are
    /// retired and replaced.
    pub fn account_identity_proof_v3_only(mut self) -> Self {
        self.account_identity_proof_v3_only = true;
        self
    }

    pub fn feature_registry(mut self, registry: FeatureRegistry) -> Self {
        self.registry = registry;
        self
    }

    /// Component ids this engine advertises in its KeyPackages and leaves.
    /// [`Self::build`] refuses a protocol-owned id the engine does not
    /// implement.
    pub fn supported_app_components(
        mut self,
        components: impl IntoIterator<Item = AppComponentId>,
    ) -> Self {
        self.supported_app_components = AppComponentSet::new(components);
        self
    }

    /// Select the profile emitted by fresh KeyPackages and newly created
    /// groups. Defaults to current after the coordinated strict cutover.
    /// Passing legacy is rejected by [`Self::build`]; only the explicitly
    /// named compatibility-fixture seam can construct legacy artifacts.
    pub fn protocol_profile(mut self, protocol_profile: ProtocolProfile) -> Self {
        self.new_protocol_profile = protocol_profile;
        self.allow_legacy_compatibility_profile = false;
        self
    }

    /// Construct legacy artifacts only for compatibility fixtures and
    /// conformance coverage. This surface is absent from release builds.
    #[cfg(debug_assertions)]
    pub fn legacy_compatibility_profile(mut self) -> Self {
        self.new_protocol_profile = ProtocolProfile::Legacy;
        self.allow_legacy_compatibility_profile = true;
        self
    }

    pub fn peeler(mut self, peeler: Box<dyn TransportPeeler>) -> Self {
        self.peeler = Some(peeler);
        self
    }

    /// Select the primary/default ciphersuite used when callers omit an
    /// explicit suite. Always included in [`Self::supported_ciphersuites`].
    pub fn ciphersuite(mut self, cs: Ciphersuite) -> Self {
        self.ciphersuite = cs;
        self
    }

    /// Configure the full set of MLS ciphersuites this engine accepts and can
    /// operate (deduplicated while preserving order, and always including
    /// [`Self::ciphersuite`]).
    ///
    /// Defaults to `[DEFAULT_CIPHERSUITE]` (`0x0001`). Every configured suite
    /// must be supported by the build's [`EngineCrypto`] and Cargo features.
    pub fn supported_ciphersuites(
        mut self,
        ciphersuites: impl IntoIterator<Item = Ciphersuite>,
    ) -> Self {
        self.supported_ciphersuites = ciphersuites.into_iter().collect();
        self
    }

    /// Configure additional/full MLS ciphersuite ids (16-bit IANA values)
    /// accepted and operated by this engine.
    pub fn supported_ciphersuite_ids(
        mut self,
        ciphersuites: impl IntoIterator<Item = u16>,
    ) -> Self {
        self.supported_ciphersuite_ids = ciphersuites.into_iter().collect();
        self
    }

    pub fn max_past_epochs(mut self, max_past_epochs: usize) -> Self {
        self.max_past_epochs = max_past_epochs;
        self
    }

    /// Set the wall clock and entropy used by the engine.
    ///
    /// A test entropy source must give each build on the same database a
    /// distinct `next_u64` value. Otherwise, after a reopen the engine can
    /// mistake persisted monotonic deadlines for readings of its new clock.
    pub fn maintenance_sources(
        mut self,
        wall_clock: Arc<dyn WallClock>,
        entropy: Arc<dyn EntropySource>,
    ) -> Self {
        self.wall_clock = wall_clock;
        self.entropy = entropy;
        self
    }

    /// Install the clock that times in-process budgets, deadlines and
    /// duration metrics. Defaults to [`SystemMonotonicClock`].
    ///
    /// Convergence scheduling stays on [`Self::convergence_clock`], and
    /// KeyPackage lifetimes on the system clock OpenMLS reads. Foreground
    /// deferred peels check this clock's budget between rows; a row that
    /// starts runs to completion.
    pub fn monotonic_clock(mut self, clock: Arc<dyn MonotonicClock>) -> Self {
        self.monotonic = clock;
        self
    }

    /// Install the convergence-only dual clock.
    ///
    /// This does not affect protocol, identity, transport-event, or
    /// maintenance timestamps.
    pub fn convergence_clock(mut self, clock: Arc<dyn ConvergenceClock>) -> Self {
        self.convergence_clock = clock;
        self
    }

    /// Disable application-message witnesses for a full-engine comparison.
    ///
    /// This does not define or negotiate another Marmot convergence policy.
    /// It exists only in explicit test-policy builds so campaigns can measure
    /// whether the v1 witness term changes outcomes enough to justify itself.
    #[cfg(feature = "test-policy-overrides")]
    pub fn without_app_witnesses_for_tests(mut self) -> Self {
        self.admit_app_witnesses = false;
        self
    }

    /// Override the per-pass OpenMLS replay-probe ceiling for fail-closed
    /// resource campaigns. A zero limit deterministically fails the first
    /// probe; `None` restores the production-derived budget.
    #[cfg(feature = "test-policy-overrides")]
    pub fn replay_probe_budget_for_tests(mut self, limit: Option<u64>) -> Self {
        self.replay_probe_budget_override = limit;
        self
    }

    /// Override deferred-peel row and byte budgets for explicit resource
    /// policy campaigns. Production construction cannot call this method.
    #[cfg(feature = "test-policy-overrides")]
    pub fn deferred_peel_limits_for_tests(
        mut self,
        rows_per_group: usize,
        bytes_per_group: usize,
        bytes_per_account: usize,
    ) -> Self {
        self.deferred_peel_limits_override =
            Some((rows_per_group, bytes_per_group, bytes_per_account));
        self
    }

    /// Install a forensic audit-log recorder. Without this call the engine
    /// uses [`NoopRecorder`] and emits no audit events.
    pub fn recorder(mut self, recorder: Box<dyn ForensicRecorder>) -> Self {
        self.recorder = Some(recorder);
        self
    }

    pub fn welcome_author_block_checker(
        mut self,
        checker: Arc<dyn cgka_traits::peeler::WelcomeAuthorBlockChecker>,
    ) -> Self {
        self.welcome_author_block_checker = Some(checker);
        self
    }

    pub fn build(mut self) -> Result<Engine<S>, EngineError> {
        if self.new_protocol_profile == ProtocolProfile::Legacy
            && !self.allow_legacy_compatibility_profile
        {
            return Err(EngineError::Other(
                "strict cutover forbids creating a legacy-profile engine".into(),
            ));
        }
        let mut supported_ciphersuites = Vec::new();
        for suite in self.supported_ciphersuites {
            if !supported_ciphersuites.contains(&suite) {
                supported_ciphersuites.push(suite);
            }
        }
        for suite_id in self.supported_ciphersuite_ids {
            let suite = Ciphersuite::try_from(suite_id).map_err(|_| {
                EngineError::UnsupportedCiphersuite {
                    got: suite_id,
                    required: u16::from(DEFAULT_CIPHERSUITE),
                }
            })?;
            if !supported_ciphersuites.contains(&suite) {
                supported_ciphersuites.push(suite);
            }
        }
        if !supported_ciphersuites.contains(&self.ciphersuite) {
            supported_ciphersuites.insert(0, self.ciphersuite);
        }
        let crypto = new_crypto();
        for &suite in &supported_ciphersuites {
            validate_configured_ciphersuite_with_crypto(&crypto, suite)?;
        }
        // Normal builds keep the MLS past-epoch window pinned to the v1
        // app-message horizon. Only explicit test harness builds may shrink it
        // for decrypt-window probes (mdk#970).
        #[cfg(not(feature = "test-policy-overrides"))]
        if self.max_past_epochs != crate::wire_format::DEFAULT_MAX_PAST_EPOCHS {
            return Err(EngineError::Other(
                "max_past_epochs must equal the pinned v1 app-message window".into(),
            ));
        }
        if self.account_identity_proof_v3_only {
            if self.account_identity_proof_v3_signer.is_none() {
                return Err(EngineError::Other(
                    "account_identity_proof_v3_only requires account_identity_proof_v3_signer"
                        .into(),
                ));
            }
            if self.new_protocol_profile != ProtocolProfile::Current {
                return Err(EngineError::Other(
                    "account_identity_proof_v3_only requires ProtocolProfile::Current".into(),
                ));
            }
            self.supported_app_components
                .ids
                .remove(&cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
        }
        // `0x8011` advertisement and its proof entry must match on every leaf,
        // so an engine with no signer to produce the proof never advertises it.
        if self.account_identity_proof_v3_signer.is_none() {
            self.supported_app_components
                .ids
                .remove(&cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
        }
        crate::app_components::validate_supported_app_components(&self.supported_app_components)?;
        let identity_bytes = self
            .identity_bytes
            .ok_or_else(|| EngineError::Other("identity bytes are required".into()))?;
        let peeler = self
            .peeler
            .ok_or_else(|| EngineError::Other("TransportPeeler is required".into()))?;
        let proof_signer = if self.account_identity_proof_v3_only {
            None
        } else {
            Some(self.account_identity_proof_signer.ok_or_else(|| {
                EngineError::Other("account identity proof signer is required".into())
            })?)
        };
        let v3_signer = self.account_identity_proof_v3_signer;
        // Before anything reads a group's stored state: a group whose rewind
        // was interrupted holds a retained anchor's state until its guard
        // snapshot is restored (mdk#3272). Restoring here, where every engine
        // is made, means no entry point and no open order can read the
        // anchor. A group whose restore fails is refused from the start, as
        // when a restore fails in session.
        let rewinds = crate::snapshot_guard::Rewinds::failed_at_open(
            crate::openmls_projection::recover_interrupted_rewind_guards_at_open(&self.storage)?,
        );

        let extra_ciphersuites: Vec<Ciphersuite> = supported_ciphersuites
            .iter()
            .copied()
            .filter(|suite| *suite != self.ciphersuite)
            .collect();
        let identity = Identity::load_or_generate_for_ciphersuites_with_v3(
            self.ciphersuite,
            &extra_ciphersuites,
            identity_bytes,
            &self.storage,
            &crypto,
            self.new_protocol_profile,
            self.wall_clock.now(),
            proof_signer.as_deref(),
            v3_signer.as_deref(),
        )
        .map_err(EngineError::Other)?;

        // Pending handles are account-wide, while hydration is per group and
        // may be deferred. Reserve the durable high-water before exposing the
        // engine: an ordinary evolution hydrated (or newly staged) first must
        // not take a recovery's saved handle. Keep those handles unchanged so
        // frozen fanouts retain their exact commit/Welcome correlation.
        let mut epoch_manager = crate::epoch_manager::EpochManager::new();
        epoch_manager
            .reserve_pending_ref(PendingStateRef::new(self.storage.pending_ref_high_water()?));

        let pending_application_events = self.storage.list_pending_application_events()?;
        // Upgrade pending outputs from older databases onto the minimal
        // authority-retry rail before the app acknowledges their plaintext.
        for event in &pending_application_events {
            if let GroupEvent::MessageReceived {
                authority: None,
                payload,
                ..
            } = event
                && cgka_traits::app_event::MarmotAppEvent::decode(payload).is_ok_and(|event| {
                    cgka_traits::reporting::requires_source_authority(event.kind)
                })
            {
                self.storage.put_pending_application_event(event)?;
            }
        }

        #[cfg(feature = "test-policy-overrides")]
        let (
            deferred_peel_row_limit,
            deferred_peel_group_byte_limit,
            deferred_peel_account_byte_limit,
        ) = self.deferred_peel_limits_override.unwrap_or((
            crate::message_processor::MAX_PEEL_DEFERRED_ROWS_PER_GROUP,
            crate::message_processor::MAX_PEEL_DEFERRED_BYTES_PER_GROUP,
            crate::message_processor::MAX_PEEL_DEFERRED_BYTES_PER_ACCOUNT,
        ));
        #[cfg(not(feature = "test-policy-overrides"))]
        let (
            deferred_peel_row_limit,
            deferred_peel_group_byte_limit,
            deferred_peel_account_byte_limit,
        ) = (
            crate::message_processor::MAX_PEEL_DEFERRED_ROWS_PER_GROUP,
            crate::message_processor::MAX_PEEL_DEFERRED_BYTES_PER_GROUP,
            crate::message_processor::MAX_PEEL_DEFERRED_BYTES_PER_ACCOUNT,
        );

        // Populated during `hydrate_stable_groups_from_storage` to keep open-time
        // builder construction free of extra `list_welcomes()` scans.
        let deferred_reinit_welcome_ids = HashSet::new();

        let convergence_clock_instance_id = self.entropy.next_u64();
        Ok(Engine {
            storage: Arc::new(self.storage),
            crypto,
            identity,
            registry: self.registry,
            supported_app_components: self.supported_app_components,
            device_tag_group: None,
            new_protocol_profile: self.new_protocol_profile,
            peeler: Arc::from(peeler),
            ciphersuite: self.ciphersuite,
            supported_ciphersuites,
            max_past_epochs: self.max_past_epochs,
            wall_clock: self.wall_clock,
            monotonic: self.monotonic,
            entropy: self.entropy,
            epoch_manager,
            mls_group_cache: crate::mls_group_cache::MlsGroupCache::default(),
            pending_origin_commits: HashMap::new(),
            events_buf: pending_application_events.into(),
            authority_recovery_cursor: None,
            authority_recovery_attempts: HashMap::new(),
            authority_recovery_seen: HashSet::new(),
            auto_publish_buf: VecDeque::new(),
            auto_proposal_buf: VecDeque::new(),
            valid_proposal_groups: HashSet::new(),
            seen_message_ids: BoundedIdSet::with_capacity(DEDUP_CACHE_CAPACITY),
            retryable_unpersisted_ingest_id: None,
            last_ingest_left_object_unpersisted: false,
            sent_message_ids: BoundedIdSet::with_capacity(DEDUP_CACHE_CAPACITY),
            leave_requests: HashMap::new(),
            leaving_groups: HashSet::new(),
            scheduled_self_remove_auto_commits: HashMap::new(),
            pending_convergence_groups: HashSet::new(),
            pending_confirmation_replays: HashSet::new(),
            queued_intent_by_message: HashMap::new(),
            queued_intent_by_pending: HashMap::new(),
            host_change_by_pending: HashMap::new(),
            // Keep the in-memory app-message window aligned with MLS
            // `max_past_epochs` from construction so the two knobs cannot drift
            // before the first `set_convergence_policy` call.
            convergence_policy: crate::canonicalization::CanonicalizationPolicy {
                app_message_past_epoch_limit: self.max_past_epochs as u64,
                ..crate::canonicalization::CanonicalizationPolicy::default()
            },
            #[cfg(feature = "test-policy-overrides")]
            admit_app_witnesses: self.admit_app_witnesses,
            #[cfg(feature = "test-policy-overrides")]
            replay_probe_budget_override: self.replay_probe_budget_override,
            #[cfg(feature = "test-conformance-snapshot")]
            conformance_replay_probe_count: 0,
            convergence_clock: self.convergence_clock,
            convergence_clock_instance_id,
            welcome_author_block_checker: self.welcome_author_block_checker,
            engine_metrics: crate::engine_metrics::EngineMetrics::default(),
            recorder: Arc::from(self.recorder.unwrap_or_else(|| Box::new(NoopRecorder))),
            audit_operation_counter: 0,
            current_audit_context: None,
            quarantined_groups: HashMap::new(),
            rewinds,
            unfinished_staging_cleanups:
                crate::pending_commit_guard::UnfinishedStagingCleanups::default(),
            unhydrated_groups: HashSet::new(),
            route_backfill_pending: HashSet::new(),
            transport_group_id_index: HashMap::new(),
            deferred_peel: HashMap::new(),
            canonical_replays: HashMap::new(),
            peel_replays: HashMap::new(),
            replay_slice_probe_limit:
                crate::message_processor::BACKGROUND_CONVERGENCE_REPLAY_PROBES_PER_SLICE,
            deferred_peel_account: crate::message_processor::DeferredPeelAccountState::default(),
            deferred_peel_row_limit,
            deferred_peel_group_byte_limit,
            deferred_peel_account_byte_limit,
            deferred_peel_retry_budget: crate::message_processor::MAX_DEFERRED_PEEL_ATTEMPTS,
            deferred_peel_residence_ms: crate::message_processor::MAX_DEFERRED_PEEL_RESIDENCE_MS,
            foreground_deferred_peel_budget_ms:
                crate::message_processor::FOREGROUND_DEFERRED_PEEL_BUDGET_MS,
            foreground_deferred_peel_rows: crate::message_processor::MAX_FOREGROUND_DEFERRED_ROWS,
            deferred_reinit_welcome_ids,
            reinit_guard_groups: None,
            reinitialized_group_ids: None,
            ratchet_tree_custody_policy: RatchetTreeCustodyPolicy::default(),
            reinit_phase2_in_flight: HashMap::new(),
        })
    }
}

/// Validate a caller-supplied ciphersuite id against the build's crypto
/// provider and feature gate before opening engine storage.
pub fn validate_configured_ciphersuite(ciphersuite_id: u16) -> Result<Ciphersuite, EngineError> {
    let suite =
        Ciphersuite::try_from(ciphersuite_id).map_err(|_| EngineError::UnsupportedCiphersuite {
            got: ciphersuite_id,
            required: u16::from(DEFAULT_CIPHERSUITE),
        })?;
    validate_configured_ciphersuite_with_crypto(&new_crypto(), suite)?;
    Ok(suite)
}

fn validate_configured_ciphersuite_with_crypto(
    crypto: &crate::provider::EngineCrypto,
    suite: Ciphersuite,
) -> Result<(), EngineError> {
    if crate::provider::engine_supports_ciphersuite(crypto, suite) {
        Ok(())
    } else {
        Err(EngineError::UnsupportedCiphersuite {
            got: u16::from(suite),
            required: u16::from(DEFAULT_CIPHERSUITE),
        })
    }
}

/// Deduplicate and order `supported` ciphersuites from highest to lowest creator preference
/// (`foundation/key-packages.md#selection-and-lifecycle` step 3): a creator prefers the
/// highest [`crate::ciphersuite_security_rank`] every invited logical device and own-account
/// linked sibling advertises.
pub fn preferred_ciphersuites(supported: &[Ciphersuite]) -> Vec<Ciphersuite> {
    let mut ordered = Vec::with_capacity(supported.len());
    for &suite in supported {
        if !ordered.contains(&suite) {
            ordered.push(suite);
        }
    }
    ordered.sort_by_key(|suite| {
        std::cmp::Reverse((
            crate::ciphersuite_security_rank(*suite).unwrap_or(0),
            u16::from(*suite),
        ))
    });
    ordered
}

/// Filter `supported` ciphersuite IDs to valid configured suites for this build and order from
/// highest to lowest creator preference, falling back to `[DEFAULT_CIPHERSUITE]` when empty.
pub fn preferred_ciphersuite_ids(supported: &[u16]) -> Vec<u16> {
    let crypto = new_crypto();
    let suites: Vec<Ciphersuite> = supported
        .iter()
        .filter_map(|&id| {
            Ciphersuite::try_from(id).ok().filter(|suite| {
                validate_configured_ciphersuite_with_crypto(&crypto, *suite).is_ok()
            })
        })
        .collect();
    if suites.is_empty() {
        vec![u16::from(DEFAULT_CIPHERSUITE)]
    } else {
        preferred_ciphersuites(&suites)
            .into_iter()
            .map(u16::from)
            .collect()
    }
}

impl<S: StorageProvider> Engine<S> {
    /// Change the explicit replay-probe ceiling for a running exhaustion
    /// campaign. Production builds do not expose this method.
    #[cfg(feature = "test-policy-overrides")]
    pub fn set_replay_probe_budget_for_tests(&mut self, limit: Option<u64>) {
        self.replay_probe_budget_override = limit;
    }

    /// Exercise scheduling boundaries without changing the cumulative replay ceiling.
    #[cfg(feature = "test-policy-overrides")]
    pub fn set_replay_slice_probe_limit_for_tests(&mut self, limit: usize) {
        self.replay_slice_probe_limit = limit.max(1);
    }

    /// Change deferred-peel resource budgets for a running policy campaign
    /// without altering durable state. Existing retained usage remains charged
    /// and can therefore begin above a newly lowered limit; exact-id retries
    /// stay eligible while new rows are refused until usage drains.
    #[cfg(feature = "test-policy-overrides")]
    pub fn set_deferred_peel_limits_for_tests(
        &mut self,
        rows_per_group: usize,
        bytes_per_group: usize,
        bytes_per_account: usize,
    ) {
        self.deferred_peel_row_limit = rows_per_group;
        self.deferred_peel_group_byte_limit = bytes_per_group;
        self.deferred_peel_account_byte_limit = bytes_per_account;
    }

    pub fn epoch_state(&self, group_id: &GroupId) -> Option<cgka_traits::EpochState> {
        if self.ensure_group_live(group_id).is_err() {
            return None;
        }
        self.epoch_manager.state(group_id).cloned()
    }

    /// Primary/default MLS ciphersuite configured on this engine.
    pub fn ciphersuite(&self) -> Ciphersuite {
        self.ciphersuite
    }

    /// All MLS ciphersuites this engine accepts and can operate, in configured
    /// order.
    pub fn supported_ciphersuites(&self) -> &[Ciphersuite] {
        &self.supported_ciphersuites
    }

    /// All MLS ciphersuite ids this engine accepts and can operate, in
    /// configured order.
    pub fn supported_ciphersuite_ids(&self) -> Vec<u16> {
        self.supported_ciphersuites
            .iter()
            .copied()
            .map(u16::from)
            .collect()
    }

    /// Public MLS leaf signature keys held or remembered across all supported
    /// ciphersuites/signature schemes (`features/device-group.md`,
    /// "A KeyPackage the device did not make").
    pub fn own_signature_keys(&self) -> Result<Vec<Vec<u8>>, EngineError> {
        let mut keys = std::collections::BTreeSet::new();
        for key in self.identity.all_signature_keys() {
            if !key.is_empty() {
                keys.insert(key);
            }
        }
        if let Some(binding) = self
            .storage
            .account_device_signer(self.identity.self_id())?
        {
            if !binding.mls_signature_public_key.is_empty() {
                keys.insert(binding.mls_signature_public_key);
            }
            for key in binding.signature_public_keys.into_values() {
                if !key.is_empty() {
                    keys.insert(key);
                }
            }
        }
        Ok(keys.into_iter().collect())
    }

    /// Live MLS ciphersuite for `group_id`.
    pub fn group_ciphersuite(&self, group_id: &GroupId) -> Result<Ciphersuite, EngineError> {
        self.ensure_group_live(group_id)?;
        self.with_mls_group(group_id, |group| Ok(group.ciphersuite()))
    }

    /// Public MLS leaf signature key bytes for `ciphersuite`.
    pub fn own_signature_key_for_ciphersuite(
        &self,
        ciphersuite: Ciphersuite,
    ) -> Result<Vec<u8>, EngineError> {
        self.ensure_ciphersuite_supported(ciphersuite)?;
        Ok(self
            .signer_key_pair_for_ciphersuite(ciphersuite)?
            .to_public_vec())
    }

    /// Adopt the account's `ML-DSA-44` key from `signer` (mdk#4174): sign a
    /// new `0x8011` proof for every ciphersuite that holds one. Leaves and
    /// KeyPackages that carry the previous key then read as stale, so leaf
    /// refresh and KeyPackage replacement put the new key on them. On failure
    /// the previous proofs stay in use.
    pub fn replace_account_identity_proof_v3_signer(
        &mut self,
        signer: &dyn crate::account_identity_proof::AccountIdentityProofV3Signer,
    ) -> Result<(), EngineError> {
        let created_at = self.wall_clock.now();
        self.identity
            .replace_v3_proofs(self.storage.as_ref(), &self.crypto, created_at, signer)
            .map_err(EngineError::Other)
    }

    /// Account-level `ML-DSA-44` public key encoded in the active `0x8011`
    /// proof for `ciphersuite`, when present.
    pub fn own_account_pq_pubkey(
        &self,
        ciphersuite: Ciphersuite,
    ) -> Option<[u8; cgka_traits::app_components::ML_DSA_44_PUBLIC_KEY_LEN]> {
        let raw = self
            .identity
            .account_identity_proof_v3_for_ciphersuite(ciphersuite)?;
        cgka_traits::app_components::decode_account_identity_proof_v3(raw)
            .ok()
            .map(|proof| proof.pq_pubkey)
    }

    /// Whether the local engine currently holds valid `(0x8009, 0x8011)` account
    /// proof material for `ciphersuite`.
    pub fn own_account_proof_set(&self, ciphersuite: Ciphersuite) -> (bool, bool) {
        let proof_set = self.identity.account_proof_set_for_ciphersuite(ciphersuite);
        (proof_set.v2, proof_set.v3)
    }

    /// Whether freshly minted KeyPackages and replacement leaves advertise
    /// `marmot-push-v2` (`0xf2e3`).
    pub fn advertises_push_v2(&self) -> bool {
        let caps = crate::capabilities::leaf_capabilities(
            &self.registry,
            &self.supported_ciphersuites,
            self.ciphersuite,
            self.new_protocol_profile,
        );
        crate::capabilities::advertised_capabilities_from_caps(&caps)
            .contains(&cgka_traits::push_notifications::PUSH_NOTIFICATIONS_V2_CAPABILITY)
    }

    /// Summarize non-blank leaves in `group_id`'s canonical ratchet tree for
    /// PQ key consistency, proof carriage, and `0xf2e3` push-v2 readiness.
    /// `pq_pubkey` and `carries_v3` report only a `0x8011` proof that verifies.
    pub fn group_member_pq_keys(
        &self,
        group_id: &GroupId,
        roster: Option<&DeviceRosterV1>,
    ) -> Result<Vec<GroupLeafPqKeyInfo>, EngineError> {
        self.ensure_group_live(group_id)?;
        let record = self.live_group_record(group_id)?;
        let named_scheme = roster.and_then(|_| self.device_tag_group_signature_scheme(group_id));
        self.with_mls_group(group_id, |mls_group| {
            let tag_scheme =
                roster.and_then(|_| Self::tag_signature_scheme_for_group(mls_group, named_scheme));
            let mut leaves = Vec::new();
            for (leaf_index, leaf) in crate::app_components::group_tree_leaves(mls_group) {
                let member_id = crate::identity::validated_member_id_of_leaf(leaf)?;
                let device_slot = match (roster, tag_scheme) {
                    (Some(roster), Some(scheme))
                        if member_id.as_slice() == self.identity.self_id().as_slice() =>
                    {
                        match crate::device_tag::device_tag_claim_for_scheme(leaf, roster, scheme) {
                            DeviceTagClaim::Device(slot) => Some(slot),
                            _ => None,
                        }
                    }
                    _ => None,
                };
                let dict = leaf
                    .extensions()
                    .app_data_dictionary()
                    .map(|ext| ext.dictionary());
                let carries_v2 = dict.is_some_and(|d| {
                    d.contains(&cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
                }) || leaf
                    .extensions()
                    .unknown(crate::account_identity_proof::ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE)
                    .is_some();
                // A group that does not require `0x8011` admits its data
                // unverified, so trust only a proof that verifies here: an
                // invalid one counts as absent and never sets or matches a pin.
                let pq_pubkey = dict
                    .and_then(|d| {
                        d.get(&cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                    })
                    .and_then(|raw| {
                        crate::account_identity_proof::validate_v3_proof_for_key(
                            raw,
                            member_id.as_slice(),
                            leaf.signature_key().as_slice(),
                            mls_group.ciphersuite(),
                        )
                        .ok()
                    })
                    .map(|proof| proof.pq_pubkey.to_vec());
                let carries_v3 = pq_pubkey.is_some();
                let advertises_push_v2 = crate::push_v2::leaf_advertises_push_v2(leaf);
                leaves.push(GroupLeafPqKeyInfo {
                    leaf_index: leaf_index.u32(),
                    member_id,
                    device_slot,
                    pq_pubkey,
                    carries_v2,
                    carries_v3,
                    advertises_push_v2,
                    incarnation_epoch: crate::reinit::leaf_incarnation_start(
                        &record,
                        leaf_index.u32(),
                    ),
                    signature_key: leaf.signature_key().as_slice().to_vec(),
                });
            }
            Ok(leaves)
        })
    }

    /// Activate `marmot.member.account-identity-proof.v3` (`0x8011`) on an existing
    /// current-profile group once every surviving member leaf carries a valid
    /// `LeafNode[0x8011]`. When `drop_v2` is `true`, also removes `0x8009` from
    /// the group's required `app_components` list in the same Commit (or in a
    /// subsequent Commit once `0x8011` is already required).
    ///
    /// Fails closed with [`EngineError::InvalidTransition`] without retaining an
    /// activation intent or staging an activation commit when the group is not
    /// `Stable`, has unsettled convergence inputs, or has earlier queued
    /// outbound work (preflight may still advance due convergence inputs before
    /// detecting queued work); callers retry once settled. Once settled,
    /// delegates to `SendIntent::UpdateAppComponents` through
    /// [`Self::accept_send_with_audit_context`] with non-queueing preparation
    /// pinned to the `(epoch, confirmation_tag)` read before sending so
    /// `OwnCommitIntent` baseline conflict detection, metrics, and bounded
    /// supersession re-issue apply unchanged (`formal/liveness/ConvergenceLifecycle.tla`).
    pub fn enable_account_identity_proof_v3(
        &mut self,
        group_id: &GroupId,
        drop_v2: bool,
    ) -> Result<SendResult, EngineError> {
        self.enable_account_identity_proof_v3_with_audit_context(group_id, drop_v2, None)
    }

    pub fn enable_account_identity_proof_v3_with_audit_context(
        &mut self,
        group_id: &GroupId,
        drop_v2: bool,
        audit_context: Option<AuditEventContext>,
    ) -> Result<SendResult, EngineError> {
        self.preflight_settled_outbound_for_activation(group_id)?;
        let mls_group = self.load_mls_group(group_id)?;
        let expected_epoch = mls_group.epoch().as_u64();
        let expected_confirmation_tag = mls_group.confirmation_tag().clone();
        if crate::account_identity_proof::protocol_profile_of_group(&mls_group)?
            != ProtocolProfile::Current
        {
            return Err(EngineError::Other(
                "0x8011 activation requires a current-profile group".into(),
            ));
        }
        crate::app_components::require_admin(&mls_group, group_id, self.identity.self_id())?;
        let blockers = crate::app_components::app_component_support_blockers(
            &mls_group,
            cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
        )?;
        if !blockers.is_empty() {
            return Err(EngineError::Other(format!(
                "cannot enable 0x8011 while {} member leaf(s) lack valid LeafNode[0x8011] proofs",
                blockers.len()
            )));
        }
        let mut required = crate::app_components::required_app_components_of_group(&mls_group)?;
        let changed_v3 = required
            .ids
            .insert(cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
        let changed_v2 = drop_v2
            && required
                .ids
                .remove(&cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
        if !changed_v3 && !changed_v2 {
            return Err(EngineError::Other(
                "group already enforces the requested account identity proof requirements".into(),
            ));
        }
        let update = cgka_traits::app_components::AppComponentData {
            component_id: cgka_traits::app_components::APP_COMPONENTS_COMPONENT_ID,
            data: cgka_traits::app_components::encode_components_list(&required.ids),
        };
        drop(mls_group);
        self.accept_send_with_audit_context(
            SendIntent::UpdateAppComponents {
                group_id: group_id.clone(),
                updates: vec![update],
            },
            audit_context,
            SendAcceptance::PrepareWithoutQueueingAtState {
                expected_epoch,
                expected_confirmation_tag,
            },
            cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode::Inline,
        )
    }

    pub(crate) fn is_ciphersuite_supported(&self, ciphersuite: Ciphersuite) -> bool {
        self.supported_ciphersuites.contains(&ciphersuite)
    }

    pub(crate) fn ensure_ciphersuite_supported(
        &self,
        ciphersuite: Ciphersuite,
    ) -> Result<(), EngineError> {
        if self.is_ciphersuite_supported(ciphersuite) {
            Ok(())
        } else {
            Err(EngineError::UnsupportedCiphersuite {
                got: u16::from(ciphersuite),
                required: u16::from(self.ciphersuite),
            })
        }
    }

    pub(crate) fn signer_key_pair_for_ciphersuite(
        &self,
        ciphersuite: Ciphersuite,
    ) -> Result<&openmls_basic_credential::SignatureKeyPair, EngineError> {
        self.ensure_ciphersuite_supported(ciphersuite)?;
        self.identity
            .signer_for_ciphersuite(ciphersuite)
            .ok_or_else(|| {
                EngineError::Other(format!(
                    "missing signer for ciphersuite 0x{:04x}",
                    u16::from(ciphersuite)
                ))
            })
    }

    /// Signer routed through `self.crypto` so non-Ed25519 suites such as
    /// ML-DSA do not depend on `openmls_basic_credential`'s own PQ feature.
    pub(crate) fn signer_for_ciphersuite(
        &self,
        ciphersuite: Ciphersuite,
    ) -> Result<openmls_basic_credential::ProviderSigner<'_, EngineCrypto>, EngineError> {
        Ok(self
            .signer_key_pair_for_ciphersuite(ciphersuite)?
            .signer(&self.crypto))
    }

    pub(crate) fn credential_with_key_for_ciphersuite(
        &self,
        ciphersuite: Ciphersuite,
    ) -> Result<openmls::prelude::CredentialWithKey, EngineError> {
        self.ensure_ciphersuite_supported(ciphersuite)?;
        self.identity
            .credential_with_key_for_ciphersuite(ciphersuite)
            .ok_or_else(|| {
                EngineError::Other(format!(
                    "missing credential for ciphersuite 0x{:04x}",
                    u16::from(ciphersuite)
                ))
            })
    }

    /// Capture the adopted Marmot conformance projection for one live group.
    ///
    /// This synthetic-test interface is deliberately feature-gated. It returns
    /// public protocol state and a domain-separated exporter commitment, never
    /// the raw exporter secret. Production telemetry and app surfaces must not
    /// enable `test-conformance-snapshot`.
    #[cfg(feature = "test-conformance-snapshot")]
    pub fn conformance_group_snapshot(
        &self,
        group_id: &GroupId,
    ) -> Result<crate::conformance_snapshot::ConformanceGroupSnapshot, EngineError> {
        self.ensure_group_live(group_id)?;
        let epoch_state = self
            .epoch_manager
            .state(group_id)
            .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?;
        crate::conformance_snapshot::capture_group_snapshot(self, group_id, epoch_state)
    }

    /// Capture exact canonical state for a live group or an authenticated
    /// terminal disband or `ReInit` tombstone.
    #[cfg(feature = "test-conformance-snapshot")]
    pub fn conformance_canonical_state_snapshot(
        &self,
        group_id: &GroupId,
    ) -> Result<crate::conformance_snapshot::ConformanceCanonicalStateSnapshot, EngineError> {
        self.ensure_group_live(group_id)?;
        if let Some(tombstone) = self.storage.disband_tombstone(group_id)? {
            return Ok(
                crate::conformance_snapshot::ConformanceCanonicalStateSnapshot::Disbanded(
                    crate::conformance_snapshot::capture_disbanded_group_snapshot(
                        group_id, &tombstone,
                    ),
                ),
            );
        }
        if let Some(tombstone) = self.live_group_record(group_id)?.reinitialized {
            return Ok(
                crate::conformance_snapshot::ConformanceCanonicalStateSnapshot::Reinitialized(
                    crate::conformance_snapshot::capture_reinitialized_group_snapshot(
                        group_id, &tombstone,
                    ),
                ),
            );
        }
        self.conformance_group_snapshot(group_id)
            .map(Box::new)
            .map(crate::conformance_snapshot::ConformanceCanonicalStateSnapshot::Live)
    }

    /// Where `group_id`'s committed roster disagrees with its stored
    /// committed membership (mdk#3273 B), or `None` when it agrees: the
    /// differential oracle for every write path that commits membership.
    ///
    /// The membership is read from stored state, not from the record a write
    /// path left: the merged OpenMLS tree, a pending commit's changes
    /// excluded, or for a Disbanded group the members its disband ended, from
    /// its tombstone or, before it settles, its candidate for that epoch.
    /// A group with no record
    /// has no roster. A quarantined group is skipped: the app never trusts
    /// its roster, and its stored state can be a retained anchor's (a failed
    /// rewind restore) or unreadable. Test-only and read-only; the answer
    /// names no ids.
    #[cfg(feature = "test-conformance-snapshot")]
    pub fn committed_roster_divergence(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<String>, EngineError> {
        if self.quarantined_reason(group_id).is_some() {
            return Ok(None);
        }
        let roster = self.storage.committed_roster(group_id)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the oracle reads the stored state it checks"
        )]
        let group_record = match self.storage.get_group(group_id) {
            Ok(group) => group,
            Err(cgka_traits::storage::StorageError::NotFound) => {
                return Ok(roster.map(|_| "a group with no record holds a committed roster".into()));
            }
            Err(error) => return Err(error.into()),
        };
        let expected = if let Some(tombstone) = self.storage.disband_tombstone(group_id)? {
            cgka_traits::storage::CommittedMembers::of_members(&tombstone.former_members)
        } else if let Some(tombstone) = group_record.reinitialized.as_ref() {
            cgka_traits::storage::CommittedMembers::of_members(&tombstone.former_members)
        } else {
            let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
            #[expect(
                clippy::disallowed_methods,
                reason = "the oracle loads the OpenMLS state it checks"
            )]
            let loaded = openmls::group::MlsGroup::load(self.storage.mls_storage(), &mls_gid)
                .map_err(|error| EngineError::Backend(format!("load: {error:?}")))?;
            let Some(mls_group) = loaded else {
                return Ok(Some("group record has no OpenMLS state".into()));
            };
            match crate::group_lifecycle::committed_membership(&mls_group) {
                Some(expected) => expected,
                None => {
                    // Disbanded or Reinitialized, not settled yet: the roster
                    // is the members ended/captured by the terminal candidate
                    // at this epoch.
                    let candidate_epoch = EpochId(mls_group.epoch().as_u64());
                    let mut evidence = crate::disband::unsettled_disband_evidence(
                        self.storage.as_ref(),
                        group_id,
                        candidate_epoch,
                    )?;
                    if let Some(maintenance) = self.storage.maintenance_storage()
                        && let Some(state) = maintenance.group_maintenance(group_id)?
                    {
                        for candidate in state.reinit_candidates {
                            if candidate.source_epoch.0.saturating_add(1) == candidate_epoch.0 {
                                evidence.push(cgka_traits::storage::CommittedMembers::of_members(
                                    &candidate.former_members,
                                ));
                            }
                        }
                    }
                    if evidence.is_empty() {
                        return Ok(Some(
                            "an inactive terminal group holds no disband or reinit evidence".into(),
                        ));
                    }
                    let held = roster.as_ref().map(|roster| &roster.members);
                    let index = evidence
                        .iter()
                        .position(|members| Some(members) == held)
                        .unwrap_or(0);
                    evidence.swap_remove(index)
                }
            }
        };
        Ok(match roster {
            None => Some(format!(
                "no committed roster; committed membership holds {} ids",
                expected.ids().len()
            )),
            Some(roster) if roster.members != expected => Some(format!(
                "committed roster at revision {} holds {} ids; committed membership holds {} ids, {} in common",
                roster.revision.0,
                roster.members.ids().len(),
                expected.ids().len(),
                roster
                    .members
                    .ids()
                    .iter()
                    .filter(|id| expected.ids().contains(id))
                    .count()
            )),
            Some(_) => None,
        })
    }

    /// Capture aggregate outstanding work for the synthetic conformance
    /// simulator. This is an oracle diagnostic only and never affects engine
    /// scheduling or protocol decisions.
    #[cfg(feature = "test-conformance-snapshot")]
    pub fn conformance_pending_work_snapshot(
        &self,
        group_id: &GroupId,
    ) -> Result<crate::conformance_snapshot::ConformancePendingWorkSnapshot, EngineError> {
        crate::conformance_snapshot::capture_pending_work_snapshot(self, group_id)
    }

    /// Capture sanitized structural work and scheduling state for a black-box
    /// conformance runner. This read-only surface cannot influence selection.
    #[cfg(feature = "test-conformance-snapshot")]
    pub fn conformance_structural_progress_snapshot(
        &self,
        group_id: &GroupId,
    ) -> Result<crate::conformance_snapshot::ConformanceStructuralProgressSnapshot, EngineError>
    {
        crate::conformance_snapshot::capture_structural_progress_snapshot(self, group_id)
    }

    /// Read the durable disposition of one stored message, or `None` when no
    /// row exists under that id.
    ///
    /// State-derived repair only. Engine events are in-memory, so a crash or an
    /// error between the convergence apply transaction and the consumer that
    /// acts on a `GroupStateInvalidated` loses the announcement for good — the
    /// withdrawal seam announces once. The apply transaction already made the
    /// answer durable, and this exposes exactly that field so a consumer can
    /// re-derive it. Exposes no payload bytes and never affects processing.
    ///
    /// Ungated by the crate's accessor convention, not by omission: an id-keyed
    /// read of durable metadata takes no group liveness gate, exactly like
    /// [`Self::maintenance_obligation`] and [`Self::list_group_evolutions`].
    /// `ensure_group_live` guards the group-keyed and payload-bearing
    /// surfaces — [`Self::list_group_evolutions_for_group`],
    /// [`Self::group_maintenance`], [`Self::own_leaf_hash`] — because those
    /// answer questions about a group that may be quarantined or disbanded. A
    /// single row's disposition is not such a question, and gating it would
    /// break the repair precisely on the groups that need it.
    pub fn stored_message_state(
        &self,
        id: &MessageId,
    ) -> Result<Option<cgka_traits::MessageState>, EngineError> {
        match self.storage.get_message(id) {
            Ok(record) => Ok(Some(record.state)),
            Err(cgka_traits::storage::StorageError::NotFound) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// What the sender's audit reads of the retained outbound Welcome `id`,
    /// staged or not, in any state: an audit row of a retry after delivery
    /// still names its group. `None` for a missing row or any other payload.
    /// Ungated, as [`Self::stored_message_state`] is: one row's facts are not
    /// a question about its group.
    pub fn outbound_welcome_audit_facts(
        &self,
        id: &MessageId,
    ) -> Result<Option<OutboundWelcomeAuditFacts>, EngineError> {
        self.read_welcome_audit_facts(id, None)
    }

    /// Audit a sealed Welcome before its first fanout binds the transport id.
    /// The retained local row supplies the origin and KeyPackage provenance.
    pub fn prepared_welcome_audit_facts(
        &self,
        seal: &SealedWelcome,
    ) -> Result<Option<OutboundWelcomeAuditFacts>, EngineError> {
        self.read_welcome_audit_facts(&seal.local_id, Some(&seal.message))
    }

    fn read_welcome_audit_facts(
        &self,
        id: &MessageId,
        sealed: Option<&TransportMessage>,
    ) -> Result<Option<OutboundWelcomeAuditFacts>, EngineError> {
        let record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let payload = StoredMessagePayload::decode(&record.payload)
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        let (message, origin_commit_id) = match (&payload, sealed) {
            (
                StoredMessagePayload::OutboundWelcome {
                    message,
                    origin_commit_id,
                    ..
                },
                None,
            ) => (message, origin_commit_id.clone()),
            (
                StoredMessagePayload::StagedInviteWelcome {
                    message,
                    origin_commit_id,
                    ..
                },
                None,
            ) => (message, Some(origin_commit_id.clone())),
            (
                StoredMessagePayload::UnsealedWelcome {
                    welcome,
                    origin:
                        UnsealedWelcomeOrigin::StagedCommit(commit)
                        | UnsealedWelcomeOrigin::ConfirmedCommit(commit),
                    ..
                },
                Some(message),
            ) if matches!(&message.envelope,
                TransportEnvelope::Welcome { recipient } if *recipient == welcome.recipient
            ) =>
            {
                (message, Some(commit.clone()))
            }
            _ => return Ok(None),
        };
        let TransportEnvelope::Welcome { recipient } = &message.envelope else {
            return Ok(None);
        };
        Ok(Some(OutboundWelcomeAuditFacts {
            group_id: record.group_id,
            id: message.id.clone(),
            source: message.source.clone(),
            recipient: recipient.clone(),
            origin_commit_id,
            key_package_event_id: payload.welcome_key_package_event_id().cloned(),
            state: record.state,
        }))
    }

    /// Read the durable state of one synthetic scenario input under either its
    /// transport or content-derived id.
    ///
    /// The simulator supplies both aliases because outbound and inbound copies
    /// of the same MLS bytes can use different storage keys. This observation is
    /// feature-gated, exposes no payload bytes, and never affects processing.
    #[cfg(feature = "test-conformance-snapshot")]
    pub fn conformance_message_state(
        &self,
        aliases: &[MessageId],
    ) -> Result<Option<cgka_traits::MessageState>, EngineError> {
        for alias in aliases {
            match self.storage.get_message(alias) {
                Ok(record) => return Ok(Some(record.state)),
                Err(cgka_traits::storage::StorageError::NotFound) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(None)
    }

    /// Cumulative candidate replay probes since this engine process opened.
    #[cfg(feature = "test-conformance-snapshot")]
    pub fn conformance_replay_probe_count(&self) -> u64 {
        self.conformance_replay_probe_count
    }

    /// Return the transport and content-derived ids for a durable synthetic
    /// scenario input without exposing its wire bytes.
    ///
    /// Locally produced OpenMLS messages are retained under the exact
    /// transport id and a content marker. The simulator needs both aliases to
    /// correlate a re-wrapped inbound copy and later invalidation events, but
    /// must not re-peel a commit after the sender has already advanced state.
    #[cfg(feature = "test-conformance-snapshot")]
    pub fn conformance_message_aliases(
        &self,
        transport_id: &MessageId,
    ) -> Result<Vec<MessageId>, EngineError> {
        let record = self.storage.get_message(transport_id)?;
        let mut aliases = vec![transport_id.clone()];
        if let Ok(payload) = StoredMessagePayload::decode(&record.payload)
            && let Some(openmls_message) = payload.as_openmls_wire()
        {
            let content_id =
                MessageId::new(Sha256::digest(openmls_message.payload.as_slice()).to_vec());
            if content_id != *transport_id {
                aliases.push(content_id);
            }
        }
        Ok(aliases)
    }

    /// Persist a frozen transport fanout before or after one lifecycle edge.
    pub fn put_outbound_fanout(&self, fanout: &OutboundFanout) -> Result<(), EngineError> {
        if let Some(group_id) = fanout.group_id() {
            self.ensure_group_live(group_id)?;
        }
        self.storage.put_outbound_fanout(fanout)?;
        Ok(())
    }

    /// Replace each unsealed Welcome row with the sealed shape its origin names,
    /// keyed by the sealed transport id, and write `fanout` in the same
    /// transaction. Binding a pending commit's Welcomes together with its first
    /// fanout write means a restart sees either unsealed rows and no fanout, or
    /// both.
    pub fn bind_sealed_welcomes(
        &mut self,
        sealed: &[SealedWelcome],
        fanout: Option<&OutboundFanout>,
    ) -> Result<(), EngineError> {
        self.bind_sealed_ratchet_tree_welcomes(sealed, &[], fanout)
    }

    /// Read persisted opaque PoW re-wrap material for a retained outbound
    /// Welcome `id`, if stored.
    pub fn outbound_welcome_rewrap_material(
        &self,
        id: &MessageId,
    ) -> Result<Option<Vec<u8>>, EngineError> {
        let record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(None),
            Err(error) => return Err(EngineError::Storage(error)),
        };
        let payload = StoredMessagePayload::decode(&record.payload)
            .map_err(|e| EngineError::Backend(format!("stored payload decode: {e}")))?;
        Ok(payload.welcome_rewrap_material().map(<[u8]>::to_vec))
    }

    /// Replace unsealed Welcome rows with their sealed messages, writing
    /// `fanout` and transitioning any external ratchet-tree custody records to
    /// `Released` / `Active` (`available_until` set at release time, `R8`) in
    /// the same transaction so the final deadline-bearing wrapper and custody
    /// deadline are durable before the first Welcome publish attempt.
    pub fn bind_sealed_ratchet_tree_welcomes(
        &mut self,
        sealed: &[SealedWelcome],
        releases: &[([u8; 32], u64, u64)],
        fanout: Option<&OutboundFanout>,
    ) -> Result<(), EngineError> {
        let mut transport_ids = HashSet::with_capacity(sealed.len());
        if !sealed
            .iter()
            .all(|entry| transport_ids.insert(&entry.message.id))
        {
            return Err(EngineError::Backend(
                "sealed Welcomes share a transport id".into(),
            ));
        }
        if let Some(group_id) = fanout.and_then(OutboundFanout::group_id) {
            self.ensure_group_live(group_id)?;
        }
        let bound = self.storage.with_transaction(|storage| {
            let mut bound = Vec::with_capacity(sealed.len());
            for entry in sealed {
                let record = storage.get_message(&entry.local_id)?;
                self.ensure_group_live(&record.group_id)?;
                let payload = StoredMessagePayload::decode(&record.payload)
                    .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
                let StoredMessagePayload::UnsealedWelcome {
                    welcome,
                    origin,
                    key_package_ref,
                    deliver_until,
                    key_package_event_id,
                    ratchet_tree_pending,
                    ..
                } = payload
                else {
                    return Err(EngineError::InvalidWelcome);
                };
                if matches!(
                    origin,
                    UnsealedWelcomeOrigin::Founding | UnsealedWelcomeOrigin::ConfirmedCommit(_)
                ) && record.state != MessageState::Sent
                {
                    return Err(EngineError::InvalidWelcome);
                }
                if !matches!(
                    &entry.message.envelope,
                    TransportEnvelope::Welcome { recipient } if *recipient == welcome.recipient
                ) {
                    return Err(EngineError::Backend(
                        "sealed Welcome does not match its recipient".into(),
                    ));
                }
                let ratchet_tree_blob_sha256 = ratchet_tree_pending
                    .as_ref()
                    .map(|pending| pending.blob_sha256);
                if let Some(blob_sha256) = ratchet_tree_blob_sha256
                    && !releases.iter().any(|(sha, _, _)| *sha == blob_sha256)
                {
                    return Err(EngineError::Backend(
                        "external ratchet_tree Welcome cannot bind without its blob release".into(),
                    ));
                }
                let message = entry.message.clone();
                let sealed_payload = match &origin {
                    UnsealedWelcomeOrigin::StagedCommit(commit_id) => {
                        StoredMessagePayload::staged_invite_welcome(
                            message,
                            commit_id.clone(),
                            key_package_ref,
                            deliver_until,
                        )
                        .with_key_package_event_id(key_package_event_id)
                        .with_ratchet_tree_blob_sha256(ratchet_tree_blob_sha256)
                        .with_rewrap_material(entry.rewrap_material.clone())
                    }
                    UnsealedWelcomeOrigin::ConfirmedCommit(commit_id) => {
                        StoredMessagePayload::outbound_welcome(
                            message,
                            Some(commit_id.clone()),
                            key_package_ref,
                            deliver_until,
                        )
                        .with_key_package_event_id(key_package_event_id)
                        .with_ratchet_tree_blob_sha256(ratchet_tree_blob_sha256)
                        .with_rewrap_material(entry.rewrap_material.clone())
                    }
                    UnsealedWelcomeOrigin::Founding => StoredMessagePayload::outbound_welcome(
                        message,
                        None,
                        key_package_ref,
                        deliver_until,
                    )
                    .with_key_package_event_id(key_package_event_id)
                    .with_ratchet_tree_blob_sha256(ratchet_tree_blob_sha256)
                    .with_rewrap_material(entry.rewrap_material.clone()),
                    UnsealedWelcomeOrigin::LegacyCreate => {
                        StoredMessagePayload::raw_transport(message)
                    }
                };
                storage.put_message(&MessageRecord {
                    id: entry.message.id.clone(),
                    group_id: record.group_id.clone(),
                    epoch: record.epoch,
                    state: record.state,
                    payload: sealed_payload
                        .encode()
                        .map_err(|error| EngineError::Serialize(format!("{error:?}")))?,
                    deferred_peel: None,
                })?;
                storage.delete_message(&entry.local_id)?;
                bound.push((record, origin));
            }
            for &(ref blob_sha256, released_at, available_until) in releases {
                storage.release_ratchet_tree_blob(blob_sha256, released_at, available_until)?;
            }
            if let Some(fanout) = fanout {
                storage.put_outbound_fanout(fanout)?;
            }
            Ok::<_, EngineError>(bound)
        })?;
        // The sealed id is the transport id the audit trail and dedup know
        // this Welcome by from here on.
        for (entry, (record, origin)) in sealed.iter().zip(bound) {
            self.sent_message_ids.insert(entry.message.id.clone());
            let reason = match origin {
                UnsealedWelcomeOrigin::Founding => "founding_welcome_persisted",
                UnsealedWelcomeOrigin::ConfirmedCommit(_)
                | UnsealedWelcomeOrigin::StagedCommit(_)
                | UnsealedWelcomeOrigin::LegacyCreate => "persist",
            };
            self.audit_group(
                &record.group_id,
                crate::audit_helpers::message_state_transition_event(
                    hex::encode(entry.message.id.as_slice()),
                    None,
                    record.state,
                    Some(record.epoch),
                    reason,
                ),
            );
        }
        Ok(())
    }

    /// Read all frozen fanouts in original staging order.
    pub fn outbound_fanouts(&self) -> Result<Vec<OutboundFanout>, EngineError> {
        Ok(self
            .storage
            .list_outbound_fanouts()?
            .into_iter()
            .filter(|fanout| {
                fanout.group_id().is_none_or(|group_id| {
                    // Unhydrated groups' fanouts stay frozen until full
                    // hydration restores their pending lifecycle (mdk#1161);
                    // quarantined groups' fanouts are hidden as before.
                    self.quarantined_reason(group_id).is_none()
                        && !self.unhydrated_groups.contains(group_id)
                })
            })
            .collect())
    }

    /// Groups that hold a stored frozen fanout, hydrated or not, once each in
    /// staging order. Quarantined groups are left out. [`Self::outbound_fanouts`]
    /// hides unhydrated groups, so a host wake reads this first and hydrates
    /// just these groups before it wakes their fanouts (mdk#2762).
    pub fn outbound_fanout_group_ids(&self) -> Result<Vec<GroupId>, EngineError> {
        let mut group_ids: Vec<GroupId> = Vec::new();
        for fanout in self.storage.list_outbound_fanouts()? {
            if let Some(group_id) = fanout.group_id()
                && self.quarantined_reason(group_id).is_none()
                && !group_ids.contains(group_id)
            {
                group_ids.push(group_id.clone());
            }
        }
        Ok(group_ids)
    }

    /// Read one live group's frozen fanouts in original staging order without
    /// scanning every other group's durable outbox.
    pub fn outbound_fanouts_for_group(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<OutboundFanout>, EngineError> {
        if self.ensure_group_live(group_id).is_err() {
            return Ok(Vec::new());
        }
        Ok(self.storage.list_outbound_fanouts_for_group(group_id)?)
    }

    /// A seeded-but-unhydrated group's frozen fanouts as stored, read without
    /// hydrating it (mdk#1161 keeps them frozen until full hydration restores
    /// their pending lifecycle). Empty for a live, quarantined or unknown
    /// group. They tell a caller whether a delivery is worth hydrating the
    /// group for; nothing may drive or change them before it is hydrated.
    pub fn seeded_group_outbound_fanouts(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<OutboundFanout>, EngineError> {
        if !self.unhydrated_groups.contains(group_id) || self.quarantined_reason(group_id).is_some()
        {
            return Ok(Vec::new());
        }
        Ok(self.storage.list_outbound_fanouts_for_group(group_id)?)
    }

    /// Delete a terminal fanout after its outcome has been returned.
    pub fn delete_outbound_fanout(&self, message_id: &MessageId) -> Result<(), EngineError> {
        if let Some(group_id) = self
            .storage
            .outbound_fanout(message_id)?
            .as_ref()
            .and_then(OutboundFanout::group_id)
        {
            self.ensure_group_live(group_id)?;
        }
        self.storage.delete_outbound_fanout(message_id)?;
        Ok(())
    }

    /// Resolve the group owning a live pending reference without exposing
    /// epoch-manager internals across the session/runtime boundary.
    pub fn pending_group_id(&self, pending: PendingStateRef) -> Result<GroupId, EngineError> {
        let group_id = self
            .epoch_manager
            .group_for_pending(pending)
            .ok_or(EngineError::UnknownPending)?;
        self.ensure_group_live(&group_id)?;
        Ok(group_id)
    }

    /// Originating stored commit for a live pending publication.
    pub fn pending_origin_message_id(
        &self,
        pending: PendingStateRef,
    ) -> Result<MessageId, EngineError> {
        self.pending_group_id(pending)?;
        self.peek_pending_origin_commit(pending)
            .ok_or(EngineError::UnknownPending)
    }

    /// Durable fanout discriminator for a live pending publication.
    pub fn pending_fanout_kind(
        &self,
        pending: PendingStateRef,
    ) -> Result<cgka_traits::FanoutPendingKind, EngineError> {
        self.pending_group_id(pending)?;
        match self.epoch_manager.kind_for_pending(pending) {
            Some(crate::epoch_manager::PendingKind::CreateGroup) => {
                Ok(cgka_traits::FanoutPendingKind::CreateGroup)
            }
            Some(crate::epoch_manager::PendingKind::GroupEvolution) => {
                Ok(cgka_traits::FanoutPendingKind::GroupEvolution)
            }
            Some(crate::epoch_manager::PendingKind::Disband) => {
                Ok(cgka_traits::FanoutPendingKind::Disband)
            }
            Some(crate::epoch_manager::PendingKind::ReInit) => {
                Ok(cgka_traits::FanoutPendingKind::ReInit)
            }
            None => Err(EngineError::UnknownPending),
        }
    }

    /// Confirm MLS and persist the matching fanout's terminal MLS edge in the
    /// same backend transaction.
    pub fn confirm_published_fanout(
        &mut self,
        pending: PendingStateRef,
        fanout: &mut OutboundFanout,
    ) -> Result<GroupEvent, EngineError> {
        if let Some(group_id) = fanout.group_id() {
            self.ensure_group_live(group_id)?;
        }
        self.pending_group_id(pending)?;
        self.do_confirm_published_with_fanout(pending, Some(fanout), false)
    }

    /// Confirm MLS and delete an already-settled matching fanout in the same
    /// backend transaction, avoiding a second commit to retire the row.
    pub fn confirm_published_fanout_and_retire(
        &mut self,
        pending: PendingStateRef,
        fanout: &mut OutboundFanout,
    ) -> Result<GroupEvent, EngineError> {
        if let Some(group_id) = fanout.group_id() {
            self.ensure_group_live(group_id)?;
        }
        self.pending_group_id(pending)?;
        self.do_confirm_published_with_fanout(pending, Some(fanout), true)
    }

    /// Roll back MLS and persist the matching all-failed fanout edge in the
    /// same backend transaction. On a [`RollbackPass::Later`] pass, a host's
    /// change the fanout names is recorded as not delivered, `refused`
    /// (mdk#2332).
    ///
    /// [`RollbackPass::Later`]: crate::publish::RollbackPass::Later
    pub fn publish_failed_fanout(
        &mut self,
        pending: PendingStateRef,
        fanout: &mut OutboundFanout,
        pass: crate::publish::RollbackPass,
    ) -> Result<(), EngineError> {
        if let Some(group_id) = fanout.group_id() {
            self.ensure_group_live(group_id)?;
        }
        self.pending_group_id(pending)?;
        self.do_publish_failed_with_fanout(
            pending,
            Some(fanout),
            None,
            Some(crate::publish::DirectChangeRollback {
                pass,
                reason: "refused",
            }),
        )
    }

    /// Whether `pending` is the commit of a queued invite that the drain
    /// prepared. Its Welcomes are checked before the commit is published, as
    /// a direct invite's are (mdk#2334).
    pub fn pending_is_queued_invite(&self, pending: PendingStateRef) -> Result<bool, EngineError> {
        Ok(self
            .queued_intent_for_pending(pending)?
            .is_some_and(|record| matches!(record.intent, SendIntent::Invite { .. })))
    }

    /// The id of the queued intent the drain prepared `pending` from
    /// (mdk#2332). The session stores it on the commit's frozen fanout, and
    /// hydration restores it from there, so the intent is retired with the
    /// commit's resolution after a restart too.
    pub fn drained_queued_intent_id(&self, pending: PendingStateRef) -> Option<MessageId> {
        self.queued_intent_by_pending
            .get(&pending)
            .map(|(_, intent_id)| intent_id.clone())
    }

    /// The queued intent the drain prepared `pending` from, while it is
    /// still queued.
    fn queued_intent_for_pending(
        &self,
        pending: PendingStateRef,
    ) -> Result<Option<cgka_traits::storage::QueuedOutboundIntent>, EngineError> {
        let Some((group_id, intent_id)) = self.queued_intent_by_pending.get(&pending) else {
            return Ok(None);
        };
        Ok(self
            .storage
            .list_queued_outbound_intents(group_id)?
            .into_iter()
            .find(|record| record.id == *intent_id))
    }

    /// Roll back a commit that none of its relays will take, and retire the
    /// queued intent it was drained from (mdk#2334). Publishing the same
    /// event again cannot succeed, so where [`Self::publish_failed_fanout`]
    /// keeps a queued intent for the next drain, this deletes the record in
    /// the rollback's transaction and then announces
    /// [`GroupEvent::QueuedIntentRefused`] naming the event. A commit not
    /// drained from the queue rolls back as `publish_failed` does, and its
    /// caller reports the refusal. With `fanout`, its all-failed edge is
    /// written in the same transaction. A retired intent, and on a
    /// [`RollbackPass::Later`] pass a host's change the fanout names, are
    /// recorded as not delivered (mdk#2332).
    ///
    /// [`RollbackPass::Later`]: crate::publish::RollbackPass::Later
    pub fn publish_refused_as_too_large(
        &mut self,
        pending: PendingStateRef,
        fanout: Option<&mut OutboundFanout>,
        artifact: cgka_traits::OversizedArtifact,
        size_class: cgka_traits::EventSizeClass,
        pass: crate::publish::RollbackPass,
    ) -> Result<(), EngineError> {
        if let Some(group_id) = fanout.as_ref().and_then(|fanout| fanout.group_id()) {
            self.ensure_group_live(group_id)?;
        }
        self.pending_group_id(pending)?;
        // Read before the rollback's transaction, so a failed read writes
        // nothing.
        let retired = self.queued_intent_for_pending(pending)?;
        let refusal = EngineError::EventTooLarge {
            artifact,
            size_class,
        };
        self.do_publish_failed_with_fanout(
            pending,
            fanout,
            retired
                .as_ref()
                .map(|record| (record, QueuedIntentRetirement::Refused(&refusal))),
            Some(crate::publish::DirectChangeRollback {
                pass,
                reason: refusal.privacy_safe_kind(),
            }),
        )
    }

    /// Roll back a pending commit that never reached a relay and was given up
    /// (mdk#2332): `fanout` ends each target nothing was sent to `Abandoned`
    /// ([`OutboundFanout::abandon_unsent_targets`]), and storage admits that
    /// edge only with this rollback, from the row it was computed on. The
    /// queued intent it was drained from is retired with the reason
    /// `not_delivered`, in the rollback's transaction: preparing it again
    /// would send to the same relays. A commit not drained from the queue
    /// rolls back as [`Self::publish_failed_fanout`] does. A retired intent,
    /// and on a [`RollbackPass::Later`] pass a host's change the fanout
    /// names, are recorded as not delivered (mdk#2332).
    ///
    /// [`RollbackPass::Later`]: crate::publish::RollbackPass::Later
    pub fn publish_not_delivered(
        &mut self,
        pending: PendingStateRef,
        fanout: &mut OutboundFanout,
        pass: crate::publish::RollbackPass,
    ) -> Result<(), EngineError> {
        if let Some(group_id) = fanout.group_id() {
            self.ensure_group_live(group_id)?;
        }
        self.pending_group_id(pending)?;
        // Read before the rollback's transaction, so a failed read writes
        // nothing.
        let retired = self.queued_intent_for_pending(pending)?;
        self.do_publish_failed_with_fanout(
            pending,
            Some(fanout),
            retired
                .as_ref()
                .map(|record| (record, QueuedIntentRetirement::NotDelivered)),
            Some(crate::publish::DirectChangeRollback {
                pass,
                reason: "not_delivered",
            }),
        )
    }

    pub fn drain_valid_proposal_groups(&mut self) -> Vec<GroupId> {
        self.valid_proposal_groups.drain().collect()
    }

    /// Whether the last completed [`CgkaEngine::ingest`] left its transport
    /// object unpersisted, so relay redelivery is the only path back to it.
    ///
    /// This is the same fact that suppresses the engine's own seen-cache
    /// insertion (`retryable_unpersisted_ingest_id`), reported instead of left
    /// implicit. Callers that maintain their own dedup index must skip it for
    /// exactly these objects: an index entry with no durable object behind it
    /// makes the object permanently unfetchable, which is the opposite of the
    /// retry the engine deliberately left available.
    ///
    /// It is not recoverable from [`IngestOutcome`]. `ResourceRefused` is
    /// always unpersisted, but `Ignored { UnknownGroup }` is returned both for
    /// input the engine dropped without a trace (no group row: #740 forbids
    /// retaining unknown-route floods) and for input it durably dedup-marked
    /// (the disband-tombstone path). The two are indistinguishable in the
    /// outcome and must be treated differently, so the engine reports the
    /// disposition rather than making every caller re-derive a rule only it can
    /// know.
    pub fn last_ingest_left_object_unpersisted(&self) -> bool {
        self.last_ingest_left_object_unpersisted
    }

    /// Ingest a borrowed transport message with its audit provenance.
    /// [`IngestOutcome::InboxSealed`] records no ingest rows here. Use
    /// [`Self::begin_ingest_with_audit_context`] to keep the provenance of an
    /// inbox delivery through unsealing.
    pub fn ingest_with_audit_context(
        &mut self,
        msg: &TransportMessage,
        transport_context: Option<marmot_forensics::AuditTransportContext>,
    ) -> Result<IngestOutcome, EngineError> {
        let context = self.ingest_audit_context(transport_context);
        self.audited_ingest(msg, context, IngestEntry::Unrecorded, None, None)
            .map(AuditedIngest::into_outcome)
    }

    /// Ingest a borrowed delivery or return its continuation if it needs
    /// unsealing. The caller retains the original message and can start other
    /// deliveries before finishing this one.
    pub fn begin_ingest_with_audit_context<'msg>(
        &mut self,
        msg: &'msg TransportMessage,
        transport_context: Option<marmot_forensics::AuditTransportContext>,
    ) -> Result<AuditedIngest<'msg>, EngineError> {
        let context = self.ingest_audit_context(transport_context);
        let result = self.audited_ingest(msg, context, IngestEntry::Unrecorded, None, None)?;
        if let AuditedIngest::InboxSealed(pending) = &result {
            self.record_ingest_entry(pending.msg, &pending.context);
        }
        Ok(result)
    }

    /// Finish an audited inbox delivery on the engine that started it, with
    /// the caller's unseal result. This consumes the continuation and records
    /// the outcome under the delivery's original audit context.
    pub fn ingest_unsealed_with_audit_context(
        &mut self,
        pending: PendingInboxIngest<'_>,
        unsealed: Result<cgka_traits::ingest::PeeledMessage, cgka_traits::error::PeelerError>,
    ) -> Result<IngestOutcome, EngineError> {
        self.ingest_unsealed_with_ratchet_tree_and_audit_context(pending, unsealed, None)
    }

    /// Finish an audited inbox delivery with an optional caller-supplied TLS
    /// ratchet tree for tree-less Welcomes (marmot-protocol/mdk#3516).
    pub fn ingest_unsealed_with_ratchet_tree_and_audit_context(
        &mut self,
        pending: PendingInboxIngest<'_>,
        unsealed: Result<cgka_traits::ingest::PeeledMessage, cgka_traits::error::PeelerError>,
        ratchet_tree: Option<&[u8]>,
    ) -> Result<IngestOutcome, EngineError> {
        // Each engine owns its recorder Arc, even when the recorders share a sink.
        if !std::ptr::addr_eq(pending.recorder.as_ptr(), Arc::as_ptr(&self.recorder)) {
            return Err(EngineError::Backend(
                "pending inbox delivery belongs to another engine".into(),
            ));
        }
        self.audited_ingest(
            pending.msg,
            pending.context,
            IngestEntry::Recorded,
            Some(unsealed),
            ratchet_tree,
        )
        .map(AuditedIngest::into_outcome)
    }

    /// Finish ingesting an unsealed inbox delivery with an optional
    /// caller-supplied TLS ratchet tree (marmot-protocol/mdk#3516).
    pub fn ingest_unsealed_with_ratchet_tree(
        &mut self,
        msg: TransportMessage,
        unsealed: Result<cgka_traits::ingest::PeeledMessage, cgka_traits::error::PeelerError>,
        ratchet_tree: Option<&[u8]>,
    ) -> Result<IngestOutcome, EngineError> {
        let context = self.ingest_audit_context(None);
        self.audited_ingest(
            &msg,
            context,
            IngestEntry::Unrecorded,
            Some(unsealed),
            ratchet_tree,
        )
        .map(AuditedIngest::into_outcome)
    }

    /// Build + persist a fresh last-resort KeyPackage for `ciphersuite`.
    pub fn fresh_key_package_for_ciphersuite(
        &mut self,
        ciphersuite: Ciphersuite,
    ) -> Result<KeyPackage, EngineError> {
        self.do_fresh_key_package_for_ciphersuite(ciphersuite)
    }

    /// Accept a Welcome addressed to the local identity with an optional
    /// caller-supplied TLS ratchet tree (marmot-protocol/mdk#3516).
    pub fn join_welcome_with_ratchet_tree(
        &mut self,
        welcome_msg: TransportMessage,
        unsealed: cgka_traits::ingest::PeeledMessage,
        ratchet_tree: Option<&[u8]>,
    ) -> Result<GroupId, EngineError> {
        let content_id = crate::welcome_content::WelcomeContentId::of(&unsealed)?;
        self.do_join_welcome(
            welcome_msg,
            (&unsealed, content_id),
            crate::group_lifecycle::WelcomeRoute::Delivery,
            ratchet_tree,
        )
    }

    /// Settle a deferred external-tree Welcome delivery whose reference or tree
    /// failed verification (Rule R4). Records ingest audit rows and writes ONLY
    /// the wrapper ingress dedup marker, leaving Welcome content and KeyPackages
    /// untouched.
    pub fn settle_rejected_welcome_delivery(
        &mut self,
        msg: &TransportMessage,
        peeled: Option<&cgka_traits::ingest::PeeledMessage>,
        error: EngineError,
    ) -> Result<IngestOutcome, EngineError> {
        self.last_ingest_left_object_unpersisted = false;
        let mut context = self.ingest_audit_context(None);
        if let Ok(Some(crate::message_processor::RecordedIngest::Outcome(recorded))) =
            self.recorded_ingest(msg)
            && crate::message_processor::is_ignored_replay(&recorded)
        {
            let outcome_event = crate::audit_helpers::ingest_outcome_event(
                hex::encode(msg.id.as_slice()),
                &recorded,
            );
            let group_ref = crate::audit_helpers::ingest_outcome_group_ref(&recorded);
            self.recorder.record(AuditRecord {
                group_ref,
                context: Some(context),
                kind: outcome_event,
            });
            return Ok(recorded);
        }
        self.record_ingest_entry(msg, &context);
        let content_id = peeled.and_then(|p| crate::welcome_content::WelcomeContentId::of(p).ok());
        let result = self.welcome_join_outcome(msg, content_id, peeled, Err(error));
        let msg_id_hex = hex::encode(msg.id.as_slice());
        match &result {
            Ok(outcome) => {
                let group_ref = crate::audit_helpers::ingest_outcome_group_ref(outcome);
                self.recorder.record(AuditRecord {
                    group_ref,
                    context: Some(context),
                    kind: crate::audit_helpers::ingest_outcome_event(msg_id_hex, outcome),
                });
            }
            Err(err) => {
                context.engine = Some(self.audit_engine_context_snapshot());
                self.audit_with_context(
                    None,
                    Some(context),
                    AuditEventKind::IngestError {
                        msg_id: msg_id_hex,
                        error_kind: crate::audit_helpers::engine_error_kind(err).to_string(),
                        detail: crate::audit_helpers::engine_error_detail(err),
                    },
                );
            }
        }
        result
    }

    /// Settle a rejected `SiblingWelcomeV4` delivery, marking only its wrapper
    /// delivery id so another honest carrier can still join (Rule R4).
    pub fn settle_rejected_sibling_welcome(
        &mut self,
        message_id: &MessageId,
        error: EngineError,
    ) -> Result<cgka_traits::welcome::SiblingWelcomeJoin, EngineError> {
        let msg = TransportMessage {
            id: crate::private_key_packages::sibling_welcome_id(message_id),
            payload: Vec::new(),
            timestamp: Default::default(),
            causal_deps: Vec::new(),
            source: cgka_traits::transport::TransportSource("device-group".into()),
            envelope: TransportEnvelope::Welcome {
                recipient: self.identity.self_id().clone(),
            },
        };
        self.welcome_join_outcome(&msg, None, None, Err(error))
            .map(cgka_traits::welcome::SiblingWelcomeJoin::Settled)
    }

    fn ingest_audit_context(
        &mut self,
        transport_context: Option<marmot_forensics::AuditTransportContext>,
    ) -> AuditEventContext {
        let operation_id = self.next_audit_operation_id();
        AuditEventContext {
            operation_id: Some(operation_id),
            human_action: None,
            transport: transport_context,
            engine: None,
            group: None,
            convergence: None,
            source: None,
        }
    }

    /// Record the entry and outcome unless the engine needs the caller to
    /// unseal the delivery first. In that case the audited split API writes
    /// the entry when it returns the continuation.
    fn audited_ingest<'msg>(
        &mut self,
        msg: &'msg TransportMessage,
        mut context: AuditEventContext,
        entry: IngestEntry,
        unsealed: Option<
            Result<cgka_traits::ingest::PeeledMessage, cgka_traits::error::PeelerError>,
        >,
        ratchet_tree: Option<&[u8]>,
    ) -> Result<AuditedIngest<'msg>, EngineError> {
        // A relay replay of a message this engine already holds or sent ends
        // `Ignored { Duplicate | OwnEcho }` before any work, and replay storms
        // repeat that per message. Learn it from the same reads ingest starts
        // with, so such a message records only its outcome row (mdk#3300).
        let recorded = self.recorded_ingest(msg);
        let replay = matches!(&recorded, Ok(Some(recorded)) if recorded.is_ignored_replay());
        let record_entry = entry == IngestEntry::Unrecorded;
        // Routing a sealed inbox delivery emits no internal audit rows. Wait
        // for routing so the plain split API can leave the entry and outcome
        // to the call that has the unseal result.
        let inbox_preflight = matches!(&recorded, Ok(None))
            && unsealed.is_none()
            && matches!(&msg.envelope, TransportEnvelope::Welcome { .. });
        if record_entry && !replay && !inbox_preflight {
            self.record_ingest_entry(msg, &context);
        }
        let result = self.do_ingest(msg, recorded, unsealed, ratchet_tree);
        if matches!(&result, Ok(IngestOutcome::InboxSealed)) {
            return Ok(AuditedIngest::InboxSealed(PendingInboxIngest {
                msg,
                context,
                recorder: Arc::downgrade(&self.recorder),
            }));
        }
        // Only a failed echo write can turn a replay into something else.
        // Everything else keeps its full evidence, entry first.
        if record_entry
            && (inbox_preflight
                || (replay
                    && !result
                        .as_ref()
                        .is_ok_and(crate::message_processor::is_ignored_replay)))
        {
            self.record_ingest_entry(msg, &context);
        }
        let msg_id_hex = hex::encode(msg.id.as_slice());
        match &result {
            Ok(outcome) => {
                let group_ref = crate::audit_helpers::ingest_outcome_group_ref(outcome);
                self.recorder.record(AuditRecord {
                    group_ref,
                    context: Some(context),
                    kind: crate::audit_helpers::ingest_outcome_event(msg_id_hex, outcome),
                });
            }
            Err(err) => {
                context.engine = Some(self.audit_engine_context_snapshot());
                self.audit_with_context(
                    None,
                    Some(context),
                    AuditEventKind::IngestError {
                        msg_id: msg_id_hex,
                        error_kind: crate::audit_helpers::engine_error_kind(err).to_string(),
                        detail: crate::audit_helpers::engine_error_detail(err),
                    },
                );
            }
        }
        result.map(AuditedIngest::Complete)
    }

    /// The rows that open an inbound message's evidence. The transport wire
    /// row, when the transport layer supplied it, comes first, so an analyzer
    /// sees what arrived on the wire ahead of the engine's ingest_entry and
    /// outcome for the same message.
    fn record_ingest_entry(&self, msg: &TransportMessage, context: &AuditEventContext) {
        if let Some(wire) = context
            .transport
            .as_ref()
            .and_then(|transport| transport.wire.clone())
        {
            self.audit_with_context(
                None,
                Some(context.clone()),
                crate::audit_helpers::transport_received_event(msg, wire),
            );
        }
        self.audit_with_context(
            None,
            Some(context.clone()),
            crate::audit_helpers::ingest_entry_event(msg),
        );
    }

    pub fn send_with_audit_context(
        &mut self,
        intent: SendIntent,
        context: Option<AuditEventContext>,
    ) -> Result<SendResult, EngineError> {
        self.accept_send_with_audit_context(
            intent,
            context,
            SendAcceptance::Prepare,
            cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode::Inline,
        )
    }

    /// Send a group change the host asked for (mdk#2332). It is sent as
    /// [`Self::send_with_audit_context`] sends it; a commit staged at once is
    /// also noted as the host's, by the intent's stable kind, until it
    /// resolves ([`Self::host_change_kind`]). A queued change is named by its
    /// queued intent instead.
    pub fn send_host_change_with_audit_context(
        &mut self,
        intent: SendIntent,
        context: Option<AuditEventContext>,
    ) -> Result<SendResult, EngineError> {
        self.send_host_change_with_ratchet_tree_mode_and_audit_context(
            intent,
            cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode::Inline,
            context,
        )
    }

    /// Variant of [`Self::send_host_change_with_audit_context`] choosing
    /// inline vs external Blossom ratchet-tree delivery (`R5`/`R7`).
    pub fn send_host_change_with_ratchet_tree_mode_and_audit_context(
        &mut self,
        intent: SendIntent,
        ratchet_tree_mode: cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode,
        context: Option<AuditEventContext>,
    ) -> Result<SendResult, EngineError> {
        let intent_kind = crate::audit_helpers::send_intent_kind_str(&intent);
        let result = self.accept_send_with_audit_context(
            intent,
            context,
            SendAcceptance::Prepare,
            ratchet_tree_mode,
        )?;
        if let SendResult::GroupEvolution { pending, .. } = &result
            && let Some(group_id) = self.epoch_manager.group_for_pending(*pending)
        {
            self.host_change_by_pending
                .insert(*pending, (group_id, intent_kind));
        }
        Ok(result)
    }

    /// The stable kind of the host's change `pending` carries, when the host
    /// asked for it directly (mdk#2332). The session stores it on the
    /// commit's frozen fanout as it stages it.
    pub fn host_change_kind(&self, pending: PendingStateRef) -> Option<&'static str> {
        self.host_change_by_pending
            .get(&pending)
            .map(|(_, intent_kind)| *intent_kind)
    }

    pub fn queue_app_message_with_audit_context(
        &mut self,
        group_id: GroupId,
        payload: Vec<u8>,
        only_to_members: Option<Vec<MemberId>>,
        context: Option<AuditEventContext>,
    ) -> Result<SendResult, EngineError> {
        self.accept_send_with_audit_context(
            SendIntent::AppMessage {
                group_id,
                payload,
                expected_epoch: None,
                only_to_members,
            },
            context,
            SendAcceptance::QueueAppMessage,
            cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode::Inline,
        )
    }

    fn accept_send_with_audit_context(
        &mut self,
        intent: SendIntent,
        context: Option<AuditEventContext>,
        acceptance: SendAcceptance,
        ratchet_tree_mode: cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode,
    ) -> Result<SendResult, EngineError> {
        // Extracting the validated inner id decodes the application payload.
        // Keep that forensic-only work off the ordinary no-recorder path.
        let application_operation = self
            .recorder
            .is_enabled()
            .then(|| crate::audit_helpers::application_send_operation_id(&intent))
            .flatten();
        let operation_id = application_operation.unwrap_or_else(|| self.next_audit_operation_id());
        let intent_kind = crate::audit_helpers::send_intent_kind_str(&intent).to_string();
        let group_ref = crate::audit_helpers::send_intent_group_ref(&intent);
        let recipient_group_id = crate::audit_helpers::send_intent_group_id(&intent);
        let mut context = context.unwrap_or_default();
        context.operation_id = Some(operation_id);
        self.recorder.record(AuditRecord {
            group_ref: group_ref.clone(),
            context: Some(context.clone()),
            kind: AuditEventKind::SendEntry {
                intent_kind: intent_kind.clone(),
            },
        });
        let result = {
            let mut engine = OperationAuditScope::enter(self, context.clone());
            match acceptance {
                SendAcceptance::Prepare => engine.do_send_with_ratchet_tree_mode_and_queue_policy(
                    intent,
                    ratchet_tree_mode,
                    crate::message_processor::SendQueuePolicy::AllowQueueing,
                ),
                SendAcceptance::PrepareWithoutQueueingAtState {
                    expected_epoch,
                    expected_confirmation_tag,
                } => engine.do_send_with_ratchet_tree_mode_and_queue_policy(
                    intent,
                    ratchet_tree_mode,
                    crate::message_processor::SendQueuePolicy::RejectIfUnsettledOrStateChanged {
                        expected_epoch,
                        expected_confirmation_tag,
                    },
                ),
                SendAcceptance::QueueAppMessage => {
                    let SendIntent::AppMessage {
                        group_id,
                        payload,
                        only_to_members,
                        ..
                    } = intent
                    else {
                        unreachable!("queue app-message acceptance constructs an AppMessage intent")
                    };
                    engine.do_queue_app_message(group_id, payload, only_to_members)
                }
            }
        };
        match &result {
            Ok(send_result) => {
                self.recorder.record(AuditRecord {
                    group_ref: group_ref.clone(),
                    context: Some(context.clone()),
                    kind: crate::audit_helpers::send_outcome_event(intent_kind, send_result),
                });
                for (msg_id, expectation) in
                    self.recipient_expectation_records(&recipient_group_id, send_result)
                {
                    self.recorder.record(AuditRecord {
                        group_ref: group_ref.clone(),
                        context: Some(context.clone()),
                        kind: AuditEventKind::RecipientExpectation {
                            msg_id,
                            expectation,
                        },
                    });
                }
            }
            Err(err) => {
                self.recorder.record(AuditRecord {
                    group_ref,
                    context: Some(context),
                    kind: AuditEventKind::SendError {
                        intent_kind,
                        error_kind: crate::audit_helpers::engine_error_kind(err).to_string(),
                        detail: crate::audit_helpers::engine_error_detail(err),
                    },
                });
            }
        }
        result
    }

    pub fn create_group_with_ciphersuite(
        &mut self,
        req: CreateGroupRequest,
        ciphersuite: Ciphersuite,
    ) -> Result<(GroupId, SendResult), EngineError> {
        self.create_group_audited(req, ciphersuite, Vec::new(), Vec::new(), None, None, None)
    }

    pub fn create_group_with_audit_context(
        &mut self,
        req: CreateGroupRequest,
        context: Option<AuditEventContext>,
    ) -> Result<(GroupId, SendResult), EngineError> {
        self.create_group_with_optional_app_components_and_audit_context(
            req,
            Vec::new(),
            None,
            context,
        )
    }

    /// `welcome_check` judges the founders' Welcomes before anything is
    /// written; a Welcome it finds too large refuses the create with
    /// [`EngineError::EventTooLarge`] (mdk#2334).
    pub fn create_group_with_optional_app_components_and_audit_context(
        &mut self,
        req: CreateGroupRequest,
        optional_app_components: Vec<cgka_traits::app_components::AppComponentData>,
        welcome_check: Option<&dyn cgka_traits::WelcomeSizeCheck>,
        context: Option<AuditEventContext>,
    ) -> Result<(GroupId, SendResult), EngineError> {
        let ciphersuite = self.ciphersuite;
        self.create_group_audited(
            req,
            ciphersuite,
            optional_app_components,
            Vec::new(),
            None,
            welcome_check,
            context,
        )
    }

    /// Create a chat with private KeyPackages authenticated by the trusted device group.
    /// Siblings cannot weaken the requirements negotiated for `req.members`; their
    /// Welcomes are retained atomically with creation for delivery inside the device group.
    /// Siblings are optional: candidates whose eligibility cannot be established are
    /// omitted before staging, while ordinary-founder and creation failures remain errors.
    /// `welcome_check` judges the ordinary founders' Welcomes, never the
    /// siblings', as for
    /// [`Self::create_group_with_optional_app_components_and_audit_context`].
    pub fn create_group_with_siblings_and_audit_context(
        &mut self,
        req: CreateGroupRequest,
        optional_app_components: Vec<cgka_traits::app_components::AppComponentData>,
        siblings: Vec<cgka_traits::engine::SiblingKeyPackage>,
        welcome_check: Option<&dyn cgka_traits::WelcomeSizeCheck>,
        context: Option<AuditEventContext>,
    ) -> Result<(GroupId, SendResult), EngineError> {
        self.create_group_with_optional_group_id_and_siblings_and_audit_context(
            req,
            optional_app_components,
            siblings,
            None,
            welcome_check,
            context,
        )
    }

    /// Variant of [`Self::create_group_with_siblings_and_audit_context`] allowing a
    /// pre-allocated `chosen_group_id` so durable pre-commit state can bind the
    /// exact group id before canonical creation commits.
    pub fn create_group_with_optional_group_id_and_siblings_and_audit_context(
        &mut self,
        req: CreateGroupRequest,
        optional_app_components: Vec<cgka_traits::app_components::AppComponentData>,
        siblings: Vec<cgka_traits::engine::SiblingKeyPackage>,
        chosen_group_id: Option<GroupId>,
        welcome_check: Option<&dyn cgka_traits::WelcomeSizeCheck>,
        context: Option<AuditEventContext>,
    ) -> Result<(GroupId, SendResult), EngineError> {
        let ciphersuite = self.ciphersuite;
        self.create_group_with_optional_group_id_and_ciphersuite_and_siblings_and_audit_context(
            req,
            ciphersuite,
            optional_app_components,
            siblings,
            chosen_group_id,
            welcome_check,
            context,
        )
    }

    /// Variant of [`Self::create_group_with_optional_group_id_and_siblings_and_audit_context`]
    /// creating the founding group under an explicit supported `ciphersuite`.
    #[expect(
        clippy::too_many_arguments,
        reason = "parallel explicit-ciphersuite founding group creation API matching the primary sibling variant"
    )]
    pub fn create_group_with_optional_group_id_and_ciphersuite_and_siblings_and_audit_context(
        &mut self,
        req: CreateGroupRequest,
        ciphersuite: Ciphersuite,
        optional_app_components: Vec<cgka_traits::app_components::AppComponentData>,
        siblings: Vec<cgka_traits::engine::SiblingKeyPackage>,
        chosen_group_id: Option<GroupId>,
        welcome_check: Option<&dyn cgka_traits::WelcomeSizeCheck>,
        context: Option<AuditEventContext>,
    ) -> Result<(GroupId, SendResult), EngineError> {
        let chosen = chosen_group_id.map(|group_id| crate::group_lifecycle::ChosenGroup {
            group_id,
            roster_update: None,
            welcome_deliver_until: None,
        });
        self.create_group_audited(
            req,
            ciphersuite,
            optional_app_components,
            siblings,
            chosen,
            welcome_check,
            context,
        )
    }

    /// Create a group under `group_id`, chosen by the host before the group
    /// exists, as a device link needs. The id has 1 to 255 bytes and names no
    /// group this device holds in any state, removed or forgotten copies
    /// included. A device group founded with a member adds exactly one
    /// KeyPackage, the linked device's, and its founding Add sets that
    /// device's entry by `roster_update`: one `SetDevice` for a slot the
    /// founding roster does not list, announcing that KeyPackage (mdk#2628
    /// D41). No other create carries a roster update, and an ordinary create
    /// founds a device group with no member. Otherwise this fails before
    /// anything is written. The founding Welcomes are never published from
    /// `welcome_deliver_until` on, the end of the new device's wait (D40).
    pub fn create_group_with_chosen_id_and_audit_context(
        &mut self,
        req: CreateGroupRequest,
        group_id: GroupId,
        roster_update: Option<Vec<u8>>,
        welcome_deliver_until: Timestamp,
        context: Option<AuditEventContext>,
    ) -> Result<(GroupId, SendResult), EngineError> {
        let ciphersuite = self.ciphersuite;
        self.create_group_with_chosen_id_and_ciphersuite_and_audit_context(
            req,
            group_id,
            ciphersuite,
            roster_update,
            welcome_deliver_until,
            context,
        )
    }

    /// [`Self::create_group_with_chosen_id_and_audit_context`] under an
    /// explicit supported `ciphersuite` (used when founding a device group
    /// matching a newly linked KeyPackage's ciphersuite).
    pub fn create_group_with_chosen_id_and_ciphersuite_and_audit_context(
        &mut self,
        req: CreateGroupRequest,
        group_id: GroupId,
        ciphersuite: Ciphersuite,
        roster_update: Option<Vec<u8>>,
        welcome_deliver_until: Timestamp,
        context: Option<AuditEventContext>,
    ) -> Result<(GroupId, SendResult), EngineError> {
        let chosen = crate::group_lifecycle::ChosenGroup {
            group_id,
            roster_update,
            welcome_deliver_until: Some(welcome_deliver_until),
        };
        self.create_group_audited(
            req,
            ciphersuite,
            Vec::new(),
            Vec::new(),
            Some(chosen),
            None,
            context,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "each input is a distinct create option threaded from a different public entry point"
    )]
    fn create_group_audited(
        &mut self,
        req: CreateGroupRequest,
        ciphersuite: Ciphersuite,
        optional_app_components: Vec<cgka_traits::app_components::AppComponentData>,
        siblings: Vec<cgka_traits::engine::SiblingKeyPackage>,
        chosen: Option<crate::group_lifecycle::ChosenGroup>,
        welcome_check: Option<&dyn cgka_traits::WelcomeSizeCheck>,
        context: Option<AuditEventContext>,
    ) -> Result<(GroupId, SendResult), EngineError> {
        let operation_id = self.next_audit_operation_id();
        let mut context = context.unwrap_or_default();
        context.operation_id = Some(operation_id);
        context.engine = Some(self.audit_engine_context_snapshot());
        self.audit_with_context(
            None,
            Some(context.clone()),
            AuditEventKind::CreateGroupEntry {
                member_count: (req.members.len() + siblings.len()) as u64,
                required_feature_count: req.required_features.len() as u64,
                app_component_count: (req.app_components.len() + optional_app_components.len())
                    as u64,
                initial_admin_count: req.initial_admins.len() as u64,
            },
        );
        // The outcome rows below stay inside the scope: the trailing
        // `group_context` row carries no context of its own and inherits it.
        let mut engine = OperationAuditScope::enter(self, context.clone());
        let result = engine.do_create_group(
            req,
            ciphersuite,
            optional_app_components,
            siblings,
            chosen,
            welcome_check,
        );
        match &result {
            Ok((group_id, send_result)) => {
                let mut outcome_context = context.clone();
                outcome_context.group = engine.audit_group_context_snapshot(group_id);
                engine.audit_group_with_context(
                    group_id,
                    outcome_context.clone(),
                    crate::audit_helpers::create_group_outcome_event(send_result),
                );
                for (msg_id, expectation) in
                    engine.recipient_expectation_records(group_id, send_result)
                {
                    engine.audit_group_with_context(
                        group_id,
                        outcome_context.clone(),
                        AuditEventKind::RecipientExpectation {
                            msg_id,
                            expectation,
                        },
                    );
                }
                engine.audit_group_context(group_id, "create_group");
            }
            Err(err) => {
                engine.audit_with_context(
                    None,
                    Some(context),
                    AuditEventKind::CreateGroupError {
                        error_kind: crate::audit_helpers::engine_error_kind(err).to_string(),
                        detail: crate::audit_helpers::engine_error_detail(err),
                    },
                );
            }
        }
        drop(engine);
        result
    }

    /// Current Blossom custody policy for outbound external ratchet-tree blobs.
    pub fn ratchet_tree_custody_policy(&self) -> RatchetTreeCustodyPolicy {
        self.ratchet_tree_custody_policy
    }

    /// Override the Blossom custody policy (used deterministically in tests for
    /// short deadlines and repair check cadences).
    pub fn set_ratchet_tree_custody_policy(&mut self, policy: RatchetTreeCustodyPolicy) {
        self.ratchet_tree_custody_policy = policy;
    }

    /// Audited wrapper around Phase 2 external-reference founding create
    /// (`prepare_founding_create_reference` -> upload Blossom blob ->
    /// `commit_prepared_founding_create`).
    pub fn commit_prepared_founding_create(
        &mut self,
        prepared: crate::group_lifecycle::PreparedFoundingCreate<S>,
        welcome_check: Option<&dyn cgka_traits::WelcomeSizeCheck>,
        context: Option<AuditEventContext>,
    ) -> Result<(GroupId, SendResult), EngineError> {
        let operation_id = self.next_audit_operation_id();
        let mut context = context.unwrap_or_default();
        context.operation_id = Some(operation_id);
        context.engine = Some(self.audit_engine_context_snapshot());
        let mut engine = OperationAuditScope::enter(self, context.clone());
        let result = engine.do_commit_prepared_founding_create(prepared, welcome_check);
        match &result {
            Ok((group_id, send_result)) => {
                let mut outcome_context = context.clone();
                outcome_context.group = engine.audit_group_context_snapshot(group_id);
                engine.audit_group_with_context(
                    group_id,
                    outcome_context.clone(),
                    crate::audit_helpers::create_group_outcome_event(send_result),
                );
                for (msg_id, expectation) in
                    engine.recipient_expectation_records(group_id, send_result)
                {
                    engine.audit_group_with_context(
                        group_id,
                        outcome_context.clone(),
                        AuditEventKind::RecipientExpectation {
                            msg_id,
                            expectation,
                        },
                    );
                }
                engine.audit_group_context(group_id, "create_group");
            }
            Err(err) => {
                engine.audit_with_context(
                    None,
                    Some(context),
                    AuditEventKind::CreateGroupError {
                        error_kind: crate::audit_helpers::engine_error_kind(err).to_string(),
                        detail: crate::audit_helpers::engine_error_detail(err),
                    },
                );
            }
        }
        drop(engine);
        result
    }
    /// Compute per-message recipient expectations for a completed send/create,
    /// derived from authenticated membership: the main message (commit, app
    /// message, or proposal) targets all OTHER current group members, each
    /// account once however many devices it has; each welcome targets only its
    /// added member. Recipients are represented only by salted member refs and
    /// aggregate counts.
    fn recipient_expectation_records(
        &self,
        group_id: &GroupId,
        result: &SendResult,
    ) -> Vec<(
        marmot_forensics::MessageRefHex,
        marmot_forensics::RecipientExpectation,
    )> {
        use marmot_forensics::{MessageArtifactKind, RecipientExpectation, RecipientScope};

        let membership_epoch = self
            .audit_group_context_snapshot(group_id)
            .and_then(|ctx| ctx.epoch);
        let mut rows = Vec::new();

        let main = match result {
            SendResult::NoChange { .. }
            | SendResult::DisbandRequested { .. }
            | SendResult::LeaveRequested { .. } => None,
            SendResult::ApplicationMessage { msg, .. } => {
                Some((msg, MessageArtifactKind::ApplicationMessage))
            }
            SendResult::Proposal { msg } => Some((msg, MessageArtifactKind::Proposal)),
            SendResult::GroupEvolution { msg, .. } => Some((msg, MessageArtifactKind::Commit)),
            SendResult::GroupCreated { .. }
            | SendResult::FoundingGroupCreated { .. }
            | SendResult::Queued { .. } => None,
        };
        if let Some((msg, artifact_kind)) = main {
            let self_id = self.identity.self_id();
            let members = self.do_members(group_id).unwrap_or_default();
            let mut others = Vec::new();
            for member in &members {
                if &member.id != self_id && !others.contains(&&member.id) {
                    others.push(&member.id);
                }
            }
            rows.push((
                hex::encode(msg.id.as_slice()),
                RecipientExpectation {
                    artifact_kind,
                    recipient_scope: RecipientScope::AllOtherCurrentGroupMembers,
                    membership_epoch,
                    basis_commit_id: None,
                    expected_member_refs: others
                        .iter()
                        .map(|id| crate::audit_helpers::member_ref_hex(id))
                        .collect(),
                    expected_count: Some(others.len() as u64),
                },
            ));
        }

        let welcomes = match result {
            SendResult::GroupEvolution { welcomes, .. }
            | SendResult::GroupCreated { welcomes, .. }
            | SendResult::FoundingGroupCreated { welcomes } => welcomes.as_slice(),
            _ => [].as_slice(),
        };
        for welcome in welcomes {
            rows.push((
                hex::encode(welcome.local_id.as_slice()),
                RecipientExpectation {
                    artifact_kind: MessageArtifactKind::Welcome,
                    recipient_scope: RecipientScope::AddedMemberOnly,
                    membership_epoch,
                    basis_commit_id: None,
                    expected_member_refs: vec![crate::audit_helpers::member_ref_hex(
                        &welcome.recipient,
                    )],
                    expected_count: Some(1),
                },
            ));
        }
        rows
    }

    /// Persist the current transport route for `group_id` inside an already-open
    /// transaction (best-effort, matching [`Self::index_transport_group_route`])
    /// and return the route bytes so the caller can update the in-memory index
    /// once that transaction commits.
    pub(crate) fn persist_transport_group_route_in(
        &self,
        storage: &S,
        group_id: &GroupId,
        mls_group: &openmls::group::MlsGroup,
    ) -> Option<Vec<u8>> {
        let transport_group_id =
            crate::app_components::transport_group_id_of_group(mls_group).ok()?;
        let source_epoch = EpochId(mls_group.epoch().as_u64());
        let _ = storage.put_transport_group_route(&transport_group_id, group_id, source_epoch);
        if source_epoch != EpochId(0)
            && let Ok(policy) = self.convergence_policy_for_group_on_storage(storage, group_id)
            && source_epoch.0 > policy.convergence.max_rewind_commits
        {
            let cutoff = EpochId(source_epoch.0 - policy.convergence.max_rewind_commits);
            let _ = storage.delete_transport_group_routes_below_epoch(group_id, cutoff);
        }
        Some(transport_group_id)
    }

    /// Insert one transport route into the in-memory resolver AND the durable
    /// route table (mdk#1161), stamped with the group epoch that observed the
    /// route as current, then retire durable rows the retained-history window
    /// has moved past (routing-v1: a prior address is accepted only until no
    /// epoch using it remains in either retained window).
    ///
    /// The durable writes are best-effort with the same policy as every route
    /// refresh: a failure only forfeits the next cold-start route seed, never
    /// routing correctness — the in-memory insert stays authoritative for
    /// this session, and the session-open seed detects the resulting stale
    /// epoch stamp and schedules a backfill repair.
    pub(crate) fn index_transport_group_route(
        &mut self,
        transport_group_id: Vec<u8>,
        group_id: &GroupId,
        source_epoch: EpochId,
    ) {
        self.transport_group_id_index
            .insert(transport_group_id.clone(), group_id.clone());
        let _ = self.storage.with_transaction(|storage| {
            let _ = storage.put_transport_group_route(&transport_group_id, group_id, source_epoch);
            // Durable retirement: rows last observed current before the retained
            // horizon can no longer carry acceptable traffic. (The in-memory map
            // stays session-scoped; its growth is tracked separately as #896.)
            if source_epoch != EpochId(0)
                && let Ok(policy) = self.convergence_policy_for_group_on_storage(storage, group_id)
                && source_epoch.0 > policy.convergence.max_rewind_commits
            {
                let cutoff = EpochId(source_epoch.0 - policy.convergence.max_rewind_commits);
                let _ = storage.delete_transport_group_routes_below_epoch(group_id, cutoff);
            }
            Ok::<(), cgka_traits::storage::StorageError>(())
        });
    }

    /// Additively refresh a group's `transport_group_id_index` entry from live
    /// MLS state after a commit that may have changed the Nostr routing
    /// component (#740 rotation). Inserts the group's CURRENT `transport_group_id`;
    /// any prior id is left in place so inbound messages still addressed to the
    /// pre-rotation route during the overlap window keep resolving (the map is
    /// many-to-one, matching the spec's "publish to the prior routing address"
    /// overlap model). Called at the commit-apply sites (`do_confirm_published`
    /// for local rotation, remote-commit ingest, and convergence apply); these
    /// only fire on commit application, not per app message, so the extra
    /// `MlsGroup::load` is cost-appropriate. Best-effort: a load / routing-read
    /// failure just forfeits the fast path for this group (inbound would fall to
    /// the unknown-group disposition), never fails the merge — and because this
    /// runs after the commit transaction, the durable route row can lag the
    /// record epoch; the session-open seed treats that lag as a stale route
    /// set and schedules a backfill repair (mdk#1161).
    pub(crate) fn reindex_transport_group_id(&mut self, group_id: &GroupId) {
        let Ok(Some(mls_group)) = self.load_mls_group_in(self.storage.mls_storage(), group_id)
        else {
            return;
        };
        if let Ok(transport_group_id) =
            crate::app_components::transport_group_id_of_group(&mls_group)
        {
            let current_epoch = EpochId(mls_group.epoch().as_u64());
            self.index_transport_group_route(transport_group_id, group_id, current_epoch);
        }
    }

    /// Session-open cheap pass (mdk#1161): seed every stored group's epoch
    /// entry, terminal markers, and transport route from durable records —
    /// without loading MLS state, listing snapshots, or scanning messages —
    /// so open cost stays flat in stored group count.
    ///
    /// Seeded groups enter [`Self::unhydrated_groups`] and fail closed with
    /// [`EngineError::GroupNotHydrated`] on every gated surface until
    /// [`Self::ensure_hydrated`] runs their full hydration (on demand from a
    /// `&mut` entry point, or from the embedder's background pipeline over
    /// [`Self::unhydrated_group_ids`]). Disbanded and unrecoverable groups
    /// restore their terminal state here exactly as before, including the
    /// every-open `GroupUnrecoverable` re-emit. Idempotent: groups that
    /// already hold an epoch entry or a quarantine entry are left untouched,
    /// so a second call never demotes a live group.
    ///
    /// Every record this reads is live state: engine construction already
    /// restored each interrupted rewind, and a group it could not restore is
    /// quarantined here before the records are read (mdk#3272).
    pub fn hydrate_stable_groups_from_storage(&mut self) -> Result<(), EngineError> {
        self.quarantine_failed_rewinds();
        // One unreadable record must quarantine that one group, never abort
        // the whole account open (mdk#151 / #417). The bulk read is the fast
        // path; if it fails, re-read per group and carry each failure as the
        // group id it belongs to.
        #[expect(
            clippy::disallowed_methods,
            reason = "hydration reads every stored record, including those it quarantines"
        )]
        let records: Vec<Result<Group, GroupId>> = match self.storage.list_group_records() {
            Ok(records) => records.into_iter().map(Ok).collect(),
            Err(_) => self
                .storage
                .list_groups()?
                .into_iter()
                .map(|group_id| self.storage.get_group(&group_id).map_err(|_| group_id))
                .collect(),
        };
        let mut tombstones: HashMap<GroupId, cgka_traits::DisbandTombstone> = self
            .storage
            .list_disband_tombstones()?
            .into_iter()
            .collect();
        let now_secs = self.wall_clock.now().0;
        let mut stored_group_ids = HashSet::with_capacity(records.len());
        let mut seeded_group_epochs: HashMap<GroupId, EpochId> = HashMap::new();
        let mut reinit_guards: HashSet<GroupId> = HashSet::new();
        let mut reinitialized_groups: HashSet<GroupId> = HashSet::new();
        for record in records {
            let mut group = match record {
                Ok(group) => group,
                Err(group_id) => {
                    stored_group_ids.insert(group_id.clone());
                    if self.epoch_manager.state(&group_id).is_none()
                        && !self.quarantined_groups.contains_key(&group_id)
                    {
                        self.quarantine_stored_group_on_hydrate(
                            &group_id,
                            GroupHydrationQuarantineReason::GroupRecordLoadFailed,
                        );
                    }
                    continue;
                }
            };
            if group.disbanded.is_none()
                && !tombstones.contains_key(&group.id)
                && let Some(reinit_tombstone) = group.reinitialized.clone()
            {
                stored_group_ids.insert(group.id.clone());
                if !reinit_tombstone.resumption_psk_erased
                    && now_secs >= reinit_tombstone.abandonment_deadline
                {
                    let mut erased_group = group.clone();
                    let erase_res = self.storage.with_transaction(|storage| {
                        self.abandon_reinit_phase2_in(storage, &mut erased_group)
                    });
                    if erase_res.is_ok() {
                        group = erased_group;
                    } else {
                        tracing::debug!(
                            target: "cgka_engine::hydrate",
                            method = "hydrate_stable_groups_from_storage",
                            error_kind = "sweep_expired_reinit_predecessors_failed",
                            "open-time ReInit abandonment sweep failed cleanly; retained for retry"
                        );
                    }
                }
                let guard_erased = group
                    .reinitialized
                    .as_ref()
                    .is_none_or(|t| t.resumption_psk_erased);
                if !guard_erased {
                    reinit_guards.insert(group.id.clone());
                }
                if let Err(reason) = self.backfill_committed_roster(
                    &group.id,
                    &cgka_traits::storage::CommittedMembers::of_members(
                        &reinit_tombstone.former_members,
                    ),
                ) {
                    self.quarantine_stored_group_on_hydrate(&group.id, reason);
                    continue;
                }
                let reinit_gid = group.id.clone();
                self.restore_reinit_tombstone(group)?;
                reinitialized_groups.insert(reinit_gid);
                continue;
            }
            stored_group_ids.insert(group.id.clone());
            if self.epoch_manager.state(&group.id).is_some()
                || self.quarantined_groups.contains_key(&group.id)
            {
                continue;
            }
            // The guard row is the authority on the `announced` marker: the
            // group record's mirror is written once at settle and never
            // updated, and the row outlives the record when the user deletes
            // local history. The mirror is the payload fallback only.
            let tombstone = tombstones
                .remove(&group.id)
                .or_else(|| group.disbanded.clone());
            if let Some(tombstone) = tombstone {
                // A settled disband never reaches full hydration, so this is
                // where one stored before committed rosters existed gets its
                // roster: the members its tombstone records. Before the
                // restore, which may replay `GroupDisbanded`, and failing
                // closed as full hydration does.
                if let Err(reason) = self.backfill_committed_roster(
                    &group.id,
                    &cgka_traits::storage::CommittedMembers::of_members(&tombstone.former_members),
                ) {
                    self.quarantine_stored_group_on_hydrate(&group.id, reason);
                    continue;
                }
                // Reconcile the single deterministic system row after a crash.
                // The replay is idempotent (the application projection
                // canonicalizes it) *and* announced-once, so an already
                // announced guard restores its epoch entry in silence.
                self.restore_disband_tombstone(group.id, tombstone)?;
                continue;
            }
            if group.unrecoverable {
                // mdk#971: a durable Unrecoverable halt must survive process
                // restart. Seed the halted epoch entry so every convergence /
                // ingest gate observes it immediately, and queue the group
                // for full hydration like any other seeded group: an
                // unrecoverable group still needs its per-group hydration
                // work (route indexing, interrupted probe/apply recovery,
                // leave-request restore) — the pre-mdk#1161 open always ran
                // it, and `hydrate_all_stored_groups` must stay
                // behavior-preserving. `hydrate_one_stored_group` restores
                // the halt and re-emits the application-facing
                // `GroupUnrecoverable` event when it runs, so the event
                // stays once-per-open on the eager path and arrives with the
                // group's promotion on the deferred path.
                self.epoch_manager
                    .restore_unrecoverable(group.id.clone(), group.epoch);
                self.audit_group(
                    &group.id,
                    crate::audit_helpers::epoch_state_changed_event(
                        None,
                        "unrecoverable",
                        group.epoch,
                        "hydrate_unrecoverable_group",
                        None,
                        None,
                    ),
                );
                self.unhydrated_groups.insert(group.id.clone());
                seeded_group_epochs.insert(group.id, group.epoch);
                continue;
            }
            // Provisional seed: the durable record's epoch mirror keeps
            // `live_group_ids` (a removed copy excepted) and the app
            // projection listing this group while full hydration is
            // outstanding. The record is not a rewound anchor: engine
            // construction restored every interrupted rewind before any
            // record read, and a group it could not restore was quarantined
            // above (mdk#3272).
            //
            // A removed copy seeds exactly like a live one and differs only in
            // the audit reason; see AGENTS.md, "A removed copy is seeded,
            // audited apart, and is not a live member".
            let reason = if group.removed {
                "hydrate_removed_group"
            } else {
                "hydrate_seed_group"
            };
            self.epoch_manager.set_stable(group.id.clone(), group.epoch);
            self.audit_group(
                &group.id,
                crate::audit_helpers::epoch_state_changed_event(
                    None,
                    "seeded",
                    group.epoch,
                    reason,
                    None,
                    None,
                ),
            );
            self.unhydrated_groups.insert(group.id.clone());
            seeded_group_epochs.insert(group.id, group.epoch);
        }

        // Seed inbound routing from the durable route table so unhydrated
        // groups still resolve (mdk#740 semantics preserved: many-to-one,
        // rotation overlap retained). A group's route set is trusted only if
        // some row was stamped at the record's current epoch: every commit
        // apply refreshes the current route's epoch stamp, so a lagging stamp
        // means the last commit (which may have rotated the route) was not
        // followed by a route write — a crash or write failure — and current
        // traffic could miss the index. Untrusted and route-less groups —
        // including records predating migration 0043 or providers without a
        // route store — go to the backfill set: ingest re-derives their
        // current route from one MLS load on demand, and the background
        // pipeline orders them first. Stale rows still seed the index so
        // overlap-window traffic keeps resolving.
        let mut current_routed_group_ids = HashSet::new();
        for route in self.storage.list_transport_group_routes()? {
            if !stored_group_ids.contains(&route.group_id) {
                continue;
            }
            if seeded_group_epochs
                .get(&route.group_id)
                .is_some_and(|epoch| route.source_epoch >= *epoch)
            {
                current_routed_group_ids.insert(route.group_id.clone());
            }
            self.transport_group_id_index
                .insert(route.transport_group_id, route.group_id);
        }
        for group_id in seeded_group_epochs.into_keys() {
            if !current_routed_group_ids.contains(&group_id) {
                self.route_backfill_pending.insert(group_id);
            }
        }

        for (group_id, tombstone) in tombstones {
            if !stored_group_ids.contains(&group_id)
                && self.epoch_manager.state(&group_id).is_none()
            {
                self.restore_disband_tombstone(group_id, tombstone)?;
            }
        }
        for edge in self.storage.list_group_reinit_lineage()? {
            if self
                .quarantined_groups
                .contains_key(&edge.predecessor_group_id)
                || self.epoch_manager.is_disbanded(&edge.predecessor_group_id)
            {
                continue;
            }
            reinitialized_groups.insert(edge.predecessor_group_id.clone());
            if !stored_group_ids.contains(&edge.predecessor_group_id)
                && self
                    .epoch_manager
                    .state(&edge.predecessor_group_id)
                    .is_none()
            {
                self.epoch_manager
                    .restore_reinitialized(edge.predecessor_group_id, edge.old_group_epoch)?;
            }
        }
        if let Some(maintenance) = self.storage.maintenance_storage() {
            let stored_ids: Vec<GroupId> = stored_group_ids.iter().cloned().collect();
            for gid in maintenance.list_reinit_guard_group_ids(&stored_ids)? {
                if stored_group_ids.contains(&gid) {
                    reinit_guards.insert(gid);
                }
            }
        }
        self.deferred_reinit_welcome_ids = self
            .storage
            .list_welcomes()?
            .into_iter()
            .filter(|w| w.reinit_deferred.is_some())
            .map(|w| w.message_id)
            .collect();
        self.reinit_guard_groups = Some(reinit_guards);
        self.reinitialized_group_ids = Some(reinitialized_groups);

        crate::ratchet_tree_custody::condemn_orphan_founding_blobs(
            self.storage.as_ref(),
            self.wall_clock.now().0,
        )?;
        let stored_group_count = stored_group_ids.len();
        tracing::debug!(
            target: "cgka_engine::hydrate",
            method = "hydrate_stable_groups_from_storage",
            stored_groups = stored_group_count,
            unhydrated_groups = self.unhydrated_groups.len(),
            route_backfill_pending = self.route_backfill_pending.len(),
            "seeded stored groups without full hydration"
        );
        Ok(())
    }

    /// Eager-compatibility hydration: run the cheap pass, then drain every
    /// seeded group through full hydration immediately, swallowing per-group
    /// quarantines exactly like the pre-mdk#1161 all-groups open loop. For
    /// tests and embedders that want every group live (or quarantined) before
    /// the session serves work.
    pub fn hydrate_all_stored_groups(&mut self) -> Result<(), EngineError> {
        self.hydrate_stable_groups_from_storage()?;
        for group_id in self.unhydrated_group_ids() {
            // A failed hydration quarantines the group inside
            // `ensure_hydrated`; the rest of the account still opens.
            let _ = self.ensure_hydrated(&group_id);
        }
        if !self.deferred_reinit_welcome_ids.is_empty()
            && self.reevaluate_pending_reinit_welcomes().is_err()
        {
            tracing::debug!(
                target: "cgka_engine::hydrate",
                method = "hydrate_all_stored_groups",
                error_kind = "reevaluate_pending_reinit_welcomes_failed",
                "eager open deferred ReInit Welcome retry failed cleanly; retained for retry"
            );
        }
        Ok(())
    }

    /// Group ids this device is a live member of in this engine session.
    ///
    /// Both terminal reasons are omitted, because neither is a group this
    /// device can still send to, rotate a leaf in, or converge
    /// ([`cgka_traits::group::Group::is_terminal`]): a disbanded group is gone
    /// for everyone, and a copy this device was *removed* from goes on without
    /// it. A removed copy is nonetheless still seeded and still hydratable —
    /// the re-add path needs that — so it keeps its epoch entry and every
    /// routing/ingest surface; it is only not a *member*. In-engine callers
    /// that want every stored group, departed ones included (local history, the
    /// re-add replay), read the durable records; a departed copy surfaces to
    /// the app again only on re-add.
    ///
    /// Quarantined groups are also omitted: they use the separate recovery
    /// surface and must not be projected as healthy.
    pub fn live_group_ids(&self) -> Result<Vec<GroupId>, EngineError> {
        let records = self.non_quarantined_group_records()?;
        Ok(records
            .into_iter()
            .filter(|group| {
                !group.removed
                    && self.epoch_manager.state(&group.id).is_some_and(|state| {
                        !matches!(
                            state,
                            cgka_traits::engine_state::EpochState::Disbanded(_)
                                | cgka_traits::engine_state::EpochState::Reinitialized(_)
                        )
                    })
            })
            .map(|group| group.id)
            .collect())
    }

    pub(crate) fn non_quarantined_group_records(&self) -> Result<Vec<Group>, EngineError> {
        self.non_quarantined_group_records_in(&self.storage)
    }

    pub(crate) fn non_quarantined_group_records_in(
        &self,
        storage: &S,
    ) -> Result<Vec<Group>, EngineError> {
        // One listing, not `list_groups` plus a per-group record read: the
        // backend answers id order and terminal marker in a single query. Raw,
        // because the filter below drops quarantined groups itself.
        #[expect(
            clippy::disallowed_methods,
            reason = "one raw listing; the filter below drops quarantined groups itself"
        )]
        let records = storage.list_group_records()?;
        Ok(records
            .into_iter()
            .filter(|group| self.quarantined_reason(&group.id).is_none())
            .collect())
    }

    /// Restore one terminal guard's epoch entry, and replay its
    /// `GroupDisbanded` to the application at most once ever.
    ///
    /// The epoch entry is in-memory and is restored unconditionally on every
    /// open; only the replay is marked.
    ///
    /// # Why the mark happens here and not at settle
    ///
    /// A settle commits the guard durably, but the live `GroupDisbanded` it
    /// emits only reaches the application through a later drain that can drop
    /// the whole batch on a projection failure or process death. App-side
    /// session retries preserve drained batches after unrelated publish failures,
    /// but do not durably acknowledge native state events. A settle-time marker
    /// could therefore suppress an announcement the
    /// application never received. Marking at replay time instead guarantees
    /// live delivery plus exactly one belt-and-braces replay, then silence.
    ///
    /// # The loss window
    ///
    /// This runs inside `AccountDeviceSession::open`, so the mark is durable at
    /// *account open* — before any drain exists to consume the event it
    /// announces. The window in which the replay can be lost is therefore
    /// `[account open, first successful drained projection]`: it spans app
    /// startup, and **one** process death is enough to close it with the event
    /// unprojected. That is
    /// wider than a same-drain window, which is exactly why the consequences
    /// below have to be reconciled from durable state rather than from this
    /// event.
    ///
    /// # What a lost replay costs
    ///
    /// Re-derived from the guard row on every read, so unaffected:
    ///
    /// - `Group::disbanded` (`MarmotApp::visible_groups`, via
    ///   `list_disband_tombstones`)
    /// - transport-route exclusion (`MarmotApp::routing_for`, same source)
    /// - chat-list terminal flag and the account unread-aggregate exclusion
    ///   (correlated `EXISTS`/`NOT EXISTS` over `cgka_disband_tombstones`)
    ///
    /// Reconciled from the guard row once per account open by
    /// `AppClient::sweep_terminal_groups_from_guards`, so also unaffected:
    ///
    /// - held-send resolution (`invalidate_pending_sent_app_events_for_group`)
    ///   — the mdk#1177 reconciler, which would otherwise strand a send at
    ///   "Sending…" permanently
    /// - stale peer push tokens (`remove_stale_group_push_tokens`)
    ///
    /// Still event-only, and therefore the actual residual:
    ///
    /// - the durable kind-1210 "group disbanded" system row
    ///   (`project_group_system_rows`) — a missing transcript entry
    /// - `clear_terminal_local_group_deletion_frontiers` — an idempotent
    ///   `DELETE` whose loss leaves a local-deletion marker lingering
    /// - `queue_current_push_registration_removal_for_group` — deliberately
    ///   left out of the open-time sweep because it is an upsert that arms an
    ///   outbox publish, so sweeping it would re-queue work on every open and
    ///   reintroduce exactly the per-open cost this marker removes
    ///
    /// None of those can make a terminal group look live, routable, unread, or
    /// stuck sending. An application-acknowledged marker would close even them,
    /// but no ack seam covers `GroupStateChanged` today (only `MessageReceived`
    /// / `GroupJoined`), so the plumbing is not proportionate to what is left.
    fn restore_disband_tombstone(
        &mut self,
        group_id: GroupId,
        tombstone: cgka_traits::DisbandTombstone,
    ) -> Result<(), EngineError> {
        self.epoch_manager
            .restore_disbanded(group_id.clone(), tombstone.epoch)?;
        if tombstone.announced {
            return Ok(());
        }
        self.events_buf.push_back(GroupEvent::GroupStateChanged {
            group_id: group_id.clone(),
            epoch: tombstone.epoch,
            actor: Some(tombstone.actor),
            change: GroupStateChange::GroupDisbanded,
            origin_commit_id: tombstone.origin_commit_id,
        });
        // Best-effort by design. A failed mark leaves the guard unannounced, so
        // the next open replays again — the pre-fix behavior, and the safe
        // direction. Propagating instead would quarantine a terminal group over
        // a deduplication write.
        if self
            .storage
            .mark_disband_tombstone_announced(&group_id)
            .is_err()
        {
            tracing::debug!(
                target: "cgka_engine::hydrate",
                method = "restore_disband_tombstone",
                error_kind = "mark_disband_tombstone_announced_failed",
                "terminal guard replayed but not marked announced; the next open replays it again"
            );
        }
        Ok(())
    }

    fn restore_reinit_tombstone(&mut self, mut group: Group) -> Result<(), EngineError> {
        let Some(tomb) = group.reinitialized.as_mut() else {
            return Ok(());
        };
        self.epoch_manager
            .restore_reinitialized(group.id.clone(), tomb.old_group_epoch)?;
        if let Some(reinitialized) = self.reinitialized_group_ids.as_mut() {
            reinitialized.insert(group.id.clone());
        }
        if tomb.announced {
            return Ok(());
        }
        self.events_buf.push_back(GroupEvent::GroupStateChanged {
            group_id: group.id.clone(),
            epoch: tomb.old_group_epoch,
            actor: Some(tomb.primary_creator.clone()),
            change: GroupStateChange::GroupReinitialized {
                new_group_id: tomb.new_group_id.clone(),
                new_ciphersuite: tomb.new_ciphersuite,
            },
            origin_commit_id: tomb.origin_commit_id.clone(),
        });
        tomb.announced = true;
        if self.storage.put_group_keeping_roster(&group).is_err() {
            tracing::debug!(
                target: "cgka_engine::hydrate",
                method = "restore_reinit_tombstone",
                error_kind = "mark_reinit_tombstone_announced_failed",
                "terminal reinit guard replayed but not marked announced; the next open replays it again"
            );
        }
        Ok(())
    }

    /// Full per-group hydration: load and validate one stored group's MLS and
    /// Marmot state, run its crash recovery, and restore its live epoch entry.
    ///
    /// The application is expected to resolve publish success/failure
    /// (`confirm_published` / `publish_failed`) before shutdown, but a *crash*
    /// between transport publish and that resolution violates the
    /// precondition: OpenMLS durably persists the staged commit
    /// (`MlsGroupState::PendingCommit`) and `MlsGroup::load` restores it, while
    /// the in-memory `PendingStateRef` that `confirm_published` /
    /// `publish_failed` require is gone (the `EpochManager` starts empty on
    /// every open). Left untouched, the group is stranded: every subsequent
    /// commit-creating operation fails with a pending-commit error forever.
    ///
    /// So hydration detects a surviving pending commit and clears it,
    /// treating an unresolved pending publish as publish-failed (the same
    /// rewind `do_publish_failed` performs). The MLS group returns to its
    /// pre-stage epoch, we re-derive the Marmot record from that cleared
    /// state, and we surface a typed `PendingCommitRecovered` event so the
    /// application can run a recovery / resync path. The session runtime
    /// persists a pending fanout before sending, so hydration restores that
    /// publication for resolution. A host that publishes without durable
    /// fanout can lose the confirmation of an accepted commit here. Its
    /// retained sent IDs suppress relay echoes, so backfill of the same
    /// commit alone cannot establish the new epoch.
    ///
    /// **Unowned member-removing commits are deliberately left untouched.** A surviving
    /// pending commit is NOT a reliable crash signal on its own: a deferred
    /// SelfRemove-only commit (the MIP-03 leave path) legitimately persists a
    /// staged commit across process boundaries — a remaining member stages the
    /// commit, projects the departing member out of the Marmot record
    /// *forward*, and a later run publishes + confirms it. Rolling that
    /// back re-derives the record from the pre-stage MLS state and so re-adds a
    /// member who already left, forking convergence (the remaining members
    /// advance past the leave while this device silently rewinds it). Clearing
    /// an additive (invite) commit is safe — it only drops an invitee who never
    /// actually joined — but clearing a Remove/SelfRemove is not. We therefore
    /// scope compatibility crash-recovery to staged commits that remove no
    /// members. A recovery Preparing descriptor proves the exception: no
    /// publication handle escaped, so its remove-and-add may be abandoned.
    /// Prepared/Attempting recovery instead restores its exact pending handle,
    /// signed commit, and retained Welcomes without reconstructing any bytes.
    fn hydrate_one_stored_group(
        &mut self,
        group_id: &GroupId,
    ) -> Result<EpochId, GroupHydrationQuarantineReason> {
        // Hydration and repair replace the live OpenMLS projection. Any
        // exporter-bearing candidate contexts from the prior projection are
        // stale even when the durable fingerprint later compares equal.
        self.invalidate_deferred_peel_candidate_cache(group_id);
        // Every site that reads historical state — the convergence pass, the
        // deferred-peel sweep, past-epoch peel and retention lookups, the
        // hydrate self-remove probe, candidate replay — durably mutates the
        // live group behind a rollback guard. Process termination cannot run
        // that guard. Engine construction restored every such window before
        // any read (mdk#3272), so this finds none in a group the open
        // seeded; it stays as the check full hydration has always made
        // before loading any MLS or Marmot state.
        crate::openmls_projection::recover_interrupted_rewind_guard(
            self.storage.as_ref(),
            group_id,
        )
        .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?;
        crate::openmls_projection::recover_interrupted_apply_snapshot(
            self.storage.as_ref(),
            group_id,
        )
        .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?;

        // The one group-record read for this hydration (mdk#1161): every later
        // consumer (tombstone check, profile mirror check, pending-commit
        // recovery, epoch seeding) shares this post-recovery record.
        #[expect(
            clippy::disallowed_methods,
            reason = "hydration reads the record it validates"
        )]
        let mut group = self
            .storage
            .get_group(group_id)
            .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?;
        // Same guard-row-first precedence as the cheap hydration pass, for the
        // same reason. Live groups already paid this lookup, so the query count
        // is unchanged for them; a terminal group gains one indexed read.
        let tombstone = self
            .storage
            .disband_tombstone(group_id)
            .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?
            .or_else(|| group.disbanded.clone());
        if let Some(tombstone) = tombstone {
            // Same once-only reconciliation as the cheap pass: idempotent if it
            // does replay, and silent once the guard is marked announced.
            let epoch = tombstone.epoch;
            // Before the restore, which may replay `GroupDisbanded`: a roster
            // that fails closed quarantines a group nothing has announced.
            self.backfill_committed_roster(
                group_id,
                &cgka_traits::storage::CommittedMembers::of_members(&tombstone.former_members),
            )?;
            self.restore_disband_tombstone(group_id.clone(), tombstone)
                .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?;
            return Ok(epoch);
        }
        if let Some(reinit_tombstone) = group.reinitialized.as_ref() {
            let epoch = reinit_tombstone.old_group_epoch;
            let keep_guard = !reinit_tombstone.resumption_psk_erased;
            self.backfill_committed_roster(
                group_id,
                &cgka_traits::storage::CommittedMembers::of_members(
                    &reinit_tombstone.former_members,
                ),
            )?;
            self.restore_reinit_tombstone(group)
                .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?;
            if keep_guard && let Some(guards) = self.reinit_guard_groups.as_mut() {
                guards.insert(group_id.clone());
            }
            return Ok(epoch);
        }

        let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
        let mut mls_group = {
            let provider = crate::provider::EngineOpenMlsProvider::<S>::new(
                &self.crypto,
                self.storage.mls_storage(),
            );
            let provider_storage =
                <crate::provider::EngineOpenMlsProvider<'_, S> as openmls_traits::OpenMlsProvider>::storage(&provider);
            // Hydration validates the stored state it loads, and maps a load
            // failure to its quarantine reason; it never runs on a failed
            // restore's group, which retry refuses and the seed skips (see
            // clippy.toml).
            #[expect(
                clippy::disallowed_methods,
                reason = "hydration loads state the gate has not yet classified; a failed restore's group never reaches it"
            )]
            let loaded = openmls::group::MlsGroup::load(provider_storage, &mls_gid);
            loaded
                .map_err(|_| GroupHydrationQuarantineReason::OpenMlsLoadFailed)?
                .ok_or(GroupHydrationQuarantineReason::OpenMlsGroupMissing)?
        };

        let group_ciphersuite = mls_group.ciphersuite();
        // Record the transport routing id as soon as the MLS state loads —
        // before any validation that can quarantine the group — so inbound
        // messages for a quarantined-but-loadable group still resolve to the
        // group id and can be retained for post-repair replay instead of
        // dying as UnknownGroup at routing (mdk#364).
        if let Ok(transport_group_id) =
            crate::app_components::transport_group_id_of_group(&mls_group)
        {
            let current_epoch = EpochId(mls_group.epoch().as_u64());
            self.index_transport_group_route(transport_group_id, group_id, current_epoch);
        }
        self.route_backfill_pending.remove(group_id);
        // Reopening an engine whose configured `supported_ciphersuites` omits an
        // existing group's suite quarantines that group cleanly under
        // `UnsupportedCiphersuite` after registering its transport route.
        // Pending publications are discarded on quarantine drain; re-enabling
        // the suite and re-hydrating recovers the group.
        if !self.is_ciphersuite_supported(group_ciphersuite) {
            return Err(GroupHydrationQuarantineReason::UnsupportedCiphersuite);
        }
        let wire_protocol_profile =
            crate::account_identity_proof::protocol_profile_of_group(&mls_group)
                .map_err(|_| GroupHydrationQuarantineReason::MemberValidationFailed)?;
        crate::app_components::validate_current_profile_group_invariants(&mls_group)
            .map_err(|_| GroupHydrationQuarantineReason::MemberValidationFailed)?;

        // Member-credential + account-identity-proof validation runs one
        // BIP-340 schnorr verification per leaf. All of this state was already
        // validated at join/invite/commit ingress and read back from this
        // device's own encrypted storage, so re-verifying every leaf of every
        // group on every session open is pure repeated work (mdk#152:
        // ~50 groups x ~50 members ≈ 2500 schnorr verifications per open, and
        // marmot-app opens a fresh session per client() call).
        //
        // Gate the full walk behind a cheap, content-bound marker (a hash over
        // the exported ratchet-tree bytes). If the stored marker matches the
        // current tree, this exact tree already passed validation in a prior
        // run and is byte-identical now, so the schnorr re-verification is
        // skipped. Any membership/leaf/proof change (or a marker-version bump)
        // yields a different marker and forces full re-validation, so
        // correctness never depends on the marker — only performance. A marker
        // computation/IO failure simply falls back to full validation.
        let current_marker =
            crate::group_lifecycle::compute_validated_tree_marker(&mls_group, group_ciphersuite)
                .ok();
        let already_validated = match (
            &current_marker,
            self.storage.validated_tree_marker(group_id),
        ) {
            (Some(current), Ok(Some(stored))) => stored == *current,
            _ => false,
        };
        if !already_validated {
            crate::group_lifecycle::validate_member_credentials_and_account_proofs(
                &mls_group,
                group_ciphersuite,
            )
            .map_err(|_| GroupHydrationQuarantineReason::MemberValidationFailed)?;
            // Validation passed for this tree state; persist the marker so the
            // next open of an unchanged group skips the per-leaf schnorr work.
            // A write failure is non-fatal: it only forfeits the optimization
            // (the next open re-validates), so it must not quarantine a healthy
            // group.
            if let Some(marker) = &current_marker {
                let _ = self.storage.put_validated_tree_marker(group_id, marker);
            }
        }

        if group.protocol_profile != wire_protocol_profile {
            return Err(GroupHydrationQuarantineReason::MemberValidationFailed);
        }

        // OpenMLS persists sender-ratchet policy per group. Groups created
        // while MDK accidentally inherited OpenMLS's 5-message default would
        // therefore remain fragile after merely changing the creation/join
        // presets. Validate the profile and member invariants before mutating
        // the group, then write the pinned engine config through in place
        // before any new traffic can be processed. The migration is
        // intentionally triggered only by sender-ratchet drift:
        // `set_configuration` does not resize the live past-epoch secret store.
        // Construction tests separately assert that create and Welcome paths
        // persist the same full join config. This cannot restore secrets
        // already pruned, but it protects all future within-epoch application
        // traffic.
        let required_config = crate::wire_format::join_config(self.max_past_epochs);
        if mls_group.configuration().sender_ratchet_configuration()
            != required_config.sender_ratchet_configuration()
        {
            mls_group
                .set_configuration(self.storage.mls_storage(), &required_config)
                .map_err(|_| GroupHydrationQuarantineReason::OpenMlsLoadFailed)?;
        }

        let durable_pending_fanout = self
            .storage
            .list_outbound_fanouts_for_group(group_id)
            .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?
            .into_iter()
            .find(|fanout| {
                fanout.group_id() == Some(group_id)
                    && matches!(fanout.mls_state(), cgka_traits::FanoutMlsState::Pending(_))
            });
        // Preparing is the engine's proof that no signed publication handle
        // escaped. Unlike compatibility recovery, this may rewind a commit
        // containing Removes, and must retire its Welcomes in the same unit.
        if let Some(maintenance) = self.storage.maintenance_storage() {
            use cgka_traits::maintenance::{GroupEvolutionPhase, GroupEvolutionSemantic};
            let evolutions = maintenance
                .list_group_evolutions_for_group(group_id)
                .map_err(|_| GroupHydrationQuarantineReason::PendingCommitRecoveryFailed)?;
            let preparing: Vec<_> = evolutions
                .iter()
                .filter(|evolution| {
                    evolution.phase == GroupEvolutionPhase::Preparing
                        && matches!(
                            &evolution.semantic,
                            GroupEvolutionSemantic::RecoverMembers { .. }
                        )
                })
                .collect();
            if !preparing.is_empty() {
                let own_leaf_hash = mls_group
                    .own_leaf_node()
                    .and_then(|leaf| leaf.tls_serialize_detached().ok())
                    .map(|leaf| Sha256::digest(leaf).to_vec());
                if preparing.len() != 1
                    || durable_pending_fanout.is_some()
                    || evolutions.iter().any(|evolution| {
                        matches!(
                            evolution.phase,
                            GroupEvolutionPhase::Prepared | GroupEvolutionPhase::Attempting
                        ) && (matches!(
                            &evolution.semantic,
                            GroupEvolutionSemantic::RecoverMembers { .. }
                        ) || (evolution.source_epoch == EpochId(mls_group.epoch().as_u64())
                            && evolution.own_leaf_before_hash == own_leaf_hash))
                    })
                    || preparing[0].source_epoch != EpochId(mls_group.epoch().as_u64())
                    || preparing[0].own_leaf_before_hash != own_leaf_hash
                {
                    return Err(GroupHydrationQuarantineReason::PendingCommitRecoveryFailed);
                }
                crate::maintenance::rollback_recovery_stage(
                    self.storage.as_ref(),
                    group_id,
                    &preparing[0].id,
                )
                .map_err(|_| GroupHydrationQuarantineReason::PendingCommitRecoveryFailed)?;
                #[expect(
                    clippy::disallowed_methods,
                    reason = "hydration reloads the state its recovery rolled back"
                )]
                let reloaded = openmls::group::MlsGroup::load(self.storage.mls_storage(), &mls_gid);
                mls_group = reloaded
                    .map_err(|_| GroupHydrationQuarantineReason::PendingCommitRecoveryFailed)?
                    .ok_or(GroupHydrationQuarantineReason::PendingCommitRecoveryFailed)?;
                #[expect(
                    clippy::disallowed_methods,
                    reason = "hydration reads the record it validates"
                )]
                let reloaded = self
                    .storage
                    .get_group(group_id)
                    .map_err(|_| GroupHydrationQuarantineReason::PendingCommitRecoveryFailed)?;
                group = reloaded;
            } else if mls_group.pending_commit().is_none()
                && evolutions.iter().any(|evolution| {
                    matches!(
                        &evolution.semantic,
                        GroupEvolutionSemantic::RecoverMembers { .. }
                    ) && matches!(
                        evolution.phase,
                        GroupEvolutionPhase::Prepared | GroupEvolutionPhase::Attempting
                    )
                })
            {
                return Err(GroupHydrationQuarantineReason::PendingCommitRecoveryFailed);
            }
        }
        let pending_recovery = if mls_group.pending_commit().is_some()
            && let Some(fanout) = durable_pending_fanout.as_ref()
        {
            let pending_ref = fanout
                .pending_ref()
                .expect("pending fanout state retains its pending ref");
            let prior_epoch = EpochId(mls_group.epoch().as_u64());
            // Validate the fanout's origin-commit row still resolves to a
            // stored OpenMLS wire message before restoring the pending
            // lifecycle around it.
            let origin_message_id = fanout.pending_origin_message_id().cloned();
            let stored_message_id = origin_message_id
                .as_ref()
                .unwrap_or_else(|| fanout.message_id());
            let stored = self
                .storage
                .get_message(stored_message_id)
                .map_err(|_| GroupHydrationQuarantineReason::PendingCommitRecoveryFailed)?;
            let payload = StoredMessagePayload::decode(&stored.payload)
                .map_err(|_| GroupHydrationQuarantineReason::PendingCommitRecoveryFailed)?;
            let valid_origin = if origin_message_id.is_some() {
                payload.as_openmls_wire().is_some()
            } else {
                payload
                    .as_outbound_welcome()
                    .or_else(|| payload.as_raw_transport())
                    .is_some_and(|message| {
                        matches!(message.envelope, TransportEnvelope::Welcome { .. })
                    })
            };
            if !valid_origin {
                return Err(GroupHydrationQuarantineReason::PendingCommitRecoveryFailed);
            }
            Some((
                pending_ref,
                prior_epoch,
                origin_message_id,
                fanout
                    .pending_kind()
                    .unwrap_or(cgka_traits::FanoutPendingKind::GroupEvolution),
                fanout.queued_intent_id().cloned(),
            ))
        } else {
            None
        };
        let restored_pending = pending_recovery.is_some();

        // A staged commit that survived process restart *may* mean the
        // application crashed mid-publish. Clear it (treat as
        // publish-failed) so the group is not permanently wedged, then
        // re-derive the Marmot record from the post-clear MLS state.
        //
        // BUT a surviving pending commit is also the normal cross-process
        // state of a deferred SelfRemove auto-commit, whose Marmot record
        // is already projected forward past the leave. Rolling back a
        // commit that removes a member would re-add the departed member and
        // fork convergence, so we preserve removal-bearing commits once their
        // forward projection has been committed.
        //
        // By contrast, if a SelfRemove auto-commit aborted before committing
        // `record_sent_openmls_message_with_group` and its cleanup guard
        // failed on a transient storage fault (or the process crashed mid-
        // staging), the group record stays at `source_epoch` with every
        // departing member still present. Recover that unpublished SelfRemove
        // commit together with its stored SelfRemove proposals inside one
        // storage transaction so reopen heals cleanly instead of wedging
        // outbound chat and retries.
        let staged_removes_member = mls_group.pending_commit().is_some_and(|staged| {
            staged.queued_proposals().any(|queued| {
                matches!(
                    queued.proposal(),
                    openmls::prelude::Proposal::Remove(_) | openmls::prelude::Proposal::SelfRemove
                )
            })
        });
        let unpublished_staged_self_remove = mls_group.pending_commit().is_some_and(|staged| {
            let mut saw_self_remove = false;
            let all_self_remove = staged.queued_proposals().all(|queued| {
                if matches!(queued.proposal(), openmls::prelude::Proposal::SelfRemove) {
                    saw_self_remove = true;
                    true
                } else {
                    false
                }
            });
            if !saw_self_remove || !all_self_remove {
                return false;
            }
            let source_epoch = EpochId(mls_group.epoch().as_u64());
            if group.epoch != source_epoch {
                return false;
            }
            staged.queued_proposals().all(|queued| {
                let openmls::prelude::Sender::Member(index) = queued.sender() else {
                    return false;
                };
                mls_group
                    .members()
                    .find(|member| member.index == *index)
                    .is_some_and(|member| {
                        group
                            .members
                            .iter()
                            .any(|record_member| record_member.credential == member.signature_key)
                    })
            })
        });
        let restored_durable_evolution =
            if mls_group.pending_commit().is_some() && !restored_pending {
                self.restore_durable_group_evolution_on_hydrate(group_id, &mls_group)?
            } else {
                false
            };
        if mls_group.pending_commit().is_some()
            && (!staged_removes_member || unpublished_staged_self_remove)
            && !restored_pending
            && !restored_durable_evolution
        {
            let self_remove_proposal_refs: Vec<openmls::ciphersuite::hash_ref::ProposalRef> =
                if unpublished_staged_self_remove {
                    mls_group
                        .pending_proposals()
                        .filter(|proposal| {
                            matches!(proposal.proposal(), openmls::prelude::Proposal::SelfRemove)
                        })
                        .map(|proposal| proposal.proposal_reference_ref().clone())
                        .collect()
                } else {
                    Vec::new()
                };
            // Retire the staged Welcomes, clear the pending MLS commit (and any
            // unpublished SelfRemove proposals), and persist its corrected
            // mirror in one durable unit (#421, #2422, #3794). Losing the
            // pending marker before the mirror is durable would let a later
            // hydration promote the canceled invitees as members.
            let recovered_epoch = self.storage
                .with_transaction(|storage| {
                    let source_epoch = EpochId(mls_group.epoch().as_u64());
                    crate::message_processor::transition_staged_invite_welcomes(
                        storage,
                        group_id,
                        source_epoch,
                        None,
                        MessageState::Failed,
                        self.wall_clock.now(),
                        self.ratchet_tree_custody_policy.retention_secs,
                    )?;
                    let tx_provider = crate::provider::EngineOpenMlsProvider::<S>::new(
                        &self.crypto,
                        storage.mls_storage(),
                    );
                    let tx_mls_storage = <crate::provider::EngineOpenMlsProvider<'_, S> as openmls_traits::OpenMlsProvider>::storage(&tx_provider);
                    mls_group
                        .clear_pending_commit(tx_mls_storage)
                        .map_err(|e| EngineError::Backend(format!("clear_pending: {e:?}")))?;
                    for proposal_ref in &self_remove_proposal_refs {
                        match mls_group.remove_pending_proposal(tx_mls_storage, proposal_ref) {
                            Ok(())
                            | Err(openmls::group::RemoveProposalError::ProposalNotFound) => {}
                            Err(e) => {
                                return Err(EngineError::Backend(format!(
                                    "remove_pending_proposal: {e:?}"
                                )));
                            }
                        }
                    }
                    crate::test_crash_hooks::pause_if_requested("orphan-pending-after-clear");
                    let recovered_epoch = EpochId(mls_group.epoch().as_u64());
                    group.epoch = recovered_epoch;
                    group.members = crate::group_lifecycle::marmot_members(&mls_group);
                    group.required_capabilities =
                        crate::capability_manager::required_capabilities_from_group(&mls_group);
                    crate::group_lifecycle::mirror_app_components_into_record(&mls_group, &mut group);
                    storage.put_group_with_roster(&group, &crate::group_lifecycle::committed_members(&mls_group))?;
                    Ok::<_, EngineError>(recovered_epoch)
                })
                .map_err(|_| GroupHydrationQuarantineReason::PendingCommitRecoveryFailed)?;
            self.audit_group(
                group_id,
                AuditEventKind::PendingCommitRecoveredOnOpen {
                    recovered_epoch: recovered_epoch.0,
                },
            );
            self.events_buf
                .push_back(GroupEvent::PendingCommitRecovered {
                    group_id: group_id.clone(),
                    recovered_epoch,
                });
        }

        // The one full message scan for this hydration (mdk#1161): the
        // leave-request probe, the convergence-input gate, the deferred-peel
        // check, and the self-remove schedule restore below all classify
        // subsets of the same rows, so they share this fetch instead of each
        // re-reading the whole group message table.
        let stored_message_records = self
            .storage
            .list_messages(group_id, EpochId(0))
            .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?;

        let provider = crate::provider::EngineOpenMlsProvider::<S>::new(
            &self.crypto,
            self.storage.mls_storage(),
        );
        let leave_request = self
            .leave_request_to_restore_on_hydrate(
                group_id,
                &mut mls_group,
                &group,
                &provider,
                &stored_message_records,
            )
            .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?;

        // Startup must recreate the in-memory scheduling edge for durable
        // convergence work. Otherwise queued user sends and stored branch
        // inputs remain asleep after a process restart until unrelated traffic
        // happens to touch the group.
        let queued_intents = self
            .storage
            .list_queued_outbound_intents(group_id)
            .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?;
        let has_queued_intents = !queued_intents.is_empty();
        let has_convergence_inputs = self
            .has_unresolved_convergence_inputs_in_records(group_id, &group, &stored_message_records)
            .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?;
        let has_canonical_applications = !group.is_terminal()
            && !group.unrecoverable
            && stored_message_records.iter().any(|record| {
                Self::canonical_application_from_record(record, group.epoch.0).is_some()
            });
        let has_deferred_peels = stored_message_records
            .iter()
            .any(|record| record.state == MessageState::PeelDeferred);
        // The MLS state is final here, and nothing below changes its
        // membership; the roster can still fail closed before any recovered
        // state is exposed. A Disbanded group that has not settled takes its
        // roster from its disband's evidence, the candidates for this epoch,
        // when they agree; with none, or rivals that disagree, it keeps the
        // one the apply wrote, and the settle writes the tombstone's.
        match crate::group_lifecycle::committed_membership(&mls_group) {
            Some(committed) => self.backfill_committed_roster(group_id, &committed)?,
            None => {
                let evidence = crate::disband::unsettled_disband_evidence(
                    self.storage.as_ref(),
                    group_id,
                    EpochId(mls_group.epoch().as_u64()),
                )
                .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?;
                if let [committed] = evidence.as_slice() {
                    self.backfill_committed_roster(group_id, committed)?;
                }
            }
        }

        // Same distinction the cheap pass draws: promoting a copy this device
        // was removed from is not a live group's promotion. The `unrecoverable`
        // arm below outranks it on purpose — a halt is the stronger fact.
        let promotion_reason = if group.removed {
            "hydrate_removed_group"
        } else {
            "hydrate_stable_group"
        };

        // Do not expose any recovered pending state until every fallible
        // hydration read and validation above has succeeded. If a later step
        // quarantines the group, neither runtime fanout resumption nor direct
        // pending access may observe a half-hydrated lifecycle.
        // mdk#971: a durable Unrecoverable halt must survive process restart.
        // Do not restore PendingPublish or silently `set_stable` over an
        // unrepaired base — keep ingest/convergence blocked until a verified
        // repair path clears the marker.
        let (hydrate_state, hydrate_reason) = if group.unrecoverable {
            self.epoch_manager
                .restore_unrecoverable(group_id.clone(), group.epoch);
            ("unrecoverable", "hydrate_unrecoverable_group")
        } else if let Some((pending_ref, prior_epoch, message_id, pending_kind, queued_intent_id)) =
            pending_recovery
        {
            let pending_kind = match pending_kind {
                cgka_traits::FanoutPendingKind::GroupEvolution => {
                    crate::epoch_manager::PendingKind::GroupEvolution
                }
                cgka_traits::FanoutPendingKind::CreateGroup => {
                    crate::epoch_manager::PendingKind::CreateGroup
                }
                cgka_traits::FanoutPendingKind::Disband => {
                    crate::epoch_manager::PendingKind::Disband
                }
                cgka_traits::FanoutPendingKind::ReInit => crate::epoch_manager::PendingKind::ReInit,
            };
            self.epoch_manager
                .restore_pending(
                    group_id.clone(),
                    prior_epoch,
                    EpochId(prior_epoch.0.saturating_add(1)),
                    StagedCommitHandle::from_bytes(group_id.as_slice().to_vec()),
                    pending_ref,
                    pending_kind,
                )
                .map_err(|_| GroupHydrationQuarantineReason::PendingCommitRecoveryFailed)?;
            if let Some(message_id) = message_id {
                self.track_pending_origin_commit(pending_ref, message_id);
            }
            // The intent the commit was drained from, while it is still
            // queued in this group (mdk#2332). A queued row the fanout does
            // not name stays for the drain.
            if let Some(intent_id) = queued_intent_id
                && queued_intents.iter().any(|record| record.id == intent_id)
            {
                self.queued_intent_by_pending
                    .insert(pending_ref, (group_id.clone(), intent_id));
            }
            ("pending_publish", promotion_reason)
        } else if restored_durable_evolution {
            ("pending_publish", promotion_reason)
        } else {
            self.epoch_manager.set_stable(group_id.clone(), group.epoch);
            ("stable", promotion_reason)
        };
        if let Some(request) = leave_request {
            self.leave_requests.insert(group_id.clone(), request);
            self.leaving_groups.insert(group_id.clone());
        } else {
            self.leave_requests.remove(group_id);
            self.leaving_groups.remove(group_id);
        }

        // #740: the transport routing id was already indexed right after the
        // MLS load above (kept pre-validation so quarantined groups resolve
        // too); nothing on this path changes it.

        self.audit_group(
            group_id,
            crate::audit_helpers::epoch_state_changed_event(
                None,
                hydrate_state,
                group.epoch,
                hydrate_reason,
                None,
                None,
            ),
        );
        self.audit_group_context(group_id, hydrate_reason);
        if group.unrecoverable {
            // The durable lifecycle marker is also an application-facing
            // repair requirement. Re-emit it on every session open because the
            // original transition event belonged to the prior process.
            self.events_buf.push_back(GroupEvent::GroupUnrecoverable {
                group_id: group_id.clone(),
            });
        }

        let restored_self_remove_work = self
            .restore_self_remove_auto_commit_schedules_in_records(
                group_id,
                group.epoch,
                self.convergence_now_ms(),
                &stored_message_records,
            )
            .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?;
        // An accepted disband may have no commit or ordinary queued intent
        // yet. Recreate its scheduling edge from the durable request on open.
        let has_pending_disband = !group.is_terminal()
            && !group.unrecoverable
            && self
                .disband_request_pending(group_id)
                .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?;
        let has_pending_reinit = !group.is_terminal()
            && !group.unrecoverable
            && self
                .reinitializing_in_progress(group_id)
                .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?;
        // A leave request may owe a step-down or SelfRemove that nothing else
        // records; the scheduler reads `leave_redrive_owed` to decide.
        let has_leave_request = self.leave_requests.contains_key(group_id);
        if has_queued_intents
            || has_convergence_inputs
            || has_canonical_applications
            || has_deferred_peels
            || restored_self_remove_work
            || has_pending_disband
            || has_pending_reinit
            || has_leave_request
        {
            self.schedule_pending_convergence_group(group_id);
        }
        self.unfinished_staging_cleanups.clear(group_id);
        Ok(group.epoch)
    }

    /// Make a group full hydration just validated hold `committed` as its
    /// committed roster (mdk#3273 B), writing nothing when it already does.
    /// This is the backfill for a group stored before committed rosters
    /// existed, and it repairs a roster that disagrees with the group's
    /// committed membership, which no write path should leave.
    ///
    /// A roster the write cannot record stays missing, an unknown membership
    /// that never matches a recorded revision, so the group stays live. A
    /// wrong roster the write cannot replace, or one that cannot be read,
    /// would stay readable as committed, so the group fails closed: hydration
    /// quarantines it, and the next open tries again.
    fn backfill_committed_roster(
        &self,
        group_id: &GroupId,
        committed: &cgka_traits::storage::CommittedMembers,
    ) -> Result<(), GroupHydrationQuarantineReason> {
        use cgka_traits::storage::CommittedRosterWrite;
        let stored = self
            .storage
            .committed_roster(group_id)
            .map_err(|_| GroupHydrationQuarantineReason::GroupRecordLoadFailed)?;
        if stored
            .as_ref()
            .is_some_and(|roster| &roster.members == committed)
        {
            return Ok(());
        }
        match self.storage.put_committed_roster(group_id, committed) {
            Ok(CommittedRosterWrite::Unchanged(_) | CommittedRosterWrite::Recorded(_)) => Ok(()),
            Ok(CommittedRosterWrite::Replaced(_)) => {
                // Privacy-safe: aggregate signal only, no group or member ids
                // (observability.md).
                tracing::warn!(
                    target: "cgka_engine::engine",
                    method = "backfill_committed_roster",
                    repaired_rosters = 1_u64,
                    "hydration replaced a committed roster that disagreed with the group's committed membership"
                );
                Ok(())
            }
            Err(error) => {
                let wrong_roster_kept = stored.is_some();
                tracing::warn!(
                    target: "cgka_engine::engine",
                    method = "backfill_committed_roster",
                    error_code = "committed_roster_backfill_failed",
                    transient = error.is_transient(),
                    wrong_roster_kept,
                    "hydration could not record the group's committed roster"
                );
                if wrong_roster_kept {
                    Err(GroupHydrationQuarantineReason::GroupRecordLoadFailed)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Restore a prepared/attempted evolution from its exact signed transport
    /// record instead of clearing the surviving OpenMLS pending commit.
    ///
    /// Returns `Ok(false)` for legacy staged commits that predate durable
    /// evolution records; the caller keeps the existing compatibility
    /// recovery for those. Incomplete non-recovery evolution artifacts use
    /// the same fallback; recovery evolutions instead quarantine the group.
    fn restore_durable_group_evolution_on_hydrate(
        &mut self,
        group_id: &GroupId,
        mls_group: &openmls::group::MlsGroup,
    ) -> Result<bool, GroupHydrationQuarantineReason> {
        use cgka_traits::maintenance::GroupEvolutionPhase;
        use cgka_traits::message::StoredMessagePayload;

        let Some(maintenance) = self.storage.maintenance_storage() else {
            return Ok(false);
        };
        let source_epoch = EpochId(mls_group.epoch().as_u64());
        let own_leaf_hash = mls_group
            .own_leaf_node()
            .and_then(|leaf| leaf.tls_serialize_detached().ok())
            .map(|leaf| Sha256::digest(leaf).to_vec());
        let evolutions = maintenance
            .list_group_evolutions_for_group(group_id)
            .map_err(|_| GroupHydrationQuarantineReason::PendingCommitRecoveryFailed)?;
        if evolutions.iter().any(|evolution| {
            matches!(
                &evolution.semantic,
                cgka_traits::maintenance::GroupEvolutionSemantic::RecoverMembers { .. }
            ) && matches!(
                evolution.phase,
                GroupEvolutionPhase::Prepared | GroupEvolutionPhase::Attempting
            ) && (evolution.source_epoch != source_epoch
                || evolution.own_leaf_before_hash != own_leaf_hash)
        }) {
            return Err(GroupHydrationQuarantineReason::PendingCommitRecoveryFailed);
        }
        let evolution = evolutions.into_iter().rev().find(|evolution| {
            evolution.source_epoch == source_epoch
                && evolution.own_leaf_before_hash == own_leaf_hash
                && matches!(
                    evolution.phase,
                    GroupEvolutionPhase::Prepared | GroupEvolutionPhase::Attempting
                )
        });
        let Some(evolution) = evolution else {
            return Ok(false);
        };
        let is_recovery = matches!(
            &evolution.semantic,
            cgka_traits::maintenance::GroupEvolutionSemantic::RecoverMembers { .. }
        );
        let Some(message_id) = evolution.signed_message_id.clone() else {
            if is_recovery {
                return Err(GroupHydrationQuarantineReason::PendingCommitRecoveryFailed);
            }
            return Ok(false);
        };
        let recovery_failed = || {
            if is_recovery {
                return Err(GroupHydrationQuarantineReason::PendingCommitRecoveryFailed);
            }
            tracing::warn!(
                target: "cgka_engine::maintenance",
                method = "restore_durable_group_evolution_on_hydrate",
                "durable evolution was incomplete; using compatibility recovery"
            );
            Ok(false)
        };
        let record = match self.storage.get_message(&message_id) {
            Ok(record) => record,
            Err(_) => return recovery_failed(),
        };
        let payload = match StoredMessagePayload::decode(&record.payload) {
            Ok(payload) => payload,
            Err(_) => return recovery_failed(),
        };
        let Some(exact_message) = payload.as_exact_transport().cloned() else {
            return recovery_failed();
        };
        if payload.as_openmls_wire().is_none() {
            return recovery_failed();
        }
        if mls_group.pending_commit().is_none() {
            return recovery_failed();
        }
        let welcomes = if is_recovery {
            match self.unsealed_welcomes_for_evolution(group_id, source_epoch, &message_id) {
                Ok(welcomes) => welcomes,
                Err(_) => return recovery_failed(),
            }
        } else {
            Vec::new()
        };
        if let cgka_traits::maintenance::GroupEvolutionSemantic::RecoverMembers {
            request_ids, ..
        } = &evolution.semantic
            && welcomes.len() != request_ids.len()
        {
            return Err(GroupHydrationQuarantineReason::PendingCommitRecoveryFailed);
        }

        self.epoch_manager
            .set_stable(group_id.clone(), source_epoch);
        if is_recovery {
            let pending = evolution
                .pending_ref
                .ok_or(GroupHydrationQuarantineReason::PendingCommitRecoveryFailed)?;
            self.epoch_manager
                .restore_pending(
                    group_id.clone(),
                    source_epoch,
                    evolution.target_epoch,
                    cgka_traits::engine_state::StagedCommitHandle::from_bytes(
                        group_id.as_slice().to_vec(),
                    ),
                    pending,
                    crate::epoch_manager::PendingKind::GroupEvolution,
                )
                .map_err(|_| GroupHydrationQuarantineReason::PendingCommitRecoveryFailed)?;
            self.track_pending_origin_commit(pending, message_id);
            self.auto_publish_buf.push_back(cgka_traits::AutoPublish {
                msg: exact_message,
                welcomes,
                pending,
            });
            self.audit_group(
                group_id,
                crate::audit_helpers::epoch_state_changed_event(
                    None,
                    "pending_publish",
                    evolution.target_epoch,
                    "hydrate_durable_group_evolution",
                    Some(pending),
                    Some("group_evolution"),
                ),
            );
            return Ok(true);
        }
        let prepared_pending = match self.epoch_manager.prepare_pending(
            group_id.clone(),
            source_epoch,
            evolution.target_epoch,
            cgka_traits::engine_state::StagedCommitHandle::from_bytes(group_id.as_slice().to_vec()),
            crate::epoch_manager::PendingKind::GroupEvolution,
            None,
        ) {
            Ok(prepared) => prepared,
            Err(EngineError::InvalidTransition(_)) => return recovery_failed(),
            Err(_) => return Err(GroupHydrationQuarantineReason::PendingCommitRecoveryFailed),
        };
        let pending = prepared_pending.pending_ref();
        let mut evolution = evolution;
        evolution.pending_ref = Some(pending);
        if maintenance.put_group_evolution(&evolution).is_err() {
            return recovery_failed();
        }
        self.epoch_manager.commit_pending(prepared_pending);
        self.track_pending_origin_commit(pending, message_id);
        self.auto_publish_buf.push_back(cgka_traits::AutoPublish {
            msg: exact_message,
            welcomes,
            pending,
        });
        self.audit_group(
            group_id,
            crate::audit_helpers::epoch_state_changed_event(
                None,
                "pending_publish",
                evolution.target_epoch,
                "hydrate_durable_group_evolution",
                Some(pending),
                Some("group_evolution"),
            ),
        );
        Ok(true)
    }

    /// Load only the current source epoch's still-staged delivery artifacts,
    /// linked to the immutable commit being resumed. They remain unavailable
    /// to standalone Welcome delivery until that commit is confirmed.
    fn staged_welcomes_for_evolution(
        &self,
        group_id: &GroupId,
        source_epoch: EpochId,
        origin_commit_id: &MessageId,
    ) -> Result<Vec<TransportMessage>, EngineError> {
        let mut welcomes = Vec::new();
        for record in
            self.storage
                .list_messages_in_states(group_id, &[MessageState::Sent], source_epoch)?
        {
            if record.epoch != source_epoch {
                continue;
            }
            let payload = StoredMessagePayload::decode(&record.payload)
                .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
            if let StoredMessagePayload::StagedInviteWelcome {
                message,
                origin_commit_id: staged_origin,
                ..
            } = payload
                && staged_origin == *origin_commit_id
                && matches!(message.envelope, TransportEnvelope::Welcome { .. })
            {
                welcomes.push(message);
            }
        }
        Ok(welcomes)
    }

    /// Load the current source epoch's unsealed Welcomes staged with the
    /// immutable commit being resumed. Binding writes their sealed rows with
    /// the commit's first fanout, which hydration restores first, so a sealed
    /// staged Welcome here means a build before sealing moved to the session
    /// stopped between sealing and freezing: refused, so the restore
    /// quarantines the group.
    fn unsealed_welcomes_for_evolution(
        &self,
        group_id: &GroupId,
        source_epoch: EpochId,
        origin_commit_id: &MessageId,
    ) -> Result<Vec<cgka_traits::engine::OutboundWelcome>, EngineError> {
        let mut welcomes = Vec::new();
        for record in
            self.storage
                .list_messages_in_states(group_id, &[MessageState::Sent], source_epoch)?
        {
            if record.epoch != source_epoch {
                continue;
            }
            let payload = StoredMessagePayload::decode(&record.payload)
                .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
            match payload {
                StoredMessagePayload::UnsealedWelcome {
                    welcome,
                    origin: cgka_traits::message::UnsealedWelcomeOrigin::StagedCommit(origin),
                    ..
                } if origin == *origin_commit_id => welcomes.push(welcome),
                StoredMessagePayload::StagedInviteWelcome {
                    origin_commit_id: origin,
                    ..
                } if origin == *origin_commit_id => {
                    return Err(EngineError::Backend(
                        "recovery Welcomes sealed before upgrade without a fanout".into(),
                    ));
                }
                _ => {}
            }
        }
        Ok(welcomes)
    }

    fn leave_request_to_restore_on_hydrate(
        &self,
        group_id: &GroupId,
        mls_group: &mut openmls::group::MlsGroup,
        group: &Group,
        provider: &crate::provider::EngineOpenMlsProvider<'_, S>,
        stored_message_records: &[cgka_traits::message::MessageRecord],
    ) -> Result<Option<LeaveRequest>, StorageError> {
        if !crate::identity::local_copy_is_member(group, self.identity.self_id()) {
            self.storage.clear_leave_request(group_id)?;
            return Ok(None);
        }

        if let Some(mut request) = self.storage.leave_request(group_id)? {
            if request.last_proposed_epoch.is_none()
                && self.sent_self_remove_leaving_gate_should_restore(
                    group_id,
                    mls_group,
                    group,
                    provider,
                    stored_message_records,
                )?
            {
                request.last_proposed_epoch = Some(group.epoch);
                self.storage.put_leave_request(&request)?;
            }
            return Ok(Some(request));
        }

        if self.sent_self_remove_leaving_gate_should_restore(
            group_id,
            mls_group,
            group,
            provider,
            stored_message_records,
        )? {
            let request = LeaveRequest {
                group_id: group_id.clone(),
                requested_at_ms: self.convergence_now_ms(),
                last_proposed_epoch: Some(group.epoch),
                blocked: None,
            };
            self.storage.put_leave_request(&request)?;
            return Ok(Some(request));
        }

        Ok(None)
    }

    pub(crate) fn load_leave_request_state(
        &mut self,
        group_id: &GroupId,
    ) -> Result<Option<LeaveRequest>, StorageError> {
        if let Some(request) = self.leave_requests.get(group_id) {
            return Ok(Some(request.clone()));
        }
        let Some(request) = self.storage.leave_request(group_id)? else {
            return Ok(None);
        };
        self.leave_requests
            .insert(group_id.clone(), request.clone());
        self.leaving_groups.insert(group_id.clone());
        Ok(Some(request))
    }

    /// Whether outbound group work is gated while this account's leave awaits
    /// the Commit that removes it. The request stays durable until the removal
    /// lands or a reorg restores the membership.
    pub fn leave_in_progress(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        Ok(self.leaving_groups.contains(group_id)
            || self.leave_requests.contains_key(group_id)
            || self.storage.leave_request(group_id)?.is_some())
    }

    pub(crate) fn put_leave_request_state(
        &mut self,
        request: &LeaveRequest,
    ) -> Result<(), StorageError> {
        self.storage.put_leave_request(request)?;
        self.leave_requests
            .insert(request.group_id.clone(), request.clone());
        self.leaving_groups.insert(request.group_id.clone());
        Ok(())
    }

    /// [`Self::put_leave_request_state`] for a request that replaces queued
    /// intents: writing the request and deleting `replaced` are one storage
    /// transaction, and memory follows only once it commits. A failure leaves
    /// the queued intents and no request, so the next drain retries; neither
    /// outlives the other (mdk#3014).
    pub(crate) fn put_leave_request_state_replacing(
        &mut self,
        request: &LeaveRequest,
        replaced: &[MessageId],
    ) -> Result<(), StorageError> {
        self.storage.with_transaction(|storage| {
            storage.put_leave_request(request)?;
            for id in replaced {
                storage.delete_queued_outbound_intent(id)?;
            }
            Ok::<_, StorageError>(())
        })?;
        self.leave_requests
            .insert(request.group_id.clone(), request.clone());
        self.leaving_groups.insert(request.group_id.clone());
        Ok(())
    }

    pub(crate) fn clear_leave_request_state(
        &mut self,
        group_id: &GroupId,
    ) -> Result<(), StorageError> {
        self.storage.clear_leave_request(group_id)?;
        self.leave_requests.remove(group_id);
        self.leaving_groups.remove(group_id);
        Ok(())
    }

    /// Clear ONLY the live OpenMLS group state for `group_id`, leaving every
    /// retained artifact in place.
    ///
    /// Called inside the authenticated re-join transaction when a removed
    /// local member receives a fresh Welcome. It deletes the OpenMLS-owned rows
    /// for the group — ratchet tree, group context, epoch/message secrets,
    /// resumption PSKs, own-leaf index/nodes, group state/config, the proposal
    /// queue, and the current-epoch encryption key pairs — via
    /// `MlsGroup::delete`. That is enough to stop the re-add Welcome from
    /// failing with `GroupAlreadyExists` when OpenMLS stages the fresh join,
    /// and to keep OpenMLS from stacking the re-join on stale epoch keypairs /
    /// message secrets / own-leaf index (mdk#557).
    ///
    /// Crucially it does NOT delete the Marmot `cgka_groups` record, the retained
    /// anchor snapshots, the stored commit/message history, or the convergence
    /// policy. Keeping those preserves both the removed member's tombstoned
    /// read-only view (member list + history remain queryable) and the
    /// retained-anchor reorg material the canonicalization contract requires:
    /// a competing valid branch arriving within `max_rewind_commits` can still
    /// roll back a losing removal branch by restoring a retained snapshot
    /// (`docs/marmot-architecture/cgka-engine-canonicalization-contract.md`).
    ///
    /// Idempotent and tolerant of partially-missing state: a group whose live
    /// OpenMLS state is already gone (or never materialized) is a no-op. The
    /// in-memory epoch/leave/convergence bookkeeping is intentionally left
    /// untouched here; the durable record still describes the (now non-member)
    /// group, and the bookkeeping is reset when the group is re-joined.
    ///
    /// No identifiers are logged (observability.md privacy rule).
    pub(crate) fn clear_live_openmls_group_on_storage(
        &self,
        storage_provider: &S,
        group_id: &GroupId,
    ) -> Result<(), EngineError> {
        let storage = storage_provider.mls_storage();
        if let Some(mut mls_group) = self.load_mls_group_in(storage, group_id)? {
            mls_group
                .delete(storage)
                .map_err(|e| EngineError::Backend(format!("delete live group: {e:?}")))?;
        }
        Ok(())
    }

    /// Whether the exact locally authored carrier removes this device or its
    /// own account from the admin policy, without changing another admin.
    #[doc(hidden)]
    pub fn is_local_departure_publication(
        &self,
        group_id: &GroupId,
        message: &TransportMessage,
    ) -> Result<bool, EngineError> {
        if self.ensure_group_live(group_id).is_err() {
            return Ok(false);
        }
        if let Some(intent) = self.storage.own_commit_intent(&message.id)? {
            let SendIntent::UpdateAppComponents { updates, .. } = &intent.intent else {
                return Ok(false);
            };
            return Ok(intent.group_id == *group_id
                && crate::own_commit_intent::is_pure_self_step_down(
                    &crate::app_components::admin_pubkey_from_member_id(self.identity.self_id())?,
                    updates,
                    &intent.baseline,
                ));
        }
        let record = match self.storage.get_message(&message.id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        if record.group_id != *group_id
            || record.state != MessageState::Sent
            || !StoredMessagePayload::decode(&record.payload)
                .is_ok_and(|stored| stored.as_exact_transport() == Some(message))
        {
            return Ok(false);
        }
        let Some(leave) = self.storage.leave_request(group_id)? else {
            return Ok(false);
        };
        if leave.last_proposed_epoch != Some(record.epoch) || leave.blocked.is_some() {
            return Ok(false);
        }
        let group = match self.live_group_record(group_id) {
            Ok(group) => group,
            Err(EngineError::UnknownGroup(_) | EngineError::Storage(StorageError::NotFound)) => {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        if group.epoch != record.epoch || group.is_terminal() {
            return Ok(false);
        }
        let mut mls_group = match self.load_mls_group(group_id) {
            Ok(group) => group,
            Err(EngineError::UnknownGroup(_)) => return Ok(false),
            Err(error) => return Err(error),
        };
        let provider = crate::provider::EngineOpenMlsProvider::<S>::new(
            &self.crypto,
            self.storage.mls_storage(),
        );
        Ok(self.sent_self_remove_leaving_gate_should_restore(
            group_id,
            &mut mls_group,
            &group,
            &provider,
            std::slice::from_ref(&record),
        )?)
    }

    fn sent_self_remove_leaving_gate_should_restore(
        &self,
        group_id: &GroupId,
        mls_group: &mut openmls::group::MlsGroup,
        group: &Group,
        provider: &crate::provider::EngineOpenMlsProvider<'_, S>,
        stored_message_records: &[cgka_traits::message::MessageRecord],
    ) -> Result<bool, cgka_traits::storage::StorageError> {
        if !crate::identity::local_copy_is_member(group, self.identity.self_id()) {
            return Ok(false);
        }

        for record in stored_message_records {
            if record.state != MessageState::Sent {
                continue;
            }
            let Ok(stored_payload) = StoredMessagePayload::decode(&record.payload) else {
                continue;
            };
            let Some(message) = stored_payload.as_openmls_wire() else {
                continue;
            };
            let Ok((projection, Some(protocol))) =
                crate::openmls_projection::project_protocol_message(&message.payload)
            else {
                continue;
            };
            if projection.kind != crate::openmls_projection::OpenMlsContentKind::Proposal {
                continue;
            }
            let mut hasher = Sha256::new();
            hasher.update(b"cgka-engine-hydrate-selfremove-probe/v1");
            hasher.update(group_id.as_slice());
            hasher.update(record.id.as_slice());
            let digest = hasher.finalize();
            let processed = if self.storage.supports_readonly_overlay() {
                crate::overlay_storage::OverlayStorage::run_read_only(
                    self.storage.as_ref(),
                    |overlay| {
                        let overlay_provider =
                            crate::provider::EngineOpenMlsProvider::<
                                crate::overlay_storage::OverlayStorage<'_, S>,
                            >::new(&self.crypto, overlay.mls_storage());
                        Ok::<_, cgka_traits::storage::StorageError>(
                            mls_group.process_message(&overlay_provider, protocol).ok(),
                        )
                    },
                )?
            } else {
                crate::snapshot_guard::SnapshotRollbackGuard::contained(
                    self.storage.as_ref(),
                    &self.rewinds,
                    group_id,
                    crate::snapshot_guard::RewindSite::HydrateSelfRemove,
                    &hex::encode(&digest[..8]),
                    |_| {
                        Ok::<_, cgka_traits::storage::StorageError>(
                            mls_group.process_message(provider, protocol).ok(),
                        )
                    },
                )?
            };
            let Some(processed) = processed else {
                continue;
            };
            if let ProcessedMessageContent::ProposalMessage(queued) = processed.into_content()
                && matches!(queued.proposal(), Proposal::SelfRemove)
                && crate::app_components::authorize_standalone_proposal(mls_group, &queued).is_ok()
            {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Record a hydration quarantine and keep the deferred-peel account total
    /// consistent with its definition: a quarantined group's retained rows stop
    /// awaiting a sweep, so they stop counting (see
    /// `message_processor::DeferredPeelAccountState`). The account
    /// reconstruction runs lazily on the first capacity-sensitive ingest and a
    /// quarantine is only established inside per-group hydration, which may run
    /// after it, so this transition is what keeps the two orders equivalent.
    ///
    /// Idempotent: re-recording the reason for an already-quarantined group
    /// moves nothing, and a group that is also halted moves nothing either —
    /// the halt already kept it out of the total, and lifting the quarantine
    /// leaves the sweep refusing it just the same.
    fn enter_hydration_quarantine(
        &mut self,
        group_id: &GroupId,
        reason: GroupHydrationQuarantineReason,
    ) {
        if self
            .quarantined_groups
            .insert(group_id.clone(), reason)
            .is_none()
        {
            self.discharge_deferred_peel_account_for_group(group_id);
        }
    }

    /// Inverse of [`Self::enter_hydration_quarantine`]: the sweep can reach this
    /// group's retained rows again, so they count again. Returns whether the
    /// group was quarantined. `forget_group_local` deliberately does not use
    /// this — it drops the group's rows outright and resets the whole total.
    pub(crate) fn leave_hydration_quarantine(&mut self, group_id: &GroupId) -> bool {
        // Only the next open clears a failed rewind restore (mdk#3272).
        if self.quarantined_reason(group_id)
            == Some(GroupHydrationQuarantineReason::RewindRestoreFailed)
            || self.quarantined_groups.remove(group_id).is_none()
        {
            return false;
        }
        self.recharge_deferred_peel_account_for_group(group_id);
        true
    }

    /// Compensate the pending-publish lifecycle a failed
    /// [`Self::hydrate_one_stored_group`] already applied, then drop the
    /// group's in-memory epoch bookkeeping.
    ///
    /// Hydration restores a surviving pending publish — `restore_pending` from
    /// a durable frozen fanout, or
    /// [`Self::restore_durable_group_evolution_on_hydrate`] from a
    /// `Prepared`/`Attempting` evolution — *before* its last two fallible reads
    /// (the self-remove schedule restore and the disband-request probe). That
    /// restore hands out one `PendingStateRef` and hangs three things off it:
    /// the origin-commit id, an `AutoPublish` item, and, for a durable
    /// evolution, the row's own `pending_ref`. A later failure quarantines the
    /// group and takes its epoch entry away, so none of the three can ever
    /// resolve through `confirm_published` / `publish_failed`; left behind, the
    /// next hydration attempt restores the same evolution again and the
    /// application drains two publish items and two refs for one signed commit.
    ///
    /// So this undoes exactly the `begin_pending` triple, per ref the epoch
    /// manager still holds for this group: the origin-commit entry, the queued
    /// publish item, and the durable `pending_ref` (reverted the way the
    /// restore's own `begin_pending` failure path reverts it). `forget_group`
    /// then drops both halves of `begin_pending`'s own bookkeeping — the epoch
    /// entry `live_group_ids` filters on and the pending metas that index it.
    ///
    /// That is the complete set. Every other write hydration performs before
    /// that last read is either deliberately durable and independent of
    /// liveness (the transport route index kept pre-validation so inbound
    /// messages still retain for replay — mdk#364, the validated-tree marker,
    /// the pinned sender-ratchet config, and a cleared stranded staged commit
    /// with its re-derived record) or re-derived from durable state by the next
    /// attempt (the leave-request/leaving-group entries, which every attempt
    /// sets or clears, and the epoch entry itself).
    fn discard_hydration_side_effects(&mut self, group_id: &GroupId) {
        let restored_pending = self.epoch_manager.pending_refs_for_group(group_id);
        self.pending_origin_commits
            .retain(|pending, _| !restored_pending.contains(pending));
        self.auto_publish_buf
            .retain(|work| !restored_pending.contains(&work.pending));
        self.queued_intent_by_pending
            .retain(|pending, _| !restored_pending.contains(pending));
        // Same durable revert as `restore_durable_group_evolution_on_hydrate`'s
        // own `begin_pending` failure path.
        if !restored_pending.is_empty()
            && let Some(maintenance) = self.storage.maintenance_storage()
            && let Ok(evolutions) = maintenance.list_group_evolutions_for_group(group_id)
        {
            for mut evolution in evolutions.into_iter().filter(|evolution| {
                evolution
                    .pending_ref
                    .is_some_and(|pending| restored_pending.contains(&pending))
                    && !matches!(
                        &evolution.semantic,
                        cgka_traits::maintenance::GroupEvolutionSemantic::RecoverMembers { .. }
                    )
            }) {
                evolution.pending_ref = None;
                let _ = maintenance.put_group_evolution(&evolution);
            }
        }
        self.epoch_manager.forget_group(group_id);
    }

    fn quarantine_stored_group_on_hydrate(
        &mut self,
        group_id: &GroupId,
        reason: GroupHydrationQuarantineReason,
    ) {
        self.invalidate_deferred_peel_candidate_cache(group_id);
        if let Some(reinitialized) = self.reinitialized_group_ids.as_mut() {
            reinitialized.remove(group_id);
        }
        let reason_tag = hydration_quarantine_reason_tag(reason);
        let group_digest = hydration_quarantine_group_digest(group_id);
        tracing::warn!(
            target: "cgka_engine::hydrate",
            method = "quarantine_stored_group_on_hydrate",
            reason = reason_tag,
            "quarantined stored group during session-open hydration"
        );
        self.audit(AuditEventKind::GroupHydrationQuarantined {
            group_digest,
            reason: reason_tag.to_string(),
        });
        // A quarantined group must not retain an epoch entry or any of the
        // pending-publish lifecycle a partial hydration restored: the
        // cheap-pass seed would otherwise keep it listed in `live_group_ids`
        // while every accessor rejects it (mdk#1161), and the restored
        // lifecycle would double on the next attempt. See
        // `discard_hydration_side_effects`. The quarantine's account adjustment
        // does not depend on this order: it reads the durable halt marker when
        // the in-memory one is gone.
        self.discard_hydration_side_effects(group_id);
        self.enter_hydration_quarantine(group_id, reason);
        self.events_buf
            .push_back(GroupEvent::GroupHydrationQuarantined {
                group_id: group_id.clone(),
                reason,
            });
    }

    /// Stored groups that failed session-open hydration and were skipped so the
    /// rest of the account could open (mdk#151 / #417), paired with the
    /// coarse [`GroupHydrationQuarantineReason`] that classifies why.
    ///
    /// This is the engine-side source of truth for the application's per-group
    /// recovery flow (mdk#426): a quarantined group is not in the live
    /// roster and otherwise vanishes from the account with no explanation. The
    /// contract is enforced on every live surface (mdk#364 / #365):
    /// every accessor that reads durable or MLS group state (`epoch`,
    /// `members`, `group_record`, `group_context`, `admin_pubkeys`,
    /// `app_component`, `feature_status`, the safe-export family, …) returns
    /// `UnknownGroup`; `send` and convergence refuse to run; inbound group
    /// messages are retained durably (`PeelDeferred`) and classified
    /// `Stale { reason: Quarantined }` without touching group state. Retained
    /// input replays automatically after a successful
    /// [`Self::retry_hydrate_quarantined_group`] or an authenticated re-join
    /// welcome (both clear the quarantine). The app reads this list to surface
    /// those groups distinctly from healthy/archived ones and to offer
    /// [`Self::retry_hydrate_quarantined_group`].
    ///
    /// Order is unspecified. The returned reason is a copy; the engine retains
    /// its own entry until a retry succeeds.
    ///
    /// `RewindRestoreFailed` is the exception (mdk#3272): neither a retry nor
    /// a re-join clears it, and the next open restores the group's live state.
    /// It lists its group from the moment the guard records the failure, as
    /// the gates refuse it (see [`Self::quarantined_reason`]).
    pub fn quarantined_groups(&self) -> Vec<(GroupId, GroupHydrationQuarantineReason)> {
        self.quarantined_groups
            .iter()
            .map(|(group_id, reason)| (group_id.clone(), *reason))
            .chain(self.pending_failed_rewinds().map(|group_id| {
                (
                    group_id,
                    GroupHydrationQuarantineReason::RewindRestoreFailed,
                )
            }))
            .collect()
    }

    /// Number of currently quarantined groups without cloning their identities.
    pub fn quarantined_group_count(&self) -> usize {
        self.quarantined_groups.len() + self.pending_failed_rewinds().count()
    }

    /// Failed rewind restores not yet moved into [`Self::quarantined_groups`].
    fn pending_failed_rewinds(&self) -> impl Iterator<Item = GroupId> + '_ {
        self.rewinds
            .pending()
            .into_iter()
            .filter(|group_id| !self.quarantined_groups.contains_key(group_id))
    }

    /// Quarantine lookup for the live data-path gates.
    ///
    /// A group whose committing rewind window failed to restore its live state
    /// reads as quarantined for `RewindRestoreFailed` from the moment the guard
    /// records the failure, before [`Self::quarantine_failed_rewinds`] moves it
    /// into [`Self::quarantined_groups`] (mdk#3272). A panic can unwind past
    /// the call that would move it, and every gate must refuse it all the same.
    pub(crate) fn quarantined_reason(
        &self,
        group_id: &GroupId,
    ) -> Option<GroupHydrationQuarantineReason> {
        self.quarantined_groups.get(group_id).copied().or_else(|| {
            self.rewinds
                .failed(group_id)
                .then_some(GroupHydrationQuarantineReason::RewindRestoreFailed)
        })
    }

    /// Quarantine every group whose committing rewind window failed to restore
    /// its live state since the last call (mdk#3272).
    ///
    /// Such a group's stored state is a retained anchor's, and the guard kept
    /// the snapshot that holds its live state. The quarantine is the hydration
    /// one, with the side effects that brings: no epoch entry, no pending
    /// publish lifecycle, deferred-peel bytes out of the account total, and a
    /// `GroupHydrationQuarantined` event. `RewindRestoreFailed` is sticky:
    /// neither a hydration retry nor a re-join clears it, since both would
    /// build on anchor state that the next open replaces with the kept
    /// snapshot. Called right after every committing window and at the entry
    /// of each path that can run one.
    pub(crate) fn quarantine_failed_rewinds(&mut self) {
        for group_id in self.rewinds.take_failed() {
            self.quarantine_stored_group_on_hydrate(
                &group_id,
                GroupHydrationQuarantineReason::RewindRestoreFailed,
            );
        }
    }

    /// The stored record of `group_id` for an engine path that acts on it.
    ///
    /// Refused with `UnknownGroup` for a quarantined group, whose stored
    /// record is not live state: after a failed rewind restore it is a
    /// retained anchor's (mdk#3272). Engine paths read group records only
    /// through this and [`Self::stored_group_record`]; `clippy.toml` bans
    /// `GroupStorage::get_group` in this crate, and each remaining raw read
    /// allows it with the reason it needs a quarantined group's record.
    pub(crate) fn live_group_record(&self, group_id: &GroupId) -> Result<Group, EngineError> {
        self.live_group_record_in(&self.storage, group_id)
    }

    /// [`Self::live_group_record`] read through `storage`, the handle a
    /// transaction or read snapshot hands its closure.
    pub(crate) fn live_group_record_in(
        &self,
        storage: &S,
        group_id: &GroupId,
    ) -> Result<Group, EngineError> {
        if self.quarantined_reason(group_id).is_some() {
            return Err(EngineError::UnknownGroup(group_id.clone()));
        }
        #[expect(clippy::disallowed_methods, reason = "the gated read itself")]
        let group = storage.get_group(group_id)?;
        Ok(group)
    }

    /// Enforce the documented quarantine contract on a live surface: a
    /// quarantined group is indistinguishable from an unknown one on every
    /// accessor and every send/convergence entry point, so validation-rejected
    /// state can neither leak to the application nor keep evolving out of
    /// band (mdk#364 / #365). Ingest has its own gate that additionally
    /// retains the input for post-repair replay.
    pub(crate) fn ensure_group_live(&self, group_id: &GroupId) -> Result<(), EngineError> {
        if self.quarantined_reason(group_id).is_some() {
            return Err(EngineError::UnknownGroup(group_id.clone()));
        }
        // Seeded-but-unhydrated groups fail closed with the retryable variant
        // (mdk#1161): full hydration has not validated this group yet, so no
        // accessor, send, or convergence path may treat it as live. `&mut`
        // entry points call [`Self::ensure_hydrated`] first to promote the
        // group instead of failing.
        if self.unhydrated_groups.contains(group_id) {
            return Err(EngineError::GroupNotHydrated(group_id.clone()));
        }
        Ok(())
    }

    /// The engine's liveness check for a group-scoped record kept above the
    /// engine: `UnknownGroup` for a quarantined group, the retryable
    /// `GroupNotHydrated` for a seeded-but-unhydrated one. A layer that stores
    /// such a record calls this before touching it, so only the engine
    /// decides whether a group is live (mdk#2602).
    pub fn check_group_live(&self, group_id: &GroupId) -> Result<(), EngineError> {
        self.ensure_group_live(group_id)
    }

    /// Run full per-group hydration for a group the session-open cheap pass
    /// only seeded (mdk#1161). No-op for live, quarantined, disbanded, or
    /// unknown groups — callers keep their existing handling for those.
    ///
    /// On success the group is promoted to live: its recovery events
    /// (`PendingCommitRecovered`, leave-request restore) and convergence
    /// scheduling fire now. On failure the group moves to the quarantine
    /// surface exactly as an open-time hydration failure would, and the
    /// caller observes `UnknownGroup` — the same view a quarantined group
    /// has always presented.
    pub fn ensure_hydrated(&mut self, group_id: &GroupId) -> Result<(), EngineError> {
        // Settle any failed rewind restore first, so a path that starts here
        // sees the group quarantined with the side effects that brings, even
        // after a panic unwound past the call that would have (mdk#3272).
        self.quarantine_failed_rewinds();
        if !self.unhydrated_groups.contains(group_id) {
            if !self.deferred_reinit_welcome_ids.is_empty()
                && self.has_reinit_tombstone(group_id).unwrap_or(false)
                && self.reevaluate_deferred_reinit_welcomes(group_id).is_err()
            {
                tracing::debug!(
                    target: "cgka_engine::hydrate",
                    method = "ensure_hydrated",
                    error_kind = "reevaluate_deferred_reinit_welcomes_failed",
                    "reinitialized predecessor deferred ReInit Welcome retry failed cleanly; retained for retry"
                );
            }
            return Ok(());
        }
        self.unhydrated_groups.remove(group_id);
        // Retract the provisional seed so full hydration derives the real
        // epoch entry from the same entry-absent conditions the open-time
        // loop always had. The record's epoch mirror is projected forward
        // over a pending evolution, so leaving the seed in place would hand
        // `restore_pending` a wrong `begin_pending` base.
        self.epoch_manager.clear_group_state(group_id);
        match self.hydrate_one_stored_group(group_id) {
            Ok(_epoch) => {
                self.route_backfill_pending.remove(group_id);
                if !self.deferred_reinit_welcome_ids.is_empty()
                    && self.reevaluate_deferred_reinit_welcomes(group_id).is_err()
                {
                    tracing::debug!(
                        target: "cgka_engine::hydrate",
                        method = "ensure_hydrated",
                        error_kind = "reevaluate_deferred_reinit_welcomes_failed",
                        "per-group deferred ReInit Welcome retry failed cleanly; retained for retry"
                    );
                }
                Ok(())
            }
            Err(reason) => {
                self.route_backfill_pending.remove(group_id);
                self.quarantine_stored_group_on_hydrate(group_id, reason);
                Err(EngineError::UnknownGroup(group_id.clone()))
            }
        }
    }

    /// Group ids still awaiting full hydration, route-backfill-pending groups
    /// first (they also block trust in routing-index misses, so a background
    /// pipeline should clear them earliest).
    pub fn unhydrated_group_ids(&self) -> Vec<GroupId> {
        let mut ids: Vec<GroupId> = self
            .route_backfill_pending
            .iter()
            .filter(|group_id| self.unhydrated_groups.contains(*group_id))
            .cloned()
            .collect();
        ids.extend(
            self.unhydrated_groups
                .iter()
                .filter(|group_id| !self.route_backfill_pending.contains(*group_id))
                .cloned(),
        );
        ids
    }

    /// Whether any durable deferred `ReInit` Welcome awaits re-evaluation.
    pub fn has_pending_deferred_reinit_welcomes(&self) -> bool {
        !self.deferred_reinit_welcome_ids.is_empty()
    }

    /// Re-attempt hydration of a single quarantined group.
    ///
    /// This is the non-destructive, user-initiated recovery path for a
    /// transiently-bad group — e.g. a partial DB restore that has since been
    /// completed, or storage that was unreadable at session open but is now
    /// available. It re-runs the exact same per-group hydration the session
    /// performs at open ([`Self::hydrate_one_stored_group`]), which only reads
    /// stored state and, at most, clears a stranded non-removal pending commit
    /// (the same crash-recovery already performed at open). It never edits the
    /// encrypted DB, never re-joins, and never discards a group's local
    /// history.
    ///
    /// Returns:
    /// - `Ok(true)` — the group hydrated successfully; it is removed from the
    ///   quarantine list, dropped from [`Self::quarantined_groups`], and is now
    ///   a live group (`epoch`/`members` resolve). A `GroupHydrationRecovered`
    ///   event is queued for the application to refresh its projection.
    /// - `Ok(false)` — the group is still unhealthy. It stays quarantined; the
    ///   stored reason is refreshed to the latest classification so the UI can
    ///   show whether the failure mode changed.
    ///
    /// **Errors.** `UnknownGroup` if the id is not currently quarantined (the
    /// app should only call this for ids returned by
    /// [`Self::quarantined_groups`]).
    ///
    /// Whether and when to retry — automatically on reconnect, on a timer, or
    /// only on explicit user action — is a product decision left to the
    /// application; the engine only exposes the mechanism.
    pub fn retry_hydrate_quarantined_group(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        self.quarantine_failed_rewinds();
        match self.quarantined_groups.get(group_id) {
            None => return Err(EngineError::UnknownGroup(group_id.clone())),
            // Hydration would read the anchor state the failed restore left
            // behind and could pass; only the next open, which restores the
            // kept snapshot first, clears this reason (mdk#3272).
            Some(GroupHydrationQuarantineReason::RewindRestoreFailed) => {
                tracing::warn!(
                    target: "cgka_engine::hydrate",
                    method = "retry_hydrate_quarantined_group",
                    reason = "rewind_restore_failed",
                    "retry refused until the next open restores the live state"
                );
                return Ok(false);
            }
            Some(_) => {}
        }
        match self.hydrate_one_stored_group(group_id) {
            Ok(recovered_epoch) => {
                self.leave_hydration_quarantine(group_id);
                let reason_tag = "recovered";
                let group_digest = hydration_quarantine_group_digest(group_id);
                tracing::info!(
                    target: "cgka_engine::hydrate",
                    method = "retry_hydrate_quarantined_group",
                    outcome = reason_tag,
                    "recovered a quarantined stored group on retry"
                );
                self.audit(AuditEventKind::GroupHydrationRecovered { group_digest });
                // `recovered_epoch` is the epoch hydration just established and
                // wrote through to storage + epoch_manager (set_stable). Use it
                // directly rather than a second storage.get_group() that could
                // fail and silently emit epoch 0 (mdk#441 finding 3).
                self.events_buf
                    .push_back(GroupEvent::GroupHydrationRecovered {
                        group_id: group_id.clone(),
                        recovered_epoch,
                    });
                // Inbound messages that arrived while the group was
                // quarantined were retained as PeelDeferred. Schedule the
                // group so the application's convergence drain replays them
                // now that the group is live again.
                self.schedule_pending_convergence_group(group_id);
                if !self.deferred_reinit_welcome_ids.is_empty()
                    && self.reevaluate_deferred_reinit_welcomes(group_id).is_err()
                {
                    tracing::debug!(
                        target: "cgka_engine::hydrate",
                        method = "retry_hydrate_quarantined_group",
                        error_kind = "reevaluate_deferred_reinit_welcomes_failed",
                        "per-group deferred ReInit Welcome retry failed cleanly; retained for retry"
                    );
                }
                Ok(true)
            }
            Err(reason) => {
                // Still unhealthy. Keep it quarantined, but refresh the stored
                // reason so the UI reflects the current failure mode. Do not
                // re-emit a quarantine event — the group was never live.
                let reason_tag = hydration_quarantine_reason_tag(reason);
                tracing::warn!(
                    target: "cgka_engine::hydrate",
                    method = "retry_hydrate_quarantined_group",
                    reason = reason_tag,
                    "retry did not recover the quarantined stored group"
                );
                // Hydration may already have written an epoch entry and
                // restored a pending publish before a later fallible step
                // failed; a quarantined group must hold neither. See
                // `discard_hydration_side_effects`.
                // `quarantine_stored_group_on_hydrate` would do this too, but
                // also re-emits the quarantine event this arm suppresses.
                self.discard_hydration_side_effects(group_id);
                self.enter_hydration_quarantine(group_id, reason);
                Ok(false)
            }
        }
    }

    pub(crate) fn convergence_now(&self) -> ConvergenceTime {
        self.convergence_clock.now()
    }

    pub(crate) fn convergence_now_ms(&self) -> u64 {
        self.convergence_now().monotonic_ms
    }

    /// Whole milliseconds on the monotonic clock since `started`, an earlier
    /// reading of it.
    pub(crate) fn elapsed_ms_since(&self, started: Duration) -> u64 {
        self.monotonic
            .elapsed()
            .saturating_sub(started)
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX)
    }

    /// Aggregate, privacy-safe snapshot of engine diagnostic telemetry.
    ///
    /// Currently the post-settle reorg counters and histograms used for
    /// quiescence tuning (`docs/marmot-architecture/relay-delivery-telemetry.md`
    /// §"Validation: post-settle reorg rate"). Carries only counts and
    /// millisecond/commit buckets — no group ids, epochs, or branch ids. Like
    /// `drain_events`, it is read-only and never feeds convergence.
    pub fn engine_metrics(&self) -> crate::engine_metrics::EngineMetricsSnapshot {
        tracing::trace!(
            target: "cgka_engine::engine_metrics",
            method = "engine_metrics",
            "snapshotting engine metrics"
        );
        self.engine_metrics.snapshot()
    }

    /// Emit an audit-log event with no group attribution.
    pub(crate) fn audit(&self, kind: AuditEventKind) {
        self.audit_with_context(None, None, kind);
    }

    /// Emit an audit-log event attributed to a specific group.
    pub(crate) fn audit_group(&self, group_id: &GroupId, kind: AuditEventKind) {
        self.audit_with_context(Some(group_id), None, kind);
    }

    pub(crate) fn audit_group_with_context(
        &self,
        group_id: &GroupId,
        context: AuditEventContext,
        kind: AuditEventKind,
    ) {
        self.audit_with_context(Some(group_id), Some(context), kind);
    }

    pub(crate) fn audit_with_context(
        &self,
        group_id: Option<&GroupId>,
        context: Option<AuditEventContext>,
        kind: AuditEventKind,
    ) {
        if !self.recorder.is_enabled() {
            return;
        }
        // Fall back to the in-flight operation's context so secondary rows
        // emitted via the context-less `audit`/`audit_group` helpers still
        // carry the operation's `human_action`. An explicit context always wins.
        let context = context.or_else(|| self.current_audit_context.clone());
        let mut record = AuditRecord::new(
            group_id.map(|group_id| hex::encode(group_id.as_slice())),
            kind,
        );
        record.context = context;
        if matches!(&record.kind, AuditEventKind::MessageStateChanged { .. }) {
            // A helper's successful write may still belong to a caller's outer
            // transaction or savepoint. Capture provenance now, but let storage
            // release the observation only after the owning unit commits. The
            // recorder assigns its envelope/sequence at that later append.
            let recorder = Arc::clone(&self.recorder);
            self.storage
                .after_commit(Box::new(move || recorder.record(record)));
        } else {
            self.recorder.record(record);
        }
    }

    /// Override the deferred-peel retry budget (mdk#339). Rows that
    /// exceed it without ever peeling are resource-refused and released.
    /// Exposed so tests can exhaust the budget
    /// quickly; production uses the default.
    pub fn set_deferred_peel_retry_budget(&mut self, budget: u32) {
        self.deferred_peel_retry_budget = budget.max(1);
    }

    /// Override the durable deferred-peel residence budget. Production uses
    /// the conservative default; tests use this to advance expiry without
    /// sleeping.
    pub fn set_deferred_peel_residence_ms(&mut self, residence_ms: u64) {
        self.deferred_peel_residence_ms = residence_ms.max(1);
    }

    #[doc(hidden)]
    pub fn set_foreground_deferred_peel_budget(&mut self, budget_ms: u64, rows: usize) {
        self.foreground_deferred_peel_budget_ms = budget_ms.max(1);
        self.foreground_deferred_peel_rows = rows.max(1);
    }

    pub(crate) fn next_audit_operation_id(&mut self) -> String {
        let id = self.audit_operation_counter;
        self.audit_operation_counter = self.audit_operation_counter.wrapping_add(1);
        format!("op-{id}")
    }

    pub fn audit_engine_context(&self) {
        self.audit(AuditEventKind::EngineContext {
            context: self.audit_engine_context_snapshot(),
        });
    }

    pub(crate) fn audit_engine_context_snapshot(&self) -> AuditEngineContext {
        AuditEngineContext {
            ciphersuite: Some(u16::from(self.ciphersuite)),
            max_past_epochs: Some(self.max_past_epochs as u64),
            convergence_max_rewind_commits: Some(
                self.convergence_policy.convergence.max_rewind_commits,
            ),
            supported_app_component_count: Some(self.supported_app_components.ids.len() as u64),
            feature_count: Some(self.registry.iter().count() as u64),
        }
    }

    pub(crate) fn audit_group_context_snapshot(
        &self,
        group_id: &GroupId,
    ) -> Option<AuditGroupContext> {
        let group = self.live_group_record(group_id).ok()?;
        Some(AuditGroupContext {
            epoch: Some(group.epoch.0),
            member_count: Some(group.members.len() as u64),
            required_app_component_count: Some(
                group.required_capabilities.app_components.ids.len() as u64,
            ),
            admin_count: self
                .admin_pubkeys(group_id)
                .ok()
                .map(|admins| admins.len() as u64),
            convergence_max_rewind_commits: Some(
                self.convergence_policy.convergence.max_rewind_commits,
            ),
            // `admin_pubkeys` above just cached the group's OpenMLS state, so
            // this reads the cached copy.
            ciphersuite: self
                .with_mls_group(group_id, |group| Ok(u16::from(group.ciphersuite())))
                .ok(),
        })
    }

    pub(crate) fn audit_group_context(&self, group_id: &GroupId, reason: &str) {
        if let Some(context) = self.audit_group_context_snapshot(group_id) {
            self.audit_group(
                group_id,
                AuditEventKind::GroupContext {
                    reason: reason.to_string(),
                    context,
                },
            );
        }
    }

    /// Record the origin-commit storage id of a freshly staged pending
    /// publish. `do_confirm_published` reads it to mark the sent commit row
    /// `Processed` and key its own-commit checkpoint; `do_publish_failed`
    /// drops it again.
    pub(crate) fn track_pending_origin_commit(
        &mut self,
        pending: PendingStateRef,
        origin_commit_id: MessageId,
    ) {
        self.pending_origin_commits
            .insert(pending, origin_commit_id);
    }

    /// Read the origin-commit storage id for a pending entry **without**
    /// consuming it. `do_confirm_published` needs this id inside its durable
    /// transaction, but the entry must survive until the transaction has
    /// committed so a rolled-back, retried confirm sees the same state.
    pub(crate) fn peek_pending_origin_commit(&self, pending: PendingStateRef) -> Option<MessageId> {
        self.pending_origin_commits.get(&pending).cloned()
    }

    /// Consume the pending entry after its publish lifecycle resolved
    /// (confirmed or failed).
    pub(crate) fn take_pending_origin_commit(
        &mut self,
        pending: PendingStateRef,
    ) -> Option<MessageId> {
        self.pending_origin_commits.remove(&pending)
    }

    /// Arm a [`crate::pending_commit_guard::PendingCommitCleanupGuard`] bound to
    /// this engine's storage and unfinished-cleanup tracker.
    pub(crate) fn arm_pending_commit_guard(
        &self,
        group_id: GroupId,
    ) -> crate::pending_commit_guard::PendingCommitCleanupGuard<S> {
        crate::pending_commit_guard::PendingCommitCleanupGuard::arm(
            Arc::clone(&self.storage),
            self.unfinished_staging_cleanups.clone(),
            group_id,
        )
    }

    /// Resume any OpenMLS pending-commit / stored-proposal cleanup that an
    /// earlier [`crate::pending_commit_guard::PendingCommitCleanupGuard::drop`]
    /// could not finish due to a transient storage fault.
    ///
    /// Fast-paths when no cleanup is pending for `group_id`. If the retry
    /// transaction fails again, ownership stays recorded for a later attempt.
    pub(crate) fn resume_unfinished_staging_cleanup(
        &mut self,
        group_id: &GroupId,
    ) -> Result<(), EngineError> {
        let Some(proposal_refs) = self.unfinished_staging_cleanups.pending_refs(group_id) else {
            return Ok(());
        };
        if !self
            .epoch_manager
            .state(group_id)
            .is_none_or(cgka_traits::engine_state::EpochState::is_stable)
        {
            return Ok(());
        }
        crate::pending_commit_guard::cleanup_staged_commit_and_proposals(
            self.storage.as_ref(),
            group_id,
            &proposal_refs,
        )?;
        self.unfinished_staging_cleanups.clear(group_id);
        self.mls_group_cache.forget_group(group_id);
        Ok(())
    }

    /// Drop every runtime shadow-state cache and routing entry for one group
    /// without altering epoch metadata, quarantine flags, or queued events.
    pub(crate) fn clear_group_runtime_shadow_state(&mut self, group_id: &GroupId) {
        self.mls_group_cache.forget_group(group_id);
        self.transport_group_id_index
            .retain(|_, mapped_group| mapped_group != group_id);
        self.route_backfill_pending.remove(group_id);
        self.pending_convergence_groups.remove(group_id);
        self.pending_confirmation_replays.remove(group_id);
        self.unfinished_staging_cleanups.clear(group_id);
        self.leaving_groups.remove(group_id);
        self.leave_requests.remove(group_id);
        self.valid_proposal_groups.remove(group_id);
        self.drop_self_remove_auto_commit_schedules_for_group(group_id);
        self.invalidate_deferred_peel_candidate_cache(group_id);
        self.deferred_peel.remove(group_id);
        self.engine_metrics.forget_group(group_id);
        self.queued_intent_by_message
            .retain(|_, (queued_group, _)| queued_group != group_id);
        self.queued_intent_by_pending
            .retain(|_, (queued_group, _)| queued_group != group_id);
        self.host_change_by_pending
            .retain(|_, (queued_group, _)| queued_group != group_id);
    }

    /// Reset this group on this account-device without network
    /// traffic. Storage commits the deletion before any in-memory state changes.
    pub fn forget_group_local(&mut self, group_id: &GroupId) -> Result<bool, EngineError> {
        self.forget_group_chain_local(group_id, &[])
    }

    /// Reset a group and any extra wiped lineage hops on this account-device in
    /// one durable wipe, collecting and scrubbing in-memory engine state for all
    /// hops after a single storage commit so no follow-up per-hop failure can
    /// strand state. Callers must ensure `StorageProvider::forget_group_local`
    /// atomically wipes every hop in `extra_wiped_hops` (as `storage-sqlite`
    /// does for stitched `app_group_reinit_continuity` chains).
    pub fn forget_group_chain_local(
        &mut self,
        primary_group_id: &GroupId,
        extra_wiped_hops: &[GroupId],
    ) -> Result<bool, EngineError> {
        let mut all_hops = Vec::with_capacity(1 + extra_wiped_hops.len());
        all_hops.push(primary_group_id.clone());
        for hop in extra_wiped_hops {
            if !all_hops.contains(hop) {
                all_hops.push(hop.clone());
            }
        }
        let mut pending = HashSet::new();
        let mut routes = HashSet::new();
        for hop in &all_hops {
            pending.extend(self.epoch_manager.pending_refs_for_group(hop));
            routes.extend(
                self.transport_group_id_index
                    .iter()
                    .filter(|(_, mapped)| *mapped == hop)
                    .map(|(route, _)| route.clone()),
            );
        }
        // Raise `reset_at` to at least the newest retained `0x8014` wrap key
        // timestamp so every existing wrap key is invalidated for the forgotten
        // group. A subsequent fresh KP clamps its wrap key to `cutoff + 1`, so
        // rapid back-to-back forgets can advance `reset_at` up to 1s ahead of
        // wall time (rejecting same-second legacy Welcomes for that group).
        let max_existing_wrap = self
            .storage
            .list_welcome_wrap_keys()?
            .into_iter()
            .map(|k| k.created_at.0)
            .max()
            .unwrap_or(0);
        let reset_at = cgka_traits::Timestamp(self.wall_clock.now().0.max(max_existing_wrap));
        let changed = self
            .storage
            .forget_group_local(primary_group_id, reset_at)?;
        for hop in &all_hops {
            self.epoch_manager.forget_group(hop);
            self.unhydrated_groups.remove(hop);
            self.quarantined_groups.remove(hop);
            if let Some(guards) = self.reinit_guard_groups.as_mut() {
                guards.remove(hop);
            }
            if let Some(reinitialized) = self.reinitialized_group_ids.as_mut() {
                reinitialized.remove(hop);
            }
            self.rewinds.forget(hop);
        }
        // Recompute the account byte budget lazily from the remaining durable rows.
        self.deferred_peel_account = Default::default();
        for hop in &all_hops {
            self.clear_group_runtime_shadow_state(hop);
        }
        self.pending_origin_commits
            .retain(|reference, _| !pending.contains(reference));
        self.auto_publish_buf
            .retain(|work| !pending.contains(&work.pending));
        self.auto_proposal_buf.retain(|message| {
            !matches!(&message.envelope,
            cgka_traits::TransportEnvelope::GroupMessage { transport_group_id }
                if routes.contains(transport_group_id)
                    || all_hops.iter().any(|hop| transport_group_id == hop.as_slice()))
        });
        self.events_buf.retain(|event| match event {
            GroupEvent::LocalGroupCopyTerminated {
                group_id: group, ..
            }
            | GroupEvent::LocalGroupCopyRestored { group_id: group }
            | GroupEvent::QueuedIntentRefused {
                group_id: group, ..
            }
            | GroupEvent::GroupChangeNotDelivered {
                group_id: group, ..
            }
            | GroupEvent::GroupMemberLeavesRemoved {
                group_id: group, ..
            }
            | GroupEvent::GroupCreated { group_id: group }
            | GroupEvent::GroupJoined {
                group_id: group, ..
            }
            | GroupEvent::TransportObjectResourceRefused {
                group_id: group, ..
            }
            | GroupEvent::MessageReceived {
                group_id: group, ..
            }
            | GroupEvent::AppMessageInvalidated {
                group_id: group, ..
            }
            | GroupEvent::GroupStateChanged {
                group_id: group, ..
            }
            | GroupEvent::GroupHydrationQuarantined {
                group_id: group, ..
            }
            | GroupEvent::EpochChanged {
                group_id: group, ..
            }
            | GroupEvent::CommitRolledBack {
                group_id: group, ..
            }
            | GroupEvent::GroupStateInvalidated {
                group_id: group, ..
            }
            | GroupEvent::GroupStateRevalidated {
                group_id: group, ..
            }
            | GroupEvent::GroupUnrecoverable { group_id: group }
            | GroupEvent::PendingCommitRecovered {
                group_id: group, ..
            }
            | GroupEvent::GroupHydrationRecovered {
                group_id: group, ..
            } => !all_hops.contains(group),
        });
        // SQLite already dropped every wiped hop's ReInit offers inside the forget
        // transaction; this sweep covers other providers. The wipe has
        // committed, so the sweep is best-effort: a failing scan must not
        // report a failed forget that already happened. An offer it leaves
        // names a group this device no longer holds.
        for hop in &all_hops {
            if crate::reinit::delete_local_reinit_offers_for_group(self.storage.as_ref(), hop)
                .is_err()
            {
                tracing::warn!(
                    target: "cgka_engine::engine",
                    method = "forget_group_chain_local",
                    error_kind = "delete_local_reinit_offers_failed",
                    "reinit offer sweep after a committed forget failed"
                );
            }
        }
        Ok(changed)
    }

    /// Return the Marmot group metadata mirrored from signed MLS group state.
    ///
    /// App surfaces use this for projections such as group profile components
    /// without reaching into OpenMLS internals.
    pub fn group_record(&self, group_id: &GroupId) -> Result<Group, EngineError> {
        self.ensure_group_live(group_id)?;
        let mut group = self.live_group_record(group_id)?;
        if let Some(tomb) = group.reinitialized.take() {
            group.reinitialized = Some(tomb.without_secrets());
        }
        Ok(group)
    }

    /// The undecryptable transport objects this device retained for a group
    /// while stuck at its current epoch, up to `limit`, with the group's
    /// deferral lineage.
    ///
    /// Live ingest reports each deferral to the process that ingested it. This
    /// lets a later process rebuild the same evidence from the durable
    /// `PeelDeferred` rows, for example after a notification wake retained
    /// them without tracking stalls. Rows deferred at another epoch, rows
    /// whose payload is not a raw transport object, and rows older than this
    /// copy's Welcome (`Group::transport_message_predates_local_copy`, the
    /// filter live detection applies) are skipped before `limit` counts. The
    /// lineage scan runs only when at least one row qualifies.
    pub fn deferred_stall_evidence(
        &mut self,
        group_id: &GroupId,
        limit: usize,
    ) -> Result<cgka_traits::DeferredStallEvidence, EngineError> {
        self.deferred_stall_evidence_in_range(group_id, None, limit)
    }

    /// [`Self::deferred_stall_evidence`] including rows whose arrival epoch
    /// falls in `min_epoch..=group.epoch`, used when an active epoch-gap
    /// obligation advances partially and must decide whether to hand off to
    /// the new tip epoch without carrying ancient pre-stall rows forever.
    pub fn deferred_stall_evidence_since(
        &mut self,
        group_id: &GroupId,
        min_epoch: EpochId,
        limit: usize,
    ) -> Result<cgka_traits::DeferredStallEvidence, EngineError> {
        self.deferred_stall_evidence_in_range(group_id, Some(min_epoch), limit)
    }

    fn deferred_stall_evidence_in_range(
        &mut self,
        group_id: &GroupId,
        min_epoch: Option<EpochId>,
        limit: usize,
    ) -> Result<cgka_traits::DeferredStallEvidence, EngineError> {
        self.ensure_group_live(group_id)?;
        let group = self.live_group_record(group_id)?;
        let epoch = group.epoch;
        let lower = min_epoch.unwrap_or(epoch);
        let mut rows = Vec::new();
        if limit > 0 {
            for metadata in self.storage.list_deferred_message_metadata(group_id)? {
                if metadata.epoch < lower || metadata.epoch > epoch {
                    continue;
                }
                // A retired row may disappear between listing and reading.
                // Other read failures cannot certify a below-threshold sample.
                let record = match self.storage.get_message(&metadata.id) {
                    Ok(record) => record,
                    Err(StorageError::NotFound) => continue,
                    Err(error) => return Err(error.into()),
                };
                let Ok(cgka_traits::message::StoredMessagePayload::RawTransport(message)) =
                    cgka_traits::message::StoredMessagePayload::decode(&record.payload)
                else {
                    continue;
                };
                if group.transport_message_predates_local_copy(message.timestamp) {
                    continue;
                }
                rows.push(cgka_traits::DeferredStallRow {
                    message_id: metadata.id,
                    transport_timestamp: message.timestamp,
                });
                if rows.len() >= limit {
                    break;
                }
            }
        }
        let lineage = if rows.is_empty() {
            cgka_traits::ingest::DeferralLineage::Uncontested
        } else {
            self.deferral_lineage(group_id)?
        };
        Ok(cgka_traits::DeferredStallEvidence {
            epoch,
            lineage,
            rows,
        })
    }

    /// Profile selected for newly emitted KeyPackages and newly created groups.
    pub fn new_protocol_profile(&self) -> ProtocolProfile {
        self.new_protocol_profile
    }

    /// Return the stored outbound welcome for `id` along with its group.
    ///
    /// Founding Welcomes are persisted at canonical creation and invite
    /// Welcomes are promoted when their Add commit confirms, both as
    /// delivery-aware `OutboundWelcome` records. Historical `Sent`
    /// raw-transport Welcome records remain directly re-deliverable by a known
    /// id for compatibility, but are not rediscovered as outstanding after an
    /// upgrade because older versions did not persist acknowledgement
    /// completion (mdk#352).
    pub fn stored_sent_welcome(
        &self,
        id: &MessageId,
    ) -> Result<(GroupId, TransportMessage), EngineError> {
        let record = self.storage.get_message(id)?;
        self.ensure_group_live(&record.group_id)?;
        if record.state != MessageState::Sent {
            return Err(EngineError::Backend(
                "stored message is not an outbound sent record".into(),
            ));
        }
        let payload = StoredMessagePayload::decode(&record.payload)
            .map_err(|e| EngineError::Backend(format!("stored payload decode: {e}")))?;
        if self.welcome_origin_state(&record.group_id, &payload)? != MessageState::Processed {
            return Err(EngineError::Backend(
                "stored Welcome origin is not canonical".into(),
            ));
        }
        let message = match &payload {
            StoredMessagePayload::OutboundWelcome { message, .. } => Some(message),
            // `RawTransport` is the explicit legacy representation used before
            // delivery-aware and staged Welcome variants existed. New invite
            // paths never use it while a commit is unconfirmed.
            StoredMessagePayload::RawTransport(message) => Some(message),
            StoredMessagePayload::StagedInviteWelcome { .. }
            | StoredMessagePayload::OpenMlsWire(_)
            | StoredMessagePayload::SignedOpenMlsWire { .. }
            | StoredMessagePayload::OwnCommitWire { .. }
            | StoredMessagePayload::StagedSiblingWelcome { .. }
            | StoredMessagePayload::OutboundSiblingWelcome { .. }
            | StoredMessagePayload::UnsealedWelcome { .. } => None,
        }
        .ok_or_else(|| {
            EngineError::Backend(
                "stored message is not an outbound Welcome transport record".into(),
            )
        })?;
        if !matches!(message.envelope, TransportEnvelope::Welcome { .. }) {
            return Err(EngineError::Backend(
                "stored message is not a welcome".into(),
            ));
        }
        Ok((record.group_id.clone(), message.clone()))
    }

    /// Whether `id` names a Welcome still staged with its unconfirmed invite
    /// commit (mdk#2726). Such a Welcome must not be published: it becomes
    /// deliverable only when the commit confirms and promotes it, and is
    /// retired if the commit rolls back. A missing row is not staged, so a
    /// caller publishing an artifact this engine never retained behaves as
    /// before.
    pub fn sent_welcome_awaits_commit(&self, id: &MessageId) -> Result<bool, EngineError> {
        let record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(cgka_traits::storage::StorageError::NotFound) => return Ok(false),
            Err(error) => return Err(EngineError::Storage(error)),
        };
        let payload = StoredMessagePayload::decode(&record.payload).ok();
        let live = self.ensure_group_live(&record.group_id).is_ok();
        let origin = if record.state == MessageState::Sent && live {
            match payload.as_ref() {
                Some(payload) => self.welcome_origin_state(&record.group_id, payload)?,
                None => MessageState::Processed,
            }
        } else {
            MessageState::Processed
        };
        Ok(Self::sent_welcome_awaits_commit_from_record(
            &record,
            payload.as_ref(),
            live,
            origin,
        ))
    }

    fn sent_welcome_awaits_commit_from_record(
        record: &MessageRecord,
        payload: Option<&StoredMessagePayload>,
        live: bool,
        origin: MessageState,
    ) -> bool {
        record.state == MessageState::Sent
            && (payload.is_none()
                || !live
                || origin != MessageState::Processed
                || matches!(
                    payload,
                    Some(StoredMessagePayload::StagedInviteWelcome { .. })
                ))
    }

    /// Return every retained outbound Welcome whose delivery policy has not
    /// yet been acknowledged.
    ///
    /// Founding creation and existing-group invite confirmation persist
    /// delivery-aware `OutboundWelcome` records in the same transaction that
    /// makes their group state canonical. This scan is therefore the
    /// authoritative cold-restart recovery index even if a higher-layer
    /// pending-delivery projection was not written before process termination.
    /// Historical raw `Sent` Welcome rows are deliberately excluded because
    /// their acknowledgement state is unknowable.
    pub fn outstanding_sent_welcomes(
        &self,
    ) -> Result<Vec<(GroupId, TransportMessage)>, EngineError> {
        Ok(self.scan_outbound_welcomes(WelcomeScan::Strict)?.owed)
    }

    /// [`Self::outstanding_sent_welcomes`], plus the ids of Welcomes still
    /// staged with their commits, from the same pass. A restart uses it to
    /// deliver what is owed and to watch what may become owed.
    pub fn outbound_welcome_work(&self) -> Result<OutboundWelcomeWork, EngineError> {
        self.scan_outbound_welcomes(WelcomeScan::RetryUnread)
    }

    fn scan_outbound_welcomes(
        &self,
        scan: WelcomeScan,
    ) -> Result<OutboundWelcomeWork, EngineError> {
        let mut work = OutboundWelcomeWork::default();
        for group_id in self.storage.list_groups()? {
            if self.ensure_group_live(&group_id).is_err() {
                work.unread_groups.push(group_id);
                continue;
            }
            let (owed, staged) = (work.owed.len(), work.staged.len());
            if let Err(error) = self.read_outbound_welcome_work(&group_id, &mut work) {
                if matches!(scan, WelcomeScan::Strict) {
                    return Err(error);
                }
                work.owed.truncate(owed);
                work.staged.truncate(staged);
                work.unread_groups.push(group_id);
                tracing::warn!(
                    target: "cgka_engine::engine",
                    method = "scan_outbound_welcomes",
                    error_kind = error.privacy_safe_kind(),
                    "group Welcome read failed"
                );
            }
        }
        Ok(work)
    }

    /// Every live group's founding Welcomes still owed and not sealed yet: a
    /// create whose session stopped, or failed to seal, before binding them.
    /// Staged and legacy-create Welcomes are left out: their Commit's first
    /// fanout binds them, or they roll back with it.
    /// The flag reports whether a live group's rows could not be read.
    pub fn unsealed_owed_welcomes(
        &self,
    ) -> Result<(Vec<cgka_traits::engine::OutboundWelcome>, bool), EngineError> {
        let (welcomes, unread) = self.unsealed_owed_welcomes_with_refs()?;
        Ok((welcomes.into_iter().map(|(w, _)| w).collect(), unread))
    }

    /// Every unsealed owed Welcome for `group_id`, paired with its optional
    /// pending external ratchet-tree reference.
    pub fn unsealed_owed_welcomes_with_refs_for_group(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<UnsealedOwedWelcome>, EngineError> {
        self.ensure_group_live(group_id)?;
        self.unsealed_owed_welcomes_with_refs_for_live_group(group_id)
    }

    fn unsealed_owed_welcomes_with_refs_for_live_group(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<UnsealedOwedWelcome>, EngineError> {
        let mut welcomes = Vec::new();
        self.visit_group_welcome_records(group_id, &[MessageState::Sent], |_, _, payload| {
            if let StoredMessagePayload::UnsealedWelcome {
                welcome,
                origin: UnsealedWelcomeOrigin::Founding | UnsealedWelcomeOrigin::ConfirmedCommit(_),
                ratchet_tree_pending,
                ..
            } = payload
            {
                welcomes.push((welcome, ratchet_tree_pending));
            }
            Ok(())
        })?;
        Ok(welcomes)
    }

    /// Every unsealed owed Welcome across all live groups, paired with its
    /// optional pending external ratchet-tree reference.
    pub fn unsealed_owed_welcomes_with_refs(
        &self,
    ) -> Result<(Vec<UnsealedOwedWelcome>, bool), EngineError> {
        let mut welcomes = Vec::new();
        let mut unread = false;
        for group_id in self.storage.list_groups()? {
            if self.ensure_group_live(&group_id).is_err() {
                continue;
            }
            match self.unsealed_owed_welcomes_with_refs_for_live_group(&group_id) {
                Ok(group_welcomes) => welcomes.extend(group_welcomes),
                Err(error) => {
                    tracing::warn!(
                        target: "cgka_engine::engine",
                        method = "unsealed_owed_welcomes",
                        error_kind = error.privacy_safe_kind(),
                        "group unsealed Welcome read failed"
                    );
                    unread = true;
                }
            }
        }
        Ok((welcomes, unread))
    }

    /// [`Self::outbound_welcome_work`] for one group, or `None` while the
    /// group is not live.
    pub fn outbound_welcome_work_in(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<OutboundWelcomeWork>, EngineError> {
        if self.ensure_group_live(group_id).is_err() {
            return Ok(None);
        }
        let mut work = OutboundWelcomeWork::default();
        self.read_outbound_welcome_work(group_id, &mut work)?;
        Ok(Some(work))
    }

    fn read_outbound_welcome_work(
        &self,
        group_id: &GroupId,
        work: &mut OutboundWelcomeWork,
    ) -> Result<(), EngineError> {
        self.visit_group_welcome_records(group_id, &[MessageState::Sent], |id, _, payload| {
            let origin_state = self.welcome_origin_state(group_id, &payload)?;
            match payload {
                StoredMessagePayload::OutboundWelcome { message, .. }
                    if matches!(message.envelope, TransportEnvelope::Welcome { .. }) =>
                {
                    match origin_state {
                        MessageState::Processed => work.owed.push((group_id.clone(), message)),
                        MessageState::EpochInvalidated | MessageState::Failed => {}
                        _ => work.staged.push(id),
                    }
                }
                StoredMessagePayload::StagedInviteWelcome { .. } => work.staged.push(id),
                _ => {}
            }
            Ok(())
        })
    }

    /// Where the retained outbound Welcome `id` stands for delivery at `now`.
    /// A missing row is settled: there is nothing this engine owes under it.
    /// One whose delivery deadline ([`Self::sent_welcome_deliver_until`]) is
    /// not after `now` is never published again (mdk#2628 D40, mdk#3589): it
    /// reads `PastDeadline` until it is marked, then settled as expired. A
    /// Welcome whose commit lost reads as superseded, before and after
    /// convergence retires its row, and ahead of its deadline, unless it was
    /// marked expired first.
    pub fn outbound_welcome_status(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> Result<OutboundWelcomeStatus, EngineError> {
        self.outbound_welcome_status_in(id, now, true)
    }

    /// [`Self::outbound_welcome_status`] read from the stored rows alone, for a
    /// group that is not live too: a Welcome of an unhydrated or quarantined
    /// group reads as its rows stand, staged (`Waiting`) or owed, instead of
    /// `Waiting`. For a host's view of a Welcome's delivery (mdk#1706), never
    /// for deciding whether to publish it.
    pub fn stored_outbound_welcome_status(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> Result<OutboundWelcomeStatus, EngineError> {
        self.outbound_welcome_status_in(id, now, false)
    }

    fn outbound_welcome_status_in(
        &self,
        id: &MessageId,
        now: Timestamp,
        live_group_only: bool,
    ) -> Result<OutboundWelcomeStatus, EngineError> {
        let record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => {
                return Ok(OutboundWelcomeStatus::Settled(WelcomeSettlement::Untracked));
            }
            Err(error) => return Err(EngineError::Storage(error)),
        };
        let payload = StoredMessagePayload::decode(&record.payload).ok();
        let group_live = !live_group_only || self.ensure_group_live(&record.group_id).is_ok();
        let blob_unavailable = self.ratchet_tree_blob_unavailable(payload.as_ref(), now)?;
        Self::outbound_welcome_status_from_record(
            &record,
            payload.as_ref(),
            now,
            group_live,
            blob_unavailable,
            || match payload.as_ref() {
                Some(payload) => self.welcome_origin_state(&record.group_id, payload),
                None => Ok(MessageState::Processed),
            },
        )
    }

    fn payload_ratchet_tree_blob_sha256(payload: &StoredMessagePayload) -> Option<[u8; 32]> {
        payload.welcome_ratchet_tree_blob_sha256().or_else(|| {
            payload
                .welcome_ratchet_tree_pending()
                .map(|p| p.blob_sha256)
        })
    }

    fn ratchet_tree_blob_unavailable(
        &self,
        payload: Option<&StoredMessagePayload>,
        now: Timestamp,
    ) -> Result<bool, EngineError> {
        let Some(sha) = payload.and_then(Self::payload_ratchet_tree_blob_sha256) else {
            return Ok(false);
        };
        let Some(blob) = self.storage.get_outbound_ratchet_tree_blob(&sha)? else {
            return Ok(true);
        };
        Ok(blob.state == OutboundRatchetTreeBlobState::Condemned
            || blob.available_until.is_some_and(|until| now.0 >= until))
    }

    fn maybe_condemn_unreferenced_blob_for_welcome_in(
        storage: &S,
        group_id: &GroupId,
        blob_sha256: [u8; 32],
        withdrawn: bool,
        now: u64,
    ) -> Result<(), EngineError> {
        let Some(blob) = storage.get_outbound_ratchet_tree_blob(&blob_sha256)? else {
            return Ok(());
        };
        if blob.state == OutboundRatchetTreeBlobState::Condemned {
            return Ok(());
        }
        if !withdrawn && blob.state == OutboundRatchetTreeBlobState::Released {
            return Ok(());
        }
        for record in storage.list_messages_in_states(
            group_id,
            &[MessageState::Sent, MessageState::Processed],
            EpochId(0),
        )? {
            let Ok(payload) = StoredMessagePayload::decode(&record.payload) else {
                continue;
            };
            if Self::payload_ratchet_tree_blob_sha256(&payload) == Some(blob_sha256) {
                return Ok(());
            }
            match &payload {
                StoredMessagePayload::OutboundSiblingWelcome { welcome, .. } => {
                    if crate::private_key_packages::SiblingWelcome::decode(welcome)
                        .ok()
                        .and_then(|sw| sw.ratchet_tree)
                        .is_some_and(|r| r.blob_sha256 == blob_sha256)
                    {
                        return Ok(());
                    }
                }
                StoredMessagePayload::StagedSiblingWelcome {
                    origin_commit_id, ..
                } if blob.origin_commit_id.as_ref() == Some(origin_commit_id) => {
                    return Ok(());
                }
                _ => {}
            }
        }
        let reason = if withdrawn {
            "welcome_withdrawn"
        } else {
            "welcome_failed_unreleased"
        };
        storage.condemn_ratchet_tree_blob(&blob_sha256, reason, true, now)?;
        Ok(())
    }

    fn outbound_welcome_status_from_record(
        record: &MessageRecord,
        payload: Option<&StoredMessagePayload>,
        now: Timestamp,
        group_live: bool,
        blob_unavailable: bool,
        origin: impl FnOnce() -> Result<MessageState, EngineError>,
    ) -> Result<OutboundWelcomeStatus, EngineError> {
        match record.state {
            MessageState::Sent => {}
            MessageState::Processed => {
                return Ok(OutboundWelcomeStatus::Settled(WelcomeSettlement::Delivered));
            }
            MessageState::Failed => {
                // An expiry mark settles it for good, whatever happens to its
                // commit later. Otherwise convergence retires an undelivered
                // Welcome with its commit when that commit loses; any other
                // retirement is a withdrawal. An origin that cannot be read
                // now is not guessed at.
                let settlement = match payload {
                    Some(payload) if payload.welcome_expiry().is_some() => {
                        WelcomeSettlement::Expired
                    }
                    Some(_) if origin()? == MessageState::EpochInvalidated => {
                        WelcomeSettlement::CommitSuperseded
                    }
                    _ => WelcomeSettlement::Withdrawn,
                };
                return Ok(OutboundWelcomeStatus::Settled(settlement));
            }
            _ => return Ok(OutboundWelcomeStatus::Settled(WelcomeSettlement::Untracked)),
        }
        // A quarantined group may recover, and an unhydrated one hydrates.
        if !group_live {
            return Ok(OutboundWelcomeStatus::Waiting);
        }
        // A `Sent` row that cannot be read may still be staged: wait.
        let Some(payload) = payload else {
            return Ok(OutboundWelcomeStatus::Waiting);
        };
        // A commit that lost settles its Welcome whatever the deadline, so an
        // expired Welcome's commit is canonical or still pending.
        let origin = origin()?;
        match origin {
            MessageState::EpochInvalidated => {
                return Ok(OutboundWelcomeStatus::Settled(
                    WelcomeSettlement::CommitSuperseded,
                ));
            }
            MessageState::Failed => {
                return Ok(OutboundWelcomeStatus::Settled(WelcomeSettlement::Withdrawn));
            }
            _ => {}
        }
        if blob_unavailable
            || crate::welcome_deadline::stored_welcome_deliver_until(payload)
                .is_some_and(|deliver_until| now >= deliver_until)
        {
            return Ok(OutboundWelcomeStatus::PastDeadline);
        }
        if origin != MessageState::Processed {
            return Ok(OutboundWelcomeStatus::Waiting);
        }
        Ok(match payload {
            StoredMessagePayload::StagedInviteWelcome { .. }
            | StoredMessagePayload::UnsealedWelcome {
                origin: UnsealedWelcomeOrigin::Founding | UnsealedWelcomeOrigin::ConfirmedCommit(_),
                ..
            } => OutboundWelcomeStatus::Waiting,
            StoredMessagePayload::OutboundWelcome { message, .. }
                if matches!(message.envelope, TransportEnvelope::Welcome { .. }) =>
            {
                OutboundWelcomeStatus::Owed {
                    group_id: record.group_id.clone(),
                    message: message.clone(),
                }
            }
            _ => OutboundWelcomeStatus::Settled(WelcomeSettlement::Untracked),
        })
    }

    /// Read stored Welcome states and deadlines in batches, without requiring
    /// live groups. Missing ids have the same `Untracked` state as the single
    /// read. Each payload is decoded once; shared origins are fetched once.
    pub fn stored_outbound_welcome_outcomes(
        &self,
        ids: &[MessageId],
        now: Timestamp,
    ) -> Result<HashMap<MessageId, (OutboundWelcomeStatus, Option<Timestamp>)>, EngineError> {
        let batch = self.stored_welcome_batch(ids)?;
        let mut outcomes = HashMap::with_capacity(ids.len());
        for id in ids {
            let Some((record, payload)) = batch.records.get(id) else {
                outcomes.insert(
                    id.clone(),
                    (
                        OutboundWelcomeStatus::Settled(WelcomeSettlement::Untracked),
                        None,
                    ),
                );
                continue;
            };
            let deadline = payload
                .as_ref()
                .and_then(crate::welcome_deadline::stored_welcome_deliver_until);
            let blob_unavailable = self.ratchet_tree_blob_unavailable(payload.as_ref(), now)?;
            let status = Self::outbound_welcome_status_from_record(
                record,
                payload.as_ref(),
                now,
                true,
                blob_unavailable,
                || Ok(batch.origin_state(&record.group_id, payload.as_ref())),
            )?;
            outcomes.insert(id.clone(), (status, deadline));
        }
        Ok(outcomes)
    }

    /// Read the withdrawal and commit holds of a batch of detached Welcomes.
    /// Missing ids have neither hold, as in the single-id accessors. Group
    /// liveness still gates a `Sent` Welcome, independently of its deadline.
    pub fn sent_welcome_publish_holds(
        &self,
        ids: &[MessageId],
    ) -> Result<HashMap<MessageId, (bool, bool)>, EngineError> {
        let batch = self.stored_welcome_batch(ids)?;
        Ok(batch
            .records
            .iter()
            .map(|(id, (record, payload))| {
                let origin = batch.origin_state(&record.group_id, payload.as_ref());
                let withdrawn =
                    Self::sent_welcome_withdrawn_from_record(record, payload.as_ref(), origin);
                let waiting = Self::sent_welcome_awaits_commit_from_record(
                    record,
                    payload.as_ref(),
                    self.ensure_group_live(&record.group_id).is_ok(),
                    origin,
                );
                (id.clone(), (withdrawn, waiting))
            })
            .collect())
    }

    fn stored_welcome_batch(&self, ids: &[MessageId]) -> Result<StoredWelcomeBatch, EngineError> {
        let records = self
            .storage
            .get_messages(ids)?
            .into_iter()
            .map(|(id, record)| {
                let payload = StoredMessagePayload::decode(&record.payload).ok();
                (id, (record, payload))
            })
            .collect::<HashMap<_, _>>();
        let origins = records
            .values()
            .filter_map(|(record, payload)| {
                if !matches!(record.state, MessageState::Sent | MessageState::Failed)
                    || (record.state == MessageState::Failed
                        && payload
                            .as_ref()
                            .is_some_and(|payload| payload.welcome_expiry().is_some()))
                {
                    return None;
                }
                match payload.as_ref() {
                    Some(StoredMessagePayload::OutboundWelcome {
                        origin_commit_id: Some(id),
                        ..
                    })
                    | Some(StoredMessagePayload::UnsealedWelcome {
                        origin: UnsealedWelcomeOrigin::ConfirmedCommit(id),
                        ..
                    }) => Some(id.clone()),
                    _ => None,
                }
            })
            .collect::<HashSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let origins = self.storage.get_messages(&origins)?;
        Ok(StoredWelcomeBatch { records, origins })
    }

    /// IDs of every delivery-aware or explicitly staged outbound Welcome
    /// retained by this engine, including completed obligations.
    ///
    /// Higher layers use this to reconcile founding/invite projection rows.
    /// Staged invite ids are tracked but not outstanding, so a pre-confirmation
    /// app projection cannot expose them for delivery. Historical raw `Sent`
    /// payloads remain outside this lifecycle.
    /// Failed Welcomes remain tracked so canceled invite projections can be cleared.
    pub fn tracked_outbound_welcome_ids(&self) -> Result<Vec<MessageId>, EngineError> {
        let mut ids = Vec::new();
        self.visit_welcome_records(TRACKED_WELCOME_STATES, |_, id, _, payload| {
            if matches!(
                payload,
                StoredMessagePayload::OutboundWelcome { .. }
                    | StoredMessagePayload::StagedInviteWelcome { .. }
            ) {
                ids.push(id);
            }
            Ok(())
        })?;
        Ok(ids)
    }

    /// Read outstanding obligations and tracked IDs in one state-filtered pass.
    pub fn welcome_delivery_index(&self) -> Result<WelcomeDeliveryIndex, EngineError> {
        let mut index = WelcomeDeliveryIndex::default();
        self.visit_welcome_records(TRACKED_WELCOME_STATES, |group_id, id, state, payload| {
            let ready = state == MessageState::Sent
                && self.welcome_origin_state(group_id, &payload)? == MessageState::Processed;
            match payload {
                StoredMessagePayload::OutboundWelcome { message, .. } => {
                    index.tracked_ids.push(id);
                    if ready && matches!(message.envelope, TransportEnvelope::Welcome { .. }) {
                        index.outstanding.push((group_id.clone(), message));
                    }
                }
                StoredMessagePayload::StagedInviteWelcome { .. } => index.tracked_ids.push(id),
                _ => {}
            }
            Ok(())
        })?;
        Ok(index)
    }

    fn visit_welcome_records(
        &self,
        states: &[MessageState],
        mut visit: impl FnMut(
            &GroupId,
            MessageId,
            MessageState,
            StoredMessagePayload,
        ) -> Result<(), EngineError>,
    ) -> Result<(), EngineError> {
        for group_id in self.storage.list_groups()? {
            if self.ensure_group_live(&group_id).is_err() {
                continue;
            }
            self.visit_group_welcome_records(&group_id, states, |id, state, payload| {
                visit(&group_id, id, state, payload)
            })?;
        }
        Ok(())
    }

    fn visit_group_welcome_records(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        mut visit: impl FnMut(MessageId, MessageState, StoredMessagePayload) -> Result<(), EngineError>,
    ) -> Result<(), EngineError> {
        for record in self
            .storage
            .list_messages_in_states(group_id, states, EpochId(0))?
        {
            let Ok(payload) = StoredMessagePayload::decode(&record.payload) else {
                continue;
            };
            visit(record.id, record.state, payload)?;
        }
        Ok(())
    }

    /// Mark one retained outbound Welcome's independent delivery obligation
    /// complete. The canonical group lifecycle is unaffected.
    pub fn mark_sent_welcome_delivered(&self, id: &MessageId) -> Result<(), EngineError> {
        // Validate the exact retained artifact before using `Processed` as its
        // terminal delivery state.
        let _ = self.stored_sent_welcome(id)?;
        self.update_stored_message_state(id, MessageState::Processed)
    }

    /// Withdraw one retained outbound Welcome, owed or still staged with its
    /// commit, so that nothing publishes it again: its row becomes `Failed`,
    /// as a staged Welcome's does when its commit rolls back. A staged one is
    /// then never promoted when its commit confirms. A publish already in
    /// flight cannot be recalled; its later delivered mark fails, because
    /// the row is no longer `Sent`.
    ///
    /// Only delivery-aware Welcomes (invite Welcomes, and a current-profile
    /// create's founding Welcomes) can be withdrawn. A legacy-profile
    /// create's Welcome is the create's own publication, carried on its
    /// frozen fanout, so withdrawing it could not stop it.
    ///
    /// Withdrawal touches only the Welcome's own row, never group state, so
    /// it works for a group not hydrated yet: a restart must be able to stop
    /// a Welcome before hydration reaches its group.
    pub fn withdraw_sent_welcome(&self, id: &MessageId) -> Result<WelcomeWithdrawal, EngineError> {
        let record = self.storage.get_message(id)?;
        let payload = StoredMessagePayload::decode(&record.payload)
            .map_err(|e| EngineError::Backend(format!("stored payload decode: {e}")))?;
        let is_welcome = match &payload {
            StoredMessagePayload::OutboundWelcome { message, .. }
            | StoredMessagePayload::StagedInviteWelcome { message, .. } => {
                matches!(message.envelope, TransportEnvelope::Welcome { .. })
            }
            // Withdrawn before it was sealed: maintenance seals only `Sent`
            // rows, and a row bound anyway keeps its `Failed` state.
            StoredMessagePayload::UnsealedWelcome { .. } => true,
            StoredMessagePayload::RawTransport(_)
            | StoredMessagePayload::OpenMlsWire(_)
            | StoredMessagePayload::SignedOpenMlsWire { .. }
            | StoredMessagePayload::OwnCommitWire { .. }
            | StoredMessagePayload::StagedSiblingWelcome { .. }
            | StoredMessagePayload::OutboundSiblingWelcome { .. } => false,
        };
        if !is_welcome {
            return Err(EngineError::Backend(
                "stored message is not a delivery-aware outbound Welcome".into(),
            ));
        }
        match record.state {
            MessageState::Sent => {
                let blob_sha256 = Self::payload_ratchet_tree_blob_sha256(&payload);
                let now = self.wall_clock.now().0;
                self.storage
                    .with_transaction(|storage| -> Result<(), EngineError> {
                        storage.update_message_state(id, MessageState::Failed)?;
                        if let Some(sha) = blob_sha256 {
                            Self::maybe_condemn_unreferenced_blob_for_welcome_in(
                                storage,
                                &record.group_id,
                                sha,
                                true,
                                now,
                            )?;
                        }
                        Ok(())
                    })?;
                self.audit_group(
                    &record.group_id,
                    crate::audit_helpers::message_state_transition_event(
                        hex::encode(id.as_slice()),
                        Some(record.state),
                        MessageState::Failed,
                        Some(record.epoch),
                        "state_update",
                    ),
                );
                Ok(WelcomeWithdrawal::Withdrawn)
            }
            MessageState::Processed => Ok(WelcomeWithdrawal::AlreadyDelivered),
            MessageState::Failed => Ok(WelcomeWithdrawal::AlreadyWithdrawn),
            _ => Err(EngineError::Backend(
                "stored message is not an outbound sent record".into(),
            )),
        }
    }

    /// Mark the retained outbound Welcome `id` expired, if it is owed for
    /// delivery (an `OutboundWelcome` whose commit is canonical, or a founding
    /// one) and its delivery deadline has passed at `now` undelivered
    /// (mdk#3589). A Welcome still staged with its unconfirmed commit is never
    /// marked: that commit's resumption counts its staged Welcomes, so it
    /// stays as it is, read by the clock, until the commit confirms and
    /// promotes it (then it can be marked) or loses (then it is superseded).
    /// One write turns its row `Failed` and marks its payload expired
    /// ([`WelcomeExpiry::Recorded`] if it was never sealed and has nothing
    /// to reconcile, otherwise [`WelcomeExpiry::Unrecorded`]),
    /// so it is settled as expired from then on whatever the clock reads:
    /// nothing publishes it again, a later delivered mark is refused, and
    /// promotion never re-owes it. A host's explicit reopening, not built
    /// yet, is the one way back: the row to `Sent` with a new deadline and no
    /// mark.
    ///
    /// Returns the Welcome's mark after the call: `None` when it was not
    /// marked (not owed, not past its deadline, delivered, withdrawn, its
    /// commit lost or pending, or no such Welcome). The caller reconciles any acknowledgement it holds
    /// first, then records the expiry once and says so with
    /// [`Self::record_sent_welcome_expiry`]. Like withdrawal, this touches
    /// only the Welcome's own row, so it works before hydration.
    pub fn expire_sent_welcome(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> Result<Option<WelcomeExpiry>, EngineError> {
        let mut record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(None),
            Err(error) => return Err(EngineError::Storage(error)),
        };
        let payload = StoredMessagePayload::decode(&record.payload)
            .map_err(|e| EngineError::Backend(format!("stored payload decode: {e}")))?;
        if record.state == MessageState::Failed {
            return Ok(payload.welcome_expiry());
        }
        let sealed = match &payload {
            StoredMessagePayload::OutboundWelcome { message, .. }
                if matches!(message.envelope, TransportEnvelope::Welcome { .. }) =>
            {
                true
            }
            StoredMessagePayload::UnsealedWelcome {
                origin: UnsealedWelcomeOrigin::Founding | UnsealedWelcomeOrigin::ConfirmedCommit(_),
                ..
            } => false,
            _ => return Ok(None),
        };
        let past_deadline = self.ratchet_tree_blob_unavailable(Some(&payload), now)?
            || crate::welcome_deadline::stored_welcome_deliver_until(&payload)
                .is_some_and(|deliver_until| now >= deliver_until);
        if record.state != MessageState::Sent
            || self.welcome_origin_state(&record.group_id, &payload)? != MessageState::Processed
            || !past_deadline
        {
            return Ok(None);
        }
        let blob_sha256 = Self::payload_ratchet_tree_blob_sha256(&payload);
        let mark = if sealed {
            WelcomeExpiry::Unrecorded
        } else {
            WelcomeExpiry::Recorded
        };
        record.payload = payload
            .with_welcome_expiry(Some(mark))
            .encode()
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        record.state = MessageState::Failed;
        self.storage
            .with_transaction(|storage| -> Result<(), EngineError> {
                storage.put_message(&record)?;
                if let Some(sha) = blob_sha256 {
                    Self::maybe_condemn_unreferenced_blob_for_welcome_in(
                        storage,
                        &record.group_id,
                        sha,
                        false,
                        now.0,
                    )?;
                }
                Ok(())
            })?;
        if sealed {
            self.audit_group(
                &record.group_id,
                crate::audit_helpers::message_state_transition_event(
                    hex::encode(id.as_slice()),
                    Some(MessageState::Sent),
                    MessageState::Failed,
                    Some(record.epoch),
                    "state_update",
                ),
            );
        }
        Ok(Some(mark))
    }

    /// Note that the expiry of `id` ([`Self::expire_sent_welcome`]) has been
    /// recorded: its mark becomes [`WelcomeExpiry::Recorded`], so a later
    /// start records it no more. Any other row is left alone.
    pub fn record_sent_welcome_expiry(&self, id: &MessageId) -> Result<(), EngineError> {
        let mut record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(()),
            Err(error) => return Err(EngineError::Storage(error)),
        };
        let payload = StoredMessagePayload::decode(&record.payload)
            .map_err(|e| EngineError::Backend(format!("stored payload decode: {e}")))?;
        if record.state != MessageState::Failed
            || payload.welcome_expiry() != Some(WelcomeExpiry::Unrecorded)
        {
            return Ok(());
        }
        record.payload = payload
            .with_welcome_expiry(Some(WelcomeExpiry::Recorded))
            .encode()
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        Ok(self.storage.put_message(&record)?)
    }

    /// The Welcomes marked expired whose expiry is not recorded yet
    /// ([`WelcomeExpiry::Unrecorded`]): a stop came between the mark and its
    /// record. Read from every group's rows, live or not, with
    /// [`Self::unrecorded_welcome_expiries_in`]. A group whose rows cannot be
    /// read now is left out and named in `unread_groups`, so one unreadable
    /// row never hides another group's.
    pub fn unrecorded_welcome_expiries(&self) -> Result<UnrecordedWelcomeExpiries, EngineError> {
        let mut found = UnrecordedWelcomeExpiries::default();
        for group_id in self.storage.list_groups()? {
            match self.unrecorded_welcome_expiries_in(&group_id) {
                Ok(ids) => found.ids.extend(ids),
                Err(_) => found.unread_groups.push(group_id),
            }
        }
        Ok(found)
    }

    /// [`Self::unrecorded_welcome_expiries`] for one group. Only its `Failed`
    /// rows that carry no OpenMLS message are read
    /// ([`OpenMlsContentFilter::NoOpenMlsMessage`]): the mark is only ever
    /// written on an outbound Welcome's row, never on a failed commit,
    /// proposal or application.
    pub fn unrecorded_welcome_expiries_in(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<MessageId>, EngineError> {
        Ok(self
            .storage
            .list_openmls_messages_in_states(
                group_id,
                &[MessageState::Failed],
                EpochId(0),
                OpenMlsContentFilter::NoOpenMlsMessage,
            )?
            .into_iter()
            .filter(|record| {
                StoredMessagePayload::decode(&record.payload).is_ok_and(|payload| {
                    payload.welcome_expiry() == Some(WelcomeExpiry::Unrecorded)
                })
            })
            .map(|record| record.id)
            .collect())
    }

    /// The retained outbound Welcomes of `group_id` that answer the
    /// KeyPackage whose `KeyPackageRef` is `key_package_ref`, in the order
    /// stored: staged, owed, delivered or withdrawn. A caller that knows the
    /// KeyPackage but lost the Welcome's id, say to a crash right after the
    /// commit, finds it here to withdraw it (mdk#2628 item 3.3b, D40). A
    /// KeyPackage added again after its commit rolled back has a Welcome per
    /// attempt. Only Welcomes that recorded their KeyPackageRef are found. A
    /// Welcome not sealed yet is found under its local id, which withdrawal
    /// accepts.
    ///
    /// Like withdrawal, it reads only the Welcomes' own rows, so it works for
    /// a group not hydrated yet.
    pub fn sent_welcomes_for_key_package(
        &self,
        group_id: &GroupId,
        key_package_ref: &[u8],
    ) -> Result<Vec<MessageId>, EngineError> {
        let mut ids = Vec::new();
        for record in
            self.storage
                .list_messages_in_states(group_id, TRACKED_WELCOME_STATES, EpochId(0))?
        {
            let Ok(payload) = StoredMessagePayload::decode(&record.payload) else {
                continue;
            };
            if payload.welcome_key_package_ref() == Some(key_package_ref) {
                ids.push(record.id);
            }
        }
        Ok(ids)
    }

    /// The invite Welcomes still staged with the unconfirmed commit
    /// `origin_commit_id`, at that commit's source epoch: those its rollback
    /// retires. A caller that took the Welcomes off the commit's publish work
    /// finds them here.
    pub fn staged_invite_welcome_ids(
        &self,
        origin_commit_id: &MessageId,
    ) -> Result<Vec<MessageId>, EngineError> {
        let commit = self.storage.get_message(origin_commit_id)?;
        Ok(self
            .staged_welcomes_for_evolution(&commit.group_id, commit.epoch, origin_commit_id)?
            .into_iter()
            .map(|welcome| welcome.id)
            .collect())
    }

    /// When the retained outbound Welcome `id`, staged or owed, stops being
    /// deliverable: a device link's at the end of the new device's wait
    /// (mdk#2628 D40), any other seven days after its staging or at its
    /// KeyPackage's end if sooner, and one stored before Welcomes kept a
    /// deadline seven days after its transport timestamp (mdk#3589). A missing row, or any other row, has none. A
    /// `Sent` row that cannot be read has none either: the publish check
    /// reads it as staged first ([`Self::sent_welcome_awaits_commit`]).
    pub fn sent_welcome_deliver_until(
        &self,
        id: &MessageId,
    ) -> Result<Option<Timestamp>, EngineError> {
        let record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(None),
            Err(error) => return Err(EngineError::Storage(error)),
        };
        Ok(StoredMessagePayload::decode(&record.payload)
            .ok()
            .and_then(|payload| crate::welcome_deadline::stored_welcome_deliver_until(&payload)))
    }

    /// Whether `id` names a retained outbound Welcome that must never be
    /// published again: withdrawn, or retired with its staged commit. A
    /// missing row is not withdrawn, so a caller publishing an artifact this
    /// engine never retained behaves as before.
    pub fn sent_welcome_withdrawn(&self, id: &MessageId) -> Result<bool, EngineError> {
        let record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(false),
            Err(error) => return Err(EngineError::Storage(error)),
        };
        let payload = StoredMessagePayload::decode(&record.payload).ok();
        let origin = if record.state == MessageState::Sent {
            match payload.as_ref() {
                Some(payload) => self.welcome_origin_state(&record.group_id, payload)?,
                None => MessageState::Processed,
            }
        } else {
            MessageState::Processed
        };
        Ok(Self::sent_welcome_withdrawn_from_record(
            &record,
            payload.as_ref(),
            origin,
        ))
    }

    fn sent_welcome_withdrawn_from_record(
        record: &MessageRecord,
        payload: Option<&StoredMessagePayload>,
        origin: MessageState,
    ) -> bool {
        // The caller is about to publish a Welcome under this id. A `Failed`
        // row it cannot read still forbids that, so fail closed.
        let Some(payload) = payload else {
            return record.state == MessageState::Failed;
        };
        if record.state != MessageState::Failed {
            return record.state == MessageState::Sent
                && matches!(payload, StoredMessagePayload::OutboundWelcome { .. })
                && matches!(
                    origin,
                    MessageState::EpochInvalidated | MessageState::Failed
                );
        }
        match payload {
            StoredMessagePayload::OutboundWelcome { message, .. }
            | StoredMessagePayload::StagedInviteWelcome { message, .. }
            | StoredMessagePayload::RawTransport(message) => {
                matches!(message.envelope, TransportEnvelope::Welcome { .. })
            }
            // A sibling or unsealed Welcome is never a transport message, so
            // no transport publish names its id.
            StoredMessagePayload::OpenMlsWire(_)
            | StoredMessagePayload::SignedOpenMlsWire { .. }
            | StoredMessagePayload::OwnCommitWire { .. }
            | StoredMessagePayload::StagedSiblingWelcome { .. }
            | StoredMessagePayload::OutboundSiblingWelcome { .. }
            | StoredMessagePayload::UnsealedWelcome { .. } => false,
        }
    }

    /// Founding and legacy Welcomes have no ordinary Commit origin. A known
    /// origin must still be canonical before a new delivery starts; missing
    /// state holds ownership rather than guessing that it is deliverable.
    fn welcome_origin_state(
        &self,
        group_id: &GroupId,
        payload: &StoredMessagePayload,
    ) -> Result<MessageState, EngineError> {
        let origin = match payload {
            StoredMessagePayload::OutboundWelcome {
                origin_commit_id: Some(origin),
                ..
            }
            | StoredMessagePayload::UnsealedWelcome {
                origin: UnsealedWelcomeOrigin::ConfirmedCommit(origin),
                ..
            } => origin,
            _ => return Ok(MessageState::Processed),
        };
        match self.storage.get_message(origin) {
            Ok(commit) => Ok(welcome_origin_state_from_record(group_id, Some(&commit))),
            Err(StorageError::NotFound) => Ok(welcome_origin_state_from_record(group_id, None)),
            Err(error) => Err(error.into()),
        }
    }

    /// Liveness-gated read-only access to the group's `MlsGroup`, served from
    /// the engine's group cache. A missing group maps to `UnknownGroup`.
    pub(crate) fn with_live_mls_group<R>(
        &self,
        group_id: &GroupId,
        f: impl FnOnce(&openmls::group::MlsGroup) -> Result<R, EngineError>,
    ) -> Result<R, EngineError> {
        self.ensure_group_live(group_id)?;
        self.with_mls_group(group_id, f)
    }

    /// Every application-owned component the group's GroupContext holds, in
    /// id order, behind the same liveness gate as
    /// [`CgkaEngine::app_component`]: one load answers what that read
    /// answers for every app-owned id, so a published read state can hold
    /// them all (mdk#3273).
    pub fn app_owned_components(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(AppComponentId, Vec<u8>)>, EngineError> {
        self.with_live_mls_group(group_id, |mls_group| {
            Ok(crate::app_components::app_owned_component_entries_of_group(
                mls_group,
            ))
        })
    }

    /// Resolve the signature scheme of the named trusted device group outside any
    /// `with_live_mls_group` / `with_retained_anchor_group` borrow or savepoint.
    ///
    /// Returns `None` when `self.device_tag_group` equals `inspected_group_id`
    /// (the caller's `tag_signature_scheme_for_group` reads `mls_group.ciphersuite()`
    /// directly without a nested cache take) or when the named trusted device
    /// group is quarantined or not live, so device-tag reads in other chats fail
    /// closed (`Unclaimed` / empty) until the device group is live again.
    pub(crate) fn device_tag_group_signature_scheme(
        &self,
        inspected_group_id: &GroupId,
    ) -> Option<openmls_traits::types::SignatureScheme> {
        match self.device_tag_group.as_ref() {
            Some(dg) if dg == inspected_group_id => None,
            Some(dg) => self
                .group_ciphersuite(dg)
                .ok()
                .map(|cs| cs.signature_algorithm()),
            None => Some(self.ciphersuite.signature_algorithm()),
        }
    }

    pub(crate) fn tag_signature_scheme_for_group(
        mls_group: &openmls::group::MlsGroup,
        named_device_group_scheme: Option<openmls_traits::types::SignatureScheme>,
    ) -> Option<openmls_traits::types::SignatureScheme> {
        if crate::app_components::group_requires_device_roster(mls_group).unwrap_or(false) {
            Some(mls_group.ciphersuite().signature_algorithm())
        } else {
            named_device_group_scheme
        }
    }

    /// Which roster slot the leaf at `leaf_index` belongs to, read from its
    /// device tag against `roster`, the device group's current roster
    /// (device-tag-v1.md, "Reading tags").
    ///
    /// `None` when `epoch` is not the group's current epoch or no leaf sits
    /// at that index, so a caller holding an older event never reads a leaf
    /// that has since changed hands. A leaf of another account reads as
    /// unclaimed: tags are read only on the reader's own account's leaves. When
    /// reading tags in another chat while the named trusted device group is
    /// quarantined or not live, leaves also read as unclaimed until it is live
    /// again.
    pub fn member_device_tag_claim(
        &self,
        group_id: &GroupId,
        epoch: EpochId,
        leaf_index: u32,
        roster: &DeviceRosterV1,
    ) -> Result<Option<DeviceTagClaim>, EngineError> {
        let named_scheme = self.device_tag_group_signature_scheme(group_id);
        self.with_live_mls_group(group_id, |mls_group| {
            Ok(if mls_group.epoch().as_u64() == epoch.0 {
                self.leaf_device_tag_claim(mls_group, leaf_index, roster, named_scheme)
            } else {
                None
            })
        })
    }

    /// Which roster slot the leaf at `leaf_index` belonged to at `epoch`, as
    /// [`Self::member_device_tag_claim`] reads it, but a past epoch is read
    /// from its own retained anchor, never from another epoch's tree, so a
    /// message read after later commits still names the leaf that sent it, as
    /// that leaf was then (mdk#2628 3.5). That read writes nothing: it
    /// rewinds inside a savepoint it always rolls back. `None` when `epoch` is
    /// neither current nor retained, or no leaf sat at that index.
    pub fn member_device_tag_claim_at(
        &self,
        group_id: &GroupId,
        epoch: EpochId,
        leaf_index: u32,
        roster: &DeviceRosterV1,
    ) -> Result<Option<DeviceTagClaim>, EngineError> {
        let named_scheme = self.device_tag_group_signature_scheme(group_id);
        let claim = |mls_group: &openmls::group::MlsGroup| {
            self.leaf_device_tag_claim(mls_group, leaf_index, roster, named_scheme)
        };
        if let Some(current) = self.with_live_mls_group(group_id, |mls_group| {
            Ok((mls_group.epoch().as_u64() == epoch.0).then(|| claim(mls_group)))
        })? {
            return Ok(current);
        }
        let mut hasher = Sha256::new();
        hasher.update(b"cgka-engine-device-tag-restore/v1");
        hasher.update(group_id.as_slice());
        hasher.update(epoch.0.to_be_bytes());
        let suffix = hex::encode(&hasher.finalize()[..8]);
        // A contained window: its own savepoint undoes the rewind, the guard
        // included, if the restore fails.
        crate::openmls_projection::with_retained_anchor_group(
            self.storage.as_ref(),
            &self.rewinds,
            &self.crypto,
            group_id,
            epoch,
            crate::snapshot_guard::RewindSite::DeviceTagSource,
            &suffix,
            |historical_group, _| Ok(claim(historical_group)),
        )
    }

    /// The slot the leaf at `leaf_index` of `mls_group` reads as, or `None`
    /// when no leaf sits there.
    fn leaf_device_tag_claim(
        &self,
        mls_group: &openmls::group::MlsGroup,
        leaf_index: u32,
        roster: &DeviceRosterV1,
        named_scheme: Option<openmls_traits::types::SignatureScheme>,
    ) -> Option<DeviceTagClaim> {
        let leaf = mls_group
            .public_group()
            .leaf(openmls::prelude::LeafNodeIndex::new(leaf_index))?;
        let own_account = openmls::prelude::BasicCredential::try_from(leaf.credential().clone())
            .is_ok_and(|credential| credential.identity() == self.identity.self_id().as_slice());
        Some(if own_account {
            Self::tag_signature_scheme_for_group(mls_group, named_scheme)
                .map_or(DeviceTagClaim::Unclaimed, |scheme| {
                    crate::device_tag::device_tag_claim_for_scheme(leaf, roster, scheme)
                })
        } else {
            DeviceTagClaim::Unclaimed
        })
    }

    /// Every other leaf of this device's account in `group_id`'s current
    /// tree, as its signature key (the [`Member::credential`] bytes) and the
    /// roster slot its device tag reads as against `roster`, the device
    /// group's current roster (device-tag-v1.md, "Reading tags"). This
    /// device's own leaf is left out. A removed device's leaves read as
    /// [`DeviceTagClaim::RejectedSlot`] while the roster keeps its `removed`
    /// record (mdk#2628 3.6b).
    ///
    /// [`Member::credential`]: cgka_traits::group::Member
    pub fn own_account_leaf_claims(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
    ) -> Result<Vec<(Vec<u8>, DeviceTagClaim)>, EngineError> {
        let named_scheme = self.device_tag_group_signature_scheme(group_id);
        self.read_other_own_account_leaves(group_id, |mls_group, leaf| {
            Some(
                Self::tag_signature_scheme_for_group(mls_group, named_scheme)
                    .map_or(DeviceTagClaim::Unclaimed, |scheme| {
                        crate::device_tag::device_tag_claim_for_scheme(leaf, roster, scheme)
                    }),
            )
        })
    }

    /// Only a current target-device tag on a selected Update/Commit leaf
    /// proves participation; an Add's KeyPackage leaf is inconclusive.
    pub(crate) fn has_own_device_participation(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        target: &cgka_traits::app_components::DeviceSlotId,
    ) -> Result<bool, EngineError> {
        let named_scheme = self.device_tag_group_signature_scheme(group_id);
        self.with_live_mls_group(group_id, |group| {
            let Some(scheme) = Self::tag_signature_scheme_for_group(group, named_scheme) else {
                return Ok(false);
            };
            for member in group.members() {
                if member.index == group.own_leaf_index()
                    || !openmls::prelude::BasicCredential::try_from(member.credential.clone())
                        .is_ok_and(|credential| {
                            credential.identity() == self.identity.self_id().as_slice()
                        })
                {
                    continue;
                }
                let leaf = group
                    .public_group()
                    .leaf(member.index)
                    .ok_or_else(|| EngineError::Other("selected member leaf unavailable".into()))?;
                if crate::device_tag::device_tag_claim_for_scheme(leaf, roster, scheme)
                    != DeviceTagClaim::Device(*target)
                {
                    continue;
                }
                if add_leaf_lifetime(leaf)?.is_none() {
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }

    /// The leaves in `group_id`'s current tree of this account's device in
    /// `slot`, as gap filling finds it present (mdk#3042): each other leaf of
    /// this account whose device tag reads as `slot` against `roster`, the
    /// device group's current roster, or whose signature key is
    /// `tag_signature_key`, the key that device tags with, as an untagged
    /// leaf from an invite before its link is. This device's own leaf is
    /// left out. Each says whether it is still the leaf its Add built from
    /// the device's KeyPackage, and until when that KeyPackage lived. The
    /// read is advisory and authorizes no commit.
    pub fn own_device_leaves(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        slot: &cgka_traits::app_components::DeviceSlotId,
        tag_signature_key: Option<&[u8]>,
    ) -> Result<Vec<cgka_traits::app_components::OwnDeviceLeaf>, EngineError> {
        let named_scheme = self.device_tag_group_signature_scheme(group_id);
        self.with_live_mls_group(group_id, |group| {
            let scheme = Self::tag_signature_scheme_for_group(group, named_scheme);
            let own_leaf = group.own_leaf_index();
            let mut leaves = Vec::new();
            for member in group.members() {
                if member.index == own_leaf
                    || !openmls::prelude::BasicCredential::try_from(member.credential.clone())
                        .is_ok_and(|credential| {
                            credential.identity() == self.identity.self_id().as_slice()
                        })
                {
                    continue;
                }
                let leaf = group
                    .public_group()
                    .leaf(member.index)
                    .ok_or_else(|| EngineError::Other("selected member leaf unavailable".into()))?;
                let claim = scheme.map_or(DeviceTagClaim::Unclaimed, |scheme| {
                    crate::device_tag::device_tag_claim_for_scheme(leaf, roster, scheme)
                });
                if claim != DeviceTagClaim::Device(*slot)
                    && tag_signature_key != Some(member.signature_key.as_slice())
                {
                    continue;
                }
                leaves.push(cgka_traits::app_components::OwnDeviceLeaf {
                    add_not_after: add_leaf_lifetime(leaf)?.map(|lifetime| lifetime.not_after()),
                    signature_key: member.signature_key,
                });
            }
            Ok(leaves)
        })
    }

    /// Every other leaf of this device's account in `group_id`'s current
    /// tree whose device tag reads, under `leaf_tag_key`, as the slot of one
    /// of `keys` and verifies under that pair's key, as its signature key
    /// with that slot. `keys` are tag signature keys this device remembers a
    /// roster listing (mdk#2761), so the leaves of a device the roster no
    /// longer lists are still found. This device's own leaf is left out. When
    /// `group_id` is not a device group and the named trusted device group is
    /// quarantined or not live, returns an empty list until it is live again.
    pub fn own_account_leaves_tagged_by(
        &self,
        group_id: &GroupId,
        leaf_tag_key: &[u8; 32],
        keys: &[RosterTagKey],
    ) -> Result<Vec<(Vec<u8>, cgka_traits::app_components::DeviceSlotId)>, EngineError> {
        let named_scheme = self.device_tag_group_signature_scheme(group_id);
        self.read_other_own_account_leaves(group_id, |mls_group, leaf| {
            let scheme = Self::tag_signature_scheme_for_group(mls_group, named_scheme)?;
            crate::device_tag::device_tag_reads_as_one_of(leaf, leaf_tag_key, keys, scheme)
        })
    }

    /// `read` of each leaf of this device's account in `group_id` other than
    /// its own, by signature key, where `read` gives a value.
    fn read_other_own_account_leaves<T>(
        &self,
        group_id: &GroupId,
        read: impl Fn(&openmls::group::MlsGroup, &openmls::prelude::LeafNode) -> Option<T>,
    ) -> Result<Vec<(Vec<u8>, T)>, EngineError> {
        self.with_live_mls_group(group_id, |mls_group| {
            let own_leaf = mls_group.own_leaf_index();
            Ok(mls_group
                .members()
                .filter(|member| {
                    member.index != own_leaf
                        && openmls::prelude::BasicCredential::try_from(member.credential.clone())
                            .is_ok_and(|credential| {
                                credential.identity() == self.identity.self_id().as_slice()
                            })
                })
                .filter_map(|member| {
                    let leaf = mls_group.public_group().leaf(member.index)?;
                    Some((member.signature_key, read(mls_group, leaf)?))
                })
                .collect())
        })
    }

    /// Each account in `group_id`'s current tree that holds a leaf still the
    /// one its Add built from a KeyPackage, with the earliest such
    /// KeyPackage's `Lifetime.not_after`, in Unix seconds: devices that have
    /// not committed or sent an Update since they were added. This device's
    /// own leaf counts like any other. Advisory; it authorizes nothing.
    pub fn member_add_leaf_not_afters(
        &self,
        group_id: &GroupId,
    ) -> Result<HashMap<MemberId, u64>, EngineError> {
        self.with_live_mls_group(group_id, |group| {
            let mut earliest = HashMap::new();
            for member in group.members() {
                let leaf = group
                    .public_group()
                    .leaf(member.index)
                    .ok_or_else(|| EngineError::Other("selected member leaf unavailable".into()))?;
                let Some(lifetime) = add_leaf_lifetime(leaf)? else {
                    continue;
                };
                earliest
                    .entry(crate::identity::validated_member_id_of_leaf(leaf)?)
                    .and_modify(|not_after: &mut u64| {
                        *not_after = (*not_after).min(lifetime.not_after());
                    })
                    .or_insert(lifetime.not_after());
            }
            Ok(earliest)
        })
    }

    /// Return the current Marmot admin policy keys mirrored from signed MLS
    /// group state.
    pub fn admin_pubkeys(&self, group_id: &GroupId) -> Result<Vec<[u8; 32]>, EngineError> {
        let mut admins = self.with_live_mls_group(group_id, |mls_group| {
            crate::app_components::admins_of_group(mls_group)
        })?;
        admins.sort();
        admins.dedup();
        Ok(admins)
    }

    /// Durable-seeded, in-memory recovery candidates. This performs no storage
    /// scans or hydration; callers must still exclude departed copies using
    /// the per-group lifecycle gates before initiating account recovery.
    pub fn unrecoverable_group_ids(&self) -> Vec<GroupId> {
        self.epoch_manager.unrecoverable_group_ids()
    }

    /// Hash this copy's authenticated MLS device signing key, which remains
    /// stable across ordinary HPKE leaf refreshes and across source branches.
    pub fn own_recovery_key_hash(&self, group_id: &GroupId) -> Result<[u8; 32], EngineError> {
        self.with_live_mls_group(group_id, |group| {
            let leaf = group
                .own_leaf_node()
                .ok_or_else(|| EngineError::NotAMember {
                    group_id: group_id.clone(),
                })?;
            Ok(Sha256::digest(leaf.signature_key().as_slice()).into())
        })
    }

    /// Validate an incoming grant without mutation, using the same source,
    /// membership, capability and device-proof checks as recovery staging.
    pub fn validate_member_recovery(
        &self,
        group_id: &GroupId,
        recovery: &cgka_traits::group_recovery::GroupMemberRecovery,
    ) -> Result<(), EngineError> {
        self.do_validate_member_recovery(group_id, recovery)
    }

    /// Sign a nonce- and coordinator-bound recovery grant only while this
    /// device is durably and natively Unrecoverable, never for a usable copy.
    pub fn sign_group_recovery(
        &self,
        group_id: &GroupId,
        coordinator: &MemberId,
        message: &cgka_traits::group_recovery::GroupRecoveryMessage,
    ) -> Result<Vec<u8>, EngineError> {
        self.do_sign_group_recovery(group_id, coordinator, message)
    }

    /// Bind a member's signing key to its exact current leaf on a healthy coordinator's branch.
    pub fn group_recovery_source(
        &self,
        group_id: &GroupId,
        member: &MemberId,
        device_key_hash: &[u8; 32],
    ) -> Result<cgka_traits::group_recovery::GroupRecoverySource, EngineError> {
        self.do_group_recovery_source(group_id, member, device_key_hash)
    }

    pub fn safe_export_secret_with_epoch(
        &mut self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> Result<(EpochId, cgka_traits::SecretBytes), EngineError> {
        self.ensure_group_live(group_id)?;
        let provider = crate::provider::EngineOpenMlsProvider::<S>::new(
            &self.crypto,
            self.storage.mls_storage(),
        );
        let mut mls_group = self.load_mls_group(group_id)?;

        let required_components =
            crate::app_components::required_app_components_of_group(&mls_group)?;
        if !required_components.contains(component_id) {
            return Err(EngineError::Other(format!(
                "group does not require app component {component_id:#06x}"
            )));
        }

        let crypto =
            <crate::provider::EngineOpenMlsProvider<'_, S> as openmls_traits::OpenMlsProvider>::crypto(&provider);
        let storage =
            <crate::provider::EngineOpenMlsProvider<'_, S> as openmls_traits::OpenMlsProvider>::storage(&provider);
        if let Some(epoch) = mls_group
            .pending_commit()
            .map(|staged| EpochId(staged.group_context().epoch().as_u64()))
        {
            let secret = mls_group
                .safe_export_secret_from_pending(crypto, storage, component_id)
                .map_err(|e| EngineError::Backend(format!("staged safe_export_secret: {e:?}")))?
                .as_slice()
                .to_vec();
            Ok((epoch, cgka_traits::SecretBytes::new(secret)))
        } else {
            let secret = mls_group
                .safe_export_secret(crypto, storage, component_id)
                .map_err(|e| EngineError::Backend(format!("safe_export_secret: {e:?}")))?
                .as_slice()
                .to_vec();
            Ok((
                EpochId(mls_group.epoch().as_u64()),
                cgka_traits::SecretBytes::new(secret),
            ))
        }
    }

    pub fn current_safe_export_epoch(
        &self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> Result<EpochId, EngineError> {
        self.with_live_mls_group(group_id, |mls_group| {
            let required_components =
                crate::app_components::required_app_components_of_group(mls_group)?;
            if !required_components.contains(component_id) {
                return Err(EngineError::Other(format!(
                    "group does not require app component {component_id:#06x}"
                )));
            }

            if let Some(staged) = mls_group.pending_commit() {
                Ok(EpochId(staged.group_context().epoch().as_u64()))
            } else {
                Ok(EpochId(mls_group.epoch().as_u64()))
            }
        })
    }
}

// ── CgkaEngine impl ─────────────────────────────────────────────────────────
//
// Trait methods stay thin: validate the trait boundary, then delegate to
// the module that owns the behavior.

impl<S: StorageProvider + 'static> CgkaEngine for Engine<S> {
    fn ingest(&mut self, msg: TransportMessage) -> Result<IngestOutcome, EngineError> {
        self.ingest_with_audit_context(&msg, None)
    }

    fn ingest_unsealed(
        &mut self,
        msg: TransportMessage,
        unsealed: Result<cgka_traits::ingest::PeeledMessage, cgka_traits::error::PeelerError>,
    ) -> Result<IngestOutcome, EngineError> {
        self.ingest_unsealed_with_ratchet_tree(msg, unsealed, None)
    }

    fn drain_events(&mut self) -> Vec<GroupEvent> {
        // A failed rewind restore that no later step has quarantined yet (a
        // past-epoch peel window fails its ingest call) does so here, so the
        // host reads its event with the operation that caused it (mdk#3272).
        self.quarantine_failed_rewinds();
        if self.events_buf.capacity() > RETAINED_EVENT_CAPACITY {
            // Hand the oversized allocation to the caller, which frees it
            // with the events, and keep a bounded buffer for the next routine
            // batch (mdk#3585). Routine batches drain in place so a replay
            // pass reuses the buffer instead of regrowing it every time.
            let events = std::mem::take(&mut self.events_buf);
            self.events_buf = VecDeque::with_capacity(RETAINED_EVENT_CAPACITY);
            events.into()
        } else {
            self.events_buf.drain(..).collect()
        }
    }

    fn drain_auto_publish(&mut self) -> Vec<AutoPublish> {
        // Quarantining a group whose rewind restore failed drops its staged
        // publish work, which the next open restores from durable state
        // (mdk#3272).
        self.quarantine_failed_rewinds();
        self.auto_publish_buf.drain(..).collect()
    }

    fn drain_auto_proposals(&mut self) -> Vec<TransportMessage> {
        self.auto_proposal_buf.drain(..).collect()
    }

    fn drain_pending_convergence_groups(&mut self) -> Vec<GroupId> {
        self.pending_convergence_groups.drain().collect()
    }

    fn prepare_convergence_cutoff_delay_ms(
        &mut self,
        group_id: &GroupId,
    ) -> Result<Option<u64>, EngineError> {
        Engine::prepare_convergence_cutoff_delay_ms(self, group_id)
            .map_err(|error| EngineError::Backend(format!("load convergence cutoff: {error}")))
    }

    fn send(&mut self, intent: SendIntent) -> Result<SendResult, EngineError> {
        self.send_with_audit_context(intent, None)
    }

    fn queue_app_message(
        &mut self,
        group_id: GroupId,
        payload: Vec<u8>,
    ) -> Result<SendResult, EngineError> {
        self.queue_app_message_with_audit_context(group_id, payload, None, None)
    }

    fn advance_convergence(&mut self, group_id: &GroupId) -> Result<Vec<SendResult>, EngineError> {
        self.advance_convergence_and_drain_queued(group_id)
    }

    fn confirm_queued_outbound_intent(&mut self, intent_id: &MessageId) -> Result<(), EngineError> {
        self.confirm_regenerated_queued_intent(intent_id)
    }

    fn retry_queued_outbound_intent(&mut self, group_id: &GroupId, intent_id: &MessageId) {
        self.retry_regenerated_queued_intent(group_id, intent_id);
    }

    fn confirm_published(&mut self, pending: PendingStateRef) -> Result<GroupEvent, EngineError> {
        self.do_confirm_published(pending)
    }

    fn publish_failed(&mut self, pending: PendingStateRef) -> Result<(), EngineError> {
        self.do_publish_failed(pending)
    }

    fn create_group(
        &mut self,
        req: CreateGroupRequest,
    ) -> Result<(GroupId, SendResult), EngineError> {
        self.create_group_with_audit_context(req, None)
    }

    fn create_group_with_optional_app_components(
        &mut self,
        req: CreateGroupRequest,
        optional_app_components: Vec<cgka_traits::app_components::AppComponentData>,
    ) -> Result<(GroupId, SendResult), EngineError> {
        self.create_group_with_optional_app_components_and_audit_context(
            req,
            optional_app_components,
            None,
            None,
        )
    }

    fn join_welcome(
        &mut self,
        welcome_msg: TransportMessage,
        unsealed: cgka_traits::ingest::PeeledMessage,
    ) -> Result<GroupId, EngineError> {
        self.join_welcome_with_ratchet_tree(welcome_msg, unsealed, None)
    }

    fn feature_status(
        &self,
        group_id: &GroupId,
        feature: &Feature,
    ) -> Result<FeatureStatus, EngineError> {
        self.ensure_group_live(group_id)?;
        self.do_feature_status(group_id, feature)
    }

    fn constructable_capabilities(
        &self,
        key_packages: &[KeyPackage],
    ) -> Result<GroupCapabilities, EngineError> {
        self.do_constructable_capabilities(key_packages)
    }

    fn upgradeable_capabilities(
        &self,
        group_id: &GroupId,
    ) -> Result<GroupCapabilities, EngineError> {
        self.ensure_group_live(group_id)?;
        self.do_upgradeable_capabilities(group_id)
    }

    fn upgrade_group_capabilities(
        &mut self,
        group_id: &GroupId,
    ) -> Result<SendResult, EngineError> {
        self.ensure_group_live(group_id)?;
        self.do_upgrade_group_capabilities(group_id)
    }

    fn group_context(&self, group_id: &GroupId) -> Result<Box<dyn GroupContext + '_>, EngineError> {
        use crate::provider::EngineOpenMlsProvider;
        // A quarantined group's MLS state may load fine (e.g.
        // MemberValidationFailed) — never export its secrets.
        self.ensure_group_live(group_id)?;
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        let mls_group = self
            .take_mls_group(group_id)?
            .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?;
        // When the group is in `PendingPublish`, the MLS group is at the
        // pre-stage epoch but the staged commit carries the projected
        // future state. Project so callers see the same epoch the rest of
        // the engine reports via `epoch()` / `EpochState`.
        let crypto =
            <EngineOpenMlsProvider<'_, S> as openmls_traits::OpenMlsProvider>::crypto(&provider);
        let (epoch, group_secret, media_secret) = if let Some(staged) = mls_group.pending_commit() {
            let group_secret = staged
                .export_secret(
                    crypto,
                    crate::group_lifecycle::EXPORTER_LABEL,
                    crate::group_lifecycle::EXPORTER_CONTEXT,
                    32,
                )
                .map_err(|e| EngineError::Backend(format!("staged export_secret: {e:?}")))?
                .as_slice()
                .to_vec();
            let media_secret = staged
                .export_secret(
                    crypto,
                    crate::group_lifecycle::EXPORTER_LABEL,
                    crate::group_lifecycle::ENCRYPTED_MEDIA_EXPORTER_CONTEXT,
                    32,
                )
                .map_err(|e| {
                    EngineError::Backend(format!("staged encrypted media export_secret: {e:?}"))
                })?
                .as_slice()
                .to_vec();
            (
                staged.group_context().epoch().as_u64(),
                group_secret,
                media_secret,
            )
        } else {
            let group_secret = mls_group
                .export_secret(
                    crypto,
                    crate::group_lifecycle::EXPORTER_LABEL,
                    crate::group_lifecycle::EXPORTER_CONTEXT,
                    32,
                )
                .map_err(|e| EngineError::Backend(format!("export_secret: {e:?}")))?
                .as_slice()
                .to_vec();
            let media_secret = mls_group
                .export_secret(
                    crypto,
                    crate::group_lifecycle::EXPORTER_LABEL,
                    crate::group_lifecycle::ENCRYPTED_MEDIA_EXPORTER_CONTEXT,
                    32,
                )
                .map_err(|e| EngineError::Backend(format!("encrypted media export_secret: {e:?}")))?
                .as_slice()
                .to_vec();
            (mls_group.epoch().as_u64(), group_secret, media_secret)
        };
        let mut map = std::collections::HashMap::new();
        map.insert(
            crate::group_lifecycle::EXPORTER_SNAPSHOT_KEY.to_string(),
            cgka_traits::SecretBytes::new(group_secret),
        );
        map.insert(
            crate::group_lifecycle::ENCRYPTED_MEDIA_EXPORTER_SNAPSHOT_KEY.to_string(),
            cgka_traits::SecretBytes::new(media_secret),
        );
        let view = crate::group_context_view::GroupContextView::new(
            EpochId(epoch),
            map,
            Some(crate::app_components::transport_group_id_of_group(
                &mls_group,
            )?),
        );
        self.return_mls_group(group_id, mls_group);
        Ok(Box::new(view))
    }

    fn safe_export_secret(
        &mut self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> Result<cgka_traits::SecretBytes, EngineError> {
        self.safe_export_secret_with_epoch(group_id, component_id)
            .map(|(_, secret)| secret)
    }

    fn app_component(
        &self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> Result<Option<Vec<u8>>, EngineError> {
        self.with_live_mls_group(group_id, |mls_group| {
            Ok(crate::app_components::app_component_data_of_group(
                mls_group,
                component_id,
            ))
        })
    }

    // One `MlsGroup::load` (13 storage reads + a ratchet-tree deserialize)
    // answers every requested id, instead of one load per id.
    fn app_components(
        &self,
        group_id: &GroupId,
        component_ids: &[AppComponentId],
    ) -> Result<Vec<Option<Vec<u8>>>, EngineError> {
        self.with_live_mls_group(group_id, |mls_group| {
            Ok(component_ids
                .iter()
                .map(|component_id| {
                    crate::app_components::app_component_data_of_group(mls_group, *component_id)
                })
                .collect())
        })
    }

    fn own_leaf_index(&self, group_id: &GroupId) -> Result<u32, EngineError> {
        self.ensure_group_live(group_id)?;
        self.do_own_leaf_index(group_id)
    }

    fn group_recovery_source(
        &self,
        group_id: &GroupId,
        member: &MemberId,
        device_key_hash: &[u8; 32],
    ) -> Result<cgka_traits::group_recovery::GroupRecoverySource, EngineError> {
        self.do_group_recovery_source(group_id, member, device_key_hash)
    }

    fn members(&self, group_id: &GroupId) -> Result<Vec<Member>, EngineError> {
        self.ensure_group_live(group_id)?;
        self.do_members(group_id)
    }

    fn epoch(&self, group_id: &GroupId) -> Result<EpochId, EngineError> {
        // Gate explicitly: a seeded-but-unhydrated group HOLDS a provisional
        // epoch entry (mdk#1161), so the entry-presence check below no longer
        // implies the group is live the way it did when quarantined groups
        // were simply absent.
        self.ensure_group_live(group_id)?;
        self.epoch_manager
            .epoch(group_id)
            .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))
    }

    fn epoch_pin(&self, group_id: &GroupId) -> Result<EpochPin, EngineError> {
        self.ensure_group_live(group_id)?;
        let group = self
            .take_mls_group(group_id)?
            .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?;
        // Project a pending commit as `group_context` does, so the pin names
        // the epoch whose secrets that view exports. It matches the group
        // once the commit merges, and never if the commit is rolled back.
        let pin = match group.pending_commit() {
            Some(staged) => crate::app_payload::staged_epoch_pin(staged).ok_or_else(|| {
                EngineError::Backend("staged commit carries no epoch authenticator".into())
            }),
            None => Ok(crate::app_payload::epoch_pin(&group)),
        };
        self.return_unmodified_mls_group(group_id, group);
        pin
    }

    fn self_id(&self) -> MemberId {
        self.identity.self_id().clone()
    }

    /// Returns the primary ciphersuite's public MLS signature key.
    /// Device groups / `device-tag-v1` require an Ed25519 primary suite until
    /// `#3975` removes the 255-byte `device-roster-v1` key cap.
    fn own_signature_key(&self) -> Vec<u8> {
        self.identity.signer().to_public_vec()
    }

    fn expect_device_group_welcome(
        &mut self,
        expectation: &cgka_traits::storage::DeviceGroupWelcomeExpectation,
    ) -> Result<(), EngineError> {
        Ok(self
            .storage
            .put_device_group_welcome_expectation(expectation)?)
    }

    fn withdraw_device_group_welcome(&mut self, group_id: &GroupId) -> Result<bool, EngineError> {
        Ok(self
            .storage
            .delete_device_group_welcome_expectation(group_id)?)
    }

    fn fresh_key_package(&mut self) -> Result<KeyPackage, EngineError> {
        self.do_fresh_key_package()
    }

    fn delete_key_package(&mut self, key_package: &KeyPackage) -> Result<(), EngineError> {
        self.do_delete_key_package(key_package)
    }
}

#[cfg(test)]
#[path = "engine/prepare_pending_rollback_tests.rs"]
mod prepare_pending_rollback_tests;
#[cfg(test)]
#[path = "engine/rewind_gate_tests.rs"]
mod rewind_gate_tests;
#[cfg(test)]
#[path = "engine/test_support.rs"]
pub(crate) mod test_support;

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_event(tag: u8) -> GroupEvent {
        GroupEvent::LocalGroupCopyRestored {
            group_id: GroupId::new(vec![tag]),
        }
    }

    #[test]
    fn drain_events_keeps_routine_capacity_and_bounds_oversized_capacity() {
        let (mut engine, _) = super::rewind_gate_tests::client(b"drain-events-capacity");

        // Routine batch (<= RETAINED_EVENT_CAPACITY): drains in place and keeps capacity.
        for i in 0..64u8 {
            engine.events_buf.push_back(dummy_event(i));
        }
        let routine_cap = engine.events_buf.capacity();
        assert!(routine_cap <= RETAINED_EVENT_CAPACITY);
        let drained = engine.drain_events();
        assert_eq!(drained.len(), 64);
        assert!(engine.events_buf.is_empty());
        assert_eq!(engine.events_buf.capacity(), routine_cap);

        // Oversized backlog (> RETAINED_EVENT_CAPACITY): hands off the buffer
        // and leaves at most RETAINED_EVENT_CAPACITY slots.
        let oversized = RETAINED_EVENT_CAPACITY * 2;
        for i in 0..oversized {
            engine.events_buf.push_back(dummy_event((i & 0xff) as u8));
        }
        assert!(engine.events_buf.capacity() > RETAINED_EVENT_CAPACITY);
        let drained = engine.drain_events();
        assert_eq!(drained.len(), oversized);
        assert!(engine.events_buf.is_empty());
        let bounded_cap = engine.events_buf.capacity();
        assert!(
            bounded_cap <= RETAINED_EVENT_CAPACITY,
            "oversized drain left capacity {bounded_cap} > {RETAINED_EVENT_CAPACITY}"
        );

        // A subsequent empty drain does not replace or grow the bounded buffer.
        assert!(engine.drain_events().is_empty());
        assert_eq!(engine.events_buf.capacity(), bounded_cap);
    }

    #[test]
    fn preferred_ciphersuite_ids_respects_preference_order_and_feature_gate() {
        // Creators rank by `ciphersuite_security_rank`, and `MLDSA65`/`MLDSA87`
        // cannot be configured until they are supported end to end (#4234).
        let pq_128 = u16::from(Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44);
        let pq_192 = u16::from(Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65);
        let pq_256 = u16::from(Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87);
        let classical = u16::from(DEFAULT_CIPHERSUITE);
        let unsupported_classical = u16::from(Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256);

        let ordered = preferred_ciphersuite_ids(&[
            classical,
            pq_128,
            unsupported_classical,
            pq_256,
            pq_192,
            pq_128,
            classical,
        ]);

        #[cfg(feature = "pq-ciphersuites-experimental")]
        assert_eq!(ordered, vec![pq_128, classical]);

        #[cfg(not(feature = "pq-ciphersuites-experimental"))]
        assert_eq!(ordered, vec![classical]);

        assert_eq!(
            preferred_ciphersuite_ids(&[unsupported_classical]),
            vec![classical]
        );
        for unregistered in [pq_192, pq_256] {
            assert!(matches!(
                validate_configured_ciphersuite(unregistered),
                Err(EngineError::UnsupportedCiphersuite { got, .. }) if got == unregistered
            ));
        }
    }

    #[test]
    fn enable_v3_rejects_stale_state_if_group_advances_before_staging() {
        use crate::{
            AccountIdentityProofV3Request, AccountIdentityProofV3Signer, MlDsa44ProofKeyPair,
        };
        use cgka_traits::app_components::{
            APP_COMPONENTS_COMPONENT_ID, AppComponentData, NOSTR_ROUTING_COMPONENT_ID,
            NostrRoutingV1, default_group_components, encode_components_list,
            encode_nostr_routing_v1,
        };
        use cgka_traits::engine::{CreateGroupRequest, SendIntent, SendResult};
        use cgka_traits::storage::OutboundIntentStorage;
        use storage_sqlite::SqliteAccountStorage;

        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let key = super::test_support::signing_key(b"v3-stale-epoch-guard");
        let pq = MlDsa44ProofKeyPair::from_seed(*b"v3-stale-epoch-guard-pq-32-bytes");
        struct TestV3Signer(k256::schnorr::SigningKey, MlDsa44ProofKeyPair);
        impl AccountIdentityProofV3Signer for TestV3Signer {
            fn pq_public_key(&self) -> [u8; 1312] {
                self.1.public_key()
            }

            fn sign_classical_v3_proof(
                &self,
                request: &AccountIdentityProofV3Request,
            ) -> Result<[u8; 64], String> {
                use k256::schnorr::signature::hazmat::PrehashSigner;
                Ok(self
                    .0
                    .sign_prehash(&request.proof_event_id()?)
                    .map_err(|e| e.to_string())?
                    .to_bytes())
            }

            fn sign_pq_v3_proof(&self, tbs: &[u8]) -> Result<[u8; 2420], String> {
                self.1.sign_deterministic(tbs)
            }
        }
        let mut supported = default_group_components();
        supported.insert(NOSTR_ROUTING_COMPONENT_ID);
        let mut engine = EngineBuilder::new(storage.clone())
            .identity(key.verifying_key().to_bytes().to_vec())
            .protocol_profile(ProtocolProfile::Current)
            .supported_app_components(supported)
            .account_identity_proof_signer(Arc::new(super::test_support::SeedProofSigner(
                key.clone(),
            )))
            .account_identity_proof_v3_signer(Arc::new(TestV3Signer(key, pq)))
            .peeler(Box::new(super::test_support::PassthroughPeeler))
            .build()
            .unwrap();

        let (gid, _) = engine
            .create_group(CreateGroupRequest {
                name: "Stale Guard".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();

        let (stale_epoch, stale_tag, stale_required) = engine
            .with_mls_group(&gid, |mls_group| {
                Ok((
                    mls_group.epoch().as_u64(),
                    mls_group.confirmation_tag().clone(),
                    crate::app_components::required_app_components_of_group(mls_group)?,
                ))
            })
            .unwrap();

        // Advance the group epoch and add NOSTR_ROUTING_COMPONENT_ID to app_components.
        let mut updated_required = stale_required.clone();
        updated_required.insert(NOSTR_ROUTING_COMPONENT_ID);
        let routing = NostrRoutingV1::new([0x33; 32], vec!["wss://relay.example".into()]).unwrap();
        let SendResult::GroupEvolution { pending, .. } = engine
            .send(SendIntent::UpdateAppComponents {
                group_id: gid.clone(),
                updates: vec![
                    AppComponentData {
                        component_id: APP_COMPONENTS_COMPONENT_ID,
                        data: encode_components_list(&updated_required.ids),
                    },
                    AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: encode_nostr_routing_v1(&routing).unwrap(),
                    },
                ],
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution");
        };
        engine.confirm_published(pending).unwrap();

        // Attempting non-queueing activation pinned to the pre-advance snapshot must fail
        // closed without queueing or overwriting NOSTR_ROUTING_COMPONENT_ID.
        let err = engine
            .accept_send_with_audit_context(
                SendIntent::UpdateAppComponents {
                    group_id: gid.clone(),
                    updates: vec![AppComponentData {
                        component_id: APP_COMPONENTS_COMPONENT_ID,
                        data: encode_components_list(&stale_required.ids),
                    }],
                },
                None,
                SendAcceptance::PrepareWithoutQueueingAtState {
                    expected_epoch: stale_epoch,
                    expected_confirmation_tag: stale_tag,
                },
                cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode::Inline,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            EngineError::InvalidTransition(cgka_traits::engine_state::InvalidTransition {
                from: "Unsettled",
                to: "EnableAccountIdentityProofV3",
                ..
            })
        ));
        assert!(
            storage
                .list_queued_outbound_intents(&gid)
                .unwrap()
                .is_empty(),
            "stale state refusal must not queue an outbound intent"
        );
        let current_required = engine
            .with_mls_group(
                &gid,
                crate::app_components::required_app_components_of_group,
            )
            .unwrap();
        assert!(current_required.contains(NOSTR_ROUTING_COMPONENT_ID));
    }
}
