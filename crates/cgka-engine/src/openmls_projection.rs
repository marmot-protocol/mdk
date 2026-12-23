//! Bytes-first OpenMLS projection and canonicalization helpers.
//!
//! OpenMLS protocol objects are intentionally consumed by processing APIs.
//! The canonicalization contract should therefore retain bytes and derived
//! observations, not long-lived OpenMLS values. This module can either
//! snapshot-and-replay messages for candidate materialization or apply a
//! selected canonical branch to retained storage.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::provider::{EngineCrypto, EngineOpenMlsProvider, new_crypto};
use crate::roster_tag_keys::RosterTagSighting;
use crate::snapshot_guard::{RewindSite, Rewinds};
use cgka_traits::app_event::AppMessageRetentionDecision;
use cgka_traits::engine::CommitOrderingPriority;
use cgka_traits::error::EngineError;
use cgka_traits::group::{Member, ProtocolProfile};
use cgka_traits::message::{MessageState, OwnApplicationConvergenceStamp, StoredMessagePayload};
use cgka_traits::storage::{StorageError, StorageProvider};
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use openmls::group::{
    MlsGroup, MlsGroupStateError, ProcessMessageError, ResolveAppDataCommitError, StageCommitError,
    ValidationError,
};
use openmls::messages::proposals_in::{ProposalIn, ProposalOrRefIn};
use openmls::prelude::{
    BasicCredential, ContentType, MlsMessageBodyIn, MlsMessageIn, ProcessedMessage,
    ProcessedMessageContent, Proposal, ProtocolMessage, Sender, WireFormat,
};
use openmls_traits::OpenMlsProvider;
use sha2::{Digest, Sha256};
use tls_codec::{Deserialize as _, Serialize as TlsSerialize};

use crate::canonicalization::{
    CanonicalizationError, CanonicalizationInput, CanonicalizationPolicy, CanonicalizationResult,
    CanonicalizationState, ConvergenceStatus, DeferredMessage, DeferredMessageReason,
    DroppedMessage, DroppedMessageReason, InvalidatedAppMessageReason, MaterializedCandidate,
    MessageKind, OutboundIntent, PeeledMessage, PeeledMessageKind,
};
use crate::capability_manager::required_capabilities_from_group;
use crate::convergence::BranchCandidate;

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "tests read stored records directly to assert what the engine persisted"
)]
#[path = "openmls_projection/tests.rs"]
mod graph_tests;

pub(crate) mod group_activity;
mod resumable;
pub(crate) use resumable::{
    CanonicalReplay, PeelReplay, ReplaySlice, candidate_peel_slice, canonicalize_stored_slice,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenMlsContentKind {
    Application,
    Proposal,
    Commit,
    Welcome,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenMlsMessageProjection {
    pub kind: OpenMlsContentKind,
    pub source_epoch: Option<u64>,
    pub message_digest: [u8; 32],
}

impl OpenMlsMessageProjection {
    fn required_source_epoch(&self) -> Result<u64, OpenMlsProjectionError> {
        self.source_epoch
            .ok_or(OpenMlsProjectionError::UnsupportedMessageKind(self.kind))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenMlsCandidatePath {
    pub branch_id: String,
    pub messages: Vec<TransportMessage>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenMlsMaterializedCandidate {
    pub branch_id: String,
    pub fork_epoch: u64,
    pub tip_epoch: u64,
    pub tip_priority: CommitOrderingPriority,
    pub tip_committer: Vec<u8>,
    pub tip_digest: [u8; 32],
    pub commit_message_ids: Vec<String>,
    pub consumed_proposal_refs: Vec<String>,
    pub observations: Vec<OpenMlsReplayObservation>,
    /// Authenticated state identity at every epoch materialized while replaying
    /// this branch. Locally authored applications use it to prove which
    /// candidate state encrypted their otherwise undecryptable own ciphertext.
    pub epoch_authenticators: BTreeMap<u64, String>,
}

impl OpenMlsMaterializedCandidate {
    pub fn branch_candidate(&self) -> BranchCandidate {
        BranchCandidate {
            id: self.branch_id.clone(),
            fork_epoch: self.fork_epoch,
            tip_epoch: self.tip_epoch,
            tip_priority: self.tip_priority,
            tip_committer: self.tip_committer.clone(),
            tip_digest: self.tip_digest,
            app_witnesses: vec![],
        }
    }

    pub fn canonical_materialized_candidate(&self) -> MaterializedCandidate {
        self.canonical_materialized_candidate_with_proposal_ids(&BTreeMap::new())
    }

    pub fn canonical_materialized_candidate_with_proposal_ids(
        &self,
        proposal_id_by_ref: &BTreeMap<String, String>,
    ) -> MaterializedCandidate {
        MaterializedCandidate {
            branch: self.branch_candidate(),
            commit_message_ids: self.commit_message_ids.clone(),
            consumed_proposal_ids: self
                .consumed_proposal_refs
                .iter()
                .map(|proposal_ref| {
                    proposal_id_by_ref
                        .get(proposal_ref)
                        .cloned()
                        .unwrap_or_else(|| proposal_ref.clone())
                })
                .collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenMlsCanonicalizationBatch {
    pub state: CanonicalizationState,
    pub candidate_paths: Vec<OpenMlsCandidatePath>,
    pub pending_messages: Vec<TransportMessage>,
    /// Hex ids of app messages in `pending_messages` already applied on a prior
    /// pass (stored `Processed`), re-admitted for witness scoring only — never
    /// re-delivered. Empty for callers that pass only fresh messages.
    pub already_delivered_app_ids: BTreeSet<String>,
    pub outbound_intents: Vec<OutboundIntent>,
    pub policy: CanonicalizationPolicy,
    pub now_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredCommitMessage {
    message: TransportMessage,
    source_epoch: u64,
    digest: [u8; 32],
    state: MessageState,
}

#[derive(Clone, Debug)]
struct CandidatePathProbe {
    messages: Vec<TransportMessage>,
    digests: Vec<[u8; 32]>,
    tip_epoch: u64,
    /// The materialized candidate from the probe that produced this node (folding only
    /// pending proposals — not applications). `None` only for the empty seed node, which is
    /// never completed. Retained so a completed path can be reused by the canonicalization
    /// core without a second full replay (#635), on the app-free path where it is
    /// byte-identical to a fresh materialize.
    materialized: Option<OpenMlsMaterializedCandidate>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredOpenMlsCandidatePathResult {
    candidate_paths: Vec<OpenMlsCandidatePath>,
    /// Terminal materialized candidates for `candidate_paths`, in the same order. Reusable by
    /// the canonicalization core only when the pass has no pending application messages (the
    /// BFS folds proposals but not applications), otherwise the core re-materializes. Empty
    /// (or shorter than `candidate_paths`) means "do not reuse".
    materialized: Vec<OpenMlsMaterializedCandidate>,
    invalid_commit_drops: Vec<DroppedMessage>,
    /// Stored commit inputs that could not reach any candidate parent in this
    /// frozen batch and did not fail validation terminally.
    unmaterialized_commit_ids: Vec<String>,
}

/// Bounds the total OpenMLS replay round-trips a single convergence pass may perform, so
/// attacker-driven same-epoch commit branching cannot amplify into unbounded CPU/IO (#635).
/// The pass fails closed (`ReplayBudgetExceeded`) rather than returning a partial result.
struct ReplayBudget {
    remaining: u64,
    consumed: u64,
    #[cfg(test)]
    probe_measurements: Vec<(usize, u128)>,
}

/// Multiplicative slack over the linear `commits × (max_rewind_commits + 1)` probe estimate.
/// Generous enough that legitimate forks never trip the budget; small enough that pathological
/// `B^D` branching fails closed well before it materializes.
pub(crate) const CANDIDATE_REPLAY_BUDGET_SLACK: u64 = 4;
/// Floor so tiny passes (few commits, shallow rewind) always have headroom.
pub(crate) const CANDIDATE_REPLAY_BUDGET_FLOOR: u64 = 32;

impl ReplayBudget {
    fn new(limit: u64) -> Self {
        Self {
            remaining: limit,
            consumed: 0,
            #[cfg(test)]
            probe_measurements: Vec::new(),
        }
    }

    /// Unlimited budget for callers outside the bounded convergence BFS (e.g. the public
    /// `materialize_openmls_candidate_paths`, used directly by conformance vectors).
    fn unlimited() -> Self {
        Self {
            remaining: u64::MAX,
            consumed: 0,
            #[cfg(test)]
            probe_measurements: Vec::new(),
        }
    }

    /// Derive the per-pass replay ceiling from the number of competing commits and the rewind
    /// horizon. Saturating throughout so a hostile large input cannot overflow into a small cap.
    fn for_pass(commit_count: usize, max_rewind_commits: u64) -> Self {
        let limit = (commit_count as u64)
            .saturating_mul(max_rewind_commits.saturating_add(1))
            .saturating_mul(CANDIDATE_REPLAY_BUDGET_SLACK)
            .saturating_add(CANDIDATE_REPLAY_BUDGET_FLOOR);
        Self::new(limit)
    }

    fn consume(&mut self) -> Result<(), OpenMlsProjectionError> {
        if self.remaining == 0 {
            return Err(OpenMlsProjectionError::ReplayBudgetExceeded);
        }
        self.remaining -= 1;
        self.consumed = self.consumed.saturating_add(1);
        Ok(())
    }
}

struct ReplayFeedback<'a> {
    rejected_proposals: &'a mut Vec<DroppedMessage>,
    missing_proposal: bool,
}

impl<'a> ReplayFeedback<'a> {
    fn new(rejected_proposals: &'a mut Vec<DroppedMessage>) -> Self {
        Self {
            rejected_proposals,
            missing_proposal: false,
        }
    }
}

#[derive(Clone, Debug)]
enum CandidatePathProbeResult {
    MissingProposal,
    Materialized(Option<OpenMlsMaterializedCandidate>),
    RejectedProposal {
        message_id: String,
        category: cgka_traits::ingest::ProposalRejectionCategory,
    },
    InvalidCommit {
        message_id: String,
        rejection_category: Option<cgka_traits::ingest::ProposalRejectionCategory>,
    },
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ReplayProfilePolicy {
    pub(crate) reject_legacy_group_additions: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct StoredCanonicalizationOptions<'a> {
    pub(crate) replay_profile: ReplayProfilePolicy,
    pub(crate) admitted_message_ids: Option<&'a [MessageId]>,
    pub(crate) admit_app_witnesses: bool,
    pub(crate) replay_probe_budget_override: Option<u64>,
    /// Engine-path seen-id snapshot, shared instead of copied into
    /// `CanonicalizationState.seen_message_ids` (up to 100k ids, up to 16
    /// canonicalizations per drain). `None` for public callers, whose state
    /// carries its own owned set.
    pub(crate) shared_seen_message_ids: Option<std::sync::Arc<BTreeSet<String>>>,
}

impl Default for StoredCanonicalizationOptions<'_> {
    fn default() -> Self {
        Self {
            replay_profile: ReplayProfilePolicy::default(),
            admitted_message_ids: None,
            admit_app_witnesses: true,
            replay_probe_budget_override: None,
            shared_seen_message_ids: None,
        }
    }
}

#[derive(Clone, Debug)]
struct StoredOpenMlsCanonicalizationWork {
    state: CanonicalizationState,
    shared_seen_message_ids: Option<std::sync::Arc<BTreeSet<String>>>,
    commit_messages: Vec<StoredCommitMessage>,
    pending_messages: Vec<TransportMessage>,
    /// App ids in `pending_messages` re-admitted for witness scoring only (stored
    /// `Processed`). See [`OpenMlsCanonicalizationBatch::already_delivered_app_ids`].
    already_delivered_app_ids: BTreeSet<String>,
    outbound_intents: Vec<OutboundIntent>,
    policy: CanonicalizationPolicy,
    now_ms: u64,
    replay_start_epoch: u64,
    own_commits: PrevalidatedOwnCommits,
    profile_policy: ReplayProfilePolicy,
    admit_app_witnesses: bool,
    replay_probe_budget_override: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenMlsReplayObservation {
    ProposalStored {
        message_id: String,
        source_epoch: u64,
        proposal_ref: String,
    },
    CommitStaged {
        message_id: String,
        source_epoch: u64,
        resulting_epoch: u64,
        priority: CommitOrderingPriority,
        committer: Vec<u8>,
        consumed_proposal_refs: Vec<String>,
    },
    ApplicationProcessed {
        message_id: String,
        source_epoch: u64,
        sender: Vec<u8>,
        /// The MLS leaf that sent it at `source_epoch`.
        sender_leaf_index: Option<u32>,
        payload: Vec<u8>,
        /// Retention policy authenticated at `source_epoch`; `None` when the
        /// source epoch preceded the replay window and no retained anchor was
        /// available to recover it (never substituted from tip state).
        retention: Option<AppMessageRetentionDecision>,
        authority: Option<cgka_traits::app_event::AppMessageAuthority>,
        /// Captured while the group sits at `source_epoch`; later commits in
        /// the same pass may prune that epoch's retained anchor.
        encrypted_media_secret: Option<cgka_traits::EncryptedMediaSecret>,
        decrypted_payload_ref: String,
    },
    OwnApplicationSent {
        message_id: String,
        source_epoch: u64,
        sender: Vec<u8>,
        source_epoch_authenticator: String,
    },
    Ignored {
        message_id: String,
        kind: OpenMlsContentKind,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OpenMlsReplayOutput {
    observations: Vec<OpenMlsReplayObservation>,
    group_changes: Vec<AppliedGroupChanges>,
    final_epoch: u64,
    final_members: Vec<Member>,
    /// The members the disband this canonical apply merged ended
    /// (`disband::former_members_of` its parent tree): the committed roster
    /// of a Disbanded result. `None` when it merged no disband, and for a
    /// candidate probe.
    disband_former_members: Option<Vec<Member>>,
    epoch_authenticators: BTreeMap<u64, String>,
    /// What each roster state a canonical apply reached listed of its slots'
    /// tag signature keys, in the order it reached them, for the caller to
    /// record in the apply's transaction (mdk#2761). Empty for a candidate
    /// probe.
    roster_tag_keys: Vec<RosterTagSighting>,
    /// Durable `ReInit` and device-roster departure state tracked during
    /// canonical replay; `None` for candidate probes.
    final_group_state: Option<ReplayedGroupRecordState>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReplayedGroupRecordState {
    leaf_incarnations: BTreeMap<u32, EpochId>,
    reinit_offers: Vec<cgka_traits::group::ReceivedReInitOffer>,
    device_roster_departures: Vec<cgka_traits::group::DeviceRosterDeparture>,
}

impl ReplayedGroupRecordState {
    fn from_group(group: &cgka_traits::group::Group) -> Self {
        Self {
            leaf_incarnations: group.leaf_incarnations.clone(),
            reinit_offers: group.reinit_offers.clone(),
            device_roster_departures: group.device_roster_departures.clone(),
        }
    }
}

/// Presentation output stays private; public replay observations retain their API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AppliedGroupChanges {
    pub(crate) commit_id: MessageId,
    pub(crate) resulting_epoch: EpochId,
    pub(crate) changes: Vec<(MemberId, cgka_traits::engine::GroupStateChange)>,
}

pub(crate) struct OpenMlsApplyOutput {
    pub(crate) observations: Vec<OpenMlsReplayObservation>,
    pub(crate) group_changes: Vec<AppliedGroupChanges>,
    pub(crate) roster_tag_keys: Vec<RosterTagSighting>,
}

#[derive(Debug)]
pub enum OpenMlsProjectionError {
    Decode(String),
    EmptyCandidatePath(String),
    CandidatePathDidNotCommit(String),
    UnsupportedMessageKind(OpenMlsContentKind),
    MissingGroup,
    Snapshot(String),
    Replay(String),
    RejectedProposal {
        message_id: String,
        category: cgka_traits::ingest::ProposalRejectionCategory,
    },
    UnauthorizedCommit {
        message_id: String,
    },
    InvalidCommit {
        message_id: String,
        reason: String,
        rejection_category: Option<cgka_traits::ingest::ProposalRejectionCategory>,
    },
    Serialize(String),
    Storage(String),
    InvalidPolicy(String),
    ReplayBudgetExceeded,
    /// A locally authored commit predates commit-addressed checkpoints. Its
    /// branch cannot be reconstructed safely from the network wire or an
    /// epoch-keyed anchor.
    MissingOwnCommitCheckpoint,
    /// A branch-addressed own-commit checkpoint restored state that does not
    /// match the resulting epoch and epoch authenticator stamped at confirm
    /// time. The apply is aborted and rolled back rather than installing an
    /// unverified lineage.
    CheckpointStateMismatch,
}

impl std::fmt::Display for OpenMlsProjectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenMlsProjectionError::Decode(e) => write!(f, "decode failed: {e}"),
            OpenMlsProjectionError::EmptyCandidatePath(path) => {
                write!(f, "candidate path has no messages: {path}")
            }
            OpenMlsProjectionError::CandidatePathDidNotCommit(path) => {
                write!(f, "candidate path did not stage a commit: {path}")
            }
            OpenMlsProjectionError::UnsupportedMessageKind(kind) => {
                write!(f, "unsupported MLS message kind for replay: {kind:?}")
            }
            OpenMlsProjectionError::MissingGroup => write!(f, "MLS group not found"),
            OpenMlsProjectionError::Snapshot(e) => write!(f, "snapshot failed: {e}"),
            OpenMlsProjectionError::Replay(e) => write!(f, "OpenMLS replay failed: {e}"),
            OpenMlsProjectionError::RejectedProposal { category, .. } => {
                write!(
                    f,
                    "rejected proposal: {}",
                    crate::app_components::proposal_rejection_category_tag(*category)
                )
            }
            OpenMlsProjectionError::UnauthorizedCommit { .. } => {
                write!(f, "unauthorized admin-gated commit")
            }
            OpenMlsProjectionError::InvalidCommit { reason, .. } => {
                write!(f, "invalid commit: {reason}")
            }
            OpenMlsProjectionError::Serialize(e) => write!(f, "serialize failed: {e}"),
            OpenMlsProjectionError::Storage(e) => write!(f, "storage failed: {e}"),
            OpenMlsProjectionError::InvalidPolicy(e) => {
                write!(f, "invalid convergence policy: {e}")
            }
            OpenMlsProjectionError::ReplayBudgetExceeded => {
                write!(f, "convergence replay budget exceeded")
            }
            OpenMlsProjectionError::MissingOwnCommitCheckpoint => {
                write!(f, "own commit has no branch-addressed checkpoint")
            }
            OpenMlsProjectionError::CheckpointStateMismatch => {
                write!(
                    f,
                    "own-commit checkpoint does not match its stamped post-merge state"
                )
            }
        }
    }
}

impl std::error::Error for OpenMlsProjectionError {}

impl From<StorageError> for OpenMlsProjectionError {
    fn from(e: StorageError) -> Self {
        OpenMlsProjectionError::Storage(format!("{e:?}"))
    }
}

/// Own published-and-confirmed commits usable as pre-validated candidate-path
/// segments during stored-convergence materialization.
///
/// MLS cannot process a device's own commit through `process_message`, so a
/// candidate path containing one cannot be materialized by replay alone: the
/// own commit's branch would silently drop out of branch selection and the
/// device could be reorged onto a losing sibling (or, with two forked
/// committers, the group could fork permanently). Instead, a confirmed own
/// commit, canonical or parked for convergence, whose ordering
/// stamp was persisted at confirm time is realized from its immutable,
/// commit-addressed canonical-state checkpoint, and its `CommitStaged`
/// observation is synthesized from that stamp after its public wire bytes
/// authenticate against the replayed source context.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PrevalidatedOwnCommits {
    /// Confirm-stamped canonical or parked own commits, keyed by wire digest.
    by_digest: BTreeMap<[u8; 32], cgka_traits::message::OwnCommitConvergenceStamp>,
    /// Locally authenticated app-message stamps, keyed by their stored wire id.
    /// These are loaded before a retained-anchor rollback because the rollback
    /// intentionally removes rows created after that anchor.
    application_by_id: BTreeMap<Vec<u8>, OwnApplicationConvergenceStamp>,
}

impl PrevalidatedOwnCommits {
    fn insert_stamped(
        &mut self,
        digest: [u8; 32],
        stamp: cgka_traits::message::OwnCommitConvergenceStamp,
    ) {
        self.by_digest.insert(digest, stamp);
    }

    fn stamp(&self, digest: &[u8; 32]) -> Option<&cgka_traits::message::OwnCommitConvergenceStamp> {
        self.by_digest.get(digest)
    }

    fn insert_application(&mut self, message_id: MessageId, stamp: OwnApplicationConvergenceStamp) {
        self.application_by_id
            .insert(message_id.as_slice().to_vec(), stamp);
    }

    fn application_stamp(&self, message_id: &MessageId) -> Option<&OwnApplicationConvergenceStamp> {
        self.application_by_id.get(message_id.as_slice())
    }
}

/// Build the convergence ordering stamp for a staged local commit, captured
/// while the staged commit is still attached (confirm time). See
/// [`cgka_traits::message::OwnCommitConvergenceStamp`].
///
/// Checkpoint identity and resulting epoch authentication are filled in by the
/// confirm path after the commit is merged.
///
/// `parent` is the group the commit is staged on, still at the commit's
/// source epoch: the same candidate parent state every receiver classifies the
/// commit against on replay, so the stamped priority equals theirs.
pub(crate) fn own_commit_stamp(
    parent: &MlsGroup,
    staged: &openmls::group::StagedCommit,
    committer: MemberId,
) -> Result<cgka_traits::message::OwnCommitConvergenceStamp, cgka_traits::error::EngineError> {
    let priority =
        crate::commit_class::classify_staged_commit(parent, staged, Some(parent.own_leaf_index()))?
            .priority();
    let mut consumed_proposal_refs = staged
        .queued_proposals()
        .map(|proposal| tls_hex(proposal.proposal_reference_ref()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| cgka_traits::error::EngineError::Serialize(format!("{e}")))?;
    consumed_proposal_refs.sort();
    consumed_proposal_refs.dedup();
    Ok(cgka_traits::message::OwnCommitConvergenceStamp {
        committer,
        priority,
        consumed_proposal_refs,
        checkpoint_id: None,
        resulting_epoch_authenticator: None,
    })
}

pub(crate) fn own_commit_checkpoint_id<S: StorageProvider>(
    storage: &S,
    message_id: &MessageId,
) -> Result<String, cgka_traits::error::EngineError> {
    let record = storage.get_message(message_id)?;
    let payload = StoredMessagePayload::decode(&record.payload)
        .map_err(|error| cgka_traits::error::EngineError::Serialize(error.to_string()))?;
    let wire = payload.as_openmls_wire().ok_or_else(|| {
        cgka_traits::error::EngineError::Serialize(
            "own commit record does not contain OpenMLS wire bytes".into(),
        )
    })?;
    let projection = project_mls_message(&wire.payload)
        .map_err(|error| cgka_traits::error::EngineError::Serialize(error.to_string()))?;
    if projection.kind != OpenMlsContentKind::Commit {
        return Err(cgka_traits::error::EngineError::Serialize(
            "own commit record is not a commit".into(),
        ));
    }
    Ok(format!(
        "openmls-own-commit-v1-{}",
        hex::encode(projection.message_digest)
    ))
}

pub(crate) fn own_commit_post_merge_epoch_authenticator(merged: &MlsGroup) -> String {
    hex::encode(merged.epoch_authenticator().as_slice())
}

/// Give retained proposal rows the same terminal disposition when a local
/// commit is confirmed that stored convergence assigns when it selects that
/// commit. The staged commit records consumed proposal references, while
/// MessageStorage is keyed by content-derived message ids, so re-project the
/// current-epoch proposal rows against the pre-merge group and match the exact
/// authenticated references.
pub(crate) fn mark_consumed_proposal_records_processed<S: StorageProvider>(
    storage: &S,
    crypto: &EngineCrypto,
    mls_group: &mut MlsGroup,
    group_id: &GroupId,
    source_epoch: EpochId,
    consumed_proposal_refs: &[String],
) -> Result<(), cgka_traits::error::EngineError> {
    if consumed_proposal_refs.is_empty() {
        return Ok(());
    }
    let consumed: BTreeSet<&str> = consumed_proposal_refs.iter().map(String::as_str).collect();
    let provider = EngineOpenMlsProvider::<S>::new(crypto, storage.mls_storage());
    for record in storage.list_messages(group_id, source_epoch)? {
        if record.epoch != source_epoch
            || !matches!(
                record.state,
                MessageState::Created | MessageState::Retryable
            )
        {
            continue;
        }
        let Ok(payload) = StoredMessagePayload::decode(&record.payload) else {
            continue;
        };
        let Some(message) = payload.as_openmls_wire() else {
            continue;
        };
        let Ok(Some(protocol)) = protocol_message_from_bytes(&message.payload) else {
            continue;
        };
        // Marmot's current handshake wire-format policy is public. Do not
        // replay a future private proposal here: OpenMLS decryption advances
        // the persisted secret tree, which is not an acceptable side effect
        // for disposition matching.
        if !matches!(&protocol, ProtocolMessage::PublicMessage(_)) {
            continue;
        }
        let Ok(processed) = mls_group.process_message(&provider, protocol) else {
            continue;
        };
        let ProcessedMessageContent::ProposalMessage(queued) = processed.into_content() else {
            continue;
        };
        let proposal_ref = tls_hex(queued.proposal_reference_ref())
            .map_err(|error| cgka_traits::error::EngineError::Serialize(error.to_string()))?;
        if consumed.contains(proposal_ref.as_str()) {
            storage.update_message_state(&record.id, MessageState::Processed)?;
        }
    }
    Ok(())
}

/// Mark the origin commit record `Processed` and, when a confirm-time stamp is
/// available, enrich its stored wire payload to `OwnCommitWire` in the same
/// write, so stored convergence can later rebuild this commit's branch as a
/// pre-validated candidate.
pub(crate) fn stamp_processed_own_commit_record<S: StorageProvider>(
    storage: &S,
    message_id: &MessageId,
    stamp: Option<cgka_traits::message::OwnCommitConvergenceStamp>,
) -> Result<(), cgka_traits::error::EngineError> {
    let Some(stamp) = stamp else {
        storage.update_message_state(message_id, MessageState::Processed)?;
        return Ok(());
    };
    let mut record = storage.get_message(message_id)?;
    let payload = StoredMessagePayload::decode(&record.payload)
        .map_err(|e| cgka_traits::error::EngineError::Serialize(format!("{e:?}")))?;
    let payload = match payload {
        StoredMessagePayload::OpenMlsWire(message)
        | StoredMessagePayload::OwnCommitWire { message, .. } => {
            StoredMessagePayload::own_commit_wire(message, stamp)
        }
        StoredMessagePayload::SignedOpenMlsWire {
            exact_message,
            openmls_message,
            own_application_stamp,
            ..
        } => StoredMessagePayload::SignedOpenMlsWire {
            exact_message,
            openmls_message,
            stamp: Some(stamp),
            own_application_stamp,
        },
        // Raw-transport rows never enter the OpenMLS candidate graph; a plain
        // state update preserves their shape.
        other @ (StoredMessagePayload::RawTransport(_)
        | StoredMessagePayload::OutboundWelcome { .. }
        | StoredMessagePayload::StagedInviteWelcome { .. }
        | StoredMessagePayload::StagedSiblingWelcome { .. }
        | StoredMessagePayload::OutboundSiblingWelcome { .. }
        | StoredMessagePayload::UnsealedWelcome { .. }) => other,
    };
    record.state = MessageState::Processed;
    record.payload = payload
        .encode()
        .map_err(|e| cgka_traits::error::EngineError::Serialize(format!("{e:?}")))?;
    storage.put_message(&record)?;
    Ok(())
}

pub fn project_mls_message(
    bytes: &[u8],
) -> Result<OpenMlsMessageProjection, OpenMlsProjectionError> {
    Ok(project_protocol_message(bytes)?.0)
}

/// [`project_mls_message`] that also hands back the parsed
/// [`ProtocolMessage`] (`None` for a Welcome), so a caller that goes on to
/// process the message pays one TLS parse instead of two.
pub(crate) fn project_protocol_message(
    bytes: &[u8],
) -> Result<(OpenMlsMessageProjection, Option<ProtocolMessage>), OpenMlsProjectionError> {
    let digest = message_digest(bytes);
    let msg = MlsMessageIn::tls_deserialize_exact(bytes)
        .map_err(|e| OpenMlsProjectionError::Decode(format!("{e:?}")))?;
    let body = msg.extract();
    let Some(protocol) = protocol_message_from_body(body)? else {
        return Ok((
            OpenMlsMessageProjection {
                kind: OpenMlsContentKind::Welcome,
                source_epoch: None,
                message_digest: digest,
            },
            None,
        ));
    };
    let projection = OpenMlsMessageProjection {
        kind: kind_from_content_type(protocol.content_type()),
        source_epoch: Some(protocol.epoch().as_u64()),
        message_digest: digest,
    };
    Ok((projection, Some(protocol)))
}

/// Retire unresolved commits that a verified replacement Welcome superseded.
///
/// A replacement Welcome discards this device's live OpenMLS copy
/// (`clear_live_openmls_group_on_storage`) and installs a new one whose history
/// begins at `replacement_epoch`. Every unresolved commit retained below that
/// epoch was retained against the discarded copy: applying it needs a rewind to
/// its own source epoch, and the state that rewind would land on no longer
/// exists locally and was superseded on the fleet's branch by the very commits
/// that removed and re-added this device. Left unresolved they are not merely
/// dead — `historical_replay_start_epoch` takes the `min` source epoch over
/// unresolved rows to pick a pass's rewind target, so an anchor-less one drags
/// every later pass into `MissingRetainedAnchor` and re-halts the group the
/// Welcome just repaired.
///
/// `replacement_epoch` MUST come from the processed Welcome's own
/// `MlsGroup::epoch()` — authenticated material this device derived locally —
/// never from an inbound message's claimed epoch. A row's own claimed source
/// epoch decides only its own fate here, and only in the safe direction: a
/// forged high claim leaves the row exactly as unresolved as it already was.
///
/// Commits only. Application messages from the prior membership interval stay
/// untouched: they may still be decryptable from retained epoch secrets, which
/// is why a replacement Welcome records `join_epoch = 0` rather than applying a
/// pre-membership lower bound.
///
/// Runs on the caller's transactional handle — this is part of the join's
/// durable unit, not a separate best-effort sweep.
pub(crate) fn retire_commits_superseded_by_replacement_welcome<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    replacement_epoch: u64,
    now: u64,
) -> Result<Vec<(MessageId, EpochId)>, cgka_traits::error::EngineError> {
    let mut retired = Vec::new();
    for record in storage.list_messages(group_id, EpochId(0))? {
        if record.state != MessageState::Sent && !unresolved_commit_state(record.state) {
            continue;
        }
        // Fail open on unreadable rows, exactly as the stale-deferred sweep
        // does: this maintenance path must not turn unrelated storage damage
        // into a failed repair.
        let Some(source_epoch) = stored_commit_epoch(&record.payload) else {
            continue;
        };
        if source_epoch >= replacement_epoch {
            continue;
        }
        storage.update_message_state(&record.id, MessageState::EpochInvalidated)?;
        crate::ratchet_tree_custody::condemn_blob_for_commit(
            storage,
            group_id,
            &record.id,
            "epoch_invalidated",
            true,
            now,
        )?;
        retired.push((record.id, EpochId(source_epoch)));
    }
    Ok(retired)
}

/// Re-open the raw transport rows the eviction era refused, so the join's own
/// replay can process them.
///
/// `Failed` on these rows is a verdict on the local copy this Welcome discards,
/// not on the message: builds before #1840 recorded every post-removal message
/// `Failed`, and `Failed` is invisible to `replay_buffered_messages`, outside
/// `unresolved_commit_state`, and answers `Duplicate` on redelivery. A commit
/// that raced ahead of the re-add Welcome would stay lost for good. Flipping
/// the rows to `Retryable` lets the replay the join runs anyway apply it from
/// the copy we already hold, with no dependence on relay redelivery.
///
/// Raw transport rows only: content-derived rows carry a verdict from a seam
/// that authenticated them. `refused_at_or_above` is the discarded record's own
/// epoch — the engine's stamp on every eviction-era refusal — used only to
/// narrow which rows are looked at, never to judge a message; it is
/// over-inclusive on a copy whose roster was never mirrored, which is benign.
///
/// At most [`MAX_DEFERRED_ROWS_PER_SWEEP`] ELIGIBLE raw rows are re-opened,
/// from the newest end (`list_messages_in_states` returns insert order). That
/// bound is the join's SYNCHRONOUS-REPLAY BUDGET, not a judgement about which
/// rows deserve recovery — it cannot be one, because a raw row is a sealed
/// wrapper and this helper holds no epoch secret to tell a commit from an
/// application message. It has to stay a bound: a re-opened row the new copy
/// cannot decrypt lands `PeelDeferred` and holds a slot in the bounded
/// per-group cap for its residence deadline, so a chatty removal interval
/// would otherwise park that whole cap on content unreadable by construction.
///
/// Every OTHER eligible row is RELEASED, newest-first, rather than left
/// `Failed`. `Failed` is a dead end: `recorded_message_outcome` answers
/// `Duplicate` for it, nothing prunes `cgka_messages` on a schedule, and this
/// helper is the only reader of `Failed` rows in the engine — so relay
/// redelivery could never rescue such a row either. Releasing drops the
/// retained bytes WITHOUT a terminal deduplication verdict
/// (`MessageStorage::release_message_for_replay`), so exact-id redelivery
/// processes the message normally. That is the same footing the removed copy's
/// retention ring leaves its own evicted rows on
/// (`Engine::evict_oldest_retained_row_past_the_removed_ring`), which is what
/// the bound's remainder owes these. No cap accounting is involved: a `Failed`
/// row holds no deferred-peel slot.
///
/// Release is per-row and monotone, so a mid-sweep error is not a torn write.
/// The backend records the host receipt BEFORE it deletes any bytes, so a
/// failing row keeps both its bytes and its `Failed` state, rows not yet
/// reached keep theirs, and rows already released stay repaired; the caller
/// warns and the join stands. The receipt journal is capacity-bounded, so a
/// removal interval long enough to exhaust it stops the sweep there: those
/// remaining rows stay `Failed`, and nothing later reaches them. Newest-first
/// is what makes that survivable — the rows nearest the raced set are released
/// before any capacity failure can fire.
///
/// A re-opened row gets another trip through ingest, not a guaranteed recovery.
/// Its wrapper is sealed under a per-epoch exporter secret, so it peels only
/// while a retained anchor at its epoch survives; otherwise it lands
/// `PeelDeferred` and holds a bounded-cap slot until its residence deadline
/// retires it. An eviction-era commit among them meets the install-epoch floor
/// in `commit_is_below_this_copys_history` and terminalizes as past-epoch
/// traffic instead of being mistaken for a rival.
///
/// Runs after the join's write transaction, not inside it: telling raw from
/// content decodes payload blobs, which the sibling retirement helpers keep out
/// of write transactions. It is idempotent and no failure of it leaves the
/// group worse off than before the join, so the caller treats an error as
/// best-effort. Like every `Retryable`
/// row, a crash before the replay leaves the rows retained until the next
/// publish resolution or re-join replays them; hydration does not replay.
pub(crate) fn reopen_rows_refused_by_the_removed_copy<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    refused_at_or_above: EpochId,
) -> Result<RefusedRowRepair, cgka_traits::error::EngineError> {
    let candidates =
        storage.list_messages_in_states(group_id, &[MessageState::Failed], refused_at_or_above)?;
    // Filter BEFORE the bound, lazily: the bound counts rows this can act on,
    // never rows it merely looked at. A content-derived or undecodable row that
    // happens to sit newer would otherwise spend a slot, and the row it
    // displaces is the OLDEST raced commit — the one the rest of the chain
    // hangs off. Fail open on unreadable rows, exactly as the retirement sweep
    // above does: this repair must not turn unrelated storage damage into a
    // failed join. Those rows are left alone entirely — neither re-opened nor
    // released — because a payload this cannot decode is not evidence that the
    // row is ours to retire.
    let mut eligible_newest_first = candidates.into_iter().rev().filter(|record| {
        StoredMessagePayload::decode(&record.payload)
            .is_ok_and(|payload| payload.as_raw_transport().is_some())
    });
    let mut repair = RefusedRowRepair::default();
    // One pass over one iterator: the newest rows fill the replay budget, and
    // whatever the budget could not take continues from where it stopped, so
    // no row is both re-opened and released and none is skipped between them.
    for record in eligible_newest_first
        .by_ref()
        .take(crate::message_processor::MAX_DEFERRED_ROWS_PER_SWEEP)
    {
        storage.update_message_state(&record.id, MessageState::Retryable)?;
        repair.reopened += 1;
    }
    for record in eligible_newest_first {
        storage.release_message_for_replay(&record)?;
        repair.released += 1;
    }
    Ok(repair)
}

/// What [`reopen_rows_refused_by_the_removed_copy`] did, as aggregate counts
/// for the caller's privacy-safe trace.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RefusedRowRepair {
    /// Rows flipped to `Retryable` for the join's own replay.
    pub(crate) reopened: usize,
    /// Rows whose retained bytes were dropped without a terminal deduplication
    /// verdict, so exact-id redelivery can still process them.
    pub(crate) released: usize,
}

/// Retire deferred commits that can no longer enter the retained candidate
/// graph.
///
/// The pass seeder intentionally lists only rows at or above the retained
/// anchor. Without this pre-seed sweep, an orphaned commit that aged below the
/// anchor would stop being admitted before canonicalization could give it a
/// terminal disposition, leaving it `ConvergenceDeferred` forever. Malformed,
/// non-OpenMLS, and non-commit rows remain untouched: this maintenance path
/// must not turn old unrelated storage damage into a convergence failure.
pub(crate) fn retire_stale_convergence_deferred_commits<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    retained_anchor_epoch: u64,
    now: u64,
) -> Result<Vec<(MessageId, EpochId)>, OpenMlsProjectionError> {
    storage.with_transaction(|storage| {
        let records = storage.list_messages_in_states(
            group_id,
            &[MessageState::ConvergenceDeferred],
            EpochId(0),
        )?;
        let mut retired = Vec::new();

        for record in records {
            let Some(source_epoch) = stored_commit_epoch(&record.payload) else {
                continue;
            };
            if source_epoch >= retained_anchor_epoch {
                continue;
            }

            storage.update_message_state(&record.id, MessageState::EpochInvalidated)?;
            crate::ratchet_tree_custody::condemn_blob_for_commit(
                storage,
                group_id,
                &record.id,
                "epoch_invalidated",
                true,
                now,
            )
            .map_err(|e| {
                OpenMlsProjectionError::Storage(format!("condemn invalidated blob: {e:?}"))
            })?;
            retired.push((record.id, EpochId(source_epoch)));
        }

        Ok(retired)
    })
}

fn stored_commit_epoch(payload: &[u8]) -> Option<u64> {
    let stored = StoredMessagePayload::decode(payload).ok()?;
    let projection = project_mls_message(&stored.as_openmls_wire()?.payload).ok()?;
    match projection.kind {
        OpenMlsContentKind::Commit => projection.source_epoch,
        _ => None,
    }
}

/// Fail-open decode of a stored payload into its openmls-wire
/// [`TransportMessage`] and MLS [`OpenMlsMessageProjection`]. Returns `None`
/// when the row cannot be decoded, is not an openmls-wire payload, or does not
/// project — the three-step `decode -> as_openmls_wire -> project_mls_message`
/// chain used by the send-gate (mdk#752 review). Callers that must treat such a
/// row as an error (e.g. a `Processed` row during a convergence apply) keep
/// their own error-propagating chain rather than call this.
pub(crate) fn decode_openmls_wire_projection(
    payload: &[u8],
) -> Option<(TransportMessage, OpenMlsMessageProjection)> {
    let stored = StoredMessagePayload::decode(payload).ok()?;
    let message = stored.as_openmls_wire()?.clone();
    let projection = project_mls_message(&message.payload).ok()?;
    Some((message, projection))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LateApplicationEnrichment {
    Skip,
    FromRetainedAnchors,
}

/// Standalone callers hold no engine session: on a backend without atomic
/// group savepoints, a replay window whose restore fails keeps its snapshot
/// for the next open, and nothing refuses the group meanwhile.
pub fn replay_openmls_messages<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    messages: &[TransportMessage],
) -> Result<Vec<OpenMlsReplayObservation>, OpenMlsProjectionError> {
    replay_openmls_messages_prevalidated_output_inner(
        storage,
        &Rewinds::default(),
        group_id,
        messages,
        &PrevalidatedOwnCommits::default(),
        ReplayProfilePolicy::default(),
        None,
        LateApplicationEnrichment::FromRetainedAnchors,
    )
    .map(|output| output.observations)
}

#[cfg(test)]
fn replay_openmls_messages_prevalidated_output<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    messages: &[TransportMessage],
    own_commits: &PrevalidatedOwnCommits,
    profile_policy: ReplayProfilePolicy,
) -> Result<OpenMlsReplayOutput, OpenMlsProjectionError> {
    replay_openmls_messages_prevalidated_output_inner(
        storage,
        rewinds,
        group_id,
        messages,
        own_commits,
        profile_policy,
        None,
        LateApplicationEnrichment::Skip,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "each input is a distinct piece of replay context shared down the projection call chain"
)]
fn replay_openmls_messages_prevalidated_output_inner<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    messages: &[TransportMessage],
    own_commits: &PrevalidatedOwnCommits,
    profile_policy: ReplayProfilePolicy,
    feedback: Option<&mut ReplayFeedback<'_>>,
    late_enrichment: LateApplicationEnrichment,
) -> Result<OpenMlsReplayOutput, OpenMlsProjectionError> {
    let output = crate::snapshot_guard::contained_speculative!(
        storage,
        rewinds,
        group_id,
        RewindSite::Replay,
        &replay_snapshot_suffix(group_id, messages),
        |storage| {
            let mut output = replay_openmls_messages_window(
                storage,
                group_id,
                messages,
                own_commits,
                profile_policy,
                feedback,
            )
            .map_err(ReplayWindowError)?;
            if late_enrichment == LateApplicationEnrichment::FromRetainedAnchors {
                enrich_late_observations_in_active_window(
                    storage,
                    group_id,
                    &mut output.observations,
                )
                .map_err(ReplayWindowError)?;
            }
            Ok(output)
        }
    )
    .map_err(|ReplayWindowError(error)| error)?;
    crate::test_crash_hooks::pause_if_requested("candidate-replay-after-restoration");
    Ok(output)
}

/// A contained replay window's error. The guard's own storage failures read as
/// snapshot failures, as they always have.
struct ReplayWindowError(OpenMlsProjectionError);

impl From<StorageError> for ReplayWindowError {
    fn from(error: StorageError) -> Self {
        Self(OpenMlsProjectionError::Snapshot(format!("{error:?}")))
    }
}

// The window body of a replay probe: replay `messages` onto the current state.
// Kept separate so tests can compare identical replay work with and without
// the savepoint. Production callers enter through the contained wrapper.
fn replay_openmls_messages_window<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    messages: &[TransportMessage],
    own_commits: &PrevalidatedOwnCommits,
    profile_policy: ReplayProfilePolicy,
    feedback: Option<&mut ReplayFeedback<'_>>,
) -> Result<OpenMlsReplayOutput, OpenMlsProjectionError> {
    let result = process_openmls_messages_inner(
        storage,
        group_id,
        messages,
        own_commits,
        profile_policy,
        None,
        feedback,
    );
    #[cfg(test)]
    candidate_branch_peel_halt_tests::panic_after_replay_if_requested();
    // A crash fixture must successfully process its candidate before signaling
    // readiness; an invalid fixture must not pass by killing an unchanged probe.
    if result.is_ok() {
        crate::test_crash_hooks::pause_if_requested("candidate-replay-after-processing");
    }
    result
}

/// The same probe behind a guard but no savepoint, for tests that compare the
/// two.
#[cfg(test)]
fn replay_openmls_messages_probe<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    messages: &[TransportMessage],
    own_commits: &PrevalidatedOwnCommits,
    profile_policy: ReplayProfilePolicy,
) -> Result<OpenMlsReplayOutput, OpenMlsProjectionError> {
    let guard = crate::snapshot_guard::SnapshotRollbackGuard::create_for_test(
        storage,
        group_id.clone(),
        RewindSite::Replay,
        &replay_snapshot_suffix(group_id, messages),
    )
    .map_err(|e| OpenMlsProjectionError::Snapshot(format!("{e:?}")))?;
    let result = replay_openmls_messages_window(
        storage,
        group_id,
        messages,
        own_commits,
        profile_policy,
        None,
    );
    guard
        .commit()
        .map_err(|e| OpenMlsProjectionError::Snapshot(format!("{e:?}")))?;
    result
}

/// Standalone callers hold no engine session: on a backend without atomic
/// group savepoints, a replay window whose restore fails keeps its snapshot
/// for the next open, and nothing refuses the group meanwhile.
pub fn materialize_openmls_candidate_paths<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    paths: &[OpenMlsCandidatePath],
) -> Result<Vec<OpenMlsMaterializedCandidate>, OpenMlsProjectionError> {
    materialize_openmls_candidate_paths_budgeted(
        storage,
        &Rewinds::default(),
        group_id,
        paths,
        &PrevalidatedOwnCommits::default(),
        &mut ReplayBudget::unlimited(),
        ReplayProfilePolicy::default(),
        None,
        LateApplicationEnrichment::FromRetainedAnchors,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "each input is a distinct piece of replay context shared down the projection call chain"
)]
fn materialize_openmls_candidate_paths_budgeted<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    paths: &[OpenMlsCandidatePath],
    own_commits: &PrevalidatedOwnCommits,
    budget: &mut ReplayBudget,
    profile_policy: ReplayProfilePolicy,
    mut feedback: Option<&mut ReplayFeedback<'_>>,
    late_enrichment: LateApplicationEnrichment,
) -> Result<Vec<OpenMlsMaterializedCandidate>, OpenMlsProjectionError> {
    let mut candidates = Vec::with_capacity(paths.len());
    for path in paths {
        if path.messages.is_empty() {
            return Err(OpenMlsProjectionError::EmptyCandidatePath(
                path.branch_id.clone(),
            ));
        }
        budget.consume()?;
        // Test-only probe measurement (see clippy.toml).
        #[cfg(test)]
        #[expect(clippy::disallowed_methods, reason = "test-only probe measurement")]
        let probe_started = std::time::Instant::now();
        let replay = replay_openmls_messages_prevalidated_output_inner(
            storage,
            rewinds,
            group_id,
            &path.messages,
            own_commits,
            profile_policy,
            feedback.as_deref_mut(),
            late_enrichment,
        );
        #[cfg(test)]
        budget
            .probe_measurements
            .push((path.messages.len(), probe_started.elapsed().as_micros()));
        let replay = replay?;
        let observations = replay.observations;
        let mut fork_epoch: Option<u64> = None;
        let mut tip_epoch: Option<u64> = None;
        let mut commit_message_ids = Vec::new();
        let mut consumed_proposal_refs = Vec::new();
        let mut tip_priority = None;
        let mut tip_committer = None;

        for observation in &observations {
            let OpenMlsReplayObservation::CommitStaged {
                message_id,
                source_epoch,
                resulting_epoch,
                priority,
                committer,
                consumed_proposal_refs: commit_consumed_proposal_refs,
                ..
            } = observation
            else {
                continue;
            };
            fork_epoch = Some(fork_epoch.map_or(*source_epoch, |epoch| epoch.min(*source_epoch)));
            tip_epoch = Some(*resulting_epoch);
            tip_priority = Some(*priority);
            tip_committer = Some(committer.clone());
            commit_message_ids.push(message_id.clone());
            consumed_proposal_refs.extend(commit_consumed_proposal_refs.iter().cloned());
        }
        // Only the last commit's message is the tip; find it once.
        let tip_digest = commit_message_ids.last().and_then(|tip_id| {
            path.messages
                .iter()
                .find(|message| hex::encode(message.id.as_slice()) == *tip_id)
                .map(|message| message_digest(&message.payload))
        });

        let Some(fork_epoch) = fork_epoch else {
            return Err(OpenMlsProjectionError::CandidatePathDidNotCommit(
                path.branch_id.clone(),
            ));
        };
        let tip_epoch = tip_epoch.expect("commit observation sets tip epoch");
        let tip_priority = tip_priority.expect("commit observation came from path message");
        let tip_committer = tip_committer.expect("commit observation came from path message");
        let tip_digest = tip_digest.expect("commit observation came from path message");
        consumed_proposal_refs.sort();
        consumed_proposal_refs.dedup();

        candidates.push(OpenMlsMaterializedCandidate {
            branch_id: path.branch_id.clone(),
            fork_epoch,
            tip_epoch,
            tip_priority,
            tip_committer,
            tip_digest,
            commit_message_ids,
            consumed_proposal_refs,
            observations,
            epoch_authenticators: replay.epoch_authenticators,
        });
    }
    candidates.sort_by(|a, b| a.branch_id.cmp(&b.branch_id));
    Ok(candidates)
}

/// Standalone callers hold no engine session: on a backend without atomic
/// group savepoints, a replay window whose restore fails keeps its snapshot
/// for the next open, and nothing refuses the group meanwhile.
pub fn canonicalize_openmls_batch<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    batch: OpenMlsCanonicalizationBatch,
) -> Result<CanonicalizationResult, OpenMlsProjectionError> {
    let mut replay_budget = ReplayBudget::unlimited();
    canonicalize_openmls_batch_prevalidated(
        storage,
        &Rewinds::default(),
        group_id,
        SharedSeenBatch {
            batch,
            shared_seen_message_ids: None,
        },
        &PrevalidatedOwnCommits::default(),
        ReplayProfilePolicy::default(),
        true,
        &mut replay_budget,
    )
}

/// [`OpenMlsCanonicalizationBatch`] plus the engine-path shared seen-id
/// snapshot (see `StoredCanonicalizationOptions::shared_seen_message_ids`);
/// the batch type itself is public and must not grow the field.
struct SharedSeenBatch {
    batch: OpenMlsCanonicalizationBatch,
    shared_seen_message_ids: Option<std::sync::Arc<BTreeSet<String>>>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "each input is a distinct piece of replay context shared down the projection call chain"
)]
fn canonicalize_openmls_batch_prevalidated<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    batch: SharedSeenBatch,
    own_commits: &PrevalidatedOwnCommits,
    profile_policy: ReplayProfilePolicy,
    admit_app_witnesses: bool,
    replay_budget: &mut ReplayBudget,
) -> Result<CanonicalizationResult, OpenMlsProjectionError> {
    let candidate_paths = candidate_paths_with_pending_replay_messages(
        &batch.batch.candidate_paths,
        &batch.batch.pending_messages,
    )?;
    let mut rejected_proposals = Vec::new();
    let materialized = materialize_openmls_candidate_paths_budgeted(
        storage,
        rewinds,
        group_id,
        &candidate_paths,
        own_commits,
        replay_budget,
        profile_policy,
        Some(&mut ReplayFeedback::new(&mut rejected_proposals)),
        LateApplicationEnrichment::Skip,
    )?;
    let mut result = canonicalize_openmls_batch_with_materialized(
        group_id,
        batch,
        materialized,
        admit_app_witnesses,
    )?;
    append_dropped_messages(&mut result, rejected_proposals);
    Ok(result)
}

/// Canonicalization core over already-materialized candidates. Split out of
/// [`canonicalize_openmls_batch`] so the stored-message hot path can reuse the candidates the
/// BFS already materialized instead of replaying every completed path a second time (#635).
/// `materialized` MUST equal what `materialize_openmls_candidate_paths` would produce for
/// `batch.candidate_paths` folded with `batch.pending_messages` (same order, sorted by
/// `branch_id`); the caller guarantees this only on the app-free reuse path.
fn canonicalize_openmls_batch_with_materialized(
    group_id: &GroupId,
    batch: SharedSeenBatch,
    materialized: Vec<OpenMlsMaterializedCandidate>,
    admit_app_witnesses: bool,
) -> Result<CanonicalizationResult, OpenMlsProjectionError> {
    let SharedSeenBatch {
        batch,
        shared_seen_message_ids,
    } = batch;
    let proposal_id_by_ref = proposal_id_by_ref(&materialized);
    let materialized_candidates: Vec<_> = materialized
        .iter()
        .map(|candidate| {
            candidate.canonical_materialized_candidate_with_proposal_ids(&proposal_id_by_ref)
        })
        .collect();
    let proposal_branch_by_id = proposal_branch_by_id(&materialized_candidates);
    let app_messages_by_id = app_messages_by_id(&materialized);
    let pending_messages = project_pending_canonicalization_messages(
        group_id,
        &batch.pending_messages,
        &batch.already_delivered_app_ids,
        &proposal_branch_by_id,
        &app_messages_by_id,
    )?;

    let input = CanonicalizationInput {
        state: batch.state,
        pending_messages,
        outbound_intents: batch.outbound_intents,
        candidate_branches: vec![],
        policy: batch.policy,
        now_ms: batch.now_ms,
    };
    #[cfg(not(feature = "test-policy-overrides"))]
    debug_assert!(
        admit_app_witnesses,
        "production canonicalization must admit application witnesses"
    );
    Ok(crate::canonicalization::canonicalize_with_shared_seen(
        input,
        shared_seen_message_ids.as_ref(),
        materialized_candidates,
        admit_app_witnesses,
    ))
}

/// Standalone callers hold no engine session: a pass whose restore fails keeps
/// its snapshot for the next open, and nothing refuses the group meanwhile.
pub fn canonicalize_stored_openmls_messages<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    state: CanonicalizationState,
    outbound_intents: Vec<OutboundIntent>,
    policy: CanonicalizationPolicy,
    now_ms: u64,
) -> Result<CanonicalizationResult, OpenMlsProjectionError> {
    canonicalize_stored_openmls_messages_with_profile_policy(
        storage,
        &Rewinds::default(),
        group_id,
        state,
        outbound_intents,
        policy,
        now_ms,
        StoredCanonicalizationOptions::default(),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "each input is a distinct piece of canonicalization context from the pass that calls it"
)]
pub(crate) fn canonicalize_stored_openmls_messages_with_profile_policy<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    state: CanonicalizationState,
    outbound_intents: Vec<OutboundIntent>,
    policy: CanonicalizationPolicy,
    now_ms: u64,
    options: StoredCanonicalizationOptions<'_>,
) -> Result<CanonicalizationResult, OpenMlsProjectionError> {
    let profile_policy = options.replay_profile;
    let StoredOpenMlsGraphInputs {
        commit_messages,
        pending_messages,
        already_delivered_app_ids,
        own_commits,
        stale_commit_drops,
        current_epoch,
        effective_floor,
        replay_start_epoch,
    } = seed_stored_openmls_graph_inputs(
        storage,
        rewinds,
        group_id,
        state.retained_anchor_epoch,
        options.admitted_message_ids,
    )?;
    let mut state = state;
    state.retained_anchor_epoch = effective_floor;

    let work = StoredOpenMlsCanonicalizationWork {
        state,
        commit_messages,
        pending_messages,
        already_delivered_app_ids,
        outbound_intents,
        policy,
        now_ms,
        replay_start_epoch,
        own_commits,
        profile_policy,
        admit_app_witnesses: options.admit_app_witnesses,
        replay_probe_budget_override: options.replay_probe_budget_override,
        shared_seen_message_ids: options.shared_seen_message_ids,
    };
    let mut result = if replay_start_epoch < current_epoch {
        canonicalize_stored_openmls_messages_from_retained_anchor(storage, rewinds, group_id, work)
    } else {
        canonicalize_stored_openmls_messages_from_current(storage, rewinds, group_id, work)
    }?;
    append_dropped_messages(&mut result, stale_commit_drops);
    Ok(result)
}

/// Apply one retained application against the already selected live state.
/// The caller owns the transaction spanning MLS ratchets, disposition and app outbox.
pub(crate) fn process_current_openmls_application<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    message: &TransportMessage,
    profile_policy: ReplayProfilePolicy,
) -> Result<Vec<OpenMlsReplayObservation>, OpenMlsProjectionError> {
    let projection = project_mls_message(&message.payload)?;
    if projection.kind != OpenMlsContentKind::Application {
        return Err(OpenMlsProjectionError::UnsupportedMessageKind(
            projection.kind,
        ));
    }
    Ok(process_openmls_messages_inner(
        storage,
        group_id,
        std::slice::from_ref(message),
        &PrevalidatedOwnCommits::default(),
        profile_policy,
        Some(ReplayAcceptance {
            retain_anchors: None,
            sibling_context: None,
            known_departures: None,
        }),
        None,
    )?
    .observations)
}

/// Stored rows classified into the inputs the candidate-path BFS consumes.
///
/// Seeding is shared by the canonicalization pass and by
/// [`candidate_branch_peel`], so both classify a given row identically.
/// They do not necessarily see the same rows: the pass passes its frozen
/// batch as `admitted_message_ids` and context collection passes `None`, so
/// context collection may enumerate branches off commits the pass in flight has
/// not admitted. That is deliberate — a peel context is a *readability* probe,
/// and reading a branch's traffic earlier than the pass adjudicates it only
/// feeds the next pass more evidence. What must not drift is the classification
/// itself; a second copy of it would let branch-relative peeling reason about a
/// differently-shaped graph than the pass that adjudicates it.
#[derive(Clone, PartialEq, Eq)]
struct StoredOpenMlsGraphInputs {
    commit_messages: Vec<StoredCommitMessage>,
    pending_messages: Vec<TransportMessage>,
    already_delivered_app_ids: BTreeSet<String>,
    own_commits: PrevalidatedOwnCommits,
    /// Commits below the retained-anchor horizon, to be reported dropped.
    stale_commit_drops: Vec<DroppedMessage>,
    current_epoch: u64,
    /// Effective retained-anchor floor after applying this copy's history floor.
    effective_floor: u64,
    /// Where replay must start: the oldest unresolved commit's source epoch,
    /// or the live tip when every unresolved commit forks from it.
    replay_start_epoch: u64,
}

/// Earliest epoch this local group copy can ever rewind to: the higher of
/// `join_epoch` (first membership) and `local_copy_install_epoch` (current copy
/// installation). `0` means no recorded floor (group creators and pre-column
/// legacy databases).
pub(crate) fn copy_history_floor(group: &cgka_traits::group::Group) -> u64 {
    group.join_epoch.0.max(group.local_copy_install_epoch.0)
}

/// Effective convergence history floor combining the policy's retained-anchor
/// horizon with this local copy's history floor.
pub(crate) fn effective_retained_anchor_epoch(
    group: &cgka_traits::group::Group,
    retained_anchor_epoch: u64,
) -> u64 {
    retained_anchor_epoch.max(copy_history_floor(group))
}

fn decode_public_commit_proposals(
    wire_payload: &[u8],
) -> Result<(Sender, Vec<ProposalOrRefIn>), OpenMlsProjectionError> {
    use openmls::versions::ProtocolVersion;
    use tls_codec::VLBytes;

    let mut cursor: &[u8] = wire_payload;
    let version = ProtocolVersion::tls_deserialize(&mut cursor)
        .map_err(|error| OpenMlsProjectionError::Replay(format!("commit version: {error:?}")))?;
    if version != ProtocolVersion::Mls10 {
        return Err(OpenMlsProjectionError::Replay(format!(
            "unexpected own checkpoint commit protocol version: {version:?}"
        )));
    }
    let wire_format = WireFormat::tls_deserialize(&mut cursor).map_err(|error| {
        OpenMlsProjectionError::Replay(format!("commit wire_format: {error:?}"))
    })?;
    if wire_format != WireFormat::PublicMessage {
        return Err(OpenMlsProjectionError::Replay(
            "own checkpoint requires a public commit wire format".into(),
        ));
    }
    // Skip FramedContent header prefix (`group_id`, `epoch`), read `sender`, skip `aad`.
    let _group_id = VLBytes::tls_deserialize(&mut cursor)
        .map_err(|error| OpenMlsProjectionError::Replay(format!("commit group_id: {error:?}")))?;
    let _epoch = u64::tls_deserialize(&mut cursor)
        .map_err(|error| OpenMlsProjectionError::Replay(format!("commit epoch: {error:?}")))?;
    let sender = Sender::tls_deserialize(&mut cursor)
        .map_err(|error| OpenMlsProjectionError::Replay(format!("commit sender: {error:?}")))?;
    let _aad = VLBytes::tls_deserialize(&mut cursor)
        .map_err(|error| OpenMlsProjectionError::Replay(format!("commit aad: {error:?}")))?;
    let content_type = ContentType::tls_deserialize(&mut cursor).map_err(|error| {
        OpenMlsProjectionError::Replay(format!("commit content_type: {error:?}"))
    })?;
    if content_type != ContentType::Commit {
        return Err(OpenMlsProjectionError::Replay(
            "own checkpoint content is not a Commit".into(),
        ));
    }
    let proposals = Vec::<ProposalOrRefIn>::tls_deserialize(&mut cursor)
        .map_err(|error| OpenMlsProjectionError::Replay(format!("commit proposals: {error:?}")))?;
    Ok((sender, proposals))
}

// OpenMLS reports MissingProposal both before delivery and after a terminal
// proposal rejection. Authenticate public proposals against this parent only
// to recover their references. Never put a rejected proposal in the queue.
fn references_terminal_proposal<S: StorageProvider>(
    storage: &S,
    provider: &EngineOpenMlsProvider<'_, S>,
    group: &mut MlsGroup,
    group_id: &GroupId,
    commit: &[u8],
    rejected: &[openmls::ciphersuite::hash_ref::ProposalRef],
) -> Result<bool, OpenMlsProjectionError> {
    let (_, proposals) = decode_public_commit_proposals(commit)?;
    if proposals.iter().any(|proposal| matches!(proposal, ProposalOrRefIn::Reference(reference) if rejected.contains(reference.as_ref()))) {
        return Ok(true);
    }
    let epoch = EpochId(group.epoch().as_u64());
    let terminal = storage.list_openmls_messages_in_states(
        group_id,
        &[MessageState::Failed, MessageState::EpochInvalidated],
        epoch,
        cgka_traits::storage::OpenMlsContentFilter::CommitsAndProposalsBetween {
            from: epoch,
            through: epoch,
        },
    )?;
    for record in terminal {
        if record.epoch != epoch {
            continue;
        }
        let Ok(payload) = StoredMessagePayload::decode(&record.payload) else {
            continue;
        };
        let Some(wire) = payload.as_openmls_wire() else {
            continue;
        };
        let Ok(Some(ProtocolMessage::PublicMessage(public))) =
            protocol_message_from_bytes(&wire.payload)
        else {
            continue;
        };
        if public.content_type() != ContentType::Proposal || public.epoch().as_u64() != epoch.0 {
            continue;
        }
        let processed =
            match group.process_message(provider, ProtocolMessage::PublicMessage(public)) {
                Ok(processed) => processed,
                Err(error @ ProcessMessageError::StorageError(_)) => {
                    return Err(replay_error("terminal proposal", error));
                }
                Err(_) => continue,
            };
        if let ProcessedMessageContent::ProposalMessage(queued) = processed.content()
            && proposals.iter().any(|proposal| matches!(proposal, ProposalOrRefIn::Reference(reference) if reference.as_ref() == queued.proposal_reference_ref()))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Extract inline `Remove` / `SelfRemove` leaf indices from an already-authenticated
/// public Commit wire payload so own-checkpoint replay detects same-slot,
/// same-signer removals (e.g., `RecoverMembers`) without diffing signature keys.
fn decode_authenticated_public_commit_inline_removed_leaf_indices(
    wire_payload: &[u8],
) -> Result<BTreeSet<u32>, OpenMlsProjectionError> {
    let (sender, proposals) = decode_public_commit_proposals(wire_payload)?;
    let mut removed = BTreeSet::new();
    for proposal_or_ref in proposals {
        let ProposalOrRefIn::Proposal(proposal) = proposal_or_ref else {
            continue;
        };
        match proposal.as_ref() {
            ProposalIn::Remove(rem) => {
                removed.insert(rem.removed().u32());
            }
            ProposalIn::SelfRemove => {
                if let Sender::Member(idx) = sender {
                    removed.insert(idx.u32());
                }
            }
            _ => {}
        }
    }
    Ok(removed)
}

struct ProcessedCommitLineageEvidence {
    confirmation_tag: Option<openmls::messages::ConfirmationTag>,
    own_resulting_epoch_authenticator: Option<String>,
}

fn decode_processed_commit_lineage_evidence(
    group_id: &GroupId,
    payload: &[u8],
) -> Option<(u64, ProcessedCommitLineageEvidence)> {
    let stored = StoredMessagePayload::decode(payload).ok()?;
    let own_resulting_epoch_authenticator = stored
        .own_commit_stamp()
        .and_then(|stamp| stamp.resulting_epoch_authenticator.clone());
    let wire = stored.as_openmls_wire()?;
    let msg = MlsMessageIn::tls_deserialize_exact(&wire.payload).ok()?;
    match msg.extract() {
        MlsMessageBodyIn::PublicMessage(public)
            if public.content_type() == ContentType::Commit
                && public.group_id().as_slice() == group_id.as_slice() =>
        {
            Some((
                public.epoch().as_u64(),
                ProcessedCommitLineageEvidence {
                    confirmation_tag: public.confirmation_tag().cloned(),
                    own_resulting_epoch_authenticator,
                },
            ))
        }
        MlsMessageBodyIn::PrivateMessage(private)
            if private.content_type() == ContentType::Commit
                && private.group_id().as_slice() == group_id.as_slice() =>
        {
            Some((
                private.epoch().as_u64(),
                ProcessedCommitLineageEvidence {
                    confirmation_tag: None,
                    own_resulting_epoch_authenticator,
                },
            ))
        }
        _ => None,
    }
}

fn state_matches_processed_commit_evidence(
    mls_group: &MlsGroup,
    commits: &[ProcessedCommitLineageEvidence],
) -> bool {
    let group_tag = mls_group.confirmation_tag();
    let mut group_authenticator: Option<String> = None;
    commits.iter().any(|evidence| {
        evidence.confirmation_tag.as_ref() == Some(group_tag)
            || evidence
                .own_resulting_epoch_authenticator
                .as_deref()
                .is_some_and(|expected| {
                    let actual = group_authenticator.get_or_insert_with(|| {
                        own_commit_post_merge_epoch_authenticator(mls_group)
                    });
                    actual == expected
                })
    })
}

/// Map an engine-layer error into this projection layer's error classes:
/// a quarantined or unknown group is a missing group (mdk#364, mdk#3272),
/// and storage/backend failures stay in `Storage` for uniform pass-failure
/// diagnostics.
pub(crate) fn engine_projection_error(error: EngineError) -> OpenMlsProjectionError {
    match error {
        EngineError::UnknownGroup(_) => OpenMlsProjectionError::MissingGroup,
        EngineError::Storage(error) => OpenMlsProjectionError::Storage(format!("{error:?}")),
        other => OpenMlsProjectionError::Storage(format!("{other:?}")),
    }
}

/// Whether authenticated local state proves this currently installed local copy
/// actually held `epoch` (`epoch < group.epoch`), so an absent
/// `openmls-retained-anchor-{epoch}` represents a genuine local anchor gap
/// rather than an unverified wire epoch this copy never held.
///
/// - When `copy_history_floor(group) > 0` (Welcome-installed copies), install
///   and every canonical advance atomically retain anchors from the floor
///   onward, so any epoch at or above the floor is proven local history.
/// - When `copy_history_floor(group) == 0` (group creators and pre-column
///   upgraded databases, including pre-#1843 automatic/fork rejoins that kept
///   pre-removal retained anchors or discarded-branch `Processed` commits),
///   an older retained anchor alone proves nothing about the installed copy.
///   Instead, require an unbroken backward chain of `MessageState::Processed`
///   commits covering `epoch..group.epoch` cryptographically anchored at the
///   installed live `MlsGroup` (`confirmation_tag` / own-commit
///   `resulting_epoch_authenticator`) and at every active intermediate retained
///   anchor in `(epoch + 1)..group.epoch`.
pub(crate) fn missing_anchor_is_proven_local_history_with_anchored_epochs<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    crypto: &EngineCrypto,
    group: &cgka_traits::group::Group,
    epoch: u64,
    anchored_epochs: &BTreeSet<u64>,
) -> Result<bool, EngineError> {
    if epoch >= group.epoch.0 {
        return Ok(false);
    }
    let copy_floor = copy_history_floor(group);
    if copy_floor > 0 {
        return Ok(epoch >= copy_floor);
    }

    let span = group.epoch.0 - epoch;
    let intermediate_needed = span - 1;
    if intermediate_needed > 0
        && (anchored_epochs.range((epoch + 1)..group.epoch.0).count() as u64) < intermediate_needed
    {
        return Ok(false);
    }

    let processed_commits = storage.list_openmls_messages_in_states(
        &group.id,
        &[MessageState::Processed],
        EpochId(epoch),
        cgka_traits::storage::OpenMlsContentFilter::Commits,
    )?;
    let mut commits_by_epoch: BTreeMap<u64, Vec<ProcessedCommitLineageEvidence>> = BTreeMap::new();
    for record in processed_commits {
        let Some((source_epoch, evidence)) =
            decode_processed_commit_lineage_evidence(&group.id, &record.payload)
        else {
            continue;
        };
        if source_epoch >= epoch && source_epoch < group.epoch.0 {
            commits_by_epoch
                .entry(source_epoch)
                .or_default()
                .push(evidence);
        }
    }
    if (commits_by_epoch.len() as u64) < span {
        return Ok(false);
    }

    // Callers (`ingest_group_message` and `seed_stored_openmls_graph_inputs`)
    // run behind their failed-rewind quarantine gates (see clippy.toml).
    let provider = EngineOpenMlsProvider::<S>::new(crypto, storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group.id.as_slice());
    #[expect(
        clippy::disallowed_methods,
        reason = "history lineage proof runs only behind its caller's failed-rewind quarantine gate"
    )]
    let Some(live_group) = MlsGroup::load(provider.storage(), &mls_gid).map_err(|error| {
        EngineError::Backend(format!("load group for history lineage proof: {error:?}"))
    })?
    else {
        return Ok(false);
    };
    if live_group.epoch().as_u64() != group.epoch.0 {
        return Ok(false);
    }
    let Some(tip_commits) = commits_by_epoch.get(&(group.epoch.0 - 1)) else {
        return Ok(false);
    };
    if !state_matches_processed_commit_evidence(&live_group, tip_commits) {
        return Ok(false);
    }

    for state_epoch in ((epoch + 1)..group.epoch.0).rev() {
        let Some(step_commits) = commits_by_epoch.get(&(state_epoch - 1)) else {
            return Ok(false);
        };
        let mut hasher = Sha256::new();
        hasher.update(b"cgka-engine-history-lineage-proof/v1");
        hasher.update(group.id.as_slice());
        hasher.update(epoch.to_be_bytes());
        hasher.update(state_epoch.to_be_bytes());
        let suffix = hex::encode(&hasher.finalize()[..8]);
        let verified = with_retained_anchor_group(
            storage,
            rewinds,
            crypto,
            &group.id,
            EpochId(state_epoch),
            RewindSite::HistoryLineageProof,
            &suffix,
            |historical_group, _| {
                Ok(Some(
                    historical_group.is_active()
                        && state_matches_processed_commit_evidence(historical_group, step_commits),
                ))
            },
        )?;
        if verified != Some(true) {
            return Ok(false);
        }
    }

    Ok(true)
}

#[expect(
    clippy::disallowed_methods,
    reason = "seeds the pass, which runs only behind its quarantine gate"
)]
fn seed_stored_openmls_graph_inputs<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    retained_anchor_epoch: u64,
    admitted_message_ids: Option<&[MessageId]>,
) -> Result<StoredOpenMlsGraphInputs, OpenMlsProjectionError> {
    // Keep the group record and message records in the same read snapshot.
    // Any `copy_floor == 0` unanchored-root lineage proof runs afterwards under
    // the engine's single-writer model because its contained anchor rewinds
    // cannot nest inside this read transaction.
    let (group, effective_floor, records) = storage
        .with_read_snapshot(|storage| {
            let group = storage.get_group(group_id)?;
            let effective_floor = effective_retained_anchor_epoch(&group, retained_anchor_epoch);
            if let Some(ids) = admitted_message_ids {
                // Frozen membership already names the complete batch. Do not
                // load unrelated history just to intersect it with these ids.
                let records = ids
                    .iter()
                    .map(|id| storage.get_message(id))
                    .collect::<Result<Vec<_>, _>>()?;
                return Ok((group, effective_floor, records));
            }
            let mut records = Vec::new();
            for state in OPENMLS_GRAPH_INPUT_STATES {
                // Processed rows only witness the retained window. Unresolved
                // rows below it must still receive their stale-commit verdict.
                let floor = if state == MessageState::Processed {
                    effective_floor
                } else {
                    0
                };
                records.extend(storage.list_messages_in_states(
                    group_id,
                    &[state],
                    EpochId(floor),
                )?);
            }
            Ok::<_, StorageError>((group, effective_floor, records))
        })
        .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?;
    let current_epoch = group.epoch.0;
    let copy_floor = copy_history_floor(&group);
    let mut candidate_commits = Vec::new();
    let mut pending_messages = Vec::new();
    let mut already_delivered_app_ids = BTreeSet::new();
    let mut stale_commit_drops = Vec::new();
    let mut own_commits = PrevalidatedOwnCommits::default();

    for record in records {
        if record.group_id != *group_id {
            continue;
        }
        if !record_state_can_contribute_to_openmls_graph(record.state) {
            continue;
        }
        let payload = StoredMessagePayload::decode(&record.payload)
            .map_err(|e| OpenMlsProjectionError::Serialize(format!("{e:?}")))?;
        let own_commit_stamp = payload.own_commit_stamp().cloned();
        let own_application_stamp = payload.own_application_stamp().cloned();
        let Some(message) = payload.as_openmls_wire().cloned() else {
            continue;
        };
        if matches!(message.envelope, TransportEnvelope::Welcome { .. }) {
            continue;
        }
        let projection = project_mls_message(&message.payload)?;
        let source_epoch = projection.source_epoch;
        match projection.kind {
            OpenMlsContentKind::Commit => {
                if !OPENMLS_COMMIT_INPUT_STATES.contains(&record.state) {
                    continue;
                }
                let Some(source_epoch) = source_epoch else {
                    continue;
                };
                if source_epoch < effective_floor {
                    if unresolved_commit_state(record.state) {
                        stale_commit_drops.push(DroppedMessage {
                            message_id: hex::encode(message.id.as_slice()),
                            kind: MessageKind::Commit,
                            reason: DroppedMessageReason::BeyondAnchor,
                            rejection_category: None,
                        });
                    }
                    continue;
                }
                let retained_own_stamp = matches!(
                    record.state,
                    MessageState::Processed | MessageState::ConvergenceDeferred
                )
                .then_some(own_commit_stamp)
                .flatten();
                candidate_commits.push((
                    StoredCommitMessage {
                        message,
                        source_epoch,
                        digest: projection.message_digest,
                        state: record.state,
                    },
                    retained_own_stamp,
                ));
            }
            // A proposal consumed by this device's locally confirmed commit
            // is `Processed`, but it is still a prerequisite for replaying a
            // sibling commit that references the same proposal. Excluding it
            // makes every committer able to materialize only its own
            // checkpointed branch, so each independently declares its local
            // sibling canonical. Re-admit retained processed proposals to the
            // candidate graph exactly like processed commits and application
            // witnesses; canonical apply skips one already consumed by an
            // accepted prefix using its authenticated source epoch.
            OpenMlsContentKind::Proposal
                if source_epoch.is_some_and(|epoch| epoch >= effective_floor) =>
            {
                pending_messages.push(message)
            }
            // App messages within the retained window are admitted for scoring
            // when fresh (`Created`/`Retryable`/`Sent`, to be delivered) AND when
            // already `Processed` on a prior pass. A `Processed` app is re-admitted
            // for witness scoring only (tracked in `already_delivered_app_ids` so
            // it is never re-delivered): without it, a same-epoch fork resolved
            // *after* the app was delivered loses that app's witness weight, so
            // branch selection would depend on local arrival order (the
            // convergence contract requires order-independence).
            OpenMlsContentKind::Application
                if record_state_can_contribute_to_openmls_graph(record.state)
                    && source_epoch.is_some_and(|epoch| epoch >= effective_floor) =>
            {
                if let Some(stamp) = own_application_stamp {
                    own_commits.insert_application(message.id.clone(), stamp);
                }
                if record.state == MessageState::Processed {
                    already_delivered_app_ids.insert(hex::encode(message.id.as_slice()));
                }
                pending_messages.push(message)
            }
            OpenMlsContentKind::Welcome | OpenMlsContentKind::Other => {}
            OpenMlsContentKind::Proposal | OpenMlsContentKind::Application => {}
        }
    }

    let mut commit_messages = Vec::with_capacity(candidate_commits.len());
    let needs_unanchored_root_gate = copy_floor == 0
        && candidate_commits.iter().any(|(commit, _)| {
            unresolved_commit_state(commit.state) && commit.source_epoch < current_epoch
        });
    if needs_unanchored_root_gate {
        let anchored_epochs: BTreeSet<u64> = storage
            .list_group_snapshots(group_id)
            .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?
            .into_iter()
            .filter_map(|name| retained_anchor_epoch_from_snapshot_name(&name))
            .collect();
        // When the pass already holds an unresolved commit at an anchored
        // epoch strictly below an unanchored past commit, candidate replay
        // starts at that anchored root and authenticates descendants without
        // needing an anchor at the descendant's own epoch (matching
        // `active_pass_has_anchored_commit_below`). Gate only unanchored
        // commits that have no earlier anchored unresolved root in this pass.
        let min_anchored_unresolved_epoch = candidate_commits
            .iter()
            .filter(|(commit, _)| {
                unresolved_commit_state(commit.state)
                    && commit.source_epoch < current_epoch
                    && anchored_epochs.contains(&commit.source_epoch)
            })
            .map(|(commit, _)| commit.source_epoch)
            .min();
        let mut proven_missing_anchor_epochs: BTreeMap<u64, bool> = BTreeMap::new();
        let mut crypto: Option<EngineCrypto> = None;

        for (commit, own_stamp) in candidate_commits {
            if unresolved_commit_state(commit.state)
                && commit.source_epoch < current_epoch
                && !anchored_epochs.contains(&commit.source_epoch)
                && !min_anchored_unresolved_epoch.is_some_and(|root| root < commit.source_epoch)
            {
                let proven = match proven_missing_anchor_epochs
                    .get(&commit.source_epoch)
                    .copied()
                {
                    Some(proven) => proven,
                    None => {
                        let crypto = crypto.get_or_insert_with(new_crypto);
                        // Propagate storage/rewind faults intentionally so a
                        // transient backend failure retries under pass backoff
                        // rather than misclassifying a genuine anchor gap as
                        // terminal `BeyondAnchor`.
                        let proven = missing_anchor_is_proven_local_history_with_anchored_epochs(
                            storage,
                            rewinds,
                            crypto,
                            &group,
                            commit.source_epoch,
                            &anchored_epochs,
                        )
                        .map_err(engine_projection_error)?;
                        proven_missing_anchor_epochs.insert(commit.source_epoch, proven);
                        proven
                    }
                };
                if !proven {
                    stale_commit_drops.push(DroppedMessage {
                        message_id: hex::encode(commit.message.id.as_slice()),
                        kind: MessageKind::Commit,
                        reason: DroppedMessageReason::BeyondAnchor,
                        rejection_category: None,
                    });
                    continue;
                }
            }
            // Confirmed own commits remain prevalidated while canonical or
            // parked for convergence. Terminal states must not regain
            // checkpoint-based eligibility.
            if let Some(stamp) = own_stamp {
                own_commits.insert_stamped(commit.digest, stamp);
            }
            commit_messages.push(commit);
        }
    } else {
        for (commit, own_stamp) in candidate_commits {
            if let Some(stamp) = own_stamp {
                own_commits.insert_stamped(commit.digest, stamp);
            }
            commit_messages.push(commit);
        }
    }

    let historical_start_epoch = historical_replay_start_epoch(&commit_messages, current_epoch);
    let replay_start_epoch = historical_start_epoch.unwrap_or(current_epoch);
    let commit_messages: Vec<_> = if historical_start_epoch.is_some() {
        commit_messages
    } else {
        commit_messages
            .into_iter()
            .filter(|commit| unresolved_commit_state(commit.state))
            .collect()
    };

    Ok(StoredOpenMlsGraphInputs {
        commit_messages,
        pending_messages,
        already_delivered_app_ids,
        own_commits,
        stale_commit_drops,
        current_epoch,
        effective_floor,
        replay_start_epoch,
    })
}

fn strict_cutover_legacy_add_drop(message_id: String) -> DroppedMessage {
    DroppedMessage {
        message_id,
        kind: MessageKind::Proposal,
        reason: DroppedMessageReason::UnsupportedPolicy,
        rejection_category: Some(
            cgka_traits::ingest::ProposalRejectionCategory::UnsupportedProposal,
        ),
    }
}

fn push_unique_dropped_message(drops: &mut Vec<DroppedMessage>, dropped: DroppedMessage) {
    if let Some(existing) = drops
        .iter_mut()
        .find(|existing| existing.message_id == dropped.message_id)
    {
        if existing.rejection_category.is_none() && dropped.rejection_category.is_some() {
            existing.reason = dropped.reason;
            existing.rejection_category = dropped.rejection_category;
        }
        return;
    }
    drops.push(dropped);
}

fn append_dropped_messages(
    result: &mut CanonicalizationResult,
    dropped_messages: Vec<DroppedMessage>,
) {
    for dropped in dropped_messages {
        if dropped.kind == MessageKind::Proposal
            && result
                .accepted_proposals
                .iter()
                .any(|accepted| accepted == &dropped.message_id)
        {
            continue;
        }
        if dropped.kind == MessageKind::Proposal {
            result.deferred_messages.retain(|deferred| {
                !(deferred.kind == MessageKind::Proposal
                    && deferred.message_id == dropped.message_id)
            });
        }
        push_unique_dropped_message(&mut result.dropped_messages, dropped);
    }
    result.dropped_messages.sort();
}

fn append_missing_parent_deferred_commits(
    result: &mut CanonicalizationResult,
    message_ids: Vec<String>,
) {
    for message_id in message_ids {
        if result
            .deferred_messages
            .iter()
            .any(|existing| existing.message_id == message_id)
            || result
                .dropped_messages
                .iter()
                .any(|existing| existing.message_id == message_id)
        {
            continue;
        }
        result.deferred_messages.push(DeferredMessage {
            message_id,
            kind: MessageKind::Commit,
            reason: DeferredMessageReason::MissingCandidateParent,
        });
    }
    result.deferred_messages.sort();
}

fn canonicalize_stored_openmls_messages_from_retained_anchor<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    work: StoredOpenMlsCanonicalizationWork,
) -> Result<CanonicalizationResult, OpenMlsProjectionError> {
    let anchor_snapshot = retained_anchor_snapshot_name(work.replay_start_epoch);
    let suffix = rewind_probe_snapshot_suffix(group_id, work.replay_start_epoch);
    let mut work = Some(work);
    let rewound = crate::snapshot_guard::with_rewound_anchor_speculative!(
        storage,
        rewinds,
        group_id,
        RewindSite::RetainedAnchorPass,
        &suffix,
        &anchor_snapshot,
        |storage| {
            crate::test_crash_hooks::pause_if_requested("retained-anchor-after-rewind");
            canonicalize_stored_openmls_messages_from_current(
                storage,
                rewinds,
                group_id,
                work.take().expect("window runs once"),
            )
            .map_err(ReplayWindowError)
        }
    )
    .map_err(|ReplayWindowError(error)| error)?;
    match rewound {
        Ok(result) => Ok(result),
        Err(StorageError::SnapshotMissing(_)) => {
            let work = work.expect("work unconsumed on missing anchor");
            Ok(missing_retained_anchor_result(
                work.state,
                work.outbound_intents,
                work.policy,
                work.now_ms,
            ))
        }
        Err(e) => Err(OpenMlsProjectionError::Snapshot(format!("{e:?}"))),
    }
}

/// Recover the live state captured before a [`SnapshotRollbackGuard`] window
/// that process termination cut short.
///
/// Every site that temporarily mutates live group state does so behind a guard,
/// and each guard captures the live image before its mutation. A surviving
/// guard snapshot therefore always holds the newer state that must win on the
/// next open — restoring it is what keeps a device from adopting the historical
/// epoch it was merely reading.
///
/// The recognized set is [`RewindSite`], the same closed enumeration the guards
/// name themselves from, so no site can exist that this cannot classify.
///
/// A crash inside a replay window nested in a pass or sweep window strands two
/// snapshots. They are not ambiguous: the inner image was taken of state the
/// outer one already captured, so the outermost guard is restored and the
/// nested one released. A lone nested snapshot is itself the outermost window
/// — replay also runs on its own — so it is restored. Two outermost guards
/// genuinely are ambiguous — work on a group is serialized and hydrate runs
/// before new work, so there is no way to tell which live state is newer — and
/// fail closed.
///
/// [`SnapshotRollbackGuard`]: crate::snapshot_guard::SnapshotRollbackGuard
pub(crate) fn recover_interrupted_rewind_guard<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
) -> Result<(), OpenMlsProjectionError> {
    let mut outermost = Vec::new();
    let mut nested = Vec::new();
    for name in storage
        .list_group_snapshots(group_id)
        .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?
    {
        match RewindSite::classify(&name) {
            Some(site) if site.may_nest_inside_another_guard() => nested.push((site, name)),
            Some(site) => outermost.push((site, name)),
            None => {}
        }
    }

    let (site, restore) = match (outermost.as_slice(), nested.as_slice()) {
        ([], []) => return Ok(()),
        ([outer], _) => outer,
        ([], [inner]) => inner,
        _ => {
            tracing::warn!(
                target: "cgka_engine::openmls_projection",
                method = "recover_interrupted_rewind_guard",
                outermost = outermost.len() as u64,
                nested = nested.len() as u64,
                "refusing to guess which interrupted rewind holds the newer live state"
            );
            return Err(OpenMlsProjectionError::Snapshot(
                "multiple interrupted rewind guards".into(),
            ));
        }
    };

    // Release the nested rows BEFORE restoring, and fail closed if a release
    // fails. A nested row left behind is not inert: the next open would see it
    // alone, classify it as the outermost window, and restore its image over
    // live state that has since advanced past it — the same durable rollback
    // this recovery exists to prevent. Restoring first, or treating the release
    // as best-effort, opens that door.
    let released_nested =
        nested
            .iter()
            .filter(|(_, name)| name != restore)
            .try_fold(0_u64, |count, (_, name)| {
                storage
                    .release_group_snapshot(group_id, name)
                    .map(|()| count + 1)
                    .map_err(|e| OpenMlsProjectionError::Snapshot(format!("{e:?}")))
            })?;
    if released_nested > 0 {
        tracing::debug!(
            target: "cgka_engine::openmls_projection",
            method = "recover_interrupted_rewind_guard",
            released_nested,
            "released nested rewind snapshots contained by the restored window"
        );
    }

    // Deliberately recover the complete pre-guard image. A surviving snapshot
    // may have been created by an older binary before guards became
    // state-scoped. If that binary also rewound through a legacy full retained
    // anchor, the guard snapshot is the only durable copy of the newer live
    // message ledger and outbound queue. State-only recovery would leave the
    // historical work rows stranded after upgrade.
    rollback_and_release_group_snapshot(storage, group_id, restore)?;
    tracing::info!(
        target: "cgka_engine::openmls_projection",
        method = "recover_interrupted_rewind_guard",
        ?site,
        released_nested,
        "restored the live state captured before an interrupted rewind"
    );
    Ok(())
}

/// Restore every group's interrupted rewind before the engine reads any group
/// state (mdk#3272), and return the groups whose restore failed.
///
/// An interrupted window leaves the group's stored state on a retained anchor
/// until its guard snapshot is restored: a crash inside a window that commits
/// as it goes, or such a window whose restore or release failed. Engine
/// construction runs this, so every reader of a stored record, before or
/// after the open-time seed pass and whether or not the group has been
/// hydrated, sees live state. One listing finds the windows in all groups;
/// only a group that has one pays for more.
pub(crate) fn recover_interrupted_rewind_guards_at_open<S: StorageProvider>(
    storage: &S,
) -> Result<Vec<GroupId>, StorageError> {
    let groups: std::collections::BTreeSet<Vec<u8>> = storage
        .list_snapshots_with_prefixes(&RewindSite::prefixes())?
        .into_iter()
        .map(|(group_id, _)| group_id.as_slice().to_vec())
        .collect();
    let mut failed = Vec::new();
    for group_id in groups.into_iter().map(GroupId::new) {
        if recover_interrupted_rewind_guard(storage, &group_id).is_err() {
            failed.push(group_id);
        }
    }
    if !failed.is_empty() {
        tracing::warn!(
            target: "cgka_engine::openmls_projection",
            method = "recover_interrupted_rewind_guards_at_open",
            failed = failed.len() as u64,
            "could not restore the live state of an interrupted rewind at open"
        );
    }
    Ok(failed)
}

/// Whether the pass may reuse the candidates the BFS already materialized instead
/// of a second full replay (#635).
///
/// Reuse is sound only with **no pending application messages**: the BFS probes
/// fold pending proposals but not applications, so with pending apps the reused
/// candidate would lack the `ApplicationProcessed` observations the
/// canonicalization core consumes (for delivery *and* app-witness scoring), so the
/// pass falls back to a fresh full materialize.
///
/// Perf note: a delivered (`Processed`) application re-admitted as a witness
/// counts as pending too, so a pass holding one pays the full materialize.
/// Seeding admits delivered applications only above the pass's witness floor,
/// where they can weigh on selection, or when a pending application of the
/// same epoch needs them for its receive ratchet (mdk#2330).
fn can_reuse_bfs_materialization(
    has_pending_apps: bool,
    materialized_len: usize,
    candidate_paths_len: usize,
) -> bool {
    !has_pending_apps && materialized_len == candidate_paths_len
}

fn canonicalize_stored_openmls_messages_from_current<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    work: StoredOpenMlsCanonicalizationWork,
) -> Result<CanonicalizationResult, OpenMlsProjectionError> {
    let mut replay_budget = work.replay_probe_budget_override.map_or_else(
        || {
            ReplayBudget::for_pass(
                work.commit_messages.len(),
                work.policy.convergence.max_rewind_commits,
            )
        },
        ReplayBudget::new,
    );
    let path_result = match build_stored_openmls_candidate_paths(
        storage,
        rewinds,
        group_id,
        work.commit_messages,
        &work.pending_messages,
        work.replay_start_epoch,
        &work.own_commits,
        work.profile_policy,
        &mut replay_budget,
    ) {
        Ok(result) => result,
        Err(OpenMlsProjectionError::MissingOwnCommitCheckpoint) => {
            // Older stamps have no exact post-merge checkpoint. Treat that as
            // missing required retained state so the convergence coordinator
            // durably halts the group instead of repeatedly selecting a branch
            // this device can never materialize.
            return Ok(missing_required_state_result(
                work.state,
                work.outbound_intents,
                work.policy,
                work.now_ms,
                CanonicalizationError::MissingOwnCommitCheckpoint,
            ));
        }
        Err(error) => return Err(error),
    };

    let has_pending_apps = pending_messages_contain_application(&work.pending_messages)?;
    let can_reuse_materialized = can_reuse_bfs_materialization(
        has_pending_apps,
        path_result.materialized.len(),
        path_result.candidate_paths.len(),
    );
    let batch = SharedSeenBatch {
        batch: OpenMlsCanonicalizationBatch {
            state: work.state,
            candidate_paths: path_result.candidate_paths,
            pending_messages: work.pending_messages,
            already_delivered_app_ids: work.already_delivered_app_ids,
            outbound_intents: work.outbound_intents,
            policy: work.policy,
            now_ms: work.now_ms,
        },
        shared_seen_message_ids: work.shared_seen_message_ids,
    };
    let mut result = if can_reuse_materialized {
        let mut materialized = path_result.materialized;
        materialized.sort_by(|a, b| a.branch_id.cmp(&b.branch_id));
        canonicalize_openmls_batch_with_materialized(
            group_id,
            batch,
            materialized,
            work.admit_app_witnesses,
        )?
    } else {
        canonicalize_openmls_batch_prevalidated(
            storage,
            rewinds,
            group_id,
            batch,
            &work.own_commits,
            work.profile_policy,
            work.admit_app_witnesses,
            &mut replay_budget,
        )?
    };
    #[cfg(feature = "test-conformance-snapshot")]
    {
        result.replay_probe_count = replay_budget.consumed;
    }
    append_dropped_messages(&mut result, path_result.invalid_commit_drops);
    append_missing_parent_deferred_commits(&mut result, path_result.unmaterialized_commit_ids);
    Ok(result)
}

fn historical_replay_start_epoch(
    commits: &[StoredCommitMessage],
    current_epoch: u64,
) -> Option<u64> {
    commits
        .iter()
        .filter(|commit| {
            unresolved_commit_state(commit.state) && commit.source_epoch < current_epoch
        })
        .map(|commit| commit.source_epoch)
        .min()
}

fn missing_retained_anchor_result(
    state: CanonicalizationState,
    outbound_intents: Vec<OutboundIntent>,
    policy: CanonicalizationPolicy,
    now_ms: u64,
) -> CanonicalizationResult {
    missing_required_state_result(
        state,
        outbound_intents,
        policy,
        now_ms,
        CanonicalizationError::MissingRetainedAnchor,
    )
}

fn missing_required_state_result(
    state: CanonicalizationState,
    outbound_intents: Vec<OutboundIntent>,
    policy: CanonicalizationPolicy,
    now_ms: u64,
    error: CanonicalizationError,
) -> CanonicalizationResult {
    let elapsed = now_ms.saturating_sub(state.last_convergence_relevant_input_ms);
    let convergence_status = if elapsed >= policy.settlement_quiescence_ms {
        ConvergenceStatus::Blocked
    } else {
        ConvergenceStatus::Syncing
    };
    CanonicalizationResult {
        previous_tip: state.current_tip_epoch,
        selected_tip: None,
        selected_fork_epoch: None,
        selected_branch_id: None,
        candidate_count: 0,
        eligible_count: 0,
        convergence_status,
        accepted_commits: Vec::new(),
        accepted_proposals: Vec::new(),
        accepted_app_messages: Vec::new(),
        deferred_messages: Vec::new(),
        invalidated_app_messages: Vec::new(),
        dropped_messages: Vec::new(),
        already_seen: Vec::new(),
        queued_outbound_intents: outbound_intents,
        publishable_outbound_messages: Vec::new(),
        errors: vec![error],
        #[cfg(feature = "test-conformance-snapshot")]
        replay_probe_count: 0,
        selection_trace: None,
    }
}

/// One candidate branch tip's peel context.
///
/// Post-fork traffic is sealed under the **sender's** branch state, and the
/// transport carries no epoch hint, so a device that adopted a different branch
/// cannot peel that traffic from any state it has itself entered. Materializing
/// a candidate branch produces exactly the context that unseals it, which is
/// what lets branch depth and app witnesses be counted over evidence this
/// device has not adopted. Without it, every committer scores only its own
/// branch and a same-epoch fork is a permanent split.
///
/// The context is an owned value with the exporter secret already derived, so
/// the transient candidate state is rolled back before any peel runs against
/// it. Nothing peeled here is trusted: it re-enters through ordinary ingest and
/// is authenticated by the next pass's OpenMLS replay like any other inbound
/// message.
pub(crate) struct CandidateBranchPeelContext {
    /// Path-digest branch id, derived the same way as a selection trace's
    /// branch ids. It matches a trace's id when the pass enumerated the same
    /// path; because context collection admits every stored commit and a pass
    /// admits only its frozen batch, the two need not enumerate the same set.
    pub(crate) branch_id: String,
    pub(crate) tip_epoch: u64,
    /// Number of commit edges replayed from the retained base to capture this
    /// tip. Exposed only through aggregate metrics; never logged alongside a
    /// branch or group identifier.
    pub(crate) depth: u64,
    pub(crate) context: cgka_traits::group_context::GroupContextSnapshot,
}

/// What a deferred-peel sweep learns about this group's convergence graph.
///
/// The two fields answer different questions and are deliberately independent.
/// Contested-ness is a property of the STORED COMMIT GRAPH, decided before any
/// replay; the contexts are what enumeration managed to MATERIALIZE from it.
/// Enumeration halts for reasons that say nothing about whether the graph is
/// split — a released anchor, a missing own-commit checkpoint, an exhausted
/// replay budget — so a halt loses the contexts and never the split.
pub(crate) struct CandidateBranchPeel {
    /// Two stored commits fork from the same source epoch.
    pub(crate) contested: bool,
    /// Tip contexts enumeration captured, at most `max_contexts` of them.
    /// Empty on every halt, and empty for an uncontested graph.
    pub(crate) contexts: Vec<CandidateBranchPeelContext>,
    /// OpenMLS replay probes consumed while enumerating and capturing the
    /// candidate contexts. Aggregate work accounting only.
    pub(crate) replay_probe_count: u64,
}

impl CandidateBranchPeel {
    /// No two stored commits fork from the same source epoch, so there is no
    /// rival branch to materialize.
    const UNCONTESTED: Self = Self {
        contested: false,
        contexts: Vec::new(),
        replay_probe_count: 0,
    };

    /// Whatever enumeration captured from a graph already known to be split.
    fn contested_over(enumeration: CandidateBranchPeelEnumeration) -> Self {
        Self {
            contested: true,
            contexts: enumeration.contexts,
            replay_probe_count: enumeration.replay_probe_count,
        }
    }
}

struct CandidateBranchPeelEnumeration {
    contexts: Vec<CandidateBranchPeelContext>,
    replay_probe_count: u64,
}

#[derive(Debug)]
pub(crate) struct CandidateBranchPeelFailure {
    pub(crate) error: OpenMlsProjectionError,
    pub(crate) replay_probe_count: u64,
}

impl CandidateBranchPeelFailure {
    fn new(error: OpenMlsProjectionError, replay_probe_count: u64) -> Self {
        Self {
            error,
            replay_probe_count,
        }
    }
}

/// Survey the branches a convergence graph offers: whether it is contested, and
/// the peel context of each candidate branch tip that could be materialized.
///
/// Best-effort by contract for the CONTEXTS: the pass — not this helper — owns
/// every verdict, so an inability to enumerate branches (no retained anchor, no
/// own-commit checkpoint, exhausted replay budget) yields no contexts rather
/// than an error. Storage and snapshot faults still propagate; they mean the
/// caller's own state is in doubt.
///
/// Contested-ness is NOT best-effort. It is decided by the shared-source-epoch
/// check below, ahead of every path that can lose contexts.
pub(crate) fn candidate_branch_peel<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    retained_anchor_epoch: u64,
    max_rewind_commits: u64,
    profile_policy: ReplayProfilePolicy,
    max_contexts: usize,
) -> Result<CandidateBranchPeel, CandidateBranchPeelFailure> {
    let inputs =
        seed_stored_openmls_graph_inputs(storage, rewinds, group_id, retained_anchor_epoch, None)
            .map_err(|error| CandidateBranchPeelFailure::new(error, 0))?;
    // Cheap contested-graph gate ahead of any replay: competing branches exist
    // only where two commits share a source epoch. An uncontested graph pays
    // the seeding scan and nothing more. This is also the ONLY answer to
    // "contested?"; everything past it can only lose contexts.
    if !commits_share_a_source_epoch(&inputs.commit_messages) {
        return Ok(CandidateBranchPeel::UNCONTESTED);
    }
    if inputs.replay_start_epoch >= inputs.current_epoch {
        return candidate_branch_peel_contexts_from_current(
            storage,
            rewinds,
            group_id,
            inputs,
            max_rewind_commits,
            profile_policy,
            max_contexts,
        )
        .map(CandidateBranchPeel::contested_over);
    }

    // Same rewind shape as the pass: on backends with atomic savepoints this
    // rolls back cleanly without writing a guard snapshot; elsewhere it opens a
    // committing guard snapshot recovered by `recover_interrupted_rewind_guard`.
    let snapshot_failure = |error, replay_probe_count| {
        CandidateBranchPeelFailure::new(
            OpenMlsProjectionError::Snapshot(format!("{error:?}")),
            replay_probe_count,
        )
    };
    enum SweepWindowError {
        Failure(CandidateBranchPeelFailure),
        Snapshot(StorageError),
    }
    impl From<StorageError> for SweepWindowError {
        fn from(error: StorageError) -> Self {
            Self::Snapshot(error)
        }
    }
    let anchor_snapshot = retained_anchor_snapshot_name(inputs.replay_start_epoch);
    let suffix = rewind_probe_snapshot_suffix(group_id, inputs.replay_start_epoch);
    let mut replay_probe_count = 0;
    let rewound = crate::snapshot_guard::with_rewound_anchor_speculative!(
        storage,
        rewinds,
        group_id,
        RewindSite::CandidateBranchSweep,
        &suffix,
        &anchor_snapshot,
        |storage| {
            crate::test_crash_hooks::pause_if_requested("candidate-branch-after-rewind");
            let contexts = candidate_branch_peel_contexts_from_current(
                storage,
                rewinds,
                group_id,
                inputs,
                max_rewind_commits,
                profile_policy,
                max_contexts,
            );
            replay_probe_count = contexts.as_ref().map_or_else(
                |failure| failure.replay_probe_count,
                |enumeration| enumeration.replay_probe_count,
            );
            contexts.map_err(SweepWindowError::Failure)
        }
    )
    .map_err(|error| match error {
        SweepWindowError::Failure(failure) => failure,
        SweepWindowError::Snapshot(error) => snapshot_failure(error, replay_probe_count),
    })?;
    match rewound {
        Ok(enumeration) => Ok(CandidateBranchPeel::contested_over(enumeration)),
        Err(StorageError::SnapshotMissing(_)) => Ok(CandidateBranchPeel::contested_over(
            CandidateBranchPeelEnumeration {
                contexts: Vec::new(),
                replay_probe_count: 0,
            },
        )),
        Err(error) => Err(snapshot_failure(error, 0)),
    }
}

/// Whether the stored commit graph is contested: two distinct commits fork
/// from one source epoch. `edges` are `(source_epoch, digest)` pairs of the
/// retained commits at or above the anchor; the deferral-lineage caller reads
/// them from the sweep's commit-digest memo, so a backlog of undecryptable
/// input does not re-decode the group's history per message. Folds through
/// the same detector as branch enumeration so the two cannot drift; the
/// deferral-lineage pair in `tests/distributed_convergence.rs` pins the
/// parity.
pub(crate) fn commit_edges_are_contested(edges: impl IntoIterator<Item = (u64, [u8; 32])>) -> bool {
    let mut detector = SourceEpochForkDetector::default();
    edges
        .into_iter()
        .any(|(source_epoch, digest)| detector.observe(source_epoch, digest))
}

/// Incremental form of the fork predicate: `observe` reports true the moment
/// two distinct commit digests share a source epoch. Both contested-ness
/// answers ([`commit_edges_are_contested`] and [`commits_share_a_source_epoch`])
/// fold through this one detector so they cannot drift.
#[derive(Default)]
struct SourceEpochForkDetector {
    by_epoch: BTreeMap<u64, BTreeSet<[u8; 32]>>,
}

impl SourceEpochForkDetector {
    fn observe(&mut self, source_epoch: u64, digest: [u8; 32]) -> bool {
        let edges = self.by_epoch.entry(source_epoch).or_default();
        edges.insert(digest);
        edges.len() > 1
    }
}

/// Whether two distinct stored commits fork from the same source epoch — the
/// structural precondition for more than one candidate branch.
fn commits_share_a_source_epoch(commits: &[StoredCommitMessage]) -> bool {
    commit_edges_are_contested(
        commits
            .iter()
            .map(|commit| (commit.source_epoch, commit.digest)),
    )
}

/// Enumerate and capture branch tips from the state currently restored.
///
/// Only ever called once the graph is known contested, so every early return
/// here means "captured nothing", never "nothing to capture" — the caller
/// stamps `contested` on whatever comes back.
fn candidate_branch_peel_contexts_from_current<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    inputs: StoredOpenMlsGraphInputs,
    max_rewind_commits: u64,
    profile_policy: ReplayProfilePolicy,
    max_contexts: usize,
) -> Result<CandidateBranchPeelEnumeration, CandidateBranchPeelFailure> {
    let mut budget = ReplayBudget::for_pass(inputs.commit_messages.len(), max_rewind_commits);
    let path_result = match build_stored_openmls_candidate_paths(
        storage,
        rewinds,
        group_id,
        inputs.commit_messages,
        &inputs.pending_messages,
        inputs.replay_start_epoch,
        &inputs.own_commits,
        profile_policy,
        &mut budget,
    ) {
        Ok(result) => result,
        // The pass, not this helper, owns every verdict, so an inability to
        // enumerate branches yields no contexts. The graph stays contested
        // either way — the caller reads that from the source-epoch check, not
        // from this set — but a halt is still worth a greppable line, because
        // it is the fork this device has stopped being able to see.
        Err(
            err @ (OpenMlsProjectionError::MissingOwnCommitCheckpoint
            | OpenMlsProjectionError::ReplayBudgetExceeded),
        ) => {
            tracing::debug!(
                target: "cgka_engine::openmls_projection",
                method = "candidate_branch_peel",
                reason = candidate_branch_enumeration_halt_reason(&err),
                "no candidate branch peel contexts: branch enumeration halted"
            );
            return Ok(CandidateBranchPeelEnumeration {
                contexts: Vec::new(),
                replay_probe_count: budget.consumed,
            });
        }
        Err(error) => {
            return Err(CandidateBranchPeelFailure::new(error, budget.consumed));
        }
    };
    if path_result.candidate_paths.len() < 2 {
        return Ok(CandidateBranchPeelEnumeration {
            contexts: Vec::new(),
            replay_probe_count: budget.consumed,
        });
    }

    let pending_proposals = pending_proposal_messages(&inputs.pending_messages)
        .map_err(|error| CandidateBranchPeelFailure::new(error, budget.consumed))?;
    let ranked =
        candidate_paths_ranked_for_peel(&path_result.candidate_paths, &path_result.materialized);
    let mut contexts = Vec::with_capacity(max_contexts.min(ranked.len()));
    // Each tip context costs one replay of its path. The BFS already replayed
    // every node to enumerate the paths; capturing the contexts inside that
    // walk would have to carry exporter material through
    // `OpenMlsMaterializedCandidate` and into every canonicalization result, so
    // this pays a bounded second replay to keep secrets out of those types.
    for path in ranked.into_iter().take(max_contexts) {
        match candidate_path_peel_context(
            storage,
            rewinds,
            group_id,
            path,
            &pending_proposals,
            &inputs.own_commits,
            profile_policy,
            &mut budget,
        ) {
            Ok(Some(context)) => contexts.push(context),
            Ok(None) => {}
            Err(err @ OpenMlsProjectionError::ReplayBudgetExceeded) => {
                tracing::debug!(
                    target: "cgka_engine::openmls_projection",
                    method = "candidate_branch_peel",
                    reason = candidate_branch_enumeration_halt_reason(&err),
                    captured = contexts.len() as u64,
                    "candidate branch peel contexts truncated"
                );
                break;
            }
            Err(error) => {
                return Err(CandidateBranchPeelFailure::new(error, budget.consumed));
            }
        }
    }
    Ok(CandidateBranchPeelEnumeration {
        contexts,
        replay_probe_count: budget.consumed,
    })
}

/// Order candidate paths by how much a peel context on each is worth, so the
/// context cap keeps the branches most likely to unseal retained traffic.
///
/// The BFS completes paths in level order, so the raw vector runs shallowest
/// first and a prefix would keep exactly the wrong branches: a handful of
/// one-commit rivals — the cheapest fork there is to post — would evict every
/// branch that actually carries post-fork traffic. Deeper tips rank first.
///
/// Both keys are content-derived: `tip_epoch` comes from replaying the stored
/// commits, `branch_id` from their digests. Peers holding the same evidence
/// therefore keep the same branches, which is what makes capping safe at all.
fn candidate_paths_ranked_for_peel<'a>(
    candidate_paths: &'a [OpenMlsCandidatePath],
    materialized: &[OpenMlsMaterializedCandidate],
) -> Vec<&'a OpenMlsCandidatePath> {
    // Joined on `branch_id` rather than position: `materialized` is parallel to
    // `candidate_paths` by construction but is allowed to come back short, and
    // a silent index skew would rank branches by another branch's depth.
    let tip_epochs: BTreeMap<&str, u64> = materialized
        .iter()
        .map(|candidate| (candidate.branch_id.as_str(), candidate.tip_epoch))
        .collect();
    let mut ranked: Vec<&OpenMlsCandidatePath> = candidate_paths.iter().collect();
    ranked.sort_by(|a, b| {
        tip_epochs
            .get(b.branch_id.as_str())
            .cmp(&tip_epochs.get(a.branch_id.as_str()))
            .then_with(|| a.branch_id.cmp(&b.branch_id))
    });
    ranked
}

/// Stable low-cardinality label for a halt that yields no (or fewer) candidate
/// branch peel contexts. Aggregate diagnostics only — never group or message
/// identifiers (observability.md).
fn candidate_branch_enumeration_halt_reason(err: &OpenMlsProjectionError) -> &'static str {
    match err {
        OpenMlsProjectionError::MissingOwnCommitCheckpoint => "missing_own_commit_checkpoint",
        OpenMlsProjectionError::ReplayBudgetExceeded => "replay_budget_exceeded",
        _ => "other",
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "same shared-context argument set as build_stored_openmls_candidate_paths"
)]
fn candidate_path_peel_context<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    path: &OpenMlsCandidatePath,
    pending_proposals: &[TransportMessage],
    own_commits: &PrevalidatedOwnCommits,
    profile_policy: ReplayProfilePolicy,
    budget: &mut ReplayBudget,
) -> Result<Option<CandidateBranchPeelContext>, OpenMlsProjectionError> {
    let replay_paths = candidate_paths_with_pending_replay_messages(
        std::slice::from_ref(path),
        pending_proposals,
    )?;
    let Some(replay_path) = replay_paths.first() else {
        return Ok(None);
    };
    budget.consume()?;

    // Contained even when no pass or sweep window encloses it: a candidate
    // path can start at the live epoch, and its replay then runs on live
    // state with no outer guard.
    let captured = crate::snapshot_guard::contained_speculative!(
        storage,
        rewinds,
        group_id,
        RewindSite::Replay,
        &replay_snapshot_suffix(group_id, &replay_path.messages),
        |storage| {
            capture_candidate_tip_context(
                storage,
                group_id,
                &replay_path.messages,
                own_commits,
                profile_policy,
            )
            .map_err(ReplayWindowError)
        }
    )
    .map_err(|ReplayWindowError(error)| error)?;

    Ok(captured.map(|tip| CandidateBranchPeelContext {
        branch_id: path.branch_id.clone(),
        tip_epoch: tip.epoch,
        depth: path.messages.len().try_into().unwrap_or(u64::MAX),
        context: tip.context,
    }))
}

/// State read off a materialized candidate branch's tip.
struct CandidateTipState {
    context: cgka_traits::group_context::GroupContextSnapshot,
    epoch: u64,
}

/// Replay `messages` onto the restored base state and read the resulting tip's
/// exporter context. Runs inside a [`SnapshotRollbackGuard`]; the caller
/// restores the live state before the returned context is used.
fn capture_candidate_tip_context<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    messages: &[TransportMessage],
    own_commits: &PrevalidatedOwnCommits,
    profile_policy: ReplayProfilePolicy,
) -> Result<Option<CandidateTipState>, OpenMlsProjectionError> {
    // The BFS owns semantic rejection. A new backend failure during this
    // later replay says nothing about the path's validity and must propagate.
    let mut rejected_proposals = Vec::new();
    if let Err(error) = process_openmls_messages_inner(
        storage,
        group_id,
        messages,
        own_commits,
        profile_policy,
        None,
        Some(&mut ReplayFeedback::new(&mut rejected_proposals)),
    ) {
        return match error {
            error @ (OpenMlsProjectionError::Storage(_) | OpenMlsProjectionError::Snapshot(_)) => {
                Err(error)
            }
            _ => Ok(None),
        };
    }
    let crypto = new_crypto();
    let provider = EngineOpenMlsProvider::<S>::new(&crypto, storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    #[expect(
        clippy::disallowed_methods,
        reason = "reads the candidate tip this rewind window just replayed"
    )]
    let Some(mls_group) = MlsGroup::load(
        <EngineOpenMlsProvider<'_, S> as openmls_traits::OpenMlsProvider>::storage(&provider),
        &mls_gid,
    )
    .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?
    else {
        return Ok(None);
    };
    // A removal can be a reachable candidate even though it evicts us.
    // Such a tip cannot export a peel secret; it contributes no context,
    // while the pass still owns whether that branch wins (mdk#2861).
    if !mls_group.is_active() {
        return Ok(None);
    }
    let context = crate::group_lifecycle::build_group_context_snapshot(&mls_group, &provider)
        .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?;
    Ok(Some(CandidateTipState {
        context,
        epoch: mls_group.epoch().as_u64(),
    }))
}

#[expect(
    clippy::too_many_arguments,
    reason = "the last two arguments carry independent replay context; a struct would only relocate them"
)]
fn build_stored_openmls_candidate_paths<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    commits: Vec<StoredCommitMessage>,
    pending_messages: &[TransportMessage],
    starting_epoch: u64,
    own_commits: &PrevalidatedOwnCommits,
    profile_policy: ReplayProfilePolicy,
    budget: &mut ReplayBudget,
) -> Result<StoredOpenMlsCandidatePathResult, OpenMlsProjectionError> {
    let mut search = resumable::CandidateSearch::new(commits, pending_messages, starting_epoch)?;
    let complete = search.advance(
        storage,
        rewinds,
        group_id,
        own_commits,
        profile_policy,
        budget,
        &mut resumable::ReplaySlice::unlimited(),
    )?;
    debug_assert!(complete);
    Ok(search.finish())
}

// Frozen pre-continuation BFS: deliberately independent of CandidateSearch to
// detect changes in probe order and deduplication, not just slice-size parity.
#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "frozen reference copy of the pre-continuation BFS keeps its original signature"
)]
fn build_stored_openmls_candidate_paths_reference<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    mut commits: Vec<StoredCommitMessage>,
    pending_messages: &[TransportMessage],
    starting_epoch: u64,
    own_commits: &PrevalidatedOwnCommits,
    profile_policy: ReplayProfilePolicy,
    budget: &mut ReplayBudget,
) -> Result<StoredOpenMlsCandidatePathResult, OpenMlsProjectionError> {
    commits.sort_by(|a, b| {
        a.source_epoch
            .cmp(&b.source_epoch)
            .then_with(|| a.digest.cmp(&b.digest))
            .then_with(|| a.message.payload.cmp(&b.message.payload))
    });
    let unresolved_commit_ids = commits
        .iter()
        .filter(|commit| unresolved_commit_state(commit.state))
        .map(|commit| commit.message.id.to_string())
        .collect::<BTreeSet<_>>();

    let pending_proposals = pending_proposal_messages(pending_messages)?;
    let mut frontier = vec![CandidatePathProbe {
        messages: Vec::new(),
        digests: Vec::new(),
        tip_epoch: starting_epoch,
        materialized: None,
    }];
    let mut completed = Vec::new();
    let mut invalid_commit_drops = Vec::new();
    // A structurally valid commit can still fail OpenMLS validation against
    // every candidate parent state. Track those failed probes separately from
    // commits that materialize on at least one branch: only the former are
    // terminal once the BFS has exhausted every reachable parent (#962).
    let mut replay_rejected_commit_ids = BTreeSet::new();
    let mut waiting_for_proposal = BTreeSet::new();
    let mut materialized_commit_ids = BTreeSet::new();
    let mut seen_paths = BTreeSet::from([Vec::<[u8; 32]>::new()]);

    while !frontier.is_empty() {
        let mut next_frontier = Vec::new();

        for path in frontier {
            let mut extended = false;
            for commit in &commits {
                if commit.source_epoch != path.tip_epoch || path.digests.contains(&commit.digest) {
                    continue;
                }

                let mut messages = path.messages.clone();
                messages.push(commit.message.clone());
                let mut digests = path.digests.clone();
                digests.push(commit.digest);
                if !seen_paths.insert(digests.clone()) {
                    continue;
                }

                let candidate = match probe_candidate_path(
                    storage,
                    &Rewinds::default(),
                    group_id,
                    messages.clone(),
                    &digests,
                    &PendingReplayMessages::new(&pending_proposals)?,
                    own_commits,
                    budget,
                    profile_policy,
                    &mut invalid_commit_drops,
                )? {
                    CandidatePathProbeResult::Materialized(Some(candidate)) => {
                        materialized_commit_ids.insert(commit.message.id.to_string());
                        candidate
                    }
                    CandidatePathProbeResult::MissingProposal => {
                        waiting_for_proposal.insert(commit.message.id.to_string());
                        continue;
                    }
                    CandidatePathProbeResult::Materialized(None) => {
                        replay_rejected_commit_ids.insert(commit.message.id.to_string());
                        continue;
                    }
                    CandidatePathProbeResult::RejectedProposal {
                        message_id,
                        category,
                    } => {
                        invalid_commit_drops.push(DroppedMessage {
                            message_id,
                            kind: MessageKind::Proposal,
                            reason: DroppedMessageReason::InvalidAgainstCandidateState,
                            rejection_category: Some(category),
                        });
                        invalid_commit_drops.push(DroppedMessage {
                            message_id: commit.message.id.to_string(),
                            kind: MessageKind::Commit,
                            reason: DroppedMessageReason::InvalidAgainstCandidateState,
                            rejection_category: None,
                        });
                        continue;
                    }
                    CandidatePathProbeResult::InvalidCommit {
                        message_id,
                        rejection_category,
                    } => {
                        invalid_commit_drops.push(DroppedMessage {
                            message_id,
                            kind: MessageKind::Commit,
                            reason: DroppedMessageReason::InvalidAgainstCandidateState,
                            rejection_category,
                        });
                        continue;
                    }
                };

                extended = true;
                let tip_epoch = candidate.tip_epoch;
                next_frontier.push(CandidatePathProbe {
                    messages,
                    digests,
                    tip_epoch,
                    materialized: Some(candidate),
                });
            }

            if !path.messages.is_empty() && !extended {
                completed.push(path);
            }
        }

        frontier = next_frontier;
    }

    if seen_paths.len() == 1 {
        let epoch_proposals = unscreened_legacy_proposals_at_epoch(
            storage,
            group_id,
            &pending_proposals,
            starting_epoch,
            profile_policy,
        )?;
        if !epoch_proposals.is_empty() {
            screen_standalone_legacy_add_proposals_at_epoch(
                storage,
                &Rewinds::default(),
                group_id,
                epoch_proposals,
                own_commits,
                profile_policy,
                budget,
                &mut invalid_commit_drops,
            )?;
        }
    }

    for message_id in replay_rejected_commit_ids.difference(&materialized_commit_ids) {
        if waiting_for_proposal.contains(message_id) {
            continue;
        }
        invalid_commit_drops.push(DroppedMessage {
            message_id: message_id.clone(),
            kind: MessageKind::Commit,
            reason: DroppedMessageReason::InvalidAgainstCandidateState,
            rejection_category: None,
        });
    }
    let terminal_commit_ids = invalid_commit_drops
        .iter()
        .filter(|dropped| dropped.kind == MessageKind::Commit)
        .map(|dropped| dropped.message_id.clone())
        .collect::<BTreeSet<_>>();
    let unmaterialized_commit_ids = unresolved_commit_ids
        .difference(&materialized_commit_ids)
        .filter(|message_id| !terminal_commit_ids.contains(*message_id))
        .cloned()
        .collect();

    let mut candidate_paths = Vec::with_capacity(completed.len());
    let mut materialized = Vec::with_capacity(completed.len());
    for path in completed {
        candidate_paths.push(OpenMlsCandidatePath {
            branch_id: branch_id_for_path_digests(&path.digests),
            messages: path.messages,
        });
        // Every completed path is a non-empty node created via a probe, so `materialized` is
        // always `Some`. Push in lockstep with `candidate_paths`; if the invariant is ever
        // broken the length mismatch makes the caller fall back to a fresh materialize.
        if let Some(candidate) = path.materialized {
            materialized.push(candidate);
        }
    }

    Ok(StoredOpenMlsCandidatePathResult {
        candidate_paths,
        materialized,
        invalid_commit_drops,
        unmaterialized_commit_ids,
    })
}

/// True if any pending message is an application message (used to decide whether the BFS's
/// proposal-only materialized candidates can be reused by the canonicalization core — #635).
fn pending_messages_contain_application(
    pending_messages: &[TransportMessage],
) -> Result<bool, OpenMlsProjectionError> {
    for message in pending_messages {
        if project_mls_message(&message.payload)?.kind == OpenMlsContentKind::Application {
            return Ok(true);
        }
    }
    Ok(false)
}

fn pending_proposal_messages(
    pending_messages: &[TransportMessage],
) -> Result<Vec<TransportMessage>, OpenMlsProjectionError> {
    let mut proposals = Vec::new();
    for message in pending_messages {
        if project_mls_message(&message.payload)?.kind == OpenMlsContentKind::Proposal {
            proposals.push(message.clone());
        }
    }
    Ok(proposals)
}

#[expect(
    clippy::disallowed_methods,
    reason = "screens standalone proposals inside a gated convergence pass or rewind window"
)]
fn unscreened_legacy_proposals_at_epoch<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    pending_proposals: &[TransportMessage],
    starting_epoch: u64,
    profile_policy: ReplayProfilePolicy,
) -> Result<Vec<TransportMessage>, OpenMlsProjectionError> {
    if !profile_policy.reject_legacy_group_additions || pending_proposals.is_empty() {
        return Ok(Vec::new());
    }
    if storage
        .get_group(group_id)
        .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?
        .protocol_profile
        != ProtocolProfile::Legacy
    {
        return Ok(Vec::new());
    }
    let mut epoch_proposals = Vec::new();
    for proposal in pending_proposals {
        if project_mls_message(&proposal.payload)?.source_epoch == Some(starting_epoch) {
            epoch_proposals.push(proposal.clone());
        }
    }
    Ok(epoch_proposals)
}

#[expect(
    clippy::too_many_arguments,
    reason = "each input is a distinct piece of replay context shared down the projection call chain"
)]
fn screen_standalone_legacy_add_proposals_at_epoch<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    mut epoch_proposals: Vec<TransportMessage>,
    own_commits: &PrevalidatedOwnCommits,
    profile_policy: ReplayProfilePolicy,
    budget: &mut ReplayBudget,
    rejected_proposals: &mut Vec<DroppedMessage>,
) -> Result<(), OpenMlsProjectionError> {
    if epoch_proposals.is_empty() {
        return Ok(());
    }
    epoch_proposals.sort_by(|a, b| a.id.as_slice().cmp(b.id.as_slice()));
    budget.consume()?;
    let mut collected = Vec::new();
    crate::snapshot_guard::contained_speculative!(
        storage,
        rewinds,
        group_id,
        RewindSite::Replay,
        &replay_snapshot_suffix(group_id, &epoch_proposals),
        |storage| {
            for proposal in &epoch_proposals {
                match process_openmls_messages_inner(
                    storage,
                    group_id,
                    std::slice::from_ref(proposal),
                    own_commits,
                    profile_policy,
                    None,
                    Some(&mut ReplayFeedback::new(&mut collected)),
                ) {
                    Ok(_) => {}
                    Err(
                        error @ (OpenMlsProjectionError::Storage(_)
                        | OpenMlsProjectionError::Snapshot(_)),
                    ) => return Err(ReplayWindowError(error)),
                    Err(_) => {}
                }
            }
            Ok(())
        }
    )
    .map_err(|ReplayWindowError(error)| error)?;
    for dropped in collected {
        push_unique_dropped_message(rejected_proposals, dropped);
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "same shared-context argument set as build_stored_openmls_candidate_paths"
)]
fn probe_candidate_path<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    messages: Vec<TransportMessage>,
    digests: &[[u8; 32]],
    pending: &PendingReplayMessages,
    own_commits: &PrevalidatedOwnCommits,
    budget: &mut ReplayBudget,
    profile_policy: ReplayProfilePolicy,
    rejected_proposals: &mut Vec<DroppedMessage>,
) -> Result<CandidatePathProbeResult, OpenMlsProjectionError> {
    let path = OpenMlsCandidatePath {
        branch_id: branch_id_for_path_digests(digests),
        messages,
    };
    let replay_paths = [pending.fold_into(&path)?];
    let mut feedback = ReplayFeedback::new(rejected_proposals);
    match materialize_openmls_candidate_paths_budgeted(
        storage,
        rewinds,
        group_id,
        &replay_paths,
        own_commits,
        budget,
        profile_policy,
        Some(&mut feedback),
        LateApplicationEnrichment::Skip,
    ) {
        Ok(mut candidates) => Ok(CandidatePathProbeResult::Materialized(candidates.pop())),
        Err(OpenMlsProjectionError::RejectedProposal {
            message_id,
            category,
        }) => Ok(CandidatePathProbeResult::RejectedProposal {
            message_id,
            category,
        }),
        // Authentication identified the candidate parent, so a committer who is
        // not an admin there is terminal `authorization_failed`
        // (`protocol-core/convergence.md`), like a proposal that fails its own
        // authorization (mdk#2647).
        Err(OpenMlsProjectionError::UnauthorizedCommit { message_id }) => {
            Ok(CandidatePathProbeResult::InvalidCommit {
                message_id,
                rejection_category: Some(
                    cgka_traits::ingest::ProposalRejectionCategory::AuthorizationFailed,
                ),
            })
        }
        Err(OpenMlsProjectionError::InvalidCommit {
            message_id,
            reason: _,
            rejection_category,
        }) => Ok(CandidatePathProbeResult::InvalidCommit {
            message_id,
            rejection_category,
        }),
        Err(OpenMlsProjectionError::Replay(_)) if feedback.missing_proposal => {
            Ok(CandidatePathProbeResult::MissingProposal)
        }
        Err(OpenMlsProjectionError::Replay(_)) => Ok(CandidatePathProbeResult::Materialized(None)),
        Err(err) => Err(err),
    }
}

/// Apply the selected stored branch with rollback protection and retain replay anchors.
/// Returns the stable public replay observations; engine presentation deltas stay internal.
/// `applied_at` is the caller's wall-clock time; it dates the replay-rotation
/// obligations the apply creates.
/// The roster tag keys the apply collects are dropped too: only the engine's
/// convergence pass records them (`roster_tag_keys.rs`). Standalone callers
/// hold no engine session: on a backend without atomic group savepoints, a
/// retained-anchor read whose restore fails keeps its snapshot for the next
/// open, and nothing refuses the group meanwhile.
pub fn apply_openmls_canonicalization_result<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    result: &CanonicalizationResult,
    max_retained_anchor_rewind: u64,
    applied_at: Timestamp,
) -> Result<Vec<OpenMlsReplayObservation>, OpenMlsProjectionError> {
    apply_openmls_canonicalization_result_with_profile_policy(
        storage,
        &Rewinds::default(),
        group_id,
        result,
        AnchorRetention {
            max_rewind: max_retained_anchor_rewind,
            applied_at,
        },
        ReplayProfilePolicy::default(),
        None,
    )
    .map(|output| output.observations)
}

/// Apply with the caller's profile-admission policy, preserving each new commit's activity.
/// Already-applied prefixes and checkpoint-restored own commits do not regenerate activity.
#[expect(
    clippy::disallowed_methods,
    reason = "the pass's apply, behind its quarantine gate; a window that failed to restore fails the pass first"
)]
pub(crate) fn apply_openmls_canonicalization_result_with_profile_policy<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    result: &CanonicalizationResult,
    retention: AnchorRetention,
    profile_policy: ReplayProfilePolicy,
    sibling_context: Option<&crate::membership_effects::SiblingSelfRemovalContext>,
) -> Result<OpenMlsApplyOutput, OpenMlsProjectionError> {
    let current_record = storage.get_group(group_id)?;
    let current_epoch = current_record.epoch.0;
    // The selected branch's already-applied prefix — leading `Processed`
    // commits below the live tip — IS the live canonical chain: skip it and
    // start state reconstruction from the first genuinely new commit, avoiding
    // replay of history the live state already reflects. Later own commits
    // use the same parent-authenticated checkpoints as candidate selection.
    let applied_prefix = already_applied_commit_prefix(storage, result, current_epoch)?;
    let apply_start_epoch =
        apply_start_epoch_for_canonicalization_result(storage, result, &applied_prefix)?
            .unwrap_or(current_epoch);
    let rewind_to_retained_anchor = apply_start_epoch < current_epoch;
    // Load accepted own-commit evidence before historical rewind. Applications
    // deliberately retain their ordinary non-echoing apply path.
    let mut own_commits = PrevalidatedOwnCommits::default();
    let replay_messages = replay_messages_for_canonicalization_result(
        storage,
        result,
        &applied_prefix,
        apply_start_epoch,
        &mut own_commits,
    )?;
    // A late application older than the apply start replays against the
    // start state, after its source epoch ended, so replay cannot resolve its
    // source-epoch retention or media key from the live group. The commits
    // merged below can prune that epoch's anchor before the app projects the
    // message (receiver at E+3, late app from E+1, four new commits: the pass
    // keeps E+2..E+7). Capture both first, even when `!has_new_commits`.
    let late_sources = late_application_source_metadata(
        storage,
        rewinds,
        group_id,
        &replay_messages,
        apply_start_epoch,
    )?;
    // The anchor refresh, historical rewind and selected-branch apply are one
    // unit. Canonical apply changes message dispositions and outbound work, so
    // a failure must return to the complete pre-apply image, not only
    // canonical group/OpenMLS state, and leave the caller's transaction
    // usable. A crash commits none of it.
    // SQLite does this with a savepoint; other backends fall back to a full
    // pre-apply snapshot that `recover_interrupted_apply_snapshot` restores.
    let snapshot = apply_snapshot_name(group_id, result);
    let output = storage.with_group_savepoint(group_id, &snapshot, |storage| {
        if rewind_to_retained_anchor {
            // The selected branch replays over the live input and queue rows,
            // never over an older copy in an anchor captured before
            // state-scoped capture.
            let anchor_snapshot = retained_anchor_snapshot_name(apply_start_epoch);
            storage
                .rollback_group_state_keeping_live_records(group_id, &anchor_snapshot)
                .map_err(|e| OpenMlsProjectionError::Snapshot(format!("{e:?}")))?;
        }

        let mut apply_output = apply_openmls_canonicalization_result_inner(
            storage,
            group_id,
            result,
            &replay_messages,
            &own_commits,
            ReplayAcceptance {
                retain_anchors: Some(retention),
                sibling_context,
                known_departures: Some(&current_record.self_removed_sibling_slots),
            },
            profile_policy,
        )?;
        attach_late_application_source_metadata(&mut apply_output.observations, &late_sources)?;
        if rewind_to_retained_anchor {
            crate::test_crash_hooks::pause_if_requested("historical-apply-before-commit");
        }
        Ok::<_, OpenMlsProjectionError>(apply_output)
    })?;
    Ok(output)
}

/// Source-epoch encrypted-media secrets and retention policies for
/// `replay_messages`' applications older than `apply_start_epoch`, from their
/// retained anchors. Late applications are rare, so this costs one guarded
/// rewind per distinct late epoch only when there is one. The payloads are
/// still encrypted, so the epoch is captured even if its applications carry no
/// attachment.
fn late_application_source_metadata<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    group_id: &GroupId,
    replay_messages: &[TransportMessage],
    apply_start_epoch: u64,
) -> Result<BTreeMap<u64, RetainedAnchorApplicationSource>, OpenMlsProjectionError> {
    let mut late_epochs = BTreeSet::new();
    for message in replay_messages {
        let projection = project_mls_message(&message.payload)?;
        if projection.kind != OpenMlsContentKind::Application {
            continue;
        }
        if let Some(epoch) = projection.source_epoch
            && epoch < apply_start_epoch
        {
            late_epochs.insert(epoch);
        }
    }
    if late_epochs.is_empty() {
        return Ok(BTreeMap::new());
    }
    let crypto = new_crypto();
    let mut sources = BTreeMap::new();
    for epoch in late_epochs {
        let source =
            retained_anchor_application_source(storage, rewinds, &crypto, group_id, EpochId(epoch))
                .map_err(|e| OpenMlsProjectionError::Snapshot(e.to_string()))?;
        if let Some(source) = source {
            sources.insert(epoch, source);
        }
    }
    Ok(sources)
}

/// Enrich late `ApplicationProcessed` observations (whose `retention` stayed
/// `None` because their `source_epoch` preceded the replay window) from
/// retained anchors inside the caller's already-open replay rollback guard.
fn enrich_late_observations_in_active_window<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    observations: &mut [OpenMlsReplayObservation],
) -> Result<(), OpenMlsProjectionError> {
    let late_epochs: BTreeSet<u64> = observations
        .iter()
        .filter_map(|observation| match observation {
            OpenMlsReplayObservation::ApplicationProcessed {
                source_epoch,
                retention: None,
                ..
            } => Some(*source_epoch),
            _ => None,
        })
        .collect();
    if late_epochs.is_empty() {
        return Ok(());
    }
    let snapshots = storage
        .list_group_snapshots(group_id)
        .map_err(|error| OpenMlsProjectionError::Snapshot(format!("{error:?}")))?;
    let crypto = new_crypto();
    let mut sources = BTreeMap::new();
    for epoch in late_epochs {
        let Some(snapshot_name) = snapshots
            .iter()
            .find(|name| retained_anchor_epoch_from_snapshot_name(name) == Some(epoch))
        else {
            continue;
        };
        let source = read_retained_anchor_group(
            storage,
            &crypto,
            group_id,
            snapshot_name,
            EpochId(epoch),
            read_retained_anchor_application_source_fields,
        )
        .map_err(|error| OpenMlsProjectionError::Snapshot(error.to_string()))?;
        if let Some(source) = source {
            sources.insert(epoch, source);
        }
    }
    attach_late_application_source_metadata(observations, &sources)
}

/// Attach source-epoch retention and media secrets captured before apply/replay
/// to matching late `ApplicationProcessed` observations.
fn attach_late_application_source_metadata(
    observations: &mut [OpenMlsReplayObservation],
    sources: &BTreeMap<u64, RetainedAnchorApplicationSource>,
) -> Result<(), OpenMlsProjectionError> {
    if sources.is_empty() {
        return Ok(());
    }
    for observation in observations {
        let OpenMlsReplayObservation::ApplicationProcessed {
            source_epoch,
            payload,
            retention,
            encrypted_media_secret,
            ..
        } = observation
        else {
            continue;
        };
        if retention.is_some() && encrypted_media_secret.is_some() {
            continue;
        }
        let Some(source) = sources.get(source_epoch) else {
            continue;
        };
        apply_late_application_source(payload, retention, encrypted_media_secret, source)?;
    }
    Ok(())
}

/// Attach pre-captured source-epoch retention and media secret for `epoch` to
/// matching `ApplicationProcessed` observations.
pub(crate) fn attach_late_application_source_for_epoch(
    observations: &mut [OpenMlsReplayObservation],
    epoch: u64,
    source: &RetainedAnchorApplicationSource,
) -> Result<(), OpenMlsProjectionError> {
    for observation in observations {
        let OpenMlsReplayObservation::ApplicationProcessed {
            source_epoch,
            payload,
            retention,
            encrypted_media_secret,
            ..
        } = observation
        else {
            continue;
        };
        if *source_epoch != epoch || (retention.is_some() && encrypted_media_secret.is_some()) {
            continue;
        }
        apply_late_application_source(payload, retention, encrypted_media_secret, source)?;
    }
    Ok(())
}

fn apply_late_application_source(
    payload: &[u8],
    retention: &mut Option<AppMessageRetentionDecision>,
    encrypted_media_secret: &mut Option<cgka_traits::EncryptedMediaSecret>,
    source: &RetainedAnchorApplicationSource,
) -> Result<(), OpenMlsProjectionError> {
    if retention.is_none() || encrypted_media_secret.is_none() {
        let app_event = cgka_traits::MarmotAppEvent::decode(payload)
            .map_err(|e| OpenMlsProjectionError::Decode(e.to_string()))?;
        if retention.is_none() {
            let seconds = source
                .retention_seconds
                .as_ref()
                .map_err(|error| OpenMlsProjectionError::Replay(error.clone()))?;
            *retention = Some(AppMessageRetentionDecision::new(
                app_event.created_at,
                *seconds,
            ));
        }
        if encrypted_media_secret.is_none()
            && let Some(secret) = &source.media_secret
            && crate::app_payload::references_encrypted_media(&app_event)
        {
            *encrypted_media_secret = Some(cgka_traits::EncryptedMediaSecret::new(secret.clone()));
        }
    }
    Ok(())
}

pub fn persist_openmls_canonicalization_dispositions<S: StorageProvider>(
    storage: &S,
    result: &CanonicalizationResult,
) -> Result<(), OpenMlsProjectionError> {
    let dispositions = openmls_canonicalization_dispositions(result)?;
    storage.with_transaction(|storage| {
        let mut withdrawn: HashMap<GroupId, (EpochId, HashSet<MessageId>)> = HashMap::new();
        for disposition in dispositions {
            if matches!(
                disposition.state,
                MessageState::EpochInvalidated | MessageState::Failed
            ) {
                let record = storage.get_message(&disposition.message_id)?;
                let (source_epoch, origins) = withdrawn
                    .entry(record.group_id)
                    .or_insert_with(|| (record.epoch, HashSet::new()));
                if record.epoch.0 < source_epoch.0 {
                    *source_epoch = record.epoch;
                }
                origins.insert(disposition.message_id.clone());
            }
            storage.update_message_state(&disposition.message_id, disposition.state)?;
        }
        // Deferred branches may win later: hold their outputs. Only terminal
        // origins retire undelivered outputs; delivered copies stay usable.
        for (group_id, (source_epoch, origins)) in withdrawn {
            for record in
                storage.list_messages_in_states(&group_id, &[MessageState::Sent], source_epoch)?
            {
                let Ok(StoredMessagePayload::OutboundWelcome {
                    origin_commit_id: Some(origin),
                    ..
                }) = StoredMessagePayload::decode(&record.payload)
                else {
                    // Opaque rows cannot pass the delivery guard; leave them held.
                    continue;
                };
                if origins.contains(&origin) {
                    storage.update_message_state(&record.id, MessageState::Failed)?;
                }
            }
        }
        Ok(())
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OpenMlsCanonicalizationDisposition {
    pub message_id: MessageId,
    pub state: MessageState,
    pub reason: &'static str,
}

pub(crate) fn openmls_canonicalization_dispositions(
    result: &CanonicalizationResult,
) -> Result<Vec<OpenMlsCanonicalizationDisposition>, OpenMlsProjectionError> {
    let mut state_by_message_id = BTreeMap::new();

    for dropped in &result.dropped_messages {
        state_by_message_id.insert(
            dropped.message_id.clone(),
            (
                message_state_for_dropped_reason(dropped.reason),
                match dropped.reason {
                    DroppedMessageReason::Malformed => "canonicalization_dropped_malformed",
                    DroppedMessageReason::UnsupportedPolicy => {
                        "canonicalization_dropped_unsupported_policy"
                    }
                    DroppedMessageReason::BeyondRollbackHorizon => {
                        "canonicalization_dropped_beyond_rollback_horizon"
                    }
                    DroppedMessageReason::BeyondAnchor => "canonicalization_dropped_beyond_anchor",
                    DroppedMessageReason::BeyondAppRetention => {
                        "canonicalization_dropped_beyond_app_retention"
                    }
                    DroppedMessageReason::InvalidAgainstCandidateState => {
                        "canonicalization_dropped_invalid_candidate_state"
                    }
                },
            ),
        );
    }
    // The epoch convergence settled on: the selected branch tip, or the
    // unchanged previous tip when no branch was selected this pass.
    let resulting_tip = result.selected_tip.unwrap_or(result.previous_tip);
    for invalidated in &result.invalidated_app_messages {
        state_by_message_id.insert(
            invalidated.message_id.clone(),
            (
                message_state_for_invalidated_reason(
                    invalidated.reason,
                    invalidated.epoch,
                    resulting_tip,
                ),
                match invalidated.reason {
                    InvalidatedAppMessageReason::LosingBranch => {
                        "canonicalization_invalidated_losing_branch"
                    }
                    InvalidatedAppMessageReason::UndecryptableInCanonicalState => {
                        "canonicalization_invalidated_undecryptable"
                    }
                    InvalidatedAppMessageReason::BeyondAnchor => {
                        "canonicalization_invalidated_beyond_anchor"
                    }
                    InvalidatedAppMessageReason::BeyondAppRetention => {
                        "canonicalization_invalidated_beyond_app_retention"
                    }
                },
            ),
        );
    }
    for deferred in &result.deferred_messages {
        state_by_message_id.insert(
            deferred.message_id.clone(),
            (
                MessageState::ConvergenceDeferred,
                "canonicalization_deferred",
            ),
        );
    }
    for accepted in result
        .accepted_commits
        .iter()
        .chain(&result.accepted_proposals)
        .chain(&result.accepted_app_messages)
    {
        state_by_message_id.insert(
            accepted.clone(),
            (MessageState::Processed, "canonicalization_accepted"),
        );
    }

    state_by_message_id
        .into_iter()
        .map(|(hex_message_id, (state, reason))| {
            Ok(OpenMlsCanonicalizationDisposition {
                message_id: message_id_from_hex(&hex_message_id)?,
                state,
                reason,
            })
        })
        .collect()
}

/// The longest leading run of accepted commits already applied on the live
/// canonical state: `Processed` records whose source epoch sits below the live
/// tip. `Processed` means "applied on this device's canonical chain" (there is
/// at most one per epoch), so the prefix needs no re-replay — and an OWN
/// confirmed commit in it CANNOT be re-replayed (`process_message` refuses own
/// commits).
fn already_applied_commit_prefix<S: StorageProvider>(
    storage: &S,
    result: &CanonicalizationResult,
    current_epoch: u64,
) -> Result<BTreeSet<String>, OpenMlsProjectionError> {
    let mut prefix = BTreeSet::new();
    for commit_id in &result.accepted_commits {
        let message_id = message_id_from_hex(commit_id)?;
        let record = match storage.get_message(&message_id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => break,
            Err(e) => return Err(OpenMlsProjectionError::Storage(format!("{e:?}"))),
        };
        if record.state != MessageState::Processed || record.epoch.0 >= current_epoch {
            break;
        }
        prefix.insert(commit_id.clone());
    }
    Ok(prefix)
}

fn apply_start_epoch_for_canonicalization_result<S: StorageProvider>(
    storage: &S,
    result: &CanonicalizationResult,
    applied_prefix: &BTreeSet<String>,
) -> Result<Option<u64>, OpenMlsProjectionError> {
    let Some(first_commit_id) = result
        .accepted_commits
        .iter()
        .find(|commit_id| !applied_prefix.contains(*commit_id))
    else {
        return Ok(None);
    };
    let message_id = message_id_from_hex(first_commit_id)?;
    let record = storage
        .get_message(&message_id)
        .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?;
    Ok(Some(record.epoch.0))
}

fn rollback_and_release_group_snapshot<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    snapshot: &str,
) -> Result<(), OpenMlsProjectionError> {
    storage
        .rollback_group_to_snapshot(group_id, snapshot)
        .map_err(|e| OpenMlsProjectionError::Snapshot(format!("{e:?}")))?;
    storage
        .release_group_snapshot(group_id, snapshot)
        .map_err(|e| OpenMlsProjectionError::Snapshot(format!("{e:?}")))?;
    Ok(())
}

/// Restore a pre-apply live snapshot left by a process termination and release
/// it before the group is hydrated.
///
/// Only the snapshot fallback of `StorageProvider::with_group_savepoint`
/// writes this snapshot (SQLite uses a savepoint instead), and older versions
/// wrote it on every apply. A completed apply releases it in the same
/// transaction as its state changes, so any surviving snapshot identifies an
/// interrupted apply. Restoring is also safe for snapshots left by older
/// versions: the captured input records allow convergence to replay any branch
/// work that had committed immediately before the crash.
pub(crate) fn recover_interrupted_apply_snapshot<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
) -> Result<(), OpenMlsProjectionError> {
    let snapshots = storage
        .list_group_snapshots(group_id)
        .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?
        .into_iter()
        .filter(|name| name.starts_with(APPLY_SNAPSHOT_PREFIX))
        .collect::<Vec<_>>();

    let Some(snapshot) = snapshots.first() else {
        return Ok(());
    };
    if snapshots.len() != 1 {
        return Err(OpenMlsProjectionError::Snapshot(
            "multiple interrupted convergence applies".into(),
        ));
    }

    rollback_and_release_group_snapshot(storage, group_id, snapshot)
}

pub(crate) fn retain_current_group_epoch_snapshot<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    epoch: u64,
    max_retained_anchor_rewind: u64,
) -> Result<(), StorageError> {
    // State-scoped: this runs on every canonical advance, and the anchor is
    // only ever consumed as an OpenMLS/group-state rewind base. The message
    // ledger is deliberately not captured — the convergence probe works from
    // pre-seeded inputs (`seed_stored_openmls_graph_inputs` runs before the
    // rewind), and the historical apply keeps the live message/queue rows
    // (`rollback_group_state_keeping_live_records`).
    // Capturing them would make every applied commit O(retained bytes).
    storage.create_group_state_snapshot(group_id, &retained_anchor_snapshot_name(epoch))?;
    prune_retained_anchor_snapshots(storage, group_id, epoch, max_retained_anchor_rewind)?;
    prune_group_state_checkpoints(storage, group_id, epoch, max_retained_anchor_rewind)
}

fn prune_group_state_checkpoints<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    retained_epoch: u64,
    max_retained_anchor_rewind: u64,
) -> Result<(), StorageError> {
    let oldest_retained_epoch = oldest_retained_epoch(retained_epoch, max_retained_anchor_rewind);
    for checkpoint in storage.list_group_state_checkpoints(group_id)? {
        if checkpoint.resulting_epoch.0 >= oldest_retained_epoch {
            continue;
        }
        match storage.release_group_state_checkpoint(group_id, &checkpoint.id) {
            Ok(()) | Err(StorageError::SnapshotMissing(_)) => {}
            Err(e) => return Err(e),
        }
    }
    crate::maintenance::prune_replay_rotations(storage, group_id, oldest_retained_epoch)
}

fn prune_retained_anchor_snapshots<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    retained_epoch: u64,
    max_retained_anchor_rewind: u64,
) -> Result<(), StorageError> {
    let oldest_retained_epoch = oldest_retained_epoch(retained_epoch, max_retained_anchor_rewind);
    let snapshots = storage.list_group_snapshots(group_id)?;

    for snapshot in snapshots {
        let Some(epoch) = retained_anchor_epoch_from_snapshot_name(&snapshot) else {
            continue;
        };
        if epoch >= oldest_retained_epoch {
            continue;
        }
        match storage.release_group_snapshot(group_id, &snapshot) {
            Ok(()) | Err(StorageError::SnapshotMissing(_)) => {}
            Err(e) => return Err(e),
        }
    }

    Ok(())
}

fn oldest_retained_epoch(retained_epoch: u64, max_retained_anchor_rewind: u64) -> u64 {
    retained_epoch.saturating_sub(max_retained_anchor_rewind)
}

/// What a durable apply retains: replay anchors `max_rewind` epochs back,
/// and the wall-clock time it runs at, which dates the replay-rotation
/// obligations it creates.
#[derive(Clone, Copy)]
pub(crate) struct AnchorRetention {
    pub(crate) max_rewind: u64,
    pub(crate) applied_at: Timestamp,
}

/// Inputs owned by the selected-apply transaction, never by candidate probes.
#[derive(Clone, Copy)]
struct ReplayAcceptance<'a> {
    retain_anchors: Option<AnchorRetention>,
    sibling_context: Option<&'a crate::membership_effects::SiblingSelfRemovalContext>,
    known_departures: Option<&'a BTreeSet<cgka_traits::app_components::DeviceSlotId>>,
}

/// Atomically merge replay messages, refresh canonical group state and persist dispositions.
/// Activity is returned only after successful apply, so candidate probes cannot publish it.
fn apply_openmls_canonicalization_result_inner<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    result: &CanonicalizationResult,
    replay_messages: &[TransportMessage],
    own_commits: &PrevalidatedOwnCommits,
    acceptance: ReplayAcceptance<'_>,
    profile_policy: ReplayProfilePolicy,
) -> Result<OpenMlsApplyOutput, OpenMlsProjectionError> {
    // #157/#424: the convergence-apply multi-write durable sequence
    // (merge_staged_commit's 7+ provider writes, the Marmot group-record
    // refresh, and the disposition state writes) must commit or roll back as a
    // single backend transaction. Without this, a process kill (SIGKILL/OOM/
    // power loss) mid-merge leaves the persisted group torn (GroupContext/tree
    // at epoch N+1 while group_epoch_secrets/message_secrets lag at epoch N).
    //
    // The caller runs this inside `StorageProvider::with_group_savepoint`,
    // which returns the group to its pre-apply state on an in-process error;
    // on SQLite this transaction then joins the caller's, and a hard crash
    // anywhere in the apply commits none of it. The transaction still matters
    // on its own for backends whose savepoint is the full-snapshot fallback.
    storage.with_transaction(|storage| {
        // Use the same parent-authenticated own-checkpoint reconstruction as
        // candidate selection, including own commits after remote commits.
        // Leaving own-application stamps out is load-bearing: those apps
        // reach OpenMLS as `OwnPrivateMessage` and remain `Ignored`, so apply
        // replay never echoes a sender's own message as `MessageReceived`.
        let output = process_openmls_messages_inner(
            storage,
            group_id,
            replay_messages,
            own_commits,
            profile_policy,
            Some(acceptance),
            None,
        )?;
        persist_openmls_canonicalization_dispositions(storage, result)?;
        Ok(OpenMlsApplyOutput {
            observations: output.observations,
            group_changes: output.group_changes,
            roster_tag_keys: output.roster_tag_keys,
        })
    })
}

fn replay_messages_for_canonicalization_result<S: StorageProvider>(
    storage: &S,
    result: &CanonicalizationResult,
    applied_prefix: &BTreeSet<String>,
    apply_start_epoch: u64,
    own_commits: &mut PrevalidatedOwnCommits,
) -> Result<Vec<TransportMessage>, OpenMlsProjectionError> {
    let mut replay_messages = Vec::new();
    let mut seen = BTreeSet::new();
    for (input_order, hex_message_id) in result
        .accepted_proposals
        .iter()
        .chain(
            result
                .accepted_commits
                .iter()
                .filter(|commit_id| !applied_prefix.contains(*commit_id)),
        )
        .chain(&result.accepted_app_messages)
        .enumerate()
    {
        if !seen.insert(hex_message_id.clone()) {
            continue;
        }
        let message_id = message_id_from_hex(hex_message_id)?;
        let record = storage
            .get_message(&message_id)
            .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?;
        let payload = StoredMessagePayload::decode(&record.payload)
            .map_err(|e| OpenMlsProjectionError::Serialize(format!("{e:?}")))?;
        let Some(message) = payload.as_openmls_wire().cloned() else {
            return Err(OpenMlsProjectionError::Decode(
                "accepted message is not a stored OpenMLS wire payload".to_owned(),
            ));
        };
        let projection = project_mls_message(&message.payload)?;
        if projection.kind == OpenMlsContentKind::Commit
            && matches!(
                record.state,
                MessageState::Processed | MessageState::ConvergenceDeferred
            )
            && let Some(stamp) = payload.own_commit_stamp()
        {
            own_commits.insert_stamped(projection.message_digest, stamp.clone());
        }
        let source_epoch = projection.required_source_epoch()?;
        // An accepted proposal below the apply-start epoch was consumed by a
        // commit in the skipped already-applied prefix: its effect is inside
        // the live state, and MLS proposals are epoch-scoped, so replaying it
        // against the post-prefix state would be rejected (WrongEpoch) and
        // fail the whole apply. Use the authenticated wire epoch rather than
        // mutable row metadata. Skip the replay; its `Processed` disposition
        // still persists so it leaves the convergence input set.
        if result.accepted_proposals.contains(hex_message_id) && source_epoch < apply_start_epoch {
            continue;
        }
        let kind_order = match projection.kind {
            // Proposals and applications from epoch E must be processed while
            // the group is still at E. The commit advancing E -> E+1 comes
            // last so OpenMLS cannot prune source-epoch application material
            // before the accepted application is authenticated (mdk#1171).
            OpenMlsContentKind::Proposal => 0,
            OpenMlsContentKind::Application => 1,
            OpenMlsContentKind::Commit => 2,
            OpenMlsContentKind::Welcome | OpenMlsContentKind::Other => 3,
        };
        replay_messages.push((source_epoch, kind_order, input_order, message));
    }
    replay_messages.sort_by_key(|message| (message.0, message.1, message.2));
    Ok(replay_messages
        .into_iter()
        .map(|(_, _, _, message)| message)
        .collect())
}

/// Which state of a durable apply a replayed record holds. Only the final
/// selected state writes the committed roster (mdk#3273 B); the per-commit
/// records before it share its transaction, so no reader sees them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplayedRecord {
    Intermediate,
    Final,
}

#[expect(
    clippy::disallowed_methods,
    reason = "replay inside the pass or a rewind window reads and writes the state it replayed"
)]
fn update_group_record_from_replay<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    output: &OpenMlsReplayOutput,
    current_departures: &BTreeSet<cgka_traits::app_components::DeviceSlotId>,
    final_context: Option<&crate::membership_effects::SiblingSelfRemovalContext>,
    replayed: ReplayedRecord,
) -> Result<(), OpenMlsProjectionError> {
    let mut group = storage.get_group(group_id).map_err(|error| {
        OpenMlsProjectionError::Storage(format!("load post-replay record: {error:?}"))
    })?;
    // A restored anchor or checkpoint cannot revive current-membership
    // knowledge that a later selected return already ended.
    group
        .self_removed_sibling_slots
        .clone_from(current_departures);
    group.epoch = EpochId(output.final_epoch);
    group.members = output.final_members.clone();
    if let Some(state) = output.final_group_state.as_ref() {
        group.leaf_incarnations.clone_from(&state.leaf_incarnations);
        group.reinit_offers.clone_from(&state.reinit_offers);
        group
            .device_roster_departures
            .clone_from(&state.device_roster_departures);
    }

    // The replay just merged any GCE/AppData commits on the canonical path, so
    // the live MlsGroup carries the post-canonical RequiredCapabilities and
    // app-component state. Mirror those into the Marmot record so
    // `feature_status` / `members()` / display name / admin checks all see
    // the post-canonical truth.
    let crypto = new_crypto();
    let provider = EngineOpenMlsProvider::<S>::new(&crypto, storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut disbanded = false;
    if let Some(mls_group) = MlsGroup::load(provider.storage(), &mls_gid)
        .map_err(|e| OpenMlsProjectionError::Storage(format!("load post-replay group: {e:?}")))?
    {
        disbanded = crate::app_components::lifecycle_of_group(&mls_group)
            .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))?
            == Some(cgka_traits::app_components::GroupLifecycleV1::Disbanded);
        group.required_capabilities = required_capabilities_from_group(&mls_group);
        crate::group_lifecycle::mirror_app_components_into_record(&mls_group, &mut group);
        // Intermediate retained anchors keep the accumulator intact; only the
        // final selected tree may end a departure hold.
        if !group.self_removed_sibling_slots.is_empty()
            && let Some(context) = final_context
        {
            context.clear_present(&mls_group, &mut group);
        }
        crate::capability_manager::check_own_leaf_of_group(&mls_group).map_err(|e| {
            OpenMlsProjectionError::Replay(format!("check post-replay own leaf: {e}"))
        })?;
    }

    // A disband's merge leaves only its committer in the tree, so a Disbanded
    // result's committed roster is the members the disband ended, from its own
    // evidence, never the record. A replay that ends Disbanded without merging
    // a disband started from that state (nothing follows a disband), so the
    // roster stays the one the apply that merged it wrote.
    match (
        replayed,
        disbanded,
        output.disband_former_members.as_deref(),
    ) {
        (ReplayedRecord::Intermediate, ..) | (ReplayedRecord::Final, true, None) => {
            storage.put_group_keeping_roster(&group)
        }
        (ReplayedRecord::Final, true, Some(former_members)) => storage.put_group_with_roster(
            &group,
            &cgka_traits::storage::CommittedMembers::of_members(former_members),
        ),
        (ReplayedRecord::Final, false, _) => storage.put_group_with_roster(
            &group,
            &cgka_traits::storage::CommittedMembers::of_members(&group.members),
        ),
    }
    .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))
}

/// Whether a stored row in this state is an input to the OpenMLS graph the
/// convergence pass builds — the unresolved canonicalization inputs plus
/// already-applied (`Processed`) rows, which are re-admitted for scoring.
///
/// Proposals and applications can contribute while still `Sent`. Commit-only
/// scans use [`OPENMLS_COMMIT_INPUT_STATES`] to exclude unpublished staging rows.
pub(crate) fn record_state_can_contribute_to_openmls_graph(state: MessageState) -> bool {
    OPENMLS_GRAPH_INPUT_STATES.contains(&state)
}

/// The states [`record_state_can_contribute_to_openmls_graph`] accepts, as a
/// slice for indexed `list_messages_in_states` calls. Pass seeding lists on
/// this so a bounded window is materialized instead of the group's whole
/// retained history.
pub(crate) const OPENMLS_GRAPH_INPUT_STATES: [MessageState; 5] = [
    MessageState::Sent,
    MessageState::Created,
    MessageState::Retryable,
    MessageState::ConvergenceDeferred,
    MessageState::Processed,
];

/// A locally authored Commit is stored as `Sent` before publication and
/// transitions to `Processed` on confirmation. A rollback (including one
/// during hydration) can leave that `Sent` row for own-echo detection. It
/// cannot witness a branch, even if another envelope holds the same MLS bytes.
pub(crate) const OPENMLS_COMMIT_INPUT_STATES: [MessageState; 4] = [
    MessageState::Created,
    MessageState::Retryable,
    MessageState::ConvergenceDeferred,
    MessageState::Processed,
];

pub(crate) fn unresolved_commit_state(state: MessageState) -> bool {
    state != MessageState::Processed && OPENMLS_COMMIT_INPUT_STATES.contains(&state)
}

fn message_state_for_dropped_reason(reason: DroppedMessageReason) -> MessageState {
    match reason {
        DroppedMessageReason::Malformed | DroppedMessageReason::UnsupportedPolicy => {
            MessageState::Failed
        }
        DroppedMessageReason::BeyondRollbackHorizon
        | DroppedMessageReason::BeyondAnchor
        | DroppedMessageReason::BeyondAppRetention
        | DroppedMessageReason::InvalidAgainstCandidateState => MessageState::EpochInvalidated,
    }
}

/// Map an app-message invalidation reason to the persisted message state.
///
/// The current canonicalizer reports an app message beyond the selected tip as
/// `DeferredMessageReason::FutureEpoch`, which persists through the explicit
/// `ConvergenceDeferred` path above. Keep the older defensive split here for
/// manually constructed or legacy results that still encode a future message
/// as `UndecryptableInCanonicalState`:
///
/// * **Future epoch (retryable).** The message targets an epoch *beyond* the
///   tip convergence settled on — the commit that advances the group to its
///   epoch has not been selected yet (ordinary out-of-order relay delivery,
///   mdk#144). Persisting it as the terminal `EpochInvalidated` would
///   permanently drop it: `record_state_can_contribute_to_openmls_graph` never
///   re-admits `EpochInvalidated`, so the buffered message could never re-enter
///   convergence once that commit arrives. Keep it `Retryable` so a later
///   canonicalize pass re-feeds and applies it; ordinary current results do not
///   take this compatibility path.
///
/// * **At-or-below tip (terminal).** The message's epoch is already at or below
///   the settled tip yet still decrypts on no branch — the awaited commit has
///   come and gone on a branch this message does not belong to. It can never
///   become decryptable, so it stays terminal `EpochInvalidated`. Marking such
///   a message `Retryable` would wedge convergence: it re-classifies
///   `UndecryptableInCanonicalState` on every pass, so `Retryable` never
///   clears, and `has_unresolved_convergence_inputs` then reports the group as
///   perpetually unsettled — stalling all later sends and delivery.
///
/// `resulting_tip` is the epoch convergence settled on (`selected_tip`, falling
/// back to `previous_tip` when no branch was selected).
///
/// The remaining reasons (`LosingBranch`, `BeyondAnchor`, `BeyondAppRetention`)
/// are genuinely terminal and stay `EpochInvalidated`. `LosingBranch` earns
/// that only because `handle_app_message` withholds it while the branch the
/// message rode is still eligible — such a message is *deferred*
/// (`NonSelectedEligibleBranch`) alongside that branch's commits, so a later
/// pass can revive both. By the time this reason arrives, either no branch the
/// message decrypts on can be reconsidered, or the message was already
/// delivered and the reorg withdrew it for good (mdk#965).
fn message_state_for_invalidated_reason(
    reason: InvalidatedAppMessageReason,
    message_epoch: u64,
    resulting_tip: u64,
) -> MessageState {
    match reason {
        InvalidatedAppMessageReason::UndecryptableInCanonicalState => {
            if message_epoch > resulting_tip {
                MessageState::Retryable
            } else {
                MessageState::EpochInvalidated
            }
        }
        InvalidatedAppMessageReason::LosingBranch
        | InvalidatedAppMessageReason::BeyondAnchor
        | InvalidatedAppMessageReason::BeyondAppRetention => MessageState::EpochInvalidated,
    }
}

fn message_id_from_hex(encoded: &str) -> Result<MessageId, OpenMlsProjectionError> {
    hex::decode(encoded)
        .map(MessageId::new)
        .map_err(|e| OpenMlsProjectionError::Decode(format!("invalid message id hex: {e:?}")))
}

fn candidate_paths_with_pending_replay_messages(
    candidate_paths: &[OpenMlsCandidatePath],
    pending_messages: &[TransportMessage],
) -> Result<Vec<OpenMlsCandidatePath>, OpenMlsProjectionError> {
    let pending = PendingReplayMessages::new(pending_messages)?;
    candidate_paths
        .iter()
        .map(|path| pending.fold_into(path))
        .collect()
}

/// Pending proposals and applications grouped by source epoch, ready to fold
/// into any number of candidate paths. Built once per message set so a
/// search that probes many paths projects each pending message once.
struct PendingReplayMessages {
    proposals_by_epoch: BTreeMap<u64, Vec<TransportMessage>>,
    applications_by_epoch: BTreeMap<u64, Vec<TransportMessage>>,
}

impl PendingReplayMessages {
    fn new(pending_messages: &[TransportMessage]) -> Result<Self, OpenMlsProjectionError> {
        let mut proposals_by_epoch: BTreeMap<u64, Vec<TransportMessage>> = BTreeMap::new();
        let mut applications_by_epoch: BTreeMap<u64, Vec<TransportMessage>> = BTreeMap::new();
        for message in pending_messages {
            let projection = project_mls_message(&message.payload)?;
            let by_epoch = match projection.kind {
                OpenMlsContentKind::Proposal => &mut proposals_by_epoch,
                OpenMlsContentKind::Application => &mut applications_by_epoch,
                OpenMlsContentKind::Commit
                | OpenMlsContentKind::Welcome
                | OpenMlsContentKind::Other => continue,
            };
            by_epoch
                .entry(projection.required_source_epoch()?)
                .or_default()
                .push(message.clone());
        }
        for messages in proposals_by_epoch
            .values_mut()
            .chain(applications_by_epoch.values_mut())
        {
            messages.sort_by(|a, b| a.id.as_slice().cmp(b.id.as_slice()));
        }
        Ok(Self {
            proposals_by_epoch,
            applications_by_epoch,
        })
    }

    /// `path` with every pending message it should replay folded in.
    fn fold_into<'a>(
        &'a self,
        path: &'a OpenMlsCandidatePath,
    ) -> Result<OpenMlsCandidatePath, OpenMlsProjectionError> {
        let mut seen = BTreeSet::new();
        let mut messages = Vec::new();
        let mut push = |message: &'a TransportMessage| {
            if seen.insert(message.id.as_slice()) {
                messages.push(message.clone());
            }
        };
        let mut final_epoch = None;
        let projected_messages = path
            .messages
            .iter()
            .map(|message| Ok((message, project_mls_message(&message.payload)?)))
            .collect::<Result<Vec<_>, OpenMlsProjectionError>>()?;
        let first_commit_epoch = projected_messages
            .iter()
            .find(|(_, projection)| projection.kind == OpenMlsContentKind::Commit)
            .map(|(_, projection)| projection.required_source_epoch())
            .transpose()?;
        // A late application from common pre-fork history can be
        // older than every commit in the candidate path. Probe it
        // against the retained base state, before the first commit;
        // that state owns the widest past-epoch decryption window.
        // The observation is shared by every candidate and therefore
        // cannot bias selection toward either fork.
        if let Some(first_commit_epoch) = first_commit_epoch {
            for (_, applications) in self.applications_by_epoch.range(..first_commit_epoch) {
                applications.iter().for_each(&mut push);
            }
        }
        for (message, projection) in projected_messages {
            if projection.kind == OpenMlsContentKind::Commit {
                let source_epoch = projection.required_source_epoch()?;
                // Authenticate applications while the candidate still
                // owns their source-epoch state. Their branch-specific
                // observations are retained for witness scoring and the
                // eventual post-selection disposition; delivery itself
                // still happens only during canonical apply.
                self.at_epoch(source_epoch).for_each(&mut push);
                final_epoch = Some(source_epoch.saturating_add(1));
            }
            push(message);
        }
        // Proposals created at the path tip are still live evidence even
        // when no commit consumes them yet. Older proposals were either
        // folded immediately before their epoch's commit or are stale;
        // future proposals belong to a later path (#963).
        if let Some(epoch) = final_epoch {
            self.at_epoch(epoch).for_each(push);
        }
        Ok(OpenMlsCandidatePath {
            branch_id: path.branch_id.clone(),
            messages,
        })
    }

    fn at_epoch(&self, epoch: u64) -> impl Iterator<Item = &TransportMessage> {
        self.proposals_by_epoch
            .get(&epoch)
            .into_iter()
            .chain(self.applications_by_epoch.get(&epoch))
            .flatten()
    }
}

fn proposal_id_by_ref(candidates: &[OpenMlsMaterializedCandidate]) -> BTreeMap<String, String> {
    let mut proposal_id_by_ref = BTreeMap::new();
    for candidate in candidates {
        for observation in &candidate.observations {
            let OpenMlsReplayObservation::ProposalStored {
                message_id,
                proposal_ref,
                ..
            } = observation
            else {
                continue;
            };
            proposal_id_by_ref.insert(proposal_ref.clone(), message_id.clone());
        }
    }
    proposal_id_by_ref
}

fn proposal_branch_by_id(
    materialized_candidates: &[MaterializedCandidate],
) -> BTreeMap<String, String> {
    let mut proposal_branch_by_id = BTreeMap::new();
    for candidate in materialized_candidates {
        for proposal_id in &candidate.consumed_proposal_ids {
            proposal_branch_by_id
                .entry(proposal_id.clone())
                .or_insert_with(|| candidate.branch.id.clone());
        }
    }
    proposal_branch_by_id
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AppMessageBranches {
    source_epoch: u64,
    sender: Vec<u8>,
    branch_ids: BTreeSet<String>,
    decrypted_payload_ref: Option<String>,
}

fn app_messages_by_id(
    candidates: &[OpenMlsMaterializedCandidate],
) -> BTreeMap<String, AppMessageBranches> {
    let mut app_messages = BTreeMap::new();
    for candidate in candidates {
        for observation in &candidate.observations {
            let (message_id, source_epoch, sender, decrypted_payload_ref) = match observation {
                OpenMlsReplayObservation::ApplicationProcessed {
                    message_id,
                    source_epoch,
                    sender,
                    decrypted_payload_ref,
                    ..
                } => (
                    message_id,
                    source_epoch,
                    sender,
                    Some(decrypted_payload_ref),
                ),
                OpenMlsReplayObservation::OwnApplicationSent {
                    message_id,
                    source_epoch,
                    sender,
                    source_epoch_authenticator,
                } => {
                    let matches_candidate = candidate
                        .epoch_authenticators
                        .get(source_epoch)
                        .map(|candidate_authenticator| {
                            candidate_authenticator == source_epoch_authenticator
                        })
                        // A source epoch older than the replay anchor is part
                        // of every candidate's common pre-fork history.
                        .unwrap_or(*source_epoch <= candidate.fork_epoch);
                    if !matches_candidate {
                        continue;
                    }
                    (message_id, source_epoch, sender, None)
                }
                _ => continue,
            };
            let entry =
                app_messages
                    .entry(message_id.clone())
                    .or_insert_with(|| AppMessageBranches {
                        source_epoch: *source_epoch,
                        sender: sender.clone(),
                        branch_ids: BTreeSet::new(),
                        decrypted_payload_ref: decrypted_payload_ref.cloned(),
                    });
            entry.branch_ids.insert(candidate.branch_id.clone());
        }
    }
    app_messages
}

fn project_pending_canonicalization_messages(
    group_id: &GroupId,
    messages: &[TransportMessage],
    already_delivered_app_ids: &BTreeSet<String>,
    proposal_branch_by_id: &BTreeMap<String, String>,
    app_messages_by_id: &BTreeMap<String, AppMessageBranches>,
) -> Result<Vec<PeeledMessage>, OpenMlsProjectionError> {
    let mut pending = Vec::new();
    for message in messages {
        let projection = project_mls_message(&message.payload)?;
        let message_id = hex::encode(message.id.as_slice());
        let Some(source_epoch) = projection.source_epoch else {
            continue;
        };
        let kind = match projection.kind {
            OpenMlsContentKind::Proposal => PeeledMessageKind::Proposal {
                branch_id: proposal_branch_by_id
                    .get(&message_id)
                    .cloned()
                    .unwrap_or_else(|| format!("pending-proposal:{source_epoch}:{message_id}")),
            },
            OpenMlsContentKind::Application => {
                let observed = app_messages_by_id.get(&message_id);
                PeeledMessageKind::AppMessage {
                    epoch: observed
                        .map(|observed| observed.source_epoch)
                        .unwrap_or(source_epoch),
                    decrypts_on_branches: observed
                        .map(|observed| observed.branch_ids.iter().cloned().collect())
                        .unwrap_or_default(),
                    decrypted_payload_ref: observed
                        .and_then(|observed| observed.decrypted_payload_ref.clone()),
                    already_delivered: already_delivered_app_ids.contains(&message_id),
                }
            }
            OpenMlsContentKind::Commit
            | OpenMlsContentKind::Welcome
            | OpenMlsContentKind::Other => {
                continue;
            }
        };
        let sender = app_messages_by_id
            .get(&message_id)
            .map(|observed| observed.sender.clone())
            .unwrap_or_else(|| message.source.0.as_bytes().to_vec());
        pending.push(PeeledMessage {
            message_id,
            group_id: hex::encode(group_id.as_slice()),
            sender,
            source_epoch,
            kind,
        });
    }
    Ok(pending)
}

/// Authenticate messages against successive source trees for probe or canonical apply.
/// `retain_replayed_anchors` enables durable apply and per-commit presentation deltas;
/// probes omit both while still validating the complete candidate branch.
#[expect(
    clippy::disallowed_methods,
    reason = "replays inside a rewind window, where the rewound record and OpenMLS state are being replayed"
)]
fn process_openmls_messages_inner<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    messages: &[TransportMessage],
    own_commits: &PrevalidatedOwnCommits,
    profile_policy: ReplayProfilePolicy,
    accepted: Option<ReplayAcceptance<'_>>,
    mut feedback: Option<&mut ReplayFeedback<'_>>,
) -> Result<OpenMlsReplayOutput, OpenMlsProjectionError> {
    let retention = accepted.and_then(|accepted| accepted.retain_anchors);
    let retain_replayed_anchors = retention.map(|retention| retention.max_rewind);
    let sibling_context = accepted.and_then(|accepted| accepted.sibling_context);
    let mut cached_group_profile = None;
    let reject_legacy_group_additions = if profile_policy.reject_legacy_group_additions {
        let profile = storage
            .get_group(group_id)
            .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?
            .protocol_profile;
        cached_group_profile = Some(profile);
        profile == ProtocolProfile::Legacy
    } else {
        false
    };
    let crypto = new_crypto();
    let provider = EngineOpenMlsProvider::<S>::new(&crypto, storage.mls_storage());
    let mls_group_id = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut mls_group = MlsGroup::load(provider.storage(), &mls_group_id)
        .map_err(|e| OpenMlsProjectionError::Storage(format!("load: {e:?}")))?
        .ok_or(OpenMlsProjectionError::MissingGroup)?;

    let mut self_removed_slots = accepted
        .and_then(|accepted| accepted.known_departures)
        .cloned()
        .unwrap_or_default();
    let mut rejected_refs = Vec::new();
    let mut observations = Vec::new();
    let mut group_changes = Vec::new();
    let mut roster_tag_keys = Vec::new();
    let mut disband_former_members = None;
    let mut epoch_record_dirty = false;
    let mut tracked_reinit_state = if retain_replayed_anchors.is_some() {
        let group = storage.get_group(group_id)?;
        cached_group_profile = Some(group.protocol_profile);
        Some(group)
    } else {
        None
    };
    let mut epoch_authenticators = BTreeMap::from([(
        mls_group.epoch().as_u64(),
        own_commit_post_merge_epoch_authenticator(&mls_group),
    )]);
    let mut epoch_retention_seconds = BTreeMap::from([(
        mls_group.epoch().as_u64(),
        read_epoch_retention_seconds(&mls_group),
    )]);
    for message in messages {
        let (projection, protocol) = project_protocol_message(&message.payload)?;
        let message_id = hex::encode(message.id.as_slice());
        let ignored = |message_id| OpenMlsReplayObservation::Ignored {
            message_id,
            kind: projection.kind,
        };
        let Some(protocol) = protocol else {
            observations.push(ignored(message_id));
            continue;
        };
        let source_epoch = projection.required_source_epoch()?;
        if projection.kind == OpenMlsContentKind::Application
            && let Some(stamp) = own_commits.application_stamp(&message.id)
        {
            // A locally authored private message cannot be authenticated by
            // replaying its ciphertext: MLS sender ratchets are encryption-
            // only. Carry the durable send-time evidence forward and let the
            // candidate epoch-authenticator comparison below decide whether
            // this branch may claim it. Do not consult OpenMLS's unauthenticated
            // OwnPrivateMessage classification.
            observations.push(OpenMlsReplayObservation::OwnApplicationSent {
                message_id,
                source_epoch,
                sender: stamp.sender.as_slice().to_vec(),
                source_epoch_authenticator: stamp.source_epoch_authenticator.clone(),
            });
            continue;
        }
        if projection.kind == OpenMlsContentKind::Commit
            && let Some(stamp) = own_commits.stamp(&projection.message_digest)
        {
            // MLS cannot process this device's path-bearing own commit from
            // the public wire echo after its pending state is gone. Restore
            // the immutable post-merge checkpoint captured for this exact
            // commit instead.
            let group_epoch = mls_group.epoch().as_u64();
            if group_epoch != source_epoch {
                return Err(OpenMlsProjectionError::Replay(format!(
                    "own commit source epoch {source_epoch} does not match replay state {group_epoch}"
                )));
            }
            // Public own commits still authenticate their source context:
            // OpenMLS verifies membership and signature BEFORE reporting the
            // author-private UpdatePath as OwnCommitMismatch. No other error
            // (nor unauthenticated OwnPrivateMessage) authorizes a checkpoint.
            if protocol.wire_format() != WireFormat::PublicMessage {
                return Err(OpenMlsProjectionError::Replay(
                    "own checkpoint requires an authenticated public commit".into(),
                ));
            }
            match process_commit_with_app_data_updates(&mut mls_group, &provider, protocol) {
                Err(ProcessMessageError::InvalidCommit(StageCommitError::OwnCommitMismatch)) => {}
                Ok(processed)
                    if matches!(
                        processed.content(),
                        ProcessedMessageContent::StagedCommitMessage(_)
                            | ProcessedMessageContent::OwnPendingCommit
                    ) => {}
                Err(error) => return Err(replay_error("authenticate own commit parent", error)),
                Ok(_) => {
                    return Err(OpenMlsProjectionError::Replay(
                        "own checkpoint lacks authenticated commit content".into(),
                    ));
                }
            }
            let resulting_epoch = source_epoch.saturating_add(1);
            let (Some(checkpoint_id), Some(expected_authenticator)) = (
                stamp.checkpoint_id.as_deref(),
                stamp.resulting_epoch_authenticator.as_deref(),
            ) else {
                return Err(OpenMlsProjectionError::MissingOwnCommitCheckpoint);
            };
            let mut checkpoint_removed_indices = BTreeSet::new();
            if tracked_reinit_state.is_some() {
                for proposal in mls_group.pending_proposals() {
                    let proposal_ref = tls_hex(proposal.proposal_reference_ref())?;
                    if stamp.consumed_proposal_refs.contains(&proposal_ref) {
                        match proposal.proposal() {
                            Proposal::Remove(rem) => {
                                checkpoint_removed_indices.insert(rem.removed().u32());
                            }
                            Proposal::SelfRemove => {
                                if let Sender::Member(idx) = proposal.sender() {
                                    checkpoint_removed_indices.insert(idx.u32());
                                }
                            }
                            _ => {}
                        }
                    }
                }
                checkpoint_removed_indices.extend(
                    decode_authenticated_public_commit_inline_removed_leaf_indices(
                        &message.payload,
                    )?,
                );
            }
            if let Some(max_rewind) = retain_replayed_anchors {
                // Keep applications, intermediate commits, and referenced
                // proposals at the source epoch before installing its
                // post-commit checkpoint, without rewriting an already-clean
                // persisted anchor.
                retain_epoch_anchor_before_advance(
                    storage,
                    group_id,
                    &mls_group,
                    max_rewind,
                    tracked_reinit_state.as_ref(),
                    &self_removed_slots,
                    &mut epoch_record_dirty,
                )?;
            }
            if retain_replayed_anchors.is_some()
                && let Some(context) = sibling_context
            {
                // The authenticated own commit consumes these exact source
                // proposals. Derive its existing departure effect before the
                // checkpoint replaces the source tree/proposal store, just as
                // a normally staged selected commit does below.
                let mut consumed = Vec::new();
                for proposal in mls_group.pending_proposals() {
                    let proposal_ref = tls_hex(proposal.proposal_reference_ref())?;
                    if stamp.consumed_proposal_refs.contains(&proposal_ref) {
                        consumed.push(proposal);
                    }
                }
                self_removed_slots.extend(context.proposal_slots(&mls_group, consumed));
            }
            // The parent tree is gone once the checkpoint is installed. Should
            // this own commit be a disband, these are the members it ends.
            let parent_former_members = retain_replayed_anchors
                .is_some()
                .then(|| crate::disband::former_members_of(&mls_group));
            let before_leaves = tracked_reinit_state
                .as_ref()
                .map(|_| crate::reinit::snapshot_leaf_keys(&mls_group));
            let roster_before = if retain_replayed_anchors.is_some() {
                crate::device_roster_departures::capture(&mls_group)
                    .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))?
            } else {
                None
            };
            match storage.restore_group_state_checkpoint(group_id, checkpoint_id) {
                Ok(()) => {}
                Err(StorageError::SnapshotMissing(_)) => {
                    return Err(OpenMlsProjectionError::MissingOwnCommitCheckpoint);
                }
                Err(error) => {
                    return Err(OpenMlsProjectionError::Snapshot(format!("{error:?}")));
                }
            }
            mls_group = MlsGroup::load(provider.storage(), &mls_group_id)
                .map_err(|e| OpenMlsProjectionError::Storage(format!("checkpoint reload: {e:?}")))?
                .ok_or(OpenMlsProjectionError::MissingGroup)?;
            let actual_authenticator = own_commit_post_merge_epoch_authenticator(&mls_group);
            if mls_group.epoch().as_u64() != resulting_epoch
                || actual_authenticator != expected_authenticator
            {
                return Err(OpenMlsProjectionError::CheckpointStateMismatch);
            }
            if let (Some(g), Some(before)) = (tracked_reinit_state.as_mut(), before_leaves.as_ref())
                && mls_group.is_active()
            {
                crate::reinit::apply_commit_incarnations_and_evict_offers(
                    g,
                    before,
                    &checkpoint_removed_indices,
                    &mls_group,
                    EpochId(resulting_epoch),
                );
            }
            if let Some(g) = tracked_reinit_state.as_mut() {
                crate::device_roster_departures::apply(g, roster_before, &mls_group, &message.id)
                    .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))?;
            }
            epoch_authenticators.insert(mls_group.epoch().as_u64(), actual_authenticator);
            epoch_retention_seconds.insert(
                mls_group.epoch().as_u64(),
                read_epoch_retention_seconds(&mls_group),
            );
            if parent_former_members.is_some()
                && crate::app_components::lifecycle_of_group(&mls_group)
                    .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))?
                    == Some(cgka_traits::app_components::GroupLifecycleV1::Disbanded)
            {
                disband_former_members = parent_former_members;
            }
            observations.push(OpenMlsReplayObservation::CommitStaged {
                message_id,
                source_epoch,
                resulting_epoch,
                priority: stamp.priority,
                committer: stamp.committer.as_slice().to_vec(),
                consumed_proposal_refs: stamp.consumed_proposal_refs.clone(),
            });
            if let Some(AnchorRetention { applied_at, .. }) = retention {
                crate::maintenance::require_replay_rotation(
                    storage, group_id, &mls_group, applied_at,
                )
                .map_err(|error| OpenMlsProjectionError::Storage(format!("{error:?}")))?;
                roster_tag_keys.extend(crate::roster_tag_keys::roster_tag_keys(&mls_group));
                epoch_record_dirty = true;
            }
            continue;
        }
        let processed = match if projection.kind == OpenMlsContentKind::Commit {
            process_commit_with_app_data_updates(&mut mls_group, &provider, protocol)
        } else {
            mls_group.process_message(&provider, protocol)
        } {
            Ok(processed) => processed,
            Err(err) if projection.kind == OpenMlsContentKind::Commit => {
                if let Some(category) = crate::app_components::classify_process_message_rejection(
                    &err,
                    ContentType::Commit,
                ) {
                    return Err(OpenMlsProjectionError::InvalidCommit {
                        message_id,
                        reason: crate::app_components::proposal_rejection_category_tag(category)
                            .to_string(),
                        rejection_category: Some(category),
                    });
                }
                if matches!(
                    err,
                    ProcessMessageError::InvalidCommit(StageCommitError::MissingProposal)
                ) && let Some(feedback) = feedback
                {
                    feedback.missing_proposal = !references_terminal_proposal(
                        storage,
                        &provider,
                        &mut mls_group,
                        group_id,
                        &message.payload,
                        &rejected_refs,
                    )?;
                }
                return Err(replay_error("process_message", err));
            }
            Err(err) if projection.kind == OpenMlsContentKind::Proposal => {
                if let Some(category) = crate::app_components::classify_process_message_rejection(
                    &err,
                    ContentType::Proposal,
                ) {
                    return Err(OpenMlsProjectionError::RejectedProposal {
                        message_id,
                        category,
                    });
                }
                // A pending proposal reaches a candidate path by its source
                // epoch alone (`candidate_paths_with_pending_replay_messages`),
                // and the branches past a fork share epoch numbers, not epoch
                // state. A proposal sealed under another branch's state fails
                // here on sender or membership-tag authentication, the errors
                // that depend on the parent state (the direct seam routes the
                // same errors into convergence). It is that branch's evidence,
                // as the Application arm treats a witness, and says nothing
                // about this path's commits: failing the path made its commit
                // terminal and stranded a device holding its own SelfRemove on
                // a losing branch (mdk#3226). A proposal this path
                // authenticates is stored below and stays live evidence
                // (#963); a classified rejection stays `RejectedProposal`.
                // The selected apply replays only proposals a selected commit
                // consumed, so there any failure still fails the apply.
                if accepted.is_none()
                    && crate::app_components::is_parent_dependent_process_message_error(
                        &err,
                        ContentType::Proposal,
                    )
                {
                    observations.push(ignored(message_id));
                    continue;
                }
                return Err(replay_error("process_message", err));
            }
            Err(err) if projection.kind == OpenMlsContentKind::Application => {
                // App-message replay against a candidate state is best-
                // effort: an app message that doesn't apply on this branch is
                // just evidence that it belongs elsewhere, not a fatal error.
                // ValidationError covers the expected failure modes (WrongEpoch,
                // decryption fail, sender-membership, etc.); GroupStateError's
                // UseAfterEviction covers a re-admitted witness (a `Processed`
                // app, see `canonicalize_stored_openmls_messages`) whose sender
                // was evicted on this branch — it simply isn't a witness here.
                // LibraryError or any other structural failure is a real bug —
                // propagate so we don't silently mask malformed input.
                if matches!(
                    err,
                    ProcessMessageError::ValidationError(_)
                        | ProcessMessageError::GroupStateError(
                            MlsGroupStateError::UseAfterEviction
                        )
                ) {
                    observations.push(ignored(message_id));
                    continue;
                } else {
                    return Err(replay_error("process_message", err));
                }
            }
            Err(e) => return Err(replay_error("process_message", e)),
        };
        if let Some(reason) = crate::app_components::forbidden_safe_aad_component(&processed) {
            match projection.kind {
                OpenMlsContentKind::Commit => {
                    return Err(OpenMlsProjectionError::InvalidCommit {
                        message_id,
                        reason: reason.into(),
                        rejection_category: Some(
                            cgka_traits::ingest::ProposalRejectionCategory::InvalidEncoding,
                        ),
                    });
                }
                OpenMlsContentKind::Proposal => {
                    if accepted.is_none()
                        && let Some(feedback) = feedback.as_deref_mut()
                    {
                        if let ProcessedMessageContent::ProposalMessage(queued) =
                            processed.content()
                        {
                            rejected_refs.push(queued.proposal_reference_ref().clone());
                        }
                        push_unique_dropped_message(
                            feedback.rejected_proposals,
                            DroppedMessage {
                                message_id: message_id.clone(),
                                kind: MessageKind::Proposal,
                                reason: DroppedMessageReason::InvalidAgainstCandidateState,
                                rejection_category: Some(
                                    cgka_traits::ingest::ProposalRejectionCategory::InvalidEncoding,
                                ),
                            },
                        );
                        observations.push(ignored(message_id));
                        continue;
                    }
                    return Err(OpenMlsProjectionError::RejectedProposal {
                        message_id,
                        category: cgka_traits::ingest::ProposalRejectionCategory::InvalidEncoding,
                    });
                }
                OpenMlsContentKind::Application
                | OpenMlsContentKind::Welcome
                | OpenMlsContentKind::Other => {
                    observations.push(ignored(message_id));
                    continue;
                }
            }
        }
        let sender_leaf_index = match processed.sender() {
            Sender::Member(index) => Some(*index),
            _ => None,
        };
        let sender_id = crate::identity::member_id_of_processed_message(&processed, &mls_group);

        match processed.into_content() {
            ProcessedMessageContent::ProposalMessage(queued) => {
                if reject_legacy_group_additions && matches!(queued.proposal(), Proposal::Add(_)) {
                    if accepted.is_none()
                        && let Some(feedback) = feedback.as_deref_mut()
                    {
                        rejected_refs.push(queued.proposal_reference_ref().clone());
                        push_unique_dropped_message(
                            feedback.rejected_proposals,
                            strict_cutover_legacy_add_drop(message_id.clone()),
                        );
                        observations.push(ignored(message_id));
                        continue;
                    }
                    return Err(OpenMlsProjectionError::RejectedProposal {
                        message_id,
                        category:
                            cgka_traits::ingest::ProposalRejectionCategory::UnsupportedProposal,
                    });
                }
                if let Err(rejection) =
                    crate::app_components::authorize_standalone_proposal(&mls_group, &queued)
                {
                    return Err(OpenMlsProjectionError::RejectedProposal {
                        message_id,
                        category: rejection.category,
                    });
                }
                let proposal_ref = tls_hex(queued.proposal_reference_ref())?;
                mls_group
                    .store_pending_proposal(provider.storage(), *queued)
                    .map_err(|e| {
                        OpenMlsProjectionError::Storage(format!("store_pending_proposal: {e:?}"))
                    })?;
                observations.push(OpenMlsReplayObservation::ProposalStored {
                    message_id,
                    source_epoch,
                    proposal_ref,
                });
                // A rival at this epoch may consume this proposal *by
                // reference* — the SelfRemove auto-commit shape, where every
                // peer that sees one `Leave` commits the same `ProposalRef`.
                // `retain_epoch_anchor_before_advance` refreshes the leaving
                // anchor before any subsequent commit merges, and the final
                // retention pass captures it if this epoch remains the tip.
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let invalid = |message_id, reason| OpenMlsProjectionError::InvalidCommit {
                    message_id,
                    reason,
                    rejection_category: None,
                };
                if reject_legacy_group_additions && staged.add_proposals().next().is_some() {
                    return Err(invalid(
                        message_id,
                        "strict cutover freezes membership additions in legacy groups".into(),
                    ));
                }
                // One class decides this Commit's authority and its branch
                // priority, from the same parent state the committer stamped
                // it against.
                let class = match crate::commit_class::authorize_staged_commit(
                    &mls_group,
                    group_id,
                    sender_leaf_index,
                    sender_id.as_ref(),
                    &staged,
                ) {
                    Ok(class) => class,
                    Err(crate::commit_class::CommitAuthorityError::ParentState(err)) => {
                        return Err(OpenMlsProjectionError::InvalidCommit {
                            message_id,
                            reason: format!("commit class: {err}"),
                            rejection_category: Some(
                                cgka_traits::ingest::ProposalRejectionCategory::InvalidEncoding,
                            ),
                        });
                    }
                    Err(crate::commit_class::CommitAuthorityError::Proposal(category)) => {
                        return Err(OpenMlsProjectionError::InvalidCommit {
                            message_id,
                            reason: crate::app_components::proposal_rejection_category_tag(
                                category,
                            )
                            .to_string(),
                            rejection_category: Some(category),
                        });
                    }
                    Err(crate::commit_class::CommitAuthorityError::NotAdmin) => {
                        return Err(OpenMlsProjectionError::UnauthorizedCommit { message_id });
                    }
                    Err(crate::commit_class::CommitAuthorityError::Other(other)) => {
                        return Err(OpenMlsProjectionError::Replay(format!(
                            "admin check: {other:?}"
                        )));
                    }
                };
                if let Err(err) =
                    crate::app_components::validate_admin_leaf_coupling_for_staged_commit(
                        &mls_group, group_id, &staged,
                    )
                {
                    return Err(invalid(message_id, format!("admin leaf coupling: {err}")));
                }
                if let Err(err) =
                    crate::app_components::validate_app_component_integrity_for_staged_commit(
                        &mls_group, group_id, &staged,
                    )
                {
                    return Err(invalid(
                        message_id,
                        format!("app component integrity: {err}"),
                    ));
                }
                if sender_id.is_none() {
                    return Err(OpenMlsProjectionError::Replay(
                        "commit has no authenticated member sender".into(),
                    ));
                }
                let Some(committer_index) = sender_leaf_index else {
                    return Err(OpenMlsProjectionError::Replay(
                        "commit has no authenticated member leaf".into(),
                    ));
                };
                let sender = sender_id
                    .as_ref()
                    .expect("authenticated sender checked above");
                let priority = class.priority();
                let committer = sender.as_slice().to_vec();
                // foundation/identity.md: deferred commits replayed during
                // convergence are an inbound credential ingress too. Reject
                // commits that introduce or mutate a member LeafNode whose
                // credential identity is invalid, lacks a valid account proof,
                // or no longer matches the member identity being updated.
                // Replay only needs the validation result; the returned added
                // member ids are used by the live apply path to emit state
                // changes before merge.
                if let Err(err) =
                    crate::account_identity_proof::validate_staged_commit_account_identity_proofs(
                        &staged,
                        &mls_group,
                        sender,
                        mls_group.ciphersuite(),
                    )
                {
                    return Err(invalid(
                        message_id,
                        format!("invalid credential identity or account proof: {err}"),
                    ));
                }
                if let Err(err) =
                    crate::app_components::validate_current_profile_invariants_for_staged_commit(
                        &mls_group,
                        &staged,
                        committer_index,
                    )
                {
                    return Err(invalid(
                        message_id,
                        format!("current-profile resulting state: {err}"),
                    ));
                }
                if retain_replayed_anchors.is_some()
                    && crate::app_components::staged_commit_disbands(&mls_group, &staged)
                        .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))?
                {
                    // Ordinary inbound commits enter convergence before the
                    // direct-ingest disband detector. Preserve the authenticated
                    // terminal evidence while applying the selected branch,
                    // before merge removes the former roster. Candidate probes
                    // must not persist it; this write shares the apply transaction.
                    // The final record write takes the committed roster from
                    // the same set.
                    let former_members = crate::disband::former_members_of(&mls_group);
                    storage.put_disband_candidate(&cgka_traits::storage::DisbandCandidate {
                        group_id: group_id.clone(),
                        source_epoch: EpochId(source_epoch),
                        commit_id: message.id.clone(),
                        content_commit_id: crate::message_processor::content_dedup_id(
                            &message.payload,
                        ),
                        commit_digest: projection.message_digest,
                        actor: sender.clone(),
                        local_was_committer_leaf: committer_index == mls_group.own_leaf_index(),
                        former_members: former_members.clone(),
                    })?;
                    disband_former_members = Some(former_members);
                }
                if let Some(reinit_prop) = staged.reinit_proposal()
                    && retain_replayed_anchors.is_some()
                {
                    let candidate = crate::reinit::build_reinit_candidate_from_staged(
                        &mls_group,
                        reinit_prop,
                        message.id.clone(),
                        crate::message_processor::content_dedup_id(&message.payload),
                        projection.message_digest,
                        sender.clone(),
                        committer_index.u32(),
                    )
                    .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))?;
                    crate::reinit::persist_reinit_candidate_in_storage(storage, candidate)
                        .map_err(|error| OpenMlsProjectionError::Storage(error.to_string()))?;
                }
                let is_reinit_commit = staged.reinit_proposal().is_some();
                let staged_self_removed = staged.self_removed();
                let before_leaves = tracked_reinit_state
                    .as_ref()
                    .map(|_| crate::reinit::snapshot_leaf_keys(&mls_group));
                let removed_leaf_indices = crate::reinit::staged_removed_leaf_indices(&staged);
                let resulting_epoch = mls_group.epoch().as_u64().saturating_add(1);
                let mut consumed_proposal_refs = staged
                    .queued_proposals()
                    .map(|proposal| tls_hex(proposal.proposal_reference_ref()))
                    .collect::<Result<Vec<_>, _>>()?;
                consumed_proposal_refs.sort();
                // Mirror direct ingest: check each added leaf's proof profile
                // before the merge consumes the staged commit.
                let group_profile = match cached_group_profile {
                    Some(profile) => profile,
                    None => {
                        let profile = storage
                            .get_group(group_id)
                            .map_err(|error| {
                                OpenMlsProjectionError::Storage(format!(
                                    "check replayed Add leaves: {error:?}"
                                ))
                            })?
                            .protocol_profile;
                        cached_group_profile = Some(profile);
                        profile
                    }
                };
                crate::capability_manager::check_added_leaf_profiles(group_profile, &staged)
                    .map_err(|other| {
                        OpenMlsProjectionError::Replay(format!(
                            "check replayed Add leaves: {other}"
                        ))
                    })?;
                let roster_before = if retain_replayed_anchors.is_some() {
                    crate::device_roster_departures::capture(&mls_group)
                        .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))?
                } else {
                    None
                };
                let activity_before = retain_replayed_anchors
                    .map(|_| group_activity::GroupActivitySnapshot::capture(&mls_group));
                let additions = group_activity::staged_additions(&staged)?;
                let leavers = group_activity::staged_leavers(&mls_group, &staged);
                if let Some(max_rewind) = retain_replayed_anchors {
                    retain_epoch_anchor_before_advance(
                        storage,
                        group_id,
                        &mls_group,
                        max_rewind,
                        tracked_reinit_state.as_ref(),
                        &self_removed_slots,
                        &mut epoch_record_dirty,
                    )?;
                }
                if retain_replayed_anchors.is_some()
                    && let Some(context) = sibling_context
                {
                    self_removed_slots
                        .extend(context.proposal_slots(&mls_group, staged.queued_proposals()));
                }
                mls_group
                    .merge_staged_commit(&provider, *staged)
                    .map_err(|error| match error {
                        // A candidate cannot be judged invalid when its
                        // authenticated merge was interrupted by persistence.
                        openmls::group::MergeCommitError::StorageError(error) => {
                            OpenMlsProjectionError::Storage(format!(
                                "merge_staged_commit: {error:?}"
                            ))
                        }
                        other => OpenMlsProjectionError::Replay(format!(
                            "merge_staged_commit: {other:?}"
                        )),
                    })?;
                if let Some(retention_anchor) = retention {
                    if staged_self_removed && !is_reinit_commit {
                        crate::reinit::delete_local_reinit_offers_for_group(storage, group_id)
                            .map_err(|error| {
                                OpenMlsProjectionError::Storage(format!(
                                    "delete local reinit offers on removal: {error}"
                                ))
                            })?;
                    }
                    if !is_reinit_commit
                        && let (Some(g), Some(before)) =
                            (tracked_reinit_state.as_mut(), before_leaves.as_ref())
                    {
                        crate::reinit::apply_commit_incarnations_and_evict_offers(
                            g,
                            before,
                            &removed_leaf_indices,
                            &mls_group,
                            EpochId(resulting_epoch),
                        );
                    }
                    if let Some(g) = tracked_reinit_state.as_mut() {
                        crate::device_roster_departures::apply(
                            g,
                            roster_before,
                            &mls_group,
                            &message.id,
                        )
                        .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))?;
                    }
                    crate::ratchet_tree_custody::on_canonical_commit_applied(
                        storage,
                        group_id,
                        committer_index.u32(),
                        &mls_group,
                        retention_anchor.applied_at.0,
                    )
                    .map_err(|error| match error {
                        EngineError::Storage(error) => OpenMlsProjectionError::Storage(format!(
                            "record ratchet_tree commit custody: {error:?}"
                        )),
                        other => OpenMlsProjectionError::Replay(other.to_string()),
                    })?;
                }
                observations.push(OpenMlsReplayObservation::CommitStaged {
                    message_id: message_id.clone(),
                    source_epoch,
                    resulting_epoch,
                    priority,
                    committer,
                    consumed_proposal_refs,
                });
                if let Some(before) = activity_before.as_ref() {
                    group_changes.push(AppliedGroupChanges {
                        commit_id: message.id.clone(),
                        resulting_epoch: EpochId(resulting_epoch),
                        changes: before.changes(
                            &group_activity::GroupActivitySnapshot::capture(&mls_group),
                            sender,
                            &additions,
                            &leavers,
                        ),
                    });
                }
                epoch_authenticators.insert(
                    mls_group.epoch().as_u64(),
                    own_commit_post_merge_epoch_authenticator(&mls_group),
                );
                epoch_retention_seconds.insert(
                    mls_group.epoch().as_u64(),
                    read_epoch_retention_seconds(&mls_group),
                );
                crate::app_components::validate_current_profile_group_invariants(&mls_group)
                    .map_err(|error| {
                        invalid(message_id, format!("current-profile merged state: {error}"))
                    })?;
                if retain_replayed_anchors.is_some() {
                    // One frozen pass may adopt several consecutive commits.
                    // Mark the epoch dirty so intermediate epochs are anchored
                    // before any subsequent commit advances past them, and the
                    // final epoch is anchored once after `ReplayedRecord::Final`.
                    roster_tag_keys.extend(crate::roster_tag_keys::roster_tag_keys(&mls_group));
                    epoch_record_dirty = true;
                }
            }
            ProcessedMessageContent::ApplicationMessage(bytes) => {
                let payload = bytes.into_bytes();
                // Mirror the direct ingest seam (audit item S3): an
                // application message whose authenticated source-epoch sender
                // does not resolve to a validated member id is never surfaced,
                // so a blank, unauthenticated author cannot reach the app through the
                // replay seam (#383). Pushing `Ignored` keeps the message out
                // of `app_messages_by_id`; canonicalization then classifies
                // it undecryptable-in-canonical-state and the disposition
                // writer marks it terminal once its epoch is at or below the
                // settled tip. A bad-sender future-epoch message stays
                // retryable until the tip passes it — indistinguishable from
                // a legitimate future message at this point, and it converts
                // to terminal as the tip advances.
                let validated = sender_id.as_ref().and_then(|sender| {
                    crate::app_payload::validate_app_payload_for_sender(&payload, sender)
                        .ok()
                        .map(|event| (sender, event))
                });
                if let Some((sender, app_event)) = validated {
                    if app_event.kind == crate::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST {
                        let valid_req = sender_leaf_index.is_some_and(|leaf_idx| {
                            crate::reinit::validate_inbound_reinit_request_event(
                                &mls_group,
                                leaf_idx.u32(),
                                sender,
                                &app_event,
                            )
                            .is_ok()
                        });
                        if !valid_req {
                            observations.push(ignored(message_id));
                            continue;
                        }
                    } else if app_event.kind == crate::reinit::KIND_REINIT_KEY_PACKAGE_OFFER {
                        let valid_offer = if let (Some(g), Some(ret), Some(leaf_idx)) =
                            (tracked_reinit_state.as_mut(), retention, sender_leaf_index)
                        {
                            let recorded = crate::reinit::record_valid_reinit_offer_in_group(
                                &crypto,
                                &mls_group,
                                g,
                                leaf_idx.u32(),
                                sender,
                                &app_event,
                                ret.applied_at.0,
                            )
                            .is_ok();
                            if recorded {
                                epoch_record_dirty = true;
                            }
                            recorded
                        } else {
                            crate::reinit::ReInitKeyPackageOfferV1::decode_base64(
                                &app_event.content,
                            )
                            .is_ok()
                                && crate::app_components::group_requires_device_roster(&mls_group)
                                    .is_ok_and(|required| !required)
                        };
                        if !valid_offer {
                            observations.push(ignored(message_id));
                            continue;
                        }
                    }
                    let at_source_epoch = source_epoch == mls_group.epoch().as_u64();
                    let retention = match epoch_retention_seconds.get(&source_epoch) {
                        Some(Ok(seconds)) => Some(AppMessageRetentionDecision::new(
                            app_event.created_at,
                            *seconds,
                        )),
                        Some(Err(error)) => {
                            return Err(OpenMlsProjectionError::Replay(error.clone()));
                        }
                        None => None,
                    };
                    observations.push(OpenMlsReplayObservation::ApplicationProcessed {
                        message_id,
                        source_epoch,
                        sender: sender.as_slice().to_vec(),
                        sender_leaf_index: sender_leaf_index.map(|leaf| leaf.u32()),
                        payload: payload.clone(),
                        authority: if cgka_traits::reporting::requires_source_authority(
                            app_event.kind,
                        ) && at_source_epoch
                        {
                            Some(
                                crate::app_payload::source_authority(&mls_group, sender)
                                    .map_err(|e| OpenMlsProjectionError::Replay(e.to_string()))?,
                            )
                        } else {
                            // Do not nest a source-policy rewind inside a replay
                            // guard. Durable control-only recovery authenticates
                            // historical evidence on the maintenance rail.
                            None
                        },
                        encrypted_media_secret: if at_source_epoch {
                            crate::app_payload::encrypted_media_source_secret(
                                &mls_group, &crypto, &app_event,
                            )
                            .map_err(|e| OpenMlsProjectionError::Replay(e.to_string()))?
                        } else {
                            None
                        },
                        retention,
                        decrypted_payload_ref: crate::app_payload::decrypted_payload_ref(
                            payload.as_slice(),
                        ),
                    });
                } else {
                    observations.push(ignored(message_id));
                }
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                observations.push(ignored(message_id));
            }
            ProcessedMessageContent::OwnPendingCommit
            | ProcessedMessageContent::OwnPrivateMessage => {
                // Never merge an OwnPendingCommit here: MDK realizes confirmed
                // own commits from retained anchor snapshots above, preserving
                // the publish-before-apply lifecycle. A stamped own private
                // message was handled before OpenMLS processing above; an
                // unstamped OwnPrivateMessage is not trusted as provenance.
                observations.push(ignored(message_id));
            }
            ProcessedMessageContent::UnresolvedAppDataCommit(_) => {
                // Commit processing above always resolves this variant before
                // returning. Treat an unexpected residual value as a replay
                // error instead of accepting a commit without applying its
                // AppDataDictionary changes.
                return Err(OpenMlsProjectionError::Replay(
                    "commit retained unresolved app-data updates".into(),
                ));
            }
        }
    }
    let output = OpenMlsReplayOutput {
        observations,
        group_changes,
        final_epoch: mls_group.epoch().as_u64(),
        final_members: marmot_members(&mls_group),
        disband_former_members,
        epoch_authenticators,
        roster_tag_keys,
        final_group_state: tracked_reinit_state
            .as_ref()
            .map(ReplayedGroupRecordState::from_group),
    };
    if let Some(max_rewind) = retain_replayed_anchors {
        update_group_record_from_replay(
            storage,
            group_id,
            &output,
            &self_removed_slots,
            sibling_context,
            ReplayedRecord::Final,
        )?;
        retain_current_group_epoch_snapshot(storage, group_id, output.final_epoch, max_rewind)?;
    }
    Ok(output)
}

fn retain_epoch_anchor_before_advance<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    mls_group: &MlsGroup,
    max_rewind: u64,
    tracked_reinit_state: Option<&cgka_traits::group::Group>,
    self_removed_slots: &BTreeSet<cgka_traits::app_components::DeviceSlotId>,
    epoch_record_dirty: &mut bool,
) -> Result<(), OpenMlsProjectionError> {
    let pre_epoch = mls_group.epoch().as_u64();
    if *epoch_record_dirty {
        let intermediate = OpenMlsReplayOutput {
            observations: Vec::new(),
            group_changes: Vec::new(),
            final_epoch: pre_epoch,
            final_members: marmot_members(mls_group),
            disband_former_members: None,
            epoch_authenticators: BTreeMap::new(),
            roster_tag_keys: Vec::new(),
            final_group_state: tracked_reinit_state.map(ReplayedGroupRecordState::from_group),
        };
        update_group_record_from_replay(
            storage,
            group_id,
            &intermediate,
            self_removed_slots,
            None,
            ReplayedRecord::Intermediate,
        )?;
        *epoch_record_dirty = false;
    }
    retain_current_group_epoch_snapshot(storage, group_id, pre_epoch, max_rewind)?;
    Ok(())
}

fn marmot_members(group: &MlsGroup) -> Vec<Member> {
    group
        .members()
        .filter_map(|member| {
            let basic = BasicCredential::try_from(member.credential).ok()?;
            Some(Member {
                id: MemberId::new(basic.identity().to_vec()),
                credential: member.signature_key.to_vec(),
            })
        })
        .collect()
}

fn protocol_message_from_bytes(
    bytes: &[u8],
) -> Result<Option<ProtocolMessage>, OpenMlsProjectionError> {
    let msg = MlsMessageIn::tls_deserialize_exact(bytes)
        .map_err(|e| OpenMlsProjectionError::Decode(format!("{e:?}")))?;
    protocol_message_from_body(msg.extract())
}

fn protocol_message_from_body(
    body: MlsMessageBodyIn,
) -> Result<Option<ProtocolMessage>, OpenMlsProjectionError> {
    match body {
        MlsMessageBodyIn::PrivateMessage(private) => Ok(Some(private.into())),
        MlsMessageBodyIn::PublicMessage(public) => Ok(Some(public.into())),
        MlsMessageBodyIn::Welcome(_) => Ok(None),
        MlsMessageBodyIn::GroupInfo(_) | MlsMessageBodyIn::KeyPackage(_) => Err(
            OpenMlsProjectionError::UnsupportedMessageKind(OpenMlsContentKind::Other),
        ),
    }
}

fn kind_from_content_type(content_type: ContentType) -> OpenMlsContentKind {
    match content_type {
        ContentType::Application => OpenMlsContentKind::Application,
        ContentType::Proposal => OpenMlsContentKind::Proposal,
        ContentType::Commit => OpenMlsContentKind::Commit,
    }
}

fn replay_error<E: std::fmt::Debug>(
    context: &str,
    error: ProcessMessageError<E>,
) -> OpenMlsProjectionError {
    match error {
        ProcessMessageError::StorageError(error) => {
            OpenMlsProjectionError::Storage(format!("{context}: {error:?}"))
        }
        other => OpenMlsProjectionError::Replay(format!("{context}: {other:?}")),
    }
}

/// Process a commit, validating and applying any `AppDataUpdate` proposals it
/// carries before OpenMLS stages the commit. Shared by the replay/canonicalization
/// path here and the live inbound path in [`crate::message_processor`].
pub(crate) fn process_commit_with_app_data_updates<S: StorageProvider>(
    mls_group: &mut MlsGroup,
    provider: &EngineOpenMlsProvider<'_, S>,
    proto: ProtocolMessage,
) -> Result<
    ProcessedMessage,
    ProcessMessageError<
        <<S as StorageProvider>::Mls as openmls_traits::storage::StorageProvider<
            { openmls_traits::storage::CURRENT_VERSION },
        >>::Error,
    >,
> {
    let processed = mls_group.process_message(provider, proto)?;
    let ProcessedMessageContent::UnresolvedAppDataCommit(unresolved) = processed.content() else {
        return Ok(processed);
    };

    // OpenMLS has already resolved referenced proposals and ordered them by
    // component id. Clone the small proposal list so the processed message can
    // subsequently be consumed by `resolve_app_data_commit`.
    let app_data_updates = unresolved
        .app_data_update_proposals()
        .cloned()
        .collect::<Vec<_>>();
    crate::app_components::validate_app_data_update_batch_checked(
        mls_group,
        app_data_updates.iter(),
    )
    .map_err(|err| match err {
        crate::app_components::AppDataUpdateBatchError::Authorization(_) => {
            ProcessMessageError::UnauthorizedExternalCommitMessage
        }
        crate::app_components::AppDataUpdateBatchError::ReInitAuthorization(_)
        | crate::app_components::AppDataUpdateBatchError::Invalid(_) => {
            ProcessMessageError::ValidationError(ValidationError::WrongWireFormat)
        }
    })?;
    let roster_required = crate::app_components::group_requires_device_roster(mls_group)
        .map_err(|_| ProcessMessageError::ValidationError(ValidationError::WrongWireFormat))?;
    let mut updater = mls_group.app_data_dictionary_updater();
    crate::app_components::apply_app_data_updates(
        roster_required,
        &mut updater,
        app_data_updates.iter(),
    )
    .map_err(|_| ProcessMessageError::ValidationError(ValidationError::WrongWireFormat))?;

    mls_group
        .resolve_app_data_commit(provider, processed, updater.changes())
        .map_err(|error| match error {
            ResolveAppDataCommitError::StageCommit(error) => {
                ProcessMessageError::InvalidCommit(error)
            }
            ResolveAppDataCommitError::NotAnUnresolvedAppDataCommit => {
                // Guarded by the content match above. Keep this non-panicking
                // because the value still originated from inbound data.
                ProcessMessageError::ValidationError(ValidationError::WrongWireFormat)
            }
        })
}

fn message_digest(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn branch_id_for_path_digests(digests: &[[u8; 32]]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot-openmls-candidate-path/v1");
    for digest in digests {
        hasher.update(digest);
    }
    let digest = hasher.finalize();
    format!("path:{}", hex::encode(&digest[..16]))
}

fn retained_anchor_snapshot_name(epoch: u64) -> String {
    format!("openmls-retained-anchor-{epoch}")
}

pub(crate) fn retained_anchor_epoch_from_snapshot_name(name: &str) -> Option<u64> {
    name.strip_prefix("openmls-retained-anchor-")?.parse().ok()
}

/// Run `read` on the MLS group restored from `epoch`'s retained anchor in a
/// contained rewind window, then restore live state. `Ok(None)` when no anchor
/// is retained for `epoch`, it vanished before the rewind, or it restores a
/// different epoch.
#[expect(
    clippy::too_many_arguments,
    reason = "each input is a distinct piece of the rewind window's context plus the read it runs"
)]
pub(crate) fn with_retained_anchor_group<S: StorageProvider, T>(
    storage: &S,
    rewinds: &Rewinds,
    crypto: &EngineCrypto,
    group_id: &GroupId,
    epoch: EpochId,
    site: RewindSite,
    guard_suffix: &str,
    read: impl FnOnce(&MlsGroup, &EngineOpenMlsProvider<'_, S>) -> Result<Option<T>, EngineError>,
) -> Result<Option<T>, EngineError> {
    let snapshot_name = storage
        .list_group_snapshots(group_id)?
        .into_iter()
        .find(|name| retained_anchor_epoch_from_snapshot_name(name) == Some(epoch.0));
    let Some(snapshot_name) = snapshot_name else {
        return Ok(None);
    };
    if storage.supports_readonly_overlay() {
        let image = match storage.load_group_state_snapshot_readonly(group_id, &snapshot_name) {
            Ok(Some(image)) => image,
            Ok(None) => return Ok(None),
            Err(StorageError::SnapshotMissing(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let provider = EngineOpenMlsProvider::<S>::new(crypto, &image.openmls);
        let historical_group = load_retained_snapshot_mls_group(provider.storage(), group_id)?
            .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?;
        if historical_group.epoch().as_u64() != epoch.0 {
            return Ok(None);
        }
        return read(&historical_group, &provider);
    }
    crate::snapshot_guard::SnapshotRollbackGuard::contained(
        storage,
        rewinds,
        group_id,
        site,
        guard_suffix,
        |storage| {
            read_retained_anchor_group(storage, crypto, group_id, &snapshot_name, epoch, read)
        },
    )
}

/// Load a retained snapshot's [`MlsGroup`] from a storage handle that already
/// holds the rewound or isolated read-only snapshot state.
pub(crate) fn load_retained_snapshot_mls_group<
    M: openmls_traits::storage::StorageProvider<{ openmls_traits::storage::CURRENT_VERSION }>,
>(
    mls: &M,
    group_id: &GroupId,
) -> Result<Option<MlsGroup>, EngineError> {
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    #[expect(
        clippy::disallowed_methods,
        reason = "loads the retained anchor snapshot state inside a contained or read-only window, on purpose"
    )]
    MlsGroup::load(mls, &mls_gid)
        .map_err(|error| EngineError::Backend(format!("load retained anchor: {error:?}")))
}

fn read_retained_anchor_group<S: StorageProvider, T>(
    storage: &S,
    crypto: &EngineCrypto,
    group_id: &GroupId,
    snapshot_name: &str,
    epoch: EpochId,
    read: impl FnOnce(&MlsGroup, &EngineOpenMlsProvider<'_, S>) -> Result<Option<T>, EngineError>,
) -> Result<Option<T>, EngineError> {
    match storage.rollback_group_state_keeping_live_records(group_id, snapshot_name) {
        Ok(()) => {}
        Err(StorageError::SnapshotMissing(_)) => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let provider = EngineOpenMlsProvider::<S>::new(crypto, storage.mls_storage());
    let historical_group = load_retained_snapshot_mls_group(provider.storage(), group_id)?
        .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?;
    // An anchor taken before an own commit merged still holds that staged
    // commit; the group itself is at the anchor epoch.
    if historical_group.epoch().as_u64() != epoch.0 {
        return Ok(None);
    }
    read(&historical_group, &provider)
}

fn read_epoch_retention_seconds(mls_group: &MlsGroup) -> Result<u64, String> {
    crate::app_components::message_retention_seconds_of_group(mls_group)
        .map(|seconds| seconds.unwrap_or(0))
        .map_err(|error| format!("decode source-epoch message retention: {error}"))
}

/// Source-epoch metadata captured from a retained anchor for a late
/// application whose epoch preceded the replay window.
pub(crate) struct RetainedAnchorApplicationSource {
    media_secret: Option<cgka_traits::SecretBytes>,
    retention_seconds: Result<u64, String>,
}

fn read_retained_anchor_application_source_fields<S: StorageProvider>(
    mls_group: &MlsGroup,
    provider: &EngineOpenMlsProvider<'_, S>,
) -> Result<Option<RetainedAnchorApplicationSource>, EngineError> {
    let media_secret =
        crate::app_payload::encrypted_media_exporter_secret(mls_group, provider.crypto())?;
    let retention_seconds = read_epoch_retention_seconds(mls_group);
    Ok(Some(RetainedAnchorApplicationSource {
        media_secret,
        retention_seconds,
    }))
}

/// Encrypted-media exporter secret and message-retention policy of `epoch`,
/// captured in one contained rewind from its retained anchor; `Ok(None)` when
/// no usable anchor remains.
pub(crate) fn retained_anchor_application_source<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    crypto: &EngineCrypto,
    group_id: &GroupId,
    epoch: EpochId,
) -> Result<Option<RetainedAnchorApplicationSource>, EngineError> {
    let mut hasher = Sha256::new();
    hasher.update(b"cgka-engine-late-app-source-restore/v1");
    hasher.update(group_id.as_slice());
    hasher.update(epoch.0.to_be_bytes());
    with_retained_anchor_group(
        storage,
        rewinds,
        crypto,
        group_id,
        epoch,
        RewindSite::EncryptedMediaSource,
        &hex::encode(&hasher.finalize()[..8]),
        read_retained_anchor_application_source_fields,
    )
}

/// Encrypted-media exporter secret of `epoch`, derived from its retained
/// anchor; `Ok(None)` when no usable anchor remains.
pub(crate) fn retained_anchor_media_secret<S: StorageProvider>(
    storage: &S,
    rewinds: &Rewinds,
    crypto: &EngineCrypto,
    group_id: &GroupId,
    epoch: EpochId,
) -> Result<Option<cgka_traits::SecretBytes>, EngineError> {
    let mut hasher = Sha256::new();
    hasher.update(b"cgka-engine-encrypted-media-restore/v1");
    hasher.update(group_id.as_slice());
    hasher.update(epoch.0.to_be_bytes());
    with_retained_anchor_group(
        storage,
        rewinds,
        crypto,
        group_id,
        epoch,
        RewindSite::EncryptedMediaSource,
        &hex::encode(&hasher.finalize()[..8]),
        |mls_group, provider| {
            crate::app_payload::encrypted_media_exporter_secret(mls_group, provider.crypto())
        },
    )
}

/// Suffix for a rewind onto the retained anchor at `epoch`.
///
/// The pass and the deferred-peel sweep capture the same live state at the same
/// `(group, epoch)`, so they share this suffix and are separated only by their
/// [`RewindSite`](crate::snapshot_guard::RewindSite) prefix. That separation is
/// load-bearing: `create_group_snapshot` is INSERT OR REPLACE, so one shared
/// name would collapse two interrupted rewinds into a single row instead of
/// leaving the pair that `recover_interrupted_rewind_guard` fails closed on.
fn rewind_probe_snapshot_suffix(group_id: &GroupId, epoch: u64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(group_id.as_slice());
    hasher.update(epoch.to_be_bytes());
    hex::encode(&hasher.finalize()[..8])
}

fn replay_snapshot_suffix(group_id: &GroupId, messages: &[TransportMessage]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(group_id.as_slice());
    for message in messages {
        hasher.update(message.id.as_slice());
        hasher.update(message.payload.as_slice());
    }
    hex::encode(&hasher.finalize()[..8])
}

fn apply_snapshot_name(group_id: &GroupId, result: &CanonicalizationResult) -> String {
    let mut hasher = Sha256::new();
    hasher.update(group_id.as_slice());
    if let Some(branch_id) = &result.selected_branch_id {
        hasher.update(branch_id.as_bytes());
    }
    for message_id in result
        .accepted_proposals
        .iter()
        .chain(&result.accepted_commits)
        .chain(&result.accepted_app_messages)
    {
        hasher.update(message_id.as_bytes());
    }
    let digest = hasher.finalize();
    format!("{APPLY_SNAPSHOT_PREFIX}{}", hex::encode(&digest[..8]))
}

const APPLY_SNAPSHOT_PREFIX: &str = "openmls-apply-";

fn tls_hex<T: TlsSerialize>(value: &T) -> Result<String, OpenMlsProjectionError> {
    value
        .tls_serialize_detached()
        .map(hex::encode)
        .map_err(|e| OpenMlsProjectionError::Serialize(format!("{e:?}")))
}

#[cfg(test)]
mod replay_budget_tests {
    use super::{
        CANDIDATE_REPLAY_BUDGET_FLOOR, CANDIDATE_REPLAY_BUDGET_SLACK, OpenMlsProjectionError,
        ReplayBudget,
    };

    #[test]
    fn for_pass_scales_with_commits_and_rewind_and_keeps_a_floor() {
        // Zero commits still gets the floor so tiny passes always have headroom.
        let mut empty = ReplayBudget::for_pass(0, 5);
        assert_eq!(empty.remaining, CANDIDATE_REPLAY_BUDGET_FLOOR);
        for _ in 0..CANDIDATE_REPLAY_BUDGET_FLOOR {
            empty.consume().expect("floor budget covers the floor");
        }
        assert!(matches!(
            empty.consume(),
            Err(OpenMlsProjectionError::ReplayBudgetExceeded)
        ));

        // commits × (max_rewind + 1) × slack + floor.
        let budget = ReplayBudget::for_pass(3, 5);
        assert_eq!(
            budget.remaining,
            3 * (5 + 1) * CANDIDATE_REPLAY_BUDGET_SLACK + CANDIDATE_REPLAY_BUDGET_FLOOR
        );
    }

    #[test]
    fn for_pass_saturates_instead_of_overflowing() {
        // A hostile huge input must not wrap to a small cap.
        let budget = ReplayBudget::for_pass(usize::MAX, u64::MAX);
        assert_eq!(budget.remaining, u64::MAX);
    }

    #[test]
    fn consume_fails_closed_when_exhausted() {
        let mut budget = ReplayBudget::new(2);
        budget.consume().expect("first replay within budget");
        budget.consume().expect("second replay within budget");
        assert!(matches!(
            budget.consume(),
            Err(OpenMlsProjectionError::ReplayBudgetExceeded)
        ));
    }

    #[test]
    fn candidate_failure_preserves_consumed_replay_count() {
        use crate::engine::test_support::{
            PassthroughPeeler, SeedProofSigner, join_raw, seal_and_bind, signing_key,
        };
        use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, SendIntent, SendResult};
        use cgka_traits::message::MessageState;
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::{cell::Cell, sync::Arc};
        use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("peel.sqlite3");
        let key = SqlCipherKey::raw([0x73; 32]);
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let client = |seed: &[u8], store| {
            let signer = signing_key(seed);
            crate::EngineBuilder::new(store)
                .identity(signer.verifying_key().to_bytes().to_vec())
                .account_identity_proof_signer(Arc::new(SeedProofSigner(signer)))
                .peeler(Box::new(PassthroughPeeler))
                .build()
                .unwrap()
        };
        let mut sender = client(
            b"sender",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
        );
        let mut receiver = client(b"receiver", storage.clone());
        let (group_id, created) = sender
            .create_group(CreateGroupRequest {
                name: "peel".into(),
                description: String::new(),
                members: vec![receiver.fresh_key_package().unwrap()],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("expected founding group")
        };
        join_raw(
            &mut receiver,
            seal_and_bind(&mut sender, &welcomes).pop().unwrap(),
        );
        let epoch = receiver.epoch(&group_id).unwrap();
        for _ in 0..2 {
            let SendResult::GroupEvolution { msg, pending, .. } = sender
                .send(SendIntent::SelfUpdate {
                    group_id: group_id.clone(),
                })
                .unwrap()
            else {
                panic!("expected self-update")
            };
            sender.publish_failed(pending).unwrap();
            receiver
                .persist_openmls_wire_message(
                    &msg,
                    &group_id,
                    epoch,
                    MessageState::ConvergenceDeferred,
                )
                .unwrap();
        }
        let rewinds = super::Rewinds::default();
        let inputs =
            super::seed_stored_openmls_graph_inputs(&storage, &rewinds, &group_id, epoch.0, None)
                .unwrap();
        let enumerate = || {
            super::candidate_branch_peel_contexts_from_current(
                &storage,
                &rewinds,
                &group_id,
                inputs.clone(),
                crate::convergence::V1_MAX_REWIND_COMMITS,
                super::ReplayProfilePolicy::default(),
                2,
            )
        };

        let observer = rusqlite::Connection::open(path).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &observer,
            &key,
            storage_sqlite::SqlCipherHardening::live_cache(),
        )
        .unwrap();
        thread_local! {
            static PROBES: Cell<u64> = const { Cell::new(0) };
            static FAULT: Cell<Option<rusqlite::Connection>> = const { Cell::new(None) };
        }
        PROBES.set(0);
        FAULT.set(Some(observer));
        storage
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(|event| {
                    if let TraceEvent::Stmt(_, "BEGIN DEFERRED") = event {
                        PROBES.set(PROBES.get() + 1);
                        if PROBES.get() == 3 {
                            let observer = FAULT.take().unwrap();
                            observer
                                .execute_batch(
                                    "ALTER TABLE openmls_values RENAME TO openmls_values_hidden;",
                                )
                                .unwrap();
                            FAULT.set(Some(observer));
                        }
                    }
                }),
            )
            .unwrap();
        let failed = enumerate()
            .err()
            .expect("first tip capture must fail after both branches replay");
        storage
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        FAULT
            .take()
            .unwrap()
            .execute_batch("ALTER TABLE openmls_values_hidden RENAME TO openmls_values;")
            .unwrap();
        assert!(
            matches!(&failed.error, OpenMlsProjectionError::Storage(reason) if reason.contains("openmls_values")),
            "{failed:?}"
        );
        assert_eq!(failed.replay_probe_count, 3);
        let recovered = enumerate().unwrap();
        assert_eq!(recovered.contexts.len(), 2);
        assert_eq!(recovered.replay_probe_count, 4);
    }

    #[test]
    fn unlimited_budget_never_trips() {
        let mut budget = ReplayBudget::unlimited();
        for _ in 0..10_000 {
            budget
                .consume()
                .expect("unlimited budget never fails closed");
        }
    }
}

#[cfg(test)]
mod reuse_scope_tests {
    use super::can_reuse_bfs_materialization;

    #[test]
    fn app_free_pass_reuses_bfs_materialization() {
        // has_pending_apps == false ⇒ reuse the #635 BFS materialization, so the
        // witness re-admission's full-materialize cost is scoped to app-bearing
        // passes and never taxes an app-free convergence.
        assert!(can_reuse_bfs_materialization(false, 3, 3));
    }

    #[test]
    fn pending_apps_force_full_materialize() {
        // A pending app — fresh, or a re-admitted already-delivered witness —
        // bypasses reuse so its ApplicationProcessed observations are recomputed.
        assert!(!can_reuse_bfs_materialization(true, 3, 3));
    }

    #[test]
    fn incomplete_bfs_materialization_does_not_reuse() {
        // Reuse also requires the BFS to have materialized every candidate path;
        // a partial materialization falls back to a full replay even app-free.
        assert!(!can_reuse_bfs_materialization(false, 2, 3));
    }
}

#[cfg(test)]
mod unresolved_commit_state_tests {
    use super::unresolved_commit_state;
    use cgka_traits::message::MessageState;

    /// `Processed` staying OUT of this set is load-bearing well past the BFS.
    ///
    /// `build_stored_openmls_candidate_paths` filters `unresolved_commit_ids`
    /// through this predicate, and whatever the BFS then fails to materialize
    /// becomes a `MissingCandidateParent` deferral in
    /// `append_missing_parent_deferred_commits`. Excluding `Processed` is what
    /// makes "a `MissingCandidateParent` deferral never names a previously
    /// applied commit" true, and therefore what makes losing to a *selected*
    /// branch the only route from `Processed` to `ConvergenceDeferred`.
    ///
    /// Two state-derived reconcilers rest on exactly that. Both treat a parked
    /// commit as a genuine branch-selection withdrawal without consulting the
    /// reason that parked it:
    ///
    /// - `marmot_app::AppClient::reconcile_branch_selection_withdrawals`, which
    ///   tombstones the app rows a parked commit synthesized, and
    /// - `marmot_session::AccountDeviceRuntime::reconcile_superseded_maintenance_from_state`,
    ///   which retires the `DurableGroupEvolution` behind it and re-arms the
    ///   self-update obligation it owed.
    ///
    /// Widening this set to admit `Processed` would let a pass that selected no
    /// branch park an applied commit, and both reconcilers would then withdraw
    /// history nothing superseded. That is the blast radius; this test is the
    /// tripwire.
    #[test]
    fn processed_is_not_an_unresolved_commit_state() {
        for state in [
            MessageState::Created,
            MessageState::Retryable,
            MessageState::ConvergenceDeferred,
        ] {
            assert!(
                unresolved_commit_state(state),
                "{state:?} is an unresolved commit input and must stay one"
            );
        }
        assert!(!unresolved_commit_state(MessageState::Sent));
        assert!(
            !unresolved_commit_state(MessageState::Processed),
            "an already-applied commit must never be reported unresolved: two \
             state-derived reconcilers withdraw history on the strength of it"
        );
    }
}

/// Producer-side coverage for [`candidate_branch_peel`]: a stored graph that is
/// contested stays contested through every enumeration halt.
///
/// These fixtures build a real forked graph out of real OpenMLS commits and
/// drive the helper into each halt for real, because the property under test is
/// exactly the one a hand-built [`CandidateBranchPeel`] cannot show: that the
/// verdict survives losing the contexts.
#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "tests read stored records directly to assert what the engine persisted"
)]
#[path = "openmls_projection/tests/candidate_replay.rs"]
mod candidate_branch_peel_halt_tests;
