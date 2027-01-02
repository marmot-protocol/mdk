//! Executable model for the CGKA canonicalization contract.
//!
//! This module stays above OpenMLS. It takes candidate branches that
//! `openmls_projection` replayed from stored protocol bytes, and the peeled
//! proposals and application messages of the same pass, and decides which branch
//! is canonical and what becomes of every message. It never builds a branch.

use std::collections::{BTreeMap, BTreeSet};

use crate::convergence::{
    AppWitness, BranchCandidate, BranchSelectionTrace, ConvergencePolicy, ConvergencePolicyError,
    is_branch_eligible, select_latest_split_first,
};
use cgka_traits::engine::LeafDeparture;
use serde::{Deserialize, Serialize};

/// Adopted v1 app-message past-epoch delivery/decrypt window.
///
/// Must stay equal to [`crate::wire_format::DEFAULT_MAX_PAST_EPOCHS`] — the MLS
/// past-epoch window — so witness and delivery horizons cannot diverge.
pub const V1_APP_MESSAGE_PAST_EPOCH_LIMIT: u64 = 5;
/// Adopted v1 settlement quiescence window, in milliseconds.
pub const V1_SETTLEMENT_QUIESCENCE_MS: u64 = 1_000;
/// Adopted v1 absolute convergence-pass cap, in milliseconds.
pub const V1_MAX_CONVERGENCE_PASS_MS: u64 = 5_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalizationPolicy {
    pub convergence: ConvergencePolicy,
    pub app_message_past_epoch_limit: u64,
    pub settlement_quiescence_ms: u64,
    /// Immutable upper bound from pass admission to the frozen selection set.
    pub max_convergence_pass_ms: u64,
}

impl Default for CanonicalizationPolicy {
    fn default() -> Self {
        Self {
            convergence: ConvergencePolicy::default(),
            app_message_past_epoch_limit: V1_APP_MESSAGE_PAST_EPOCH_LIMIT,
            settlement_quiescence_ms: V1_SETTLEMENT_QUIESCENCE_MS,
            max_convergence_pass_ms: V1_MAX_CONVERGENCE_PASS_MS,
        }
    }
}

/// Validation errors for a [`CanonicalizationPolicy`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalizationPolicyError {
    #[error(transparent)]
    Convergence(#[from] ConvergencePolicyError),
    /// Policy differs from the adopted v1 baseline. Until a negotiation mechanism
    /// exists behind a required capability, every client MUST use exactly those
    /// pinned constants — not a local preference or per-group override.
    #[error("convergence policy must equal the pinned v1 baseline")]
    NotPinnedV1,
    /// App-message window disagrees with the engine's MLS `max_past_epochs`.
    #[error(
        "app_message_past_epoch_limit ({app_message_past_epoch_limit}) must equal \
         engine max_past_epochs ({max_past_epochs})"
    )]
    AppWindowMismatch {
        app_message_past_epoch_limit: u64,
        max_past_epochs: u64,
    },
}

impl CanonicalizationPolicy {
    /// Validate the nested convergence policy bounds. See
    /// [`ConvergencePolicy::validate`](crate::convergence::ConvergencePolicy::validate).
    pub fn validate(&self) -> Result<(), ConvergencePolicyError> {
        self.convergence.validate()
    }

    /// Exact equality with the adopted convergence-policy v1 constants.
    pub fn is_pinned_v1(&self) -> bool {
        self == &Self::default()
    }

    /// Fail closed unless this policy is exactly the adopted v1 baseline.
    pub fn ensure_pinned_v1(&self) -> Result<(), CanonicalizationPolicyError> {
        self.validate()?;
        if !self.is_pinned_v1() {
            return Err(CanonicalizationPolicyError::NotPinnedV1);
        }
        Ok(())
    }

    /// Keep the app-message delivery window aligned with MLS past-epoch decryptability.
    pub fn ensure_app_window_matches(
        &self,
        max_past_epochs: usize,
    ) -> Result<(), CanonicalizationPolicyError> {
        if self.app_message_past_epoch_limit != max_past_epochs as u64 {
            return Err(CanonicalizationPolicyError::AppWindowMismatch {
                app_message_past_epoch_limit: self.app_message_past_epoch_limit,
                max_past_epochs: max_past_epochs as u64,
            });
        }
        Ok(())
    }

    /// Same acceptance contract as engine setters and session open (mdk#970).
    ///
    /// Always enforces the witness-override bound and app-window alignment.
    /// Normal builds also require the pinned v1 baseline. Only test harnesses
    /// built with the explicit `test-policy-overrides` feature may override it.
    pub fn ensure_acceptable(
        &self,
        max_past_epochs: usize,
    ) -> Result<(), CanonicalizationPolicyError> {
        self.validate()?;
        self.ensure_app_window_matches(max_past_epochs)?;
        #[cfg(not(feature = "test-policy-overrides"))]
        if !self.is_pinned_v1() {
            return Err(CanonicalizationPolicyError::NotPinnedV1);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalizationState {
    pub current_tip_epoch: u64,
    /// The group's `high_water_tip_epoch` when the pass started. The rollback
    /// horizon and the app-payload window are measured from it.
    pub pass_base_epoch: u64,
    pub retained_anchor_epoch: u64,
    pub last_convergence_relevant_input_ms: u64,
    pub seen_message_ids: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConvergenceStatus {
    Syncing,
    Resolving,
    Settled,
    Blocked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalizationInput {
    pub state: CanonicalizationState,
    /// The branches to choose from, each replayed to its tip.
    pub candidates: Vec<MaterializedCandidate>,
    pub pending_messages: Vec<PeeledMessage>,
    pub policy: CanonicalizationPolicy,
    pub now_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaterializedCandidate {
    pub branch: BranchCandidate,
    /// The branch's commits from `branch.fork_epoch` to its tip, oldest first.
    /// Selection finds the splits between branches in them.
    pub commit_message_ids: Vec<String>,
    pub consumed_proposal_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeeledMessage {
    pub message_id: String,
    pub group_id: String,
    pub sender: Vec<u8>,
    pub source_epoch: u64,
    pub kind: PeeledMessageKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeeledMessageKind {
    Proposal {
        branch_id: String,
    },
    AppMessage {
        epoch: u64,
        decrypts_on_branches: Vec<String>,
        decrypted_payload_ref: Option<String>,
        /// This message was already applied/delivered on a prior convergence
        /// pass (its stored record is `Processed`). It is re-admitted so it can
        /// still witness its branch during scoring — a same-epoch fork resolved
        /// *after* the message was delivered must not lose the message's witness
        /// weight (that would make branch selection depend on local arrival
        /// order, violating the convergence contract's order-independence). It is
        /// never re-delivered: [`handle_app_message`] resolves it as already-seen.
        already_delivered: bool,
    },
}

impl PeeledMessage {
    fn kind_name(&self) -> MessageKind {
        match self.kind {
            PeeledMessageKind::Proposal { .. } => MessageKind::Proposal,
            PeeledMessageKind::AppMessage { .. } => MessageKind::AppMessage,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MessageKind {
    Commit,
    Proposal,
    AppMessage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalizationResult {
    pub previous_tip: u64,
    pub selected_tip: Option<u64>,
    /// Fork epoch of the selected branch (the epoch it diverges from common
    /// history). `None` when no branch was selected. Diagnostic only — used by
    /// engine reorg telemetry to classify a settle as a forward advance or a
    /// post-settle reorg; never an input to convergence or branch selection.
    pub selected_fork_epoch: Option<u64>,
    pub selected_branch_id: Option<String>,
    pub candidate_count: usize,
    pub eligible_count: usize,
    pub convergence_status: ConvergenceStatus,
    pub accepted_commits: Vec<String>,
    pub accepted_proposals: Vec<String>,
    pub accepted_app_messages: Vec<String>,
    /// Inputs with a current protocol `deferred` disposition. They remain
    /// retained and eligible for reconsideration in a later pass.
    pub deferred_messages: Vec<DeferredMessage>,
    pub invalidated_app_messages: Vec<InvalidatedAppMessage>,
    pub dropped_messages: Vec<DroppedMessage>,
    /// Leaves whose SelfRemove a Commit of a branch that did not win had
    /// already carried out. The winning branch may still hold them.
    pub undone_leaves: Vec<LeafDeparture>,
    pub already_seen: Vec<AlreadySeen>,
    pub errors: Vec<CanonicalizationError>,
    /// OpenMLS candidate replay probes consumed by this stored pass. Pure
    /// symbolic canonicalization reports zero.
    #[cfg(feature = "test-conformance-snapshot")]
    pub replay_probe_count: u64,
    /// Forensic audit trace of the branch-selection decision (per-candidate
    /// scores, the rule-by-rule comparison, and the losing branches). `None`
    /// when no selection was attempted (early-return result builders).
    pub selection_trace: Option<BranchSelectionTrace>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct InvalidatedAppMessage {
    pub message_id: String,
    pub epoch: u64,
    pub reason: InvalidatedAppMessageReason,
    pub decrypted_payload_ref: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InvalidatedAppMessageReason {
    LosingBranch,
    BeyondAnchor,
    BeyondAppRetention,
    UndecryptableInCanonicalState,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DroppedMessage {
    pub message_id: String,
    pub kind: MessageKind,
    pub reason: DroppedMessageReason,
    pub rejection_category: Option<cgka_traits::ingest::ProposalRejectionCategory>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DroppedMessageReason {
    BeyondRollbackHorizon,
    BeyondAnchor,
    BeyondAppRetention,
    InvalidAgainstCandidateState,
    UnsupportedPolicy,
    Malformed,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AlreadySeen {
    pub message_id: String,
    pub kind: MessageKind,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeferredMessage {
    pub message_id: String,
    pub kind: MessageKind,
    pub reason: DeferredMessageReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeferredMessageReason {
    /// A commit that no candidate branch reaches. `openmls_projection` reports
    /// it when it builds the branches; the decision over them never sees it.
    MissingCandidateParent,
    NonSelectedEligibleBranch,
    AwaitingCanonicalCommit,
    FutureEpoch,
    NoCanonicalBranchSelected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CanonicalizationError {
    MissingRetainedAnchor,
    MissingOwnCommitCheckpoint,
    CandidateStateUnavailable,
}

pub fn canonicalize(input: CanonicalizationInput) -> CanonicalizationResult {
    canonicalize_with_shared_seen(input, None, true)
}

/// Crate-private entry for the engine's stored-message convergence path: the
/// dedup snapshot holds up to 100k ids and a drain canonicalizes up to 16
/// times, so the engine lends it instead of copying it into
/// `CanonicalizationState.seen_message_ids`, which stays a plain owned set on
/// the public model type. Both sources are honored: ids in the shared set and
/// ids in the state's own set dedup identically.
///
/// `admit_app_witnesses` is the engine-internal test seam the conformance
/// simulator uses (under `test-policy-overrides`) to compare the stored-message
/// path with and without the speculative app-witness ranking term. Production
/// callers always admit witnesses.
pub(crate) fn canonicalize_with_shared_seen(
    input: CanonicalizationInput,
    shared_seen_message_ids: Option<&BTreeSet<String>>,
    admit_app_witnesses: bool,
) -> CanonicalizationResult {
    let mut already_seen = Vec::new();
    // Dedup against the base sets by lookup; only ids first observed in this
    // batch need an owned set. The shared set (engine path) and the state's
    // own set (public callers) are one logical base.
    let mut batch_observed_ids = BTreeSet::new();
    let mut unique_messages = Vec::new();

    for message in input.pending_messages.iter() {
        // An already-delivered app is intentionally in `seen_message_ids`, but it
        // must still reach `attach_app_witnesses` to witness its branch. Exempt
        // it from the seen-dedup here; `handle_app_message` resolves it as
        // already-seen so it is counted (not `Resolving`) yet never re-delivered.
        let readmitted_witness = matches!(
            message.kind,
            PeeledMessageKind::AppMessage {
                already_delivered: true,
                ..
            }
        );
        if !readmitted_witness
            && (shared_seen_message_ids.is_some_and(|seen| seen.contains(&message.message_id))
                || input.state.seen_message_ids.contains(&message.message_id)
                || !batch_observed_ids.insert(message.message_id.clone()))
        {
            already_seen.push(AlreadySeen {
                message_id: message.message_id.clone(),
                kind: message.kind_name(),
            });
            continue;
        }
        unique_messages.push(message);
    }

    // By branch id; of two candidates with one id the later one counts.
    let mut candidates: BTreeMap<String, MaterializedCandidate> = input
        .candidates
        .iter()
        .map(|candidate| (candidate.branch.id.clone(), candidate.clone()))
        .collect();
    if admit_app_witnesses {
        attach_app_witnesses(&mut candidates, &unique_messages, &input.policy);
    }
    let branches: Vec<(&BranchCandidate, &[String])> = candidates
        .values()
        .map(|candidate| (&candidate.branch, candidate.commit_message_ids.as_slice()))
        .collect();
    let selection_trace = select_latest_split_first(
        input.state.pass_base_epoch,
        &branches,
        &input.policy.convergence,
    );
    let selected = selection_trace
        .selected_branch_id
        .as_ref()
        .and_then(|id| candidates.get(id));
    let eligible_count = selection_trace
        .candidates
        .iter()
        .filter(|candidate| candidate.eligible)
        .count();

    let mut result = CanonicalizationResult {
        previous_tip: input.state.current_tip_epoch,
        selected_tip: selected.map(|candidate| candidate.branch.tip_epoch),
        selected_fork_epoch: selected.map(|candidate| candidate.branch.fork_epoch),
        selected_branch_id: selected.map(|candidate| candidate.branch.id.clone()),
        candidate_count: branches.len(),
        eligible_count,
        // Provisional; recomputed after dispositions are known so a completed
        // frozen batch can distinguish a fixed point from an actual blocking
        // error. Missing dependencies receive explicit deferred dispositions.
        convergence_status: ConvergenceStatus::Syncing,
        accepted_commits: selected
            .map(|candidate| candidate.commit_message_ids.clone())
            .unwrap_or_default(),
        accepted_proposals: Vec::new(),
        accepted_app_messages: Vec::new(),
        deferred_messages: Vec::new(),
        invalidated_app_messages: Vec::new(),
        dropped_messages: Vec::new(),
        undone_leaves: Vec::new(),
        already_seen,
        errors: Vec::new(),
        #[cfg(feature = "test-conformance-snapshot")]
        replay_probe_count: 0,
        selection_trace: Some(selection_trace),
    };

    if selected.is_none() {
        result
            .errors
            .push(CanonicalizationError::CandidateStateUnavailable);
    }

    let proposal_disposition_context = ProposalDispositionContext {
        selected_consumed_proposal_ids: consumed_proposal_ids(selected),
        all_consumed_proposal_ids: consumed_proposal_ids(candidates.values()),
        candidates: &candidates,
    };

    for message in unique_messages {
        match &message.kind {
            PeeledMessageKind::Proposal { branch_id } => handle_proposal(
                &mut result,
                &input,
                message,
                branch_id,
                &proposal_disposition_context,
            ),
            PeeledMessageKind::AppMessage {
                epoch,
                decrypts_on_branches,
                decrypted_payload_ref,
                already_delivered,
            } => handle_app_message(
                &mut result,
                &input,
                message,
                AppDispositionContext {
                    epoch: *epoch,
                    decrypts_on_branches,
                    decrypted_payload_ref: decrypted_payload_ref.clone(),
                    already_delivered: *already_delivered,
                    candidates: &candidates,
                },
            ),
        }
    }
    classify_losing_materialized_candidate_commits(&mut result, &input, &candidates);

    // Compute the convergence status now that dispositions are known. Spec
    // (cgka-engine-canonicalization-contract.md §Lifecycle):
    //
    // - Syncing: convergence-relevant input window has not yet quiesced.
    // - Resolving: the frozen batch is actively being resolved. This
    //   synchronous executable model returns only after resolution, so
    //   missing dependencies receive an explicit deferred disposition
    //   rather than pinning the completed pass in Resolving.
    // - Blocked: window quiesced and convergence cannot advance without
    //   a repair path or missing retained material.
    // - Settled: window quiesced AND every input message received a
    //   disposition AND no blocking error remains.
    result.convergence_status =
        convergence_status_for_result(&input, &input.pending_messages, &result);

    result.sort();
    result
}

fn consumed_proposal_ids<'a>(
    candidates: impl IntoIterator<Item = &'a MaterializedCandidate>,
) -> BTreeSet<&'a str> {
    candidates
        .into_iter()
        .flat_map(|candidate| &candidate.consumed_proposal_ids)
        .map(String::as_str)
        .collect()
}

fn attach_app_witnesses(
    candidates: &mut BTreeMap<String, MaterializedCandidate>,
    unique_messages: &[&PeeledMessage],
    policy: &CanonicalizationPolicy,
) {
    for message in unique_messages {
        let PeeledMessageKind::AppMessage {
            epoch,
            decrypts_on_branches,
            ..
        } = &message.kind
        else {
            continue;
        };
        for branch_id in decrypts_on_branches {
            if let Some(MaterializedCandidate { branch, .. }) = candidates.get_mut(branch_id) {
                // Shared-history traffic is not evidence that a branch was
                // actually used. Only messages from branch epochs strictly
                // after the divergence point can witness this candidate
                // (convergence-v1, #964).
                if *epoch <= branch.fork_epoch {
                    continue;
                }
                // Witness counting evaluates the retained app-payload window with
                // the CANDIDATE's tip_epoch as the reference tip, not the global
                // canonical tip (retained-history.md "App-payload retention" and
                // convergence.md "App-payload witnesses"). Active convergence
                // retains the ability to authenticate the frozen input at its
                // source epoch; it does not make an expired witness eligible.
                if app_message_expired(branch.tip_epoch, policy, *epoch) {
                    continue;
                }
                branch.app_witnesses.push(AppWitness {
                    epoch: *epoch,
                    sender: message.sender.clone(),
                });
            }
        }
    }
}

struct ProposalDispositionContext<'a> {
    selected_consumed_proposal_ids: BTreeSet<&'a str>,
    all_consumed_proposal_ids: BTreeSet<&'a str>,
    candidates: &'a BTreeMap<String, MaterializedCandidate>,
}

fn handle_proposal(
    result: &mut CanonicalizationResult,
    input: &CanonicalizationInput,
    message: &PeeledMessage,
    branch_id: &str,
    context: &ProposalDispositionContext<'_>,
) {
    if message.source_epoch < input.state.retained_anchor_epoch {
        result
            .dropped_messages
            .push(dropped(message, DroppedMessageReason::BeyondAnchor));
    } else if context
        .selected_consumed_proposal_ids
        .contains(message.message_id.as_str())
    {
        result.accepted_proposals.push(message.message_id.clone());
    } else if context
        .all_consumed_proposal_ids
        .contains(message.message_id.as_str())
        && let Some(candidate) = context.candidates.get(branch_id)
        && result
            .selected_branch_id
            .as_deref()
            .is_some_and(|selected| selected != branch_id)
    {
        if let Some(reason) = branch_ineligibility_reason(input, &candidate.branch) {
            result.dropped_messages.push(dropped(message, reason));
        } else {
            result.deferred_messages.push(deferred(
                message,
                DeferredMessageReason::NonSelectedEligibleBranch,
            ));
        }
    } else {
        // Keep unconsumed proposals deferred while their source epoch remains
        // inside the retained anchor window: another peer at `source_epoch` may
        // still commit them on a deeper competing branch. Replay scopes each
        // proposal strictly to its own `source_epoch` (#963), so retaining it
        // does not affect later epochs, and once `source_epoch` ages below
        // `retained_anchor_epoch` the `BeyondAnchor` arm above retires it.
        result.deferred_messages.push(deferred(
            message,
            DeferredMessageReason::AwaitingCanonicalCommit,
        ));
    }
}

struct AppDispositionContext<'a> {
    epoch: u64,
    decrypts_on_branches: &'a [String],
    decrypted_payload_ref: Option<String>,
    /// Already applied/delivered on a prior pass, re-admitted only to witness
    /// its branch. See `PeeledMessageKind::AppMessage`.
    already_delivered: bool,
    candidates: &'a BTreeMap<String, MaterializedCandidate>,
}

fn handle_app_message(
    result: &mut CanonicalizationResult,
    input: &CanonicalizationInput,
    message: &PeeledMessage,
    AppDispositionContext {
        epoch,
        decrypts_on_branches,
        decrypted_payload_ref,
        already_delivered,
        candidates,
    }: AppDispositionContext<'_>,
) {
    // A message applied on a prior pass is re-admitted so it can witness its
    // branch again (see `attach_app_witnesses`). It must never be re-delivered,
    // but a later reorg still has to withdraw it when its branch loses (#965).
    if already_delivered {
        let selected_still_decrypts = result
            .selected_branch_id
            .as_ref()
            .is_some_and(|selected| decrypts_on_branches.contains(selected));
        if result.selected_branch_id.is_some()
            && !selected_still_decrypts
            && !decrypts_on_branches.is_empty()
        {
            result.invalidated_app_messages.push(invalidated_app(
                message,
                epoch,
                InvalidatedAppMessageReason::LosingBranch,
                decrypted_payload_ref,
            ));
        } else {
            result.already_seen.push(AlreadySeen {
                message_id: message.message_id.clone(),
                kind: message.kind_name(),
            });
        }
        return;
    }
    if epoch < input.state.retained_anchor_epoch {
        result.invalidated_app_messages.push(invalidated_app(
            message,
            epoch,
            InvalidatedAppMessageReason::BeyondAnchor,
            decrypted_payload_ref,
        ));
    } else if app_message_expired(input.state.pass_base_epoch, &input.policy, epoch) {
        // Delivery is judged from the high-water tip this pass started from, so
        // one long catch-up still delivers what was in its window when it began
        // (retained-history.md). Witness counting uses the candidate tip
        // instead; see attach_app_witnesses.
        result.invalidated_app_messages.push(invalidated_app(
            message,
            epoch,
            InvalidatedAppMessageReason::BeyondAppRetention,
            decrypted_payload_ref,
        ));
    } else if result
        .selected_branch_id
        .as_ref()
        .is_some_and(|selected| decrypts_on_branches.contains(selected))
    {
        result
            .accepted_app_messages
            .push(message.message_id.clone());
    } else if decrypts_on_branches.is_empty()
        && epoch > result.selected_tip.unwrap_or(input.state.current_tip_epoch)
    {
        result
            .deferred_messages
            .push(deferred(message, DeferredMessageReason::FutureEpoch));
    } else if decrypts_on_branches.is_empty() && result.selected_branch_id.is_none() {
        // Branch decryptability is only observed on materialized candidates,
        // so with no branch selected nothing has tried this message against
        // the canonical state. Judging it undecryptable there would be a
        // terminal verdict from a pass that must not mutate group state; it
        // waits for a pass that selects a branch, or for the canonical
        // application drain to try it against the live state.
        result.deferred_messages.push(deferred(
            message,
            DeferredMessageReason::NoCanonicalBranchSelected,
        ));
    } else if decrypts_on_branches.is_empty() {
        result.invalidated_app_messages.push(invalidated_app(
            message,
            epoch,
            InvalidatedAppMessageReason::UndecryptableInCanonicalState,
            decrypted_payload_ref,
        ));
    } else if decrypts_on_branches
        .iter()
        .filter_map(|branch_id| candidates.get(branch_id))
        .any(|candidate| branch_ineligibility_reason(input, &candidate.branch).is_none())
    {
        // Parked exactly like the commits of the branch it rode
        // (`classify_losing_materialized_candidate_commits`): the branch is
        // still eligible, so a later pass holding deeper evidence can adopt it,
        // and this application has to come back with it. Stamping it terminal
        // here would both strand the history it carries and drop it from the
        // candidate graph, so the branch would lose its witness weight and
        // selection would depend on local arrival order.
        result.deferred_messages.push(deferred(
            message,
            DeferredMessageReason::NonSelectedEligibleBranch,
        ));
    } else {
        // No branch this message decrypts on can be revisited any more, so the
        // withdrawal is final.
        result.invalidated_app_messages.push(invalidated_app(
            message,
            epoch,
            InvalidatedAppMessageReason::LosingBranch,
            decrypted_payload_ref,
        ));
    }
}

/// Answers the commits of every branch that did not win. An eligible branch
/// loses only to another one, so `NonSelectedEligibleBranch` always means that
/// a branch was selected; a branch that is too old is dropped either way.
fn classify_losing_materialized_candidate_commits(
    result: &mut CanonicalizationResult,
    input: &CanonicalizationInput,
    candidates: &BTreeMap<String, MaterializedCandidate>,
) {
    for (branch_id, candidate) in candidates {
        if result.selected_branch_id.as_ref() == Some(branch_id) {
            continue;
        }
        let ineligibility_reason = branch_ineligibility_reason(input, &candidate.branch);
        for message_id in &candidate.commit_message_ids {
            if result.accepted_commits.contains(message_id)
                || result
                    .deferred_messages
                    .iter()
                    .any(|deferred| deferred.message_id == *message_id)
                || result
                    .dropped_messages
                    .iter()
                    .any(|dropped| dropped.message_id == *message_id)
            {
                continue;
            }
            if let Some(reason) = ineligibility_reason {
                result.dropped_messages.push(DroppedMessage {
                    message_id: message_id.clone(),
                    kind: MessageKind::Commit,
                    reason,
                    rejection_category: None,
                });
            } else {
                result.deferred_messages.push(DeferredMessage {
                    message_id: message_id.clone(),
                    kind: MessageKind::Commit,
                    reason: DeferredMessageReason::NonSelectedEligibleBranch,
                });
            }
        }
    }
}

fn branch_ineligibility_reason(
    input: &CanonicalizationInput,
    candidate: &BranchCandidate,
) -> Option<DroppedMessageReason> {
    if candidate.fork_epoch < input.state.retained_anchor_epoch {
        Some(DroppedMessageReason::BeyondAnchor)
    } else if !is_branch_eligible(
        input.state.pass_base_epoch,
        candidate,
        &input.policy.convergence,
    ) {
        Some(DroppedMessageReason::BeyondRollbackHorizon)
    } else {
        None
    }
}

fn convergence_status_for_result(
    input: &CanonicalizationInput,
    input_messages: &[PeeledMessage],
    result: &CanonicalizationResult,
) -> ConvergenceStatus {
    let elapsed = input
        .now_ms
        .saturating_sub(input.state.last_convergence_relevant_input_ms);
    if elapsed < input.policy.settlement_quiescence_ms {
        return ConvergenceStatus::Syncing;
    }

    let resolved: BTreeSet<&str> = result
        .accepted_commits
        .iter()
        .map(String::as_str)
        .chain(result.accepted_proposals.iter().map(String::as_str))
        .chain(result.accepted_app_messages.iter().map(String::as_str))
        .chain(
            result
                .deferred_messages
                .iter()
                .map(|d| d.message_id.as_str()),
        )
        .chain(
            result
                .dropped_messages
                .iter()
                .map(|d| d.message_id.as_str()),
        )
        .chain(
            result
                .invalidated_app_messages
                .iter()
                .map(|i| i.message_id.as_str()),
        )
        .chain(result.already_seen.iter().map(|s| s.message_id.as_str()))
        .collect();

    let unresolved_input = input_messages
        .iter()
        .any(|message| !resolved.contains(message.message_id.as_str()));

    if unresolved_input {
        ConvergenceStatus::Resolving
    } else if has_blocking_convergence_error(result) {
        ConvergenceStatus::Blocked
    } else {
        ConvergenceStatus::Settled
    }
}

fn has_blocking_convergence_error(result: &CanonicalizationResult) -> bool {
    result.errors.iter().any(|error| {
        matches!(
            error,
            CanonicalizationError::MissingRetainedAnchor
                | CanonicalizationError::MissingOwnCommitCheckpoint
        )
    })
}

fn app_message_expired(
    reference_tip_epoch: u64,
    policy: &CanonicalizationPolicy,
    epoch: u64,
) -> bool {
    reference_tip_epoch.saturating_sub(epoch) > policy.app_message_past_epoch_limit
}

fn dropped(message: &PeeledMessage, reason: DroppedMessageReason) -> DroppedMessage {
    DroppedMessage {
        message_id: message.message_id.clone(),
        kind: message.kind_name(),
        reason,
        rejection_category: None,
    }
}

fn deferred(message: &PeeledMessage, reason: DeferredMessageReason) -> DeferredMessage {
    DeferredMessage {
        message_id: message.message_id.clone(),
        kind: message.kind_name(),
        reason,
    }
}

fn invalidated_app(
    message: &PeeledMessage,
    epoch: u64,
    reason: InvalidatedAppMessageReason,
    decrypted_payload_ref: Option<String>,
) -> InvalidatedAppMessage {
    InvalidatedAppMessage {
        message_id: message.message_id.clone(),
        epoch,
        reason,
        decrypted_payload_ref,
    }
}

impl CanonicalizationResult {
    /// The highest tip among the eligible branches of this pass, winner or not,
    /// which settling raises `high_water_tip_epoch` to. `None` when the pass
    /// selected nothing.
    pub(crate) fn max_eligible_tip_epoch(&self) -> Option<u64> {
        self.selection_trace
            .iter()
            .flat_map(|trace| &trace.candidates)
            .filter(|candidate| candidate.eligible)
            .map(|candidate| candidate.tip_epoch)
            .max()
    }

    fn sort(&mut self) {
        self.accepted_proposals.sort();
        self.accepted_app_messages.sort();
        self.deferred_messages.sort();
        self.invalidated_app_messages.sort();
        self.dropped_messages.sort();
        self.already_seen.sort();
        self.errors.sort();
    }
}

#[cfg(test)]
mod witness_window_tests {
    use super::*;

    #[test]
    fn v1_default_policy_constants_are_pinned() {
        let pinned = CanonicalizationPolicy {
            convergence: ConvergencePolicy {
                max_rewind_commits: 5,
                witness_quorum_senders_per_epoch: 2,
                witness_quorum_epochs: 1,
                max_witness_override_depth: 1,
            },
            app_message_past_epoch_limit: 5,
            settlement_quiescence_ms: 1_000,
            max_convergence_pass_ms: 5_000,
        };
        assert_eq!(CanonicalizationPolicy::default(), pinned);
        assert!(CanonicalizationPolicy::default().ensure_pinned_v1().is_ok());
        assert_eq!(
            CanonicalizationPolicy {
                settlement_quiescence_ms: 0,
                ..CanonicalizationPolicy::default()
            }
            .ensure_pinned_v1(),
            Err(CanonicalizationPolicyError::NotPinnedV1)
        );
    }

    #[test]
    fn app_message_window_must_match_engine_max_past_epochs() {
        let policy = CanonicalizationPolicy::default();
        assert!(
            policy
                .ensure_app_window_matches(V1_APP_MESSAGE_PAST_EPOCH_LIMIT as usize)
                .is_ok()
        );
        assert_eq!(
            policy.ensure_app_window_matches(1),
            Err(CanonicalizationPolicyError::AppWindowMismatch {
                app_message_past_epoch_limit: V1_APP_MESSAGE_PAST_EPOCH_LIMIT,
                max_past_epochs: 1,
            })
        );
    }

    #[test]
    fn ensure_acceptable_requires_app_window_alignment() {
        let policy = CanonicalizationPolicy {
            app_message_past_epoch_limit: 1,
            ..CanonicalizationPolicy::default()
        };
        assert_eq!(
            policy.ensure_acceptable(V1_APP_MESSAGE_PAST_EPOCH_LIMIT as usize),
            Err(CanonicalizationPolicyError::AppWindowMismatch {
                app_message_past_epoch_limit: 1,
                max_past_epochs: V1_APP_MESSAGE_PAST_EPOCH_LIMIT,
            })
        );
        assert!(
            CanonicalizationPolicy::default()
                .ensure_acceptable(V1_APP_MESSAGE_PAST_EPOCH_LIMIT as usize)
                .is_ok()
        );
    }

    #[test]
    fn app_message_expired_is_relative_to_the_passed_reference_tip() {
        // app_message_expired must gate on the reference tip it is GIVEN, so the
        // witness path can pass the candidate's tip_epoch (not the global canonical
        // tip). limit = app_message_past_epoch_limit (pinned 5 by default).
        let policy = CanonicalizationPolicy::default();
        let limit = policy.app_message_past_epoch_limit;
        let epoch = 10;
        // Within the window for a near reference tip.
        assert!(!app_message_expired(epoch + limit, &policy, epoch));
        // Just outside the window for a farther reference tip.
        assert!(app_message_expired(epoch + limit + 1, &policy, epoch));
        // A nearer (candidate) reference tip can keep a message in-window even when
        // a farther (global) tip would expire it — the exact distinction this fix
        // restores for witness counting.
        let global_tip = epoch + limit + 5;
        let candidate_tip = epoch + 1;
        assert!(app_message_expired(global_tip, &policy, epoch));
        assert!(!app_message_expired(candidate_tip, &policy, epoch));
    }
}
