//! Cooperative candidate reconstruction. Replays run on an in-memory copy and
//! scratch progress is memory-only, so stored state is the live state throughout.
use super::*;
use cgka_traits::maintenance::MonotonicClock;
use cgka_traits::storage::MessageStorage as _;
use std::collections::VecDeque;
use std::time::Duration;

#[cfg(test)]
thread_local! {
    pub(super) static REPLAY_FINGERPRINT_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static REPLAY_PROBES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Stands still at zero. An unlimited slice runs on it, having no deadline
/// to reach.
pub(super) struct StoppedClock;

impl MonotonicClock for StoppedClock {
    fn elapsed(&self) -> Duration {
        Duration::ZERO
    }
}

/// Scheduling allowance, independent of the cumulative anti-amplification budget.
/// A started slice always finishes one probe even if preparation used its time.
/// `deadline` and `started_at` are readings of `clock`.
pub(crate) struct ReplaySlice<'a> {
    clock: &'a dyn MonotonicClock,
    deadline: Option<Duration>,
    limit: usize,
    started: usize,
    started_at: Duration,
}

impl<'a> ReplaySlice<'a> {
    pub(crate) fn new(clock: &'a dyn MonotonicClock, deadline: Duration, limit: usize) -> Self {
        Self {
            clock,
            deadline: Some(deadline),
            limit: limit.max(1),
            started: 0,
            started_at: clock.elapsed(),
        }
    }
    pub(crate) fn unlimited() -> Self {
        Self {
            clock: &StoppedClock,
            deadline: None,
            limit: usize::MAX,
            started: 0,
            started_at: Duration::ZERO,
        }
    }
    fn start_probe(&mut self) -> bool {
        if self.started != 0
            && (self.started >= self.limit
                || self.deadline.is_some_and(|d| self.clock.elapsed() >= d))
        {
            return false;
        }
        self.started += 1;
        #[cfg(test)]
        REPLAY_PROBES.set(REPLAY_PROBES.get() + 1);
        true
    }
    fn elapsed_ms(&self) -> u64 {
        self.clock
            .elapsed()
            .saturating_sub(self.started_at)
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX)
    }
}

/// For each waiting Commit, by message id, the epoch authenticators of the
/// states that are not its parent. Such a fact never changes, so a later search
/// does not try the Commit there again; a state it has not met yet still gets its
/// try. Kept in memory only: after a restart each pair is tried once more.
#[derive(Default)]
pub(crate) struct ForeignParents(BTreeMap<String, BTreeSet<String>>);

impl ForeignParents {
    /// Forget Commits that no longer wait. `waiting` is sorted.
    fn retain_waiting(&mut self, waiting: &[String]) {
        self.0.retain(|id, _| waiting.binary_search(id).is_ok());
    }
}

/// Identity of the state at `path`'s tip. The root has no candidate, so an empty
/// replay reads it from the starting state.
fn tip_authenticator<S: StorageProvider>(
    ctx: ReplayContext<'_, S>,
    path: &CandidatePathProbe,
) -> Result<String, OpenMlsProjectionError> {
    if let Some(authenticator) = path
        .materialized
        .as_ref()
        .and_then(|candidate| candidate.epoch_authenticators.get(&path.tip_epoch))
    {
        return Ok(authenticator.clone());
    }
    let start = ctx.storage.probe(|storage| {
        process_openmls_messages_inner(
            storage,
            ctx.group_id,
            &[],
            ctx.own_commits,
            ctx.profile_policy,
            None,
            None,
        )
    })?;
    start
        .epoch_authenticators
        .into_values()
        .next()
        .ok_or(OpenMlsProjectionError::MissingGroup)
}

pub(super) struct CandidateSearch {
    /// Sorted by source epoch first, so each epoch's commits are one range.
    commits: Vec<StoredCommitMessage>,
    pending_proposals: Vec<TransportMessage>,
    /// `pending_proposals` grouped for folding, built at the first probe and
    /// shared by every later one.
    pending_replay: Option<PendingReplayMessages>,
    starting_epoch: u64,
    screened_starting_epoch_proposals: bool,
    frontier: VecDeque<CandidatePathProbe>,
    active: Option<(CandidatePathProbe, usize, bool)>,
    completed: Vec<CandidatePathProbe>,
    unresolved_commit_ids: BTreeSet<String>,
    invalid_commit_drops: Vec<DroppedMessage>,
    materialized_commit_ids: BTreeSet<String>,
    seen_paths: BTreeSet<Vec<[u8; 32]>>,
}

impl CandidateSearch {
    pub(super) fn new(
        mut commits: Vec<StoredCommitMessage>,
        pending: &[TransportMessage],
        starting_epoch: u64,
    ) -> Result<Self, OpenMlsProjectionError> {
        commits.sort_by(|a, b| {
            a.source_epoch
                .cmp(&b.source_epoch)
                .then_with(|| a.digest.cmp(&b.digest))
                .then_with(|| a.message.payload.cmp(&b.message.payload))
        });
        let unresolved_commit_ids = commits
            .iter()
            .filter(|c| unresolved_commit_state(c.state))
            .map(|c| c.message.id.to_string())
            .collect();
        Ok(Self {
            commits,
            pending_proposals: pending_proposal_messages(pending)?,
            pending_replay: None,
            starting_epoch,
            screened_starting_epoch_proposals: false,
            frontier: VecDeque::from([CandidatePathProbe {
                messages: Vec::new(),
                digests: Vec::new(),
                tip_epoch: starting_epoch,
                materialized: None,
            }]),
            active: None,
            completed: Vec::new(),
            unresolved_commit_ids,
            invalid_commit_drops: Vec::new(),
            materialized_commit_ids: BTreeSet::new(),
            seen_paths: BTreeSet::from([Vec::new()]),
        })
    }

    pub(super) fn advance<S: StorageProvider>(
        &mut self,
        ctx: ReplayContext<'_, S>,
        budget: &mut ReplayBudget,
        slice: &mut ReplaySlice<'_>,
        foreign_parents: &mut ForeignParents,
    ) -> Result<bool, OpenMlsProjectionError> {
        loop {
            let Some((path, mut index, mut extended)) = self
                .active
                .take()
                .or_else(|| self.frontier.pop_front().map(|p| (p, 0, false)))
            else {
                if !self.screened_starting_epoch_proposals && self.seen_paths.len() == 1 {
                    let epoch_proposals = unscreened_legacy_proposals_at_epoch(
                        ctx.storage,
                        ctx.group_id,
                        &self.pending_proposals,
                        self.starting_epoch,
                        ctx.profile_policy,
                    )?;
                    if !epoch_proposals.is_empty() {
                        if !slice.start_probe() {
                            return Ok(false);
                        }
                        self.screened_starting_epoch_proposals = true;
                        screen_standalone_legacy_add_proposals_at_epoch(
                            ctx,
                            epoch_proposals,
                            budget,
                            &mut self.invalid_commit_drops,
                        )?;
                    }
                }
                return Ok(true);
            };
            // Only commits from the path's tip epoch extend it, and they are
            // one contiguous range of the sorted commits.
            index = index.max(
                self.commits
                    .partition_point(|commit| commit.source_epoch < path.tip_epoch),
            );
            let epoch_end = self
                .commits
                .partition_point(|commit| commit.source_epoch <= path.tip_epoch);
            let mut tip = None;
            // A try also judges the proposals pending at the tip, so they still
            // get one even where every Commit is known to be foreign.
            let mut proposals_judged = self.pending_proposals.is_empty();
            while index < epoch_end {
                let commit = &self.commits[index];
                if path.digests.contains(&commit.digest) {
                    index += 1;
                    continue;
                }
                let mut digests = path.digests.clone();
                digests.push(commit.digest);
                if self.seen_paths.contains(&digests) {
                    index += 1;
                    continue;
                }
                let commit_id = commit.message.id.to_string();
                if proposals_judged && let Some(foreign) = foreign_parents.0.get(&commit_id) {
                    let tip = match &mut tip {
                        Some(tip) => tip,
                        None => tip.insert(tip_authenticator(ctx, &path)?),
                    };
                    if foreign.contains(tip) {
                        index += 1;
                        continue;
                    }
                }
                if !slice.start_probe() {
                    self.active = Some((path, index, extended));
                    return Ok(false);
                }
                index += 1;
                proposals_judged = true;
                self.seen_paths.insert(digests.clone());
                let mut messages = path.messages.clone();
                messages.push(commit.message.clone());
                let pending_replay = match self.pending_replay {
                    Some(ref pending) => pending,
                    None => self
                        .pending_replay
                        .insert(PendingReplayMessages::new(&self.pending_proposals)?),
                };
                let candidate = match probe_candidate_path(
                    ctx,
                    messages.clone(),
                    &digests,
                    pending_replay,
                    budget,
                    &mut self.invalid_commit_drops,
                )? {
                    CandidatePathProbeResult::Materialized(candidate) => {
                        self.materialized_commit_ids.insert(commit_id);
                        candidate
                    }
                    CandidatePathProbeResult::ForeignParent => {
                        let tip = match &mut tip {
                            Some(tip) => tip,
                            None => tip.insert(tip_authenticator(ctx, &path)?),
                        };
                        foreign_parents
                            .0
                            .entry(commit_id)
                            .or_default()
                            .insert(tip.clone());
                        continue;
                    }
                    CandidatePathProbeResult::MissingProposal => continue,
                    CandidatePathProbeResult::InvalidCommit {
                        message_id,
                        rejection_category,
                    } => {
                        self.invalid_commit_drops.push(DroppedMessage {
                            message_id,
                            kind: MessageKind::Commit,
                            reason: DroppedMessageReason::InvalidAgainstCandidateState,
                            rejection_category,
                        });
                        continue;
                    }
                };

                extended = true;
                self.frontier.push_back(CandidatePathProbe {
                    messages,
                    digests,
                    tip_epoch: candidate.tip_epoch,
                    materialized: Some(candidate),
                });
            }
            if !path.messages.is_empty() && !extended {
                self.completed.push(path);
            }
        }
    }

    pub(super) fn finish(self) -> StoredOpenMlsCandidatePathResult {
        let terminal_commit_ids = self
            .invalid_commit_drops
            .iter()
            .filter(|dropped| dropped.kind == MessageKind::Commit)
            .map(|dropped| dropped.message_id.clone())
            .collect::<BTreeSet<_>>();
        let unmaterialized_commit_ids = self
            .unresolved_commit_ids
            .difference(&self.materialized_commit_ids)
            .filter(|message_id| !terminal_commit_ids.contains(*message_id))
            .cloned()
            .collect();

        let mut candidate_paths = Vec::with_capacity(self.completed.len());
        let mut materialized = Vec::with_capacity(self.completed.len());
        for path in self.completed {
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

        StoredOpenMlsCandidatePathResult {
            candidate_paths,
            materialized,
            invalid_commit_drops: self.invalid_commit_drops,
            unmaterialized_commit_ids,
        }
    }
}

/// Exact inputs plus proof that the state replay reads still holds: an unchanged
/// generation, or else equal content. The generation is one counter; the
/// fingerprint reads the live group and every retained snapshot. New arrivals
/// outside a frozen selection batch do not alter that batch.
#[derive(Eq)]
struct ReplaySource {
    graph: StoredOpenMlsGraphInputs,
    group: cgka_traits::group::Group,
    snapshots: Vec<String>,
    generation: u64,
    replay_fingerprint: Option<[u8; 32]>,
}

impl PartialEq for ReplaySource {
    fn eq(&self, other: &Self) -> bool {
        self.graph == other.graph
            && self.group == other.group
            && self.snapshots == other.snapshots
            && (self.generation == other.generation
                || (self.replay_fingerprint.is_some()
                    && self.replay_fingerprint == other.replay_fingerprint))
    }
}

impl ReplaySource {
    #[expect(
        clippy::disallowed_methods,
        reason = "loads a pass's or sweep's replay state; both run only behind their quarantine gates"
    )]
    fn load<S: StorageProvider>(
        storage: &S,
        group: &GroupId,
        anchor: u64,
        admitted: Option<&[MessageId]>,
    ) -> Result<Self, OpenMlsProjectionError> {
        Ok(Self {
            graph: seed_stored_openmls_graph_inputs(storage, group, anchor, admitted)?,
            group: storage.get_group(group)?,
            snapshots: storage.list_group_snapshots(group)?,
            generation: storage.past_peel_context_generation()?,
            replay_fingerprint: None,
        })
    }

    /// Read the content identity once. Only work that is kept for another slice
    /// needs it, and only when the generation has moved since.
    fn capture_fingerprint<S: StorageProvider>(
        &mut self,
        storage: &S,
        group: &GroupId,
    ) -> Result<(), OpenMlsProjectionError> {
        if self.replay_fingerprint.is_none() {
            #[cfg(test)]
            REPLAY_FINGERPRINT_READS.with(|reads| reads.set(reads.get() + 1));
            self.replay_fingerprint = Some(storage.group_replay_state_fingerprint(group)?);
        }
        Ok(())
    }
}

/// Run `f` on an in-memory copy of the state that `source`'s replay starts
/// from: the live state, or the retained anchor of an earlier epoch. `Ok(None)`
/// when that anchor is gone.
fn with_replay_start<S: StorageProvider, T>(
    storage: &S,
    group: &GroupId,
    source: &ReplaySource,
    crash_point: &'static str,
    f: impl FnOnce(&OverlayStorage<'_, S>) -> Result<T, OpenMlsProjectionError>,
) -> Result<Option<T>, OpenMlsProjectionError> {
    OverlayStorage::run_read_only(storage, |storage| {
        let start = source.graph.replay_start_epoch;
        if start < source.graph.current_epoch {
            let anchor = retained_anchor_snapshot_name(start);
            match storage.rollback_group_state_to_snapshot(group, &anchor) {
                Ok(()) => crate::test_crash_hooks::pause_if_requested(crash_point),
                Err(StorageError::SnapshotMissing(_)) => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        }
        f(storage).map(Some)
    })
}

pub(crate) struct CanonicalReplay {
    source: ReplaySource,
    pass_generation: u64,
    policy: CanonicalizationPolicy,
    profile_policy: ReplayProfilePolicy,
    admit_app_witnesses: bool,
    budget_override: Option<u64>,
    search: Option<CandidateSearch>,
    paths: Option<StoredOpenMlsCandidatePathResult>,
    replay_paths: Vec<OpenMlsCandidatePath>,
    materialized: Vec<OpenMlsMaterializedCandidate>,
    next_path: usize,
    budget: ReplayBudget,
}

#[cfg(test)]
impl CanonicalReplay {
    pub(super) fn completed_probes(&self) -> u64 {
        self.budget.consumed
    }

    pub(crate) fn test_placeholder<S: StorageProvider>(storage: &S, group: &GroupId) -> Self {
        let source = ReplaySource::load(storage, group, 0, None)
            .expect("load replay source for test placeholder");
        Self {
            source,
            pass_generation: 0,
            policy: CanonicalizationPolicy::default(),
            profile_policy: ReplayProfilePolicy::default(),
            admit_app_witnesses: false,
            budget_override: None,
            search: None,
            paths: None,
            replay_paths: Vec::new(),
            materialized: Vec::new(),
            next_path: 0,
            budget: ReplayBudget::unlimited(),
        }
    }
}

#[cfg(test)]
impl PeelReplay {
    pub(crate) fn test_placeholder<S: StorageProvider>(storage: &S, group: &GroupId) -> Self {
        let source = ReplaySource::load(storage, group, 0, None)
            .expect("load peel replay source for test placeholder");
        Self {
            source,
            profile_policy: ReplayProfilePolicy::default(),
            max_rewind: 0,
            max_contexts: 1,
            search: None,
            ranked: Vec::new(),
            pending_proposals: Vec::new(),
            contexts: Vec::new(),
            next_path: 0,
            budget: ReplayBudget::unlimited(),
        }
    }
}

/// Select among the branches that a group's stored messages form. `None` means
/// that `slice` ended first: `slot` then holds the work so far, and the next
/// call goes on with it unless something it depends on has changed.
#[expect(
    clippy::too_many_arguments,
    reason = "each input is a distinct piece of canonicalization context plus the resumable slice state"
)]
pub(crate) fn canonicalize_stored_slice<S: StorageProvider>(
    storage: &S,
    group: &GroupId,
    state: CanonicalizationState,
    policy: CanonicalizationPolicy,
    now_ms: u64,
    options: StoredCanonicalizationOptions<'_>,
    pass_generation: u64,
    slot: &mut Option<CanonicalReplay>,
    slice: &mut ReplaySlice<'_>,
    foreign_parents: &mut ForeignParents,
) -> Result<Option<CanonicalizationResult>, OpenMlsProjectionError> {
    let mut source = ReplaySource::load(
        storage,
        group,
        state.retained_anchor_epoch,
        options.admitted_message_ids,
    )?;
    if let Some(previous) = slot.as_ref() {
        if previous.source.generation != source.generation {
            source.capture_fingerprint(storage, group)?;
        }
        tracing::debug!(
            target: "cgka_engine::replay_slice",
            method = "canonicalize_stored_slice",
            retained_probes = previous.budget.consumed,
            graph_changed = previous.source.graph != source.graph,
            group_changed = previous.source.group != source.group,
            snapshots_changed = previous.source.snapshots != source.snapshots,
            generation_changed = previous.source.generation != source.generation,
            fingerprint_changed = source.replay_fingerprint.is_some()
                && previous.source.replay_fingerprint != source.replay_fingerprint,
            pass_changed = previous.pass_generation != pass_generation,
            policy_changed = previous.policy != policy,
            "candidate continuation validation"
        );
    }
    let mut work = match slot.take().filter(|w| {
        w.source == source
            && w.pass_generation == pass_generation
            && w.policy == policy
            && w.profile_policy.reject_legacy_group_additions
                == options.replay_profile.reject_legacy_group_additions
            && w.admit_app_witnesses == options.admit_app_witnesses
            && w.budget_override == options.replay_probe_budget_override
    }) {
        Some(mut work) => {
            work.source.generation = source.generation;
            work
        }
        None => CanonicalReplay {
            pass_generation,
            policy: policy.clone(),
            profile_policy: options.replay_profile,
            admit_app_witnesses: options.admit_app_witnesses,
            budget_override: options.replay_probe_budget_override,
            search: Some(CandidateSearch::new(
                source.graph.commit_messages.clone(),
                &source.graph.pending_messages,
                source.graph.replay_start_epoch,
            )?),
            budget: options.replay_probe_budget_override.map_or_else(
                || {
                    ReplayBudget::for_pass(
                        source.graph.commit_messages.len(),
                        policy.convergence.max_rewind_commits,
                    )
                },
                ReplayBudget::new,
            ),
            source,
            paths: None,
            replay_paths: Vec::new(),
            materialized: Vec::new(),
            next_path: 0,
        },
    };
    let mut state = state;
    state.retained_anchor_epoch = work.source.graph.effective_floor;
    let result = with_replay_start(
        storage,
        group,
        &work.source,
        "canonical-replay-slice-rewound",
        |storage| {
            let ctx = ReplayContext {
                storage,
                group_id: group,
                own_commits: &work.source.graph.own_commits,
                profile_policy: work.profile_policy,
            };
            if let Some(search) = &mut work.search {
                if !search.advance(ctx, &mut work.budget, slice, foreign_parents)? {
                    return Ok(false);
                }
                let mut paths = work.search.take().expect("completed search").finish();
                if can_reuse_bfs_materialization(
                    pending_messages_contain_application(&work.source.graph.pending_messages)?,
                    paths.materialized.len(),
                    paths.candidate_paths.len(),
                ) {
                    work.materialized = std::mem::take(&mut paths.materialized);
                    work.materialized
                        .sort_by(|a, b| a.branch_id.cmp(&b.branch_id));
                } else {
                    work.replay_paths = candidate_paths_with_pending_replay_messages(
                        &paths.candidate_paths,
                        &work.source.graph.pending_messages,
                    )?;
                }
                work.paths = Some(paths);
            }
            while work.next_path < work.replay_paths.len() {
                if !slice.start_probe() {
                    return Ok(false);
                }
                work.materialized
                    .extend(materialize_openmls_candidate_paths_budgeted(
                        ctx,
                        std::slice::from_ref(&work.replay_paths[work.next_path]),
                        &mut work.budget,
                        work.paths
                            .as_mut()
                            .map(|paths| ReplayFeedback::new(&mut paths.invalid_commit_drops))
                            .as_mut(),
                        super::LateApplicationEnrichment::Skip,
                    )?);
                work.next_path += 1;
            }
            Ok(true)
        },
    );
    tracing::debug!(
        target: "cgka_engine::replay_slice",
        method = "canonicalize_stored_slice",
        slice_probes = slice.started as u64,
        total_probes = work.budget.consumed,
        duration_ms = slice.elapsed_ms(),
        complete = matches!(&result, Ok(Some(true))),
        "candidate reconstruction slice restored"
    );
    match result {
        Ok(Some(false)) => {
            work.source.capture_fingerprint(storage, group)?;
            *slot = Some(work);
            crate::test_crash_hooks::pause_if_requested("canonical-replay-slice-restored");
            Ok(None)
        }
        Ok(None) => {
            let mut result = missing_retained_anchor_result(state, policy, now_ms);
            append_dropped_messages(&mut result, work.source.graph.stale_commit_drops);
            Ok(Some(result))
        }
        Err(OpenMlsProjectionError::MissingOwnCommitCheckpoint) if work.search.is_some() => {
            let mut result = missing_required_state_result(
                state,
                policy,
                now_ms,
                CanonicalizationError::MissingOwnCommitCheckpoint,
            );
            append_dropped_messages(&mut result, work.source.graph.stale_commit_drops);
            Ok(Some(result))
        }
        Err(error) => Err(error),
        Ok(Some(true)) => {
            let paths = work.paths.expect("completed candidate search");
            foreign_parents.retain_waiting(&paths.unmaterialized_commit_ids);
            let batch = SharedSeenBatch {
                batch: OpenMlsCanonicalizationBatch {
                    state,
                    candidate_paths: paths.candidate_paths,
                    pending_messages: work.source.graph.pending_messages,
                    already_delivered_app_ids: work.source.graph.already_delivered_app_ids,
                    policy,
                    now_ms,
                },
                shared_seen_message_ids: options.shared_seen_message_ids,
            };
            let mut result = canonicalize_openmls_batch_with_materialized(
                group,
                batch,
                work.materialized,
                options.admit_app_witnesses,
            )?;
            #[cfg(feature = "test-conformance-snapshot")]
            {
                result.replay_probe_count = work.budget.consumed;
            }
            append_dropped_messages(&mut result, paths.invalid_commit_drops);
            append_missing_parent_deferred_commits(&mut result, paths.unmaterialized_commit_ids);
            append_dropped_messages(&mut result, work.source.graph.stale_commit_drops);
            Ok(Some(result))
        }
    }
}

/// Secret contexts live only in memory and are discarded with invalidated work.
/// No partially ranked context set is ever returned to a caller.
pub(crate) struct PeelReplay {
    source: ReplaySource,
    profile_policy: ReplayProfilePolicy,
    max_rewind: u64,
    max_contexts: usize,
    search: Option<CandidateSearch>,
    ranked: Vec<OpenMlsCandidatePath>,
    pending_proposals: Vec<TransportMessage>,
    contexts: Vec<CandidateBranchPeelContext>,
    next_path: usize,
    budget: ReplayBudget,
}

/// Survey the branches a convergence graph offers: whether it is contested, and
/// the peel context of each candidate branch tip that could be materialized.
/// `slice` and `slot` work as in [`canonicalize_stored_slice`].
///
/// Best-effort by contract for the CONTEXTS: the pass — not this helper — owns
/// every verdict, so an inability to enumerate branches (no retained anchor, no
/// own-commit checkpoint, exhausted replay budget) yields no contexts rather
/// than an error. Storage and snapshot faults still propagate; they mean the
/// caller's own state is in doubt.
///
/// Contested-ness is NOT best-effort. It is decided by the shared-source-epoch
/// check below, ahead of every path that can lose contexts.
#[expect(
    clippy::too_many_arguments,
    reason = "each input is a distinct piece of peel context plus the resumable slice state"
)]
pub(crate) fn candidate_peel_slice<S: StorageProvider>(
    storage: &S,
    group: &GroupId,
    anchor: u64,
    max_rewind: u64,
    profile_policy: ReplayProfilePolicy,
    max_contexts: usize,
    slot: &mut Option<PeelReplay>,
    slice: &mut ReplaySlice<'_>,
    foreign_parents: &mut ForeignParents,
) -> Result<Option<CandidateBranchPeel>, CandidateBranchPeelFailure> {
    let fail = |error| CandidateBranchPeelFailure::new(error, 0);
    let mut source = ReplaySource::load(storage, group, anchor, None).map_err(fail)?;
    // Cheap contested-graph gate ahead of any replay: competing branches exist
    // only where two commits share a source epoch. An uncontested graph pays
    // the seeding scan and nothing more. This is also the ONLY answer to
    // "contested?"; everything past it can only lose contexts.
    if !commits_share_a_source_epoch(&source.graph.commit_messages) {
        *slot = None;
        return Ok(Some(CandidateBranchPeel::UNCONTESTED));
    }
    if let Some(previous) = slot.as_ref() {
        if previous.source.generation != source.generation {
            source.capture_fingerprint(storage, group).map_err(fail)?;
        }
        tracing::debug!(
            target: "cgka_engine::replay_slice",
            method = "candidate_peel_slice",
            retained_probes = previous.budget.consumed,
            graph_changed = previous.source.graph != source.graph,
            group_changed = previous.source.group != source.group,
            snapshots_changed = previous.source.snapshots != source.snapshots,
            generation_changed = previous.source.generation != source.generation,
            fingerprint_changed = source.replay_fingerprint.is_some()
                && previous.source.replay_fingerprint != source.replay_fingerprint,
            "candidate continuation validation"
        );
    }
    let mut work = match slot.take().filter(|w| {
        w.source == source
            && w.max_rewind == max_rewind
            && w.max_contexts == max_contexts
            && w.profile_policy.reject_legacy_group_additions
                == profile_policy.reject_legacy_group_additions
    }) {
        Some(mut work) => {
            work.source.generation = source.generation;
            work
        }
        None => PeelReplay {
            search: Some(
                CandidateSearch::new(
                    source.graph.commit_messages.clone(),
                    &source.graph.pending_messages,
                    source.graph.replay_start_epoch,
                )
                .map_err(fail)?,
            ),
            pending_proposals: pending_proposal_messages(&source.graph.pending_messages)
                .map_err(fail)?,
            budget: ReplayBudget::for_pass(source.graph.commit_messages.len(), max_rewind),
            source,
            profile_policy,
            max_rewind,
            max_contexts,
            ranked: Vec::new(),
            contexts: Vec::new(),
            next_path: 0,
        },
    };
    let result = with_replay_start(
        storage,
        group,
        &work.source,
        "candidate-peel-slice-rewound",
        |storage| {
            let ctx = ReplayContext {
                storage,
                group_id: group,
                own_commits: &work.source.graph.own_commits,
                profile_policy: work.profile_policy,
            };
            if let Some(search) = &mut work.search {
                if !search.advance(ctx, &mut work.budget, slice, foreign_parents)? {
                    return Ok(false);
                }
                let paths = work.search.take().expect("completed search").finish();
                if paths.candidate_paths.len() >= 2 {
                    work.ranked = candidate_paths_ranked_for_peel(
                        &paths.candidate_paths,
                        &paths.materialized,
                    )
                    .into_iter()
                    .take(work.max_contexts)
                    .cloned()
                    .collect();
                }
            }
            // Each tip context costs one replay of its path. The search already
            // replayed every node to enumerate the paths; capturing the contexts
            // inside that walk would have to carry exporter material through
            // `OpenMlsMaterializedCandidate` and into every canonicalization result,
            // so this pays a bounded second replay to keep secrets out of those types.
            while work.next_path < work.ranked.len() {
                if !slice.start_probe() {
                    return Ok(false);
                }
                match candidate_path_peel_context(
                    ctx,
                    &work.ranked[work.next_path],
                    &work.pending_proposals,
                    &mut work.budget,
                ) {
                    Ok(Some(context)) => work.contexts.push(context),
                    Ok(None) => {}
                    Err(halt @ OpenMlsProjectionError::ReplayBudgetExceeded) => {
                        tracing::debug!(
                            target: "cgka_engine::replay_slice",
                            method = "candidate_peel_slice",
                            reason = candidate_branch_enumeration_halt_reason(&halt),
                            captured = work.contexts.len() as u64,
                            "candidate branch peel contexts truncated"
                        );
                        break;
                    }
                    Err(error) => return Err(error),
                }
                work.next_path += 1;
            }
            Ok(true)
        },
    );
    tracing::debug!(
        target: "cgka_engine::replay_slice",
        method = "candidate_peel_slice",
        slice_probes = slice.started as u64,
        total_probes = work.budget.consumed,
        duration_ms = slice.elapsed_ms(),
        complete = matches!(&result, Ok(Some(true))),
        "candidate reconstruction slice restored"
    );
    let contexts = match result {
        Ok(Some(false)) => {
            work.source
                .capture_fingerprint(storage, group)
                .map_err(fail)?;
            *slot = Some(work);
            crate::test_crash_hooks::pause_if_requested("candidate-peel-slice-restored");
            return Ok(None);
        }
        Ok(Some(true)) => work.contexts,
        Ok(None) => Vec::new(),
        // The graph stays contested, but a halt is worth a greppable line: it is
        // the fork this device has stopped being able to see.
        Err(
            halt @ (OpenMlsProjectionError::MissingOwnCommitCheckpoint
            | OpenMlsProjectionError::ReplayBudgetExceeded),
        ) => {
            tracing::debug!(
                target: "cgka_engine::replay_slice",
                method = "candidate_peel_slice",
                reason = candidate_branch_enumeration_halt_reason(&halt),
                "no candidate branch peel contexts: branch enumeration halted"
            );
            Vec::new()
        }
        Err(error) => return Err(CandidateBranchPeelFailure::new(error, work.budget.consumed)),
    };
    Ok(Some(CandidateBranchPeel {
        contested: true,
        contexts,
        replay_probe_count: work.budget.consumed,
    }))
}
