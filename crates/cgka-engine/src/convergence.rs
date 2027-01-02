//! Candidate-state graph rules for distributed convergence.
//!
//! This module does not drive OpenMLS. It captures the deterministic branch
//! selection policy that the engine canonicalizer uses after materializing
//! competing MLS states.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use cgka_traits::engine::CommitOrderingPriority;
use serde::{Deserialize, Serialize};

/// Adopted convergence-policy v1 rewind horizon (protocol-core/convergence.md).
pub const V1_MAX_REWIND_COMMITS: u64 = 5;
/// Adopted v1 distinct-sender count required for witness quorum in an epoch.
pub const V1_WITNESS_QUORUM_SENDERS_PER_EPOCH: usize = 2;
/// Adopted v1 number of branch epochs that must meet witness quorum.
pub const V1_WITNESS_QUORUM_EPOCHS: usize = 1;
/// Adopted v1 bound on the witness-quorum effective-depth boost.
pub const V1_MAX_WITNESS_OVERRIDE_DEPTH: u64 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvergencePolicy {
    pub max_rewind_commits: u64,
    pub witness_quorum_senders_per_epoch: usize,
    pub witness_quorum_epochs: usize,
    pub max_witness_override_depth: u64,
}

impl Default for ConvergencePolicy {
    fn default() -> Self {
        Self {
            max_rewind_commits: V1_MAX_REWIND_COMMITS,
            witness_quorum_senders_per_epoch: V1_WITNESS_QUORUM_SENDERS_PER_EPOCH,
            witness_quorum_epochs: V1_WITNESS_QUORUM_EPOCHS,
            max_witness_override_depth: V1_MAX_WITNESS_OVERRIDE_DEPTH,
        }
    }
}

/// Validation errors for a [`ConvergencePolicy`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConvergencePolicyError {
    /// `max_witness_override_depth` exceeds `max_rewind_commits`. The witness-quorum
    /// boost is capped by the policy; if it could exceed the rollback horizon, app
    /// payload traffic could push a branch past an arbitrarily longer valid commit
    /// branch — the invariant at `spec/protocol-core/convergence.md` lines 119-120.
    #[error(
        "max_witness_override_depth ({max_witness_override_depth}) must not exceed \
         max_rewind_commits ({max_rewind_commits})"
    )]
    WitnessOverrideExceedsRewind {
        max_witness_override_depth: u64,
        max_rewind_commits: u64,
    },
}

impl ConvergencePolicy {
    /// Enforce the witness-override invariant as a hard policy bound: a witness-quorum
    /// boost must never be able to push a branch past the rollback horizon. The engine
    /// checks this before it takes a policy, so an out-of-bound policy can never drive
    /// branch selection.
    pub fn validate(&self) -> Result<(), ConvergencePolicyError> {
        if self.max_witness_override_depth > self.max_rewind_commits {
            return Err(ConvergencePolicyError::WitnessOverrideExceedsRewind {
                max_witness_override_depth: self.max_witness_override_depth,
                max_rewind_commits: self.max_rewind_commits,
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchCandidate {
    pub id: String,
    pub fork_epoch: u64,
    pub tip_epoch: u64,
    pub tip_priority: CommitOrderingPriority,
    pub tip_committer: Vec<u8>,
    pub tip_digest: [u8; 32],
    pub app_witnesses: Vec<AppWitness>,
}

impl BranchCandidate {
    /// Depth and witnesses, counted from `fork_epoch`.
    pub fn score(&self, policy: &ConvergencePolicy) -> BranchScore {
        // One grouping of the witnesses serves the quorum, its depth boost
        // and the witness score.
        let by_epoch = witnesses_by_epoch(&self.app_witnesses);
        let witness_quorum_met = witness_quorum_met(&by_epoch, policy);
        let valid_commit_depth = self.tip_epoch.saturating_sub(self.fork_epoch);
        BranchScore {
            valid_commit_depth,
            effective_commit_depth: valid_commit_depth
                .saturating_add(witness_depth_boost(witness_quorum_met, policy)),
            witness_quorum_met,
            app_witness_score: app_witness_score(&by_epoch, policy),
            tip_priority: self.tip_priority,
            tip_committer: self.tip_committer.clone(),
            tip_digest: self.tip_digest,
        }
    }

    /// This branch as a split at `split_epoch` sees it. What it shares with
    /// the other branches there is no evidence for one of them.
    fn at_split(&self, split_epoch: u64) -> Self {
        let mut branch = self.clone();
        branch.fork_epoch = split_epoch;
        branch
            .app_witnesses
            .retain(|witness| witness.epoch > split_epoch);
        branch
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppWitness {
    pub epoch: u64,
    pub sender: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchScore {
    pub valid_commit_depth: u64,
    pub effective_commit_depth: u64,
    pub witness_quorum_met: bool,
    pub app_witness_score: usize,
    pub tip_priority: CommitOrderingPriority,
    pub tip_committer: Vec<u8>,
    pub tip_digest: [u8; 32],
}

/// Whether `branch` forks inside the rollback horizon of a pass whose frozen
/// `pass_base_epoch` is the group's `high_water_tip_epoch` at its start.
pub fn is_branch_eligible(
    pass_base_epoch: u64,
    branch: &BranchCandidate,
    policy: &ConvergencePolicy,
) -> bool {
    pass_base_epoch.saturating_sub(branch.fork_epoch) <= policy.max_rewind_commits
}

/// The best of the branches that part at one split, where `fork_epoch` is the
/// epoch of that split. `select_latest_split_first` settles a whole pass.
///
/// Of candidates that tie on every rule, the last one wins. Two different tip
/// commits never do: their digests differ.
pub fn select_canonical_branch<'a>(
    pass_base_epoch: u64,
    candidates: &'a [BranchCandidate],
    policy: &ConvergencePolicy,
) -> Option<&'a BranchCandidate> {
    best_scored(
        candidates
            .iter()
            .filter(|candidate| is_branch_eligible(pass_base_epoch, candidate, policy))
            .map(|candidate| (candidate, candidate.score(policy))),
    )
    .map(|(candidate, _)| candidate)
}

/// The best-scoring entry, each score computed once by the caller. Ties go to
/// the last best entry, as `Iterator::max_by` breaks them.
fn best_scored<C, S: std::borrow::Borrow<BranchScore>>(
    scored: impl Iterator<Item = (C, S)>,
) -> Option<(C, S)> {
    scored.max_by(|a, b| compare_scores(a.1.borrow(), b.1.borrow()))
}

fn compare_scores(a: &BranchScore, b: &BranchScore) -> Ordering {
    a.effective_commit_depth
        .cmp(&b.effective_commit_depth)
        .then_with(|| a.witness_quorum_met.cmp(&b.witness_quorum_met))
        .then_with(|| a.app_witness_score.cmp(&b.app_witness_score))
        .then_with(|| b.tip_priority.cmp(&a.tip_priority))
        .then_with(|| b.tip_committer.cmp(&a.tip_committer))
        .then_with(|| b.tip_digest.cmp(&a.tip_digest))
}

/// Stable string for a tip's commit-ordering priority, for audit traces.
pub fn tip_priority_str(priority: CommitOrderingPriority) -> &'static str {
    match priority {
        CommitOrderingPriority::Ordinary => "ordinary",
        CommitOrderingPriority::Privileged => "privileged",
    }
}

/// Per-candidate evaluation captured during selection, for forensic audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateEvaluation {
    pub branch_id: String,
    pub fork_epoch: u64,
    pub tip_epoch: u64,
    pub tip_priority: CommitOrderingPriority,
    pub tip_committer: Vec<u8>,
    pub tip_digest: [u8; 32],
    pub app_witnesses: Vec<AppWitness>,
    pub eligible: bool,
    pub rejection_reasons: Vec<String>,
    pub score: BranchScore,
}

/// One selector-rule comparison between the winner and the runner-up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleEvaluation {
    pub rule_name: &'static str,
    pub winner_branch_id: String,
    pub other_branch_id: String,
    pub winner_value: String,
    pub other_value: String,
    pub decisive: bool,
}

/// The full audit trace of a branch-selection decision.
///
/// For a whole pass, a candidate's `score` counts from the last split it was
/// compared at, which is the one that dropped it unless it was selected, and
/// `rule_trace` is the comparison at the oldest split. `fork_epoch` and
/// `app_witnesses` stay those of the whole replayed branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchSelectionTrace {
    pub selected_branch_id: Option<String>,
    pub candidates: Vec<CandidateEvaluation>,
    pub rule_trace: Vec<RuleEvaluation>,
    pub losing_branch_ids: Vec<String>,
}

/// Select the canonical branch and capture an audit trace: per-candidate scores
/// and eligibility, the ordered rule-by-rule comparison between the winner and
/// the runner-up (marking the decisive rule), and the losing branches. The
/// selection itself is identical to [`select_canonical_branch`], ties included.
pub fn select_canonical_branch_traced(
    pass_base_epoch: u64,
    candidates: &[BranchCandidate],
    policy: &ConvergencePolicy,
) -> BranchSelectionTrace {
    // Order the trace by branch id so it is a pure function of the candidate
    // *set*: distributed convergence must be input-order independent, and the
    // trace is part of `CanonicalizationResult` equality. Branch ids are unique.
    // Each candidate is scored once; selection, the runner-up and the trace
    // all read these.
    let scores: Vec<BranchScore> = candidates
        .iter()
        .map(|candidate| candidate.score(policy))
        .collect();
    let mut ordered: Vec<(&BranchCandidate, &BranchScore)> =
        candidates.iter().zip(&scores).collect();
    ordered.sort_by(|a, b| a.0.id.cmp(&b.0.id));

    let evaluations: Vec<CandidateEvaluation> = ordered
        .iter()
        .map(|&(candidate, score)| {
            let eligible = is_branch_eligible(pass_base_epoch, candidate, policy);
            let mut rejection_reasons = Vec::new();
            if !eligible {
                rejection_reasons.push("beyond_rewind_horizon".to_string());
            }
            // Canonicalize witness order by (epoch, sender) so the trace stays a
            // pure function of the candidate set, independent of message arrival
            // order. The score already aggregates witnesses order-independently.
            let mut app_witnesses = candidate.app_witnesses.clone();
            app_witnesses
                .sort_by(|a, b| a.epoch.cmp(&b.epoch).then_with(|| a.sender.cmp(&b.sender)));
            CandidateEvaluation {
                branch_id: candidate.id.clone(),
                fork_epoch: candidate.fork_epoch,
                tip_epoch: candidate.tip_epoch,
                tip_priority: candidate.tip_priority,
                tip_committer: candidate.tip_committer.clone(),
                tip_digest: candidate.tip_digest,
                app_witnesses,
                eligible,
                rejection_reasons,
                score: score.clone(),
            }
        })
        .collect();

    // `select_canonical_branch`, over the scores above: same candidates, same
    // (input) order, so the same tie-break.
    let selected = best_scored(
        candidates
            .iter()
            .zip(&scores)
            .filter(|(candidate, _)| is_branch_eligible(pass_base_epoch, candidate, policy)),
    );
    let selected_branch_id = selected.map(|(branch, _)| branch.id.clone());

    let mut rule_trace = Vec::new();
    if let Some((winner, winner_score)) = selected {
        // Runner-up = the best eligible candidate other than the winner, drawn
        // from the branch-id-ordered set so it is deterministic. The decisive
        // rule is the first one where the winner's score differs.
        let runner_up = best_scored(
            ordered
                .iter()
                .copied()
                .filter(|(candidate, _)| is_branch_eligible(pass_base_epoch, candidate, policy))
                .filter(|(candidate, _)| candidate.id != winner.id),
        );
        if let Some((other, other_score)) = runner_up {
            rule_trace = build_rule_trace(winner_score, other_score, &winner.id, &other.id);
        }
    }

    let losing_branch_ids = evaluations
        .iter()
        .filter(|evaluation| Some(&evaluation.branch_id) != selected_branch_id.as_ref())
        .map(|evaluation| evaluation.branch_id.clone())
        .collect();

    BranchSelectionTrace {
        selected_branch_id,
        candidates: evaluations,
        rule_trace,
        losing_branch_ids,
    }
}

/// Select the canonical branch of a whole pass: settle the latest split among
/// the eligible branches, keep its winner, and repeat with the next older split
/// until one branch is left.
///
/// Each candidate comes with its commits from `fork_epoch` to its tip. All
/// candidates of a pass are replayed from the same state, but which state that
/// is differs between members. Counting from each split instead makes the
/// winner independent of it: a branch that wins also wins every pass that no
/// longer sees the older splits.
pub(crate) fn select_latest_split_first(
    pass_base_epoch: u64,
    candidates: &[(&BranchCandidate, &[String])],
    policy: &ConvergencePolicy,
) -> BranchSelectionTrace {
    let branches: Vec<BranchCandidate> = candidates
        .iter()
        .map(|(branch, _)| (*branch).clone())
        .collect();
    let mut trace = select_canonical_branch_traced(pass_base_epoch, &branches, policy);

    let mut standing: Vec<(&BranchCandidate, &[String])> = candidates
        .iter()
        .copied()
        .filter(|(branch, _)| is_branch_eligible(pass_base_epoch, branch, policy))
        .collect();
    // In path order, the branches that part at one split are neighbours.
    standing.sort_by_key(|(_, commits)| *commits);
    while let Some((start, shared)) = latest_split(&standing) {
        let parting = 2 + standing[start + 1..]
            .windows(2)
            .take_while(|pair| shared_commits(pair) == shared)
            .count();
        let split = start..start + parting;
        let compared: Vec<BranchCandidate> = standing[split.clone()]
            .iter()
            .map(|(branch, _)| branch.at_split(branch.fork_epoch.saturating_add(shared as u64)))
            .collect();
        let settled = select_canonical_branch_traced(pass_base_epoch, &compared, policy);
        // A trace lists its candidates by branch id.
        for at_split in settled.candidates {
            if let Ok(index) = trace
                .candidates
                .binary_search_by(|candidate| candidate.branch_id.cmp(&at_split.branch_id))
            {
                trace.candidates[index].score = at_split.score;
            }
        }
        trace.rule_trace = settled.rule_trace;
        let winner = standing[split.clone()]
            .iter()
            .copied()
            .find(|(branch, _)| Some(&branch.id) == settled.selected_branch_id.as_ref());
        standing.splice(split, winner);
    }

    trace.selected_branch_id = standing.first().map(|(branch, _)| branch.id.clone());
    trace.losing_branch_ids = trace
        .candidates
        .iter()
        .map(|evaluation| evaluation.branch_id.clone())
        .filter(|id| Some(id) != trace.selected_branch_id.as_ref())
        .collect();
    trace
}

/// The first of the neighbours that share the most commits, and how many.
fn latest_split(standing: &[(&BranchCandidate, &[String])]) -> Option<(usize, usize)> {
    standing
        .windows(2)
        .map(shared_commits)
        .enumerate()
        .min_by_key(|&(start, shared)| (std::cmp::Reverse(shared), start))
}

/// How many commits two neighbours share before they part.
fn shared_commits(pair: &[(&BranchCandidate, &[String])]) -> usize {
    std::iter::zip(pair[0].1, pair[1].1)
        .take_while(|(a, b)| a == b)
        .count()
}

/// Walk the `compare_scores` rules in order between the winner and runner-up,
/// recording each rule's values and marking the first differentiator decisive.
/// The orderings mirror `compare_scores` exactly (the last three rules favour
/// the lexicographically smaller value, hence `other.cmp(winner)`).
fn build_rule_trace(
    winner: &BranchScore,
    other: &BranchScore,
    winner_id: &str,
    other_id: &str,
) -> Vec<RuleEvaluation> {
    let entries: [(&'static str, Ordering, String, String); 6] = [
        (
            "effective_commit_depth",
            winner
                .effective_commit_depth
                .cmp(&other.effective_commit_depth),
            winner.effective_commit_depth.to_string(),
            other.effective_commit_depth.to_string(),
        ),
        (
            "witness_quorum_met",
            winner.witness_quorum_met.cmp(&other.witness_quorum_met),
            winner.witness_quorum_met.to_string(),
            other.witness_quorum_met.to_string(),
        ),
        (
            "app_witness_score",
            winner.app_witness_score.cmp(&other.app_witness_score),
            winner.app_witness_score.to_string(),
            other.app_witness_score.to_string(),
        ),
        (
            "tip_priority",
            other.tip_priority.cmp(&winner.tip_priority),
            tip_priority_str(winner.tip_priority).to_string(),
            tip_priority_str(other.tip_priority).to_string(),
        ),
        (
            "tip_committer",
            other.tip_committer.cmp(&winner.tip_committer),
            hex::encode(&winner.tip_committer),
            hex::encode(&other.tip_committer),
        ),
        (
            "tip_digest",
            other.tip_digest.cmp(&winner.tip_digest),
            hex::encode(winner.tip_digest),
            hex::encode(other.tip_digest),
        ),
    ];
    let mut decided = false;
    entries
        .into_iter()
        .map(|(rule_name, ordering, winner_value, other_value)| {
            let decisive = !decided && ordering != Ordering::Equal;
            if decisive {
                decided = true;
            }
            RuleEvaluation {
                rule_name,
                winner_branch_id: winner_id.to_string(),
                other_branch_id: other_id.to_string(),
                winner_value,
                other_value,
                decisive,
            }
        })
        .collect()
}

fn witness_depth_boost(witness_quorum_met: bool, policy: &ConvergencePolicy) -> u64 {
    if witness_quorum_met {
        policy.max_witness_override_depth
    } else {
        0
    }
}

fn witness_quorum_met(
    by_epoch: &BTreeMap<u64, BTreeSet<&[u8]>>,
    policy: &ConvergencePolicy,
) -> bool {
    if policy.witness_quorum_senders_per_epoch == 0 || policy.witness_quorum_epochs == 0 {
        return false;
    }
    by_epoch
        .values()
        .filter(|senders| senders.len() >= policy.witness_quorum_senders_per_epoch)
        .count()
        >= policy.witness_quorum_epochs
}

fn app_witness_score(
    by_epoch: &BTreeMap<u64, BTreeSet<&[u8]>>,
    policy: &ConvergencePolicy,
) -> usize {
    by_epoch
        .values()
        .map(|senders| senders.len().min(policy.witness_quorum_senders_per_epoch))
        .sum()
}

/// Distinct senders per epoch, borrowed from `witnesses`.
fn witnesses_by_epoch(witnesses: &[AppWitness]) -> BTreeMap<u64, BTreeSet<&[u8]>> {
    let mut by_epoch: BTreeMap<u64, BTreeSet<&[u8]>> = BTreeMap::new();
    for witness in witnesses {
        by_epoch
            .entry(witness.epoch)
            .or_default()
            .insert(witness.sender.as_slice());
    }
    by_epoch
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scoring as it stood before scores were computed once per candidate,
    /// kept as the reference the faster path must match.
    fn reference_score(branch: &BranchCandidate, policy: &ConvergencePolicy) -> BranchScore {
        fn by_epoch(witnesses: &[AppWitness]) -> BTreeMap<u64, BTreeSet<Vec<u8>>> {
            let mut by_epoch: BTreeMap<u64, BTreeSet<Vec<u8>>> = BTreeMap::new();
            for witness in witnesses {
                by_epoch
                    .entry(witness.epoch)
                    .or_default()
                    .insert(witness.sender.clone());
            }
            by_epoch
        }
        let quorum = |witnesses: &[AppWitness]| {
            policy.witness_quorum_senders_per_epoch != 0
                && policy.witness_quorum_epochs != 0
                && by_epoch(witnesses)
                    .values()
                    .filter(|senders| senders.len() >= policy.witness_quorum_senders_per_epoch)
                    .count()
                    >= policy.witness_quorum_epochs
        };
        let boost = if quorum(&branch.app_witnesses) {
            policy.max_witness_override_depth
        } else {
            0
        };
        BranchScore {
            valid_commit_depth: branch.tip_epoch.saturating_sub(branch.fork_epoch),
            effective_commit_depth: branch
                .tip_epoch
                .saturating_sub(branch.fork_epoch)
                .saturating_add(boost),
            witness_quorum_met: quorum(&branch.app_witnesses),
            app_witness_score: by_epoch(&branch.app_witnesses)
                .values()
                .map(|senders| senders.len().min(policy.witness_quorum_senders_per_epoch))
                .sum(),
            tip_priority: branch.tip_priority,
            tip_committer: branch.tip_committer.clone(),
            tip_digest: branch.tip_digest,
        }
    }

    /// Selection as it stood: every comparison rescored both sides.
    fn reference_best<'a>(
        candidates: impl Iterator<Item = &'a BranchCandidate>,
        policy: &ConvergencePolicy,
    ) -> Option<&'a BranchCandidate> {
        candidates
            .max_by(|a, b| compare_scores(&reference_score(a, policy), &reference_score(b, policy)))
    }

    /// Small deterministic generator; the narrow value ranges force equal
    /// scores, equal tips and duplicate witnesses.
    struct Lcg(u64);

    impl Lcg {
        fn below(&mut self, bound: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % bound
        }
    }

    /// Scores, the selected branch, every traced score and the runner-up rule
    /// trace match the reference, ties included.
    #[test]
    fn scoring_once_selects_and_traces_like_rescoring_every_comparison() {
        let policies = [
            ConvergencePolicy::default(),
            ConvergencePolicy {
                witness_quorum_senders_per_epoch: 0,
                ..ConvergencePolicy::default()
            },
            ConvergencePolicy {
                witness_quorum_senders_per_epoch: 1,
                witness_quorum_epochs: 2,
                max_witness_override_depth: 2,
                ..ConvergencePolicy::default()
            },
        ];
        let mut rng = Lcg(0x3804);
        for case in 0..3_000 {
            let policy = &policies[case % policies.len()];
            let candidates = (0..rng.below(5))
                .map(|index| {
                    let fork_epoch = rng.below(3);
                    BranchCandidate {
                        id: format!("branch-{index}"),
                        fork_epoch,
                        tip_epoch: fork_epoch + rng.below(3),
                        tip_priority: if rng.below(2) == 0 {
                            CommitOrderingPriority::Ordinary
                        } else {
                            CommitOrderingPriority::Privileged
                        },
                        tip_committer: vec![u8::try_from(rng.below(2)).unwrap()],
                        tip_digest: [u8::try_from(rng.below(2)).unwrap(); 32],
                        app_witnesses: (0..rng.below(5))
                            .map(|_| AppWitness {
                                epoch: rng.below(2),
                                sender: vec![u8::try_from(rng.below(3)).unwrap()],
                            })
                            .collect(),
                    }
                })
                .collect::<Vec<_>>();
            // Input order is not branch-id order, so the two orders differ.
            let mut candidates = candidates;
            candidates.reverse();
            let pass_base_epoch = rng.below(8);
            let eligible = |candidate: &&BranchCandidate| {
                is_branch_eligible(pass_base_epoch, candidate, policy)
            };

            for candidate in &candidates {
                assert_eq!(candidate.score(policy), reference_score(candidate, policy));
            }
            let expected = reference_best(candidates.iter().filter(eligible), policy);
            assert_eq!(
                select_canonical_branch(pass_base_epoch, &candidates, policy).map(|b| &b.id),
                expected.map(|b| &b.id),
                "case {case}"
            );

            let trace = select_canonical_branch_traced(pass_base_epoch, &candidates, policy);
            assert_eq!(trace.selected_branch_id.as_ref(), expected.map(|b| &b.id));
            for evaluation in &trace.candidates {
                let candidate = candidates
                    .iter()
                    .find(|candidate| candidate.id == evaluation.branch_id)
                    .unwrap();
                assert_eq!(evaluation.score, reference_score(candidate, policy));
            }
            let mut by_id = candidates.iter().collect::<Vec<_>>();
            by_id.sort_by(|a, b| a.id.cmp(&b.id));
            let expected_rules = expected
                .and_then(|winner| {
                    reference_best(
                        by_id
                            .into_iter()
                            .filter(eligible)
                            .filter(|candidate| candidate.id != winner.id),
                        policy,
                    )
                    .map(|other| (winner, other))
                })
                .map(|(winner, other)| {
                    build_rule_trace(
                        &reference_score(winner, policy),
                        &reference_score(other, policy),
                        &winner.id,
                        &other.id,
                    )
                })
                .unwrap_or_default();
            assert_eq!(trace.rule_trace, expected_rules, "case {case}");
        }
    }

    fn candidate(
        id: &str,
        fork_epoch: u64,
        tip_epoch: u64,
        tip_priority: CommitOrderingPriority,
        committer: u8,
        digest: u8,
        app_witnesses: Vec<AppWitness>,
    ) -> BranchCandidate {
        BranchCandidate {
            id: id.to_owned(),
            fork_epoch,
            tip_epoch,
            tip_priority,
            tip_committer: vec![committer],
            tip_digest: [digest; 32],
            app_witnesses,
        }
    }

    #[test]
    fn convergence_policy_validate_enforces_witness_override_bound() {
        let valid_strict = ConvergencePolicy {
            max_rewind_commits: 5,
            max_witness_override_depth: 4,
            ..ConvergencePolicy::default()
        };
        assert_eq!(valid_strict.validate(), Ok(()));

        let valid_equal = ConvergencePolicy {
            max_rewind_commits: 5,
            max_witness_override_depth: 5,
            ..ConvergencePolicy::default()
        };
        assert_eq!(valid_equal.validate(), Ok(()));

        let invalid = ConvergencePolicy {
            max_rewind_commits: 5,
            max_witness_override_depth: 6,
            ..ConvergencePolicy::default()
        };
        assert_eq!(
            invalid.validate(),
            Err(ConvergencePolicyError::WitnessOverrideExceedsRewind {
                max_witness_override_depth: 6,
                max_rewind_commits: 5,
            })
        );
    }

    #[test]
    fn is_branch_eligible_enforces_exact_rewind_horizon_boundary() {
        let policy = ConvergencePolicy::default();
        let at_fork = |fork_epoch| {
            candidate(
                "b",
                fork_epoch,
                10,
                CommitOrderingPriority::Ordinary,
                1,
                1,
                Vec::new(),
            )
        };
        assert!(is_branch_eligible(10, &at_fork(12), &policy));
        assert!(is_branch_eligible(10, &at_fork(6), &policy));
        assert!(is_branch_eligible(10, &at_fork(5), &policy));
        assert!(!is_branch_eligible(10, &at_fork(4), &policy));
    }

    #[test]
    fn tip_priority_str_returns_stable_audit_labels() {
        assert_eq!(
            tip_priority_str(CommitOrderingPriority::Ordinary),
            "ordinary"
        );
        assert_eq!(
            tip_priority_str(CommitOrderingPriority::Privileged),
            "privileged"
        );
    }

    #[test]
    fn select_canonical_branch_traced_records_rejections_losers_and_decisive_rule() {
        let policy = ConvergencePolicy::default();
        let witnesses_unsorted = vec![
            AppWitness {
                epoch: 9,
                sender: vec![0x02],
            },
            AppWitness {
                epoch: 8,
                sender: vec![0x01],
            },
        ];
        // Input deliberately not sorted by branch id; winner and runner_up tie on the
        // first three rules and differ on tip_priority, tip_committer, and tip_digest.
        let candidates = vec![
            candidate(
                "winner",
                8,
                9,
                CommitOrderingPriority::Privileged,
                0x02,
                0x02,
                witnesses_unsorted.clone(),
            ),
            candidate(
                "stale",
                4,
                12,
                CommitOrderingPriority::Privileged,
                0x00,
                0x00,
                Vec::new(),
            ),
            candidate(
                "runner_up",
                8,
                9,
                CommitOrderingPriority::Ordinary,
                0x01,
                0x01,
                witnesses_unsorted,
            ),
        ];

        let trace = select_canonical_branch_traced(10, &candidates, &policy);
        assert_eq!(trace.selected_branch_id.as_deref(), Some("winner"));
        assert_eq!(trace.losing_branch_ids, vec!["runner_up", "stale"]);

        let eval_ids: Vec<&str> = trace
            .candidates
            .iter()
            .map(|c| c.branch_id.as_str())
            .collect();
        assert_eq!(eval_ids, vec!["runner_up", "stale", "winner"]);
        assert!(trace.candidates[0].eligible);
        assert!(trace.candidates[0].rejection_reasons.is_empty());
        assert!(!trace.candidates[1].eligible);
        assert_eq!(
            trace.candidates[1].rejection_reasons,
            vec!["beyond_rewind_horizon"]
        );
        assert!(trace.candidates[2].eligible);
        assert!(trace.candidates[2].rejection_reasons.is_empty());
        assert_eq!(
            trace.candidates[2].app_witnesses,
            vec![
                AppWitness {
                    epoch: 8,
                    sender: vec![0x01],
                },
                AppWitness {
                    epoch: 9,
                    sender: vec![0x02],
                },
            ]
        );

        let rule = |name, winner_value: &str, other_value: &str, decisive| RuleEvaluation {
            rule_name: name,
            winner_branch_id: "winner".to_owned(),
            other_branch_id: "runner_up".to_owned(),
            winner_value: winner_value.to_owned(),
            other_value: other_value.to_owned(),
            decisive,
        };
        assert_eq!(
            trace.rule_trace,
            vec![
                rule("effective_commit_depth", "1", "1", false),
                rule("witness_quorum_met", "false", "false", false),
                rule("app_witness_score", "2", "2", false),
                rule("tip_priority", "privileged", "ordinary", true),
                rule("tip_committer", "02", "01", false),
                rule(
                    "tip_digest",
                    &hex::encode([0x02; 32]),
                    &hex::encode([0x01; 32]),
                    false
                ),
            ]
        );

        let all_ineligible = select_canonical_branch_traced(20, &candidates, &policy);
        assert_eq!(all_ineligible.selected_branch_id, None);
        assert!(all_ineligible.rule_trace.is_empty());
        assert_eq!(
            all_ineligible.losing_branch_ids,
            vec!["runner_up", "stale", "winner"]
        );
    }

    /// A branch of a pass that replayed from epoch 1: one letter per commit,
    /// the last one also ranks the tip, and the epochs at which a witness
    /// quorum voted.
    fn replayed(path: &str, quorum_epochs: &[u64]) -> (BranchCandidate, Vec<String>) {
        let witnesses = quorum_epochs
            .iter()
            .flat_map(|&epoch| {
                b"ab".map(|sender| AppWitness {
                    epoch,
                    sender: vec![sender],
                })
            })
            .collect();
        let tip = *path.as_bytes().last().unwrap();
        (
            candidate(
                path,
                1,
                1 + path.len() as u64,
                CommitOrderingPriority::Ordinary,
                tip,
                tip,
                witnesses,
            ),
            path.chars().map(String::from).collect(),
        )
    }

    /// The trace of a pass at tip epoch 1, checked in both input orders.
    fn settle(branches: &[(BranchCandidate, Vec<String>)]) -> BranchSelectionTrace {
        let mut paths: Vec<(&BranchCandidate, &[String])> = branches
            .iter()
            .map(|(branch, commits)| (branch, commits.as_slice()))
            .collect();
        let policy = ConvergencePolicy::default();
        let trace = select_latest_split_first(1, &paths, &policy);
        paths.reverse();
        assert_eq!(select_latest_split_first(1, &paths, &policy), trace);
        trace
    }

    fn depths(trace: &BranchSelectionTrace) -> Vec<(&str, u64, u64)> {
        trace
            .candidates
            .iter()
            .map(|candidate| {
                (
                    candidate.branch_id.as_str(),
                    candidate.score.valid_commit_depth,
                    candidate.score.effective_commit_depth,
                )
            })
            .collect()
    }

    #[test]
    fn votes_on_a_shared_commit_count_for_no_branch() {
        // Both late branches carry the quorum of their shared commit at epoch
        // 2; only the short one has a quorum of its own at epoch 3.
        let trace = settle(&[
            replayed("r", &[]),
            replayed("ts", &[2, 3]),
            replayed("tlm", &[2]),
        ]);
        assert_eq!(trace.selected_branch_id.as_deref(), Some("ts"));
        assert_eq!(trace.losing_branch_ids, ["r", "tlm"]);
        // "tlm" lost at the split at epoch 2; "ts" went on to beat "r" at
        // epoch 1, where its shared commit and votes are its own.
        assert_eq!(depths(&trace), [("r", 1, 1), ("tlm", 2, 2), ("ts", 2, 3)]);
        assert!(trace.candidates.iter().all(|c| c.fork_epoch == 1));
        assert_eq!(trace.candidates[1].app_witnesses.len(), 2);
        assert_eq!(trace.rule_trace.len(), 6);
        assert!(trace.rule_trace[0].decisive);
        assert_eq!(trace.rule_trace[0].winner_branch_id, "ts");
        assert_eq!(trace.rule_trace[0].other_branch_id, "r");
    }

    #[test]
    fn every_branch_of_a_split_is_compared_there_and_no_other() {
        // Two splits at epoch 2 with three and two branches, below one at
        // epoch 1. Lower letters win ties.
        let trace = settle(&[
            replayed("bx", &[]),
            replayed("by", &[]),
            replayed("bw", &[]),
            replayed("cz", &[]),
            replayed("cv", &[]),
            replayed("a", &[]),
        ]);
        assert_eq!(trace.selected_branch_id.as_deref(), Some("cv"));
        assert_eq!(
            depths(&trace),
            [
                ("a", 1, 1),
                ("bw", 2, 2),
                ("bx", 1, 1),
                ("by", 1, 1),
                ("cv", 2, 2),
                ("cz", 1, 1),
            ]
        );
        assert_eq!(trace.rule_trace[0].other_branch_id, "bw");
    }

    #[test]
    fn a_branch_that_ends_at_a_split_loses_to_one_that_goes_on() {
        let trace = settle(&[replayed("t", &[2]), replayed("ts", &[2])]);
        assert_eq!(trace.selected_branch_id.as_deref(), Some("ts"));
        assert_eq!(depths(&trace), [("t", 0, 0), ("ts", 1, 1)]);
    }

    #[test]
    fn a_branch_outside_the_horizon_takes_part_in_no_split() {
        let (mut stale, commits) = replayed("tsu", &[]);
        stale.fork_epoch = 0;
        let fresh = replayed("ts", &[]);
        let paths = [(&stale, commits.as_slice()), (&fresh.0, fresh.1.as_slice())];
        let policy = ConvergencePolicy::default();
        let trace = select_latest_split_first(6, &paths, &policy);
        assert_eq!(trace.selected_branch_id.as_deref(), Some("ts"));
        assert_eq!(trace.losing_branch_ids, ["tsu"]);
        assert!(trace.rule_trace.is_empty());

        let none = select_latest_split_first(7, &paths, &policy);
        assert_eq!(none.selected_branch_id, None);
        assert_eq!(none.losing_branch_ids, ["ts", "tsu"]);
    }
}
