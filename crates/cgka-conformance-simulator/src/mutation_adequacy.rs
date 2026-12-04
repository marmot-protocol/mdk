//! Deterministic semantic mutation sentinels for the convergence contract.
//!
//! Each sentinel pairs real production behavior (`cgka_engine::convergence`
//! selectors, `EngineHarnessSubject` outbound acknowledgement state, or the
//! executable Stateright `LifecycleModel`) against a single-rule semantic
//! mutant over a minimal input and checks that the adopted observation
//! differs. Production code is never compiled with a mutation feature; a
//! standalone scheduled `cargo-mutants` workflow is defined in
//! `.github/workflows/sanitizers-nightly.yml` (not yet cited as active
//! assurance evidence until verified green).

use cgka_engine::convergence::{
    AppWitness, BranchCandidate, ConvergencePolicy, is_branch_eligible, select_canonical_branch,
};
use cgka_traits::engine::CommitOrderingPriority;
use cgka_traits::group::ProtocolProfile;
use serde::{Deserialize, Serialize};

use crate::lifecycle_model::{
    LifecycleActionKind, LifecycleModel, LifecycleMutation, LifecycleState, PassPhase,
};
use crate::reference_convergence::{
    ReferenceCandidate, ReferencePolicy, ReferencePriority, ReferenceWitness, select,
};
use crate::{
    ConvergenceSubject, EngineHarnessSubject, HarnessStorageMode, SubjectCreateGroup,
    SubjectOutboundOutcome,
};

macro_rules! semantic_mutations {
    ($( $variant:ident => $id:literal ),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum SemanticMutation {
            $( $variant, )+
        }

        impl SemanticMutation {
            /// Complete catalog generated from the same declaration as the enum.
            pub const ALL: &'static [Self] = &[
                $( Self::$variant, )+
            ];

            pub const fn id(self) -> &'static str {
                match self {
                    $( Self::$variant => $id, )+
                }
            }
        }
    };
}

semantic_mutations! {
    SelectorComparisonOrder => "selector_comparison_order",
    WitnessSenderEpochDeduplication => "witness_sender_epoch_deduplication",
    AppWitnessAdmissionRemoval => "app_witness_admission_removal",
    CutoffBoundaryAdmission => "cutoff_boundary_admission",
    FrozenMemberPersistence => "frozen_member_persistence",
    SchedulerDeadlineRearm => "scheduler_deadline_rearm",
    PublicationAcknowledgement => "publication_acknowledgement",
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationSentinelResult {
    pub mutation: SemanticMutation,
    pub baseline_observation: String,
    pub mutant_observation: String,
}

impl MutationSentinelResult {
    pub fn killed(&self) -> bool {
        self.baseline_observation != self.mutant_observation
    }
}

pub async fn run_all_mutation_sentinels() -> Vec<MutationSentinelResult> {
    let mut results = Vec::with_capacity(SemanticMutation::ALL.len());
    for mutation in SemanticMutation::ALL.iter().copied() {
        results.push(run_mutation_sentinel(mutation).await);
    }
    results
}

pub async fn run_mutation_sentinel(mutation: SemanticMutation) -> MutationSentinelResult {
    let (baseline_observation, mutant_observation) = match mutation {
        SemanticMutation::SelectorComparisonOrder => selector_order_sentinel(),
        SemanticMutation::WitnessSenderEpochDeduplication => witness_dedup_sentinel(),
        SemanticMutation::AppWitnessAdmissionRemoval => witness_admission_sentinel(),
        SemanticMutation::CutoffBoundaryAdmission => cutoff_sentinel(),
        SemanticMutation::FrozenMemberPersistence => frozen_persistence_sentinel(),
        SemanticMutation::SchedulerDeadlineRearm => scheduler_rearm_sentinel(),
        SemanticMutation::PublicationAcknowledgement => publication_ack_sentinel().await,
    };
    MutationSentinelResult {
        mutation,
        baseline_observation,
        mutant_observation,
    }
}

fn prod_candidate(id: &str, depth: u64, digest: u8) -> BranchCandidate {
    BranchCandidate {
        id: id.into(),
        fork_epoch: 1,
        tip_epoch: 1 + depth,
        tip_priority: CommitOrderingPriority::Ordinary,
        tip_committer: b"alice".to_vec(),
        tip_digest: [digest; 32],
        app_witnesses: Vec::new(),
    }
}

fn to_reference_policy(policy: &ConvergencePolicy) -> ReferencePolicy {
    ReferencePolicy {
        witness_quorum_senders_per_epoch: policy.witness_quorum_senders_per_epoch,
        witness_quorum_epochs: policy.witness_quorum_epochs,
        max_witness_override_depth: policy.max_witness_override_depth,
        max_rewind_commits: policy.max_rewind_commits,
        ..ReferencePolicy::default()
    }
}

fn to_reference_candidate(candidate: &BranchCandidate) -> ReferenceCandidate {
    ReferenceCandidate {
        id: candidate.id.clone(),
        fork_epoch: candidate.fork_epoch,
        tip_epoch: candidate.tip_epoch,
        tip_priority: match candidate.tip_priority {
            CommitOrderingPriority::Privileged => ReferencePriority::Privileged,
            CommitOrderingPriority::Ordinary => ReferencePriority::Ordinary,
        },
        tip_committer: candidate.tip_committer.clone(),
        tip_digest: candidate.tip_digest,
        app_witnesses: candidate
            .app_witnesses
            .iter()
            .map(|witness| ReferenceWitness {
                epoch: witness.epoch,
                sender: witness.sender.clone(),
            })
            .collect(),
    }
}

fn selected_prod(candidates: &[BranchCandidate], policy: &ConvergencePolicy) -> String {
    select_canonical_branch(6, candidates, policy)
        .map(|candidate| candidate.id.clone())
        .unwrap_or_else(|| "none".into())
}

fn selected_ref(candidates: &[ReferenceCandidate], policy: &ReferencePolicy) -> String {
    let refs: Vec<&ReferenceCandidate> = candidates.iter().collect();
    select(6, &refs, policy)
        .map(|candidate| candidate.id.clone())
        .unwrap_or_else(|| "none".into())
}

fn baseline_selected_matching_reference(
    candidates: &[BranchCandidate],
    policy: &ConvergencePolicy,
    context: &str,
) -> String {
    let baseline = selected_prod(candidates, policy);
    let ref_policy = to_reference_policy(policy);
    let ref_candidates: Vec<ReferenceCandidate> =
        candidates.iter().map(to_reference_candidate).collect();
    assert_eq!(
        baseline,
        selected_ref(&ref_candidates, &ref_policy),
        "{context}"
    );
    baseline
}

fn selector_order_sentinel() -> (String, String) {
    let policy = ConvergencePolicy {
        witness_quorum_senders_per_epoch: 2,
        witness_quorum_epochs: 1,
        max_witness_override_depth: 1,
        ..ConvergencePolicy::default()
    };
    let mut witnessed = prod_candidate("witnessed", 1, 0xff);
    witnessed.app_witnesses = vec![
        AppWitness {
            epoch: 2,
            sender: b"alice".to_vec(),
        },
        AppWitness {
            epoch: 2,
            sender: b"bob".to_vec(),
        },
    ];
    let deeper = prod_candidate("deeper", 2, 0x00);
    let candidates = vec![witnessed, deeper];
    let baseline = baseline_selected_matching_reference(
        &candidates,
        &policy,
        "production selector must match reference selector on witnessed vs deeper fork",
    );

    let mutant = candidates
        .iter()
        .max_by(|a, b| {
            let score_a = a.score(&policy);
            let score_b = b.score(&policy);
            // Mutant: raw valid commit depth incorrectly precedes effective depth.
            score_a
                .valid_commit_depth
                .cmp(&score_b.valid_commit_depth)
                .then_with(|| {
                    score_a
                        .effective_commit_depth
                        .cmp(&score_b.effective_commit_depth)
                })
                .then_with(|| score_a.witness_quorum_met.cmp(&score_b.witness_quorum_met))
                .then_with(|| score_a.app_witness_score.cmp(&score_b.app_witness_score))
                .then_with(|| score_b.tip_priority.cmp(&score_a.tip_priority))
                .then_with(|| score_b.tip_committer.cmp(&score_a.tip_committer))
                .then_with(|| score_b.tip_digest.cmp(&score_a.tip_digest))
        })
        .unwrap()
        .id
        .clone();
    (baseline, mutant)
}

fn witness_dedup_sentinel() -> (String, String) {
    let policy = ConvergencePolicy::default();
    let mut repeated = prod_candidate("repeated", 1, 0xff);
    repeated.app_witnesses = vec![
        AppWitness {
            epoch: 2,
            sender: b"alice".to_vec(),
        },
        AppWitness {
            epoch: 2,
            sender: b"alice".to_vec(),
        },
    ];
    let deeper = prod_candidate("deeper", 2, 0x00);
    let baseline = baseline_selected_matching_reference(
        &[repeated.clone(), deeper.clone()],
        &policy,
        "production selector must match reference selector on duplicate witness sender",
    );

    // Mutant: counts raw witness messages instead of distinct (epoch, sender) pairs.
    let mutant_quorum = repeated.app_witnesses.len()
        >= policy.witness_quorum_senders_per_epoch * policy.witness_quorum_epochs;
    let mutant = if mutant_quorum {
        repeated.id
    } else {
        deeper.id
    };
    (baseline, mutant)
}

fn witness_admission_sentinel() -> (String, String) {
    let policy = ConvergencePolicy::default();
    let mut witnessed = prod_candidate("witnessed", 1, 0xff);
    witnessed.app_witnesses = vec![
        AppWitness {
            epoch: 2,
            sender: b"alice".to_vec(),
        },
        AppWitness {
            epoch: 2,
            sender: b"bob".to_vec(),
        },
    ];
    let deeper = prod_candidate("deeper", 2, 0x00);
    let baseline = baseline_selected_matching_reference(
        &[witnessed.clone(), deeper.clone()],
        &policy,
        "production selector must match reference selector when app witnesses break the tie",
    );

    // Mutant: disables app witness admission on the real production selector.
    witnessed.app_witnesses.clear();
    let mutant = selected_prod(&[witnessed, deeper], &policy);
    (baseline, mutant)
}

fn cutoff_sentinel() -> (String, String) {
    let policy = ConvergencePolicy::default();
    let boundary = prod_candidate("exact-boundary", 1, 0);
    assert!(
        is_branch_eligible(6, &boundary, &policy),
        "exact max_rewind_commits boundary must remain eligible in cgka-engine"
    );
    let baseline = baseline_selected_matching_reference(
        std::slice::from_ref(&boundary),
        &policy,
        "production cutoff boundary must match reference selector",
    );

    // Mutant: strict `<` excludes the exact max_rewind_commits boundary.
    let mutant_eligible = 6u64.saturating_sub(boundary.fork_epoch) < policy.max_rewind_commits;
    let mutant = if mutant_eligible {
        boundary.id
    } else {
        "none".into()
    };
    (baseline, mutant)
}

fn frozen_persistence_sentinel() -> (String, String) {
    let model = LifecycleModel {
        fair_after_input_closure: false,
    };
    let state = LifecycleState {
        history_a: 2,
        history_b: 2,
        input_open: false,
        crash_budget: 1,
        ..LifecycleState::default()
    };
    let frozen = model
        .next_state(&state, LifecycleActionKind::FreezePass)
        .unwrap();
    let baseline_crashed = model
        .next_state(&frozen, LifecycleActionKind::Crash)
        .unwrap();
    let baseline = model
        .next_state(&baseline_crashed, LifecycleActionKind::Restart)
        .unwrap();
    let mutant_crashed = model
        .next_state_with_mutation(
            &frozen,
            LifecycleActionKind::Crash,
            LifecycleMutation::LoseDurableFrozenRevisionOnCrash,
        )
        .unwrap();
    let mutant = model
        .next_state(&mutant_crashed, LifecycleActionKind::Restart)
        .unwrap();
    (
        format!(
            "phase:{:?}:durable:{:?}:staged:{:?}",
            baseline.phase, baseline.frozen_revision, baseline.staged_revision
        ),
        format!(
            "phase:{:?}:durable:{:?}:staged:{:?}",
            mutant.phase, mutant.frozen_revision, mutant.staged_revision
        ),
    )
}

fn scheduler_rearm_sentinel() -> (String, String) {
    let model = LifecycleModel {
        fair_after_input_closure: false,
    };
    let settled = LifecycleState {
        history_a: 2,
        history_b: 2,
        input_open: true,
        phase: PassPhase::Settled,
        frozen_revision: Some(2),
        staged_revision: Some(2),
        admin_pending: false,
        admin_applied: true,
        ..LifecycleState::default()
    };
    let baseline = model
        .next_state(&settled, LifecycleActionKind::SelfUpdate)
        .expect("new convergence input reopens collection");
    let mutant = model
        .next_state_with_mutation(
            &settled,
            LifecycleActionKind::SelfUpdate,
            LifecycleMutation::SuppressRearmAfterSettlement,
        )
        .expect("mutated transition consumes new input without re-arming");
    (
        format!(
            "phase:{:?}:frozen:{:?}",
            baseline.phase, baseline.frozen_revision
        ),
        format!(
            "phase:{:?}:frozen:{:?}",
            mutant.phase, mutant.frozen_revision
        ),
    )
}

async fn publication_ack_observation(acknowledge: bool) -> String {
    let clients = vec!["alice".to_owned(), "bob".to_owned()];
    let invitees = vec!["bob".to_owned()];
    let initial_admins = vec!["alice".to_owned()];
    let mut subject = EngineHarnessSubject::new(
        &clients,
        ProtocolProfile::Current,
        HarnessStorageMode::InMemorySqlite,
    )
    .expect("engine harness subject");
    subject
        .create_group(SubjectCreateGroup {
            action_id: "mutation-step-0:create_group",
            creator: "alice",
            name: "publication-ack-mutation",
            invitees: &invitees,
            required_features: &[],
            initial_admins: &initial_admins,
            pending: "create",
        })
        .await
        .expect("engine group creation emits publication work");
    let before = subject
        .structural_progress()
        .expect("pending-work observation before acknowledgement")
        .outbound_awaiting_acknowledgement;
    let outbound = subject
        .poll_outbound("alice")
        .expect("engine outbound publication work");
    assert_eq!(before, outbound.len());
    if acknowledge {
        for artifact in outbound {
            subject
                .acknowledge_outbound(
                    "alice",
                    &artifact.outbound_id,
                    SubjectOutboundOutcome::Accepted,
                )
                .await
                .expect("accepted acknowledgement clears engine publication work");
        }
    }
    let after = subject
        .structural_progress()
        .expect("pending-work observation after acknowledgement")
        .outbound_awaiting_acknowledgement;
    format!("pending:{before}->{after}")
}

async fn publication_ack_sentinel() -> (String, String) {
    (
        publication_ack_observation(true).await,
        publication_ack_observation(false).await,
    )
}
