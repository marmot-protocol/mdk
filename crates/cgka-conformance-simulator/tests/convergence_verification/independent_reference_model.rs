use std::collections::{BTreeMap, BTreeSet};

use cgka_conformance_simulator::canonicalization::{
    CanonicalizationInput, CanonicalizationPolicy, CanonicalizationState, DeferredMessageReason,
    MaterializedCandidate, PeeledMessage, PeeledMessageKind, canonicalize,
};
use cgka_conformance_simulator::convergence::{
    AppWitness, BranchCandidate, ConvergencePolicy, select_canonical_branch,
};
use cgka_conformance_simulator::policy_cases::parse_policy_cases;
use cgka_conformance_simulator::reference_convergence::{
    ReferenceAppMessage, ReferenceCandidate, ReferenceCommit, ReferenceDisposition, ReferenceInput,
    ReferencePolicy, ReferencePriority, ReferenceProposal, ReferenceWitness, WitnessMode, evaluate,
    select,
};
use cgka_traits::engine::CommitOrderingPriority;
use proptest::prelude::*;
use proptest::test_runner::{RngAlgorithm, RngSeed};

const POLICY_CASES_JSON: &str = include_str!("../../../../formal/tamarin/policy_cases.json");

fn ref_priority(value: CommitOrderingPriority) -> ReferencePriority {
    match value {
        CommitOrderingPriority::Privileged => ReferencePriority::Privileged,
        CommitOrderingPriority::Ordinary => ReferencePriority::Ordinary,
    }
}

fn reference_candidate(value: &BranchCandidate) -> ReferenceCandidate {
    ReferenceCandidate {
        id: value.id.clone(),
        fork_epoch: value.fork_epoch,
        tip_epoch: value.tip_epoch,
        tip_priority: ref_priority(value.tip_priority),
        tip_committer: value.tip_committer.clone(),
        tip_digest: value.tip_digest,
        app_witnesses: value
            .app_witnesses
            .iter()
            .map(|witness| ReferenceWitness {
                epoch: witness.epoch,
                sender: witness.sender.clone(),
            })
            .collect(),
    }
}

fn reference_policy(value: &ConvergencePolicy) -> ReferencePolicy {
    ReferencePolicy {
        max_rewind_commits: value.max_rewind_commits,
        witness_quorum_senders_per_epoch: value.witness_quorum_senders_per_epoch,
        witness_quorum_epochs: value.witness_quorum_epochs,
        max_witness_override_depth: value.max_witness_override_depth,
        app_message_past_epoch_limit: 5,
    }
}

#[test]
fn independent_source_has_no_production_model_import() {
    let source = include_str!("../../src/reference_convergence.rs");
    for forbidden in [
        "cgka_engine",
        "canonicalization",
        "crate::convergence",
        "crate::{convergence",
    ] {
        assert!(
            !source.contains(forbidden),
            "reference model must stay independent of {forbidden}"
        );
    }
}

#[test]
fn independent_reference_matches_production_selector_policy_corpus() {
    for case in parse_policy_cases(POLICY_CASES_JSON) {
        let policy = ConvergencePolicy::from(&case.policy);
        let production: Vec<BranchCandidate> = case
            .branches
            .iter()
            .map(|branch| branch.to_candidate())
            .collect();
        let reference: Vec<ReferenceCandidate> =
            production.iter().map(reference_candidate).collect();
        let reference_refs: Vec<&ReferenceCandidate> = reference.iter().collect();

        let production_winner =
            select_canonical_branch(case.current_tip_epoch, &production, &policy).unwrap();
        let reference_winner = select(
            case.current_tip_epoch,
            &reference_refs,
            &reference_policy(&policy),
        )
        .unwrap();
        assert_eq!(reference_winner.id, production_winner.id, "{}", case.name);
        assert_eq!(reference_winner.id, case.expected.branch, "{}", case.name);
    }
}

fn candidate(id: &str, fork_epoch: u64, tip_epoch: u64, digest: u8) -> BranchCandidate {
    BranchCandidate {
        id: id.into(),
        fork_epoch,
        tip_epoch,
        tip_priority: CommitOrderingPriority::Ordinary,
        tip_committer: b"alice".to_vec(),
        tip_digest: [digest; 32],
        app_witnesses: Vec::new(),
    }
}

fn proposal(id: &str, branch_id: &str, source_epoch: u64) -> PeeledMessage {
    PeeledMessage {
        message_id: id.into(),
        group_id: "group".into(),
        sender: b"alice".to_vec(),
        source_epoch,
        kind: PeeledMessageKind::Proposal {
            branch_id: branch_id.into(),
        },
    }
}

fn canonical_input(
    candidates: Vec<MaterializedCandidate>,
    messages: Vec<PeeledMessage>,
) -> CanonicalizationInput {
    CanonicalizationInput {
        state: CanonicalizationState {
            current_tip_epoch: 3,
            pass_base_epoch: 3,
            retained_anchor_epoch: 1,
            last_convergence_relevant_input_ms: 0,
            seen_message_ids: BTreeSet::new(),
        },
        candidates,
        pending_messages: messages,
        policy: CanonicalizationPolicy::default(),
        now_ms: 5_000,
    }
}

fn commit_at_tip(message: &str, branch: &str) -> ReferenceCommit {
    ReferenceCommit {
        message_id: message.into(),
        branch_id: branch.into(),
        parent_branch_id: Some("parent".into()),
        sender: b"alice".to_vec(),
        source_epoch: 3,
        fork_epoch: 1,
        resulting_epoch: 4,
        tip_priority: ReferencePriority::Ordinary,
        tip_digest: [4; 32],
        consumed_proposal_ids: Vec::new(),
        authenticated: true,
        authorized: true,
    }
}

fn reference_at_tip(commits: Vec<ReferenceCommit>) -> ReferenceInput {
    ReferenceInput {
        current_tip_epoch: 3,
        pass_base_epoch: 3,
        retained_anchor_epoch: 1,
        candidates: vec![reference_candidate(&candidate("parent", 1, 3, 0))],
        commits,
        proposals: Vec::new(),
        app_messages: Vec::new(),
        policy: ReferencePolicy::default(),
        witness_mode: WitnessMode::Enabled,
    }
}

#[test]
fn dependency_closure_multi_proposal_and_expiry_match_production_canonicalizer() {
    // Production gets the branch that the commit leads to; the reference model
    // builds it from the commit itself.
    let production = canonicalize(canonical_input(
        vec![MaterializedCandidate {
            branch: candidate("tip", 1, 4, 4),
            commit_message_ids: vec!["commit-4".into()],
            consumed_proposal_ids: vec!["proposal-a".into(), "proposal-b".into()],
        }],
        vec![
            proposal("proposal-a", "tip", 3),
            proposal("proposal-b", "tip", 3),
            proposal("expired", "tip", 2),
        ],
    ));

    let mut commit = commit_at_tip("commit-4", "tip");
    commit.consumed_proposal_ids = vec!["proposal-a".into(), "proposal-b".into()];
    let mut input = reference_at_tip(vec![commit]);
    input.proposals = [("proposal-a", 3), ("proposal-b", 3), ("expired", 2)]
        .into_iter()
        .map(|(id, source_epoch)| ReferenceProposal {
            message_id: id.into(),
            branch_id: "parent".into(),
            source_epoch,
            authenticated: true,
            authorized: true,
        })
        .collect();
    let reference = evaluate(&input);

    assert_eq!(reference.selected_branch_id, production.selected_branch_id);
    assert_eq!(reference.accepted_commit_path, production.accepted_commits);
    assert_eq!(
        production.accepted_proposals,
        vec!["proposal-a", "proposal-b"]
    );
    assert_eq!(
        reference.dispositions["proposal-a"],
        ReferenceDisposition::Accepted
    );
    assert_eq!(
        reference.dispositions["proposal-b"],
        ReferenceDisposition::Accepted
    );
    assert_eq!(
        reference.dispositions["expired"],
        ReferenceDisposition::DeferredAwaitingCommit
    );
    assert!(production.deferred_messages.iter().any(|entry| {
        entry.message_id == "expired"
            && entry.reason == DeferredMessageReason::AwaitingCanonicalCommit
    }));
}

#[test]
fn unselected_pass_application_disposition_matches_production_canonicalizer() {
    let production = canonicalize(canonical_input(
        Vec::new(),
        vec![PeeledMessage {
            message_id: "at-tip-app".into(),
            group_id: "group".into(),
            sender: b"alice".to_vec(),
            source_epoch: 3,
            kind: PeeledMessageKind::AppMessage {
                epoch: 3,
                decrypts_on_branches: Vec::new(),
                decrypted_payload_ref: None,
                already_delivered: false,
            },
        }],
    ));
    let mut reference_input = ReferenceInput {
        current_tip_epoch: 0,
        pass_base_epoch: 0,
        retained_anchor_epoch: 0,
        candidates: Vec::new(),
        commits: Vec::new(),
        proposals: Vec::new(),
        app_messages: Vec::new(),
        policy: ReferencePolicy::default(),
        witness_mode: WitnessMode::Enabled,
    };
    assert!(evaluate(&reference_input).dispositions.is_empty());

    reference_input.current_tip_epoch = 3;
    reference_input.pass_base_epoch = 3;
    reference_input.retained_anchor_epoch = 1;
    reference_input.app_messages.push(ReferenceAppMessage {
        message_id: "at-tip-app".into(),
        sender: b"alice".to_vec(),
        epoch: 3,
        decrypts_on_branches: Vec::new(),
        authenticated: true,
        authorized: true,
    });
    let reference = evaluate(&reference_input);
    assert_eq!(reference.selected_branch_id, None);
    assert_eq!(
        reference.dispositions,
        BTreeMap::from([(
            "at-tip-app".into(),
            ReferenceDisposition::DeferredNoCanonicalBranchSelected,
        )])
    );
    assert!(production.deferred_messages.iter().any(|entry| {
        entry.message_id == "at-tip-app"
            && entry.reason == DeferredMessageReason::NoCanonicalBranchSelected
    }));
}

#[test]
fn a_missing_parent_defers_a_commit_and_an_invalid_shape_drops_it() {
    let mut orphan = commit_at_tip("orphan", "tip");
    orphan.parent_branch_id = Some("absent".into());
    let mut non_advancing = commit_at_tip("non-advancing", "non-advancing-tip");
    non_advancing.resulting_epoch = 3;
    non_advancing.tip_digest = [3; 32];
    let reference = evaluate(&reference_at_tip(vec![
        orphan,
        non_advancing,
        commit_at_tip("duplicate-branch", "parent"),
    ]));

    assert_eq!(
        reference.dispositions["orphan"],
        ReferenceDisposition::DeferredMissingParent
    );
    assert_eq!(
        reference.dispositions["non-advancing"],
        ReferenceDisposition::DroppedInvalidCommit
    );
    assert_eq!(
        reference.dispositions["duplicate-branch"],
        ReferenceDisposition::DroppedInvalidCommit
    );
}

fn arb_witnesses() -> impl Strategy<Value = Vec<AppWitness>> {
    prop::collection::vec((0u64..6, 0u8..4), 0..8).prop_map(|items| {
        items
            .into_iter()
            .map(|(epoch, sender)| AppWitness {
                epoch,
                sender: vec![sender],
            })
            .collect()
    })
}

proptest! {
    // This differential property stays beside the bounded reference corpus so
    // model/production conversion helpers have one owner. Unlike general
    // simulator invariants, it does not drive the engine harness.
    #![proptest_config(ProptestConfig {
        cases: 256,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(0x4d34_5245_464d_4f44),
        ..ProptestConfig::default()
    })]

    #[test]
    fn small_shrinkable_selector_inputs_match_independent_model(
        current_tip in 0u64..9,
        fork_a in 0u64..6,
        fork_b in 0u64..6,
        depth_a in 1u64..5,
        depth_b in 1u64..5,
        privileged_a in any::<bool>(),
        privileged_b in any::<bool>(),
        committer_a in 0u8..4,
        committer_b in 0u8..4,
        witnesses_a in arb_witnesses(),
        witnesses_b in arb_witnesses(),
        max_rewind in 0u64..7,
        quorum_senders in 1usize..4,
        quorum_epochs in 1usize..3,
        boost in 0u64..3,
    ) {
        let policy = ConvergencePolicy {
            max_rewind_commits: max_rewind.max(boost),
            witness_quorum_senders_per_epoch: quorum_senders,
            witness_quorum_epochs: quorum_epochs,
            max_witness_override_depth: boost,
        };
        let candidates = vec![
            BranchCandidate {
                id: "a".into(), fork_epoch: fork_a, tip_epoch: fork_a + depth_a,
                tip_priority: if privileged_a { CommitOrderingPriority::Privileged } else { CommitOrderingPriority::Ordinary },
                tip_committer: vec![committer_a], tip_digest: [0; 32], app_witnesses: witnesses_a,
            },
            BranchCandidate {
                id: "b".into(), fork_epoch: fork_b, tip_epoch: fork_b + depth_b,
                tip_priority: if privileged_b { CommitOrderingPriority::Privileged } else { CommitOrderingPriority::Ordinary },
                tip_committer: vec![committer_b], tip_digest: [1; 32], app_witnesses: witnesses_b,
            },
        ];
        let reference: Vec<ReferenceCandidate> = candidates.iter().map(reference_candidate).collect();
        let reference_refs: Vec<&ReferenceCandidate> = reference.iter().collect();
        let production = select_canonical_branch(current_tip, &candidates, &policy).map(|c| c.id.as_str());
        let model = select(current_tip, &reference_refs, &reference_policy(&policy)).map(|c| c.id.as_str());
        prop_assert!(
            model == production,
            "selector drift at current_tip={}, policy={:?}, candidates={:?}",
            current_tip,
            policy,
            candidates
        );
    }
}

/// One commit of a generated tree; its parent is an earlier commit or the root.
#[derive(Clone, Debug)]
struct TreeCommit {
    parent: Option<usize>,
    epoch: u64,
    privileged: bool,
    committer: u8,
    /// Who sent an application at this commit's epoch, on this commit's branch.
    voters: Vec<u8>,
}

const TREE_ROOT_EPOCH: u64 = 1;

fn commit_tree() -> impl Strategy<Value = Vec<TreeCommit>> {
    prop::collection::vec(
        (
            any::<prop::sample::Index>(),
            any::<bool>(),
            0u8..3,
            prop::collection::vec(0u8..3, 0..4),
        ),
        1..10,
    )
    .prop_map(|shapes| {
        let mut tree: Vec<TreeCommit> = Vec::new();
        for (parent, privileged, committer, voters) in shapes {
            let parent = parent.index(tree.len() + 1).checked_sub(1);
            tree.push(TreeCommit {
                parent,
                epoch: parent.map_or(TREE_ROOT_EPOCH, |parent| tree[parent].epoch) + 1,
                privileged,
                committer,
                voters,
            });
        }
        tree
    })
}

/// The commits after `start` up to `tip`, or `None` if `tip` is not past it.
fn path_from(tree: &[TreeCommit], start: Option<usize>, tip: usize) -> Option<Vec<usize>> {
    let mut path = Vec::new();
    let mut next = Some(tip);
    while next != start {
        let commit = next?;
        path.push(commit);
        next = tree[commit].parent;
    }
    path.reverse();
    (!path.is_empty()).then_some(path)
}

fn commit_id(commit: usize) -> String {
    format!("commit-{commit}")
}

fn branch_id(tip: usize) -> String {
    format!("branch-{tip}")
}

/// The selected branch, and the depth and witness score each branch last had.
type Settled = (Option<String>, BTreeMap<String, (u64, usize)>);

/// What a member that replays from `start` selects, by the production
/// canonicalizer and by the reference model.
fn settled_from(tree: &[TreeCommit], start: Option<usize>) -> (Settled, Settled) {
    let start_epoch = start.map_or(TREE_ROOT_EPOCH, |start| tree[start].epoch);
    let paths: Vec<Vec<usize>> = (0..tree.len())
        .filter_map(|tip| path_from(tree, start, tip))
        .collect();
    let votes = || {
        tree.iter().enumerate().flat_map(|(at, commit)| {
            let decrypts_on: Vec<String> = paths
                .iter()
                .filter(|path| path.contains(&at))
                .map(|path| branch_id(*path.last().unwrap()))
                .collect();
            commit.voters.iter().enumerate().map(move |(index, voter)| {
                (
                    format!("vote-{at}-{index}"),
                    vec![*voter],
                    commit.epoch,
                    decrypts_on.clone(),
                )
            })
        })
    };

    let candidates = paths
        .iter()
        .map(|path| {
            let tip = *path.last().unwrap();
            MaterializedCandidate {
                branch: BranchCandidate {
                    tip_priority: if tree[tip].privileged {
                        CommitOrderingPriority::Privileged
                    } else {
                        CommitOrderingPriority::Ordinary
                    },
                    tip_committer: vec![tree[tip].committer],
                    ..candidate(&branch_id(tip), start_epoch, tree[tip].epoch, tip as u8)
                },
                commit_message_ids: path.iter().copied().map(commit_id).collect(),
                consumed_proposal_ids: Vec::new(),
            }
        })
        .collect();
    let messages = votes()
        .map(
            |(message_id, sender, epoch, decrypts_on_branches)| PeeledMessage {
                message_id,
                group_id: "group".into(),
                sender,
                source_epoch: epoch,
                kind: PeeledMessageKind::AppMessage {
                    epoch,
                    decrypts_on_branches,
                    decrypted_payload_ref: None,
                    already_delivered: false,
                },
            },
        )
        .collect();
    let mut production = canonical_input(candidates, messages);
    production.state.current_tip_epoch = start_epoch;
    production.state.pass_base_epoch = start_epoch;

    let reference = ReferenceInput {
        current_tip_epoch: start_epoch,
        pass_base_epoch: start_epoch,
        retained_anchor_epoch: TREE_ROOT_EPOCH,
        candidates: Vec::new(),
        commits: paths
            .iter()
            .map(|path| {
                let tip = *path.last().unwrap();
                ReferenceCommit {
                    parent_branch_id: path.iter().rev().nth(1).copied().map(branch_id),
                    sender: vec![tree[tip].committer],
                    source_epoch: tree[tip].epoch - 1,
                    fork_epoch: start_epoch,
                    resulting_epoch: tree[tip].epoch,
                    tip_priority: if tree[tip].privileged {
                        ReferencePriority::Privileged
                    } else {
                        ReferencePriority::Ordinary
                    },
                    tip_digest: [tip as u8; 32],
                    ..commit_at_tip(&commit_id(tip), &branch_id(tip))
                }
            })
            .collect(),
        proposals: Vec::new(),
        app_messages: votes()
            .map(
                |(message_id, sender, epoch, decrypts_on_branches)| ReferenceAppMessage {
                    message_id,
                    sender,
                    epoch,
                    decrypts_on_branches,
                    authenticated: true,
                    authorized: true,
                },
            )
            .collect(),
        policy: ReferencePolicy::default(),
        witness_mode: WitnessMode::Enabled,
    };
    let production = canonicalize(production);
    let reference = evaluate(&reference);
    (
        (
            production.selected_branch_id,
            production
                .selection_trace
                .expect("a pass over branches leaves a trace")
                .candidates
                .into_iter()
                .map(|candidate| {
                    let score = candidate.score;
                    (
                        candidate.branch_id,
                        (score.effective_commit_depth, score.app_witness_score),
                    )
                })
                .collect(),
        ),
        (
            reference.selected_branch_id,
            reference
                .scores
                .into_iter()
                .map(|(id, score)| (id, (score.effective_commit_depth, score.app_witness_score)))
                .collect(),
        ),
    )
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 2_048,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(0x4d34_5127_464f_524b),
        ..ProptestConfig::default()
    })]

    /// Members with the same commits settle alike wherever their replay starts
    /// (mdk#5127): at the root, or at any state the selected branch passes
    /// through, as for a member that joined there. Each answer also matches
    /// the reference model, and is at most the witness boost shorter than the
    /// longest branch.
    #[test]
    fn nested_forks_settle_alike_from_every_replay_start(tree in commit_tree()) {
        let (production, reference) = settled_from(&tree, None);
        prop_assert_eq!(&production, &reference);
        let production = production.0;
        let winner = (0..tree.len())
            .find(|tip| Some(branch_id(*tip)) == production)
            .expect("a pass with a commit selects a branch");
        let longest = tree.iter().map(|commit| commit.epoch).max().unwrap();
        prop_assert!(
            longest - tree[winner].epoch <= ConvergencePolicy::default().max_witness_override_depth
        );

        let mut start = tree[winner].parent;
        while let Some(joined_at) = start {
            let (production_there, reference_there) = settled_from(&tree, start);
            prop_assert_eq!(&production_there, &reference_there, "from {}", joined_at);
            prop_assert_eq!(&production_there.0, &production, "from {}", joined_at);
            start = tree[joined_at].parent;
        }
    }
}

/// After a tip fall the pass base lies above the tip. Eligibility and
/// application expiry follow the base.
#[test]
fn a_fallen_tip_brings_neither_a_branch_nor_an_application_back() {
    for (pass_base_epoch, selected, expired) in [(7, Some("old"), false), (8, None, true)] {
        let mut input = canonical_input(
            vec![MaterializedCandidate {
                branch: candidate("old", 2, 9, 1),
                commit_message_ids: vec!["old-commit".into()],
                consumed_proposal_ids: Vec::new(),
            }],
            vec![PeeledMessage {
                message_id: "app".into(),
                group_id: "group".into(),
                sender: b"alice".to_vec(),
                source_epoch: 2,
                kind: PeeledMessageKind::AppMessage {
                    epoch: 2,
                    decrypts_on_branches: vec!["old".into()],
                    decrypted_payload_ref: None,
                    already_delivered: false,
                },
            }],
        );
        input.state.current_tip_epoch = 7;
        input.state.pass_base_epoch = pass_base_epoch;
        let production = canonicalize(input);
        let reference = evaluate(&ReferenceInput {
            current_tip_epoch: 7,
            pass_base_epoch,
            retained_anchor_epoch: 1,
            candidates: vec![reference_candidate(&candidate("old", 2, 9, 1))],
            commits: Vec::new(),
            proposals: Vec::new(),
            app_messages: vec![ReferenceAppMessage {
                message_id: "app".into(),
                sender: b"alice".to_vec(),
                epoch: 2,
                decrypts_on_branches: vec!["old".into()],
                authenticated: true,
                authorized: true,
            }],
            policy: ReferencePolicy::default(),
            witness_mode: WitnessMode::Enabled,
        });
        assert_eq!(production.selected_branch_id.as_deref(), selected);
        assert_eq!(reference.selected_branch_id.as_deref(), selected);
        assert_eq!(
            production.invalidated_app_messages.len(),
            usize::from(expired)
        );
        assert_eq!(
            reference.dispositions.get("app")
                == Some(&ReferenceDisposition::InvalidatedBeyondAppRetention),
            expired
        );
    }
}

#[test]
fn witness_mode_is_a_first_class_input_not_a_policy_rewrite() {
    let apps = [("a", "alice"), ("b", "bob")]
        .into_iter()
        .map(|(id, sender)| ReferenceAppMessage {
            message_id: id.into(),
            sender: sender.as_bytes().to_vec(),
            epoch: 2,
            decrypts_on_branches: vec!["online".into()],
            authenticated: true,
            authorized: true,
        })
        .collect();
    let base = ReferenceInput {
        current_tip_epoch: 3,
        pass_base_epoch: 3,
        retained_anchor_epoch: 1,
        candidates: vec![
            reference_candidate(&candidate("online", 1, 2, 0xff)),
            reference_candidate(&candidate("withheld", 1, 3, 0x00)),
        ],
        commits: Vec::new(),
        proposals: Vec::new(),
        app_messages: apps,
        policy: ReferencePolicy::default(),
        witness_mode: WitnessMode::Enabled,
    };
    let enabled = evaluate(&base);
    let disabled = evaluate(&ReferenceInput {
        witness_mode: WitnessMode::Disabled,
        ..base
    });
    assert_eq!(enabled.selected_branch_id.as_deref(), Some("online"));
    assert_eq!(disabled.selected_branch_id.as_deref(), Some("withheld"));
}
