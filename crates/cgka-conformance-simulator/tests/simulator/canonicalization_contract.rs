use std::collections::BTreeSet;

use cgka_conformance_simulator::canonicalization::{
    AlreadySeen, CanonicalizationInput, CanonicalizationPolicy, CanonicalizationState,
    ConvergenceStatus, DeferredMessage, DeferredMessageReason, DroppedMessage,
    DroppedMessageReason, InvalidatedAppMessage, InvalidatedAppMessageReason,
    MaterializedCandidate, MessageKind, PeeledMessage, PeeledMessageKind, canonicalize,
};
use cgka_conformance_simulator::convergence::{BranchCandidate, ConvergencePolicy};
use cgka_traits::engine::CommitOrderingPriority;

/// A branch whose commits and proposals a test does not look at.
fn branch(id: &str, fork_epoch: u64, tip_epoch: u64, digest_byte: u8) -> MaterializedCandidate {
    MaterializedCandidate {
        branch: BranchCandidate {
            id: id.into(),
            fork_epoch,
            tip_epoch,
            tip_priority: CommitOrderingPriority::Ordinary,
            tip_committer: b"alice".to_vec(),
            tip_digest: [digest_byte; 32],
            app_witnesses: vec![],
        },
        commit_message_ids: vec![],
        consumed_proposal_ids: vec![],
    }
}

fn policy() -> CanonicalizationPolicy {
    CanonicalizationPolicy {
        convergence: ConvergencePolicy {
            max_rewind_commits: 5,
            witness_quorum_senders_per_epoch: 2,
            witness_quorum_epochs: 1,
            max_witness_override_depth: 1,
        },
        app_message_past_epoch_limit: 5,
        settlement_quiescence_ms: 1_000,
        max_convergence_pass_ms: 5_000,
    }
}

fn state(current_tip_epoch: u64, retained_anchor_epoch: u64) -> CanonicalizationState {
    CanonicalizationState {
        current_tip_epoch,
        pass_base_epoch: current_tip_epoch,
        retained_anchor_epoch,
        last_convergence_relevant_input_ms: 0,
        seen_message_ids: BTreeSet::new(),
    }
}

fn input(
    pending_messages: Vec<PeeledMessage>,
    candidates: Vec<MaterializedCandidate>,
) -> CanonicalizationInput {
    CanonicalizationInput {
        state: state(3, 1),
        candidates,
        pending_messages,
        policy: policy(),
        now_ms: 2_000,
    }
}

fn deferred(id: &str, kind: MessageKind, reason: DeferredMessageReason) -> DeferredMessage {
    DeferredMessage {
        message_id: id.into(),
        kind,
        reason,
    }
}

fn dropped(id: &str, kind: MessageKind, reason: DroppedMessageReason) -> DroppedMessage {
    DroppedMessage {
        message_id: id.into(),
        kind,
        reason,
        rejection_category: None,
    }
}

fn materialized(
    branch: MaterializedCandidate,
    commits: &[&str],
    proposals: &[&str],
) -> MaterializedCandidate {
    MaterializedCandidate {
        commit_message_ids: super::labels(commits),
        consumed_proposal_ids: super::labels(proposals),
        ..branch
    }
}

fn proposal(id: &str, branch_id: &str) -> PeeledMessage {
    PeeledMessage {
        message_id: id.into(),
        group_id: "group".into(),
        sender: b"alice".to_vec(),
        source_epoch: 2,
        kind: PeeledMessageKind::Proposal {
            branch_id: branch_id.into(),
        },
    }
}

fn app_message(
    id: &str,
    sender: &str,
    epoch: u64,
    decrypts_on_branches: &[&str],
    payload_ref: Option<&str>,
) -> PeeledMessage {
    PeeledMessage {
        message_id: id.into(),
        group_id: "group".into(),
        sender: sender.as_bytes().to_vec(),
        source_epoch: epoch,
        kind: PeeledMessageKind::AppMessage {
            epoch,
            decrypts_on_branches: super::labels(decrypts_on_branches),
            decrypted_payload_ref: payload_ref.map(str::to_owned),
            already_delivered: false,
        },
    }
}

#[test]
fn same_pending_set_in_different_orders_yields_same_result() {
    let branches = vec![branch("live", 1, 3, 0xff), branch("quiet", 1, 3, 0x00)];
    let app_a = app_message("app-a", "alice", 2, &["live"], Some("payload-a"));
    let app_b = app_message("app-b", "bob", 2, &["live"], Some("payload-b"));

    let forward = canonicalize(input(vec![app_a.clone(), app_b.clone()], branches.clone()));
    let reversed = canonicalize(input(vec![app_b, app_a], branches));

    assert_eq!(forward, reversed);
    assert_eq!(forward.selected_branch_id.as_deref(), Some("live"));
    assert_eq!(
        forward.accepted_app_messages,
        vec!["app-a".to_string(), "app-b".to_string()]
    );
}

#[test]
fn shared_history_messages_do_not_witness_a_post_fork_branch() {
    let branches = vec![
        branch("live", 10, 11, 0xff),
        branch("withheld", 10, 12, 0x00),
    ];
    let result = canonicalize(input(
        vec![
            // These messages decrypt on both descendants but belong to the
            // shared trunk. They must not give either branch quorum.
            app_message("trunk-a", "alice", 10, &["live", "withheld"], None),
            app_message("trunk-b", "bob", 10, &["live", "withheld"], None),
            // Actual post-fork use gives only the live branch quorum. Its
            // effective depth ties the deeper withheld branch, then the
            // quorum rule selects live. Before #964 the trunk messages also
            // gave withheld a boost, so it won at effective depth three.
            app_message("live-a", "alice", 11, &["live"], None),
            app_message("live-b", "bob", 11, &["live"], None),
        ],
        branches,
    ));

    assert_eq!(result.selected_branch_id.as_deref(), Some("live"));
    assert_eq!(result.selected_tip, Some(11));
}

#[test]
fn duplicate_proposal_and_app_message_return_already_seen() {
    let result = canonicalize(input(
        vec![
            proposal("proposal-1", "live"),
            proposal("proposal-1", "live"),
            app_message("app-1", "alice", 2, &["live"], Some("payload-1")),
            app_message("app-1", "alice", 2, &["live"], Some("payload-1")),
        ],
        vec![branch("live", 1, 3, 0x00)],
    ));

    assert_eq!(
        result.already_seen,
        vec![
            AlreadySeen {
                message_id: "app-1".into(),
                kind: MessageKind::AppMessage,
            },
            AlreadySeen {
                message_id: "proposal-1".into(),
                kind: MessageKind::Proposal,
            },
        ]
    );
}

fn losing_branch_application() -> CanonicalizationInput {
    input(
        vec![app_message(
            "losing-app",
            "mallory",
            2,
            &["losing"],
            Some("stored-payload"),
        )],
        vec![branch("live", 1, 3, 0x00), branch("losing", 1, 2, 0xff)],
    )
}

/// The losing branch is inside the rewind horizon, so a later pass holding
/// deeper evidence can still adopt it. The application that rode it is parked
/// with that branch's commits rather than withdrawn.
#[test]
fn app_message_on_a_losing_but_eligible_branch_is_parked_for_revival() {
    let result = canonicalize(losing_branch_application());

    assert_eq!(result.selected_branch_id.as_deref(), Some("live"));
    assert_eq!(result.invalidated_app_messages, vec![]);
    assert_eq!(
        result.deferred_messages,
        vec![deferred(
            "losing-app",
            MessageKind::AppMessage,
            DeferredMessageReason::NonSelectedEligibleBranch
        )]
    );
}

/// The branch forks below the retained anchor, so nothing can revisit it. The
/// withdrawal is final and carries the stored payload reference the app layer
/// needs to tombstone the row.
#[test]
fn losing_branch_app_message_is_invalidated_with_payload_ref() {
    let result = canonicalize(CanonicalizationInput {
        // The anchor has moved past both forks, so the rival branch can no
        // longer be materialized from retained state.
        state: state(3, 2),
        ..losing_branch_application()
    });

    assert_eq!(result.selected_branch_id.as_deref(), Some("live"));
    assert_eq!(
        result.invalidated_app_messages,
        vec![InvalidatedAppMessage {
            message_id: "losing-app".into(),
            epoch: 2,
            reason: InvalidatedAppMessageReason::LosingBranch,
            decrypted_payload_ref: Some("stored-payload".into()),
        }]
    );
}

#[test]
fn proposals_are_accepted_only_when_consumed_by_canonical_commits() {
    let result = canonicalize(input(
        vec![
            proposal("accepted-proposal-a", "live"),
            proposal("accepted-proposal-b", "live"),
            proposal("pending-proposal", "live"),
            proposal("losing-proposal", "losing"),
        ],
        vec![
            materialized(
                branch("live", 1, 4, 0x00),
                &["live-commit"],
                &["accepted-proposal-a", "accepted-proposal-b"],
            ),
            materialized(
                branch("losing", 1, 4, 0xff),
                &["losing-commit"],
                &["losing-proposal"],
            ),
        ],
    ));

    assert_eq!(result.selected_branch_id.as_deref(), Some("live"));
    assert_eq!(result.accepted_commits, vec!["live-commit"]);
    assert_eq!(
        result.accepted_proposals,
        vec!["accepted-proposal-a", "accepted-proposal-b"]
    );
    assert!(result.dropped_messages.is_empty());
    assert_eq!(
        result.deferred_messages,
        vec![
            deferred(
                "losing-commit",
                MessageKind::Commit,
                DeferredMessageReason::NonSelectedEligibleBranch
            ),
            deferred(
                "losing-proposal",
                MessageKind::Proposal,
                DeferredMessageReason::NonSelectedEligibleBranch
            ),
            deferred(
                "pending-proposal",
                MessageKind::Proposal,
                DeferredMessageReason::AwaitingCanonicalCommit
            ),
        ]
    );
}

#[test]
fn proposal_below_retained_anchor_expires_instead_of_witnessing_selection() {
    let expired = proposal("expired-proposal", "live");
    let mut canonicalization = input(vec![expired], vec![branch("live", 3, 4, 0x00)]);
    canonicalization.state = state(4, 3);

    let result = canonicalize(canonicalization);

    assert!(result.accepted_proposals.is_empty());
    assert_eq!(
        result.dropped_messages,
        vec![dropped(
            "expired-proposal",
            MessageKind::Proposal,
            DroppedMessageReason::BeyondAnchor
        )]
    );
}

#[test]
fn proposal_consumed_only_by_permanently_ineligible_branch_is_dropped() {
    let cases = [
        (
            "beyond rollback horizon",
            1,
            DroppedMessageReason::BeyondRollbackHorizon,
        ),
        (
            "before retained anchor",
            5,
            DroppedMessageReason::BeyondAnchor,
        ),
    ];

    for (case, retained_anchor_epoch, expected_reason) in cases {
        let mut stale_proposal = proposal("stale-proposal", "stale");
        // Keep the proposal itself at-or-after both retained anchors so the
        // disposition is driven by the consuming branch's permanent
        // ineligibility, not the proposal's source epoch alone.
        stale_proposal.source_epoch = 6;
        let mut canonicalization_input = input(
            vec![stale_proposal],
            vec![
                branch("live", 8, 10, 0x00),
                materialized(
                    branch("stale", 4, 7, 0xff),
                    &["stale-commit"],
                    &["stale-proposal"],
                ),
            ],
        );
        canonicalization_input.state = state(10, retained_anchor_epoch);

        let result = canonicalize(canonicalization_input);

        assert_eq!(result.selected_branch_id.as_deref(), Some("live"), "{case}");
        assert_eq!(
            result.dropped_messages,
            vec![
                dropped("stale-commit", MessageKind::Commit, expected_reason),
                dropped("stale-proposal", MessageKind::Proposal, expected_reason),
            ],
            "{case}"
        );
        assert!(result.deferred_messages.is_empty(), "{case}");
    }
}

#[test]
fn materialized_candidate_preserves_commit_application_order() {
    let result = canonicalize(input(
        vec![],
        vec![materialized(
            branch("live", 1, 4, 0x00),
            &["z-first-commit", "a-second-commit"],
            &[],
        )],
    ));

    assert_eq!(
        result.accepted_commits,
        vec!["z-first-commit".to_string(), "a-second-commit".to_string()]
    );
}

#[test]
fn app_message_beyond_mls_past_epoch_limit_is_invalidated() {
    let mut input = input(
        vec![app_message("expired-app", "alice", 2, &["live"], None)],
        vec![branch("live", 1, 8, 0x00)],
    );
    input.state = state(8, input.state.retained_anchor_epoch);

    let result = canonicalize(input);

    assert_eq!(
        result.invalidated_app_messages,
        vec![InvalidatedAppMessage {
            message_id: "expired-app".into(),
            epoch: 2,
            reason: InvalidatedAppMessageReason::BeyondAppRetention,
            decrypted_payload_ref: None,
        }]
    );
}

#[test]
fn a_pass_that_selects_no_branch_keeps_only_epoch_verdicts_terminal() {
    let mut input = input(
        vec![
            app_message("below-anchor-app", "alice", 2, &[], None),
            app_message("expired-app", "alice", 4, &[], None),
            app_message("at-tip-app", "alice", 10, &[], None),
            app_message("future-app", "alice", 11, &[], None),
        ],
        vec![materialized(
            branch("stale", 4, 7, 0xff),
            &["stale-commit"],
            &[],
        )],
    );
    input.state = state(10, 3);

    let result = canonicalize(input);

    assert_eq!(result.selected_branch_id, None);
    assert_eq!(result.convergence_status, ConvergenceStatus::Settled);
    assert_eq!(
        result.invalidated_app_messages,
        vec![
            InvalidatedAppMessage {
                message_id: "below-anchor-app".into(),
                epoch: 2,
                reason: InvalidatedAppMessageReason::BeyondAnchor,
                decrypted_payload_ref: None,
            },
            InvalidatedAppMessage {
                message_id: "expired-app".into(),
                epoch: 4,
                reason: InvalidatedAppMessageReason::BeyondAppRetention,
                decrypted_payload_ref: None,
            },
        ]
    );
    assert_eq!(
        result.dropped_messages,
        vec![dropped(
            "stale-commit",
            MessageKind::Commit,
            DroppedMessageReason::BeyondRollbackHorizon
        )]
    );
    assert_eq!(
        result.deferred_messages,
        vec![
            deferred(
                "at-tip-app",
                MessageKind::AppMessage,
                DeferredMessageReason::NoCanonicalBranchSelected
            ),
            deferred(
                "future-app",
                MessageKind::AppMessage,
                DeferredMessageReason::FutureEpoch
            ),
        ]
    );
}

#[test]
fn quiescence_with_no_input_is_settled() {
    let mut input = input(vec![], vec![branch("live", 1, 3, 0x00)]);
    input.now_ms = 5_000; // window definitely closed

    let result = canonicalize(input);

    assert_eq!(
        result.convergence_status,
        ConvergenceStatus::Settled,
        "quiesced + nothing pending = Settled"
    );
}
