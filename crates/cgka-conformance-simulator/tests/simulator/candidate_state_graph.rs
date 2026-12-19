use cgka_conformance_simulator::convergence::{
    AppWitness, BranchCandidate, ConvergencePolicy, is_branch_eligible, select_canonical_branch,
    select_canonical_branch_traced,
};
use cgka_traits::CommitOrderingPriority;

fn policy(max_rewind_commits: u64, witness_quorum_senders_per_epoch: usize) -> ConvergencePolicy {
    ConvergencePolicy {
        max_rewind_commits,
        witness_quorum_senders_per_epoch,
        witness_quorum_epochs: 2,
        max_witness_override_depth: 2,
    }
}

fn branch(
    id: &str,
    fork_epoch: u64,
    tip_epoch: u64,
    committer: u8,
    digest: u8,
    app_witnesses: Vec<AppWitness>,
) -> BranchCandidate {
    BranchCandidate {
        id: id.into(),
        fork_epoch,
        tip_epoch,
        tip_priority: CommitOrderingPriority::Ordinary,
        tip_committer: vec![committer],
        tip_digest: [digest; 32],
        app_witnesses,
    }
}

fn witness(epoch: u64, sender: &str) -> AppWitness {
    AppWitness {
        epoch,
        sender: sender.as_bytes().to_vec(),
    }
}

#[test]
fn equal_depth_fork_uses_app_witnesses_before_digest_tiebreak() {
    let policy = policy(5, 10);
    let heavily_witnessed = branch(
        "heavily-witnessed",
        1,
        3,
        b'a',
        0xff,
        vec![
            witness(2, "alice"),
            witness(2, "bob"),
            witness(2, "bob"),
            witness(3, "carol"),
        ],
    );
    let lower_digest = branch("lower-digest", 1, 3, b'a', 0x00, vec![witness(2, "alice")]);

    let candidates = [heavily_witnessed.clone(), lower_digest];
    let winner = select_canonical_branch(3, &candidates, &policy).expect("one branch should win");

    assert_eq!(winner.id, heavily_witnessed.id);
    assert_eq!(heavily_witnessed.score(&policy).valid_commit_depth, 2);
    assert_eq!(heavily_witnessed.score(&policy).app_witness_score, 3);
}

fn live_branch_with_quorum() -> BranchCandidate {
    branch(
        "live",
        1,
        4,
        b'a',
        0xff,
        vec![
            witness(2, "alice"),
            witness(2, "bob"),
            witness(2, "carol"),
            witness(3, "alice"),
            witness(3, "bob"),
            witness(3, "carol"),
        ],
    )
}

#[test]
fn witness_quorum_can_override_small_commit_depth_lead() {
    let policy = policy(5, 3);
    let live_branch = live_branch_with_quorum();
    let withheld_branch = branch("withheld", 1, 6, b'a', 0x00, vec![witness(2, "mallory")]);
    let candidates = [live_branch.clone(), withheld_branch];

    let winner = select_canonical_branch(6, &candidates, &policy).expect("one branch should win");

    assert_eq!(winner.id, live_branch.id);
    assert!(live_branch.score(&policy).witness_quorum_met);
}

#[test]
fn witness_quorum_does_not_override_large_commit_depth_lead() {
    let policy = policy(8, 3);
    let live_branch = live_branch_with_quorum();
    let much_longer_branch = branch("much-longer", 1, 7, b'a', 0x00, vec![]);
    let candidates = [live_branch, much_longer_branch.clone()];

    let winner = select_canonical_branch(7, &candidates, &policy).expect("one branch should win");

    assert_eq!(winner.id, much_longer_branch.id);
}

#[test]
fn app_witnesses_count_distinct_senders_per_epoch() {
    let policy = policy(5, 2);
    let branch = branch(
        "witnessed",
        1,
        3,
        b'a',
        0x01,
        vec![
            witness(2, "alice"),
            witness(2, "alice"),
            witness(2, "bob"),
            witness(2, "carol"),
            witness(3, "alice"),
            witness(3, "bob"),
        ],
    );

    assert_eq!(branch.score(&policy).app_witness_score, 4);
    assert!(branch.score(&policy).witness_quorum_met);
}

#[test]
fn stale_branch_is_ineligible_beyond_rewind_horizon() {
    let policy = policy(5, 10);
    let stale = branch("stale", 4, 7, b'a', 0x00, vec![witness(5, "alice")]);
    let fresh = branch("fresh", 6, 8, b'a', 0xff, vec![]);
    let candidates = [stale.clone(), fresh.clone()];

    assert!(!is_branch_eligible(10, &stale, &policy));
    assert!(is_branch_eligible(10, &fresh, &policy));
    let winner =
        select_canonical_branch(10, &candidates, &policy).expect("fresh branch should win");
    assert_eq!(winner.id, fresh.id);
}

#[test]
fn digest_tiebreak_picks_lower_digest_after_commit_and_witness_ties() {
    let policy = policy(5, 10);
    let higher_digest = branch("higher-digest", 1, 3, b'a', 0xff, vec![witness(2, "alice")]);
    let lower_digest = branch("lower-digest", 1, 3, b'a', 0x00, vec![witness(2, "alice")]);
    let candidates = [higher_digest, lower_digest.clone()];

    let winner = select_canonical_branch(3, &candidates, &policy).expect("one branch should win");

    assert_eq!(winner.id, lower_digest.id);
}

#[test]
fn app_witness_score_beats_priority_after_depth_and_quorum_ties() {
    let policy = policy(5, 10);
    let witnessed_ordinary = branch(
        "witnessed-ordinary",
        1,
        3,
        b'z',
        0xff,
        vec![witness(2, "alice"), witness(2, "bob")],
    );
    let unwitnessed_privileged = BranchCandidate {
        tip_priority: CommitOrderingPriority::Privileged,
        ..branch("unwitnessed-privileged", 1, 3, b'a', 0x00, vec![])
    };
    let witnessed_score = witnessed_ordinary.score(&policy);
    let privileged_score = unwitnessed_privileged.score(&policy);
    let candidates = [witnessed_ordinary.clone(), unwitnessed_privileged];

    assert_eq!(witnessed_score.effective_commit_depth, 2);
    assert_eq!(
        witnessed_score.effective_commit_depth,
        privileged_score.effective_commit_depth
    );
    assert!(!witnessed_score.witness_quorum_met);
    assert!(!privileged_score.witness_quorum_met);
    assert_eq!(witnessed_score.app_witness_score, 2);
    assert_eq!(privileged_score.app_witness_score, 0);

    let winner = select_canonical_branch(3, &candidates, &policy).expect("one branch should win");
    assert_eq!(winner.id, witnessed_ordinary.id);
}

#[test]
fn privileged_tiebreak_beats_digest_after_depth_and_witness_ties() {
    let policy = policy(5, 10);
    let ordinary_lower_digest = branch("ordinary", 1, 3, b'a', 0x00, vec![witness(2, "alice")]);
    let privileged_higher_digest = BranchCandidate {
        tip_priority: CommitOrderingPriority::Privileged,
        ..branch("privileged", 1, 3, b'z', 0xff, vec![witness(2, "alice")])
    };
    let candidates = [ordinary_lower_digest, privileged_higher_digest.clone()];

    let winner = select_canonical_branch(3, &candidates, &policy).expect("one branch should win");

    assert_eq!(winner.id, privileged_higher_digest.id);
}

#[test]
fn committer_tiebreak_beats_digest_after_priority_tie() {
    let policy = policy(5, 10);
    let higher_committer_lower_digest = branch(
        "higher-committer",
        1,
        3,
        b'z',
        0x00,
        vec![witness(2, "alice")],
    );
    let lower_committer_higher_digest = branch(
        "lower-committer",
        1,
        3,
        b'a',
        0xff,
        vec![witness(2, "alice")],
    );
    let candidates = [
        higher_committer_lower_digest,
        lower_committer_higher_digest.clone(),
    ];

    let winner = select_canonical_branch(3, &candidates, &policy).expect("one branch should win");

    assert_eq!(winner.id, lower_committer_higher_digest.id);
}

#[test]
fn traced_selection_records_decisive_rule_candidates_and_losers() {
    let policy = ConvergencePolicy::default();
    // Two eligible branches differing only in commit depth: the deeper branch
    // wins, decided by the first rule (effective_commit_depth). A third branch
    // forks too far back and is ineligible.
    let deeper = branch("deeper", 4, 7, b'a', 0x11, vec![]);
    let shallower = branch("shallower", 6, 7, b'a', 0x22, vec![]);
    let too_old = branch("too-old", 0, 7, b'a', 0x33, vec![]);

    let candidates = [deeper, shallower, too_old];
    let trace = select_canonical_branch_traced(7, &candidates, &policy);

    // The selection matches the untraced selector.
    assert_eq!(
        trace.selected_branch_id.as_deref(),
        select_canonical_branch(7, &candidates, &policy).map(|b| b.id.as_str())
    );
    assert_eq!(trace.selected_branch_id.as_deref(), Some("deeper"));

    // Every candidate is captured with eligibility; the far-back fork is out.
    assert_eq!(trace.candidates.len(), 3);
    let too_old_eval = trace
        .candidates
        .iter()
        .find(|c| c.branch_id == "too-old")
        .unwrap();
    assert!(!too_old_eval.eligible);
    assert!(
        too_old_eval
            .rejection_reasons
            .contains(&"beyond_rewind_horizon".to_string())
    );

    // Losing branches exclude the winner.
    assert!(trace.losing_branch_ids.contains(&"shallower".to_string()));
    assert!(trace.losing_branch_ids.contains(&"too-old".to_string()));
    assert!(!trace.losing_branch_ids.contains(&"deeper".to_string()));

    // The rule trace records every rule and marks exactly the decisive one.
    let decisive: Vec<_> = trace.rule_trace.iter().filter(|r| r.decisive).collect();
    assert_eq!(decisive.len(), 1, "exactly one decisive rule");
    assert_eq!(decisive[0].rule_name, "effective_commit_depth");
    assert_eq!(decisive[0].winner_branch_id, "deeper");
    assert_eq!(decisive[0].other_branch_id, "shallower");
    // All six adopted comparison rules are present. Raw commit depth remains
    // diagnostic data, but is necessarily tied once effective depth and
    // witness-quorum status tie, so it is not a separate selector step.
    assert_eq!(
        trace
            .rule_trace
            .iter()
            .map(|rule| rule.rule_name)
            .collect::<Vec<_>>(),
        vec![
            "effective_commit_depth",
            "witness_quorum_met",
            "app_witness_score",
            "tip_priority",
            "tip_committer",
            "tip_digest",
        ]
    );
}
