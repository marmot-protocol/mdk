use std::collections::BTreeSet;

use cgka_conformance_simulator::conformance_constant_snapshot;
use cgka_conformance_simulator::policy_contract::{
    ACTIVE_CONVERGENCE_POLICY_ID, ADOPTED_MARMOT_CONVERGENCE_COMMIT, CONSTANT_DECISIONS,
    VersioningRule, future_policy_change_requires_new_required_app_component,
};
use cgka_conformance_simulator::reference_convergence::{
    ReferenceAppMessage, ReferenceCandidate, ReferenceInput, ReferencePolicy, ReferencePriority,
    WitnessMode, evaluate,
};

#[test]
fn adopted_v1_policy_identity_and_values_are_pinned() {
    assert_eq!(
        ADOPTED_MARMOT_CONVERGENCE_COMMIT,
        "1df4aa80485c80d02fe6958338e068f31b11c1a6"
    );
    assert_eq!(
        ACTIVE_CONVERGENCE_POLICY_ID,
        "marmot-convergence-v1-implicit"
    );
    let snapshot = conformance_constant_snapshot();
    assert_eq!(snapshot.schema_version, "1");
    let expected = [
        ("P1.max_rewind_commits", 5),
        ("P2.app_message_past_epoch_limit", 5),
        ("P3.max_past_epochs", 5),
        ("P4.settlement_quiescence_ms", 1_000),
        ("P5.max_convergence_pass_ms", 5_000),
        ("P6.witness_quorum_senders_per_epoch", 2),
        ("P7.witness_quorum_epochs", 1),
        ("P8.max_witness_override_depth", 1),
        ("P9.sender_ratchet_out_of_order_tolerance", 100),
        ("P10.sender_ratchet_maximum_forward_distance", 1_000),
        ("E10.max_candidate_branch_peel_contexts", 8),
        ("E11.foreground_deferred_peel_budget_ms", 250),
        ("E12.max_foreground_deferred_rows", 4),
        ("E13.background_convergence_budget_ms", 500),
    ];
    for (id, value) in expected {
        assert_eq!(snapshot.values[id], value, "{id}");
    }
}

#[test]
fn every_ledger_id_has_one_versioning_decision() {
    let inventory =
        include_str!("../../../../docs/marmot-architecture/convergence-constant-inventory.txt");
    let inventory_ids: BTreeSet<&str> = inventory
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            line.split_once('|')
                .unwrap_or_else(|| panic!("malformed convergence constant inventory row: {line}"))
                .0
                .trim()
        })
        .collect();
    let decision_ids: BTreeSet<&str> = CONSTANT_DECISIONS.iter().map(|entry| entry.id).collect();
    assert_eq!(decision_ids, inventory_ids);
    assert_eq!(decision_ids.len(), CONSTANT_DECISIONS.len());
}

#[test]
fn semantic_or_coupled_change_requires_a_new_required_component() {
    for id in ["P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9", "P10"] {
        assert!(
            future_policy_change_requires_new_required_app_component(&[id]),
            "{id}"
        );
    }
    for id in ["E1", "E8", "E11", "E12", "A1", "A8"] {
        assert!(
            !future_policy_change_requires_new_required_app_component(&[id]),
            "{id}"
        );
        assert_eq!(
            CONSTANT_DECISIONS
                .iter()
                .find(|entry| entry.id == id)
                .unwrap()
                .versioning,
            VersioningRule::OperationalNonInterference
        );
    }
    assert!(
        future_policy_change_requires_new_required_app_component(&["UNCLASSIFIED"]),
        "unknown constants fail closed until they receive a versioning decision"
    );
}

fn candidate(id: &str, depth: u64, digest: u8) -> ReferenceCandidate {
    ReferenceCandidate {
        id: id.into(),
        fork_epoch: 1,
        tip_epoch: 1 + depth,
        tip_priority: ReferencePriority::Ordinary,
        tip_committer: b"alice".to_vec(),
        tip_digest: [digest; 32],
        app_witnesses: Vec::new(),
    }
}

fn closed_input() -> ReferenceInput {
    ReferenceInput {
        current_tip_epoch: 3,
        pass_base_epoch: 3,
        retained_anchor_epoch: 1,
        candidates: vec![candidate("online", 1, 0xff), candidate("deeper", 2, 0x00)],
        commits: Vec::new(),
        proposals: Vec::new(),
        app_messages: vec![
            ReferenceAppMessage {
                message_id: "app-a".into(),
                sender: b"alice".to_vec(),
                epoch: 2,
                decrypts_on_branches: vec!["online".into()],
                authenticated: true,
                authorized: true,
            },
            ReferenceAppMessage {
                message_id: "app-b".into(),
                sender: b"bob".to_vec(),
                epoch: 2,
                decrypts_on_branches: vec!["online".into()],
                authenticated: true,
                authorized: true,
            },
        ],
        policy: ReferencePolicy::default(),
        witness_mode: WitnessMode::Enabled,
    }
}

#[test]
fn scheduler_and_resource_variants_cannot_change_closed_input_settlement() {
    use cgka_conformance_simulator::lifecycle_model::{
        LifecycleActionKind::*, LifecycleModel, LifecycleState, PassPhase,
    };
    let model = LifecycleModel {
        fair_after_input_closure: false,
    };
    for (incremental, interrupt) in [(false, false), (true, false), (true, true)] {
        let mut input = closed_input();
        let mut witnesses = std::mem::take(&mut input.app_messages).into_iter();
        let mut state = LifecycleState::default();
        if incremental {
            state = model.next_state(&state, DeliverHistory).unwrap();
            input
                .app_messages
                .extend(witnesses.by_ref().take(state.history_b.into()));
            assert_eq!(
                evaluate(&input).selected_branch_id.as_deref(),
                Some("deeper")
            );
        }
        state = model.next_state(&state, SelfUpdate).unwrap();
        state = model.next_state(&state, CloseInput).unwrap();
        assert!(model.next_state(&state, FreezePass).is_none());
        if interrupt {
            state = model.next_state(&state, FailResource).unwrap();
            assert!(!state.resource_available);
            assert!(model.next_state(&state, DeliverHistory).is_none());
            assert!(model.next_state(&state, SettlePass).is_none());
            state = model.next_state(&state, RecoverResource).unwrap();
            assert_eq!((state.history_a, state.history_b), (2, 1));
        }
        state = model.next_state(&state, DeliverHistory).unwrap();
        state = model.next_state(&state, FreezePass).unwrap();
        state = model.next_state(&state, SettlePass).unwrap();
        assert_eq!(state.phase, PassPhase::Settled);
        assert!(state.admin_applied && !state.admin_pending);
        let settled = usize::from(state.staged_revision.unwrap());
        input
            .app_messages
            .extend(witnesses.by_ref().take(settled - input.app_messages.len()));
        assert_eq!(input.app_messages.len(), settled);
        assert!(witnesses.next().is_none());
        assert_eq!(
            evaluate(&input).selected_branch_id.as_deref(),
            Some("online")
        );
    }
}

#[test]
fn protocol_decision_record_names_the_adopted_non_guarantee() {
    let record = include_str!("../../PROTOCOL_DECISIONS.md")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(record.contains(ADOPTED_MARMOT_CONVERGENCE_COMMIT));
    assert!(record.contains("no administrative-progress"));
    assert!(record.contains("guarantee while valid selection-relevant input"));
    assert!(record.contains("new required"));
    assert!(record.contains("app component and capability"));
}
