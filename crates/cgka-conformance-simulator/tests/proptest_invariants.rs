//! Generated convergence and lifecycle invariants.
//!
//! Properties:
//! - **(a) True same-id replay**: a TransportMessage delivered twice (via
//!   `bus.inject`) is processed once and the second injection returns
//!   `IngestOutcome::Stale { AlreadySeen }`. Engine state is unchanged.
//! - **(b) Convergence**: undisturbed clients converge on the same epoch
//!   and member set after a sequence of `Send` + `Leave` intents under
//!   any `DeliveryProfile`.
//! - **(c) Rollback**: an upgrade followed by `publish_failed` leaves the
//!   group in the prior `Stable` epoch with the prior `RequiredCapabilities`;
//!   followed by `confirm_published` advances normally. Either way the
//!   engine's reported epoch matches the actual MLS state.
//! - **(d) Event conservation**: canonical scripted scenarios assert exact
//!   app-message delivery counts; the generated properties below focus on
//!   convergence across larger send/leave schedules.
//! - **(e) Candidate graph determinism**: a generated valid candidate set
//!   selects the same canonical branch under multiple enumeration orders.
//! - **(f) Canonicalization dispositions**: generated proposal/app batches
//!   preserve accepted, invalidated, dropped, and already-seen dispositions
//!   under reordered duplicate delivery.
//! - **(g) Canonicalization idempotence**: replaying a batch whose message
//!   ids are already seen produces only already-seen dispositions.
//! - **(h) Quiescence gate**: convergence-relevant input remains Syncing
//!   before the settlement window and becomes Settled after the window closes.
//! - **(i) Capability negotiation**: generated capability matrices either
//!   reject missing required support or report Available / Upgradeable /
//!   Unavailable consistently.
//! - **(j) Group-data publish lifecycle**: generated group-data updates
//!   confirm or roll back projected metadata and leave the group reusable.
//! - **(k) Restart equivalence**: stored convergence input produces the same
//!   result before and after rebuilding an engine over the same storage.

#[path = "support/proptest_support.rs"]
mod proptest_support;

use std::collections::{BTreeMap, BTreeSet, HashSet};

use cgka_conformance_simulator::canonicalization::{
    AlreadySeen, CanonicalizationInput, CanonicalizationPolicy, CanonicalizationState,
    ConvergenceStatus, DeferredMessageReason, DroppedMessageReason, InvalidatedAppMessageReason,
    MaterializedCandidate, MessageKind, OutboundIntent, PeeledMessage, PeeledMessageKind,
    canonicalize_with_materialized_candidates,
};
use cgka_conformance_simulator::convergence::{
    AppWitness, BranchCandidate, ConvergencePolicy, is_branch_eligible, select_canonical_branch,
};
use cgka_conformance_simulator::{
    ClientBuilder, HarnessClient, POST_QUANTUM_CIPHERSUITE, TransportBus,
};
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::provider::is_post_quantum_ciphersuite;
use cgka_traits::app_components::{
    ACCOUNT_DEVICES_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, MAX_LEAVES_PER_ACCOUNT,
    NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
};
use cgka_traits::capabilities::{
    Capability, CapabilityRequirement, Feature, FeatureStatus, RequirementLevel, TransportKind,
};
use cgka_traits::engine::{SendIntent, SendResult};
use cgka_traits::ingest::{IngestOutcome, InputRejectionCategory};
use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::types::{MemberId, MessageId};
use cgka_traits::{CgkaEngine, CommitOrderingPriority, EngineError, GroupStorage};
use proptest::prelude::*;
use proptest_support::{
    ConfirmOutcome, DeliveryProfile, HarnessIntent, confirm_outcome, delivery_profile, intent_seq,
    multi_device_intent_seq,
};

const REACTIONS_PROPOSAL: u16 = 0xF210;
const PROP_FEATURE: Feature = Feature("prop-generated-feature");
const PROP_FEATURE_PROPOSAL: u16 = 0xF211;

#[test]
fn property_test_coverage_matrix_names_each_property_family() {
    use cgka_conformance_simulator::{
        OracleBehavior as Behavior, ScenarioStimulus as Stimulus, property_test_coverage_entries,
    };

    let output = std::process::Command::new(std::env::current_exe().expect("property test binary"))
        .args(["--list", "--format", "terse"])
        .output()
        .expect("list compiled tests");
    assert!(
        output.status.success(),
        "test listing failed: {}",
        output.status
    );
    let listing = String::from_utf8(output.stdout).expect("UTF-8 test names");
    let compiled = listing
        .lines()
        .filter_map(|line| line.strip_suffix(": test"))
        .filter(|name| {
            name.rsplit("::")
                .next()
                .is_some_and(|leaf| leaf.starts_with("prop_"))
        })
        .collect::<BTreeSet<_>>();
    assert!(!compiled.is_empty(), "no property tests discovered");

    let matrix = property_test_coverage_entries();
    let mut entries = BTreeMap::new();
    for row in &matrix {
        let name = row.scenario_name.as_str();
        assert_eq!(row.source, "property_test", "{name}");
        assert!(
            entries.insert(name, row).is_none(),
            "duplicate coverage for {name}"
        );
    }
    assert_eq!(
        entries.keys().copied().collect::<BTreeSet<_>>(),
        compiled,
        "coverage must match compiled properties"
    );

    for (name, stimulus, behavior) in [
        (
            "prop_candidate_graph_selection_is_order_invariant",
            Stimulus::CandidateGraph,
            Behavior::SelectorDeterminism,
        ),
        (
            "prop_canonicalization_dispositions_are_order_invariant",
            Stimulus::CanonicalizationBatch,
            Behavior::CanonicalDisposition,
        ),
        (
            "prop_canonicalization_replay_is_already_seen",
            Stimulus::Replay,
            Behavior::IdempotentReplay,
        ),
        (
            "prop_quiescence_gate_controls_settlement",
            Stimulus::QuiescenceGate,
            Behavior::QuiescenceState,
        ),
        (
            "prop_capability_negotiation_matches_matrix",
            Stimulus::CapabilityMatrix,
            Behavior::CapabilityNegotiation,
        ),
        (
            "prop_convergence_under_intent_sequence",
            Stimulus::AppMessage,
            Behavior::ClientConvergence,
        ),
        (
            "prop_convergence_under_varied_delivery",
            Stimulus::DeliveryProfile,
            Behavior::ClientConvergence,
        ),
        (
            "prop_stored_convergence_restart_equivalence",
            Stimulus::StorageRestart,
            Behavior::RestartEquivalence,
        ),
        (
            "prop_pq_convergence_under_varied_delivery",
            Stimulus::DeliveryProfile,
            Behavior::ClientConvergence,
        ),
        (
            "prop_pq_multi_device_account_devices_convergence",
            Stimulus::RemoveMembers,
            Behavior::ExpectedError,
        ),
        (
            "prop_pq_stored_convergence_restart_equivalence",
            Stimulus::StorageRestart,
            Behavior::RestartEquivalence,
        ),
        (
            "prop_group_data_update_publish_lifecycle",
            Stimulus::GroupDataUpdate,
            Behavior::PublishLifecycleChecked,
        ),
        (
            "prop_true_same_id_replay",
            Stimulus::Replay,
            Behavior::ReplayDeduplication,
        ),
        (
            "prop_upgrade_confirm_or_fail_round_trip",
            Stimulus::PublishLifecycle,
            Behavior::PublishLifecycleChecked,
        ),
    ] {
        let row = entries
            .remove(name)
            .unwrap_or_else(|| panic!("missing or repeated property contract for {name}"));
        assert!(
            row.stimuli.contains(&stimulus),
            "{name} missing {stimulus:?}"
        );
        assert!(
            row.oracle_behaviors.contains(&behavior),
            "{name} missing {behavior:?}"
        );
        if name.starts_with("prop_pq_") {
            assert!(
                row.oracle_behaviors
                    .contains(&Behavior::GroupCiphersuiteObserved),
                "{name} must check the group ciphersuite"
            );
        }
    }
    assert!(
        entries.is_empty(),
        "missing behavior contracts for {:?}",
        entries.keys()
    );
}

fn digest_from_u64(value: u64) -> [u8; 32] {
    let mut digest = [0u8; 32];
    digest[24..].copy_from_slice(&value.to_be_bytes());
    digest
}

fn pad32(name: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    let n = name.len().min(32);
    out[..n].copy_from_slice(&name[..n]);
    out
}

fn registry() -> FeatureRegistry {
    let mut r = FeatureRegistry::new();
    r.register(
        Feature("self-remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(10),
            level: RequirementLevel::Required,
            description: "MIP-03",
        },
    );
    r.register(
        Feature("reactions"),
        CapabilityRequirement {
            requires: Capability::Proposal(REACTIONS_PROPOSAL),
            level: RequirementLevel::Optional,
            description: "test-only",
        },
    );
    r
}

#[derive(Clone, Copy, Debug)]
enum PropCapabilityLevel {
    Required,
    Optional,
    TransportRequired,
}

fn prop_capability_level() -> impl Strategy<Value = PropCapabilityLevel> {
    prop_oneof![
        Just(PropCapabilityLevel::Required),
        Just(PropCapabilityLevel::Optional),
        Just(PropCapabilityLevel::TransportRequired),
    ]
}

fn registry_with_generated_feature(
    level: PropCapabilityLevel,
    supports_feature: bool,
) -> FeatureRegistry {
    let mut r = registry();
    if supports_feature {
        r.register(
            PROP_FEATURE,
            CapabilityRequirement {
                requires: Capability::Proposal(PROP_FEATURE_PROPOSAL),
                level: match level {
                    PropCapabilityLevel::Required => RequirementLevel::Required,
                    PropCapabilityLevel::Optional => RequirementLevel::Optional,
                    PropCapabilityLevel::TransportRequired => RequirementLevel::TransportRequired {
                        transport: TransportKind::Nostr,
                    },
                },
                description: "generated capability property",
            },
        );
    }
    r
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn property_cases(normal: u32, slow: u32) -> ProptestConfig {
    ProptestConfig {
        cases: if cfg!(feature = "conformance-slow") {
            slow
        } else {
            normal
        },
        ..ProptestConfig::default()
    }
}

fn founding_admins(clients: &[HarnessClient], indices: &[usize]) -> Vec<MemberId> {
    indices
        .iter()
        .copied()
        .filter(|index| *index > 0 && *index < clients.len())
        .map(|index| clients[index].member_id())
        .collect()
}

async fn deliver_founding_welcomes(
    clients: &mut [HarnessClient],
    active: usize,
    bus: &TransportBus,
) {
    bus.deliver_all();
    for c in clients.iter_mut().take(active).skip(1) {
        c.tick().await;
    }
    for c in clients.iter_mut() {
        c.drain_events();
    }
}

/// The first active clients found the group. The rest can be invited later.
async fn setup_group(
    active: usize,
    total: usize,
    bus: &TransportBus,
    initial_admin_indices: &[usize],
) -> Vec<HarnessClient> {
    assert!(active >= 2 && active <= total, "need active in 2..=total");
    let mut clients: Vec<HarnessClient> = (0..total)
        .map(|i| {
            ClientBuilder::new(pad32(format!("client-{i}").as_bytes()))
                .registry(registry())
                .attach(bus)
        })
        .collect();
    let initial_admins = founding_admins(&clients[..active], initial_admin_indices);
    let mut invite_kps = Vec::with_capacity(active - 1);
    for c in clients.iter_mut().take(active).skip(1) {
        invite_kps.push(c.fresh_key_package().await);
    }
    // The hyphen keeps generated labels from ever repeating this name.
    let (_gid, pending) = clients[0]
        .create_group_with_admins("prop-group", invite_kps, vec![], initial_admins)
        .await;
    clients[0].confirm(pending).await;
    deliver_founding_welcomes(&mut clients, active, bus).await;
    clients
}

fn prop_assert<T: PartialEq + std::fmt::Debug>(actual: T, expected: T, msg: &str) {
    if actual != expected {
        panic!("invariant violated: {msg} (actual={actual:?} expected={expected:?})");
    }
}

fn ascii_label(max_len: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(b'a'..=b'z', 1..=max_len)
        .prop_map(|bytes| String::from_utf8(bytes).expect("generated ascii label"))
}

fn prop_commit_ordering_priority() -> impl Strategy<Value = CommitOrderingPriority> {
    prop_oneof![
        Just(CommitOrderingPriority::Ordinary),
        Just(CommitOrderingPriority::Privileged),
    ]
}

#[derive(Clone, Debug)]
struct SelectorCandidateShape {
    fork_back: u64,
    tip_delta: u64,
    tip_priority: CommitOrderingPriority,
    digest_rank: u64,
    witnesses: Vec<(u64, u8)>,
}

#[derive(Clone, Debug)]
struct SelectorCase {
    current_tip_epoch: u64,
    policy: ConvergencePolicy,
    candidates: Vec<BranchCandidate>,
}

fn selector_candidate_shape() -> impl Strategy<Value = SelectorCandidateShape> {
    (
        0u64..=10,
        0u64..=6,
        prop_commit_ordering_priority(),
        any::<u16>(),
        prop::collection::vec((0u64..=6, 0u8..=5), 0..=8),
    )
        .prop_map(
            |(fork_back, tip_delta, tip_priority, digest_seed, witnesses)| SelectorCandidateShape {
                fork_back,
                tip_delta,
                tip_priority,
                digest_rank: digest_seed as u64,
                witnesses,
            },
        )
}

fn convergence_policy_strategy() -> impl Strategy<Value = ConvergencePolicy> {
    // `max_witness_override_depth` is bounded by `max_rewind_commits` so generated
    // policies satisfy `ConvergencePolicy::validate` (the witness-override invariant).
    (0u64..=10, 1usize..=4, 1usize..=3).prop_flat_map(
        |(max_rewind_commits, witness_quorum_senders_per_epoch, witness_quorum_epochs)| {
            (0u64..=max_rewind_commits.min(3)).prop_map(move |max_witness_override_depth| {
                ConvergencePolicy {
                    max_rewind_commits,
                    witness_quorum_senders_per_epoch,
                    witness_quorum_epochs,
                    max_witness_override_depth,
                }
            })
        },
    )
}

fn selector_case() -> impl Strategy<Value = SelectorCase> {
    (
        1u64..=20,
        convergence_policy_strategy(),
        prop::collection::vec(selector_candidate_shape(), 1..=6),
    )
        .prop_map(|(current_tip_epoch, policy, shapes)| {
            let candidates = shapes
                .into_iter()
                .enumerate()
                .map(|(index, shape)| {
                    let fork_epoch = current_tip_epoch.saturating_sub(shape.fork_back);
                    let witnesses = shape
                        .witnesses
                        .into_iter()
                        .map(|(epoch_delta, sender)| AppWitness {
                            epoch: fork_epoch.saturating_add(epoch_delta),
                            sender: vec![sender],
                        })
                        .collect();
                    BranchCandidate {
                        id: format!("branch-{index}"),
                        fork_epoch,
                        tip_epoch: fork_epoch.saturating_add(shape.tip_delta),
                        tip_priority: shape.tip_priority,
                        tip_committer: vec![index as u8],
                        // The selector's final modeled tie-breaker is the
                        // branch digest; keep generated digests unique so the
                        // property targets candidate ordering, not hash
                        // collision behavior.
                        tip_digest: digest_from_u64((shape.digest_rank << 16) | index as u64),
                        app_witnesses: witnesses,
                    }
                })
                .collect();
            SelectorCase {
                current_tip_epoch,
                policy,
                candidates,
            }
        })
}

fn selected_branch_id(case: &SelectorCase, candidates: &[BranchCandidate]) -> Option<String> {
    select_canonical_branch(case.current_tip_epoch, candidates, &case.policy)
        .map(|branch| branch.id.clone())
}

fn candidate_orders(candidates: &[BranchCandidate]) -> Vec<Vec<BranchCandidate>> {
    let mut orders = vec![candidates.to_vec()];

    let mut reversed = candidates.to_vec();
    reversed.reverse();
    if !orders.contains(&reversed) {
        orders.push(reversed);
    }

    if candidates.len() > 1 {
        let mut rotated = candidates.to_vec();
        rotated.rotate_left(1);
        if !orders.contains(&rotated) {
            orders.push(rotated);
        }
    }

    let mut sorted = candidates.to_vec();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    if !orders.contains(&sorted) {
        orders.push(sorted);
    }

    orders
}

fn selector_is_order_invariant(case: SelectorCase) {
    let expected = selected_branch_id(&case, &case.candidates);

    for ordered_candidates in candidate_orders(&case.candidates) {
        let observed = selected_branch_id(&case, &ordered_candidates);
        prop_assert(
            observed,
            expected.clone(),
            "candidate order must not change selected branch",
        );
    }

    if let Some(selected) = expected {
        let selected_branch = case
            .candidates
            .iter()
            .find(|candidate| candidate.id == selected)
            .expect("selected branch should be in original candidate set");
        assert!(
            is_branch_eligible(case.current_tip_epoch, selected_branch, &case.policy),
            "selected branch must be eligible"
        );
    }
}

proptest! {
    #![proptest_config(property_cases(128, 1000))]

    /// Property (e) — a generated candidate graph selects the same winner
    /// regardless of candidate enumeration order.
    #[test]
    fn prop_candidate_graph_selection_is_order_invariant(case in selector_case()) {
        selector_is_order_invariant(case);
    }
}

#[derive(Clone, Debug)]
struct CanonicalDispositionCase {
    selected_apps: usize,
    losing_apps: usize,
    accepted_proposals: usize,
    pending_proposals: usize,
    losing_proposals: usize,
    duplicate_selected_app: bool,
    duplicate_losing_app: bool,
    duplicate_accepted_proposal: bool,
    order_variant: u8,
    selected_priority: CommitOrderingPriority,
    losing_priority: CommitOrderingPriority,
}

fn canonical_disposition_case() -> impl Strategy<Value = CanonicalDispositionCase> {
    (
        0usize..=4,
        0usize..=4,
        0usize..=3,
        0usize..=3,
        0usize..=3,
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        0u8..=3,
        prop_commit_ordering_priority(),
        prop_commit_ordering_priority(),
    )
        .prop_map(
            |(
                selected_apps,
                losing_apps,
                accepted_proposals,
                pending_proposals,
                losing_proposals,
                duplicate_selected_app,
                duplicate_losing_app,
                duplicate_accepted_proposal,
                order_variant,
                selected_priority,
                losing_priority,
            )| CanonicalDispositionCase {
                selected_apps,
                losing_apps,
                accepted_proposals,
                pending_proposals,
                losing_proposals,
                duplicate_selected_app,
                duplicate_losing_app,
                duplicate_accepted_proposal,
                order_variant,
                selected_priority,
                losing_priority,
            },
        )
}

fn canonical_branch(
    id: &str,
    fork_epoch: u64,
    tip_epoch: u64,
    tip_priority: CommitOrderingPriority,
    digest_rank: u64,
) -> BranchCandidate {
    BranchCandidate {
        id: id.into(),
        fork_epoch,
        tip_epoch,
        tip_priority,
        tip_committer: id.as_bytes().to_vec(),
        tip_digest: digest_from_u64(digest_rank),
        app_witnesses: vec![],
    }
}

fn canonical_state() -> CanonicalizationState {
    CanonicalizationState {
        current_tip_epoch: 4,
        retained_anchor_epoch: 1,
        last_convergence_relevant_input_ms: 0,
        seen_message_ids: BTreeSet::new(),
    }
}

fn canonical_policy() -> CanonicalizationPolicy {
    CanonicalizationPolicy {
        convergence: ConvergencePolicy {
            max_rewind_commits: 5,
            // This disposition property fixes the selected branch by commit
            // depth. Witness override behavior is covered by selector tests.
            witness_quorum_senders_per_epoch: 10,
            witness_quorum_epochs: 2,
            max_witness_override_depth: 0,
        },
        app_message_past_epoch_limit: 5,
        settlement_quiescence_ms: 1_000,
        max_convergence_pass_ms: 5_000,
    }
}

fn proposal_message(id: &str, branch_id: &str) -> PeeledMessage {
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

fn app_message(id: &str, sender: u8, decrypts_on_branch: &str) -> PeeledMessage {
    PeeledMessage {
        message_id: id.into(),
        group_id: "group".into(),
        sender: vec![sender],
        source_epoch: 3,
        kind: PeeledMessageKind::AppMessage {
            epoch: 3,
            decrypts_on_branches: vec![decrypts_on_branch.into()],
            decrypted_payload_ref: Some(format!("payload-{id}")),
            already_delivered: false,
        },
    }
}

fn reorder_messages(mut messages: Vec<PeeledMessage>, variant: u8) -> Vec<PeeledMessage> {
    match variant % 4 {
        0 => messages,
        1 => {
            messages.reverse();
            messages
        }
        2 => {
            if !messages.is_empty() {
                let shift = (messages.len() / 2).max(1);
                messages.rotate_left(shift);
            }
            messages
        }
        _ => {
            messages.sort_by(|a, b| b.message_id.cmp(&a.message_id));
            messages
        }
    }
}

fn message_id_counts(messages: &[PeeledMessage]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for message in messages {
        *counts.entry(message.message_id.clone()).or_insert(0) += 1;
    }
    counts
}

fn message_ids_with_duplicates(messages: &[PeeledMessage]) -> BTreeSet<String> {
    message_id_counts(messages)
        .into_iter()
        .filter_map(|(id, count)| (count > 1).then_some(id))
        .collect()
}

fn canonicalize_disposition_case(
    case: &CanonicalDispositionCase,
    messages: Vec<PeeledMessage>,
) -> cgka_conformance_simulator::canonicalization::CanonicalizationResult {
    let accepted_proposal_ids: Vec<String> = (0..case.accepted_proposals)
        .map(|i| format!("accepted-proposal-{i}"))
        .collect();
    canonicalize_with_materialized_candidates(
        CanonicalizationInput {
            state: canonical_state(),
            pending_messages: messages,
            outbound_intents: vec![],
            candidate_branches: vec![],
            policy: canonical_policy(),
            now_ms: 2_000,
        },
        vec![
            MaterializedCandidate {
                branch: canonical_branch("selected", 1, 4, case.selected_priority, 0),
                commit_message_ids: vec!["selected-commit".into()],
                consumed_proposal_ids: accepted_proposal_ids,
            },
            MaterializedCandidate {
                branch: canonical_branch("losing", 1, 3, case.losing_priority, 255),
                commit_message_ids: vec!["losing-commit".into()],
                consumed_proposal_ids: (0..case.losing_proposals)
                    .map(|i| format!("losing-proposal-{i}"))
                    .collect(),
            },
        ],
    )
}

fn build_canonical_messages(case: &CanonicalDispositionCase) -> Vec<PeeledMessage> {
    let mut messages = Vec::new();

    for i in 0..case.accepted_proposals {
        messages.push(proposal_message(
            &format!("accepted-proposal-{i}"),
            "selected",
        ));
    }
    for i in 0..case.pending_proposals {
        messages.push(proposal_message(
            &format!("pending-proposal-{i}"),
            "selected",
        ));
    }
    for i in 0..case.losing_proposals {
        messages.push(proposal_message(&format!("losing-proposal-{i}"), "losing"));
    }
    for i in 0..case.selected_apps {
        messages.push(app_message(
            &format!("selected-app-{i}"),
            i as u8,
            "selected",
        ));
    }
    for i in 0..case.losing_apps {
        messages.push(app_message(&format!("losing-app-{i}"), i as u8, "losing"));
    }

    if case.duplicate_selected_app && case.selected_apps > 0 {
        messages.push(app_message("selected-app-0", 0, "selected"));
    }
    if case.duplicate_losing_app && case.losing_apps > 0 {
        messages.push(app_message("losing-app-0", 0, "losing"));
    }
    if case.duplicate_accepted_proposal && case.accepted_proposals > 0 {
        messages.push(proposal_message("accepted-proposal-0", "selected"));
    }

    messages
}

fn canonical_dispositions_are_order_invariant(case: CanonicalDispositionCase) {
    let base_messages = build_canonical_messages(&case);
    let reordered_messages = reorder_messages(base_messages.clone(), case.order_variant);
    let baseline = canonicalize_disposition_case(&case, base_messages.clone());
    let observed = canonicalize_disposition_case(&case, reordered_messages);

    prop_assert(
        observed.clone(),
        baseline.clone(),
        "canonicalization dispositions must not depend on peeled delivery order",
    );
    prop_assert(
        observed.selected_branch_id.as_deref(),
        Some("selected"),
        "selected materialized branch should win",
    );

    let accepted_apps: BTreeSet<String> = observed.accepted_app_messages.iter().cloned().collect();
    let expected_selected_apps: BTreeSet<String> = (0..case.selected_apps)
        .map(|i| format!("selected-app-{i}"))
        .collect();
    prop_assert(
        accepted_apps,
        expected_selected_apps,
        "only selected-branch app messages are accepted",
    );

    // The losing branch forks inside the rewind horizon, so it stays adoptable
    // and its applications are parked alongside its commits and proposals —
    // never withdrawn, and never delivered.
    let deferred_losing_apps: BTreeSet<String> = observed
        .deferred_messages
        .iter()
        .filter(|message| {
            message.kind == MessageKind::AppMessage
                && message.reason == DeferredMessageReason::NonSelectedEligibleBranch
        })
        .map(|message| message.message_id.clone())
        .collect();
    let expected_losing_apps: BTreeSet<String> = (0..case.losing_apps)
        .map(|i| format!("losing-app-{i}"))
        .collect();
    prop_assert(
        deferred_losing_apps,
        expected_losing_apps,
        "eligible losing-branch app messages are deferred",
    );
    prop_assert(
        observed
            .invalidated_app_messages
            .iter()
            .any(|message| message.reason == InvalidatedAppMessageReason::LosingBranch),
        false,
        "no application is withdrawn while its branch is still adoptable",
    );

    let accepted_proposals: BTreeSet<String> =
        observed.accepted_proposals.iter().cloned().collect();
    let expected_accepted_proposals: BTreeSet<String> = (0..case.accepted_proposals)
        .map(|i| format!("accepted-proposal-{i}"))
        .collect();
    prop_assert(
        accepted_proposals,
        expected_accepted_proposals,
        "only consumed selected-branch proposals are accepted",
    );

    let deferred_losing_proposals: BTreeSet<String> = observed
        .deferred_messages
        .iter()
        .filter(|message| {
            message.kind == MessageKind::Proposal
                && message.reason == DeferredMessageReason::NonSelectedEligibleBranch
        })
        .map(|message| message.message_id.clone())
        .collect();
    let expected_losing_proposals: BTreeSet<String> = (0..case.losing_proposals)
        .map(|i| format!("losing-proposal-{i}"))
        .collect();
    prop_assert(
        deferred_losing_proposals,
        expected_losing_proposals,
        "eligible losing-branch proposals are deferred",
    );

    let dropped_stale_proposals: BTreeSet<String> = observed
        .dropped_messages
        .iter()
        .filter(|message| {
            message.kind == MessageKind::Proposal
                && message.reason == DroppedMessageReason::InvalidAgainstCandidateState
        })
        .map(|message| message.message_id.clone())
        .collect();
    let expected_stale_proposals: BTreeSet<String> = (0..case.pending_proposals)
        .map(|i| format!("pending-proposal-{i}"))
        .collect();
    prop_assert(
        dropped_stale_proposals,
        expected_stale_proposals,
        "unconsumed proposals behind the selected tip are dropped",
    );

    let already_seen_ids: BTreeSet<String> = observed
        .already_seen
        .iter()
        .map(|AlreadySeen { message_id, .. }| message_id.clone())
        .collect();
    prop_assert(
        already_seen_ids,
        message_ids_with_duplicates(&base_messages),
        "duplicate peeled messages are reported as AlreadySeen",
    );

    prop_assert(
        observed.accepted_app_messages.len(),
        observed
            .accepted_app_messages
            .iter()
            .collect::<BTreeSet<_>>()
            .len(),
        "accepted app output is one-shot per message id",
    );
    prop_assert(
        observed.invalidated_app_messages.len(),
        observed
            .invalidated_app_messages
            .iter()
            .map(|message| &message.message_id)
            .collect::<BTreeSet<_>>()
            .len(),
        "invalidated app dispositions are one-shot per message id",
    );
}

proptest! {
    #![proptest_config(property_cases(128, 1000))]

    /// Property (f) — generated canonicalization batches preserve app and
    /// proposal dispositions under reordered duplicate delivery.
    #[test]
    fn prop_canonicalization_dispositions_are_order_invariant(
        case in canonical_disposition_case()
    ) {
        canonical_dispositions_are_order_invariant(case);
    }
}

// ── Property (g) — canonicalization idempotence ───────────────────────────

fn canonicalization_replay_is_already_seen(case: CanonicalDispositionCase) {
    let messages = build_canonical_messages(&case);
    let seen_message_ids = messages
        .iter()
        .map(|message| message.message_id.clone())
        .collect::<BTreeSet<_>>();
    let observed = canonicalize_with_materialized_candidates(
        CanonicalizationInput {
            state: CanonicalizationState {
                current_tip_epoch: 4,
                retained_anchor_epoch: 1,
                last_convergence_relevant_input_ms: 0,
                seen_message_ids,
            },
            pending_messages: messages.clone(),
            outbound_intents: vec![],
            candidate_branches: vec![],
            policy: canonical_policy(),
            now_ms: 2_000,
        },
        vec![],
    );

    prop_assert(
        observed.accepted_commits,
        Vec::<String>::new(),
        "already-seen replay must not accept commits",
    );
    prop_assert(
        observed.accepted_proposals,
        Vec::<String>::new(),
        "already-seen replay must not accept proposals",
    );
    prop_assert(
        observed.accepted_app_messages,
        Vec::<String>::new(),
        "already-seen replay must not emit app messages",
    );
    prop_assert(
        observed.invalidated_app_messages,
        vec![],
        "already-seen replay must not emit app invalidations",
    );
    prop_assert(
        observed.dropped_messages,
        vec![],
        "already-seen replay must not drop messages a second time",
    );
    prop_assert(
        observed.already_seen.len(),
        messages.len(),
        "every replayed message occurrence should be AlreadySeen",
    );
    let already_seen_ids = observed
        .already_seen
        .iter()
        .map(|seen| seen.message_id.clone())
        .collect::<BTreeSet<_>>();
    prop_assert(
        already_seen_ids,
        messages
            .iter()
            .map(|message| message.message_id.clone())
            .collect::<BTreeSet<_>>(),
        "already-seen replay should name the replayed message ids",
    );
}

proptest! {
    #![proptest_config(property_cases(128, 1000))]

    /// Property (g) — canonicalizing the same batch again after those
    /// message ids are known must not produce app-visible output twice.
    #[test]
    fn prop_canonicalization_replay_is_already_seen(
        case in canonical_disposition_case()
    ) {
        canonicalization_replay_is_already_seen(case);
    }
}

// ── Property (h) — quiescence/settlement gate ─────────────────────────────

fn commit_message(
    id: &str,
    branch_id: &str,
    fork_epoch: u64,
    resulting_epoch: u64,
    tip_priority: CommitOrderingPriority,
    digest_rank: u64,
) -> PeeledMessage {
    PeeledMessage {
        message_id: id.into(),
        group_id: "group".into(),
        sender: b"alice".to_vec(),
        source_epoch: fork_epoch,
        kind: PeeledMessageKind::Commit {
            branch_id: branch_id.into(),
            parent_branch_id: None,
            fork_epoch,
            resulting_epoch,
            tip_priority,
            tip_digest: digest_from_u64(digest_rank),
            consumed_proposal_ids: vec![],
        },
    }
}

fn canonicalization_quiescence_gate_holds(
    settlement_quiescence_ms: u64,
    early_elapsed_ms: u64,
    tip_priority: CommitOrderingPriority,
    payload_tag: u8,
) {
    let last_input_ms = 10_000;
    let commit = commit_message(
        "selected-commit",
        "selected",
        1,
        2,
        tip_priority,
        payload_tag as u64,
    );
    let candidate = MaterializedCandidate {
        branch: canonical_branch("selected", 1, 2, tip_priority, payload_tag as u64),
        commit_message_ids: vec!["selected-commit".into()],
        consumed_proposal_ids: vec![],
    };
    let policy = CanonicalizationPolicy {
        settlement_quiescence_ms,
        ..canonical_policy()
    };
    let input_at = |now_ms| CanonicalizationInput {
        state: CanonicalizationState {
            current_tip_epoch: 1,
            retained_anchor_epoch: 1,
            last_convergence_relevant_input_ms: last_input_ms,
            seen_message_ids: BTreeSet::new(),
        },
        pending_messages: vec![commit.clone()],
        outbound_intents: vec![OutboundIntent::SendAppMessage {
            payload: format!("queued-{payload_tag}"),
        }],
        candidate_branches: vec![],
        policy: policy.clone(),
        now_ms,
    };

    let early = canonicalize_with_materialized_candidates(
        input_at(last_input_ms + early_elapsed_ms),
        vec![candidate.clone()],
    );
    prop_assert(
        early.convergence_status,
        ConvergenceStatus::Syncing,
        "window must stay syncing before quiescence",
    );
    prop_assert(
        early.publishable_outbound_messages,
        vec![],
        "outbound work must not publish before quiescence",
    );
    prop_assert(
        early.queued_outbound_intents.len(),
        1,
        "outbound work should remain queued before quiescence",
    );

    let settled = canonicalize_with_materialized_candidates(
        input_at(last_input_ms + settlement_quiescence_ms),
        vec![candidate],
    );
    prop_assert(
        settled.convergence_status,
        ConvergenceStatus::Settled,
        "window should become settled once quiescence elapses",
    );
    prop_assert(
        settled.queued_outbound_intents,
        vec![],
        "settled convergence should not keep outbound work queued",
    );
    prop_assert(
        settled.publishable_outbound_messages.len(),
        1,
        "settled convergence should release outbound work",
    );
    prop_assert(
        settled.accepted_commits,
        vec!["selected-commit".into()],
        "selected commit should be accepted after quiescence",
    );
}

proptest! {
    #![proptest_config(property_cases(128, 1000))]

    /// Property (h) — convergence input is gated by the settlement window:
    /// before the window closes, output stays queued; once it closes, the
    /// same fixed point becomes Settled and releases outbound work.
    #[test]
    fn prop_quiescence_gate_controls_settlement(
        (settlement_quiescence_ms, early_elapsed_ms, tip_priority, payload_tag) in
            (1u64..=5_000).prop_flat_map(|stable| {
                (
                    Just(stable),
                    0..stable,
                    prop_commit_ordering_priority(),
                    any::<u8>(),
                )
            }),
    ) {
        canonicalization_quiescence_gate_holds(
            settlement_quiescence_ms,
            early_elapsed_ms,
            tip_priority,
            payload_tag,
        );
    }
}

// ── Property (i) — capability negotiation matrices ────────────────────────

#[derive(Clone, Debug)]
struct CapabilityNegotiationCase {
    level: PropCapabilityLevel,
    invitee_supports: Vec<bool>,
    require_feature_at_create: bool,
}

fn capability_negotiation_case() -> impl Strategy<Value = CapabilityNegotiationCase> {
    (
        prop_capability_level(),
        prop::collection::vec(any::<bool>(), 0..=3),
        any::<bool>(),
    )
        .prop_map(|(level, invitee_supports, require_feature_at_create)| {
            CapabilityNegotiationCase {
                level,
                invitee_supports,
                require_feature_at_create,
            }
        })
}

fn capability_negotiation_matches_matrix(case: CapabilityNegotiationCase) {
    rt().block_on(async {
        let bus = TransportBus::ordered();
        let mut alice = ClientBuilder::new(pad32(b"cap-alice"))
            .registry(registry_with_generated_feature(case.level, true))
            .attach(&bus);
        let mut key_packages = Vec::with_capacity(case.invitee_supports.len());
        for (index, supports) in case.invitee_supports.iter().enumerate() {
            let mut invitee = ClientBuilder::new(pad32(format!("cap-{index}").as_bytes()))
                .registry(registry_with_generated_feature(case.level, *supports))
                .attach(&bus);
            key_packages.push(invitee.fresh_key_package().await);
        }

        let feature_is_required = matches!(case.level, PropCapabilityLevel::Required)
            || case.require_feature_at_create;
        let all_members_support = case.invitee_supports.iter().all(|supports| *supports);
        let create = alice
            .try_create_group_with_admins(
                "capability property",
                key_packages,
                case.require_feature_at_create
                    .then_some(PROP_FEATURE)
                    .into_iter()
                    .collect(),
                vec![],
            )
            .await;

        if feature_is_required && !all_members_support {
            assert!(
                matches!(
                    create,
                    Err(cgka_traits::EngineError::MissingRequiredCapabilities { .. })
                ),
                "missing support for required feature must reject: {case:?}"
            );
            return;
        }

        let (group_id, pending) =
            create.unwrap_or_else(|err| panic!("group should create for {case:?}: {err:?}"));
        alice.confirm(pending).await;

        let status = alice
            .engine_mut()
            .feature_status(&group_id, &PROP_FEATURE)
            .unwrap_or_else(|err| panic!("feature_status should resolve for {case:?}: {err:?}"));
        match (feature_is_required, all_members_support, status) {
            (true, true, FeatureStatus::Available) => {}
            (false, true, FeatureStatus::Upgradeable) => {}
            (false, false, FeatureStatus::Unavailable { missing }) => {
                assert!(
                    missing.proposals.contains(&PROP_FEATURE_PROPOSAL),
                    "missing set should name generated feature cap for {case:?}: {missing:?}"
                );
            }
            (expected_required, expected_supported, other) => panic!(
                "wrong feature status for {case:?}: required={expected_required} all_supported={expected_supported} got {other:?}"
            ),
        }
    });
}

proptest! {
    #![proptest_config(property_cases(24, 200))]

    /// Property (i) — generated capability matrices either reject missing
    /// required support or report the exact feature availability state.
    #[test]
    fn prop_capability_negotiation_matches_matrix(
        case in capability_negotiation_case()
    ) {
        capability_negotiation_matches_matrix(case);
    }
}

// ── Property (b) — convergence under send/leave schedules ─────────────────

/// Set up a native `0x0020` (`ProtocolProfile::Current` + `0x8011` + `0x8014` + `0x8010`)
/// group with `active` founding members and `total - active` standby clients.
/// `account_labels` lets callers map multiple devices onto one shared account identity.
async fn setup_pq_group_with_accounts(
    account_labels: &[&str],
    active: usize,
    bus: &TransportBus,
    initial_admin_indices: &[usize],
    account_devices_supported: bool,
) -> Vec<HarnessClient> {
    assert!(
        active >= 2 && active <= account_labels.len(),
        "need active in 2..=account_labels.len()"
    );
    let mut clients: Vec<HarnessClient> = account_labels
        .iter()
        .map(|label| {
            ClientBuilder::new(pad32(label.as_bytes()))
                .registry(registry())
                .current_pq_defaults()
                .account_devices_supported(account_devices_supported)
                .attach(bus)
        })
        .collect();
    let initial_admins = founding_admins(&clients[..active], initial_admin_indices);
    let mut invite_kps = Vec::with_capacity(active - 1);
    for c in clients.iter_mut().take(active).skip(1) {
        invite_kps.push(
            c.fresh_key_package_for_ciphersuite(POST_QUANTUM_CIPHERSUITE)
                .await,
        );
    }
    // `Current` founding creation is canonical immediately (`pending == None`).
    let (_gid, pending) = clients[0]
        .create_group_with_admins_maybe_pending("prop-pq", invite_kps, vec![], initial_admins)
        .await;
    assert!(
        pending.is_none(),
        "Current founding creation must return no pending ref"
    );
    deliver_founding_welcomes(&mut clients, active, bus).await;
    clients
}

/// Result of replaying an intent schedule against the harness clients.
struct DriveOutcome {
    /// `initial_founder[i]` marks clients that started the scenario as founding members.
    initial_founder: Vec<bool>,
    /// `continuous_founder[i]` stays true only while founding member `i` never
    /// departed or suffered removal (for exact historical payload conservation).
    continuous_founder: Vec<bool>,
    /// `ever_invited[i]` marks clients for which at least one `Invite` commit was confirmed.
    ever_invited: Vec<bool>,
    /// `ever_removed[i]` marks clients for which at least one `Remove` commit was confirmed.
    ever_removed: Vec<bool>,
    /// `leave_requested[i]` records whether member `i` initiated a voluntary
    /// `Leave` (`SelfRemove`). When a concurrent commit (e.g., `PromoteAdmin`)
    /// wins without removing `i`, `i` stays on the converged roster while its
    /// durable `LeaveRequest` keeps `engine.leave_in_progress(&gid) == true` and
    /// intentionally rejects outbound `AppMessage` sends.
    leave_requested: Vec<bool>,
    /// Number of commits confirmed during `drive_intents`, used to detect
    /// commit-free schedules (`0`) that must conserve all app payloads even
    /// under non-sequential delivery.
    commits_authored: usize,
    /// `own_sent_payloads[i]` collects the raw app payloads client `i`
    /// successfully published. Senders never receive their own messages as
    /// `MessageReceived` events, so the convergence payload-set check must add
    /// these back to be a fair comparison against the receivers' view.
    own_sent_payloads: Vec<Vec<Vec<u8>>>,
}

fn local_admin_pubkeys(client: &HarnessClient) -> Option<Vec<[u8; 32]>> {
    if !client.has_active_group() {
        return None;
    }
    let gid = client.group_id();
    client.engine().admin_pubkeys(&gid).ok()
}

fn local_is_admin(client: &HarnessClient) -> bool {
    let self_id = client.member_id();
    local_admin_pubkeys(client)
        .is_some_and(|admins| admins.iter().any(|pk| pk.as_slice() == self_id.as_slice()))
}

fn client_sees_member(client: &HarnessClient, target_id: &MemberId) -> bool {
    if !client.has_active_group() {
        return false;
    }
    let gid = client.group_id();
    client
        .engine()
        .members(&gid)
        .is_ok_and(|members| members.iter().any(|member| &member.id == target_id))
}

fn active_member_count(clients: &[HarnessClient], still_member: &[bool]) -> usize {
    (0..clients.len())
        .filter(|&i| still_member[i] && clients[i].has_active_group())
        .count()
}

async fn drain_quiescence(clients: &mut [HarnessClient], bus: &TransportBus) {
    let mut pre_join_group_messages: Vec<Vec<TransportMessage>> = vec![Vec::new(); clients.len()];
    let mut pre_join_seen_ids: Vec<HashSet<MessageId>> = vec![HashSet::new(); clients.len()];
    let mut quiet_passes = 0u8;
    for _ in 0..32 {
        let had_queued = bus.queued_len() > 0;
        bus.deliver_all();
        let mut had_pending = false;
        let mut had_redelivery = false;
        for (idx, c) in clients.iter_mut().enumerate() {
            let was_active = c.has_active_group();
            let inbound = bus.mailbox_snapshot(c.bus_id);
            let outcomes = c.tick().await;
            for (msg, outcome) in inbound.into_iter().zip(outcomes.iter()) {
                if matches!(msg.envelope, TransportEnvelope::GroupMessage { .. })
                    && matches!(
                        outcome,
                        Ok(IngestOutcome::Ignored {
                            category: InputRejectionCategory::UnknownGroup
                        })
                    )
                    && pre_join_seen_ids[idx].insert(msg.id.clone())
                {
                    pre_join_group_messages[idx].push(msg);
                }
            }
            if !was_active && c.has_active_group() && !pre_join_group_messages[idx].is_empty() {
                pre_join_seen_ids[idx].clear();
                for msg in pre_join_group_messages[idx].drain(..) {
                    bus.inject(c.bus_id, msg);
                }
                had_redelivery = true;
            }
            for pending in c.pending_publication_refs() {
                had_pending = true;
                c.confirm(pending).await;
            }
        }
        if !had_queued && !had_pending && !had_redelivery && bus.queued_len() == 0 {
            quiet_passes += 1;
            if quiet_passes >= 2 {
                break;
            }
        } else {
            quiet_passes = 0;
        }
    }
}

async fn drive_intents(
    clients: &mut [HarnessClient],
    bus: &TransportBus,
    intents: &[HarnessIntent],
    drain_each_commit: bool,
) -> DriveOutcome {
    let n = clients.len();
    let mut still_member: Vec<bool> = (0..n).map(|i| clients[i].has_active_group()).collect();
    let initial_founder = still_member.clone();
    let mut continuous_founder = still_member.clone();
    let mut ever_invited = vec![false; n];
    let mut ever_removed = vec![false; n];
    let mut leave_requested = vec![false; n];
    let mut invited_in_flight = vec![false; n];
    let mut commits_authored = 0_usize;
    let mut own_sent_payloads: Vec<Vec<Vec<u8>>> = vec![Vec::new(); n];
    let mut app_event_seq = 0_u64;
    let mut record_confirmed_commit =
        async |clients: &mut [HarnessClient], invited_in_flight: &mut [bool]| {
            commits_authored += 1;
            if drain_each_commit {
                drain_quiescence(clients, bus).await;
                invited_in_flight.fill(false);
            }
        };

    for intent in intents {
        match intent {
            HarnessIntent::Send {
                sender_idx,
                payload,
            } => {
                let idx = sender_idx % n;
                if !still_member[idx] || !clients[idx].has_active_group() {
                    continue;
                }
                let gid = clients[idx].group_id();
                let bus_id = clients[idx].bus_id;
                let sender = clients[idx].member_id();
                let res = clients[idx].engine_mut().send(SendIntent::AppMessage {
                    group_id: gid,
                    payload: cgka_conformance_simulator::client::encode_harness_app_payload(
                        &sender,
                        app_event_seq,
                        payload.clone(),
                    ),
                    expected_epoch: None,
                    only_to_members: None,
                });
                app_event_seq = app_event_seq
                    .checked_add(1)
                    .expect("app event sequence exhausted");
                if let Ok(SendResult::ApplicationMessage { msg, .. }) = res {
                    own_sent_payloads[idx].push(payload.clone());
                    // Preserve the transport route chosen by the engine. A Nostr route id
                    // is distinct from the MLS group id.
                    bus.send(bus_id, msg);
                }
            }
            HarnessIntent::SelfUpdate { sender_idx } => {
                let idx = sender_idx % n;
                if !still_member[idx] || !clients[idx].has_active_group() {
                    continue;
                }
                let res = clients[idx].try_self_update().await;
                if let Ok(pending) = res {
                    clients[idx].confirm(pending).await;
                    record_confirmed_commit(clients, &mut invited_in_flight).await;
                } else if drain_each_commit {
                    panic!(
                        "SelfUpdate for active member client-{idx} must succeed in sequential mode: {res:?}"
                    );
                }
            }
            HarnessIntent::UpdateGroupProfile {
                sender_idx,
                name_suffix,
            } => {
                let idx = sender_idx % n;
                if !still_member[idx] || !clients[idx].has_active_group() {
                    continue;
                }
                let name = format!("prop-g-{name_suffix}");
                if clients[idx].group_name() == name {
                    // The group already has this name, so there is nothing to commit.
                    continue;
                }
                let is_admin = local_is_admin(&clients[idx]);
                let res = clients[idx]
                    .try_update_group_profile(Some(name), None)
                    .await;
                if !is_admin {
                    assert!(
                        matches!(res, Err(EngineError::NotGroupAdmin { .. })),
                        "non-admin UpdateGroupProfile must be rejected with NotGroupAdmin, got {res:?}"
                    );
                } else if let Ok(pending) = res {
                    clients[idx].confirm(pending).await;
                    record_confirmed_commit(clients, &mut invited_in_flight).await;
                } else if drain_each_commit {
                    panic!(
                        "admin UpdateGroupProfile for client-{idx} must succeed in sequential mode: {res:?}"
                    );
                }
            }
            HarnessIntent::PromoteAdmin {
                promoter_idx,
                target_idx,
            } => {
                let promoter = promoter_idx % n;
                let target = target_idx % n;
                if promoter == target
                    || !still_member[promoter]
                    || !still_member[target]
                    || !clients[promoter].has_active_group()
                    || !clients[target].has_active_group()
                {
                    continue;
                }
                let target_id = clients[target].member_id();
                if !client_sees_member(&clients[promoter], &target_id) {
                    continue;
                }
                let Some(admins) = local_admin_pubkeys(&clients[promoter]) else {
                    continue;
                };
                if admins
                    .iter()
                    .any(|pk| pk.as_slice() == target_id.as_slice())
                {
                    continue;
                }
                let mut next_admins: Vec<MemberId> = admins
                    .into_iter()
                    .map(|pk| MemberId::new(pk.to_vec()))
                    .collect();
                next_admins.push(target_id);
                let is_admin = local_is_admin(&clients[promoter]);
                let res = clients[promoter].update_admin_policy(next_admins).await;
                if !is_admin {
                    assert!(
                        matches!(res, Err(EngineError::NotGroupAdmin { .. })),
                        "non-admin PromoteAdmin must fail with NotGroupAdmin, got {res:?}"
                    );
                } else if let Ok(pending) = res {
                    clients[promoter].confirm(pending).await;
                    record_confirmed_commit(clients, &mut invited_in_flight).await;
                } else if drain_each_commit {
                    panic!(
                        "admin PromoteAdmin for client-{promoter} must succeed in sequential mode: {res:?}"
                    );
                }
            }
            HarnessIntent::Invite {
                inviter_idx,
                invitee_idx,
            } => {
                for i in 0..n {
                    if invited_in_flight[i] && clients[i].has_active_group() {
                        invited_in_flight[i] = false;
                    }
                }
                let inviter = inviter_idx % n;
                let invitee = invitee_idx % n;
                if inviter == invitee
                    || !still_member[inviter]
                    || !clients[inviter].has_active_group()
                    || still_member[invitee]
                    || clients[invitee].has_active_group()
                    || invited_in_flight[invitee]
                {
                    continue;
                }
                let invitee_id = clients[invitee].member_id();
                if client_sees_member(&clients[inviter], &invitee_id) {
                    continue;
                }
                let is_admin = local_is_admin(&clients[inviter]);
                let suite = clients[inviter]
                    .group_ciphersuite()
                    .expect("active inviter reads group ciphersuite");
                let kp = clients[invitee]
                    .fresh_key_package_for_ciphersuite(suite)
                    .await;
                let res = clients[inviter].try_invite(vec![kp]).await;
                if !is_admin {
                    assert!(
                        matches!(res, Err(EngineError::NotGroupAdmin { .. })),
                        "non-admin Invite must fail with NotGroupAdmin, got {res:?}"
                    );
                } else if let Ok(pending) = res {
                    clients[inviter].confirm(pending).await;
                    still_member[invitee] = true;
                    continuous_founder[invitee] = false;
                    ever_invited[invitee] = true;
                    leave_requested[invitee] = false;
                    invited_in_flight[invitee] = true;
                    record_confirmed_commit(clients, &mut invited_in_flight).await;
                } else if drain_each_commit {
                    panic!(
                        "admin Invite for client-{inviter} -> client-{invitee} must succeed in sequential mode: {res:?}"
                    );
                }
            }
            HarnessIntent::Remove {
                remover_idx,
                target_idx,
            } => {
                let remover = remover_idx % n;
                let target = target_idx % n;
                if remover == target
                    || !still_member[remover]
                    || !still_member[target]
                    || !clients[remover].has_active_group()
                    || active_member_count(clients, &still_member) <= 2
                {
                    continue;
                }
                let target_id = clients[target].member_id();
                if target_id == clients[remover].member_id()
                    || !client_sees_member(&clients[remover], &target_id)
                {
                    continue;
                }
                let remaining_after_remove = (0..n)
                    .filter(|&i| {
                        still_member[i]
                            && clients[i].has_active_group()
                            && clients[i].member_id() != target_id
                    })
                    .count();
                if remaining_after_remove < 2 {
                    continue;
                }
                let is_admin = local_is_admin(&clients[remover]);
                let res = clients[remover]
                    .try_remove_members(vec![target_id.clone()])
                    .await;
                if !is_admin {
                    assert!(
                        matches!(res, Err(EngineError::NotGroupAdmin { .. })),
                        "non-admin Remove must fail with NotGroupAdmin, got {res:?}"
                    );
                } else if let Ok(pending) = res {
                    clients[remover].confirm(pending).await;
                    for i in 0..n {
                        if clients[i].member_id() == target_id {
                            still_member[i] = false;
                            continuous_founder[i] = false;
                            ever_removed[i] = true;
                            invited_in_flight[i] = false;
                        }
                    }
                    record_confirmed_commit(clients, &mut invited_in_flight).await;
                } else if drain_each_commit {
                    panic!(
                        "admin Remove for client-{remover} -> client-{target} must succeed in sequential mode: {res:?}"
                    );
                }
            }
            HarnessIntent::RemoveOwnAccountDevices {
                sender_idx,
                target_idx,
            } => {
                let sender = sender_idx % n;
                let target = target_idx % n;
                if sender == target
                    || !still_member[sender]
                    || !still_member[target]
                    || !clients[sender].has_active_group()
                    || !clients[target].has_active_group()
                    || active_member_count(clients, &still_member) <= 2
                {
                    continue;
                }
                let Ok(target_leaf_key) = clients[target].own_leaf_signature_key() else {
                    continue;
                };
                let same_account = clients[sender].member_id() == clients[target].member_id();
                let target_leaf_hex = hex::encode(&target_leaf_key);
                let sender_sees_leaf = clients[sender]
                    .canonical_group_snapshot()
                    .leaves
                    .iter()
                    .any(|leaf| leaf.signature_public_key_hex == target_leaf_hex);
                let res = clients[sender]
                    .try_remove_own_account_devices(vec![target_leaf_key])
                    .await;
                if !sender_sees_leaf || !same_account {
                    let expected = if sender_sees_leaf {
                        "a leaf to remove belongs to another account"
                    } else {
                        "no current leaf has a device's signature key"
                    };
                    assert!(
                        matches!(&res, Err(EngineError::Other(reason)) if reason == expected),
                        "{sender} -> {target}: {res:?}"
                    );
                    continue;
                }
                if let Ok(pending) = res {
                    clients[sender].confirm(pending).await;
                    still_member[target] = false;
                    continuous_founder[target] = false;
                    ever_removed[target] = true;
                    invited_in_flight[target] = false;
                    record_confirmed_commit(clients, &mut invited_in_flight).await;
                } else if drain_each_commit {
                    panic!(
                        "same-account RemoveOwnAccountDevices for client-{sender} -> client-{target} must succeed in sequential mode: {res:?}"
                    );
                }
            }
            HarnessIntent::Leave { sender_idx } => {
                let idx = sender_idx % n;
                if !still_member[idx] || !clients[idx].has_active_group() {
                    continue;
                }
                if local_is_admin(&clients[idx]) {
                    // Active admin must fail SelfRemove before stepping down
                    // (member-departure.md:23-26).
                    let leave_res = clients[idx].leave().await;
                    assert!(
                        matches!(leave_res, Err(EngineError::AdminCannotSelfRemove { .. })),
                        "admin SelfRemove must fail with AdminCannotSelfRemove, got {leave_res:?}"
                    );
                    let admins = local_admin_pubkeys(&clients[idx]).unwrap_or_default();
                    if admins.len() < 2 || active_member_count(clients, &still_member) <= 2 {
                        continue;
                    }
                    let self_id = clients[idx].member_id();
                    let remaining: Vec<MemberId> = admins
                        .into_iter()
                        .filter(|pk| pk.as_slice() != self_id.as_slice())
                        .map(|pk| MemberId::new(pk.to_vec()))
                        .collect();
                    if let Ok(pending) = clients[idx].update_admin_policy(remaining).await {
                        clients[idx].confirm(pending).await;
                        record_confirmed_commit(clients, &mut invited_in_flight).await;
                    } else {
                        continue;
                    }
                } else if active_member_count(clients, &still_member) <= 2 {
                    continue;
                }
                if clients[idx].leave().await.is_ok() {
                    still_member[idx] = false;
                    continuous_founder[idx] = false;
                    leave_requested[idx] = true;
                    invited_in_flight[idx] = false;
                    if drain_each_commit {
                        drain_quiescence(clients, bus).await;
                        invited_in_flight.fill(false);
                    }
                }
            }
        }
    }
    DriveOutcome {
        initial_founder,
        continuous_founder,
        ever_invited,
        ever_removed,
        leave_requested,
        commits_authored,
        own_sent_payloads,
    }
}
fn active_members(clients: &[HarnessClient]) -> Vec<usize> {
    (0..clients.len())
        .filter(|&i| {
            clients[i].has_active_group()
                && clients[i].own_leaf_signature_key().is_ok_and(|key| {
                    let hex_key = hex::encode(key);
                    clients[i]
                        .canonical_group_snapshot()
                        .leaves
                        .iter()
                        .any(|leaf| leaf.signature_public_key_hex == hex_key)
                })
        })
        .collect()
}

fn anchor_index(active: &[usize], outcome: &DriveOutcome) -> usize {
    active
        .iter()
        .copied()
        .find(|&i| outcome.continuous_founder[i])
        .or_else(|| active.iter().copied().find(|&i| outcome.initial_founder[i]))
        .unwrap_or(active[0])
}

/// Assert that every currently active member converged on epoch, sorted member
/// roster, group name, admin policy, (for sequential runs) continuous-founder
/// app payload conservation, and post-convergence bidirectional decryptability.
async fn assert_live_clients_converged(
    clients: &mut [HarnessClient],
    bus: &TransportBus,
    outcome: &DriveOutcome,
    check_payload_conservation: bool,
) {
    let all_active = active_members(clients);
    assert!(
        all_active.len() >= 2,
        "expected at least 2 active clients after intent sequence, got {all_active:?}"
    );
    let anchor_idx = anchor_index(&all_active, outcome);
    let canonical_leaf_keys: BTreeSet<String> = clients[anchor_idx]
        .canonical_group_snapshot()
        .leaves
        .into_iter()
        .map(|leaf| leaf.signature_public_key_hex)
        .collect();
    let (live, displaced): (Vec<usize>, Vec<usize>) = all_active.into_iter().partition(|&i| {
        clients[i]
            .own_leaf_signature_key()
            .is_ok_and(|key| canonical_leaf_keys.contains(&hex::encode(key)))
    });
    assert!(
        live.len() >= 2,
        "expected at least 2 live members on the converged branch, got live={live:?} displaced={displaced:?}"
    );
    for &idx in &displaced {
        assert!(
            !outcome.continuous_founder[idx]
                && (outcome.ever_invited[idx]
                    || outcome.ever_removed[idx]
                    || outcome.leave_requested[idx]),
            "only invited, removed, or leaving clients may be stranded outside the canonical roster, got client-{idx} (continuous_founder={}, initial_founder={}, ever_invited={}, ever_removed={}, leave_requested={})",
            outcome.continuous_founder[idx],
            outcome.initial_founder[idx],
            outcome.ever_invited[idx],
            outcome.ever_removed[idx],
            outcome.leave_requested[idx]
        );
    }
    if check_payload_conservation {
        assert!(
            displaced.is_empty(),
            "sequential mode must not strand invitees on displaced branches: {displaced:?}"
        );
    }

    let mut expected_live_ids: Vec<Vec<u8>> = live
        .iter()
        .map(|&i| clients[i].member_id().as_slice().to_vec())
        .collect();
    expected_live_ids.sort();
    expected_live_ids.dedup();

    let state_fingerprint = |c: &HarnessClient| {
        let gid = c.group_id();
        let epoch = c.epoch().0;
        let mut member_ids: Vec<Vec<u8>> = c
            .members()
            .into_iter()
            .map(|m| m.id.as_slice().to_vec())
            .collect();
        member_ids.sort();
        member_ids.dedup();
        let group_name = c.group_name();
        let mut admins = c
            .engine()
            .admin_pubkeys(&gid)
            .expect("live member reads admin pubkeys");
        admins.sort();
        (epoch, member_ids, group_name, admins)
    };

    let first_idx = live[0];
    let (first_epoch, first_members, first_name, first_admins) =
        state_fingerprint(&clients[first_idx]);
    prop_assert(
        first_members.clone(),
        expected_live_ids,
        "converged roster must equal exact set of live active clients",
    );
    for &idx in &live[1..] {
        let (epoch, members, name, admins) = state_fingerprint(&clients[idx]);
        prop_assert(epoch, first_epoch, "live clients must agree on epoch");
        prop_assert(
            members,
            first_members.clone(),
            "live clients must agree on the member-id set",
        );
        prop_assert(
            name,
            first_name.clone(),
            "live clients must agree on the converged group name",
        );
        prop_assert(
            admins,
            first_admins.clone(),
            "live clients must agree on the converged admin set",
        );
    }

    if check_payload_conservation {
        let founders: Vec<usize> = live
            .iter()
            .copied()
            .filter(|&i| outcome.continuous_founder[i])
            .collect();
        if founders.len() >= 2 {
            let payload_set = |c: &mut HarnessClient, idx: usize| {
                let mut payloads = c.received_app_payloads();
                payloads.extend(outcome.own_sent_payloads[idx].iter().cloned());
                payloads.sort();
                payloads
            };
            let first_payloads = payload_set(&mut clients[founders[0]], founders[0]);
            for &idx in &founders[1..] {
                let payloads = payload_set(&mut clients[idx], idx);
                prop_assert(
                    payloads,
                    first_payloads.clone(),
                    "continuous founding members must conserve all published app payloads",
                );
            }
        }
    }

    // Active post-convergence bidirectional decryptability probe across live
    // members that are not gated by an unresolved LeaveRequest.
    let mut probe_clients: Vec<usize> = Vec::with_capacity(live.len());
    for &idx in &live {
        let gid = clients[idx].group_id();
        let leaving = clients[idx]
            .engine()
            .leave_in_progress(&gid)
            .expect("live member reads leave_in_progress");
        if leaving {
            assert!(
                outcome.leave_requested[idx],
                "live non-leaving client-{idx} unexpectedly stuck in leave_in_progress"
            );
        } else {
            probe_clients.push(idx);
        }
    }
    assert!(
        probe_clients.len() >= 2,
        "expected at least 2 live non-leaving members for decryptability probes, got {probe_clients:?} (live={live:?})"
    );
    for c in clients.iter_mut() {
        c.drain_events();
    }
    let mut probes: Vec<(usize, Vec<u8>)> = Vec::with_capacity(probe_clients.len());
    for &sender_idx in &probe_clients {
        let probe = format!("probe-from-{sender_idx}").into_bytes();
        clients[sender_idx].send_app(probe.clone()).await;
        probes.push((sender_idx, probe));
    }
    bus.deliver_all();
    for (idx, client) in clients.iter().enumerate() {
        if !live.contains(&idx) {
            assert_eq!(
                bus.mailbox_snapshot(client.bus_id).len(),
                probes.len(),
                "client-{idx} must receive every probe envelope"
            );
        }
    }
    drain_quiescence(clients, bus).await;
    for &receiver_idx in &probe_clients {
        let received = clients[receiver_idx].received_app_payloads();
        for (sender_idx, probe) in &probes {
            if *sender_idx == receiver_idx {
                continue;
            }
            assert!(
                received.contains(probe),
                "post-convergence live client-{receiver_idx} failed to decrypt probe from client-{sender_idx}"
            );
        }
    }
    for (displaced_idx, client) in clients.iter_mut().enumerate() {
        if live.contains(&displaced_idx) {
            continue;
        }
        let received = client.received_app_payloads();
        for (sender_idx, probe) in &probes {
            assert!(
                !received.contains(probe),
                "displaced client-{displaced_idx} outside the canonical roster unexpectedly decrypted probe from live client-{sender_idx}"
            );
        }
    }
}

async fn drive_to_convergence(
    clients: &mut [HarnessClient],
    bus: &TransportBus,
    intents: &[HarnessIntent],
    sequential: bool,
) -> DriveOutcome {
    let outcome = drive_intents(clients, bus, intents, sequential).await;
    drain_quiescence(clients, bus).await;
    let check_payloads = sequential || outcome.commits_authored == 0;
    assert_live_clients_converged(clients, bus, &outcome, check_payloads).await;
    outcome
}

proptest! {
    #![proptest_config(property_cases(24, 1000))]

    /// Property (b) — convergence across Send, SelfUpdate, UpdateGroupProfile,
    /// PromoteAdmin, Invite, Remove, and Leave sequences.
    #[test]
    fn prop_convergence_under_intent_sequence(
        intents in intent_seq(4, 1..12)
    ) {
        convergence_under_profile(intents, DeliveryProfile::Ordered, true);
    }
}

// ── Property (b) under varied delivery profiles ───────────────────────────

fn convergence_under_profile(
    intents: Vec<HarnessIntent>,
    profile: DeliveryProfile,
    sequential: bool,
) {
    rt().block_on(async {
        let bus = TransportBus::with_policy(profile.into_policy());
        let mut clients = setup_group(3, 4, &bus, &[]).await;
        drive_to_convergence(&mut clients, &bus, &intents, sequential).await;
    });
}

proptest! {
    #![proptest_config(property_cases(12, 500))]

    /// Property (b) again across all `HarnessIntent` operations under a
    /// randomly-chosen `DeliveryProfile`. Convergence and post-convergence
    /// bidirectional decryptability must hold whether the bus is FIFO, reverse,
    /// or seeded-shuffle.
    #[test]
    fn prop_convergence_under_varied_delivery(
        intents in intent_seq(4, 1..10),
        profile in delivery_profile(),
    ) {
        convergence_under_profile(intents, profile, false);
    }
}

fn assert_pq_group_invariants(
    clients: &[HarnessClient],
    outcome: &DriveOutcome,
    require_account_devices: bool,
) {
    let active = active_members(clients);
    assert!(
        active.len() >= 2,
        "expected at least 2 active PQ members, got {}",
        active.len()
    );
    let anchor_idx = anchor_index(&active, outcome);
    let anchor = clients[anchor_idx].canonical_group_snapshot();
    let canonical_leaf_keys: BTreeSet<&str> = anchor
        .leaves
        .iter()
        .map(|leaf| leaf.signature_public_key_hex.as_str())
        .collect();
    let live: Vec<&HarnessClient> = active
        .into_iter()
        .filter(|&i| {
            clients[i]
                .own_leaf_signature_key()
                .is_ok_and(|key| canonical_leaf_keys.contains(hex::encode(key).as_str()))
        })
        .map(|i| &clients[i])
        .collect();
    assert!(
        live.len() >= 2,
        "expected at least 2 canonical live PQ members, got {}",
        live.len()
    );
    for client in &live {
        let suite = client
            .group_ciphersuite()
            .expect("live PQ member reads group ciphersuite");
        prop_assert(
            suite,
            POST_QUANTUM_CIPHERSUITE,
            "live PQ group must remain on 0x0020",
        );
        assert!(
            is_post_quantum_ciphersuite(suite),
            "engine provider must classify suite as post-quantum"
        );
        let snap = client.canonical_group_snapshot();
        assert!(
            snap.required_capabilities
                .app_components
                .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID),
            "native 0x0020 + Current group must require 0x8011"
        );
        for leaf in &snap.leaves {
            assert!(
                leaf.capabilities
                    .app_components
                    .contains(&NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID),
                "native PQ leaves must advertise 0x8014 Welcome wrap key"
            );
        }
        if require_account_devices {
            assert!(
                snap.required_capabilities
                    .app_components
                    .contains(&ACCOUNT_DEVICES_COMPONENT_ID),
                "multi-device group must keep requiring 0x800d"
            );
            let mut per_account: BTreeMap<&str, usize> = BTreeMap::new();
            for leaf in &snap.leaves {
                *per_account
                    .entry(leaf.account_identity_hex.as_str())
                    .or_default() += 1;
            }
            assert!(
                per_account
                    .values()
                    .all(|&count| count <= MAX_LEAVES_PER_ACCOUNT),
                "0x800d leaf cap violated: {per_account:?}"
            );
        }
        prop_assert(
            snap.leaves.len(),
            anchor.leaves.len(),
            "live PQ members must agree on leaf count",
        );
        prop_assert(
            snap.exporter_commitment_sha256,
            anchor.exporter_commitment_sha256.clone(),
            "live PQ members must agree on canonical exporter commitment",
        );
    }
}

fn pq_convergence_under_profile(intents: Vec<HarnessIntent>, profile: DeliveryProfile) {
    rt().block_on(async {
        let bus = TransportBus::with_policy(profile.into_policy());
        let mut clients = setup_pq_group_with_accounts(
            &["pq-client-0", "pq-client-1", "pq-client-2", "pq-client-3"],
            3,
            &bus,
            &[],
            false,
        )
        .await;
        let outcome = drive_to_convergence(&mut clients, &bus, &intents, false).await;
        assert_pq_group_invariants(&clients, &outcome, false);
    });
}

proptest! {
    #![proptest_config(property_cases(8, 200))]

    /// Property (b-pq) — native `0x0020` + `ProtocolProfile::Current` + `0x8011`
    /// + `0x8014` convergence and bidirectional decryptability across FIFO,
    /// reverse, and seeded-random delivery profiles.
    #[test]
    fn prop_pq_convergence_under_varied_delivery(
        intents in intent_seq(4, 1..8),
        profile in delivery_profile(),
    ) {
        pq_convergence_under_profile(intents, profile);
    }
}

fn pq_multi_device_account_devices_convergence(
    intents: Vec<HarnessIntent>,
    profile: DeliveryProfile,
) {
    rt().block_on(async {
        let bus = TransportBus::with_policy(profile.into_policy());
        let mut clients = setup_pq_group_with_accounts(
            &[
                "pq-alice", "pq-alice", "pq-bob", "pq-bob", "pq-carol", "pq-carol",
            ],
            6,
            &bus,
            &[2],
            true,
        )
        .await;
        let evicted_key = hex::encode(clients[5].own_leaf_signature_key().unwrap());
        let removal = |target_idx| HarnessIntent::RemoveOwnAccountDevices {
            sender_idx: 4,
            target_idx,
        };
        let prefix =
            drive_to_convergence(&mut clients, &bus, &[removal(0), removal(5)], true).await;
        assert_eq!(prefix.commits_authored, 1);
        assert!(prefix.ever_removed[5]);
        for survivor in &clients[..5] {
            let group = survivor.canonical_group_snapshot();
            assert_eq!(group.leaves.len(), 5);
            assert!(
                !group
                    .leaves
                    .iter()
                    .any(|leaf| leaf.signature_public_key_hex == evicted_key)
            );
        }
        let clients = &mut clients[..5];
        for client in clients.iter_mut() {
            client.drain_events();
        }
        let outcome = drive_to_convergence(clients, &bus, &intents, false).await;
        assert_pq_group_invariants(clients, &outcome, true);
    });
}

proptest! {
    #![proptest_config(property_cases(6, 120))]

    /// Property (b-multidevice) — N:1 devices-per-account under native `0x0020`
    /// + `0x800d` + `0x8011` + `0x8014` with concurrent sends, self-updates,
    /// admin removes, and `RemoveOwnAccountDevices` under varied delivery.
    #[test]
    fn prop_pq_multi_device_account_devices_convergence(
        intents in multi_device_intent_seq(5, 1..8),
        profile in delivery_profile(),
    ) {
        pq_multi_device_account_devices_convergence(intents, profile);
    }
}

fn remove(target_idx: usize) -> HarnessIntent {
    HarnessIntent::Remove {
        remover_idx: 0,
        target_idx,
    }
}

fn witness(sender_idx: usize) -> HarnessIntent {
    HarnessIntent::Send {
        sender_idx,
        payload: vec![0],
    }
}

/// Regression for #4057 / CI runs 47495297025 & 47622948093: under `Reverse`
/// delivery, follow-up commits after an `Invite` arrive at the standby client
/// before its Welcome (`UnknownGroup`), and must catch the invitee up via
/// post-join relay backfill once the Welcome lands.
#[test]
fn regression_reverse_invite_then_followup_commit_converges() {
    for followup in [HarnessIntent::SelfUpdate { sender_idx: 0 }, remove(1)] {
        let intents = [
            HarnessIntent::Invite {
                inviter_idx: 0,
                invitee_idx: 3,
            },
            followup,
        ];
        rt().block_on(async {
            let bus = TransportBus::with_policy(DeliveryProfile::Reverse.into_policy());
            let mut clients = setup_group(3, 4, &bus, &[]).await;
            let outcome = drive_intents(&mut clients, &bus, &intents, false).await;
            assert!(outcome.ever_invited[3]);
            assert_eq!(outcome.commits_authored, 2);
            let removed = matches!(intents[1], HarnessIntent::Remove { .. });
            assert_eq!(outcome.ever_removed[1], removed);
            let queued = bus.queued_messages();
            assert_eq!(queued.len(), 3);
            assert!(matches!(
                queued[0].envelope,
                TransportEnvelope::Welcome { .. }
            ));
            bus.deliver_all();
            let inbound = bus.mailbox_snapshot(clients[3].bus_id);
            assert!(
                inbound
                    .iter()
                    .map(|m| &m.id)
                    .eq(queued.iter().rev().map(|m| &m.id))
            );
            drain_quiescence(&mut clients, &bus).await;
            let ledger = clients[3].scenario_input_ledger();
            let commits: Vec<_> = ledger
                .iter()
                .filter(|e| e.kind == cgka_conformance_simulator::ScenarioInputKind::Commit)
                .collect();
            assert_eq!(commits.len(), 2);
            for commit in &commits {
                assert_eq!(
                    (commit.ignored, commit.ingest_attempts),
                    (1, 2),
                    "{commit:?}"
                );
            }
            assert_eq!(commits.iter().filter(|c| c.ingest_accepted == 1).count(), 1);
            assert_eq!(clients[3].epoch().0, 3);
            assert_eq!(clients[3].members().len(), if removed { 3 } else { 4 });
            assert_eq!(
                client_sees_member(&clients[3], &clients[1].member_id()),
                !removed
            );
            assert_eq!(
                clients[3].canonical_group_snapshot(),
                clients[0].canonical_group_snapshot()
            );
            assert_live_clients_converged(&mut clients, &bus, &outcome, false).await;
        });
    }
}

/// Regression for #4049: when a privileged `Remove` competes at the same epoch
/// with an ordinary `SelfUpdate` witnessed by a `PeelDeferred` app message on
/// the rival branch, the removal target must peel the deferred witness before
/// freezing a branch so all live clients converge on the witnessed branch.
#[test]
fn regression_contested_remove_vs_witnessed_self_update_converges() {
    for (target, sender, profile) in [
        (2, 1, DeliveryProfile::Ordered),
        (
            1,
            2,
            DeliveryProfile::SeededRandom {
                seed: 353_759_627_224_408,
            },
        ),
    ] {
        rt().block_on(async {
            let bus = TransportBus::with_policy(profile.into_policy());
            let mut clients = setup_group(3, 4, &bus, &[]).await;
            let intents = [
                remove(target),
                HarnessIntent::SelfUpdate { sender_idx: sender },
                witness(sender),
            ];
            let outcome = drive_intents(&mut clients, &bus, &intents, false).await;
            assert_eq!(outcome.commits_authored, 2);
            assert!(outcome.ever_removed[target]);
            assert_eq!(outcome.own_sent_payloads[sender], [vec![0]]);
            let witnessed = clients[sender].canonical_group_snapshot();
            drain_quiescence(&mut clients, &bus).await;
            for (idx, client) in clients[..3].iter_mut().enumerate() {
                assert_eq!(client.epoch().0, 2);
                assert_eq!(client.members().len(), 3);
                assert_eq!(client.canonical_group_snapshot(), witnessed);
                if idx != sender {
                    assert_eq!(client.received_app_payloads(), [vec![0]], "client-{idx}");
                }
            }
            assert_live_clients_converged(&mut clients, &bus, &outcome, false).await;
        });
    }
}

/// Regression for #4135 / #4155 (CI runs 48044405400 & 48289502528): when a
/// `Remove` branch wins on surviving members via post-removal follow-up commits
/// or app witnesses sealed under the post-removal epoch exporter secret, the
/// evicted target cryptographically cannot peel that post-removal traffic
/// (`openmls_projection.rs`, mdk#2861) and its view is indistinguishable from
/// `#4049` where the witnessed rival branch wins. Surviving canonical members
/// must still converge and communicate while the evicted target is stranded on
/// the losing branch with zero canonical decryptability.
#[test]
fn regression_removed_member_stranded_on_losing_branch_converges_live_roster() {
    let remove = remove(2);
    let update = HarnessIntent::SelfUpdate { sender_idx: 1 };
    for (intents, depth) in [
        ([update.clone(), remove.clone(), witness(1), witness(0)], 1),
        (
            [
                remove,
                update,
                witness(1),
                HarnessIntent::SelfUpdate { sender_idx: 0 },
            ],
            2,
        ),
    ] {
        rt().block_on(async {
            let bus = TransportBus::with_policy(DeliveryProfile::Ordered.into_policy());
            let mut clients = setup_group(3, 4, &bus, &[]).await;
            let outcome = drive_intents(&mut clients, &bus, &intents, false).await;
            assert!(outcome.ever_removed[2]);
            assert_eq!(outcome.commits_authored, 1 + depth);
            assert_eq!(outcome.own_sent_payloads[1], [vec![0]]);
            if depth == 1 {
                assert_eq!(outcome.own_sent_payloads[0], [vec![0]]);
            }
            let removal = clients[0].canonical_group_snapshot();
            drain_quiescence(&mut clients, &bus).await;
            for survivor in &clients[..2] {
                assert_eq!(survivor.epoch().0, 1 + depth as u64);
                assert_eq!(survivor.members().len(), 2);
                assert!(!client_sees_member(survivor, &clients[2].member_id()));
                assert_eq!(survivor.canonical_group_snapshot(), removal);
            }
            assert_live_clients_converged(&mut clients, &bus, &outcome, false).await;
        });
    }
}

// ── Property (k) — restart equivalence for stored convergence input ───────

fn stored_convergence_restart_equivalence(name: String, committer_idx: usize, pq: bool) {
    rt().block_on(async {
        let bus = TransportBus::ordered();
        let committer_idx = committer_idx % 2;
        let admins = &[committer_idx];
        let (mut clients, checkpoint) = if pq {
            let clients = setup_pq_group_with_accounts(
                &["pq-restart-0", "pq-restart-1", "pq-restart-2"],
                3,
                &bus,
                admins,
                false,
            )
            .await;
            (clients, "pq-restart-equivalence")
        } else {
            (setup_group(3, 3, &bus, admins).await, "restart-equivalence")
        };
        let group_id = clients[0].group_id();
        let res = clients[committer_idx]
            .engine_mut()
            .send(SendIntent::UpdateGroupData {
                group_id: group_id.clone(),
                name: Some(name),
                description: None,
            })
            .expect(if pq {
                "committer creates PQ group-data update"
            } else {
                "committer creates group-data update"
            });
        let (commit, pending) = match res {
            SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
            other => panic!("expected GroupEvolution, got {other:?}"),
        };
        clients[committer_idx].confirm(pending).await;
        clients[2].engine_mut().ingest(commit).expect(if pq {
            "observer buffers stored PQ convergence input"
        } else {
            "observer buffers stored convergence input"
        });
        clients[2].freeze_convergence_pass(&group_id);
        clients[2].checkpoint_convergence(&group_id, checkpoint);
        let live_result = clients[2].converge_stored_at(&group_id, 1_000_000);
        let live_epoch = clients[2].epoch().0;
        let live_name = clients[2].group_name();
        let live_member_count = clients[2].members().len();
        if pq {
            let live_suite = clients[2].group_ciphersuite().expect("PQ suite");
            prop_assert(
                live_suite,
                POST_QUANTUM_CIPHERSUITE,
                "live PQ stored convergence must stay on 0x0020",
            );
        }
        clients[2].restore_convergence_checkpoint(checkpoint);
        let restarted_result = clients[2].converge_stored_at(&group_id, 1_000_000);

        prop_assert(
            restarted_result,
            live_result,
            if pq {
                "restart should not change PQ stored convergence result"
            } else {
                "restart should not change stored convergence result"
            },
        );
        prop_assert(
            clients[2].epoch().0,
            live_epoch,
            if pq {
                "restart should not change PQ converged epoch"
            } else {
                "restart should not change converged epoch"
            },
        );
        prop_assert(
            clients[2].group_name(),
            live_name,
            if pq {
                "restart should not change PQ converged group name"
            } else {
                "restart should not change converged group name"
            },
        );
        prop_assert(
            clients[2].members().len(),
            live_member_count,
            if pq {
                "restart should not change PQ converged membership"
            } else {
                "restart should not change converged membership"
            },
        );
        if pq {
            prop_assert(
                clients[2]
                    .group_ciphersuite()
                    .expect("PQ suite after restart"),
                POST_QUANTUM_CIPHERSUITE,
                "restart should preserve 0x0020 ciphersuite",
            );
        }
    });
}

proptest! {
    #![proptest_config(property_cases(8, 40))]

    /// Property (k) — stored convergence input produces the same result
    /// before and after rebuilding the engine over the same storage snapshot.
    #[test]
    fn prop_stored_convergence_restart_equivalence(
        name in ascii_label(12),
        committer_idx in 0usize..2,
    ) {
        stored_convergence_restart_equivalence(name, committer_idx, false);
    }
}

proptest! {
    #![proptest_config(property_cases(6, 40))]

    /// Property (k-pq) — stored convergence input under native `0x0020` +
    /// `ProtocolProfile::Current` + `0x8011` + `0x8014` produces the same
    /// result before and after rebuilding the engine over the same storage.
    #[test]
    fn prop_pq_stored_convergence_restart_equivalence(
        name in ascii_label(12),
        committer_idx in 0usize..2,
    ) {
        stored_convergence_restart_equivalence(name, committer_idx, true);
    }
}

// ── Property (j) — group-data update publish lifecycle ────────────────────

fn group_data_update_publish_lifecycle(name: String, outcome: ConfirmOutcome) {
    rt().block_on(async {
        let bus = TransportBus::ordered();
        let mut clients = setup_group(2, 2, &bus, &[]).await;
        let group_id = clients[0].group_id();
        let original = clients[0].storage().get_group(&group_id).unwrap();
        let epoch_before = clients[0].epoch().0;

        let pending = clients[0].update_group_data(name.clone()).await;
        prop_assert(
            clients[0].epoch().0,
            epoch_before + 1,
            "group-data update should project next epoch",
        );
        prop_assert(
            clients[0].storage().get_group(&group_id).unwrap().name,
            name.clone(),
            "group-data update should project new name",
        );

        match outcome {
            ConfirmOutcome::Confirm => {
                clients[0].confirm(pending).await;
                prop_assert(
                    clients[0].epoch().0,
                    epoch_before + 1,
                    "confirmed group-data update should stay at projected epoch",
                );
                prop_assert(
                    clients[0].storage().get_group(&group_id).unwrap().name,
                    name,
                    "confirmed group-data update should keep projected name",
                );
            }
            ConfirmOutcome::Fail => {
                clients[0].fail(pending).await;
                prop_assert(
                    clients[0].epoch().0,
                    epoch_before,
                    "failed group-data update should restore prior epoch",
                );
                prop_assert(
                    clients[0].storage().get_group(&group_id).unwrap().name,
                    original.name,
                    "failed group-data update should restore prior name",
                );

                let retry_name = format!("retry-{name}");
                let retry = clients[0].update_group_data(retry_name.clone()).await;
                clients[0].confirm(retry).await;
                prop_assert(
                    clients[0].epoch().0,
                    epoch_before + 1,
                    "group should be reusable after group-data rollback",
                );
                prop_assert(
                    clients[0].storage().get_group(&group_id).unwrap().name,
                    retry_name,
                    "retry after rollback should publish normally",
                );
            }
        }
    });
}

proptest! {
    #![proptest_config(property_cases(12, 200))]

    /// Property (j) — group-data update publish success keeps the projected
    /// state; publish failure restores the prior stable state and permits a
    /// retry.
    #[test]
    fn prop_group_data_update_publish_lifecycle(
        name in ascii_label(12),
        outcome in confirm_outcome(),
    ) {
        group_data_update_publish_lifecycle(name, outcome);
    }
}

// ── Property (a) — true same-id replay ────────────────────────────────────

fn true_same_id_replay(payload: Vec<u8>) {
    rt().block_on(async {
        let bus = TransportBus::ordered();
        let mut clients = setup_group(2, 2, &bus, &[]).await;

        // Alice sends and we capture the wrapped transport message.
        let captured = clients[0].send_app_capture(payload).await;

        bus.deliver_all();
        let outcomes = clients[1].tick().await;
        // First ingestion: Processed.
        let processed_count = outcomes
            .iter()
            .filter(|o| matches!(o, Ok(IngestOutcome::Processed)))
            .count();
        prop_assert(processed_count, 1, "first delivery should process");

        let epoch_before = clients[1].epoch();
        let events_before = clients[1].drain_events().len();

        // Re-inject the SAME TransportMessage directly into bob's mailbox.
        bus.inject(clients[1].bus_id, captured);
        let outcomes = clients[1].tick().await;
        let stale_count = outcomes
            .iter()
            .filter(|o| {
                matches!(
                    o,
                    Ok(IngestOutcome::Ignored {
                        category: InputRejectionCategory::Duplicate
                    })
                )
            })
            .count();
        prop_assert(stale_count, 1, "second delivery must be AlreadySeen");

        let epoch_after = clients[1].epoch();
        let events_after = clients[1].drain_events().len();
        prop_assert(epoch_after, epoch_before, "epoch must not change on replay");
        prop_assert(
            events_after,
            0,
            "no new events on replay (events_before was already drained)",
        );
        let _ = events_before;
    });
}

proptest! {
    #![proptest_config(property_cases(16, 500))]

    /// Property (a) — same `MessageId` ingested twice is exactly one
    /// `Processed` followed by `Stale { AlreadySeen }`. State unchanged.
    #[test]
    fn prop_true_same_id_replay(payload in prop::collection::vec(any::<u8>(), 1..16)) {
        true_same_id_replay(payload);
    }
}

// ── Property (c) — rollback ───────────────────────────────────────────────

fn rollback_property(outcome: ConfirmOutcome) {
    rt().block_on(async {
        let bus = TransportBus::ordered();
        let mut clients = setup_group(2, 2, &bus, &[]).await;

        let alice = &mut clients[0];
        let epoch_before = alice.epoch().0;

        let pending = alice.upgrade().await;
        // After upgrade, EpochState reports the projected new epoch.
        let projected = alice.epoch().0;
        prop_assert(projected, epoch_before + 1, "upgrade projects +1 epoch");

        match outcome {
            ConfirmOutcome::Confirm => {
                alice.confirm(pending).await;
                prop_assert(alice.epoch().0, epoch_before + 1, "confirm advances");
            }
            ConfirmOutcome::Fail => {
                alice.fail(pending).await;
                prop_assert(alice.epoch().0, epoch_before, "fail restores prior epoch");
                // Group is immediately re-usable: a second upgrade attempt
                // must succeed (proves Stable, not stuck).
                let pending2 = alice.upgrade().await;
                alice.confirm(pending2).await;
                prop_assert(
                    alice.epoch().0,
                    epoch_before + 1,
                    "post-rollback retry must advance",
                );
            }
        }
    });
}

proptest! {
    #![proptest_config(property_cases(8, 200))]

    /// Property (c) — confirm advances; fail rolls back; group is
    /// immediately re-usable in either case. Each iteration freshly
    /// constructs the group so the upgrade has something to upgrade.
    #[test]
    fn prop_upgrade_confirm_or_fail_round_trip(outcome in confirm_outcome()) {
        rollback_property(outcome);
    }
}
