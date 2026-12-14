//! Scenario traces for early cross-implementation test vectors.
//!
//! These records intentionally avoid implementation-local MLS bytes and group
//! ids. They capture the deterministic observable outcome a conforming engine
//! should produce after running the same scripted scenario.

use crate::{
    BidirectionalDecryptabilityObservation, HarnessClient, PendingWorkObservation,
    ScenarioInputLedgerEntry, ScenarioSpec,
};
use cgka_engine::conformance_snapshot::{
    ConformanceCanonicalStateSnapshot, ConformanceGroupSnapshot,
};
use cgka_traits::app_components::{ACCOUNT_DEVICES_COMPONENT_ID, MAX_LEAVES_PER_ACCOUNT};
use cgka_traits::engine::{AppMessageInvalidationReason, GroupEvent, GroupStateChange};
use marmot_forensics::AuditEventKind;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorFixture {
    pub scenario_name: String,
    pub vector_version: String,
    pub conformance_version: String,
    pub seed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_profile: Option<ApplicationProfileContract>,
    pub scenario: ScenarioSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_trace: Option<ScenarioTrace>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_outcomes: Vec<TraceExpectation>,
}

/// Portable registry-level contract attached to scenarios that pin an
/// application profile. Values use the specification's hexadecimal registry
/// notation so fixtures remain implementation-neutral.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationProfileContract {
    pub name: String,
    pub required_group_context_extensions: Vec<String>,
    pub required_proposals: Vec<String>,
    pub required_app_components: Vec<String>,
    pub required_group_context_state_components: Vec<String>,
    pub leaf_only_app_components: Vec<String>,
}

impl ApplicationProfileContract {
    /// Standard `current` application profile contract (`0x8003` + `0x8009`).
    pub fn current() -> Self {
        Self {
            name: "current".into(),
            required_group_context_extensions: vec!["0x0006".into()],
            required_proposals: vec!["0x0008".into()],
            required_app_components: vec!["0x8003".into(), "0x8009".into()],
            required_group_context_state_components: vec!["0x8003".into()],
            leaf_only_app_components: vec!["0x8009".into()],
        }
    }

    /// Post-quantum `current` application profile contract (`0x8003` + `0x8011`).
    pub fn current_pq() -> Self {
        Self {
            name: "current".into(),
            required_group_context_extensions: vec!["0x0006".into()],
            required_proposals: vec!["0x0008".into()],
            required_app_components: vec!["0x8003".into(), "0x8011".into()],
            required_group_context_state_components: vec!["0x8003".into()],
            leaf_only_app_components: vec!["0x8011".into()],
        }
    }
}

impl VectorFixture {
    pub fn compare_observed_trace(&self, observed: &ScenarioTrace) -> Vec<ExpectationFailure> {
        compare_trace_expectations(
            self.expected_trace.as_ref(),
            &self.expected_outcomes,
            observed,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectationFailure {
    pub kind: String,
    pub message: String,
    pub expected: Value,
    pub actual: Value,
}

pub type VectorMismatch = ExpectationFailure;

pub fn compare_trace_expectations(
    expected_trace: Option<&ScenarioTrace>,
    expected_outcomes: &[TraceExpectation],
    observed: &ScenarioTrace,
) -> Vec<ExpectationFailure> {
    let mut failures = Vec::new();
    if let Some(expected) = expected_trace
        && !fixture_trace_eq(expected, observed)
    {
        failures.push(ExpectationFailure {
            kind: "trace_mismatch".into(),
            message: format!(
                "expected exact trace for {} did not match observed trace",
                observed.name
            ),
            expected: json!(expected),
            actual: json!(observed),
        });
    }
    for expectation in expected_outcomes {
        expectation.compare(observed, &mut failures);
    }
    failures
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TraceExpectation {
    PendingResolution {
        step_index: usize,
        client: String,
        pending: String,
        resolution: String,
    },
    ExpectedError {
        step_index: usize,
        client: String,
        operation: String,
        error: String,
    },
    AdminPolicy {
        client: String,
        admins: Vec<String>,
    },
    ClientState {
        client: String,
        epoch: u64,
        member_count: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        received_payloads: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        added_members: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        removed_members: Option<Vec<String>>,
    },
    /// Require the latest application projection to contain exactly this
    /// payload multiset. Cross-sender order is deliberately ignored while
    /// duplicate and missing deliveries remain observable.
    ApplicationPayloadMultiset {
        client: String,
        payloads: Vec<String>,
    },
    /// Require the latest public profile projection to equal the requested
    /// values, rather than merely agreeing across clients.
    GroupProfile {
        client: String,
        name: String,
        description: String,
    },
    ClientsConverged {
        clients: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        epoch: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        member_count: Option<usize>,
    },
    /// Require the adopted canonical live-group projection to match exactly.
    ///
    /// Unlike `ClientsConverged`, this compares exact leaf identities and
    /// capabilities, required capabilities, application profile/state,
    /// lifecycle, GroupContext hash, and the conformance exporter commitment.
    /// Scenario-input dispositions are asserted separately through
    /// `ScenarioInputLedger`.
    ClientsExactlyEquivalent {
        clients: Vec<String>,
    },
    /// Require a named set of clients to remain on observably different
    /// canonical states. This is used for explicitly characterized protocol
    /// limits where automatic repair is not claimed.
    ClientsNotEquivalent {
        clients: Vec<String>,
        reason: String,
    },
    /// Require the client's adopted canonical state to require
    /// `marmot.group.account-devices.v1` exactly when `required` is true, and a
    /// state that requires it to satisfy the component's state rules: every
    /// leaf advertises it, the GroupContext carries no data under its id, and
    /// no account holds more than 20 leaves. Leaf data under the id is not in
    /// the canonical projection, so the engine's own validation covers it.
    AccountDevicesState {
        client: String,
        required: bool,
    },
    /// Require the latest observed group ciphersuite and capability state for
    /// `client` to match the expected MLS ciphersuite and app components.
    GroupCiphersuite {
        client: String,
        ciphersuite: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        is_post_quantum: Option<bool>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        required_app_components: Vec<u16>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        leaf_advertised_app_components: Vec<u16>,
    },
    /// Require the complete per-client commit/proposal/application input ledger.
    ScenarioInputLedger {
        client: String,
        entries: Vec<ScenarioInputLedgerEntry>,
    },
    /// Require every named client's exact progress snapshot to contain no
    /// outstanding local engine, client-addressed transport, or logical-input
    /// work.
    ///
    /// This is not an end-to-end delivery assertion for transport objects that
    /// a fault policy dropped. Assert recipient ledger/output dispositions
    /// separately when delivery is required.
    NoPendingWork {
        clients: Vec<String>,
    },
    /// Like [`Self::NoPendingWork`] for one client, but permit exactly the
    /// documented latecomer wart: a welcome-joined member retains its own join
    /// commit as one permanently deferred transport input (mirrored as one
    /// pending scenario input). Every other pending-work category must be
    /// empty, and the sole unresolved ledger input must be identified as the
    /// joiner's own transport-deferred `invite_members` commit, so unrelated
    /// deferred commits, messages, or outbound work still fail the
    /// expectation even when their aggregate counts coincide.
    NoPendingWorkExceptRetainedJoinCommit {
        client: String,
    },
    /// Require a completed active application-message probe in every direction
    /// between the named clients.
    ClientsBidirectionallyDecryptable {
        clients: Vec<String>,
    },
    ClientEpochChanges {
        client: String,
        changes: Vec<EpochChangeObservation>,
    },
    /// Assert against the client's **settled** convergence decision: the last
    /// convergence pass that actually evaluated a candidate set. Not
    /// count-based, and deliberately not any-match — the
    /// engine emits one decision per settle pass, and an earlier pass can select
    /// a branch a later pass supersedes, so any-match would let a vector bind to
    /// a superseded intermediate (or a trailing no-candidate pass). A field left
    /// `None` is not checked; `min_app_witness_score` asserts the winning branch
    /// scored at least that many app witnesses. With `client` set, the scope is
    /// that client's settled decision; with `client` `None`, any observed
    /// client's settled decision.
    ConvergenceDecision {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selected_branch_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selected_tip_epoch: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decisive_rule: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        witness_quorum_met: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_app_witness_score: Option<u64>,
    },
}

impl TraceExpectation {
    fn compare(&self, observed: &ScenarioTrace, mismatches: &mut Vec<ExpectationFailure>) {
        match self {
            TraceExpectation::PendingResolution {
                step_index,
                client,
                pending,
                resolution,
            } => {
                let expected = PendingResolutionObservation {
                    step_index: *step_index,
                    client: client.clone(),
                    pending: pending.clone(),
                    resolution: resolution.clone(),
                };
                if !observed.pending_resolutions.contains(&expected) {
                    mismatches.push(ExpectationFailure {
                        kind: "missing_pending_resolution".into(),
                        message: format!(
                            "missing pending resolution {pending}={resolution} for {client}"
                        ),
                        expected: json!(expected),
                        actual: json!(observed.pending_resolutions),
                    });
                }
            }
            TraceExpectation::ExpectedError {
                step_index,
                client,
                operation,
                error,
            } => {
                let expected = ScenarioErrorObservation {
                    step_index: *step_index,
                    client: client.clone(),
                    operation: operation.clone(),
                    error: error.clone(),
                };
                if !observed.errors.contains(&expected) {
                    mismatches.push(ExpectationFailure {
                        kind: "missing_expected_error".into(),
                        message: format!(
                            "missing expected {operation} error {error} for {client}"
                        ),
                        expected: json!(expected),
                        actual: json!(observed.errors),
                    });
                }
            }
            TraceExpectation::AdminPolicy { client, admins } => {
                let mut expected_admins = admins.clone();
                expected_admins.sort();
                match observed
                    .admin_policies
                    .iter()
                    .rev()
                    .find(|policy| policy.client == *client)
                {
                    Some(policy) if {
                        let mut observed_admins = policy.admins.clone();
                        observed_admins.sort();
                        observed_admins == expected_admins
                    } => {}
                    Some(policy) => mismatches.push(ExpectationFailure {
                        kind: "admin_policy_mismatch".into(),
                        message: format!(
                            "client {client} admin policy was {:?}",
                            policy.admins
                        ),
                        expected: json!({"client": client, "admins": admins}),
                        actual: json!(policy),
                    }),
                    None => mismatches.push(ExpectationFailure {
                        kind: "missing_admin_policy_observation".into(),
                        message: format!("missing admin policy observation for {client}"),
                        expected: json!(self),
                        actual: json!(observed.admin_policies),
                    }),
                }
            }
            TraceExpectation::ClientState {
                client,
                epoch,
                member_count,
                received_payloads,
                added_members,
                removed_members,
            } => match client_legacy_observation(observed, client) {
                Some(observation)
                    if observation.epoch == *epoch
                        && observation.member_count == *member_count
                        && received_payloads
                            .as_ref()
                            .is_none_or(|payloads| &observation.received_payloads == payloads)
                        && added_members
                            .as_ref()
                            .is_none_or(|members| &observation.added_members == members)
                        && removed_members
                            .as_ref()
                            .is_none_or(|members| &observation.removed_members == members) => {}
                Some(observation) => mismatches.push(ExpectationFailure {
                    kind: "client_state_mismatch".into(),
                    message: format!(
                        "client {client} state was epoch {}, members {}, payloads {:?}, added {:?}, removed {:?}",
                        observation.epoch,
                        observation.member_count,
                        observation.received_payloads,
                        observation.added_members,
                        observation.removed_members
                    ),
                    expected: json!({
                        "client": client,
                        "epoch": epoch,
                        "member_count": member_count,
                        "received_payloads": received_payloads,
                        "added_members": added_members,
                        "removed_members": removed_members,
                    }),
                    actual: json!(observation),
                }),
                None => missing_client(client, self, mismatches),
            },
            TraceExpectation::ApplicationPayloadMultiset { client, payloads } => {
                match client_legacy_observation(observed, client) {
                    Some(observation) => {
                        let mut expected = payloads.clone();
                        expected.sort();
                        let mut actual = observation.received_payloads.clone();
                        actual.sort();
                        if actual != expected {
                            mismatches.push(ExpectationFailure {
                                kind: "application_payload_multiset_mismatch".into(),
                                message: format!(
                                    "client {client} application payload multiset differed"
                                ),
                                expected: json!({
                                    "client": client,
                                    "payloads": expected,
                                }),
                                actual: json!({
                                    "client": client,
                                    "payloads": actual,
                                }),
                            });
                        }
                    }
                    None => missing_client(client, self, mismatches),
                }
            }
            TraceExpectation::GroupProfile {
                client,
                name,
                description,
            } => match client_legacy_observation(observed, client) {
                Some(observation)
                    if observation.group_name == *name
                        && observation.group_description == *description => {}
                Some(observation) => mismatches.push(ExpectationFailure {
                    kind: "group_profile_mismatch".into(),
                    message: format!("client {client} did not project the expected group profile"),
                    expected: json!({
                        "client": client,
                        "name": name,
                        "description": description,
                    }),
                    actual: json!({
                        "client": client,
                        "name": observation.group_name,
                        "description": observation.group_description,
                    }),
                }),
                None => missing_client(client, self, mismatches),
            },
            TraceExpectation::ClientsConverged {
                clients,
                epoch,
                member_count,
            } => {
                let mut observations = Vec::with_capacity(clients.len());
                for client in clients {
                    match client_legacy_observation(observed, client) {
                        Some(observation) => observations.push(observation),
                        None => {
                            missing_client(client, self, mismatches);
                            return;
                        }
                    }
                }
                if observations.is_empty() {
                    mismatches.push(ExpectationFailure {
                        kind: "empty_convergence_expectation".into(),
                        message: "clients_converged expectation did not name any clients".into(),
                        expected: json!(self),
                        actual: json!(observed.observations),
                    });
                    return;
                }

                let first_epoch = observations[0].epoch;
                let first_member_count = observations[0].member_count;
                let first_group_name = &observations[0].group_name;
                let first_group_description = &observations[0].group_description;
                let converged = observations.iter().all(|observation| {
                    observation.epoch == first_epoch
                        && observation.member_count == first_member_count
                        && &observation.group_name == first_group_name
                        && &observation.group_description == first_group_description
                });
                let epoch_matches = epoch.is_none_or(|expected| expected == first_epoch);
                let member_count_matches =
                    member_count.is_none_or(|expected| expected == first_member_count);
                if !(converged && epoch_matches && member_count_matches) {
                    mismatches.push(ExpectationFailure {
                        kind: "clients_not_converged".into(),
                        message: format!(
                            "clients {:?} did not converge to epoch {:?}, member_count {:?} \
                             (group profiles: {:?})",
                            clients,
                            epoch,
                            member_count,
                            observations
                                .iter()
                                .map(|observation| (
                                    observation.group_name.as_str(),
                                    observation.group_description.as_str(),
                                ))
                                .collect::<Vec<_>>()
                        ),
                        expected: json!({
                            "clients": clients,
                            "epoch": epoch,
                            "member_count": member_count,
                        }),
                        actual: json!(observations),
                    });
                }
            }
            TraceExpectation::ClientsExactlyEquivalent { clients } => {
                let mut snapshots = Vec::with_capacity(clients.len());
                for client in clients {
                    let Some(latest_observation) = client_observation(observed, client) else {
                        missing_client(client, self, mismatches);
                        return;
                    };
                    let Some(observation) = client_canonical_observation(observed, client) else {
                        mismatches.push(ExpectationFailure {
                            kind: "missing_canonical_state".into(),
                            message: format!(
                                "client {client} was not observed with observe_client_exact"
                            ),
                            expected: json!(self),
                            actual: json!(latest_observation),
                        });
                        return;
                    };
                    let snapshot = observation
                        .canonical_state
                        .as_ref()
                        .expect("canonical observation carries canonical state");
                    snapshots.push((client, snapshot));
                }
                if snapshots.is_empty() {
                    mismatches.push(ExpectationFailure {
                        kind: "empty_exact_equivalence_expectation".into(),
                        message: "clients_exactly_equivalent did not name any clients".into(),
                        expected: json!(self),
                        actual: json!(observed.observations),
                    });
                    return;
                }
                let first = snapshots[0].1;
                if snapshots.iter().any(|(_, snapshot)| *snapshot != first) {
                    mismatches.push(ExpectationFailure {
                        kind: "clients_not_exactly_equivalent".into(),
                        message: format!(
                            "clients {clients:?} have different canonical group snapshots"
                        ),
                        expected: json!({
                            "clients": clients,
                            "canonical_state": first,
                        }),
                        actual: json!(
                            snapshots
                                .into_iter()
                                .map(|(client, snapshot)| json!({
                                    "client": client,
                                    "canonical_state": snapshot,
                                }))
                                .collect::<Vec<_>>()
                        ),
                    });
                }
            }
            TraceExpectation::ClientsNotEquivalent { clients, reason } => {
                let mut snapshots = Vec::with_capacity(clients.len());
                for client in clients {
                    let Some(observation) = client_canonical_observation(observed, client) else {
                        missing_client(client, self, mismatches);
                        return;
                    };
                    snapshots.push((
                        client,
                        observation
                            .canonical_state
                            .as_ref()
                            .expect("canonical observation carries canonical state"),
                    ));
                }
                if snapshots.len() < 2 {
                    mismatches.push(ExpectationFailure {
                        kind: "insufficient_non_equivalence_clients".into(),
                        message: "clients_not_equivalent must name at least two clients".into(),
                        expected: json!(self),
                        actual: json!(snapshots),
                    });
                    return;
                }
                let duplicate_pair = snapshots.iter().enumerate().find_map(|(left, item)| {
                    snapshots[(left + 1)..]
                        .iter()
                        .find(|other| item.1 == other.1)
                        .map(|other| (item.0, other.0))
                });
                if let Some((left, right)) = duplicate_pair {
                    mismatches.push(ExpectationFailure {
                        kind: "clients_unexpectedly_equivalent".into(),
                        message: format!(
                            "clients {left} and {right} were equivalent despite named pairwise non-equivalence: {reason}"
                        ),
                        expected: json!({
                            "clients": clients,
                            "reason": reason,
                            "equivalent": false,
                        }),
                        actual: json!(snapshots),
                    });
                }
            }
            TraceExpectation::AccountDevicesState { client, required } => {
                let Some(observation) = client_canonical_observation(observed, client) else {
                    mismatches.push(ExpectationFailure {
                        kind: "missing_canonical_state".into(),
                        message: format!(
                            "client {client} was not observed with observe_client_exact"
                        ),
                        expected: json!(self),
                        actual: client_observation(observed, client)
                            .map_or(Value::Null, |observation| json!(observation)),
                    });
                    return;
                };
                let Some(ConformanceCanonicalStateSnapshot::Live(snapshot)) =
                    observation.canonical_state.as_ref()
                else {
                    mismatches.push(ExpectationFailure {
                        kind: "account_devices_state_not_live".into(),
                        message: format!("client {client} has no live canonical group state"),
                        expected: json!(self),
                        actual: json!(observation.canonical_state),
                    });
                    return;
                };
                let actual = account_devices_state(snapshot);
                if actual.required != *required || !actual.violations.is_empty() {
                    mismatches.push(ExpectationFailure {
                        kind: "account_devices_state_mismatch".into(),
                        message: format!(
                            "client {client} account-devices state: required {}, violations {:?}",
                            actual.required, actual.violations
                        ),
                        expected: json!({ "required": required, "violations": [] }),
                        actual: json!(actual),
                    });
                }
            }
            TraceExpectation::GroupCiphersuite {
                client,
                ciphersuite,
                is_post_quantum,
                required_app_components,
                leaf_advertised_app_components,
            } => {
                let Some(actual) = observed
                    .group_ciphersuites
                    .iter()
                    .rev()
                    .find(|obs| obs.client == *client)
                else {
                    mismatches.push(ExpectationFailure {
                        kind: "missing_group_ciphersuite_observation".into(),
                        message: format!("missing group ciphersuite observation for {client}"),
                        expected: json!(self),
                        actual: Value::Null,
                    });
                    return;
                };
                let missing_required: Vec<u16> = required_app_components
                    .iter()
                    .copied()
                    .filter(|id| !actual.required_app_components.contains(id))
                    .collect();
                let missing_advertised: Vec<u16> = leaf_advertised_app_components
                    .iter()
                    .copied()
                    .filter(|id| !actual.leaf_advertised_app_components.contains(id))
                    .collect();
                let pq_matches =
                    is_post_quantum.is_none_or(|expected| actual.is_post_quantum == expected);
                if actual.ciphersuite != *ciphersuite
                    || !pq_matches
                    || !missing_required.is_empty()
                    || !missing_advertised.is_empty()
                {
                    mismatches.push(ExpectationFailure {
                        kind: "group_ciphersuite_mismatch".into(),
                        message: format!(
                            "client {client} group ciphersuite state did not match expected 0x{ciphersuite:04x}"
                        ),
                        expected: json!(self),
                        actual: json!(actual),
                    });
                }
            }
            TraceExpectation::ScenarioInputLedger { client, entries } => {
                match client_canonical_observation(observed, client)
                    .or_else(|| client_observation(observed, client))
                {
                    Some(observation)
                        if fixture_ledger_eq(&observation.scenario_input_ledger, entries) => {}
                    Some(observation) => mismatches.push(ExpectationFailure {
                        kind: "scenario_input_ledger_mismatch".into(),
                        message: format!(
                            "client {client} scenario-input disposition ledger did not match"
                        ),
                        expected: json!(entries),
                        actual: json!(observation.scenario_input_ledger),
                    }),
                    None => missing_client(client, self, mismatches),
                }
            }
            TraceExpectation::NoPendingWork { clients } => {
                if clients.is_empty() {
                    mismatches.push(ExpectationFailure {
                        kind: "empty_no_pending_work_expectation".into(),
                        message: "no_pending_work did not name any clients".into(),
                        expected: json!(self),
                        actual: json!(observed.observations),
                    });
                    return;
                }
                for client in clients {
                    let Some(latest_observation) = client_observation(observed, client) else {
                        missing_client(client, self, mismatches);
                        return;
                    };
                    let Some(observation) = client_pending_work_observation(observed, client) else {
                        mismatches.push(ExpectationFailure {
                            kind: "missing_pending_work_observation".into(),
                            message: format!(
                                "client {client} was not observed with observe_client_exact"
                            ),
                            expected: json!(self),
                            actual: json!(latest_observation),
                        });
                        continue;
                    };
                    let pending_work = observation
                        .pending_work
                        .as_ref()
                        .expect("pending-work observation carries pending work");
                    if !pending_work.is_empty() {
                        mismatches.push(ExpectationFailure {
                            kind: "pending_work_remaining".into(),
                            message: format!(
                                "client {client} still has pending work in {:?}",
                                pending_work.blocking_subsystems()
                            ),
                            expected: json!({
                                "client": client,
                                "pending_work": PendingWorkObservation::default(),
                            }),
                            actual: json!(pending_work),
                        });
                    }
                }
            }
            TraceExpectation::NoPendingWorkExceptRetainedJoinCommit { client } => {
                let Some(latest_observation) = client_observation(observed, client) else {
                    missing_client(client, self, mismatches);
                    return;
                };
                let Some(observation) = client_pending_work_observation(observed, client) else {
                    mismatches.push(ExpectationFailure {
                        kind: "missing_pending_work_observation".into(),
                        message: format!(
                            "client {client} was not observed with observe_client_exact"
                        ),
                        expected: json!(self),
                        actual: json!(latest_observation),
                    });
                    return;
                };
                let pending_work = observation
                    .pending_work
                    .as_ref()
                    .expect("pending-work observation carries pending work");
                let mut allowed = PendingWorkObservation::default();
                allowed.engine.stored_transport_deferred_messages = 1;
                allowed.scenario_inputs_pending = 1;
                if pending_work != &allowed {
                    mismatches.push(ExpectationFailure {
                        kind: "pending_work_beyond_retained_join_commit".into(),
                        message: format!(
                            "client {client} pending work is not exactly the retained join \
                             commit; blocking subsystems {:?}",
                            pending_work.blocking_subsystems()
                        ),
                        expected: json!({
                            "client": client,
                            "pending_work": allowed,
                        }),
                        actual: json!(pending_work),
                    });
                    return;
                }
                // Aggregate counts alone cannot identify the artifact: pin the
                // sole unresolved ledger input to the joiner's own join commit
                // (the invite_members commit, retained as one transport-deferred
                // ingest).
                let unresolved = observation
                    .scenario_input_ledger
                    .iter()
                    .filter(|entry| entry.pending)
                    .collect::<Vec<_>>();
                let is_retained_join_commit = |entry: &ScenarioInputLedgerEntry| {
                    entry.kind == crate::ScenarioInputKind::Commit
                        && entry.scenario_id.ends_with(":invite_members")
                        && entry.transport_deferred == 1
                };
                if unresolved.len() != 1 || !is_retained_join_commit(unresolved[0]) {
                    mismatches.push(ExpectationFailure {
                        kind: "retained_pending_input_is_not_the_join_commit".into(),
                        message: format!(
                            "client {client} must retain exactly one unresolved input: its own \
                             transport-deferred invite_members join commit"
                        ),
                        expected: json!(self),
                        actual: json!(unresolved),
                    });
                }
            }
            TraceExpectation::ClientsBidirectionallyDecryptable { clients } => {
                let mut unique_clients = clients.clone();
                unique_clients.sort();
                unique_clients.dedup();
                if clients.len() < 2 || unique_clients.len() != clients.len() {
                    mismatches.push(ExpectationFailure {
                        kind: "invalid_bidirectional_decryptability_expectation".into(),
                        message: "clients_bidirectionally_decryptable requires at least two unique clients"
                            .into(),
                        expected: json!(self),
                        actual: json!(observed.decryptability_probes),
                    });
                    return;
                }
                let Some(probe) = observed
                    .decryptability_probes
                    .iter()
                    .rev()
                    .find(|probe| probe.matches_clients(clients))
                else {
                    mismatches.push(ExpectationFailure {
                        kind: "missing_bidirectional_decryptability_probe".into(),
                        message: format!(
                            "no bidirectional decryptability probe was run for clients {clients:?}"
                        ),
                        expected: json!(self),
                        actual: json!(observed.decryptability_probes),
                    });
                    return;
                };
                if !probe.succeeded() {
                    let failed_edges = probe
                        .failed_edges()
                        .into_iter()
                        .map(|edge| format!("{}->{}", edge.sender, edge.recipient))
                        .collect::<Vec<_>>();
                    mismatches.push(ExpectationFailure {
                        kind: "bidirectional_decryptability_failed".into(),
                        message: format!(
                            "application-message decryptability failed for directed edges {failed_edges:?}"
                        ),
                        expected: json!({
                            "clients": clients,
                            "all_directional_probes_delivered": true,
                        }),
                        actual: json!(probe),
                    });
                }
            }
            TraceExpectation::ClientEpochChanges { client, changes } => {
                match client_observation(observed, client) {
                    Some(observation) if &observation.epoch_changes == changes => {}
                    Some(observation) => mismatches.push(ExpectationFailure {
                        kind: "client_epoch_changes_mismatch".into(),
                        message: format!(
                            "client {client} epoch changes were {:?}",
                            observation.epoch_changes
                        ),
                        expected: json!(changes),
                        actual: json!(observation.epoch_changes),
                    }),
                    None => missing_client(client, self, mismatches),
                }
            }
            TraceExpectation::ConvergenceDecision {
                client,
                selected_branch_id,
                selected_tip_epoch,
                decisive_rule,
                witness_quorum_met,
                min_app_witness_score,
            } => {
                compare_convergence_decision(
                    ConvergenceDecisionExpectation {
                        client: client.as_deref(),
                        selected_branch_id: selected_branch_id.as_deref(),
                        selected_tip_epoch: *selected_tip_epoch,
                        decisive_rule: decisive_rule.as_deref(),
                        witness_quorum_met: *witness_quorum_met,
                        min_app_witness_score: *min_app_witness_score,
                    },
                    observed,
                    mismatches,
                );
            }
        }
    }
}

fn fixture_trace_eq(expected: &ScenarioTrace, observed: &ScenarioTrace) -> bool {
    let mut expected = expected.clone();
    let mut observed = observed.clone();
    clear_wall_clock_ledger_measurements(&mut expected);
    clear_wall_clock_ledger_measurements(&mut observed);
    expected == observed
}

fn fixture_ledger_eq(
    expected: &[ScenarioInputLedgerEntry],
    observed: &[ScenarioInputLedgerEntry],
) -> bool {
    let normalize = |entries: &[ScenarioInputLedgerEntry]| {
        entries
            .iter()
            .cloned()
            .map(|mut entry| {
                entry.blocked_send_duration_us = 0;
                entry
            })
            .collect::<Vec<_>>()
    };
    normalize(expected) == normalize(observed)
}

fn clear_wall_clock_ledger_measurements(trace: &mut ScenarioTrace) {
    for observation in &mut trace.observations {
        for entry in &mut observation.scenario_input_ledger {
            entry.blocked_send_duration_us = 0;
        }
    }
    for observation in &mut trace.decryptability_probes {
        for probe in &mut observation.probes {
            if let Some(entry) = &mut probe.recipient_ledger {
                entry.blocked_send_duration_us = 0;
            }
        }
    }
}

struct ConvergenceDecisionExpectation<'a> {
    client: Option<&'a str>,
    selected_branch_id: Option<&'a str>,
    selected_tip_epoch: Option<u64>,
    decisive_rule: Option<&'a str>,
    witness_quorum_met: Option<bool>,
    min_app_witness_score: Option<u64>,
}

impl ConvergenceDecisionExpectation<'_> {
    fn matches(&self, decision: &ConvergenceDecisionObservation) -> bool {
        self.selected_branch_id
            .is_none_or(|id| decision.selected_branch_id.as_deref() == Some(id))
            && self
                .selected_tip_epoch
                .is_none_or(|epoch| decision.selected_tip_epoch == Some(epoch))
            && self
                .decisive_rule
                .is_none_or(|rule| decision.decisive_rule.as_deref() == Some(rule))
            && self
                .witness_quorum_met
                .is_none_or(|met| decision.witness_quorum_met == met)
            && self.min_app_witness_score.is_none_or(|min| {
                decision
                    .selected_app_witness_score
                    .is_some_and(|score| score >= min)
            })
    }

    fn expected_json(&self) -> Value {
        json!({
            "client": self.client,
            "selected_branch_id": self.selected_branch_id,
            "selected_tip_epoch": self.selected_tip_epoch,
            "decisive_rule": self.decisive_rule,
            "witness_quorum_met": self.witness_quorum_met,
            "min_app_witness_score": self.min_app_witness_score,
        })
    }
}

/// The client's settled convergence decision: the last pass that actually
/// evaluated a candidate set. The engine emits one decision per settle pass, so
/// this skips both superseded intermediates and trailing no-candidate passes.
fn settled_decision(
    decisions: &[ConvergenceDecisionObservation],
) -> Option<&ConvergenceDecisionObservation> {
    decisions
        .iter()
        .rev()
        .find(|decision| decision.candidate_count > 0)
}

fn compare_convergence_decision(
    expectation: ConvergenceDecisionExpectation<'_>,
    observed: &ScenarioTrace,
    mismatches: &mut Vec<ExpectationFailure>,
) {
    let settled: Vec<&ConvergenceDecisionObservation> = match expectation.client {
        Some(client) => match client_observation(observed, client) {
            Some(observation) => settled_decision(&observation.convergence_decisions)
                .into_iter()
                .collect(),
            None => {
                mismatches.push(ExpectationFailure {
                    kind: "missing_client_observation".into(),
                    message: format!("missing observation for client {client}"),
                    expected: expectation.expected_json(),
                    actual: Value::Null,
                });
                return;
            }
        },
        None => observed
            .observations
            .iter()
            .filter_map(|observation| settled_decision(&observation.convergence_decisions))
            .collect(),
    };
    if settled.iter().any(|decision| expectation.matches(decision)) {
        return;
    }
    mismatches.push(ExpectationFailure {
        kind: "missing_convergence_decision".into(),
        message: "no settled convergence decision matched the expectation".into(),
        expected: expectation.expected_json(),
        actual: json!(settled),
    });
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioTrace {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_resolutions: Vec<PendingResolutionObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<ScenarioErrorObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admin_policies: Vec<ScenarioAdminPolicyObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_ciphersuites: Vec<ScenarioGroupCiphersuiteObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decryptability_probes: Vec<BidirectionalDecryptabilityObservation>,
    pub observations: Vec<ClientObservation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingResolutionObservation {
    pub step_index: usize,
    pub client: String,
    pub pending: String,
    pub resolution: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioErrorObservation {
    pub step_index: usize,
    pub client: String,
    pub operation: String,
    pub error: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioAdminPolicyObservation {
    pub client: String,
    pub admins: Vec<String>,
}

/// Implementation-neutral observation of a client's active group ciphersuite
/// and required/advertised app components.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioGroupCiphersuiteObservation {
    pub client: String,
    pub ciphersuite: u16,
    pub is_post_quantum: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_app_components: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leaf_advertised_app_components: Vec<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientObservation {
    pub client: String,
    pub epoch: u64,
    pub member_count: usize,
    /// Branch-sensitive group name mirrored from signed group-profile state.
    ///
    /// `UpdateGroupData` commits change only the group name/description, which
    /// the epoch/member_count facts cannot distinguish. Recording the observed
    /// name lets `ClientsConverged` reject a permanent group-data fork where the
    /// committers share an epoch and member count but settled on different
    /// branches. Defaulted for backward compatibility with serialized traces
    /// that predate the field.
    #[serde(default)]
    pub group_name: String,
    /// Branch-sensitive group description mirrored from signed group-profile state.
    #[serde(default)]
    pub group_description: String,
    /// Adopted canonical live-group projection. Legacy observations leave this
    /// absent; strict reliability scenarios opt in through
    /// [`observe_client_exact`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_state: Option<ConformanceCanonicalStateSnapshot>,
    /// Application-message dispositions observed through public simulator
    /// send, ingest, and event boundaries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scenario_input_ledger: Vec<ScenarioInputLedgerEntry>,
    /// Instantaneous progress snapshot used only by strict observations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_work: Option<PendingWorkObservation>,
    #[serde(default)]
    pub event_counts: ClientEventCounts,
    pub received_payloads: Vec<String>,
    #[serde(default)]
    pub added_members: Vec<String>,
    /// Additions in this event window withdrawn by the final verdict for their origin commit.
    /// Raw additions and removals remain unchanged; withdrawal is not a new removal.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub withdrawn_added_members: Vec<String>,
    pub removed_members: Vec<String>,
    #[serde(default)]
    pub epoch_changes: Vec<EpochChangeObservation>,
    #[serde(default)]
    pub app_invalidations: Vec<AppInvalidationObservation>,
    /// Convergence decisions the engine emitted, captured via the forensic
    /// recorder (no `GroupEvent` carries them). Defaulted for backward
    /// compatibility with serialized traces that predate the field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub convergence_decisions: Vec<ConvergenceDecisionObservation>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientEventCounts {
    pub message_received: usize,
    pub member_added: usize,
    pub member_removed: usize,
    pub epoch_changed: usize,
    pub app_invalidated: usize,
}

fn client_observation<'a>(
    observed: &'a ScenarioTrace,
    client: &str,
) -> Option<&'a ClientObservation> {
    observed
        .observations
        .iter()
        .rev()
        .find(|observation| observation.client == client)
}

fn client_canonical_observation<'a>(
    observed: &'a ScenarioTrace,
    client: &str,
) -> Option<&'a ClientObservation> {
    observed
        .observations
        .iter()
        .rev()
        .find(|observation| observation.client == client && observation.canonical_state.is_some())
}

/// What a canonical state shows of `marmot.group.account-devices.v1`.
/// Violations are aggregate descriptions with no identities.
#[derive(Debug, Serialize)]
struct AccountDevicesStateObservation {
    required: bool,
    violations: Vec<String>,
}

fn account_devices_state(snapshot: &ConformanceGroupSnapshot) -> AccountDevicesStateObservation {
    let required = snapshot
        .required_capabilities
        .app_components
        .contains(&ACCOUNT_DEVICES_COMPONENT_ID);
    let mut violations = Vec::new();
    if !required {
        return AccountDevicesStateObservation {
            required,
            violations,
        };
    }
    let unsupported = snapshot
        .leaves
        .iter()
        .filter(|leaf| {
            !leaf
                .capabilities
                .app_components
                .contains(&ACCOUNT_DEVICES_COMPONENT_ID)
        })
        .count();
    if unsupported > 0 {
        violations.push(format!(
            "{unsupported} leaves do not advertise the component"
        ));
    }
    if snapshot
        .app_components
        .iter()
        .any(|component| component.component_id == ACCOUNT_DEVICES_COMPONENT_ID)
    {
        violations.push("the GroupContext carries data under the component".into());
    }
    let mut leaves_per_account = std::collections::BTreeMap::<&str, usize>::new();
    for leaf in &snapshot.leaves {
        *leaves_per_account
            .entry(leaf.account_identity_hex.as_str())
            .or_default() += 1;
    }
    let over_limit = leaves_per_account
        .values()
        .filter(|count| **count > MAX_LEAVES_PER_ACCOUNT)
        .count();
    if over_limit > 0 {
        violations.push(format!(
            "{over_limit} accounts hold more than {MAX_LEAVES_PER_ACCOUNT} leaves"
        ));
    }
    AccountDevicesStateObservation {
        required,
        violations,
    }
}

fn client_pending_work_observation<'a>(
    observed: &'a ScenarioTrace,
    client: &str,
) -> Option<&'a ClientObservation> {
    observed
        .observations
        .iter()
        .rev()
        .find(|observation| observation.client == client && observation.pending_work.is_some())
}

/// Legacy semantic expectations describe the event window captured by an
/// `observe` step. A later `observe_exact` intentionally drains a fresh event
/// window, so it must not replace the earlier observation for payload/member
/// assertions. Fall back to any observation for fixtures that only use the
/// exact step but still carry a legacy state expectation.
fn client_legacy_observation<'a>(
    observed: &'a ScenarioTrace,
    client: &str,
) -> Option<&'a ClientObservation> {
    observed
        .observations
        .iter()
        .rev()
        .find(|observation| observation.client == client && observation.canonical_state.is_none())
        .or_else(|| client_observation(observed, client))
}

fn missing_client(
    client: &str,
    expectation: &TraceExpectation,
    mismatches: &mut Vec<ExpectationFailure>,
) {
    mismatches.push(ExpectationFailure {
        kind: "missing_client_observation".into(),
        message: format!("missing observation for client {client}"),
        expected: json!(expectation),
        actual: Value::Null,
    });
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochChangeObservation {
    pub from: u64,
    pub to: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppInvalidationObservation {
    pub epoch: u64,
    pub reason: String,
    pub payload_ref: Option<String>,
}

/// A convergence decision projected from an
/// [`AuditEventKind::ConvergenceDecision`] down to the scalar facts a vector can
/// assert on. The projection stays comparable and implementation-neutral.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvergenceDecisionObservation {
    pub current_tip_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_branch_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_tip_epoch: Option<u64>,
    /// `rule_name` of the selector rule the engine marked decisive, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decisive_rule: Option<String>,
    /// Whether the winning branch met the app-witness quorum.
    #[serde(default)]
    pub witness_quorum_met: bool,
    /// App-witness score of the winning branch, when the selector scored one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_app_witness_score: Option<u64>,
    pub candidate_count: usize,
    /// Stable canonicalization error tags emitted for this evaluation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub error_kinds: Vec<String>,
}

fn observe_convergence_decision(kind: &AuditEventKind) -> Option<ConvergenceDecisionObservation> {
    let AuditEventKind::ConvergenceDecision {
        current_tip_epoch,
        candidates,
        decisive_rule,
        selected_branch_id,
        selected_tip_epoch,
        error_kinds,
        ..
    } = kind
    else {
        return None;
    };
    let selected_score = selected_branch_id
        .as_ref()
        .and_then(|id| {
            candidates
                .iter()
                .find(|candidate| &candidate.branch_id == id)
        })
        .and_then(|candidate| candidate.score.as_ref());
    Some(ConvergenceDecisionObservation {
        current_tip_epoch: *current_tip_epoch,
        selected_branch_id: selected_branch_id.clone(),
        selected_tip_epoch: *selected_tip_epoch,
        decisive_rule: decisive_rule.clone(),
        witness_quorum_met: selected_score
            .and_then(|score| score.witness_quorum_met)
            .unwrap_or(false),
        selected_app_witness_score: selected_score.and_then(|score| score.app_witness_score),
        candidate_count: candidates.len(),
        error_kinds: error_kinds.clone(),
    })
}

pub fn observe_client(label: impl Into<String>, client: &mut HarnessClient) -> ClientObservation {
    let events = client.drain_events();
    let captured_decisions = client.drain_convergence_decisions();
    let event_counts = ClientEventCounts {
        message_received: events
            .iter()
            .filter(|event| matches!(event, GroupEvent::MessageReceived { .. }))
            .count(),
        member_added: events
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    GroupEvent::GroupStateChanged {
                        change: GroupStateChange::MemberAdded { .. },
                        ..
                    }
                )
            })
            .count(),
        member_removed: events
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    GroupEvent::GroupStateChanged {
                        change: GroupStateChange::MemberRemoved { .. }
                            | GroupStateChange::MemberLeft { .. },
                        ..
                    }
                )
            })
            .count(),
        epoch_changed: events
            .iter()
            .filter(|event| matches!(event, GroupEvent::EpochChanged { .. }))
            .count(),
        app_invalidated: events
            .iter()
            .filter(|event| matches!(event, GroupEvent::AppMessageInvalidated { .. }))
            .count(),
    };
    ClientObservation {
        client: label.into(),
        epoch: client.epoch().0,
        member_count: client.members().len(),
        group_name: client.group_name(),
        group_description: client.group_description(),
        canonical_state: None,
        scenario_input_ledger: Vec::new(),
        pending_work: None,
        event_counts,
        received_payloads: events
            .iter()
            .filter_map(|e| match e {
                GroupEvent::MessageReceived { payload, .. } => {
                    let content = crate::client::decode_harness_app_payload(payload);
                    Some(String::from_utf8_lossy(&content).into_owned())
                }
                _ => None,
            })
            .collect(),
        removed_members: events
            .iter()
            .filter_map(|e| match e {
                GroupEvent::GroupStateChanged {
                    change:
                        GroupStateChange::MemberRemoved { member }
                        | GroupStateChange::MemberLeft { member },
                    ..
                } => Some(observe_member_id(member.as_slice())),
                _ => None,
            })
            .collect(),
        withdrawn_added_members: withdrawn_added_members(&events),
        added_members: events
            .iter()
            .filter_map(|e| match e {
                GroupEvent::GroupStateChanged {
                    change: GroupStateChange::MemberAdded { member },
                    ..
                } => Some(observe_member_id(member.as_slice())),
                _ => None,
            })
            .collect(),
        epoch_changes: events
            .iter()
            .filter_map(|e| match e {
                GroupEvent::EpochChanged { from, to, .. } => Some(EpochChangeObservation {
                    from: from.0,
                    to: to.0,
                }),
                _ => None,
            })
            .collect(),
        app_invalidations: events
            .iter()
            .filter_map(|e| match e {
                GroupEvent::AppMessageInvalidated {
                    epoch,
                    reason,
                    decrypted_payload_ref,
                    ..
                } => Some(AppInvalidationObservation {
                    epoch: epoch.0,
                    reason: observe_app_invalidation_reason(*reason),
                    payload_ref: decrypted_payload_ref.clone(),
                }),
                _ => None,
            })
            .collect(),
        convergence_decisions: captured_decisions
            .iter()
            .filter_map(observe_convergence_decision)
            .collect(),
    }
}

/// Project withdrawals without inventing a member-removal activity on the winning branch.
fn withdrawn_added_members(events: &[GroupEvent]) -> Vec<String> {
    let mut withdrawn = std::collections::HashSet::new();
    for event in events {
        match event {
            GroupEvent::GroupStateInvalidated {
                invalidated_commit_id,
                ..
            } => {
                withdrawn.insert(invalidated_commit_id);
            }
            GroupEvent::GroupStateRevalidated {
                revalidated_commit_id,
                ..
            } => {
                withdrawn.remove(revalidated_commit_id);
            }
            _ => {}
        }
    }
    events
        .iter()
        .filter_map(|event| match event {
            GroupEvent::GroupStateChanged {
                change: GroupStateChange::MemberAdded { member },
                origin_commit_id: Some(origin),
                ..
            } if withdrawn.contains(origin) => Some(observe_member_id(member.as_slice())),
            _ => None,
        })
        .collect()
}

/// Capture the normal application/event observation plus the adopted exact
/// canonical group-state projection.
pub fn observe_client_exact(
    label: impl Into<String>,
    client: &mut HarnessClient,
) -> ClientObservation {
    let mut observation = observe_client(label, client);
    observation.canonical_state = Some(client.canonical_state_snapshot());
    observation.scenario_input_ledger = client.scenario_input_ledger();
    observation.pending_work = Some(client.pending_work_observation());
    observation
}

fn observe_member_id(bytes: &[u8]) -> String {
    if let Some(label) = crate::client::logical_label_for_member_id(bytes) {
        return label;
    }
    let end = bytes
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |i| i + 1);
    if end > 0
        && let Ok(label) = std::str::from_utf8(&bytes[..end])
        && !label.is_empty()
    {
        return label.into();
    }
    hex::encode(bytes)
}

fn observe_app_invalidation_reason(reason: AppMessageInvalidationReason) -> String {
    match reason {
        AppMessageInvalidationReason::LosingBranch => "losing_branch",
        AppMessageInvalidationReason::BeyondAnchor => "beyond_anchor",
        AppMessageInvalidationReason::BeyondAppRetention => "beyond_app_retention",
        AppMessageInvalidationReason::UndecryptableInCanonicalState => {
            "undecryptable_in_canonical_state"
        }
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ScenarioInputDisposition;
    use cgka_engine::conformance_snapshot::{
        ConformanceAppComponent, ConformanceLeafCapabilities, ConformanceLeafSnapshot,
        ConformanceRequiredCapabilities,
    };

    fn observation(client: &str, epoch: u64, member_count: usize) -> ClientObservation {
        ClientObservation {
            client: client.into(),
            epoch,
            member_count,
            group_name: String::new(),
            group_description: String::new(),
            canonical_state: None,
            scenario_input_ledger: Vec::new(),
            pending_work: None,
            event_counts: ClientEventCounts::default(),
            received_payloads: Vec::new(),
            added_members: Vec::new(),
            withdrawn_added_members: Vec::new(),
            removed_members: Vec::new(),
            epoch_changes: Vec::new(),
            app_invalidations: Vec::new(),
            convergence_decisions: Vec::new(),
        }
    }

    fn trace(observations: Vec<ClientObservation>) -> ScenarioTrace {
        ScenarioTrace {
            name: "duplicate-observations".into(),
            pending_resolutions: Vec::new(),
            errors: Vec::new(),
            admin_policies: Vec::new(),
            group_ciphersuites: Vec::new(),
            decryptability_probes: Vec::new(),
            observations,
        }
    }

    fn exact_snapshot(
        member_identity: &str,
        exporter_commitment: &str,
    ) -> ConformanceCanonicalStateSnapshot {
        ConformanceCanonicalStateSnapshot::Live(Box::new(ConformanceGroupSnapshot {
            group_id_hex: "0102".into(),
            epoch: 7,
            group_context_sha256: "group-context".into(),
            selected_branch_id: "group-context".into(),
            exporter_commitment_sha256: exporter_commitment.into(),
            leaves: vec![ConformanceLeafSnapshot {
                leaf_index: 0,
                account_identity_hex: member_identity.into(),
                signature_public_key_hex: "shared-signature-key".into(),
                ..Default::default()
            }],
            sorted_member_identities_hex: vec![member_identity.into()],
            group_name: "group".into(),
            ..Default::default()
        }))
    }

    fn convergence_decision(
        selected_branch_id: &str,
        selected_tip_epoch: u64,
        decisive_rule: &str,
        witness_quorum_met: bool,
        selected_app_witness_score: u64,
    ) -> ConvergenceDecisionObservation {
        ConvergenceDecisionObservation {
            current_tip_epoch: selected_tip_epoch.saturating_sub(1),
            selected_branch_id: Some(selected_branch_id.into()),
            selected_tip_epoch: Some(selected_tip_epoch),
            decisive_rule: Some(decisive_rule.into()),
            witness_quorum_met,
            selected_app_witness_score: Some(selected_app_witness_score),
            candidate_count: 2,
            error_kinds: Vec::new(),
        }
    }

    #[test]
    fn client_state_expectation_uses_latest_observation() {
        let mut latest = observation("alice", 2, 3);
        latest.received_payloads = vec!["after-fork".into()];

        let observed = trace(vec![observation("alice", 1, 2), latest]);
        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::ClientState {
                client: "alice".into(),
                epoch: 2,
                member_count: 3,
                received_payloads: Some(vec!["after-fork".into()]),
                added_members: None,
                removed_members: None,
            }],
            &observed,
        );

        assert!(failures.is_empty(), "unexpected failures: {failures:#?}");
    }

    #[test]
    fn admin_policy_expectation_compares_the_semantic_set() {
        let mut observed = trace(Vec::new());
        observed
            .admin_policies
            .push(ScenarioAdminPolicyObservation {
                client: "alice".into(),
                admins: vec!["bob".into(), "alice".into()],
            });

        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::AdminPolicy {
                client: "alice".into(),
                admins: vec!["alice".into(), "bob".into()],
            }],
            &observed,
        );

        assert!(failures.is_empty(), "unexpected failures: {failures:#?}");
    }

    #[test]
    fn application_payload_multiset_ignores_order_but_preserves_multiplicity() {
        let mut alice = observation("alice", 2, 2);
        alice.received_payloads = vec!["from-bob".into(), "from-alice".into(), "from-bob".into()];
        let observed = trace(vec![alice]);
        let expected = TraceExpectation::ApplicationPayloadMultiset {
            client: "alice".into(),
            payloads: vec!["from-alice".into(), "from-bob".into(), "from-bob".into()],
        };
        assert!(
            compare_trace_expectations(None, std::slice::from_ref(&expected), &observed).is_empty()
        );

        let missing_duplicate = TraceExpectation::ApplicationPayloadMultiset {
            client: "alice".into(),
            payloads: vec!["from-alice".into(), "from-bob".into()],
        };
        let failures = compare_trace_expectations(None, &[missing_duplicate], &observed);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].kind, "application_payload_multiset_mismatch");
    }

    #[test]
    fn admin_policy_expectation_rejects_duplicate_admins() {
        let mut observed = trace(Vec::new());
        observed
            .admin_policies
            .push(ScenarioAdminPolicyObservation {
                client: "alice".into(),
                admins: vec!["alice".into(), "alice".into()],
            });

        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::AdminPolicy {
                client: "alice".into(),
                admins: vec!["alice".into()],
            }],
            &observed,
        );

        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].kind, "admin_policy_mismatch");
    }

    #[test]
    fn clients_converged_expectation_rejects_stale_pre_fork_observations() {
        let observed = trace(vec![
            observation("alice", 1, 2),
            observation("bob", 1, 2),
            observation("alice", 2, 3),
            observation("bob", 2, 4),
        ]);
        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::ClientsConverged {
                clients: vec!["alice".into(), "bob".into()],
                epoch: None,
                member_count: None,
            }],
            &observed,
        );

        assert_eq!(failures.len(), 1, "expected one failure: {failures:#?}");
        assert_eq!(failures[0].kind, "clients_not_converged");
    }

    #[test]
    fn scenario_input_ledger_expectation_is_exact() {
        let mut alice = observation("alice", 1, 2);
        alice.scenario_input_ledger = vec![ScenarioInputLedgerEntry {
            scenario_id: "step-4:send_app_message".into(),
            logical_id: Some("event-id".into()),
            sender: "bob".into(),
            payload: "hello".into(),
            ingest_attempts: 2,
            ingest_accepted: 1,
            delivered: 1,
            deduplicated: 1,
            ..Default::default()
        }];
        let expected = alice.scenario_input_ledger.clone();

        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::ScenarioInputLedger {
                client: "alice".into(),
                entries: expected,
            }],
            &trace(vec![alice.clone()]),
        );
        assert!(failures.is_empty(), "unexpected failures: {failures:#?}");

        alice.scenario_input_ledger[0].delivered = 2;
        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::ScenarioInputLedger {
                client: "alice".into(),
                entries: vec![ScenarioInputLedgerEntry {
                    scenario_id: "step-4:send_app_message".into(),
                    logical_id: Some("event-id".into()),
                    sender: "bob".into(),
                    payload: "hello".into(),
                    ingest_attempts: 2,
                    ingest_accepted: 1,
                    delivered: 1,
                    deduplicated: 1,
                    ..Default::default()
                }],
            }],
            &trace(vec![alice]),
        );
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].kind, "scenario_input_ledger_mismatch");
    }

    #[test]
    fn fixture_comparison_ignores_wall_clock_blocked_send_measurements() {
        let mut expected = observation("alice", 1, 2);
        expected.scenario_input_ledger = vec![ScenarioInputLedgerEntry {
            scenario_id: "step-4:send_app_message".into(),
            blocked_send_duration_us: 1,
            ..Default::default()
        }];
        let mut observed = expected.clone();
        observed.scenario_input_ledger[0].blocked_send_duration_us = 42_000;

        let failures = compare_trace_expectations(
            Some(&trace(vec![expected.clone()])),
            &[TraceExpectation::ScenarioInputLedger {
                client: "alice".into(),
                entries: expected.scenario_input_ledger,
            }],
            &trace(vec![observed]),
        );

        assert!(failures.is_empty(), "unexpected failures: {failures:#?}");
    }

    #[test]
    fn no_pending_work_requires_an_empty_exact_progress_snapshot() {
        let mut alice = observation("alice", 1, 2);
        alice.pending_work = Some(PendingWorkObservation::default());
        let expectation = TraceExpectation::NoPendingWork {
            clients: vec!["alice".into()],
        };

        let failures = compare_trace_expectations(
            None,
            std::slice::from_ref(&expectation),
            &trace(vec![alice.clone()]),
        );
        assert!(failures.is_empty(), "unexpected failures: {failures:#?}");

        alice
            .pending_work
            .as_mut()
            .expect("pending snapshot")
            .bus_delayed_messages = 1;
        let failures = compare_trace_expectations(None, &[expectation], &trace(vec![alice]));
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].kind, "pending_work_remaining");
        assert!(
            failures[0].message.contains("bus_delayed"),
            "failure should name the blocking subsystem: {failures:#?}"
        );
    }

    #[test]
    fn retained_join_commit_exception_accepts_exactly_the_join_commit() {
        let mut dave = observation("dave", 5, 4);
        let mut pending = PendingWorkObservation::default();
        pending.engine.stored_transport_deferred_messages = 1;
        pending.scenario_inputs_pending = 1;
        dave.pending_work = Some(pending);
        dave.scenario_input_ledger = vec![ScenarioInputLedgerEntry {
            scenario_id: "step-19:invite_members".into(),
            kind: crate::ScenarioInputKind::Commit,
            sender: "alice".into(),
            transport_deferred: 1,
            pending: true,
            ..Default::default()
        }];
        let expectation = TraceExpectation::NoPendingWorkExceptRetainedJoinCommit {
            client: "dave".into(),
        };

        let failures = compare_trace_expectations(
            None,
            std::slice::from_ref(&expectation),
            &trace(vec![dave.clone()]),
        );
        assert!(failures.is_empty(), "unexpected failures: {failures:#?}");

        // Same aggregate counts, but the unresolved input is an unrelated
        // deferred application message, not the joiner's own join commit.
        dave.scenario_input_ledger = vec![ScenarioInputLedgerEntry {
            scenario_id: "step-19:send_app_message".into(),
            kind: crate::ScenarioInputKind::Application,
            sender: "alice".into(),
            transport_deferred: 1,
            pending: true,
            ..Default::default()
        }];
        let failures = compare_trace_expectations(
            None,
            std::slice::from_ref(&expectation),
            &trace(vec![dave.clone()]),
        );
        assert_eq!(failures.len(), 1);
        assert_eq!(
            failures[0].kind,
            "retained_pending_input_is_not_the_join_commit"
        );

        // Any category beyond the retained join commit still fails.
        dave.pending_work
            .as_mut()
            .expect("pending snapshot")
            .bus_mailbox_messages = 1;
        let failures = compare_trace_expectations(None, &[expectation], &trace(vec![dave]));
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].kind, "pending_work_beyond_retained_join_commit");
    }

    #[test]
    fn no_pending_work_rejects_legacy_observation_without_progress_snapshot() {
        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::NoPendingWork {
                clients: vec!["alice".into()],
            }],
            &trace(vec![observation("alice", 1, 2)]),
        );

        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].kind, "missing_pending_work_observation");
    }

    #[test]
    fn bidirectional_decryptability_requires_every_directed_edge() {
        let mut observed = trace(Vec::new());
        observed.decryptability_probes = vec![BidirectionalDecryptabilityObservation {
            step_index: 7,
            clients: vec!["alice".into(), "bob".into()],
            probes: vec![
                crate::DirectionalDecryptabilityProbe {
                    sender: "alice".into(),
                    recipient: "bob".into(),
                    payload: "alice-probe".into(),
                    logical_id: Some("alice-id".into()),
                    send_status: crate::DecryptabilityProbeSendStatus::Published,
                    recipient_ledger: Some(ScenarioInputLedgerEntry {
                        scenario_id: "probe:alice".into(),
                        logical_id: Some("alice-id".into()),
                        sender: "alice".into(),
                        payload: "alice-probe".into(),
                        delivered: 1,
                        ..Default::default()
                    }),
                },
                crate::DirectionalDecryptabilityProbe {
                    sender: "bob".into(),
                    recipient: "alice".into(),
                    payload: "bob-probe".into(),
                    logical_id: Some("bob-id".into()),
                    send_status: crate::DecryptabilityProbeSendStatus::Published,
                    recipient_ledger: Some(ScenarioInputLedgerEntry {
                        scenario_id: "probe:bob".into(),
                        logical_id: Some("bob-id".into()),
                        sender: "bob".into(),
                        payload: "bob-probe".into(),
                        delivered: 1,
                        ..Default::default()
                    }),
                },
            ],
        }];
        let expectation = TraceExpectation::ClientsBidirectionallyDecryptable {
            clients: vec!["alice".into(), "bob".into()],
        };

        let failures =
            compare_trace_expectations(None, std::slice::from_ref(&expectation), &observed);
        assert!(failures.is_empty(), "unexpected failures: {failures:#?}");

        observed.decryptability_probes[0].probes[0]
            .recipient_ledger
            .as_mut()
            .expect("ledger")
            .delivered = 0;
        let failures = compare_trace_expectations(None, &[expectation], &observed);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].kind, "bidirectional_decryptability_failed");
        assert!(failures[0].message.contains("alice->bob"));
    }

    #[test]
    fn bidirectional_decryptability_requires_a_matching_active_probe() {
        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::ClientsBidirectionallyDecryptable {
                clients: vec!["alice".into(), "bob".into()],
            }],
            &trace(Vec::new()),
        );

        assert_eq!(failures.len(), 1);
        assert_eq!(
            failures[0].kind,
            "missing_bidirectional_decryptability_probe"
        );
    }

    #[test]
    fn clients_converged_expectation_rejects_group_data_branch_fork() {
        // Regression for mdk#162: a multi-committer group-data storm fork
        // leaves the committers on competing branches that share an epoch and
        // member count (group-data commits change only the group name). The
        // epoch/member_count facts alone cannot tell the branches apart, so the
        // branch-sensitive group name must make the oracle fail.
        let mut alice = observation("alice", 2, 21);
        alice.group_name = "alice branch".into();
        let mut bob = observation("bob", 2, 21);
        bob.group_name = "bob branch".into();
        let observed = trace(vec![alice, bob]);
        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::ClientsConverged {
                clients: vec!["alice".into(), "bob".into()],
                epoch: Some(2),
                member_count: Some(21),
            }],
            &observed,
        );

        assert_eq!(failures.len(), 1, "expected one failure: {failures:#?}");
        assert_eq!(failures[0].kind, "clients_not_converged");
    }

    #[test]
    fn clients_converged_expectation_accepts_shared_group_name() {
        // The converged case: same epoch, member count, and group name (every
        // client settled on the winning branch) must still pass.
        let mut alice = observation("alice", 2, 21);
        alice.group_name = "winner branch".into();
        let mut bob = observation("bob", 2, 21);
        bob.group_name = "winner branch".into();
        let observed = trace(vec![alice, bob]);
        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::ClientsConverged {
                clients: vec!["alice".into(), "bob".into()],
                epoch: Some(2),
                member_count: Some(21),
            }],
            &observed,
        );

        assert!(failures.is_empty(), "unexpected failures: {failures:#?}");
    }

    #[test]
    fn group_profile_expectation_rejects_wrong_but_shared_projection() {
        let mut alice = observation("alice", 2, 2);
        alice.group_name = "stale".into();
        let mut bob = observation("bob", 2, 2);
        bob.group_name = "stale".into();
        let observed = trace(vec![alice, bob]);

        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::GroupProfile {
                client: "alice".into(),
                name: "requested".into(),
                description: "requested description".into(),
            }],
            &observed,
        );
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].kind, "group_profile_mismatch");
    }

    #[test]
    fn clients_converged_rejects_shared_name_with_different_descriptions() {
        let mut alice = observation("alice", 2, 2);
        alice.group_name = "same".into();
        alice.group_description = "alice branch".into();
        let mut bob = observation("bob", 2, 2);
        bob.group_name = "same".into();
        bob.group_description = "bob branch".into();

        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::ClientsConverged {
                clients: vec!["alice".into(), "bob".into()],
                epoch: Some(2),
                member_count: Some(2),
            }],
            &trace(vec![alice, bob]),
        );
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].kind, "clients_not_converged");
    }

    #[test]
    fn exact_equivalence_rejects_same_count_with_different_member_identities() {
        let mut alice = observation("alice", 7, 1);
        alice.canonical_state = Some(exact_snapshot("alice-id", "commitment"));
        let mut bob = observation("bob", 7, 1);
        bob.canonical_state = Some(exact_snapshot("bob-id", "commitment"));

        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::ClientsExactlyEquivalent {
                clients: vec!["alice".into(), "bob".into()],
            }],
            &trace(vec![alice, bob]),
        );

        assert_eq!(failures.len(), 1, "expected one failure: {failures:#?}");
        assert_eq!(failures[0].kind, "clients_not_exactly_equivalent");
    }

    #[test]
    fn exact_equivalence_rejects_different_exporter_commitments() {
        let mut alice = observation("alice", 7, 1);
        alice.canonical_state = Some(exact_snapshot("shared-id", "alice-commitment"));
        let mut bob = observation("bob", 7, 1);
        bob.canonical_state = Some(exact_snapshot("shared-id", "bob-commitment"));

        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::ClientsExactlyEquivalent {
                clients: vec!["alice".into(), "bob".into()],
            }],
            &trace(vec![alice, bob]),
        );

        assert_eq!(failures.len(), 1, "expected one failure: {failures:#?}");
        assert_eq!(failures[0].kind, "clients_not_exactly_equivalent");
    }

    #[test]
    fn exact_equivalence_accepts_identical_canonical_snapshots() {
        let snapshot = exact_snapshot("shared-id", "shared-commitment");
        let mut alice = observation("alice", 7, 1);
        alice.canonical_state = Some(snapshot.clone());
        let mut bob = observation("bob", 7, 1);
        bob.canonical_state = Some(snapshot);

        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::ClientsExactlyEquivalent {
                clients: vec!["alice".into(), "bob".into()],
            }],
            &trace(vec![alice, bob]),
        );

        assert!(failures.is_empty(), "unexpected failures: {failures:#?}");
    }

    /// A live snapshot whose leaves belong to `accounts` (one entry per leaf)
    /// and advertise account-devices when `supported`.
    fn account_devices_snapshot(
        required: bool,
        accounts: &[&str],
        supported: bool,
    ) -> ConformanceCanonicalStateSnapshot {
        let mut app_components = vec![0x8003];
        if required {
            app_components.push(ACCOUNT_DEVICES_COMPONENT_ID);
        }
        let leaf_components = if supported {
            vec![0x8003, ACCOUNT_DEVICES_COMPONENT_ID]
        } else {
            vec![0x8003]
        };
        ConformanceCanonicalStateSnapshot::Live(Box::new(ConformanceGroupSnapshot {
            epoch: 2,
            leaves: accounts
                .iter()
                .enumerate()
                .map(|(index, account)| ConformanceLeafSnapshot {
                    leaf_index: index as u32,
                    account_identity_hex: (*account).into(),
                    capabilities: ConformanceLeafCapabilities {
                        app_components: leaf_components.clone(),
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .collect(),
            required_capabilities: ConformanceRequiredCapabilities {
                app_components,
                ..Default::default()
            },
            ..Default::default()
        }))
    }

    fn account_devices_failures(
        snapshot: ConformanceCanonicalStateSnapshot,
        required: bool,
    ) -> Vec<ExpectationFailure> {
        let mut alice = observation("alice", 2, 2);
        alice.canonical_state = Some(snapshot);
        compare_trace_expectations(
            None,
            &[TraceExpectation::AccountDevicesState {
                client: "alice".into(),
                required,
            }],
            &trace(vec![alice]),
        )
    }

    #[test]
    fn account_devices_state_matches_the_required_flag() {
        let required = account_devices_snapshot(true, &["alice", "bob"], true);
        assert!(account_devices_failures(required.clone(), true).is_empty());
        let not_required = account_devices_snapshot(false, &["alice", "carol"], false);
        assert!(account_devices_failures(not_required.clone(), false).is_empty());

        for (snapshot, expected) in [(required, false), (not_required, true)] {
            let failures = account_devices_failures(snapshot, expected);
            assert_eq!(failures.len(), 1, "{failures:#?}");
            assert_eq!(failures[0].kind, "account_devices_state_mismatch");
        }
    }

    #[test]
    fn account_devices_state_rejects_states_that_break_the_rules() {
        let unsupported = account_devices_snapshot(true, &["alice", "carol"], false);
        let mut group_context_data = account_devices_snapshot(true, &["alice"], true);
        let ConformanceCanonicalStateSnapshot::Live(snapshot) = &mut group_context_data else {
            unreachable!()
        };
        snapshot.app_components.push(ConformanceAppComponent {
            component_id: ACCOUNT_DEVICES_COMPONENT_ID,
            data_hex: String::new(),
        });
        let over_limit =
            account_devices_snapshot(true, &["alice"; MAX_LEAVES_PER_ACCOUNT + 1], true);

        for (snapshot, violation) in [
            (unsupported, "leaves do not advertise the component"),
            (group_context_data, "the GroupContext carries data"),
            (over_limit, "accounts hold more than 20 leaves"),
        ] {
            let failures = account_devices_failures(snapshot, true);
            assert_eq!(failures.len(), 1, "{failures:#?}");
            assert_eq!(failures[0].kind, "account_devices_state_mismatch");
            assert!(
                failures[0].message.contains(violation),
                "{violation}: {}",
                failures[0].message
            );
        }
        let at_limit = account_devices_snapshot(true, &["alice"; MAX_LEAVES_PER_ACCOUNT], true);
        assert!(account_devices_failures(at_limit, true).is_empty());
    }

    #[test]
    fn account_devices_state_requires_an_exact_observation() {
        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::AccountDevicesState {
                client: "alice".into(),
                required: true,
            }],
            &trace(vec![observation("alice", 2, 2)]),
        );
        assert_eq!(failures.len(), 1, "{failures:#?}");
        assert_eq!(failures[0].kind, "missing_canonical_state");
    }

    #[test]
    fn non_equivalence_requires_every_named_pair_to_differ() {
        let shared = exact_snapshot("shared-id", "shared-commitment");
        let mut alice = observation("alice", 7, 1);
        alice.canonical_state = Some(shared.clone());
        let mut bob = observation("bob", 7, 1);
        bob.canonical_state = Some(shared);
        let mut carol = observation("carol", 7, 1);
        carol.canonical_state = Some(exact_snapshot("carol-id", "carol-commitment"));
        let expectation = TraceExpectation::ClientsNotEquivalent {
            clients: vec!["alice".into(), "bob".into(), "carol".into()],
            reason: "named split".into(),
        };

        let failures = compare_trace_expectations(
            None,
            std::slice::from_ref(&expectation),
            &trace(vec![alice.clone(), bob, carol.clone()]),
        );
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].kind, "clients_unexpectedly_equivalent");

        alice.canonical_state = Some(exact_snapshot("alice-id", "alice-commitment"));
        let mut bob = observation("bob", 7, 1);
        bob.canonical_state = Some(exact_snapshot("bob-id", "bob-commitment"));
        let failures =
            compare_trace_expectations(None, &[expectation], &trace(vec![alice, bob, carol]));
        assert!(
            failures.is_empty(),
            "all three snapshots differ: {failures:#?}"
        );
    }

    #[test]
    fn exact_expectations_use_latest_qualifying_sample_before_later_legacy_observation() {
        let snapshot = exact_snapshot("shared-id", "shared-commitment");
        let mut alice_exact = observation("alice", 7, 1);
        alice_exact.canonical_state = Some(snapshot.clone());
        alice_exact.pending_work = Some(PendingWorkObservation::default());
        alice_exact.scenario_input_ledger = vec![ScenarioInputLedgerEntry {
            scenario_id: "step-4:send_app_message".into(),
            disposition: ScenarioInputDisposition::Delivered,
            delivered: 1,
            ..Default::default()
        }];
        let expected_ledger = alice_exact.scenario_input_ledger.clone();

        let mut bob_exact = observation("bob", 7, 1);
        bob_exact.canonical_state = Some(snapshot);
        bob_exact.pending_work = Some(PendingWorkObservation::default());

        let observed = trace(vec![
            alice_exact,
            bob_exact,
            observation("alice", 7, 1),
            observation("bob", 7, 1),
        ]);
        let failures = compare_trace_expectations(
            None,
            &[
                TraceExpectation::ClientsExactlyEquivalent {
                    clients: vec!["alice".into(), "bob".into()],
                },
                TraceExpectation::ScenarioInputLedger {
                    client: "alice".into(),
                    entries: expected_ledger,
                },
                TraceExpectation::NoPendingWork {
                    clients: vec!["alice".into(), "bob".into()],
                },
            ],
            &observed,
        );

        assert!(
            failures.is_empty(),
            "later legacy observations must not hide exact evidence: {failures:#?}"
        );
    }

    #[test]
    fn client_epoch_changes_expectation_uses_latest_observation() {
        let mut latest = observation("alice", 3, 3);
        latest.epoch_changes = vec![EpochChangeObservation { from: 2, to: 3 }];

        let observed = trace(vec![observation("alice", 1, 2), latest]);
        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::ClientEpochChanges {
                client: "alice".into(),
                changes: vec![EpochChangeObservation { from: 2, to: 3 }],
            }],
            &observed,
        );

        assert!(failures.is_empty(), "unexpected failures: {failures:#?}");
    }

    #[test]
    fn member_activity_withdrawal_tracks_origin_and_last_verdict() {
        use cgka_traits::engine::GroupStateInvalidationReason;
        use cgka_traits::{EpochId, GroupId, MemberId, MessageId};
        let group_id = GroupId::new(vec![1]);
        let origin = MessageId::new(vec![2]);
        let mut events = vec![GroupEvent::GroupStateChanged {
            group_id: group_id.clone(),
            epoch: EpochId(2),
            actor: Some(MemberId::new(vec![3])),
            change: GroupStateChange::MemberAdded {
                member: MemberId::new(b"eve".to_vec()),
            },
            origin_commit_id: Some(origin.clone()),
        }];
        events.push(GroupEvent::GroupStateInvalidated {
            group_id: group_id.clone(),
            epoch: EpochId(1),
            invalidated_commit_id: MessageId::new(vec![4]),
            reason: GroupStateInvalidationReason::SupersededByBranchSelection,
        });
        assert!(withdrawn_added_members(&events).is_empty());
        events.push(GroupEvent::GroupStateInvalidated {
            group_id: group_id.clone(),
            epoch: EpochId(1),
            invalidated_commit_id: origin.clone(),
            reason: GroupStateInvalidationReason::SupersededByBranchSelection,
        });
        assert_eq!(withdrawn_added_members(&events), vec!["eve"]);
        events.push(GroupEvent::GroupStateRevalidated {
            group_id,
            epoch: EpochId(1),
            revalidated_commit_id: origin,
        });
        assert!(withdrawn_added_members(&events).is_empty());
    }

    #[test]
    fn observe_convergence_decision_projects_selected_branch_scalars() {
        use marmot_forensics::{ConvergenceCandidate, ConvergenceScore};

        let scored = |branch: &str, quorum: bool, app_witnesses: u64| ConvergenceCandidate {
            branch_id: branch.into(),
            tip_epoch: 2,
            score: Some(ConvergenceScore {
                witness_quorum_met: Some(quorum),
                app_witness_score: Some(app_witnesses),
                ..ConvergenceScore::default()
            }),
            ..ConvergenceCandidate::default()
        };
        let kind = AuditEventKind::ConvergenceDecision {
            current_tip_epoch: 1,
            max_rewind_commits: 5,
            candidates: vec![scored("winner", true, 2), scored("loser", false, 0)],
            decisive_rule: Some("witness_quorum_met".into()),
            selected_branch_id: Some("winner".into()),
            selected_fork_epoch: Some(1),
            selected_tip_epoch: Some(2),
            losing_branch_ids: vec!["loser".into()],
            error_kinds: vec!["missing_retained_anchor".into()],
        };

        let projected = observe_convergence_decision(&kind).expect("projects a decision");
        assert_eq!(projected.selected_branch_id.as_deref(), Some("winner"));
        assert_eq!(projected.selected_tip_epoch, Some(2));
        assert_eq!(
            projected.decisive_rule.as_deref(),
            Some("witness_quorum_met")
        );
        assert!(
            projected.witness_quorum_met,
            "winner met the app-witness quorum"
        );
        assert_eq!(projected.selected_app_witness_score, Some(2));
        assert_eq!(projected.candidate_count, 2);
        assert_eq!(projected.error_kinds, vec!["missing_retained_anchor"]);
    }

    #[test]
    fn observe_convergence_decision_ignores_unrelated_kind() {
        let kind = AuditEventKind::RecorderStarted {
            recorder: "test".into(),
        };
        assert!(observe_convergence_decision(&kind).is_none());
    }

    #[test]
    fn convergence_decision_expectation_distinguishes_witness_win_from_tiebreak() {
        let mut carol = observation("carol", 2, 4);
        carol.convergence_decisions = vec![convergence_decision(
            "witnessed",
            2,
            "witness_quorum_met",
            true,
            2,
        )];
        let observed = trace(vec![carol]);

        // The witness-decided winner is asserted through the new expectation.
        let matched = compare_trace_expectations(
            None,
            &[TraceExpectation::ConvergenceDecision {
                client: Some("carol".into()),
                selected_branch_id: Some("witnessed".into()),
                selected_tip_epoch: Some(2),
                decisive_rule: Some("witness_quorum_met".into()),
                witness_quorum_met: Some(true),
                min_app_witness_score: Some(2),
            }],
            &observed,
        );
        assert!(matched.is_empty(), "witness win should match: {matched:#?}");

        // The same decision must NOT satisfy a digest-tiebreak expectation — the
        // decisive rule and quorum flag are what tell the two apart.
        let mismatch = compare_trace_expectations(
            None,
            &[TraceExpectation::ConvergenceDecision {
                client: Some("carol".into()),
                selected_branch_id: None,
                selected_tip_epoch: None,
                decisive_rule: Some("tip_digest".into()),
                witness_quorum_met: Some(false),
                min_app_witness_score: None,
            }],
            &observed,
        );
        assert_eq!(
            mismatch.len(),
            1,
            "digest expectation must not match: {mismatch:#?}"
        );
        assert_eq!(mismatch[0].kind, "missing_convergence_decision");
    }

    #[test]
    fn convergence_decision_min_app_witness_score_is_a_threshold() {
        let mut carol = observation("carol", 2, 4);
        carol.convergence_decisions = vec![convergence_decision(
            "winner",
            2,
            "app_witness_score",
            true,
            3,
        )];
        let observed = trace(vec![carol]);

        let at_threshold = compare_trace_expectations(
            None,
            &[TraceExpectation::ConvergenceDecision {
                client: None,
                selected_branch_id: None,
                selected_tip_epoch: None,
                decisive_rule: None,
                witness_quorum_met: None,
                min_app_witness_score: Some(3),
            }],
            &observed,
        );
        assert!(
            at_threshold.is_empty(),
            "score 3 meets min 3: {at_threshold:#?}"
        );

        let above_threshold = compare_trace_expectations(
            None,
            &[TraceExpectation::ConvergenceDecision {
                client: None,
                selected_branch_id: None,
                selected_tip_epoch: None,
                decisive_rule: None,
                witness_quorum_met: None,
                min_app_witness_score: Some(4),
            }],
            &observed,
        );
        assert_eq!(above_threshold.len(), 1, "score 3 is below min 4");
    }

    #[test]
    fn convergence_decision_expectation_reports_missing_client() {
        let mut carol = observation("carol", 2, 4);
        carol.convergence_decisions =
            vec![convergence_decision("winner", 2, "tip_committer", false, 0)];
        let observed = trace(vec![carol]);

        let failures = compare_trace_expectations(
            None,
            &[TraceExpectation::ConvergenceDecision {
                client: Some("dave".into()),
                selected_branch_id: None,
                selected_tip_epoch: None,
                decisive_rule: None,
                witness_quorum_met: None,
                min_app_witness_score: None,
            }],
            &observed,
        );
        assert_eq!(failures.len(), 1, "missing client must fail: {failures:#?}");
        assert_eq!(failures[0].kind, "missing_client_observation");
    }

    #[test]
    fn convergence_decision_expectation_matches_settled_not_superseded() {
        // The engine emits a decision per settle pass. An early pass selected a
        // single-candidate branch; a later pass, once the competing commit
        // arrived, superseded it (committer-decided among two). The expectation
        // must bind to the settled decision, never the superseded intermediate.
        let superseded = ConvergenceDecisionObservation {
            current_tip_epoch: 1,
            selected_branch_id: Some("superseded".into()),
            selected_tip_epoch: Some(2),
            decisive_rule: None,
            witness_quorum_met: false,
            selected_app_witness_score: Some(0),
            candidate_count: 1,
            error_kinds: Vec::new(),
        };
        let settled = convergence_decision("settled", 2, "tip_committer", false, 0);
        let mut carol = observation("carol", 2, 4);
        carol.convergence_decisions = vec![superseded, settled];
        let observed = trace(vec![carol]);

        let matched = compare_trace_expectations(
            None,
            &[TraceExpectation::ConvergenceDecision {
                client: Some("carol".into()),
                selected_branch_id: Some("settled".into()),
                selected_tip_epoch: Some(2),
                decisive_rule: Some("tip_committer".into()),
                witness_quorum_met: Some(false),
                min_app_witness_score: None,
            }],
            &observed,
        );
        assert!(
            matched.is_empty(),
            "settled decision should match: {matched:#?}"
        );

        let superseded_match = compare_trace_expectations(
            None,
            &[TraceExpectation::ConvergenceDecision {
                client: Some("carol".into()),
                selected_branch_id: Some("superseded".into()),
                selected_tip_epoch: None,
                decisive_rule: None,
                witness_quorum_met: None,
                min_app_witness_score: None,
            }],
            &observed,
        );
        assert_eq!(
            superseded_match.len(),
            1,
            "a superseded intermediate must not match: {superseded_match:#?}"
        );
        assert_eq!(superseded_match[0].kind, "missing_convergence_decision");
    }

    #[test]
    fn convergence_decision_expectation_skips_trailing_empty_pass() {
        // A settled selection followed by a no-candidate convergence pass: the
        // settled decision is the one that evaluated candidates, not the trailer.
        let settled = convergence_decision("settled", 2, "tip_committer", false, 0);
        let trailing_empty = ConvergenceDecisionObservation {
            current_tip_epoch: 2,
            selected_branch_id: None,
            selected_tip_epoch: None,
            decisive_rule: None,
            witness_quorum_met: false,
            selected_app_witness_score: None,
            candidate_count: 0,
            error_kinds: Vec::new(),
        };
        let mut carol = observation("carol", 2, 4);
        carol.convergence_decisions = vec![settled, trailing_empty];
        let observed = trace(vec![carol]);

        let matched = compare_trace_expectations(
            None,
            &[TraceExpectation::ConvergenceDecision {
                client: Some("carol".into()),
                selected_branch_id: None,
                selected_tip_epoch: None,
                decisive_rule: Some("tip_committer".into()),
                witness_quorum_met: None,
                min_app_witness_score: None,
            }],
            &observed,
        );
        assert!(
            matched.is_empty(),
            "must skip the empty trailing pass and match the settled decision: {matched:#?}"
        );
    }
}
