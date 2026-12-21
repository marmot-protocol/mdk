//! Machine-readable convergence-policy classification.
//!
//! This is conformance metadata, not a wire format. Marmot convergence v1 is
//! the implicit mandatory baseline. A future behavior-changing policy requires
//! a new required app component; operational constants remain local only while
//! they preserve fail-closed and closed-input fixed-point invariants.

use serde::{Deserialize, Serialize};

pub const ADOPTED_MARMOT_CONVERGENCE_COMMIT: &str = "4ad4ae21479c3f3fa9950c6fc4556a76941a62e1";
pub const ACTIVE_CONVERGENCE_POLICY_ID: &str = "marmot-convergence-v1-implicit";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConstantInfluence {
    SelectedStateSemantic,
    BatchLifecycleSemantic,
    SecurityRetentionAlignment,
    OperationalResource,
    OperationalScheduler,
    InputAcquisition,
    Sentinel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersioningRule {
    /// Mandatory implicit policy in every v1 implementation; no group field.
    ImplicitV1,
    /// Must remain identical to the owning implicit-v1 semantic constant.
    CoupledToImplicitV1,
    /// Local-only while it cannot change a settled closed-input result.
    OperationalNonInterference,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstantDecision {
    pub id: &'static str,
    pub influence: ConstantInfluence,
    pub versioning: VersioningRule,
}

pub const CONSTANT_DECISIONS: [ConstantDecision; 42] = [
    decision("P1", ConstantInfluence::SelectedStateSemantic),
    decision("P2", ConstantInfluence::SelectedStateSemantic),
    decision("P3", ConstantInfluence::SecurityRetentionAlignment),
    decision("P4", ConstantInfluence::BatchLifecycleSemantic),
    decision("P5", ConstantInfluence::BatchLifecycleSemantic),
    decision("P6", ConstantInfluence::SelectedStateSemantic),
    decision("P7", ConstantInfluence::SelectedStateSemantic),
    decision("P8", ConstantInfluence::SelectedStateSemantic),
    decision("P9", ConstantInfluence::SelectedStateSemantic),
    decision("P10", ConstantInfluence::SelectedStateSemantic),
    decision("E1", ConstantInfluence::OperationalResource),
    decision("E2", ConstantInfluence::OperationalResource),
    decision("E3", ConstantInfluence::OperationalResource),
    decision("E4", ConstantInfluence::OperationalScheduler),
    decision("E5", ConstantInfluence::OperationalResource),
    decision("E6", ConstantInfluence::OperationalResource),
    decision("E7", ConstantInfluence::OperationalScheduler),
    decision("E8", ConstantInfluence::OperationalResource),
    decision("E9", ConstantInfluence::OperationalResource),
    decision("E10", ConstantInfluence::OperationalResource),
    decision("E11", ConstantInfluence::OperationalScheduler),
    decision("E12", ConstantInfluence::OperationalScheduler),
    // Cooperative elapsed-time and replay-probe slicing share one scheduler decision.
    decision("E13", ConstantInfluence::OperationalScheduler),
    decision("E14", ConstantInfluence::OperationalScheduler),
    decision("A1", ConstantInfluence::OperationalScheduler),
    decision("A2", ConstantInfluence::OperationalScheduler),
    decision("A3", ConstantInfluence::OperationalScheduler),
    decision("A4", ConstantInfluence::OperationalScheduler),
    decision("A5", ConstantInfluence::Sentinel),
    decision("A6", ConstantInfluence::InputAcquisition),
    decision("A7", ConstantInfluence::InputAcquisition),
    decision("A8", ConstantInfluence::InputAcquisition),
    decision("A9", ConstantInfluence::InputAcquisition),
    // #1946 preserves A10 values; only qualified local evaluations count,
    // and the account recovery owner alone grants network attempts.
    decision("A10", ConstantInfluence::InputAcquisition),
    decision("A11", ConstantInfluence::InputAcquisition),
    decision("A12", ConstantInfluence::InputAcquisition),
    decision("A13", ConstantInfluence::InputAcquisition),
    decision("A14", ConstantInfluence::InputAcquisition),
    // Source-local admission, finite active-unit leases and signed-safe wire
    // bounds change input or explicit loss, not selection given equal input.
    decision("A17", ConstantInfluence::InputAcquisition),
    // A19 also bounds durable epoch-gap return visits and admission before retry
    // selection, using the same values.
    // The recovery runner's retry, breaker, probe, quantum and interrupt-grace
    // values pace which history it fetches and when; they certify nothing a
    // fetch did not prove.
    decision("A19", ConstantInfluence::InputAcquisition),
    // Comparison windows and the re-check schedule pace which history the
    // runner fetches; a window certifies only once every id the relay holds
    // in it is fetched or already held.
    decision("A20", ConstantInfluence::InputAcquisition),
    // Recovery admission never authorizes a usable fork replacement.
    decision("A21", ConstantInfluence::OperationalResource),
];

const fn decision(id: &'static str, influence: ConstantInfluence) -> ConstantDecision {
    let versioning = match influence {
        ConstantInfluence::SelectedStateSemantic | ConstantInfluence::BatchLifecycleSemantic => {
            VersioningRule::ImplicitV1
        }
        ConstantInfluence::SecurityRetentionAlignment => VersioningRule::CoupledToImplicitV1,
        ConstantInfluence::OperationalResource
        | ConstantInfluence::OperationalScheduler
        | ConstantInfluence::InputAcquisition
        | ConstantInfluence::Sentinel => VersioningRule::OperationalNonInterference,
    };
    ConstantDecision {
        id,
        influence,
        versioning,
    }
}

pub fn future_policy_change_requires_new_required_app_component(changed_ids: &[&str]) -> bool {
    changed_ids.iter().any(|changed| {
        match CONSTANT_DECISIONS
            .iter()
            .find(|decision| decision.id == *changed)
        {
            Some(decision) => matches!(
                decision.versioning,
                VersioningRule::ImplicitV1 | VersioningRule::CoupledToImplicitV1
            ),
            // Unknown constants have no proof of operational non-interference.
            None => true,
        }
    })
}
