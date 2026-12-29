//! Shared domain types for trusted device-group sibling chat recovery (`kind 479`).
//!
//! Sibling recovery shares the exact cryptographic grant binding of
//! [`crate::group_recovery`] (`#2672`) so the engine keeps a single recovery
//! authority model, while isolating usable-copy self-requested replacement
//! from ordinary `kind 461` sibling Welcomes (D72).

use crate::app_components::DeviceSlotId;
use crate::engine::SendResult;
use crate::group_recovery::GroupRecoverySource;
use crate::types::{GroupId, MessageId};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Marmot device-group app-payload kind for sibling chat recovery
/// (`marmot-protocol/marmot#571`, `marmot-protocol/mdk#5252`).
pub const KIND_SIBLING_RECOVERY: u64 = 479;

/// Maximum JSON byte length accepted for a `kind 479` sibling recovery message.
pub const MAX_SIBLING_RECOVERY_BODY_BYTES: usize = 256 * 1024;

/// Maximum number of recent own application message IDs carried in a
/// sibling recovery probe or response.
pub const MAX_SIBLING_RECOVERY_RECENT_OWN_MESSAGES: usize = 64;

/// Why a coordinating sibling cannot serve a sibling recovery probe now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiblingRecoveryIneligibleReason {
    /// Device groups never heal themselves through sibling recovery.
    DeviceGroupForbidden,
    /// This coordinator's copy is terminal (removed, disbanded, or reinitialized).
    GroupTerminal,
    /// This coordinator's copy is halted `Unrecoverable`.
    GroupUnrecoverable,
    /// This coordinator's copy is not `Stable`, has pending commits/proposals,
    /// unresolved convergence inputs, or a terminal transition in flight.
    GroupUnsettled,
    /// Legacy-profile group cannot be healed under strict current-profile cutover.
    LegacyProfile,
    /// The chat does not require `marmot.group.account-devices.v1` and this
    /// coordinator is not an active group admin.
    RequiresAdminAuthority,
    /// The requesting sibling self-removed from this chat and has not rejoined.
    SelfRemovedSibling,
    /// The requesting sibling's slot is not an active roster device or its
    /// exact leaf signing key is not an active non-self leaf in the settled tree.
    NotActiveLeaf,
    /// This coordinator is not a live member of the chat.
    NotMember,
}

impl SiblingRecoveryIneligibleReason {
    /// Stable, privacy-safe snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeviceGroupForbidden => "device_group_forbidden",
            Self::GroupTerminal => "group_terminal",
            Self::GroupUnrecoverable => "group_unrecoverable",
            Self::GroupUnsettled => "group_unsettled",
            Self::LegacyProfile => "legacy_profile",
            Self::RequiresAdminAuthority => "requires_admin_authority",
            Self::SelfRemovedSibling => "self_removed_sibling",
            Self::NotActiveLeaf => "not_active_leaf",
            Self::NotMember => "not_member",
        }
    }
}

impl fmt::Display for SiblingRecoveryIneligibleReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of a coordinating sibling evaluating a `kind 479` `Probe`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SiblingRecoveryProbeEvaluation {
    /// Coordinator is settled, authorized, and observes the requester's exact
    /// active leaf signing key in its settled MLS tree.
    Eligible {
        source: GroupRecoverySource,
        /// True when the requester's `(epoch, epoch_authenticator_hash)` already
        /// matches this coordinator's settled state (no commit needed).
        already_converged: bool,
        /// True when authenticated non-self-account activity (a commit,
        /// processed application message, or non-self Welcome) exists on this
        /// coordinator's settled lineage strictly above `probe.epoch`.
        corroborated_by_other_account: bool,
    },
    /// Coordinator cannot serve this probe.
    Ineligible {
        reason: SiblingRecoveryIneligibleReason,
    },
}

/// Outcome of a coordinator staging a sibling recovery `Grant` commit.
#[derive(Debug)]
pub enum SiblingRecoveryStageOutcome {
    /// Atomic `RecoverMembers` commit staged and ready to publish.
    Staged(Box<SendResult>),
    /// Requester's `(epoch, epoch_authenticator_hash)` already matches the
    /// coordinator's settled state; zero Commit and zero Welcome produced.
    AlreadyConverged,
    /// Coordinator is no longer eligible to serve this grant.
    Ineligible(SiblingRecoveryIneligibleReason),
}

/// Requester-side expectation for an outstanding self-signed sibling recovery
/// `Grant`, checked before admitting a `RecoveryWelcome`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedSiblingRecoveryGrant {
    pub group_id: GroupId,
    pub request_id: [u8; 32],
    /// SHA-256 of the requester's `epoch_authenticator` when the grant was signed.
    pub local_state_token: [u8; 32],
    pub coordinator_slot: DeviceSlotId,
    pub key_package_ref: Vec<u8>,
    pub expires_at: u64,
    /// Whether the chosen coordinator's `ProbeResponse` established
    /// non-self-account corroboration above the requester's probed epoch.
    pub corroborated_by_other_account: bool,
    /// True only when zero own messages are confirmed missing or uncertain
    /// (`!recent_own_message_ids_truncated`, `missing_own_message_ids.is_empty()`,
    /// and the coordinator's history floor covers every checked own message).
    pub allow_auto_install: bool,
}

/// Outcome of admitting a `kind 479` `RecoveryWelcome` on the requester.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SiblingRecoveryJoinOutcome {
    /// Replacement Welcome installed atomically (consuming the private
    /// KeyPackage, retiring superseded commits/proposals, preserving history,
    /// resetting `join_epoch = 0`, and updating `local_copy_install_epoch`).
    Installed { group_id: GroupId },
    /// Usable copy lacked other-account corroboration or had missing/uncertain
    /// fork-local own messages: stored as a `PendingWelcome` rejoin offer
    /// without consuming the active copy or private KeyPackage, ready for
    /// `confirm_group_rejoin`.
    AwaitingConfirmation {
        group_id: GroupId,
        welcome_id: MessageId,
        local_state_token: [u8; 32],
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ineligible_reasons_have_stable_snake_case_names_and_round_trip() {
        let all = [
            (
                SiblingRecoveryIneligibleReason::DeviceGroupForbidden,
                "device_group_forbidden",
            ),
            (
                SiblingRecoveryIneligibleReason::GroupTerminal,
                "group_terminal",
            ),
            (
                SiblingRecoveryIneligibleReason::GroupUnrecoverable,
                "group_unrecoverable",
            ),
            (
                SiblingRecoveryIneligibleReason::GroupUnsettled,
                "group_unsettled",
            ),
            (
                SiblingRecoveryIneligibleReason::LegacyProfile,
                "legacy_profile",
            ),
            (
                SiblingRecoveryIneligibleReason::RequiresAdminAuthority,
                "requires_admin_authority",
            ),
            (
                SiblingRecoveryIneligibleReason::SelfRemovedSibling,
                "self_removed_sibling",
            ),
            (
                SiblingRecoveryIneligibleReason::NotActiveLeaf,
                "not_active_leaf",
            ),
            (SiblingRecoveryIneligibleReason::NotMember, "not_member"),
        ];
        for (reason, expected) in all {
            assert_eq!(reason.as_str(), expected);
            assert_eq!(reason.to_string(), expected);
            let encoded = serde_json::to_string(&reason).unwrap();
            assert_eq!(encoded, format!("\"{expected}\""));
            assert_eq!(
                serde_json::from_str::<SiblingRecoveryIneligibleReason>(&encoded).unwrap(),
                reason
            );
        }
    }
}
