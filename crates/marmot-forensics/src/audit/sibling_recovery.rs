//! Closed vocabularies for sibling device-group healing (`kind 479`,
//! `marmot-protocol/mdk#5252`) audit rows (`sibling_recovery_changed`).
//!
//! All fields are privacy-safe: closed enums, counts, booleans, and one-way
//! diagnostic references (`request_ref` hashed from the episode `request_id`).
//! No group IDs, device slots, pubkeys, relays, or message contents cross v5.
use serde::{Deserialize, Serialize};

/// Which side of a `kind 479` sibling recovery episode emitted the row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiblingRecoveryRole {
    Requester,
    Coordinator,
}

/// What started a requester-side sibling recovery episode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiblingRecoveryTrigger {
    Manual,
    UnrecoverableFastPath,
    Automatic,
}

/// Lifecycle stage of a `kind 479` sibling recovery episode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiblingRecoveryStage {
    ProbeSent,
    ProbeReceived,
    ProbeResponseSent,
    ProbeResponseReceived,
    SettleClosed,
    AwaitingGrantConfirmation,
    GrantIssued,
    GrantReceived,
    GrantCancelled,
    GrantSuperseded,
    CommitStaged,
    CommitConfirmed,
    WelcomeSent,
    WelcomeReceived,
    WelcomeInstalled,
    AwaitingConfirmation,
    AlreadyConverged,
    RequiresAdminResync,
    NoHealthySibling,
    FallbackToNip59,
    DeltaHistoryQueued,
    Expired,
    Refused,
    Failed,
}

/// Closed reason vocabulary for sibling recovery decisions, downgrades, and
/// refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiblingRecoveryReason {
    DeviceGroupForbidden,
    GroupTerminal,
    GroupUnrecoverable,
    GroupUnsettled,
    LocalEpochGap,
    LegacyProfile,
    RequiresAdminAuthority,
    SelfRemovedSibling,
    NotActiveLeaf,
    NotMember,
    CommitCooldown,
    GroupCommitRateCap,
    AutomaticBudgetExhausted,
    Expired,
    SourceMismatch,
    BranchMoved,
    Uncorroborated,
    OfferNotAhead,
    BaselineChanged,
    SupersessionConfirmationRequired,
    CorroborationLost,
    Undeliverable,
    ForkLocalOwnMessages,
    HistoryCoverageGap,
    AuthoredGroupMutation,
    NoEligibleResponder,
    PublishFailed,
    RatchetTreeUploadFailed,
    RatchetTreeFetchFailed,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::tests::{V5_SCHEMA, V5_VALIDATOR, assert_enum_catalog, v5_recorder};
    use crate::audit::{AuditEventKind, AuditRecord, ForensicRecorder};
    use crate::v5;

    #[test]
    fn v5_schema_tracks_the_sibling_recovery_catalogs() {
        use SiblingRecoveryRole as Role;
        let roles = [Role::Requester, Role::Coordinator];
        for role in roles {
            match role {
                Role::Requester | Role::Coordinator => {}
            }
        }
        assert_enum_catalog(&V5_SCHEMA, "Operational_siblingRecoveryRole", &roles);

        use SiblingRecoveryTrigger as Trigger;
        let triggers = [
            Trigger::Manual,
            Trigger::UnrecoverableFastPath,
            Trigger::Automatic,
        ];
        for trigger in triggers {
            match trigger {
                Trigger::Manual | Trigger::UnrecoverableFastPath | Trigger::Automatic => {}
            }
        }
        assert_enum_catalog(&V5_SCHEMA, "Operational_siblingRecoveryTrigger", &triggers);

        use SiblingRecoveryStage as Stage;
        let stages = [
            Stage::ProbeSent,
            Stage::ProbeReceived,
            Stage::ProbeResponseSent,
            Stage::ProbeResponseReceived,
            Stage::SettleClosed,
            Stage::AwaitingGrantConfirmation,
            Stage::GrantIssued,
            Stage::GrantReceived,
            Stage::GrantCancelled,
            Stage::GrantSuperseded,
            Stage::CommitStaged,
            Stage::CommitConfirmed,
            Stage::WelcomeSent,
            Stage::WelcomeReceived,
            Stage::WelcomeInstalled,
            Stage::AwaitingConfirmation,
            Stage::AlreadyConverged,
            Stage::RequiresAdminResync,
            Stage::NoHealthySibling,
            Stage::FallbackToNip59,
            Stage::DeltaHistoryQueued,
            Stage::Expired,
            Stage::Refused,
            Stage::Failed,
        ];
        for stage in stages {
            match stage {
                Stage::ProbeSent
                | Stage::ProbeReceived
                | Stage::ProbeResponseSent
                | Stage::ProbeResponseReceived
                | Stage::SettleClosed
                | Stage::AwaitingGrantConfirmation
                | Stage::GrantIssued
                | Stage::GrantReceived
                | Stage::GrantCancelled
                | Stage::GrantSuperseded
                | Stage::CommitStaged
                | Stage::CommitConfirmed
                | Stage::WelcomeSent
                | Stage::WelcomeReceived
                | Stage::WelcomeInstalled
                | Stage::AwaitingConfirmation
                | Stage::AlreadyConverged
                | Stage::RequiresAdminResync
                | Stage::NoHealthySibling
                | Stage::FallbackToNip59
                | Stage::DeltaHistoryQueued
                | Stage::Expired
                | Stage::Refused
                | Stage::Failed => {}
            }
        }
        assert_enum_catalog(&V5_SCHEMA, "Operational_siblingRecoveryStage", &stages);

        use SiblingRecoveryReason as Reason;
        let reasons = [
            Reason::DeviceGroupForbidden,
            Reason::GroupTerminal,
            Reason::GroupUnrecoverable,
            Reason::GroupUnsettled,
            Reason::LocalEpochGap,
            Reason::LegacyProfile,
            Reason::RequiresAdminAuthority,
            Reason::SelfRemovedSibling,
            Reason::NotActiveLeaf,
            Reason::NotMember,
            Reason::CommitCooldown,
            Reason::GroupCommitRateCap,
            Reason::AutomaticBudgetExhausted,
            Reason::Expired,
            Reason::SourceMismatch,
            Reason::BranchMoved,
            Reason::Uncorroborated,
            Reason::OfferNotAhead,
            Reason::BaselineChanged,
            Reason::SupersessionConfirmationRequired,
            Reason::CorroborationLost,
            Reason::Undeliverable,
            Reason::ForkLocalOwnMessages,
            Reason::HistoryCoverageGap,
            Reason::AuthoredGroupMutation,
            Reason::NoEligibleResponder,
            Reason::PublishFailed,
            Reason::RatchetTreeUploadFailed,
            Reason::RatchetTreeFetchFailed,
        ];
        for reason in reasons {
            match reason {
                Reason::DeviceGroupForbidden
                | Reason::GroupTerminal
                | Reason::GroupUnrecoverable
                | Reason::GroupUnsettled
                | Reason::LocalEpochGap
                | Reason::LegacyProfile
                | Reason::RequiresAdminAuthority
                | Reason::SelfRemovedSibling
                | Reason::NotActiveLeaf
                | Reason::NotMember
                | Reason::CommitCooldown
                | Reason::GroupCommitRateCap
                | Reason::AutomaticBudgetExhausted
                | Reason::Expired
                | Reason::SourceMismatch
                | Reason::BranchMoved
                | Reason::Uncorroborated
                | Reason::OfferNotAhead
                | Reason::BaselineChanged
                | Reason::SupersessionConfirmationRequired
                | Reason::CorroborationLost
                | Reason::Undeliverable
                | Reason::ForkLocalOwnMessages
                | Reason::HistoryCoverageGap
                | Reason::AuthoredGroupMutation
                | Reason::NoEligibleResponder
                | Reason::PublishFailed
                | Reason::RatchetTreeUploadFailed
                | Reason::RatchetTreeFetchFailed => {}
            }
        }
        assert_enum_catalog(&V5_SCHEMA, "Operational_siblingRecoveryReason", &reasons);
    }

    #[test]
    fn sibling_recovery_row_requires_group_ref_and_hashes_request_id() {
        let (_dir, path, recorder) = v5_recorder();
        let raw_req = "5a".repeat(32);
        let kind = AuditEventKind::SiblingRecoveryChanged {
            role: SiblingRecoveryRole::Requester,
            stage: SiblingRecoveryStage::GrantIssued,
            trigger: Some(SiblingRecoveryTrigger::Manual),
            request_id: Some(raw_req.clone()),
            corroborated: Some(true),
            clean_fork: Some(true),
            missing_own_count: Some(0),
            outcome_reason: None,
        };
        recorder.record(AuditRecord::new(None, kind.clone()));
        recorder.record(AuditRecord::new(Some("ab".repeat(16)), kind));
        let written = std::fs::read_to_string(&path).unwrap();
        let rows = written
            .lines()
            .filter(|line| line.contains("sibling_recovery_changed"))
            .collect::<Vec<_>>();
        let [row] = rows.as_slice() else {
            panic!("only the group's row is written: {rows:?}")
        };
        assert!(
            !row.contains(&raw_req),
            "raw request_id must be hashed into request_ref"
        );
        assert!(row.contains("\"request_ref\":"));
        let validator = &*V5_VALIDATOR;
        let mut value: serde_json::Value = serde_json::from_str(row).unwrap();
        assert!(validator.is_valid(&value));
        let decoded = v5::Record::from_json(row.as_bytes()).unwrap();
        assert_eq!(
            v5::Record::from_json(&decoded.to_json().unwrap()).unwrap(),
            decoded
        );
        value["group_ref"] = serde_json::Value::Null;
        assert!(!validator.is_valid(&value));
        assert!(v5::Record::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
    }
}
