//! Stringification + extraction helpers for the forensic audit log.
//!
//! Kept in one place so audit-event variants stay consistent across call
//! sites. These produce stable, low-cardinality strings that an analyzer
//! can group on.

use cgka_traits::app_components::{
    GROUP_ADMIN_POLICY_COMPONENT_ID, GROUP_AVATAR_URL_COMPONENT_ID,
    GROUP_BLOSSOM_IMAGE_COMPONENT_ID, GROUP_MESSAGE_RETENTION_COMPONENT_ID,
    GROUP_PROFILE_COMPONENT_ID,
};
use cgka_traits::engine::{GroupStateChange, SendIntent, SendResult};
use cgka_traits::engine_state::PendingStateRef;
use cgka_traits::error::{EngineError, PeelerError};
use cgka_traits::ingest::{
    InboundResourceLimit, IngestOutcome, InputRejectionCategory, LocalIngestState, StaleReason,
};
use cgka_traits::message::MessageState;
use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::types::{EpochId, MemberId, MessageId};
use marmot_forensics::{
    AuditEventKind, ConvergenceAppWitness, ConvergenceCandidate, ConvergenceScore, DigestHex,
    MemberRefHex, MembershipChangeSource, MessageArtifactKind, MessageRefHex, OutboundMessage,
};
use sha2::{Digest, Sha256};

use crate::convergence::{
    AppWitness, BranchScore, BranchSelectionTrace, CandidateEvaluation, tip_priority_str,
};
use crate::epoch_manager::PendingKind;
use openmls::prelude::Proposal;

/// Recover a logical send identity from an id-validated application payload.
/// Audit extraction is best effort; validation and rejection stay on the
/// ordinary send path, including for malformed payloads.
pub(crate) fn application_send_operation_id(intent: &SendIntent) -> Option<String> {
    let SendIntent::AppMessage {
        group_id, payload, ..
    } = intent
    else {
        return None;
    };
    let event = cgka_traits::MarmotAppEvent::decode(payload).ok()?;
    Some(marmot_forensics::application_send_operation_id(
        group_id.as_slice(),
        &event.id,
    ))
}

pub(crate) fn pending_kind_str(kind: PendingKind) -> &'static str {
    match kind {
        PendingKind::CreateGroup => "create_group",
        PendingKind::GroupEvolution => "group_evolution",
        PendingKind::Disband => "disband",
        PendingKind::ReInit => "reinit",
    }
}

pub(crate) fn proposal_kind_str(proposal: &Proposal) -> &'static str {
    match proposal {
        Proposal::Add(_) => "add",
        Proposal::Update(_) => "update",
        Proposal::Remove(_) => "remove",
        Proposal::PreSharedKey(_) => "pre_shared_key",
        Proposal::ReInit(_) => "re_init",
        Proposal::ExternalInit(_) => "external_init",
        Proposal::GroupContextExtensions(_) => "group_context_extensions",
        Proposal::SelfRemove => "self_remove",
        Proposal::AppEphemeral(_) => "app_ephemeral",
        Proposal::AppDataUpdate(_) => "app_data_update",
        Proposal::Custom(_) => "custom",
    }
}

pub(crate) fn envelope_kind_str(env: &TransportEnvelope) -> &'static str {
    match env {
        TransportEnvelope::Welcome { .. } => "welcome",
        TransportEnvelope::GroupMessage { .. } => "group_message",
    }
}

pub(crate) fn ingest_outcome_kind_str(outcome: &IngestOutcome) -> &'static str {
    match outcome {
        IngestOutcome::Processed => "processed",
        IngestOutcome::GroupRecovery { .. } => "account_control",
        IngestOutcome::InboxSealed => "inbox_sealed",
        IngestOutcome::Buffered { .. } => "buffered",
        IngestOutcome::Ignored { .. } => "ignored",
        IngestOutcome::LocalState { .. } => "local_state",
        IngestOutcome::TransportDeferred { .. } => "transport_deferred",
        IngestOutcome::ResourceRefused { .. } => "resource_refused",
        IngestOutcome::Stale { .. } => "stale",
        IngestOutcome::Rejected { .. } => "rejected",
    }
}

pub(crate) fn stale_reason_str(reason: &StaleReason) -> &'static str {
    match reason {
        StaleReason::AlreadyAtEpoch { .. } => "already_at_epoch",
        StaleReason::PreMembership => "pre_membership",
        StaleReason::PredatesLocalCopy => "predates_local_copy",
        StaleReason::BeyondAnchor => "beyond_anchor",
        StaleReason::BeyondRollbackHorizon => "beyond_rollback_horizon",
        StaleReason::BeyondAppRetention => "beyond_app_retention",
        StaleReason::LosingBranch => "losing_branch",
        StaleReason::InvalidAgainstCanonicalState => "invalid_against_canonical_state",
    }
}

pub(crate) fn ingest_outcome_epoch(outcome: &IngestOutcome) -> Option<u64> {
    match outcome {
        IngestOutcome::Buffered { epoch, .. } => Some(epoch.0),
        IngestOutcome::Stale {
            reason: StaleReason::AlreadyAtEpoch { current, .. },
        } => Some(current.0),
        _ => None,
    }
}

pub(crate) fn ingest_outcome_group_ref(outcome: &IngestOutcome) -> Option<String> {
    match outcome {
        IngestOutcome::Buffered { group_id, .. }
        | IngestOutcome::TransportDeferred { group_id, .. }
        | IngestOutcome::ResourceRefused { group_id, .. } => Some(hex::encode(group_id.as_slice())),
        _ => None,
    }
}

pub(crate) fn send_intent_kind_str(intent: &SendIntent) -> &'static str {
    match intent {
        SendIntent::AppMessage { .. } => "app_message",
        SendIntent::Invite { .. } => "invite",
        SendIntent::RecoverMembers { .. } => "recover_members",
        SendIntent::RemoveMembers { .. } => "remove_members",
        SendIntent::AddOwnAccountDevices { .. } => "add_own_account_devices",
        SendIntent::RemoveOwnAccountDevices { .. } => "remove_own_account_devices",
        SendIntent::Leave { .. } => "leave",
        SendIntent::StepDownAndLeave { .. } => "step_down_and_leave",
        SendIntent::SelfUpdate { .. } => "self_update",
        SendIntent::UpdateAppComponents { .. } => "update_app_components",
        SendIntent::ReplaceDeviceEntry { .. } => "replace_device_entry",
        SendIntent::ReplaceAccountEntry { .. } => "replace_account_entry",
        SendIntent::UpdateGroupData { .. } => "update_group_data",
        SendIntent::EnableDisbanding { .. } => "enable_disbanding",
        SendIntent::EnableAccountDevices { .. } => "enable_account_devices",
        SendIntent::LinkDevice { .. } => "link_device",
        SendIntent::UnlinkDevice { .. } => "unlink_device",
        SendIntent::ImportDeviceGroupRejections { .. } => "import_device_group_rejections",
        SendIntent::MarkDeviceGroupMoved { .. } => "mark_device_group_moved",
        SendIntent::RecordRemovedSlot { .. } => "record_removed_slot",
        SendIntent::Disband { .. } => "disband",
    }
}

pub(crate) fn send_intent_group_ref(intent: &SendIntent) -> Option<String> {
    Some(hex::encode(send_intent_group_id(intent).as_slice()))
}

/// The group a send intent targets. Every `SendIntent` variant is group-scoped.
pub(crate) fn send_intent_group_id(intent: &SendIntent) -> cgka_traits::GroupId {
    match intent {
        SendIntent::AppMessage { group_id, .. }
        | SendIntent::Invite { group_id, .. }
        | SendIntent::RecoverMembers { group_id, .. }
        | SendIntent::RemoveMembers { group_id, .. }
        | SendIntent::AddOwnAccountDevices { group_id, .. }
        | SendIntent::RemoveOwnAccountDevices { group_id, .. }
        | SendIntent::Leave { group_id }
        | SendIntent::StepDownAndLeave { group_id }
        | SendIntent::SelfUpdate { group_id }
        | SendIntent::UpdateAppComponents { group_id, .. }
        | SendIntent::ReplaceDeviceEntry { group_id, .. }
        | SendIntent::ReplaceAccountEntry { group_id, .. }
        | SendIntent::UpdateGroupData { group_id, .. }
        | SendIntent::EnableDisbanding { group_id }
        | SendIntent::EnableAccountDevices { group_id }
        | SendIntent::LinkDevice { group_id, .. }
        | SendIntent::UnlinkDevice { group_id, .. }
        | SendIntent::ImportDeviceGroupRejections { group_id, .. }
        | SendIntent::MarkDeviceGroupMoved { group_id, .. }
        | SendIntent::RecordRemovedSlot { group_id, .. }
        | SendIntent::Disband { group_id } => group_id.clone(),
    }
}

pub(crate) fn send_result_kind_str(result: &SendResult) -> &'static str {
    match result {
        SendResult::NoChange { .. } => "no_change",
        SendResult::DisbandRequested { .. } => "disband_requested",
        SendResult::LeaveRequested { .. } => "leave_requested",
        SendResult::ApplicationMessage { .. } => "application_message",
        SendResult::Queued { .. } => "queued",
        SendResult::Proposal { .. } => "proposal",
        SendResult::GroupEvolution { .. } => "group_evolution",
        SendResult::GroupCreated { .. } | SendResult::FoundingGroupCreated { .. } => {
            "group_created"
        }
    }
}

pub(crate) fn message_state_str(state: MessageState) -> &'static str {
    match state {
        MessageState::Sent => "sent",
        MessageState::Created => "created",
        MessageState::Processed => "processed",
        MessageState::Failed => "failed",
        MessageState::Retryable => "retryable",
        MessageState::ConvergenceDeferred => "convergence_deferred",
        MessageState::PeelDeferred => "peel_deferred",
        MessageState::EpochInvalidated => "epoch_invalidated",
    }
}

pub(crate) fn epoch_state_name_str(name: &str) -> &'static str {
    match name {
        "Stable" => "stable",
        "PendingPublish" => "pending_publish",
        "Merging" => "merging",
        "Recovering" => "recovering",
        "Unrecoverable" => "unrecoverable",
        "Disbanded" => "disbanded",
        _ => "unknown",
    }
}

pub(crate) fn member_ref_hex(member: &MemberId) -> MemberRefHex {
    marmot_forensics::member_ref_hex(member.as_slice())
}

fn value_digest_hex(change_kind: &str, value: &[u8]) -> DigestHex {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot-audit-group-state-value/v1");
    hasher.update(change_kind.as_bytes());
    hasher.update(value);
    hex::encode(hasher.finalize())
}

pub(crate) fn group_state_change_kind_str(change: &GroupStateChange) -> &'static str {
    match change {
        GroupStateChange::MemberAdded { .. } => "member_added",
        GroupStateChange::MemberRemoved { .. } => "member_removed",
        GroupStateChange::MemberLeft { .. } => "member_left",
        GroupStateChange::AdminAdded { .. } => "admin_added",
        GroupStateChange::AdminRemoved { .. } => "admin_removed",
        GroupStateChange::GroupRenamed { .. } => "group_renamed",
        GroupStateChange::GroupAvatarChanged => "group_avatar_changed",
        GroupStateChange::MessageRetentionChanged { .. } => "message_retention_changed",
        GroupStateChange::GroupDisbanded => "group_disbanded",
        GroupStateChange::GroupReinitialized { .. } => "group_reinitialized",
    }
}

fn group_state_change_fields(change: &GroupStateChange) -> Vec<String> {
    let fields: &[&str] = match change {
        GroupStateChange::MemberAdded { .. } | GroupStateChange::MemberRemoved { .. } => {
            &["members"]
        }
        GroupStateChange::MemberLeft { .. } => &["membership"],
        GroupStateChange::AdminAdded { .. } | GroupStateChange::AdminRemoved { .. } => &["admins"],
        GroupStateChange::GroupRenamed { .. } => &["name"],
        GroupStateChange::GroupAvatarChanged => &["avatar"],
        GroupStateChange::MessageRetentionChanged { .. } => &["message_retention"],
        GroupStateChange::GroupDisbanded | GroupStateChange::GroupReinitialized { .. } => {
            &["lifecycle"]
        }
    };
    fields.iter().map(|field| (*field).to_string()).collect()
}

fn group_state_change_component_ids(change: &GroupStateChange) -> Vec<u16> {
    match change {
        GroupStateChange::AdminAdded { .. } | GroupStateChange::AdminRemoved { .. } => {
            vec![GROUP_ADMIN_POLICY_COMPONENT_ID]
        }
        GroupStateChange::GroupRenamed { .. } => vec![GROUP_PROFILE_COMPONENT_ID],
        GroupStateChange::GroupAvatarChanged => vec![
            GROUP_AVATAR_URL_COMPONENT_ID,
            GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
        ],
        GroupStateChange::MessageRetentionChanged { .. } => {
            vec![GROUP_MESSAGE_RETENTION_COMPONENT_ID]
        }
        GroupStateChange::GroupDisbanded => {
            vec![
                cgka_traits::app_components::GROUP_LIFECYCLE_COMPONENT_ID,
                GROUP_ADMIN_POLICY_COMPONENT_ID,
            ]
        }
        GroupStateChange::GroupReinitialized { .. } => {
            vec![cgka_traits::app_components::GROUP_REINIT_COMPONENT_ID]
        }
        GroupStateChange::MemberAdded { .. }
        | GroupStateChange::MemberRemoved { .. }
        | GroupStateChange::MemberLeft { .. } => Vec::new(),
    }
}

fn group_state_subject_member(change: &GroupStateChange) -> Option<&MemberId> {
    match change {
        GroupStateChange::MemberAdded { member }
        | GroupStateChange::MemberRemoved { member }
        | GroupStateChange::MemberLeft { member }
        | GroupStateChange::AdminAdded { member }
        | GroupStateChange::AdminRemoved { member } => Some(member),
        GroupStateChange::GroupRenamed { .. }
        | GroupStateChange::GroupAvatarChanged
        | GroupStateChange::MessageRetentionChanged { .. }
        | GroupStateChange::GroupDisbanded
        | GroupStateChange::GroupReinitialized { .. } => None,
    }
}

pub(crate) fn group_state_changed_event(
    epoch: EpochId,
    actor: Option<&MemberId>,
    change: &GroupStateChange,
    origin_commit_id: Option<&MessageId>,
) -> AuditEventKind {
    let change_kind = group_state_change_kind_str(change);
    // Carry only digest+len; cleartext group-state values are never audited.
    let value = match change {
        GroupStateChange::GroupRenamed { name, .. } => Some(marmot_forensics::GroupStateValue {
            digest: Some(value_digest_hex(change_kind, name.as_bytes())),
            len: Some(name.len() as u64),
        }),
        GroupStateChange::MessageRetentionChanged { new_seconds, .. } => {
            Some(marmot_forensics::GroupStateValue {
                digest: Some(value_digest_hex(change_kind, &new_seconds.to_be_bytes())),
                len: Some(new_seconds.to_be_bytes().len() as u64),
            })
        }
        _ => None,
    };
    let subject = group_state_subject_member(change);
    // Attribute membership changes: a self-leave, an admin action (an actor is
    // present), or — for a removal with no attributable actor — a
    // convergence-resolved departure. Non-membership changes carry no source.
    let membership_change_source = match change {
        GroupStateChange::MemberLeft { .. } => Some(MembershipChangeSource::SelfLeave),
        GroupStateChange::MemberRemoved { .. } => Some(if actor.is_some() {
            MembershipChangeSource::AdminAction
        } else {
            MembershipChangeSource::Convergence
        }),
        GroupStateChange::MemberAdded { .. } => Some(if actor.is_some() {
            MembershipChangeSource::AdminAction
        } else {
            MembershipChangeSource::RemoteCommit
        }),
        _ => None,
    };
    AuditEventKind::GroupStateChanged {
        epoch: epoch.0,
        change_kind: change_kind.to_string(),
        membership_change_source,
        actor_member_ref: actor.map(member_ref_hex),
        subject_member_ref: subject.map(member_ref_hex),
        origin_commit_id: origin_commit_id.map(|id| hex::encode(id.as_slice())),
        fields: group_state_change_fields(change),
        component_ids: group_state_change_component_ids(change),
        value,
    }
}

pub(crate) fn epoch_state_changed_event(
    previous_state: Option<&str>,
    new_state: &str,
    epoch: EpochId,
    reason: &str,
    pending_ref: Option<PendingStateRef>,
    pending_kind: Option<&str>,
) -> AuditEventKind {
    AuditEventKind::EpochStateChanged {
        previous_state: previous_state.map(str::to_string),
        new_state: new_state.to_string(),
        epoch: epoch.0,
        reason: reason.to_string(),
        pending_ref: pending_ref.map(PendingStateRef::as_u64),
        pending_kind: pending_kind.map(str::to_string),
    }
}

/// Build a `TransportReceived` event from an inbound transport message and the
/// wire envelope captured by the transport layer. Emitted before `IngestEntry`
/// so the wire identifiers are recorded ahead of engine ingest. The payload
/// length and digest match `ingest_entry_event` for the same message.
pub(crate) fn transport_received_event(
    msg: &TransportMessage,
    wire: marmot_forensics::AuditTransportWire,
) -> AuditEventKind {
    AuditEventKind::TransportReceived {
        msg_id: Some(hex::encode(msg.id.as_slice())),
        transport: wire,
        payload_len: msg.payload.len() as u64,
        payload_digest: hex::encode(Sha256::digest(&msg.payload)) as DigestHex,
    }
}

/// Build an `IngestEntry` event from an inbound transport message.
pub(crate) fn ingest_entry_event(msg: &TransportMessage) -> AuditEventKind {
    AuditEventKind::IngestEntry {
        msg_id: hex::encode(msg.id.as_slice()),
        envelope_kind: envelope_kind_str(&msg.envelope).to_string(),
        transport_source: msg.source.0.clone(),
        payload_len: msg.payload.len() as u64,
        payload_digest: hex::encode(Sha256::digest(&msg.payload)) as DigestHex,
    }
}

/// Stable, privacy-safe tag for an [`InputRejectionCategory`].
pub(crate) const fn input_rejection_category_tag(category: InputRejectionCategory) -> &'static str {
    match category {
        InputRejectionCategory::Duplicate => "duplicate",
        InputRejectionCategory::OwnEcho => "own_echo",
        InputRejectionCategory::WrongRecipient => "wrong_recipient",
        InputRejectionCategory::UnknownGroup => "unknown_group",
        InputRejectionCategory::InvalidEncoding => "invalid_encoding",
        InputRejectionCategory::MissingWelcomeKeyPackage => "missing_welcome_key_package",
        InputRejectionCategory::NotAddressedToThisDevice => "not_addressed_to_this_device",
        InputRejectionCategory::InvalidSignature => "invalid_signature",
        InputRejectionCategory::UnsupportedRequiredFeature => "unsupported_required_feature",
        InputRejectionCategory::AuthorizationFailed => "authorization_failed",
    }
}

/// Build an `IngestOutcome` event from a classified outcome.
pub(crate) fn ingest_outcome_event(
    msg_id_hex: MessageRefHex,
    outcome: &IngestOutcome,
) -> AuditEventKind {
    AuditEventKind::IngestOutcome {
        msg_id: msg_id_hex,
        outcome_kind: ingest_outcome_kind_str(outcome).to_string(),
        stale_reason: match outcome {
            IngestOutcome::Stale { reason } => Some(stale_reason_str(reason).to_string()),
            IngestOutcome::Ignored { category } => {
                Some(input_rejection_category_tag(*category).to_string())
            }
            IngestOutcome::LocalState { state } => Some(
                match state {
                    LocalIngestState::RejoinConfirmationRequired => "rejoin_confirmation_required",
                    LocalIngestState::Removed => "removed",
                    LocalIngestState::Quarantined => "quarantined",
                }
                .to_string(),
            ),
            IngestOutcome::Rejected { category } => {
                Some(crate::app_components::proposal_rejection_category_tag(*category).to_string())
            }
            IngestOutcome::TransportDeferred { .. } => Some("transport_deferred".to_string()),
            IngestOutcome::ResourceRefused { resource, .. } => Some(
                match resource {
                    InboundResourceLimit::TransportDeferredCapacity => {
                        "resource_refused_deferred_capacity"
                    }
                    InboundResourceLimit::TransportDeferredRetryBudget => {
                        "resource_refused_retry_budget"
                    }
                    InboundResourceLimit::TransportDeferredResidenceBudget => {
                        "resource_refused_residence_budget"
                    }
                }
                .to_string(),
            ),
            _ => None,
        },
        epoch: ingest_outcome_epoch(outcome),
    }
}

/// Build a `MessageStateChanged` event.
pub(crate) fn message_state_changed_event(
    msg_id_hex: MessageRefHex,
    state: MessageState,
    reason: &str,
) -> AuditEventKind {
    AuditEventKind::MessageStateChanged {
        msg_id: msg_id_hex,
        artifact_kind: None,
        previous_state: None,
        new_state: message_state_str(state).to_string(),
        epoch: None,
        reason: reason.to_string(),
        retry_count: None,
        residence_ms: None,
    }
}

pub(crate) fn message_state_transition_event(
    msg_id_hex: MessageRefHex,
    previous_state: Option<MessageState>,
    state: MessageState,
    epoch: Option<EpochId>,
    reason: &str,
) -> AuditEventKind {
    AuditEventKind::MessageStateChanged {
        msg_id: msg_id_hex,
        artifact_kind: None,
        previous_state: previous_state.map(message_state_str).map(str::to_string),
        new_state: message_state_str(state).to_string(),
        epoch: epoch.map(|epoch| epoch.0),
        reason: reason.to_string(),
        retry_count: None,
        residence_ms: None,
    }
}

/// Resource-refusal release of a deferred-peel row, carrying the lifecycle's
/// per-row telemetry: how long it resided locally before release, and a
/// `retry_count` in the unit the release was decided on — live peel contexts
/// failed under for a retry-budget refusal, re-peels performed otherwise
/// (mdk#339). `released` deliberately does not
/// claim a terminal message state; the row no longer exists and same-id
/// redelivery remains eligible.
pub(crate) fn deferred_peel_resource_refused_event(
    msg_id_hex: MessageRefHex,
    epoch: Option<EpochId>,
    reason: &str,
    retry_count: u64,
    residence_ms: u64,
) -> AuditEventKind {
    AuditEventKind::MessageStateChanged {
        msg_id: msg_id_hex,
        artifact_kind: None,
        previous_state: Some(message_state_str(MessageState::PeelDeferred).to_string()),
        new_state: "released".to_string(),
        epoch: epoch.map(|epoch| epoch.0),
        reason: reason.to_string(),
        retry_count: Some(retry_count),
        residence_ms: Some(residence_ms),
    }
}

/// Map a `SendResult` to its outbound message inventory (id + artifact kind).
///
/// Per-message recipient expectations are emitted as separate
/// `recipient_expectation` rows (see `Engine::recipient_expectation_records`)
/// because they need the engine's authenticated membership roster, which is not
/// available from the `SendResult` alone.
pub(crate) fn send_outbound_messages(result: &SendResult) -> Vec<OutboundMessage> {
    fn outbound(id: &MessageId, artifact_kind: MessageArtifactKind) -> OutboundMessage {
        OutboundMessage {
            msg_id: hex::encode(id.as_slice()),
            artifact_kind,
            transport: None,
            recipient_expectation: None,
        }
    }
    // An unsealed Welcome is named by its local id until the session binds
    // its sealed message, whose persist row names the transport id.
    let mut messages = Vec::new();
    match result {
        SendResult::NoChange { .. }
        | SendResult::DisbandRequested { .. }
        | SendResult::LeaveRequested { .. } => {}
        SendResult::ApplicationMessage { msg, .. } => {
            messages.push(outbound(&msg.id, MessageArtifactKind::ApplicationMessage));
        }
        SendResult::Proposal { msg } => {
            messages.push(outbound(&msg.id, MessageArtifactKind::Proposal));
        }
        SendResult::GroupEvolution { msg, welcomes, .. } => {
            messages.push(outbound(&msg.id, MessageArtifactKind::Commit));
            messages.extend(
                welcomes
                    .iter()
                    .map(|w| outbound(&w.local_id, MessageArtifactKind::Welcome)),
            );
        }
        SendResult::GroupCreated { welcomes, .. }
        | SendResult::FoundingGroupCreated { welcomes } => {
            messages.extend(
                welcomes
                    .iter()
                    .map(|w| outbound(&w.local_id, MessageArtifactKind::Welcome)),
            );
        }
        SendResult::Queued { .. } => {}
    }
    messages
}

/// Build a `SendOutcome` event from a `SendResult`.
pub(crate) fn send_outcome_event(intent_kind: String, result: &SendResult) -> AuditEventKind {
    AuditEventKind::SendOutcome {
        intent_kind,
        result_kind: send_result_kind_str(result).to_string(),
        outbound_messages: send_outbound_messages(result),
    }
}

pub(crate) fn create_group_outcome_event(result: &SendResult) -> AuditEventKind {
    AuditEventKind::CreateGroupOutcome {
        result_kind: send_result_kind_str(result).to_string(),
        outbound_messages: send_outbound_messages(result),
    }
}

/// Audit-row name for an engine failure.
///
/// The vocabulary lives on [`EngineError::privacy_safe_kind`] so the engine's
/// audit rows, the app runtime's tracing fields, and the daemon's status JSON
/// cannot drift apart.
pub(crate) fn engine_error_kind(err: &EngineError) -> &'static str {
    err.privacy_safe_kind()
}

fn storage_error_detail(err: &cgka_traits::storage::StorageError) -> &'static str {
    use cgka_traits::storage::StorageError;

    match err {
        StorageError::NotFound => "storage_not_found",
        StorageError::AlreadyExists => "storage_already_exists",
        StorageError::SnapshotMissing(_) => "storage_snapshot_missing",
        StorageError::TimelineCursorExpired => "storage_timeline_cursor_expired",
        StorageError::InvalidAttachmentBody(_) => "storage_invalid_attachment_body",
        StorageError::Busy(_) => "storage_busy",
        StorageError::Corruption(_) => "storage_corruption",
        StorageError::Capacity(_) => "storage_capacity",
        StorageError::Closed(_) => "storage_closed",
        StorageError::UnsupportedSchemaVersion { .. } => "storage_unsupported_schema_version",
        StorageError::Backend(_) => "storage_backend",
        StorageError::Serialization(_) => "storage_serialization",
    }
}

/// Closed, privacy-safe sub-classification for forensic audit rows.
///
/// Exhaustive over [`EngineError`] so free-form strings, decrypted plaintext,
/// paths, and raw group/member/message ids can never flow into audit `detail`.
pub(crate) fn engine_error_detail(err: &EngineError) -> Option<String> {
    match err {
        EngineError::Storage(storage_err) => Some(storage_error_detail(storage_err).to_string()),
        EngineError::Peeler(peeler_err) => Some(peeler_error_kind(peeler_err).to_string()),
        EngineError::AccountDevicesActivationRefused { reason, .. } => {
            Some(reason.as_str().to_string())
        }
        EngineError::EventTooLarge {
            artifact,
            size_class,
        } => Some(format!(
            "artifact={} size_class={}",
            artifact.as_str(),
            size_class.as_str()
        )),
        EngineError::UnsupportedCiphersuite { got, required } => {
            Some(format!("got={got:#06x} required={required:#06x}"))
        }
        EngineError::NoDataAppComponent { component_id } => {
            Some(format!("component={component_id:#06x}"))
        }
        EngineError::AppMessageEpochMismatch { expected, current } => {
            Some(format!("expected={} current={}", expected.0, current.0))
        }
        EngineError::AppMessageEpochUnsettled { expected } => {
            Some(format!("expected={}", expected.0))
        }
        EngineError::ForkedEpoch {
            last_stable,
            conflicting_epoch,
            ..
        } => Some(format!(
            "last_stable={} conflicting={}",
            last_stable.0, conflicting_epoch.0
        )),
        EngineError::InvalidTransition(transition) => Some(format!(
            "from={} to={} reason={}",
            transition.from, transition.to, transition.reason
        )),
        EngineError::UnknownGroup(_)
        | EngineError::GroupNotHydrated(_)
        | EngineError::UnknownPending
        | EngineError::NotAMember { .. }
        | EngineError::NotGroupAdmin { .. }
        | EngineError::UnknownMember { .. }
        | EngineError::InvalidCredentialIdentity(_)
        | EngineError::AdminCannotSelfRemove { .. }
        | EngineError::LeaveAlreadyRequested { .. }
        | EngineError::LeaveNotBlocked { .. }
        | EngineError::AdminDepletion { .. }
        | EngineError::MissingRequiredCapabilities { .. }
        | EngineError::DisbandingUnsupportedMembers { .. }
        | EngineError::DisbandingNotEnabled { .. }
        | EngineError::InvalidAppMessagePayload(_)
        | EngineError::InvalidAccountIdentityProof(_)
        | EngineError::InvalidKeyPackageLifetime { .. }
        | EngineError::InvalidKeyPackageCapabilities { .. }
        | EngineError::AppMessageNewMembers
        | EngineError::LinkDeviceUnsettled { .. }
        | EngineError::SiblingAddUnsettled { .. }
        | EngineError::DeviceEntryChanged { .. }
        | EngineError::AccountEntryChanged { .. }
        | EngineError::AccountEntryUnsettled { .. }
        | EngineError::UnexpectedDeviceGroupWelcome
        | EngineError::QueuedOutboundAtCapacity { .. }
        | EngineError::GroupUnrecoverableRepairRequired { .. }
        | EngineError::GroupRecoveryUnsettled { .. }
        | EngineError::GroupRecoverySourceMismatch { .. }
        | EngineError::Serialize(_)
        | EngineError::InvalidWelcome
        | EngineError::WelcomeRatchetTreeUnavailable
        | EngineError::MissingWelcomeKeyPackage
        | EngineError::WelcomeNotAddressedToThisDevice
        | EngineError::WelcomeAuthorBlocked
        | EngineError::WelcomeAlreadyProcessed
        | EngineError::SiblingWelcomeHeld { .. }
        | EngineError::SiblingWelcomePredatesForget
        | EngineError::ReInitPredecessorMismatch
        | EngineError::ReInitLeafMismatch
        | EngineError::ReInitDeferred
        | EngineError::ReInitDeferredCapacity { .. }
        | EngineError::ReInitOfferLapsed
        | EngineError::ReInitAuthorizationFailed(_)
        | EngineError::Backend(_)
        | EngineError::Other(_) => None,
    }
}

pub(crate) fn peeler_error_kind(err: &PeelerError) -> &'static str {
    match err {
        PeelerError::Malformed(_) => "malformed",
        PeelerError::InvalidSignature => "invalid_signature",
        PeelerError::WrongRecipient => "wrong_recipient",
        PeelerError::NotAddressedToThisDevice => "not_addressed_to_this_device",
        PeelerError::LegacyWelcomeRejected => "legacy_welcome_rejected",
        PeelerError::DecryptFailed => "decrypt_failed",
        PeelerError::StaleEpoch { .. } => "stale_epoch",
        PeelerError::MissingContext { .. } => "missing_context",
        PeelerError::WrapFailed(_) => "wrap_failed",
        PeelerError::Storage(_) => "storage",
        PeelerError::Backend(_) => "backend",
    }
}

/// Build an `EpochConfirmed` event.
pub(crate) fn epoch_confirmed_event(
    from_epoch: EpochId,
    to_epoch: EpochId,
    pending_kind: &str,
) -> AuditEventKind {
    AuditEventKind::EpochConfirmed {
        from_epoch: from_epoch.0,
        to_epoch: to_epoch.0,
        pending_kind: pending_kind.to_string(),
        // The confirming commit's origin id is not threaded to this call site;
        // the same commit is attributed on the accompanying group_state_changed
        // row's origin_commit_id.
        origin_commit_id: None,
    }
}

/// Build an `EpochRolledBack` event.
pub(crate) fn epoch_rolled_back_event(
    pending_epoch: EpochId,
    restored_epoch: EpochId,
    pending_kind: &str,
) -> AuditEventKind {
    AuditEventKind::EpochRolledBack {
        pending_epoch: pending_epoch.0,
        restored_epoch: restored_epoch.0,
        pending_kind: pending_kind.to_string(),
    }
}

/// Build a `ConvergenceDecision` audit event from a branch-selection trace.
/// Only salted member refs, digests, and typed score fields are emitted.
pub(crate) fn convergence_decision_event(
    current_tip_epoch: u64,
    max_rewind_commits: u64,
    trace: Option<&BranchSelectionTrace>,
    error_kinds: Vec<String>,
) -> AuditEventKind {
    let Some(trace) = trace else {
        return AuditEventKind::ConvergenceDecision {
            current_tip_epoch,
            max_rewind_commits,
            candidates: Vec::new(),
            decisive_rule: None,
            selected_branch_id: None,
            selected_fork_epoch: None,
            selected_tip_epoch: None,
            losing_branch_ids: Vec::new(),
            error_kinds,
        };
    };
    let selected = trace
        .selected_branch_id
        .as_ref()
        .and_then(|id| trace.candidates.iter().find(|c| &c.branch_id == id));
    AuditEventKind::ConvergenceDecision {
        current_tip_epoch,
        max_rewind_commits,
        candidates: trace.candidates.iter().map(convergence_candidate).collect(),
        decisive_rule: trace
            .rule_trace
            .iter()
            .find(|rule| rule.decisive)
            .map(|rule| rule.rule_name.to_string()),
        selected_branch_id: trace.selected_branch_id.clone(),
        selected_fork_epoch: selected.map(|c| c.fork_epoch),
        selected_tip_epoch: selected.map(|c| c.tip_epoch),
        losing_branch_ids: trace.losing_branch_ids.clone(),
        error_kinds,
    }
}

fn committer_ref(committer: &[u8]) -> Option<MemberRefHex> {
    (!committer.is_empty()).then(|| member_ref_hex(&MemberId::new(committer.to_vec())))
}

fn convergence_candidate(candidate: &CandidateEvaluation) -> ConvergenceCandidate {
    ConvergenceCandidate {
        branch_id: candidate.branch_id.clone(),
        fork_epoch: candidate.fork_epoch,
        tip_epoch: candidate.tip_epoch,
        commit_ids: Vec::new(),
        commit_count: None,
        // Per-candidate full MLS-state digest is intentionally not computed
        // (materializing each branch's state is too costly for the hot path).
        state_digest: None,
        tip_digest: Some(hex::encode(candidate.tip_digest)),
        tip_priority: Some(tip_priority_str(candidate.tip_priority).to_string()),
        tip_committer_ref: committer_ref(&candidate.tip_committer),
        retained_anchor_status: None,
        // Selector input timing is a per-run value carried on convergence_run_state,
        // not duplicated per candidate.
        last_input_time_ms: None,
        eligible: Some(candidate.eligible),
        rejection_reasons: candidate.rejection_reasons.clone(),
        score: Some(convergence_score(&candidate.score)),
        app_witnesses: candidate
            .app_witnesses
            .iter()
            .map(convergence_app_witness)
            .collect(),
    }
}

fn convergence_score(score: &BranchScore) -> ConvergenceScore {
    ConvergenceScore {
        valid_commit_depth: Some(score.valid_commit_depth),
        effective_commit_depth: Some(score.effective_commit_depth),
        witness_quorum_met: Some(score.witness_quorum_met),
        app_witness_score: Some(score.app_witness_score as u64),
        tip_priority: Some(tip_priority_str(score.tip_priority).to_string()),
        tip_committer_ref: committer_ref(&score.tip_committer),
        tip_digest: Some(hex::encode(score.tip_digest)),
    }
}

fn convergence_app_witness(witness: &AppWitness) -> ConvergenceAppWitness {
    ConvergenceAppWitness {
        epoch: witness.epoch,
        sender_ref: committer_ref(&witness.sender),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn group_state_change_kind_strings_match_v5_schema() {
        let member = MemberId::new(vec![0; 32]);
        let changes = [
            GroupStateChange::MemberAdded {
                member: member.clone(),
            },
            GroupStateChange::MemberRemoved {
                member: member.clone(),
            },
            GroupStateChange::MemberLeft {
                member: member.clone(),
            },
            GroupStateChange::AdminAdded {
                member: member.clone(),
            },
            GroupStateChange::AdminRemoved { member },
            GroupStateChange::GroupRenamed {
                name: "private audit title".into(),
                previous_name: None,
            },
            GroupStateChange::GroupAvatarChanged,
            GroupStateChange::MessageRetentionChanged {
                old_seconds: 0,
                new_seconds: 60,
            },
            GroupStateChange::GroupDisbanded,
        ];
        let expected_kinds = [
            "member_added",
            "member_removed",
            "member_left",
            "admin_added",
            "admin_removed",
            "group_renamed",
            "group_avatar_changed",
            "message_retention_changed",
            "group_disbanded",
        ];
        for (change, expected) in changes.iter().zip(expected_kinds) {
            assert_eq!(group_state_change_kind_str(change), expected);

            let event = group_state_changed_event(EpochId(7), None, change, None);
            let encoded = serde_json::to_string(&event).unwrap();
            assert!(!encoded.contains("private audit title"));
            if let AuditEventKind::GroupStateChanged {
                membership_change_source,
                value,
                ..
            } = event
            {
                if matches!(change, GroupStateChange::MemberAdded { .. }) {
                    assert_eq!(
                        membership_change_source,
                        Some(MembershipChangeSource::RemoteCommit)
                    );
                }
                let expected_value = match change {
                    GroupStateChange::GroupRenamed { .. } => Some((
                        "d5677e31020186e606a271449d8ba3989de2abb07accab38cc5ecac63fedf51b",
                        19,
                    )),
                    GroupStateChange::MessageRetentionChanged { .. } => Some((
                        "6dc9572acea1eb3d2fd803631ec01ccabd9bf9dc78f284dab9bb5a52a09eaa91",
                        8,
                    )),
                    _ => None,
                };
                match expected_value {
                    Some((digest, len)) => {
                        let value =
                            value.expect("sensitive changes carry only a digest and length");
                        assert_eq!(value.digest.as_deref(), Some(digest));
                        assert_eq!(value.len, Some(len));
                    }
                    None => assert!(value.is_none()),
                }
            } else {
                panic!("group change must produce its own audit record");
            }
        }
        let emitted = changes
            .iter()
            .map(group_state_change_kind_str)
            .collect::<BTreeSet<_>>();

        let schema: serde_json::Value =
            serde_json::from_str(marmot_forensics::v5::JSON_SCHEMA).expect("v5 schema parses");
        let defined = schema
            .pointer("/$defs/Operational_groupStateChangeKind/enum")
            .and_then(serde_json::Value::as_array)
            .expect("Operational_groupStateChangeKind enum")
            .iter()
            .map(|value| value.as_str().expect("change kind string"))
            .collect::<BTreeSet<_>>();

        assert_eq!(emitted, defined);
    }

    #[test]
    fn member_ref_hex_delegates_to_shared_helper_and_pins_known_answers() {
        let alice = MemberId::new((0u8..32).collect::<Vec<_>>());
        let bob = MemberId::new((32u8..64).collect::<Vec<_>>());
        assert_eq!(
            member_ref_hex(&alice),
            marmot_forensics::member_ref_hex(alice.as_slice())
        );
        assert_eq!(member_ref_hex(&alice), "8e66aded45480108db05bdf8af61c8d8");
        assert_eq!(member_ref_hex(&bob), "5469b0a49fe3c891746157be46309935");
        assert_ne!(member_ref_hex(&alice), member_ref_hex(&bob));
    }

    #[test]
    fn removal_and_leave_subjects_join_source_local_member_ref() {
        use marmot_forensics::v5::{BuildProfile, Event, Platform, Producer, Record};
        use marmot_forensics::{
            AuditEventKind, AuditRecord, AuditSourceContext, ForensicRecorder, JsonlRecorder,
            default_v5_jsonl_path,
        };
        use tempfile::TempDir;

        let producer = MemberId::new((0u8..32).collect::<Vec<_>>());
        let other = MemberId::new((32u8..64).collect::<Vec<_>>());
        let actor = MemberId::new((64u8..96).collect::<Vec<_>>());
        let producer_ref = member_ref_hex(&producer);
        let other_ref = member_ref_hex(&other);
        let actor_ref = member_ref_hex(&actor);
        assert_ne!(producer_ref, actor_ref);
        assert_ne!(producer_ref, other_ref);

        let dir = TempDir::new().unwrap();
        let engine_id = "11".repeat(16);
        let path = default_v5_jsonl_path(dir.path(), &engine_id);
        let recorder = JsonlRecorder::open_v5_with_account_ref(
            &path,
            engine_id,
            None,
            Producer {
                mdk_revision: None,
                build_profile: BuildProfile::Debug,
                platform: Platform::Other,
                host_build: None,
            },
        )
        .unwrap();
        recorder.record(AuditRecord::new(
            None,
            AuditEventKind::SourceContext {
                source: AuditSourceContext {
                    local_member_ref: Some(producer_ref.clone()),
                    ..Default::default()
                },
            },
        ));
        recorder.record(AuditRecord::new(
            Some("aa".into()),
            group_state_changed_event(
                EpochId(4),
                Some(&actor),
                &GroupStateChange::MemberRemoved {
                    member: producer.clone(),
                },
                None,
            ),
        ));
        recorder.record(AuditRecord::new(
            Some("aa".into()),
            group_state_changed_event(
                EpochId(5),
                None,
                &GroupStateChange::MemberLeft {
                    member: producer.clone(),
                },
                None,
            ),
        ));
        recorder.record(AuditRecord::new(
            Some("aa".into()),
            group_state_changed_event(
                EpochId(6),
                Some(&actor),
                &GroupStateChange::MemberRemoved { member: other },
                None,
            ),
        ));
        drop(recorder);

        let events: Vec<AuditEventKind> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .filter_map(|line| {
                match Record::from_json(line.as_bytes())
                    .unwrap()
                    .fields()
                    .event
                    .clone()
                {
                    Event::Operational(op) => Some(op.kind),
                    _ => None,
                }
            })
            .collect();
        let source = events
            .iter()
            .find_map(|kind| match kind {
                AuditEventKind::SourceContext { source } => source.local_member_ref.clone(),
                _ => None,
            })
            .expect("source local_member_ref");
        let membership: Vec<_> = events
            .iter()
            .filter_map(|kind| match kind {
                AuditEventKind::GroupStateChanged {
                    change_kind,
                    membership_change_source,
                    actor_member_ref,
                    subject_member_ref,
                    ..
                } => Some((
                    change_kind.as_str(),
                    *membership_change_source,
                    actor_member_ref.clone(),
                    subject_member_ref.clone(),
                )),
                _ => None,
            })
            .collect();
        assert_eq!(source, producer_ref);
        assert_eq!(
            membership[0],
            (
                "member_removed",
                Some(MembershipChangeSource::AdminAction),
                Some(actor_ref.clone()),
                Some(producer_ref.clone())
            )
        );
        assert_eq!(
            membership[1],
            (
                "member_left",
                Some(MembershipChangeSource::SelfLeave),
                None,
                Some(producer_ref.clone())
            )
        );
        assert_eq!(
            membership[2],
            (
                "member_removed",
                Some(MembershipChangeSource::AdminAction),
                Some(actor_ref),
                Some(other_ref)
            )
        );
        assert_eq!(membership[0].3.as_deref(), Some(source.as_str()));
        assert_eq!(membership[1].3.as_deref(), Some(source.as_str()));
        assert_ne!(membership[2].3.as_deref(), Some(source.as_str()));
    }

    #[test]
    fn engine_error_detail_omits_plaintext_tokens_and_raw_ids() {
        let sentinel_field = "sentinel_audit_plaintext_token_8193";
        let sentinel_msg_id = "deadbeef".repeat(8);
        let sender = MemberId::new(vec![0x11; 32]);
        let valid = String::from_utf8(
            cgka_traits::MarmotAppEvent::new(
                hex::encode(sender.as_slice()),
                1,
                cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                vec![],
                "hello",
            )
            .encode()
            .unwrap(),
        )
        .unwrap();
        let malformed = valid.replacen('{', &format!("{{\"{sentinel_field}\":true,"), 1);
        let app_err =
            crate::app_payload::validate_app_payload_for_sender(malformed.as_bytes(), &sender)
                .unwrap_err();
        let backend_err = EngineError::Backend(format!("projection failed for {sentinel_msg_id}"));
        let storage_err = EngineError::Storage(cgka_traits::storage::StorageError::Backend(
            format!("sqlite error at /accounts/{sentinel_field}/db"),
        ));
        let peeler_err = EngineError::Peeler(PeelerError::Malformed(format!(
            "raw token {sentinel_field} id {sentinel_msg_id}"
        )));

        assert_eq!(engine_error_detail(&app_err), None);
        assert_eq!(engine_error_detail(&backend_err), None);
        assert_eq!(
            engine_error_detail(&storage_err).as_deref(),
            Some("storage_backend")
        );
        assert_eq!(
            engine_error_detail(&peeler_err).as_deref(),
            Some("malformed")
        );
        assert_eq!(
            engine_error_detail(&EngineError::AccountDevicesActivationRefused {
                group_id: cgka_traits::GroupId::new(vec![0xaa; 16]),
                reason: cgka_traits::error::AccountDevicesActivationRefusal::NotAdmin,
            })
            .as_deref(),
            Some("not_admin")
        );
        assert_eq!(
            engine_error_detail(&EngineError::EventTooLarge {
                artifact: cgka_traits::OversizedArtifact::Welcome,
                size_class: cgka_traits::EventSizeClass::Over4Mib,
            })
            .as_deref(),
            Some("artifact=welcome size_class=over_4_mib")
        );

        for err in [&app_err, &backend_err, &storage_err, &peeler_err] {
            if let Some(detail) = engine_error_detail(err) {
                assert!(
                    !detail.contains(sentinel_field),
                    "engine_error_detail leaked plaintext token: {detail}"
                );
                assert!(
                    !detail.contains(&sentinel_msg_id),
                    "engine_error_detail leaked raw message id: {detail}"
                );
            }
        }
        assert!(
            !app_err.to_string().contains(sentinel_field),
            "EngineError::InvalidAppMessagePayload Display leaked plaintext token: {app_err}"
        );
    }

    /// ReInit and post-quantum Welcome failures keep their category on a v5
    /// `ingest_error` row instead of being redacted to `unclassified`
    /// (mdk#4239), so audit records can say why an upgrade failed.
    #[test]
    fn reinit_and_pq_welcome_error_kinds_survive_v5_recording() {
        use marmot_forensics::v5::{self, BuildProfile, Platform, Producer};
        use marmot_forensics::{AuditRecord, ForensicRecorder, JsonlRecorder};

        let errors = [
            EngineError::ReInitPredecessorMismatch,
            EngineError::ReInitLeafMismatch,
            EngineError::ReInitDeferred,
            EngineError::ReInitDeferredCapacity {
                group_id: cgka_traits::types::GroupId::new(vec![7; 16]),
            },
            EngineError::ReInitOfferLapsed,
            EngineError::ReInitAuthorizationFailed("test"),
            EngineError::WelcomeAuthorBlocked,
            EngineError::WelcomeRatchetTreeUnavailable,
        ];
        let dir = tempfile::tempdir().unwrap();
        let engine_id = "11".repeat(16);
        let path = marmot_forensics::default_v5_jsonl_path(dir.path(), &engine_id);
        let recorder = JsonlRecorder::open_v5_with_account_ref(
            &path,
            engine_id,
            None,
            Producer {
                mdk_revision: None,
                build_profile: BuildProfile::Debug,
                platform: Platform::Other,
                host_build: None,
            },
        )
        .unwrap();
        for error in &errors {
            recorder.record(AuditRecord::new(
                None,
                AuditEventKind::IngestError {
                    msg_id: "ab".repeat(32),
                    error_kind: engine_error_kind(error).to_owned(),
                    detail: None,
                },
            ));
        }
        drop(recorder);

        let recorded: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .filter_map(|line| {
                v5::Record::from_json(line.as_bytes()).unwrap();
                let row: serde_json::Value = serde_json::from_str(line).unwrap();
                (row["event"]["type"] == "ingest_error")
                    .then(|| row["event"]["error_kind"].as_str().unwrap().to_owned())
            })
            .collect();
        let expected: Vec<String> = errors
            .iter()
            .map(|error| error.privacy_safe_kind().to_owned())
            .collect();
        assert_eq!(recorded, expected);
    }
}
