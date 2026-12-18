//! Top-level event firehose FFI conversion.

use cgka_traits::GroupId;
use cgka_traits::engine::{
    AppMessageInvalidationReason, GroupEvent, GroupStateChange, GroupStateInvalidationReason,
};
use cgka_traits::ingest::InboundResourceLimit;
use marmot_app::{AppGroupHydrationQuarantineReason, MarmotAppEvent};

use super::group::AppGroupHydrationQuarantineReasonFfi;
use super::message::RuntimeMessageReceivedFfi;
use super::timeline::RuntimeProjectionUpdateFfi;

/// The group id every [`GroupEvent`] variant carries. Centralised so the FFI
/// firehose can surface it without re-listing all variants at the call site.
fn group_id_from_event(event: &GroupEvent) -> &GroupId {
    match event {
        GroupEvent::LocalGroupCopyTerminated { group_id, .. }
        | GroupEvent::LocalGroupCopyRestored { group_id }
        | GroupEvent::QueuedIntentRefused { group_id, .. }
        | GroupEvent::GroupChangeNotDelivered { group_id, .. }
        | GroupEvent::GroupMemberLeavesRemoved { group_id, .. }
        | GroupEvent::GroupCreated { group_id }
        | GroupEvent::GroupJoined { group_id, .. }
        | GroupEvent::TransportObjectResourceRefused { group_id, .. }
        | GroupEvent::MessageReceived { group_id, .. }
        | GroupEvent::AppMessageInvalidated { group_id, .. }
        | GroupEvent::GroupStateChanged { group_id, .. }
        | GroupEvent::EpochChanged { group_id, .. }
        | GroupEvent::CommitRolledBack { group_id, .. }
        | GroupEvent::GroupStateInvalidated { group_id, .. }
        | GroupEvent::GroupStateRevalidated { group_id, .. }
        | GroupEvent::GroupUnrecoverable { group_id, .. }
        | GroupEvent::PendingCommitRecovered { group_id, .. }
        | GroupEvent::GroupHydrationQuarantined { group_id, .. }
        | GroupEvent::GroupHydrationRecovered { group_id, .. } => group_id,
    }
}

/// Top-level event firehose, FFI-shaped.
#[expect(
    clippy::large_enum_variant,
    reason = "UniFFI enums cross the FFI by value; boxing changes the binding shape"
)]
#[derive(Clone, Debug, uniffi::Enum)]
pub enum MarmotEventFfi {
    GroupJoined {
        account_id_hex: String,
        account_label: String,
        group_id_hex: String,
    },
    GroupStateUpdated {
        account_id_hex: String,
        account_label: String,
        group_id_hex: String,
    },
    MessageReceived {
        received: RuntimeMessageReceivedFfi,
    },
    ProjectionUpdated {
        update: RuntimeProjectionUpdateFfi,
    },
    GroupEvent {
        account_id_hex: String,
        account_label: String,
        group_id_hex: String,
        event: GroupEventKindFfi,
    },
    AccountError {
        account_id_hex: String,
        account_label: String,
        message: String,
    },
    /// A canonical create or confirmed Add still owes a Welcome to `recipient_hex`;
    /// pending does not prove whether the recipient received it (mdk#352).
    WelcomeDeliveryPending {
        account_id_hex: String,
        account_label: String,
        group_id_hex: String,
        message_id_hex: String,
        recipient_hex: String,
        /// Observed size refusal, not non-delivery evidence; earlier legacy
        /// exposure can be unknown. None means Unknown. Query for later causes;
        /// this notice remains once per process/Welcome.
        size_class: Option<crate::EventSizeClassFfi>,
    },
    /// The delivery state of an invite of this account changed (mdk#1706).
    /// `delivery` is the invited account's answer for its group now, as
    /// `invite_deliveries` reads it; `RelayAccepted` means a relay stored the
    /// Welcome, not that the recipient received it or joined. The query is
    /// the source of truth: a missed, late or repeated event is harmless,
    /// since a host can always read `invite_deliveries` again.
    InviteDeliveryChanged {
        account_id_hex: String,
        account_label: String,
        delivery: crate::conversions::InviteDeliveryFfi,
    },
    /// This device armed `arms` epoch-gap history backfills for the group with
    /// no sign in between that it caught up: it is still at `stalled_epoch`.
    /// Surface it as "this group cannot catch up; re-syncing is recommended";
    /// the sanctioned repair is rotating this device's key package and
    /// re-activating transport, which is the host app's call.
    EpochStallEscalated {
        account_id_hex: String,
        account_label: String,
        group_id_hex: String,
        stalled_epoch: u64,
        arms: u32,
    },
    /// A group change this device committed lost a same-epoch race and was
    /// withdrawn by branch selection. `kind` names the change
    /// (`group_profile`, `app_components`, `remove_members`, `invite`),
    /// `outcome` says what the runtime did about it (`reissued`, `conflict`,
    /// `already_satisfied`, `reinvite_required`, `abandoned`, `not_member`),
    /// and `reason` is a stable low-cardinality explanation. Only `reissued`
    /// needs no user action; every other outcome means the change did not
    /// land and the host should tell the user (mdk#1734).
    GroupChangeSuperseded {
        account_id_hex: String,
        account_label: String,
        group_id_hex: String,
        commit_id_hex: String,
        kind: String,
        outcome: String,
        reason: String,
    },
    /// The account's "history may be incomplete" notices changed: recovery
    /// parked, new evidence re-armed a parked occurrence, or one was
    /// dismissed. Re-read `history_notices`. A group whose own notices
    /// changed also gets `GroupStateUpdated`.
    HistoryNoticesChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's linked devices may have changed: re-read
    /// `linked_devices`. Also fires once each time the account's worker opens
    /// or reconnects. Carries no device or group identities, and may fire
    /// with no visible change.
    LinkedDevicesChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// Whether this device's KeyPackage refresh is overdue may have changed:
    /// re-read `key_package_refresh_overdue`. Also fires once each time the
    /// account's worker opens or reconnects, and may fire with no change.
    KeyPackageRefreshOverdueChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's relay health changed: re-read `account_relay_health`.
    /// Fires when its answer, apart from each row's liveness,
    /// `checked_at_unix` and `checking`, differs from the one last announced,
    /// which a change to the account's held relay lists or a state an inbox
    /// check established causes, and once each time the account's worker
    /// starts. It follows the relay lists and check results, not connects and
    /// disconnects: connection changes come from `subscribe_relay_liveness`.
    /// A check that confirms every state fires nothing. Carries no relays.
    /// Only a running account worker sends it: a list that changes while
    /// none runs (an external-signer account whose signer is not registered,
    /// say) announces nothing, so read the query when the account starts and
    /// when the relay screen opens.
    RelayHealthChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's unrecognized sign-ins may have changed: re-read
    /// `unrecognized_sign_ins`. Also fires once each time the account's
    /// worker opens or reconnects. Carries no slots, and may fire with no
    /// visible change.
    UnrecognizedSignInsChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's compromise warning may have changed: re-read
    /// `compromise_warning`. Also fires once each time the account's worker
    /// opens or reconnects. Carries no slots, and may fire with no visible
    /// change.
    CompromiseWarningChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's peer key alerts may have changed: re-read
    /// `peer_pq_key_alerts`. Carries no peer or group identities, and may
    /// fire with no visible change.
    PeerPqKeyAlertsChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's consent-pending external ratchet-tree invites may have
    /// changed: re-read `pending_external_tree_invites`. Carries no host,
    /// sender, or group identities, and may fire with no visible change.
    PendingExternalTreeInvitesChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// Linking a new device may have changed as this device shows it:
    /// re-read `device_link_snapshot`. Also fires once each time the
    /// account's worker opens or reconnects. Live comparison sessions are
    /// lost then; admitted moves resume from durable progress. Carries no
    /// device, session or group identities, and may fire with no visible
    /// change.
    DeviceLinkChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// Incoming link activity changed: re-read `device_link_activity`. Fires
    /// as soon as the worker has the new activity, before it waits on an
    /// external signer or relay to send its pairing reply, and once each
    /// time the account's worker opens or reconnects. Carries no device,
    /// session or group identities.
    DeviceLinkActivityChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// `chat_history_imports` answers differently; re-read it. Fires when a
    /// held chat's delivery from another of this account's devices arrives,
    /// is imported, first fails to fetch, or goes; when imported rows go, as
    /// retention prunes them or the chat is deleted; when a source device is
    /// renamed or removed; and when a chat whose delivery arrived first is
    /// joined. Also fires once each time the account's worker opens or
    /// reconnects, whatever the answer. Carries no chat or device identities.
    ChatHistoryImportsChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's recovery status may have changed: re-read
    /// `account_recovery_status`. Carries no group identities.
    RecoveryStatusChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's device group removed this device after its link was
    /// made, so the account stopped here and is signed out for good: re-read
    /// `list_accounts` and show the device-level notice. Fires once;
    /// afterwards `AccountSummaryFfi.unlinked` says so.
    DeviceUnlinked {
        account_id_hex: String,
        account_label: String,
    },
}

/// FFI projection of [`cgka_traits::engine::GroupEvent`]. The previous FFI
/// firehose collapsed every group event to bare `account_id_hex` /
/// `account_label`, discarding the group id, event kind, and the typed
/// recovery details (quarantine reason, recovered epoch) — so native clients
/// could not react to the typed events the recovery feature surfaces
/// (mdk#441 finding 1). This enum mirrors each `GroupEvent` variant and
/// carries its privacy-safe scalar fields: ids are hex-encoded, epochs are
/// `u64`, and the two deeply-nested inner enums (`GroupStateChange`,
/// `AppMessageInvalidationReason`) are surfaced as stable low-cardinality tag
/// strings rather than re-modeled in full. No payloads, ciphertext, plaintext,
/// or key material cross the boundary.
#[derive(Clone, Debug, uniffi::Enum)]
pub enum GroupEventKindFfi {
    GroupCreated,
    GroupJoined {
        via_welcome_hex: String,
        welcomer_id_hex: Option<String>,
    },
    /// A transport object was released because a local resource budget was
    /// exhausted. This does not assert protocol invalidity; exact-id
    /// redelivery remains eligible.
    TransportObjectResourceRefused {
        message_id_hex: String,
        resource: String,
    },
    MessageReceived {
        sender_id_hex: String,
        epoch: u64,
    },
    AppMessageInvalidated {
        message_id_hex: String,
        epoch: u64,
        reason: String,
        decrypted_payload_ref: Option<String>,
    },
    GroupStateChanged {
        epoch: u64,
        actor_id_hex: Option<String>,
        change: String,
        origin_commit_id_hex: Option<String>,
    },
    GroupHydrationQuarantined {
        reason: AppGroupHydrationQuarantineReasonFfi,
    },
    EpochChanged {
        from: u64,
        to: u64,
    },
    CommitRolledBack {
        invalidated_commit_id_hex: String,
    },
    /// Explicit withdrawal of every `GroupStateChanged` notification whose
    /// `origin_commit_id_hex` matches `invalidated_commit_id_hex`: branch
    /// selection superseded that commit, so the changes it announced never
    /// canonically happened. `reason` is a stable low-cardinality tag
    /// (`superseded_by_branch_selection`).
    GroupStateInvalidated {
        epoch: u64,
        invalidated_commit_id_hex: String,
        reason: String,
    },
    /// The inverse of `GroupStateInvalidated`: a later convergence pass
    /// re-adopted `revalidated_commit_id_hex`, so every notification that
    /// commit's withdrawal retracted describes canonical history again. Only a
    /// `superseded_by_branch_selection` withdrawal is ever taken back.
    GroupStateRevalidated {
        epoch: u64,
        revalidated_commit_id_hex: String,
    },
    GroupUnrecoverable,
    PendingCommitRecovered {
        recovered_epoch: u64,
    },
    GroupHydrationRecovered {
        recovered_epoch: u64,
    },
    LocalGroupCopyTerminated {
        voluntary: bool,
    },
    LocalGroupCopyRestored,
    GroupMemberLeavesRemoved {
        epoch: u64,
    },
    /// A send that waited for the group to settle (its summary said
    /// `AcceptedPending`) was dropped unsent: the settled state refused it, as
    /// it would have refused the same action sent then (the sender is no
    /// longer an admin, the change is no longer valid). Nothing retries it;
    /// tell the user, who may try again. `intent_kind` names the action
    /// (`update_group_data`, `invite`, ...), `reason` is a stable
    /// low-cardinality tag (`not_group_admin`, ...) and `intent_id_hex`
    /// identifies the dropped send, so a repeated delivery can be ignored.
    /// With `reason` `event_too_large`, one of the send's events fits none of
    /// its relays' known size limits: `artifact` names it (the change itself,
    /// or the Welcome an invitee's inbox relays all refuse) and `size_class`
    /// gives its size. Both are absent for every other reason.
    QueuedIntentRefused {
        intent_id_hex: String,
        intent_kind: String,
        reason: String,
        artifact: Option<crate::OversizedArtifactFfi>,
        size_class: Option<crate::EventSizeClassFfi>,
    },
    /// A group change whose call answered `CompletionUnknown` was not
    /// applied: MDK gave its commit up later (no relay received it, none
    /// would take it for its size, or every relay refused it), and nothing
    /// sends it again (mdk#2332). `commit_id_hex` names its record in
    /// `group_changes_not_delivered`, which also keeps it for a host that
    /// misses this event; acknowledge it there once the user has seen it.
    /// `intent_kind` names the change (`update_group_data`, ...) and
    /// `reason` is `not_delivered`, `event_too_large` or `refused`. A queued
    /// change is announced as `QueuedIntentRefused` instead.
    GroupChangeNotDelivered {
        commit_id_hex: String,
        intent_kind: String,
        reason: String,
    },
}

/// Stable, low-cardinality tag for a [`GroupStateChange`] — surfaced to FFI in
/// place of re-modeling the member-id-bearing variants. The subject/actor ids
/// are intentionally not duplicated here; clients that need them should consume
/// the projection/timeline surfaces.
fn group_state_change_tag(change: &GroupStateChange) -> &'static str {
    match change {
        GroupStateChange::MemberAdded { .. } => "member_added",
        GroupStateChange::MemberRemoved { .. } => "member_removed",
        GroupStateChange::MemberLeft { .. } => "member_left",
        GroupStateChange::AdminAdded { .. } => "admin_added",
        GroupStateChange::AdminRemoved { .. } => "admin_removed",
        GroupStateChange::GroupRenamed { .. } => "group_renamed",
        GroupStateChange::GroupAvatarChanged => "group_avatar_changed",
        GroupStateChange::MessageRetentionChanged { .. } => "disappearing_timer_changed",
        GroupStateChange::GroupDisbanded => "group_disbanded",
        GroupStateChange::GroupReinitialized { .. } => "group_reinitialized",
    }
}

/// Stable, low-cardinality tag for a [`GroupStateInvalidationReason`].
fn group_state_invalidation_reason_tag(reason: &GroupStateInvalidationReason) -> &'static str {
    match reason {
        GroupStateInvalidationReason::SupersededByBranchSelection => {
            "superseded_by_branch_selection"
        }
    }
}

/// Stable, low-cardinality tag for an [`AppMessageInvalidationReason`].
fn app_message_invalidation_reason_tag(reason: &AppMessageInvalidationReason) -> &'static str {
    match reason {
        AppMessageInvalidationReason::LosingBranch => "losing_branch",
        AppMessageInvalidationReason::BeyondAnchor => "beyond_anchor",
        AppMessageInvalidationReason::BeyondAppRetention => "beyond_app_retention",
        AppMessageInvalidationReason::UndecryptableInCanonicalState => {
            "undecryptable_in_canonical_state"
        }
    }
}

/// Stable, low-cardinality tag for an [`InboundResourceLimit`].
fn inbound_resource_limit_tag(resource: &InboundResourceLimit) -> &'static str {
    match resource {
        InboundResourceLimit::TransportDeferredCapacity => "transport_deferred_capacity",
        InboundResourceLimit::TransportDeferredRetryBudget => "transport_deferred_retry_budget",
        InboundResourceLimit::TransportDeferredResidenceBudget => {
            "transport_deferred_residence_budget"
        }
    }
}

impl From<GroupEvent> for GroupEventKindFfi {
    fn from(event: GroupEvent) -> Self {
        match event {
            GroupEvent::LocalGroupCopyTerminated { voluntary, .. } => {
                Self::LocalGroupCopyTerminated { voluntary }
            }
            GroupEvent::LocalGroupCopyRestored { .. } => Self::LocalGroupCopyRestored,
            GroupEvent::QueuedIntentRefused {
                intent_id,
                intent_kind,
                reason,
                artifact,
                size_class,
                ..
            } => Self::QueuedIntentRefused {
                intent_id_hex: hex::encode(intent_id.as_slice()),
                intent_kind,
                reason,
                artifact: artifact.map(Into::into),
                size_class: size_class.map(Into::into),
            },
            GroupEvent::GroupChangeNotDelivered {
                commit_id,
                intent_kind,
                reason,
                ..
            } => Self::GroupChangeNotDelivered {
                commit_id_hex: hex::encode(commit_id.as_slice()),
                intent_kind,
                reason,
            },
            GroupEvent::GroupMemberLeavesRemoved { epoch, .. } => {
                Self::GroupMemberLeavesRemoved { epoch: epoch.0 }
            }
            GroupEvent::GroupCreated { .. } => Self::GroupCreated,
            GroupEvent::GroupJoined {
                via_welcome,
                welcomer,
                ..
            } => Self::GroupJoined {
                via_welcome_hex: hex::encode(via_welcome.as_slice()),
                welcomer_id_hex: welcomer.map(|m| hex::encode(m.as_slice())),
            },
            GroupEvent::TransportObjectResourceRefused {
                message_id,
                resource,
                ..
            } => Self::TransportObjectResourceRefused {
                message_id_hex: hex::encode(message_id.as_slice()),
                resource: inbound_resource_limit_tag(&resource).to_string(),
            },
            GroupEvent::MessageReceived { sender, epoch, .. } => Self::MessageReceived {
                sender_id_hex: hex::encode(sender.as_slice()),
                epoch: epoch.0,
            },
            GroupEvent::AppMessageInvalidated {
                message_id,
                epoch,
                reason,
                decrypted_payload_ref,
                ..
            } => Self::AppMessageInvalidated {
                message_id_hex: hex::encode(message_id.as_slice()),
                epoch: epoch.0,
                reason: app_message_invalidation_reason_tag(&reason).to_string(),
                decrypted_payload_ref,
            },
            GroupEvent::GroupStateChanged {
                epoch,
                actor,
                change,
                origin_commit_id,
                ..
            } => Self::GroupStateChanged {
                epoch: epoch.0,
                actor_id_hex: actor.map(|m| hex::encode(m.as_slice())),
                change: group_state_change_tag(&change).to_string(),
                origin_commit_id_hex: origin_commit_id.map(|m| hex::encode(m.as_slice())),
            },
            GroupEvent::GroupHydrationQuarantined { reason, .. } => {
                Self::GroupHydrationQuarantined {
                    reason: AppGroupHydrationQuarantineReason::from(reason).into(),
                }
            }
            GroupEvent::EpochChanged { from, to, .. } => Self::EpochChanged {
                from: from.0,
                to: to.0,
            },
            GroupEvent::CommitRolledBack {
                invalidated_commit_id,
                ..
            } => Self::CommitRolledBack {
                invalidated_commit_id_hex: hex::encode(invalidated_commit_id.as_slice()),
            },
            GroupEvent::GroupStateInvalidated {
                epoch,
                invalidated_commit_id,
                reason,
                ..
            } => Self::GroupStateInvalidated {
                epoch: epoch.0,
                invalidated_commit_id_hex: hex::encode(invalidated_commit_id.as_slice()),
                reason: group_state_invalidation_reason_tag(&reason).to_string(),
            },
            GroupEvent::GroupStateRevalidated {
                epoch,
                revalidated_commit_id,
                ..
            } => Self::GroupStateRevalidated {
                epoch: epoch.0,
                revalidated_commit_id_hex: hex::encode(revalidated_commit_id.as_slice()),
            },
            GroupEvent::GroupUnrecoverable { .. } => Self::GroupUnrecoverable,
            GroupEvent::PendingCommitRecovered {
                recovered_epoch, ..
            } => Self::PendingCommitRecovered {
                recovered_epoch: recovered_epoch.0,
            },
            GroupEvent::GroupHydrationRecovered {
                recovered_epoch, ..
            } => Self::GroupHydrationRecovered {
                recovered_epoch: recovered_epoch.0,
            },
        }
    }
}

impl From<MarmotAppEvent> for MarmotEventFfi {
    fn from(value: MarmotAppEvent) -> Self {
        match value {
            MarmotAppEvent::GroupJoined {
                account_id_hex,
                account_label,
                group_id,
            } => Self::GroupJoined {
                account_id_hex,
                account_label,
                group_id_hex: hex::encode(group_id.as_slice()),
            },
            MarmotAppEvent::GroupStateUpdated {
                account_id_hex,
                account_label,
                group_id,
            } => Self::GroupStateUpdated {
                account_id_hex,
                account_label,
                group_id_hex: hex::encode(group_id.as_slice()),
            },
            MarmotAppEvent::MessageReceived(m) => Self::MessageReceived { received: m.into() },
            MarmotAppEvent::ProjectionUpdated(update) => Self::ProjectionUpdated {
                update: update.into(),
            },
            MarmotAppEvent::GroupEvent(e) => {
                let group_id_hex = hex::encode(group_id_from_event(&e.event).as_slice());
                Self::GroupEvent {
                    account_id_hex: e.account_id_hex,
                    account_label: e.account_label,
                    group_id_hex,
                    event: e.event.into(),
                }
            }
            MarmotAppEvent::AccountError(e) => Self::AccountError {
                account_id_hex: e.account_id_hex,
                account_label: e.account_label,
                message: e.message,
            },
            MarmotAppEvent::WelcomeDeliveryPending {
                account_id_hex,
                account_label,
                group_id,
                message_id_hex,
                recipient_hex,
                size_class,
            } => Self::WelcomeDeliveryPending {
                account_id_hex,
                account_label,
                group_id_hex: hex::encode(group_id.as_slice()),
                message_id_hex,
                recipient_hex,
                size_class: size_class.map(Into::into),
            },
            MarmotAppEvent::InviteDeliveryChanged {
                account_id_hex,
                account_label,
                delivery,
            } => Self::InviteDeliveryChanged {
                account_id_hex,
                account_label,
                delivery: delivery.into(),
            },
            MarmotAppEvent::EpochStallEscalated {
                account_id_hex,
                account_label,
                group_id,
                stalled_epoch,
                arms,
            } => Self::EpochStallEscalated {
                account_id_hex,
                account_label,
                group_id_hex: hex::encode(group_id.as_slice()),
                stalled_epoch,
                arms,
            },
            MarmotAppEvent::GroupChangeSuperseded {
                account_id_hex,
                account_label,
                group_id,
                commit_id_hex,
                kind,
                outcome,
                reason,
            } => Self::GroupChangeSuperseded {
                account_id_hex,
                account_label,
                group_id_hex: hex::encode(group_id.as_slice()),
                commit_id_hex,
                kind: kind.as_str().to_owned(),
                outcome: outcome.as_str().to_owned(),
                reason: reason.to_owned(),
            },
            MarmotAppEvent::HistoryNoticesChanged {
                account_id_hex,
                account_label,
            } => Self::HistoryNoticesChanged {
                account_id_hex,
                account_label,
            },
            MarmotAppEvent::LinkedDevicesChanged {
                account_id_hex,
                account_label,
            } => Self::LinkedDevicesChanged {
                account_id_hex,
                account_label,
            },
            MarmotAppEvent::KeyPackageRefreshOverdueChanged {
                account_id_hex,
                account_label,
            } => Self::KeyPackageRefreshOverdueChanged {
                account_id_hex,
                account_label,
            },
            MarmotAppEvent::RelayHealthChanged {
                account_id_hex,
                account_label,
            } => Self::RelayHealthChanged {
                account_id_hex,
                account_label,
            },
            MarmotAppEvent::UnrecognizedSignInsChanged {
                account_id_hex,
                account_label,
            } => Self::UnrecognizedSignInsChanged {
                account_id_hex,
                account_label,
            },
            MarmotAppEvent::CompromiseWarningChanged {
                account_id_hex,
                account_label,
            } => Self::CompromiseWarningChanged {
                account_id_hex,
                account_label,
            },
            MarmotAppEvent::PeerPqKeyAlertsChanged {
                account_id_hex,
                account_label,
            } => Self::PeerPqKeyAlertsChanged {
                account_id_hex,
                account_label,
            },
            MarmotAppEvent::PendingExternalTreeInvitesChanged {
                account_id_hex,
                account_label,
            } => Self::PendingExternalTreeInvitesChanged {
                account_id_hex,
                account_label,
            },
            MarmotAppEvent::DeviceLinkChanged {
                account_id_hex,
                account_label,
            } => Self::DeviceLinkChanged {
                account_id_hex,
                account_label,
            },
            MarmotAppEvent::DeviceLinkActivityChanged {
                account_id_hex,
                account_label,
            } => Self::DeviceLinkActivityChanged {
                account_id_hex,
                account_label,
            },
            MarmotAppEvent::ChatHistoryImportsChanged {
                account_id_hex,
                account_label,
            } => Self::ChatHistoryImportsChanged {
                account_id_hex,
                account_label,
            },
            MarmotAppEvent::RecoveryStatusChanged {
                account_id_hex,
                account_label,
            } => Self::RecoveryStatusChanged {
                account_id_hex,
                account_label,
            },
            MarmotAppEvent::DeviceUnlinked {
                account_id_hex,
                account_label,
            } => Self::DeviceUnlinked {
                account_id_hex,
                account_label,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn welcome_diagnosis_reaches_pending_queries_and_events() {
        use super::MarmotEventFfi;
        for (native, expected) in [
            (None, None),
            (
                Some(marmot_app::EventSizeClass::From2To4Mib),
                Some(crate::EventSizeClassFfi::From2To4Mib),
            ),
        ] {
            let pending: crate::PendingWelcomeDeliveryFfi = marmot_app::PendingWelcomeDelivery {
                group_id_hex: "01".repeat(16),
                message_id_hex: "02".repeat(32),
                recipient_hex: "03".repeat(32),
                recorded_at: 7,
                size_class: native,
            }
            .into();
            assert_eq!(pending.group_id_hex, "01".repeat(16));
            assert_eq!(pending.message_id_hex, "02".repeat(32));
            assert_eq!(pending.recipient_hex, "03".repeat(32));
            assert_eq!(pending.recorded_at, 7);
            assert_eq!(pending.size_class, expected);
            let event = MarmotEventFfi::from(marmot_app::MarmotAppEvent::WelcomeDeliveryPending {
                account_id_hex: "04".repeat(32),
                account_label: "alice".into(),
                group_id: cgka_traits::GroupId::new(vec![1; 16]),
                message_id_hex: "02".repeat(32),
                recipient_hex: "03".repeat(32),
                size_class: native,
            });
            let MarmotEventFfi::WelcomeDeliveryPending {
                account_id_hex,
                account_label,
                group_id_hex,
                message_id_hex,
                recipient_hex,
                size_class,
            } = event
            else {
                panic!("Welcome pending event");
            };
            assert_eq!(account_id_hex, "04".repeat(32));
            assert_eq!(account_label, "alice");
            assert_eq!(group_id_hex, pending.group_id_hex);
            assert_eq!(message_id_hex, pending.message_id_hex);
            assert_eq!(recipient_hex, pending.recipient_hex);
            assert_eq!(size_class, expected);
        }
    }

    #[test]
    fn convergence_state_events_preserve_context_and_commit_identity() {
        let events = [
            GroupEvent::GroupStateInvalidated {
                group_id: GroupId::new(vec![0x11; 16]),
                epoch: cgka_traits::EpochId(41),
                invalidated_commit_id: MessageId::new(vec![0x22; 32]),
                reason: GroupStateInvalidationReason::SupersededByBranchSelection,
            },
            GroupEvent::GroupStateRevalidated {
                group_id: GroupId::new(vec![0x11; 16]),
                epoch: cgka_traits::EpochId(42),
                revalidated_commit_id: MessageId::new(vec![0x33; 32]),
            },
        ];
        for (index, event) in events.into_iter().enumerate() {
            let converted =
                MarmotEventFfi::from(MarmotAppEvent::GroupEvent(marmot_app::RuntimeGroupEvent {
                    account_id_hex: "aa".repeat(32),
                    account_label: "alice".into(),
                    event,
                }));
            let MarmotEventFfi::GroupEvent {
                account_id_hex,
                account_label,
                group_id_hex,
                event,
            } = converted
            else {
                panic!("expected a group event")
            };
            assert_eq!(account_id_hex, "aa".repeat(32));
            assert_eq!(account_label, "alice");
            assert_eq!(group_id_hex, "11".repeat(16));
            match (index, event) {
                (
                    0,
                    GroupEventKindFfi::GroupStateInvalidated {
                        epoch,
                        invalidated_commit_id_hex,
                        reason,
                    },
                ) => {
                    assert_eq!(epoch, 41);
                    assert_eq!(
                        invalidated_commit_id_hex,
                        "22".repeat(32),
                        "invalidated commit identity"
                    );
                    assert_eq!(reason, "superseded_by_branch_selection");
                }
                (
                    1,
                    GroupEventKindFfi::GroupStateRevalidated {
                        epoch,
                        revalidated_commit_id_hex,
                    },
                ) => {
                    assert_eq!(epoch, 42);
                    assert_eq!(
                        revalidated_commit_id_hex,
                        "33".repeat(32),
                        "revalidated commit identity"
                    );
                }
                (_, other) => panic!("unexpected state event: {other:?}"),
            }
        }
    }

    use cgka_traits::{GroupId, MessageId};

    use super::*;

    #[test]
    fn transport_resource_refusal_preserves_recovery_fields() {
        for (resource, expected) in [
            (
                InboundResourceLimit::TransportDeferredCapacity,
                "transport_deferred_capacity",
            ),
            (
                InboundResourceLimit::TransportDeferredRetryBudget,
                "transport_deferred_retry_budget",
            ),
            (
                InboundResourceLimit::TransportDeferredResidenceBudget,
                "transport_deferred_residence_budget",
            ),
        ] {
            let event = GroupEvent::TransportObjectResourceRefused {
                group_id: GroupId::new(vec![0x11]),
                message_id: MessageId::new(vec![0x22; 32]),
                resource,
            };
            assert_eq!(group_id_from_event(&event).as_slice(), &[0x11]);
            match GroupEventKindFfi::from(event) {
                GroupEventKindFfi::TransportObjectResourceRefused {
                    message_id_hex,
                    resource,
                } => {
                    assert_eq!(message_id_hex, "22".repeat(32));
                    assert_eq!(resource, expected);
                }
                other => panic!("unexpected FFI event: {other:?}"),
            }
        }
    }

    #[test]
    fn group_change_labels_preserve_optional_actor_and_origin_context() {
        let subject = cgka_traits::MemberId::new(vec![0x33; 32]);
        for (change, expected) in [
            (
                GroupStateChange::MemberAdded {
                    member: subject.clone(),
                },
                "member_added",
            ),
            (
                GroupStateChange::MemberRemoved {
                    member: subject.clone(),
                },
                "member_removed",
            ),
            (
                GroupStateChange::MemberLeft {
                    member: cgka_traits::MemberId::new(vec![0x44; 32]),
                },
                "member_left",
            ),
            (
                GroupStateChange::AdminAdded {
                    member: subject.clone(),
                },
                "admin_added",
            ),
            (
                GroupStateChange::AdminRemoved { member: subject },
                "admin_removed",
            ),
            (
                GroupStateChange::GroupRenamed {
                    name: "next name".into(),
                    previous_name: Some("old name".into()),
                },
                "group_renamed",
            ),
            (GroupStateChange::GroupAvatarChanged, "group_avatar_changed"),
            (
                GroupStateChange::MessageRetentionChanged {
                    old_seconds: 60,
                    new_seconds: 300,
                },
                "disappearing_timer_changed",
            ),
            (GroupStateChange::GroupDisbanded, "group_disbanded"),
            (
                GroupStateChange::GroupReinitialized {
                    new_group_id: GroupId::new(vec![0x22; 16]),
                    new_ciphersuite: 0x0020,
                },
                "group_reinitialized",
            ),
        ] {
            for (actor_present, origin_present) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let converted = MarmotEventFfi::from(MarmotAppEvent::GroupEvent(app_group_event(
                    GroupEvent::GroupStateChanged {
                        group_id: GroupId::new(vec![0x11; 16]),
                        epoch: cgka_traits::EpochId(17),
                        actor: actor_present.then(|| cgka_traits::MemberId::new(vec![0x44; 32])),
                        change: change.clone(),
                        origin_commit_id: origin_present.then(|| MessageId::new(vec![0x55; 32])),
                    },
                )));
                let MarmotEventFfi::GroupEvent {
                    account_id_hex,
                    account_label,
                    group_id_hex,
                    event,
                } = converted
                else {
                    panic!("expected group event: {converted:?}")
                };
                assert_eq!(account_id_hex, "aa".repeat(32));
                assert_eq!(account_label, "alice");
                assert_eq!(group_id_hex, "11".repeat(16));
                let GroupEventKindFfi::GroupStateChanged {
                    epoch,
                    actor_id_hex,
                    change,
                    origin_commit_id_hex,
                } = event
                else {
                    panic!("expected group-state change: {event:?}")
                };
                assert_eq!(epoch, 17);
                assert_eq!(change, expected);
                assert_eq!(actor_id_hex, actor_present.then(|| "44".repeat(32)));
                assert_eq!(
                    origin_commit_id_hex,
                    origin_present.then(|| "55".repeat(32))
                );
            }
        }
    }

    fn app_group_event(event: GroupEvent) -> marmot_app::RuntimeGroupEvent {
        marmot_app::RuntimeGroupEvent {
            account_id_hex: "aa".repeat(32),
            account_label: "alice".into(),
            event,
        }
    }

    #[test]
    fn invalidation_labels_preserve_message_epoch_and_optional_retained_payload() {
        for (reason, expected) in [
            (AppMessageInvalidationReason::LosingBranch, "losing_branch"),
            (AppMessageInvalidationReason::BeyondAnchor, "beyond_anchor"),
            (
                AppMessageInvalidationReason::BeyondAppRetention,
                "beyond_app_retention",
            ),
            (
                AppMessageInvalidationReason::UndecryptableInCanonicalState,
                "undecryptable_in_canonical_state",
            ),
        ] {
            for retained in [false, true] {
                let event = GroupEvent::AppMessageInvalidated {
                    group_id: GroupId::new(vec![0x11; 16]),
                    message_id: MessageId::new(vec![0x22; 32]),
                    epoch: cgka_traits::EpochId(29),
                    reason,
                    decrypted_payload_ref: retained.then(|| "retained-payload-reference".into()),
                };
                let GroupEventKindFfi::AppMessageInvalidated {
                    message_id_hex,
                    epoch,
                    reason,
                    decrypted_payload_ref,
                } = GroupEventKindFfi::from(event)
                else {
                    panic!("expected app-message invalidation")
                };
                assert_eq!(message_id_hex, "22".repeat(32));
                assert_eq!(epoch, 29);
                assert_eq!(reason, expected);
                assert_eq!(
                    decrypted_payload_ref.as_deref(),
                    retained.then_some("retained-payload-reference")
                );
            }
        }
    }

    #[test]
    fn superseded_group_change_reaches_the_ffi_as_stable_strings() {
        // A host that cannot see the runtime's typed enums still has to tell
        // "your change was re-issued" from "your change was dropped", so the
        // kind and outcome cross as the same stable strings the runtime logs.
        let event = MarmotAppEvent::GroupChangeSuperseded {
            account_id_hex: "aa".repeat(32),
            account_label: "alice".to_owned(),
            group_id: GroupId::new(vec![0x11; 16]),
            commit_id_hex: "22".repeat(32),
            kind: cgka_traits::engine::SupersededIntentKind::GroupProfile,
            outcome: cgka_traits::engine::SupersededIntentOutcome::Conflict,
            reason: "winner changed the same field",
        };
        match MarmotEventFfi::from(event) {
            MarmotEventFfi::GroupChangeSuperseded {
                group_id_hex,
                commit_id_hex,
                kind,
                outcome,
                reason,
                ..
            } => {
                assert_eq!(group_id_hex, "11".repeat(16));
                assert_eq!(commit_id_hex, "22".repeat(32));
                assert_eq!(kind, "group_profile");
                assert_eq!(outcome, "conflict");
                assert_eq!(reason, "winner changed the same field");
            }
            other => panic!("unexpected FFI event: {other:?}"),
        }
    }

    #[test]
    fn epoch_stall_escalation_reaches_the_ffi_with_its_group_and_counts() {
        // This conversion is the whole of an FFI host's view of a group that
        // full-history replay cannot repair: the host cannot see the sync summary
        // or the forensic row, so a field lost here is a repair prompt the user
        // never gets. The group id is the one field that changes shape crossing
        // the boundary, and it is what the host needs to name the group.
        let event = MarmotAppEvent::EpochStallEscalated {
            account_id_hex: "ac".repeat(32),
            account_label: "bob".to_owned(),
            group_id: GroupId::new(vec![0x33; 16]),
            stalled_epoch: 12,
            arms: 3,
        };

        match MarmotEventFfi::from(event) {
            MarmotEventFfi::EpochStallEscalated {
                account_id_hex,
                account_label,
                group_id_hex,
                stalled_epoch,
                arms,
            } => {
                assert_eq!(account_id_hex, "ac".repeat(32));
                assert_eq!(account_label, "bob");
                assert_eq!(group_id_hex, "33".repeat(16));
                assert_eq!(stalled_epoch, 12);
                assert_eq!(arms, 3);
            }
            other => panic!("unexpected FFI event: {other:?}"),
        }
    }
    #[test]
    fn native_membership_events_preserve_account_group_and_payload() {
        let group_id = cgka_traits::GroupId::new(vec![0x31; 16]);
        for (index, event) in [
            GroupEvent::LocalGroupCopyTerminated {
                group_id: group_id.clone(),
                voluntary: true,
            },
            GroupEvent::LocalGroupCopyRestored {
                group_id: group_id.clone(),
            },
            GroupEvent::GroupMemberLeavesRemoved {
                group_id,
                epoch: cgka_traits::EpochId(42),
                leaves: vec![],
                departed_members: vec![],
            },
        ]
        .into_iter()
        .enumerate()
        {
            let converted =
                MarmotEventFfi::from(MarmotAppEvent::GroupEvent(marmot_app::RuntimeGroupEvent {
                    account_id_hex: "account".into(),
                    account_label: "alice".into(),
                    event,
                }));
            let MarmotEventFfi::GroupEvent {
                account_id_hex,
                account_label,
                group_id_hex,
                event,
            } = converted
            else {
                panic!("group event");
            };
            assert_eq!(account_id_hex, "account");
            assert_eq!(account_label, "alice");
            assert_eq!(group_id_hex, "31".repeat(16));
            match (index, event) {
                (0, GroupEventKindFfi::LocalGroupCopyTerminated { voluntary: true })
                | (1, GroupEventKindFfi::LocalGroupCopyRestored)
                | (2, GroupEventKindFfi::GroupMemberLeavesRemoved { epoch: 42 }) => {}
                other => panic!("incorrect membership mapping: {other:?}"),
            }
        }
    }

    #[test]
    fn a_refused_queued_intent_reaches_the_ffi_with_its_id_kind_and_reason() {
        let converted =
            MarmotEventFfi::from(MarmotAppEvent::GroupEvent(marmot_app::RuntimeGroupEvent {
                account_id_hex: "account".into(),
                account_label: "alice".into(),
                event: GroupEvent::QueuedIntentRefused {
                    group_id: cgka_traits::GroupId::new(vec![0x31; 16]),
                    intent_id: cgka_traits::MessageId::new(vec![0x42; 32]),
                    intent_kind: "update_group_data".into(),
                    reason: "not_group_admin".into(),
                    artifact: None,
                    size_class: None,
                },
            }));
        let MarmotEventFfi::GroupEvent {
            group_id_hex,
            event:
                GroupEventKindFfi::QueuedIntentRefused {
                    intent_id_hex,
                    intent_kind,
                    reason,
                    artifact: None,
                    size_class: None,
                },
            ..
        } = converted
        else {
            panic!("expected a refused queued intent: {converted:?}");
        };
        assert_eq!(group_id_hex, "31".repeat(16));
        assert_eq!(intent_id_hex, "42".repeat(32));
        assert_eq!(intent_kind, "update_group_data");
        assert_eq!(reason, "not_group_admin");
    }

    #[test]
    fn a_group_change_not_delivered_names_its_commit() {
        let converted =
            MarmotEventFfi::from(MarmotAppEvent::GroupEvent(marmot_app::RuntimeGroupEvent {
                account_id_hex: "account".into(),
                account_label: "alice".into(),
                event: GroupEvent::GroupChangeNotDelivered {
                    group_id: cgka_traits::GroupId::new(vec![0x31; 16]),
                    commit_id: cgka_traits::MessageId::new(vec![0x43; 32]),
                    intent_kind: "remove_members".into(),
                    reason: "not_delivered".into(),
                },
            }));
        let MarmotEventFfi::GroupEvent {
            group_id_hex,
            event:
                GroupEventKindFfi::GroupChangeNotDelivered {
                    commit_id_hex,
                    intent_kind,
                    reason,
                },
            ..
        } = converted
        else {
            panic!("expected a change not delivered: {converted:?}");
        };
        assert_eq!(group_id_hex, "31".repeat(16));
        assert_eq!(commit_id_hex, "43".repeat(32));
        assert_eq!(intent_kind, "remove_members");
        assert_eq!(reason, "not_delivered");
    }

    #[test]
    fn a_queued_intent_refused_as_too_large_names_its_event_and_size() {
        use crate::{EventSizeClassFfi, OversizedArtifactFfi};

        let converted =
            MarmotEventFfi::from(MarmotAppEvent::GroupEvent(marmot_app::RuntimeGroupEvent {
                account_id_hex: "account".into(),
                account_label: "alice".into(),
                event: GroupEvent::QueuedIntentRefused {
                    group_id: cgka_traits::GroupId::new(vec![0x31; 16]),
                    intent_id: cgka_traits::MessageId::new(vec![0x42; 32]),
                    intent_kind: "invite".into(),
                    reason: "event_too_large".into(),
                    artifact: Some(marmot_app::OversizedArtifact::Welcome),
                    size_class: Some(marmot_app::EventSizeClass::From64To128Kib),
                },
            }));
        assert!(
            matches!(
                converted,
                MarmotEventFfi::GroupEvent {
                    event: GroupEventKindFfi::QueuedIntentRefused {
                        artifact: Some(OversizedArtifactFfi::Welcome),
                        size_class: Some(EventSizeClassFfi::From64To128Kib),
                        ..
                    },
                    ..
                }
            ),
            "{converted:?}"
        );
    }

    // Valid, distinct x-only public keys for the observing account and sender.
    const CHOICE_ACCOUNT: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const CHOICE_SENDER: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    #[test]
    fn current_account_events_keep_distinct_host_actions() {
        // These are separate two-field notifications, not a claim that all
        // account changes occur together or that their native policy ran here.
        macro_rules! notice {
            ($kind:ident) => {
                assert!(matches!(
                    MarmotEventFfi::from(MarmotAppEvent::$kind {
                        account_id_hex: CHOICE_ACCOUNT.into(), account_label: "alice".into(),
                    }),
                    MarmotEventFfi::$kind { account_id_hex, account_label }
                        if account_id_hex == CHOICE_ACCOUNT && account_label == "alice"
                ));
            };
        }
        notice!(HistoryNoticesChanged);
        notice!(RecoveryStatusChanged);
        notice!(LinkedDevicesChanged);
        notice!(KeyPackageRefreshOverdueChanged);
        notice!(RelayHealthChanged);
        notice!(UnrecognizedSignInsChanged);
        notice!(CompromiseWarningChanged);
        notice!(PeerPqKeyAlertsChanged);
        notice!(PendingExternalTreeInvitesChanged);
        notice!(DeviceLinkChanged);
        notice!(DeviceLinkActivityChanged);
        notice!(ChatHistoryImportsChanged);
        notice!(DeviceUnlinked);
        assert!(
            matches!(MarmotEventFfi::from(MarmotAppEvent::GroupStateUpdated {
            account_id_hex: CHOICE_ACCOUNT.into(), account_label: "alice".into(),
            group_id: GroupId::new(vec![0x31; 16]),
        }), MarmotEventFfi::GroupStateUpdated { account_id_hex, account_label, group_id_hex }
            if account_id_hex == CHOICE_ACCOUNT && account_label == "alice" && group_id_hex == "31".repeat(16))
        );
        // The current setup worker emits this context plus privacy-safe kind.
        assert!(
            matches!(MarmotEventFfi::from(MarmotAppEvent::AccountError(marmot_app::RuntimeAccountError {
            account_id_hex: CHOICE_ACCOUNT.into(), account_label: "alice".into(),
            message: "generated account publication deferred: transport_closed".into(),
        })), MarmotEventFfi::AccountError { account_id_hex, account_label, message }
            if account_id_hex == CHOICE_ACCOUNT && account_label == "alice"
                && message == "generated account publication deferred: transport_closed")
        );
    }

    #[test]
    fn remaining_current_group_events_keep_their_host_kinds() {
        use GroupEventKindFfi as F;
        use cgka_traits::{EpochId, MemberId};
        let group = || GroupId::new(vec![0x31; 16]);
        assert!(matches!(
            F::from(GroupEvent::GroupCreated { group_id: group() }),
            F::GroupCreated
        ));
        // Current joins always know the authenticated welcomer. The retained
        // None compatibility arm gains no new producer claim from this table.
        assert!(matches!(F::from(GroupEvent::GroupJoined {
            group_id: group(), via_welcome: MessageId::new(vec![0x42; 32]),
            explicitly_confirmed: true,
            welcomer: Some(MemberId::new(hex::decode(CHOICE_SENDER).unwrap())),
            forwarded: Default::default(),
        }), F::GroupJoined { via_welcome_hex, welcomer_id_hex }
            if via_welcome_hex == "42".repeat(32) && welcomer_id_hex.as_deref() == Some(CHOICE_SENDER)));
        let inner =
            cgka_traits::app_event::MarmotAppEvent::new(CHOICE_SENDER, 11, 9, vec![], "hello");
        assert!(matches!(F::from(GroupEvent::MessageReceived {
            group_id: group(), message_id: MessageId::new(vec![0x43; 32]),
            sender: MemberId::new(hex::decode(CHOICE_SENDER).unwrap()),
            // App host_group_event strips this device destination before FFI.
            sender_leaf_index: None, epoch: EpochId(7), payload: inner.encode().unwrap(),
            authority: None,
            retention: Some(cgka_traits::app_event::AppMessageRetentionDecision::new(11, 0)),
            encrypted_media_secret: None,
        }), F::MessageReceived { sender_id_hex, epoch } if sender_id_hex == CHOICE_SENDER && epoch == 7));
        assert!(matches!(
            F::from(GroupEvent::EpochChanged {
                group_id: group(),
                from: EpochId(7),
                to: EpochId(8),
            }),
            F::EpochChanged { from: 7, to: 8 }
        ));
        assert!(matches!(F::from(GroupEvent::CommitRolledBack {
            group_id: group(), invalidated_commit_id: MessageId::new(vec![0x44; 32]),
        }), F::CommitRolledBack { invalidated_commit_id_hex } if invalidated_commit_id_hex == "44".repeat(32)));
        assert!(matches!(
            F::from(GroupEvent::GroupUnrecoverable { group_id: group() }),
            F::GroupUnrecoverable
        ));
        assert!(matches!(
            F::from(GroupEvent::PendingCommitRecovered {
                group_id: group(),
                recovered_epoch: EpochId(8),
            }),
            F::PendingCommitRecovered { recovered_epoch: 8 }
        ));
        assert!(matches!(
            F::from(GroupEvent::GroupHydrationRecovered {
                group_id: group(),
                recovered_epoch: EpochId(8),
            }),
            F::GroupHydrationRecovered { recovered_epoch: 8 }
        ));
        // Pin one current reason through the event's full mapping chain. The
        // five-category mapper table is tracked separately in mdk#3151.
        assert!(matches!(
            F::from(GroupEvent::GroupHydrationQuarantined {
                group_id: group(),
                reason: cgka_traits::engine::GroupHydrationQuarantineReason::OpenMlsGroupMissing,
            }),
            F::GroupHydrationQuarantined {
                reason: AppGroupHydrationQuarantineReasonFfi::OpenMlsGroupMissing,
            }
        ));
    }
}
