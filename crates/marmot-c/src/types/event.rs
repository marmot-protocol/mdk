//! C mirrors of the top-level runtime event firehose.

use std::ffi::c_char;

use marmot_uniffi::conversions::{GroupEventKindFfi, MarmotEventFfi};

use super::group::{
    MarmotAppGroupHydrationQuarantineReason, MarmotEventSizeClass, MarmotInviteDelivery,
};
use super::message::MarmotRuntimeMessageReceived;
use super::timeline::MarmotRuntimeProjectionUpdate;
use crate::memory::{CFree, free_c_string, owned_c_string, owned_opt_c_string};

/// One per-group lifecycle event.
#[repr(C)]
pub enum MarmotGroupEventKind {
    GroupCreated,
    GroupJoined {
        via_welcome_hex: *mut c_char,
        /// Nullable.
        welcomer_id_hex: *mut c_char,
    },
    /// A transport object was released because a local resource budget
    /// was exhausted. Exact-id redelivery remains eligible.
    TransportObjectResourceRefused {
        message_id_hex: *mut c_char,
        resource: *mut c_char,
    },
    MessageReceived {
        sender_id_hex: *mut c_char,
        epoch: u64,
    },
    AppMessageInvalidated {
        message_id_hex: *mut c_char,
        epoch: u64,
        reason: *mut c_char,
        /// Nullable.
        decrypted_payload_ref: *mut c_char,
    },
    GroupStateChanged {
        epoch: u64,
        /// Nullable.
        actor_id_hex: *mut c_char,
        change: *mut c_char,
        /// Nullable.
        origin_commit_id_hex: *mut c_char,
    },
    GroupHydrationQuarantined {
        reason: MarmotAppGroupHydrationQuarantineReason,
    },
    EpochChanged {
        from: u64,
        to: u64,
    },
    CommitRolledBack {
        invalidated_commit_id_hex: *mut c_char,
    },
    /// Withdraws every `GroupStateChanged` whose `origin_commit_id_hex`
    /// matches: branch selection superseded that commit.
    GroupStateInvalidated {
        epoch: u64,
        invalidated_commit_id_hex: *mut c_char,
        reason: *mut c_char,
    },
    /// Takes a `GroupStateInvalidated` withdrawal back: a later convergence
    /// pass re-adopted the commit, so every notification it produced describes
    /// canonical history again.
    GroupStateRevalidated {
        epoch: u64,
        revalidated_commit_id_hex: *mut c_char,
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
    /// A send that waited for the group to settle was dropped unsent: the
    /// settled state refused it. Nothing retries it; the user may try again.
    /// `intent_kind` names the action and `reason` is a stable tag.
    QueuedIntentRefused {
        intent_id_hex: *mut c_char,
        intent_kind: *mut c_char,
        reason: *mut c_char,
        /// With `reason` `event_too_large`, the event that fits none of its
        /// relays' known size limits: `commit` or `welcome`. NULL for every
        /// other reason.
        artifact: *mut c_char,
        /// True only with `reason` `event_too_large`.
        has_size_class: bool,
        /// Only meaningful when has_size_class is true.
        size_class: MarmotEventSizeClass,
    },
    /// A group change whose call answered `CompletionUnknown` was not
    /// applied, and nothing sends it again (mdk#2332). `commit_id_hex` names
    /// its record in `marmot_group_changes_not_delivered`, which keeps it for
    /// a host that misses this event. `reason` is `not_delivered`,
    /// `event_too_large` or `refused`.
    GroupChangeNotDelivered {
        commit_id_hex: *mut c_char,
        intent_kind: *mut c_char,
        reason: *mut c_char,
    },
}

impl From<GroupEventKindFfi> for MarmotGroupEventKind {
    fn from(value: GroupEventKindFfi) -> Self {
        use GroupEventKindFfi as F;
        match value {
            F::LocalGroupCopyTerminated { voluntary } => {
                Self::LocalGroupCopyTerminated { voluntary }
            }
            F::LocalGroupCopyRestored => Self::LocalGroupCopyRestored,
            F::QueuedIntentRefused {
                intent_id_hex,
                intent_kind,
                reason,
                artifact,
                size_class,
            } => Self::QueuedIntentRefused {
                intent_id_hex: owned_c_string(intent_id_hex),
                intent_kind: owned_c_string(intent_kind),
                reason: owned_c_string(reason),
                artifact: owned_opt_c_string(artifact.map(|artifact| artifact.to_string())),
                has_size_class: size_class.is_some(),
                size_class: size_class.map(Into::into).unwrap_or_default(),
            },
            F::GroupChangeNotDelivered {
                commit_id_hex,
                intent_kind,
                reason,
            } => Self::GroupChangeNotDelivered {
                commit_id_hex: owned_c_string(commit_id_hex),
                intent_kind: owned_c_string(intent_kind),
                reason: owned_c_string(reason),
            },
            F::GroupMemberLeavesRemoved { epoch } => Self::GroupMemberLeavesRemoved { epoch },
            F::GroupCreated => Self::GroupCreated,
            F::GroupJoined {
                via_welcome_hex,
                welcomer_id_hex,
            } => Self::GroupJoined {
                via_welcome_hex: owned_c_string(via_welcome_hex),
                welcomer_id_hex: owned_opt_c_string(welcomer_id_hex),
            },
            F::TransportObjectResourceRefused {
                message_id_hex,
                resource,
            } => Self::TransportObjectResourceRefused {
                message_id_hex: owned_c_string(message_id_hex),
                resource: owned_c_string(resource),
            },
            F::MessageReceived {
                sender_id_hex,
                epoch,
            } => Self::MessageReceived {
                sender_id_hex: owned_c_string(sender_id_hex),
                epoch,
            },
            F::AppMessageInvalidated {
                message_id_hex,
                epoch,
                reason,
                decrypted_payload_ref,
            } => Self::AppMessageInvalidated {
                message_id_hex: owned_c_string(message_id_hex),
                epoch,
                reason: owned_c_string(reason),
                decrypted_payload_ref: owned_opt_c_string(decrypted_payload_ref),
            },
            F::GroupStateChanged {
                epoch,
                actor_id_hex,
                change,
                origin_commit_id_hex,
            } => Self::GroupStateChanged {
                epoch,
                actor_id_hex: owned_opt_c_string(actor_id_hex),
                change: owned_c_string(change),
                origin_commit_id_hex: owned_opt_c_string(origin_commit_id_hex),
            },
            F::GroupHydrationQuarantined { reason } => Self::GroupHydrationQuarantined {
                reason: reason.into(),
            },
            F::EpochChanged { from, to } => Self::EpochChanged { from, to },
            F::CommitRolledBack {
                invalidated_commit_id_hex,
            } => Self::CommitRolledBack {
                invalidated_commit_id_hex: owned_c_string(invalidated_commit_id_hex),
            },
            F::GroupStateInvalidated {
                epoch,
                invalidated_commit_id_hex,
                reason,
            } => Self::GroupStateInvalidated {
                epoch,
                invalidated_commit_id_hex: owned_c_string(invalidated_commit_id_hex),
                reason: owned_c_string(reason),
            },
            F::GroupStateRevalidated {
                epoch,
                revalidated_commit_id_hex,
            } => Self::GroupStateRevalidated {
                epoch,
                revalidated_commit_id_hex: owned_c_string(revalidated_commit_id_hex),
            },
            F::GroupUnrecoverable => Self::GroupUnrecoverable,
            F::PendingCommitRecovered { recovered_epoch } => {
                Self::PendingCommitRecovered { recovered_epoch }
            }
            F::GroupHydrationRecovered { recovered_epoch } => {
                Self::GroupHydrationRecovered { recovered_epoch }
            }
        }
    }
}

impl CFree for MarmotGroupEventKind {
    unsafe fn free_in_place(&mut self) {
        unsafe {
            match self {
                Self::LocalGroupCopyTerminated { .. }
                | Self::LocalGroupCopyRestored
                | Self::GroupMemberLeavesRemoved { .. }
                | Self::GroupCreated
                | Self::GroupHydrationQuarantined { .. }
                | Self::EpochChanged { .. }
                | Self::GroupUnrecoverable
                | Self::PendingCommitRecovered { .. }
                | Self::GroupHydrationRecovered { .. } => {}
                Self::GroupJoined {
                    via_welcome_hex,
                    welcomer_id_hex,
                } => {
                    free_c_string(*via_welcome_hex);
                    free_c_string(*welcomer_id_hex);
                }
                Self::TransportObjectResourceRefused {
                    message_id_hex,
                    resource,
                } => {
                    free_c_string(*message_id_hex);
                    free_c_string(*resource);
                }
                Self::QueuedIntentRefused {
                    intent_id_hex,
                    intent_kind,
                    reason,
                    artifact,
                    ..
                } => {
                    free_c_string(*intent_id_hex);
                    free_c_string(*intent_kind);
                    free_c_string(*reason);
                    free_c_string(*artifact);
                }
                Self::GroupChangeNotDelivered {
                    commit_id_hex,
                    intent_kind,
                    reason,
                } => {
                    free_c_string(*commit_id_hex);
                    free_c_string(*intent_kind);
                    free_c_string(*reason);
                }
                Self::MessageReceived { sender_id_hex, .. } => free_c_string(*sender_id_hex),
                Self::AppMessageInvalidated {
                    message_id_hex,
                    reason,
                    decrypted_payload_ref,
                    ..
                } => {
                    free_c_string(*message_id_hex);
                    free_c_string(*reason);
                    free_c_string(*decrypted_payload_ref);
                }
                Self::GroupStateChanged {
                    actor_id_hex,
                    change,
                    origin_commit_id_hex,
                    ..
                } => {
                    free_c_string(*actor_id_hex);
                    free_c_string(*change);
                    free_c_string(*origin_commit_id_hex);
                }
                Self::CommitRolledBack {
                    invalidated_commit_id_hex,
                } => free_c_string(*invalidated_commit_id_hex),
                Self::GroupStateInvalidated {
                    invalidated_commit_id_hex,
                    reason,
                    ..
                } => {
                    free_c_string(*invalidated_commit_id_hex);
                    free_c_string(*reason);
                }
                Self::GroupStateRevalidated {
                    revalidated_commit_id_hex,
                    ..
                } => free_c_string(*revalidated_commit_id_hex),
            }
        }
    }
}

/// One top-level runtime event.
#[repr(C)]
pub enum MarmotEvent {
    GroupJoined {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
        group_id_hex: *mut c_char,
    },
    GroupStateUpdated {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
        group_id_hex: *mut c_char,
    },
    MessageReceived {
        received: MarmotRuntimeMessageReceived,
    },
    ProjectionUpdated {
        update: MarmotRuntimeProjectionUpdate,
    },
    GroupEvent {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
        group_id_hex: *mut c_char,
        event: MarmotGroupEventKind,
    },
    AccountError {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
        message: *mut c_char,
    },
    /// A canonical create or confirmed Add still owes a Welcome to
    /// `recipient_hex`; pending does not prove whether the recipient received it.
    WelcomeDeliveryPending {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
        group_id_hex: *mut c_char,
        message_id_hex: *mut c_char,
        recipient_hex: *mut c_char,
        /// Observed refusal, not delivery evidence; earlier legacy exposure can
        /// be unknown. False means Unknown. Query for later causes;
        /// this notice remains once per process/Welcome.
        has_size_class: bool,
        /// Only meaningful when has_size_class is true.
        size_class: MarmotEventSizeClass,
    },
    /// An invite's delivery state changed (mdk#1706): `delivery` is the
    /// invited account's answer now. `RelayAccepted` means a relay stored the
    /// Welcome, not that the recipient received it or joined.
    InviteDeliveryChanged {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
        delivery: MarmotInviteDelivery,
    },
    /// This device armed `arms` epoch-gap backfills with no catch-up in
    /// between: the group cannot catch up; re-syncing is recommended.
    EpochStallEscalated {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
        group_id_hex: *mut c_char,
        stalled_epoch: u64,
        arms: u32,
    },
    /// A group change this device committed lost a same-epoch race and was
    /// withdrawn by branch selection. `kind` names the change
    /// (`group_profile`, `app_components`, `remove_members`, `invite`),
    /// `outcome` what the runtime did about it (`reissued`, `conflict`,
    /// `already_satisfied`, `reinvite_required`, `abandoned`, `not_member`),
    /// and `reason` a stable explanation. Only `reissued` needs no user
    /// action; every other outcome means the change did not land.
    GroupChangeSuperseded {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
        group_id_hex: *mut c_char,
        commit_id_hex: *mut c_char,
        kind: *mut c_char,
        outcome: *mut c_char,
        reason: *mut c_char,
    },
    /// The account's "history may be incomplete" notices changed; re-read
    /// `marmot_history_notices`. A group whose own notices changed also
    /// gets `GroupStateUpdated`.
    HistoryNoticesChanged {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
    },
    /// The account's linked devices may have changed; re-read
    /// `marmot_linked_devices`. Also fires once each time the account's
    /// worker opens or reconnects. Carries no device or group identities, and
    /// may fire with no visible change.
    LinkedDevicesChanged {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
    },
    /// Whether this device's KeyPackage refresh is overdue may have changed;
    /// re-read `marmot_key_package_refresh_overdue`. Also fires once each
    /// time the account's worker opens or reconnects, and may fire with no
    /// change.
    KeyPackageRefreshOverdueChanged {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
    },
    /// The account's unrecognized sign-ins may have changed; re-read
    /// `marmot_unrecognized_sign_ins`. Also fires once each time the
    /// account's worker opens or reconnects. Carries no slots, and may fire
    /// with no visible change.
    UnrecognizedSignInsChanged {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
    },
    /// The account's compromise warning may have changed; re-read
    /// `marmot_compromise_warning`. Also fires once each time the account's
    /// worker opens or reconnects. Carries no slots, and may fire with no
    /// visible change.
    CompromiseWarningChanged {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
    },
    /// The account's peer key alerts may have changed; re-read
    /// `marmot_peer_pq_key_alerts`. Carries no peer or group identities, and
    /// may fire with no visible change.
    PeerPqKeyAlertsChanged {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
    },
    /// Linking a new device may have changed as this device shows it;
    /// re-read `marmot_device_link_snapshot`. Also fires once each time the
    /// account's worker opens or reconnects. Live comparison sessions are
    /// lost then; admitted moves resume from durable progress. Carries no
    /// device, session or group identities, and may fire with no visible
    /// change.
    DeviceLinkChanged {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
    },
    /// The account's recovery status may have changed; re-read
    /// `marmot_account_recovery_status`. Carries no group identities. Not
    /// raised until the recovery runner owns history (mdk#2660).
    RecoveryStatusChanged {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
    },
    /// The account's device group removed this device after its link was
    /// made, so the account stopped here and is signed out for good: re-read
    /// the accounts and show the device-level notice. Fires once; afterwards
    /// `MarmotAccountSummary.unlinked` says so.
    DeviceUnlinked {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
    },
    /// `marmot_chat_history_imports` answers differently; re-read it. Fires
    /// when a held chat's delivery from another of this account's devices
    /// arrives, is imported, first fails to fetch, or goes; when imported
    /// rows go, as retention prunes them or the chat is deleted; when a
    /// source device is renamed or removed; and when a chat whose delivery
    /// arrived first is joined. Also fires once each time the account's
    /// worker opens or reconnects, whatever the answer. Carries no chat or
    /// device identities.
    ChatHistoryImportsChanged {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
    },
    /// The account's relay health changed; re-read
    /// `marmot_account_relay_health`. Fires when its answer, apart from each
    /// row's liveness, `checked_at_unix` and `checking`, differs from the one
    /// last announced, which a change to the account's held relay lists or a
    /// state an inbox check established causes, and once each time the
    /// account's worker starts. It follows the relay lists and check results,
    /// not connects and disconnects: connection changes come from
    /// `marmot_subscribe_relay_liveness`. A check that confirms every state
    /// fires nothing. Carries no relays.
    /// Only a running account worker sends it: a list that changes while
    /// none runs (an external-signer account whose signer is not registered,
    /// say) announces nothing, so read the query when the account starts and
    /// when the relay screen opens.
    RelayHealthChanged {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
    },
    /// The account's consent-pending external ratchet-tree invites may have
    /// changed; re-read `marmot_pending_external_tree_invites`. Carries no
    /// host, sender, or group identities, and may fire with no visible change.
    PendingExternalTreeInvitesChanged {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
    },
    /// Incoming link activity changed; re-read
    /// `marmot_device_link_activity`. Fires as soon as the worker has the new
    /// activity, before it waits on an external signer or relay to send its
    /// pairing reply, and once each time the account's worker opens or
    /// reconnects. Carries no device, session or group identities. Appended
    /// last so existing tags keep their values.
    DeviceLinkActivityChanged {
        account_id_hex: *mut c_char,
        account_label: *mut c_char,
    },
}

impl From<MarmotEventFfi> for MarmotEvent {
    fn from(value: MarmotEventFfi) -> Self {
        use MarmotEventFfi as F;
        match value {
            F::GroupJoined {
                account_id_hex,
                account_label,
                group_id_hex,
            } => Self::GroupJoined {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
                group_id_hex: owned_c_string(group_id_hex),
            },
            F::GroupStateUpdated {
                account_id_hex,
                account_label,
                group_id_hex,
            } => Self::GroupStateUpdated {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
                group_id_hex: owned_c_string(group_id_hex),
            },
            F::MessageReceived { received } => Self::MessageReceived {
                received: received.into(),
            },
            F::ProjectionUpdated { update } => Self::ProjectionUpdated {
                update: update.into(),
            },
            F::GroupEvent {
                account_id_hex,
                account_label,
                group_id_hex,
                event,
            } => Self::GroupEvent {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
                group_id_hex: owned_c_string(group_id_hex),
                event: event.into(),
            },
            F::AccountError {
                account_id_hex,
                account_label,
                message,
            } => Self::AccountError {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
                message: owned_c_string(message),
            },
            F::WelcomeDeliveryPending {
                account_id_hex,
                account_label,
                group_id_hex,
                message_id_hex,
                recipient_hex,
                size_class,
            } => Self::WelcomeDeliveryPending {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
                group_id_hex: owned_c_string(group_id_hex),
                message_id_hex: owned_c_string(message_id_hex),
                recipient_hex: owned_c_string(recipient_hex),
                has_size_class: size_class.is_some(),
                size_class: size_class.map(Into::into).unwrap_or_default(),
            },
            F::InviteDeliveryChanged {
                account_id_hex,
                account_label,
                delivery,
            } => Self::InviteDeliveryChanged {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
                delivery: delivery.into(),
            },
            F::EpochStallEscalated {
                account_id_hex,
                account_label,
                group_id_hex,
                stalled_epoch,
                arms,
            } => Self::EpochStallEscalated {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
                group_id_hex: owned_c_string(group_id_hex),
                stalled_epoch,
                arms,
            },
            F::GroupChangeSuperseded {
                account_id_hex,
                account_label,
                group_id_hex,
                commit_id_hex,
                kind,
                outcome,
                reason,
            } => Self::GroupChangeSuperseded {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
                group_id_hex: owned_c_string(group_id_hex),
                commit_id_hex: owned_c_string(commit_id_hex),
                kind: owned_c_string(kind),
                outcome: owned_c_string(outcome),
                reason: owned_c_string(reason),
            },
            F::HistoryNoticesChanged {
                account_id_hex,
                account_label,
            } => Self::HistoryNoticesChanged {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
            },
            F::LinkedDevicesChanged {
                account_id_hex,
                account_label,
            } => Self::LinkedDevicesChanged {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
            },
            F::KeyPackageRefreshOverdueChanged {
                account_id_hex,
                account_label,
            } => Self::KeyPackageRefreshOverdueChanged {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
            },
            F::RelayHealthChanged {
                account_id_hex,
                account_label,
            } => Self::RelayHealthChanged {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
            },
            F::UnrecognizedSignInsChanged {
                account_id_hex,
                account_label,
            } => Self::UnrecognizedSignInsChanged {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
            },
            F::CompromiseWarningChanged {
                account_id_hex,
                account_label,
            } => Self::CompromiseWarningChanged {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
            },
            F::PeerPqKeyAlertsChanged {
                account_id_hex,
                account_label,
            } => Self::PeerPqKeyAlertsChanged {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
            },
            F::PendingExternalTreeInvitesChanged {
                account_id_hex,
                account_label,
            } => Self::PendingExternalTreeInvitesChanged {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
            },
            F::DeviceLinkChanged {
                account_id_hex,
                account_label,
            } => Self::DeviceLinkChanged {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
            },
            F::DeviceLinkActivityChanged {
                account_id_hex,
                account_label,
            } => Self::DeviceLinkActivityChanged {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
            },
            F::ChatHistoryImportsChanged {
                account_id_hex,
                account_label,
            } => Self::ChatHistoryImportsChanged {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
            },
            F::RecoveryStatusChanged {
                account_id_hex,
                account_label,
            } => Self::RecoveryStatusChanged {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
            },
            F::DeviceUnlinked {
                account_id_hex,
                account_label,
            } => Self::DeviceUnlinked {
                account_id_hex: owned_c_string(account_id_hex),
                account_label: owned_c_string(account_label),
            },
        }
    }
}

impl CFree for MarmotEvent {
    unsafe fn free_in_place(&mut self) {
        unsafe {
            match self {
                Self::GroupJoined {
                    account_id_hex,
                    account_label,
                    group_id_hex,
                }
                | Self::GroupStateUpdated {
                    account_id_hex,
                    account_label,
                    group_id_hex,
                } => {
                    free_c_string(*account_id_hex);
                    free_c_string(*account_label);
                    free_c_string(*group_id_hex);
                }
                Self::MessageReceived { received } => received.free_in_place(),
                Self::ProjectionUpdated { update } => update.free_in_place(),
                Self::GroupEvent {
                    account_id_hex,
                    account_label,
                    group_id_hex,
                    event,
                } => {
                    free_c_string(*account_id_hex);
                    free_c_string(*account_label);
                    free_c_string(*group_id_hex);
                    event.free_in_place();
                }
                Self::AccountError {
                    account_id_hex,
                    account_label,
                    message,
                } => {
                    free_c_string(*account_id_hex);
                    free_c_string(*account_label);
                    free_c_string(*message);
                }
                Self::HistoryNoticesChanged {
                    account_id_hex,
                    account_label,
                }
                | Self::LinkedDevicesChanged {
                    account_id_hex,
                    account_label,
                }
                | Self::KeyPackageRefreshOverdueChanged {
                    account_id_hex,
                    account_label,
                }
                | Self::UnrecognizedSignInsChanged {
                    account_id_hex,
                    account_label,
                }
                | Self::CompromiseWarningChanged {
                    account_id_hex,
                    account_label,
                }
                | Self::PeerPqKeyAlertsChanged {
                    account_id_hex,
                    account_label,
                }
                | Self::PendingExternalTreeInvitesChanged {
                    account_id_hex,
                    account_label,
                }
                | Self::DeviceLinkChanged {
                    account_id_hex,
                    account_label,
                }
                | Self::ChatHistoryImportsChanged {
                    account_id_hex,
                    account_label,
                }
                | Self::RecoveryStatusChanged {
                    account_id_hex,
                    account_label,
                }
                | Self::DeviceUnlinked {
                    account_id_hex,
                    account_label,
                }
                | Self::RelayHealthChanged {
                    account_id_hex,
                    account_label,
                }
                | Self::DeviceLinkActivityChanged {
                    account_id_hex,
                    account_label,
                } => {
                    free_c_string(*account_id_hex);
                    free_c_string(*account_label);
                }
                Self::WelcomeDeliveryPending {
                    account_id_hex,
                    account_label,
                    group_id_hex,
                    message_id_hex,
                    recipient_hex,
                    ..
                } => {
                    free_c_string(*account_id_hex);
                    free_c_string(*account_label);
                    free_c_string(*group_id_hex);
                    free_c_string(*message_id_hex);
                    free_c_string(*recipient_hex);
                }
                Self::InviteDeliveryChanged {
                    account_id_hex,
                    account_label,
                    delivery,
                } => {
                    free_c_string(*account_id_hex);
                    free_c_string(*account_label);
                    delivery.free_in_place();
                }
                Self::EpochStallEscalated {
                    account_id_hex,
                    account_label,
                    group_id_hex,
                    ..
                } => {
                    free_c_string(*account_id_hex);
                    free_c_string(*account_label);
                    free_c_string(*group_id_hex);
                }
                Self::GroupChangeSuperseded {
                    account_id_hex,
                    account_label,
                    group_id_hex,
                    commit_id_hex,
                    kind,
                    outcome,
                    reason,
                } => {
                    free_c_string(*account_id_hex);
                    free_c_string(*account_label);
                    free_c_string(*group_id_hex);
                    free_c_string(*commit_id_hex);
                    free_c_string(*kind);
                    free_c_string(*outcome);
                    free_c_string(*reason);
                }
            }
        }
    }
}

// The callback pump moves mirror values across threads before handing C a
// borrowed pointer; mirrors own every pointer they carry exclusively.
unsafe impl Send for MarmotEvent {}

/// Free an event returned by this library. NULL is a no-op.
///
/// # Safety
/// `event` must be NULL or an unfreed pointer returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_event_free(event: *mut MarmotEvent) {
    crate::memory::free_guard(|| unsafe { crate::memory::free_boxed(event) });
}

#[cfg(all(test, feature = "alloc-audit"))]
mod tests {
    use super::*;
    use crate::memory::{audit, boxed};

    #[test]
    fn history_notice_change_carries_only_its_account_and_frees_deeply() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let event = boxed(MarmotEvent::from(MarmotEventFfi::HistoryNoticesChanged {
            account_id_hex: "ad".repeat(32),
            account_label: "carol".to_owned(),
        }));
        unsafe {
            let MarmotEvent::HistoryNoticesChanged {
                account_id_hex,
                account_label,
            } = &*event
            else {
                panic!("unexpected event mirror");
            };
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_id_hex).to_str().unwrap(),
                "ad".repeat(32)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_label).to_str().unwrap(),
                "carol"
            );
            marmot_event_free(event);
        }
        assert_eq!(audit::live_allocations(), before);
    }

    #[test]
    fn linked_devices_change_carries_only_its_account_and_frees_deeply() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let event = boxed(MarmotEvent::from(MarmotEventFfi::LinkedDevicesChanged {
            account_id_hex: "ad".repeat(32),
            account_label: "carol".to_owned(),
        }));
        unsafe {
            let MarmotEvent::LinkedDevicesChanged {
                account_id_hex,
                account_label,
            } = &*event
            else {
                panic!("unexpected event mirror");
            };
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_id_hex).to_str().unwrap(),
                "ad".repeat(32)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_label).to_str().unwrap(),
                "carol"
            );
            marmot_event_free(event);
        }
        assert_eq!(audit::live_allocations(), before);
    }

    #[test]
    fn key_package_refresh_overdue_change_carries_only_its_account_and_frees_deeply() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let event = boxed(MarmotEvent::from(
            MarmotEventFfi::KeyPackageRefreshOverdueChanged {
                account_id_hex: "ae".repeat(32),
                account_label: "dave".to_owned(),
            },
        ));
        unsafe {
            let MarmotEvent::KeyPackageRefreshOverdueChanged {
                account_id_hex,
                account_label,
            } = &*event
            else {
                panic!("unexpected event mirror");
            };
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_id_hex).to_str().unwrap(),
                "ae".repeat(32)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_label).to_str().unwrap(),
                "dave"
            );
            marmot_event_free(event);
        }
        assert_eq!(audit::live_allocations(), before);
    }

    #[test]
    fn relay_health_change_carries_only_its_account_and_frees_deeply() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let event = boxed(MarmotEvent::from(MarmotEventFfi::RelayHealthChanged {
            account_id_hex: "af".repeat(32),
            account_label: "erin".to_owned(),
        }));
        unsafe {
            let MarmotEvent::RelayHealthChanged {
                account_id_hex,
                account_label,
            } = &*event
            else {
                panic!("unexpected event mirror");
            };
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_id_hex).to_str().unwrap(),
                "af".repeat(32)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_label).to_str().unwrap(),
                "erin"
            );
            marmot_event_free(event);
        }
        assert_eq!(audit::live_allocations(), before);
    }

    #[test]
    fn sign_ins_change_carries_only_its_account_and_frees_deeply() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let event = boxed(MarmotEvent::from(
            MarmotEventFfi::UnrecognizedSignInsChanged {
                account_id_hex: "ae".repeat(32),
                account_label: "dana".to_owned(),
            },
        ));
        unsafe {
            let MarmotEvent::UnrecognizedSignInsChanged {
                account_id_hex,
                account_label,
            } = &*event
            else {
                panic!("unexpected event mirror");
            };
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_id_hex).to_str().unwrap(),
                "ae".repeat(32)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_label).to_str().unwrap(),
                "dana"
            );
            marmot_event_free(event);
        }
        assert_eq!(audit::live_allocations(), before);
    }

    #[test]
    fn compromise_warning_change_carries_only_its_account_and_frees_deeply() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let event = boxed(MarmotEvent::from(
            MarmotEventFfi::CompromiseWarningChanged {
                account_id_hex: "af".repeat(32),
                account_label: "dana".to_owned(),
            },
        ));
        unsafe {
            let MarmotEvent::CompromiseWarningChanged {
                account_id_hex,
                account_label,
            } = &*event
            else {
                panic!("unexpected event mirror");
            };
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_id_hex).to_str().unwrap(),
                "af".repeat(32)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_label).to_str().unwrap(),
                "dana"
            );
            marmot_event_free(event);
        }
        assert_eq!(audit::live_allocations(), before);
    }

    #[test]
    fn device_link_change_carries_only_its_account_and_frees_deeply() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let event = boxed(MarmotEvent::from(MarmotEventFfi::DeviceLinkChanged {
            account_id_hex: "ad".repeat(32),
            account_label: "carol".to_owned(),
        }));
        unsafe {
            let MarmotEvent::DeviceLinkChanged {
                account_id_hex,
                account_label,
            } = &*event
            else {
                panic!("unexpected event mirror");
            };
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_id_hex).to_str().unwrap(),
                "ad".repeat(32)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_label).to_str().unwrap(),
                "carol"
            );
            marmot_event_free(event);
        }
        assert_eq!(audit::live_allocations(), before);
    }

    #[test]
    fn device_link_activity_change_carries_only_its_account_and_frees_deeply() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let event = boxed(MarmotEvent::from(
            MarmotEventFfi::DeviceLinkActivityChanged {
                account_id_hex: "af".repeat(32),
                account_label: "erin".to_owned(),
            },
        ));
        unsafe {
            let MarmotEvent::DeviceLinkActivityChanged {
                account_id_hex,
                account_label,
            } = &*event
            else {
                panic!("unexpected event mirror");
            };
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_id_hex).to_str().unwrap(),
                "af".repeat(32)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_label).to_str().unwrap(),
                "erin"
            );
            marmot_event_free(event);
        }
        assert_eq!(audit::live_allocations(), before);
    }

    #[test]
    fn chat_history_imports_change_carries_only_its_account_and_frees_deeply() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let event = boxed(MarmotEvent::from(
            MarmotEventFfi::ChatHistoryImportsChanged {
                account_id_hex: "ae".repeat(32),
                account_label: "dave".to_owned(),
            },
        ));
        unsafe {
            let MarmotEvent::ChatHistoryImportsChanged {
                account_id_hex,
                account_label,
            } = &*event
            else {
                panic!("unexpected event mirror");
            };
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_id_hex).to_str().unwrap(),
                "ae".repeat(32)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_label).to_str().unwrap(),
                "dave"
            );
            marmot_event_free(event);
        }
        assert_eq!(audit::live_allocations(), before);
    }

    #[test]
    fn recovery_status_change_carries_only_its_account_and_frees_deeply() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let event = boxed(MarmotEvent::from(MarmotEventFfi::RecoveryStatusChanged {
            account_id_hex: "af".repeat(32),
            account_label: "erin".to_owned(),
        }));
        unsafe {
            let MarmotEvent::RecoveryStatusChanged {
                account_id_hex,
                account_label,
            } = &*event
            else {
                panic!("unexpected event mirror");
            };
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_id_hex).to_str().unwrap(),
                "af".repeat(32)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_label).to_str().unwrap(),
                "erin"
            );
            marmot_event_free(event);
        }
        assert_eq!(audit::live_allocations(), before);
    }

    #[test]
    fn native_membership_events_convert_and_free_deeply() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        for (index, event) in [
            GroupEventKindFfi::LocalGroupCopyTerminated { voluntary: true },
            GroupEventKindFfi::LocalGroupCopyRestored,
            GroupEventKindFfi::GroupMemberLeavesRemoved { epoch: 42 },
        ]
        .into_iter()
        .enumerate()
        {
            let event = boxed(MarmotEvent::from(MarmotEventFfi::GroupEvent {
                account_id_hex: "account".into(),
                account_label: "alice".into(),
                group_id_hex: "31".repeat(16),
                event,
            }));
            unsafe {
                let MarmotEvent::GroupEvent {
                    account_id_hex,
                    account_label,
                    group_id_hex,
                    event: kind,
                } = &*event
                else {
                    panic!("group event");
                };
                assert_eq!(
                    std::ffi::CStr::from_ptr(*account_id_hex).to_str().unwrap(),
                    "account"
                );
                assert_eq!(
                    std::ffi::CStr::from_ptr(*account_label).to_str().unwrap(),
                    "alice"
                );
                assert_eq!(
                    std::ffi::CStr::from_ptr(*group_id_hex).to_str().unwrap(),
                    "31".repeat(16)
                );
                assert!(matches!(
                    (index, kind),
                    (
                        0,
                        MarmotGroupEventKind::LocalGroupCopyTerminated { voluntary: true }
                    ) | (1, MarmotGroupEventKind::LocalGroupCopyRestored)
                        | (
                            2,
                            MarmotGroupEventKind::GroupMemberLeavesRemoved { epoch: 42 }
                        )
                ));
                marmot_event_free(event);
            }
            assert_eq!(audit::live_allocations(), before);
        }
    }
    #[test]
    fn a_group_change_not_delivered_names_its_commit_and_frees_deeply() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let event = boxed(MarmotEvent::from(MarmotEventFfi::GroupEvent {
            account_id_hex: "account".into(),
            account_label: "alice".into(),
            group_id_hex: "31".repeat(16),
            event: GroupEventKindFfi::GroupChangeNotDelivered {
                commit_id_hex: "43".repeat(32),
                intent_kind: "remove_members".into(),
                reason: "not_delivered".into(),
            },
        }));
        unsafe {
            let MarmotEvent::GroupEvent {
                event:
                    MarmotGroupEventKind::GroupChangeNotDelivered {
                        commit_id_hex,
                        intent_kind,
                        reason,
                    },
                ..
            } = &*event
            else {
                panic!("change not delivered");
            };
            let text = |value: *mut c_char| std::ffi::CStr::from_ptr(value).to_str().unwrap();
            assert_eq!(text(*commit_id_hex), "43".repeat(32));
            assert_eq!(text(*intent_kind), "remove_members");
            assert_eq!(text(*reason), "not_delivered");
            marmot_event_free(event);
        }
        assert_eq!(audit::live_allocations(), before);
    }
    #[test]
    fn a_queued_intent_refusal_names_an_oversized_event_and_frees_deeply() {
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        for (artifact, size_class) in [
            (
                Some(marmot_uniffi::OversizedArtifactFfi::Welcome),
                Some(marmot_uniffi::EventSizeClassFfi::From64To128Kib),
            ),
            (None, None),
        ] {
            let event = boxed(MarmotEvent::from(MarmotEventFfi::GroupEvent {
                account_id_hex: "account".into(),
                account_label: "alice".into(),
                group_id_hex: "31".repeat(16),
                event: GroupEventKindFfi::QueuedIntentRefused {
                    intent_id_hex: "42".repeat(32),
                    intent_kind: "invite".into(),
                    reason: "event_too_large".into(),
                    artifact,
                    size_class,
                },
            }));
            unsafe {
                let MarmotEvent::GroupEvent {
                    event:
                        MarmotGroupEventKind::QueuedIntentRefused {
                            artifact: c_artifact,
                            has_size_class,
                            size_class: c_size_class,
                            ..
                        },
                    ..
                } = &*event
                else {
                    panic!("queued intent refusal");
                };
                if artifact.is_some() {
                    assert_eq!(
                        std::ffi::CStr::from_ptr(*c_artifact).to_str().unwrap(),
                        "welcome"
                    );
                    assert!(*has_size_class);
                    assert!(matches!(c_size_class, MarmotEventSizeClass::From64To128Kib));
                } else {
                    assert!(c_artifact.is_null());
                    assert!(!*has_size_class);
                }
                marmot_event_free(event);
            }
            assert_eq!(audit::live_allocations(), before);
        }
    }
}
