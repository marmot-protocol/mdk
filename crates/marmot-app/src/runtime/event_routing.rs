//! Pure classification/routing helpers over [`MarmotAppEvent`] used by the
//! subscription fan-out tasks.

use cgka_traits::GroupId;
use cgka_traits::engine::GroupEvent;

use super::{ChatListUpdateTrigger, MarmotAppEvent, RuntimeMessageUpdate, RuntimeProjectionUpdate};
use crate::TimelineMessageQuery;

pub(crate) fn runtime_message_update_from_event(
    event: MarmotAppEvent,
) -> Option<RuntimeMessageUpdate> {
    match event {
        MarmotAppEvent::MessageReceived(message) => Some(RuntimeMessageUpdate::Message(message)),
        MarmotAppEvent::GroupJoined { .. }
        | MarmotAppEvent::GroupStateUpdated { .. }
        | MarmotAppEvent::ProjectionUpdated(_)
        | MarmotAppEvent::GroupEvent(_)
        | MarmotAppEvent::WelcomeDeliveryPending { .. }
        | MarmotAppEvent::InviteDeliveryChanged { .. }
        | MarmotAppEvent::EpochStallEscalated { .. }
        | MarmotAppEvent::GroupChangeSuperseded { .. }
        | MarmotAppEvent::HistoryNoticesChanged { .. }
        | MarmotAppEvent::RecoveryStatusChanged { .. }
        | MarmotAppEvent::LinkedDevicesChanged { .. }
        | MarmotAppEvent::KeyPackageRefreshOverdueChanged { .. }
        | MarmotAppEvent::RelayHealthChanged { .. }
        | MarmotAppEvent::UnrecognizedSignInsChanged { .. }
        | MarmotAppEvent::CompromiseWarningChanged { .. }
        | MarmotAppEvent::PeerPqKeyAlertsChanged { .. }
        | MarmotAppEvent::PendingExternalTreeInvitesChanged { .. }
        | MarmotAppEvent::DeviceLinkChanged { .. }
        | MarmotAppEvent::DeviceLinkActivityChanged { .. }
        | MarmotAppEvent::ChatHistoryImportsChanged { .. }
        | MarmotAppEvent::DeviceUnlinked { .. }
        | MarmotAppEvent::AccountError(_) => None,
    }
}

pub(crate) fn projection_update_from_event(
    event: &MarmotAppEvent,
) -> Option<&RuntimeProjectionUpdate> {
    match event {
        MarmotAppEvent::ProjectionUpdated(update) => Some(update),
        MarmotAppEvent::GroupJoined { .. }
        | MarmotAppEvent::GroupStateUpdated { .. }
        | MarmotAppEvent::MessageReceived(_)
        | MarmotAppEvent::GroupEvent(_)
        | MarmotAppEvent::WelcomeDeliveryPending { .. }
        | MarmotAppEvent::InviteDeliveryChanged { .. }
        | MarmotAppEvent::EpochStallEscalated { .. }
        | MarmotAppEvent::GroupChangeSuperseded { .. }
        | MarmotAppEvent::HistoryNoticesChanged { .. }
        | MarmotAppEvent::RecoveryStatusChanged { .. }
        | MarmotAppEvent::LinkedDevicesChanged { .. }
        | MarmotAppEvent::KeyPackageRefreshOverdueChanged { .. }
        | MarmotAppEvent::RelayHealthChanged { .. }
        | MarmotAppEvent::UnrecognizedSignInsChanged { .. }
        | MarmotAppEvent::CompromiseWarningChanged { .. }
        | MarmotAppEvent::PeerPqKeyAlertsChanged { .. }
        | MarmotAppEvent::PendingExternalTreeInvitesChanged { .. }
        | MarmotAppEvent::DeviceLinkChanged { .. }
        | MarmotAppEvent::DeviceLinkActivityChanged { .. }
        | MarmotAppEvent::ChatHistoryImportsChanged { .. }
        | MarmotAppEvent::DeviceUnlinked { .. }
        | MarmotAppEvent::AccountError(_) => None,
    }
}

pub(crate) fn projection_update_matches_query(
    update: &RuntimeProjectionUpdate,
    account_id_hex: &str,
    group_id_hex: Option<&str>,
) -> bool {
    update.account_id_hex == account_id_hex
        && group_id_hex.is_none_or(|wanted| update.update.group_id_hex == wanted)
        && (!update.update.timeline_messages.is_empty()
            || !update.update.timeline_changes.is_empty())
}

pub(crate) fn timeline_query_can_apply_projection_delta(query: &TimelineMessageQuery) -> bool {
    query
        .search
        .as_ref()
        .is_none_or(|search| search.trim().is_empty())
        && query.sender.is_none()
        && query.since.is_none()
        && query.until.is_none()
        && query.attachment_type == crate::TimelineAttachmentType::Any
        && !query.search_wall_clock
        && query.pagination.before.is_none()
        && query.pagination.before_message_id.is_none()
        && query.pagination.after.is_none()
        && query.pagination.after_message_id.is_none()
}

pub(crate) fn runtime_group_event_route(event: &MarmotAppEvent) -> Option<(&str, &GroupId)> {
    match event {
        MarmotAppEvent::GroupJoined {
            account_id_hex,
            group_id,
            ..
        }
        | MarmotAppEvent::GroupStateUpdated {
            account_id_hex,
            group_id,
            ..
        } => Some((account_id_hex, group_id)),
        MarmotAppEvent::GroupEvent(group_event) => match &group_event.event {
            GroupEvent::MessageReceived { .. } | GroupEvent::AppMessageInvalidated { .. } => None,
            event => Some((&group_event.account_id_hex, group_id_from_event(event))),
        },
        MarmotAppEvent::ProjectionUpdated(_)
        | MarmotAppEvent::MessageReceived(_)
        | MarmotAppEvent::WelcomeDeliveryPending { .. }
        | MarmotAppEvent::InviteDeliveryChanged { .. }
        | MarmotAppEvent::EpochStallEscalated { .. }
        | MarmotAppEvent::GroupChangeSuperseded { .. }
        | MarmotAppEvent::HistoryNoticesChanged { .. }
        | MarmotAppEvent::RecoveryStatusChanged { .. }
        | MarmotAppEvent::LinkedDevicesChanged { .. }
        | MarmotAppEvent::KeyPackageRefreshOverdueChanged { .. }
        | MarmotAppEvent::RelayHealthChanged { .. }
        | MarmotAppEvent::UnrecognizedSignInsChanged { .. }
        | MarmotAppEvent::CompromiseWarningChanged { .. }
        | MarmotAppEvent::PeerPqKeyAlertsChanged { .. }
        | MarmotAppEvent::PendingExternalTreeInvitesChanged { .. }
        | MarmotAppEvent::DeviceLinkChanged { .. }
        | MarmotAppEvent::DeviceLinkActivityChanged { .. }
        | MarmotAppEvent::ChatHistoryImportsChanged { .. }
        | MarmotAppEvent::DeviceUnlinked { .. }
        | MarmotAppEvent::AccountError(_) => None,
    }
}

pub(crate) fn chat_list_event_route(event: &MarmotAppEvent) -> Option<(&str, &GroupId)> {
    match event {
        MarmotAppEvent::GroupJoined {
            account_id_hex,
            group_id,
            ..
        }
        | MarmotAppEvent::GroupStateUpdated {
            account_id_hex,
            group_id,
            ..
        } => Some((account_id_hex, group_id)),
        MarmotAppEvent::GroupEvent(group_event) => match &group_event.event {
            GroupEvent::MessageReceived { .. } | GroupEvent::AppMessageInvalidated { .. } => None,
            event => Some((&group_event.account_id_hex, group_id_from_event(event))),
        },
        MarmotAppEvent::ProjectionUpdated(_)
        | MarmotAppEvent::MessageReceived(_)
        | MarmotAppEvent::WelcomeDeliveryPending { .. }
        | MarmotAppEvent::InviteDeliveryChanged { .. }
        | MarmotAppEvent::EpochStallEscalated { .. }
        | MarmotAppEvent::GroupChangeSuperseded { .. }
        | MarmotAppEvent::HistoryNoticesChanged { .. }
        | MarmotAppEvent::RecoveryStatusChanged { .. }
        | MarmotAppEvent::LinkedDevicesChanged { .. }
        | MarmotAppEvent::KeyPackageRefreshOverdueChanged { .. }
        | MarmotAppEvent::RelayHealthChanged { .. }
        | MarmotAppEvent::UnrecognizedSignInsChanged { .. }
        | MarmotAppEvent::CompromiseWarningChanged { .. }
        | MarmotAppEvent::PeerPqKeyAlertsChanged { .. }
        | MarmotAppEvent::PendingExternalTreeInvitesChanged { .. }
        | MarmotAppEvent::DeviceLinkChanged { .. }
        | MarmotAppEvent::DeviceLinkActivityChanged { .. }
        | MarmotAppEvent::ChatHistoryImportsChanged { .. }
        | MarmotAppEvent::DeviceUnlinked { .. }
        | MarmotAppEvent::AccountError(_) => None,
    }
}

pub(crate) fn chat_list_trigger_from_event(event: &MarmotAppEvent) -> ChatListUpdateTrigger {
    match event {
        MarmotAppEvent::GroupJoined { .. } => ChatListUpdateTrigger::NewGroup,
        MarmotAppEvent::GroupStateUpdated { .. } => ChatListUpdateTrigger::MembershipChanged,
        MarmotAppEvent::GroupEvent(group_event) => match &group_event.event {
            GroupEvent::GroupCreated { .. } | GroupEvent::GroupJoined { .. } => {
                ChatListUpdateTrigger::NewGroup
            }
            GroupEvent::LocalGroupCopyTerminated { .. }
            | GroupEvent::LocalGroupCopyRestored { .. }
            | GroupEvent::GroupMemberLeavesRemoved { .. }
            | GroupEvent::GroupStateChanged { .. }
            | GroupEvent::EpochChanged { .. }
            | GroupEvent::CommitRolledBack { .. }
            | GroupEvent::GroupStateInvalidated { .. }
            | GroupEvent::GroupStateRevalidated { .. }
            | GroupEvent::GroupUnrecoverable { .. }
            | GroupEvent::PendingCommitRecovered { .. }
            | GroupEvent::GroupHydrationQuarantined { .. }
            | GroupEvent::GroupHydrationRecovered { .. } => {
                ChatListUpdateTrigger::MembershipChanged
            }
            GroupEvent::MessageReceived { .. }
            | GroupEvent::AppMessageInvalidated { .. }
            | GroupEvent::TransportObjectResourceRefused { .. }
            | GroupEvent::QueuedIntentRefused { .. }
            | GroupEvent::GroupChangeNotDelivered { .. } => ChatListUpdateTrigger::SnapshotRefresh,
        },
        MarmotAppEvent::ProjectionUpdated(update) => update.update.chat_list_trigger,
        MarmotAppEvent::MessageReceived(_)
        | MarmotAppEvent::WelcomeDeliveryPending { .. }
        | MarmotAppEvent::InviteDeliveryChanged { .. }
        // A stalled group's escalation reports a repair need, not a state
        // change: the chat list has nothing new to show for it.
        | MarmotAppEvent::EpochStallEscalated { .. }
        | MarmotAppEvent::GroupChangeSuperseded { .. }
        | MarmotAppEvent::HistoryNoticesChanged { .. }
        | MarmotAppEvent::RecoveryStatusChanged { .. }
        | MarmotAppEvent::LinkedDevicesChanged { .. }
        | MarmotAppEvent::KeyPackageRefreshOverdueChanged { .. }
        | MarmotAppEvent::RelayHealthChanged { .. }
        | MarmotAppEvent::UnrecognizedSignInsChanged { .. }
        | MarmotAppEvent::CompromiseWarningChanged { .. }
        | MarmotAppEvent::PeerPqKeyAlertsChanged { .. }
        | MarmotAppEvent::PendingExternalTreeInvitesChanged { .. }
        | MarmotAppEvent::DeviceLinkChanged { .. }
        | MarmotAppEvent::DeviceLinkActivityChanged { .. }
        | MarmotAppEvent::ChatHistoryImportsChanged { .. }
        | MarmotAppEvent::DeviceUnlinked { .. }
        | MarmotAppEvent::AccountError(_) => ChatListUpdateTrigger::SnapshotRefresh,
    }
}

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
