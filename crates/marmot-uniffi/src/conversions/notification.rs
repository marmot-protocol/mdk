//! Notification settings, triggers, users, and update FFI conversions —
//! plus the wake-path cursor-persistence policy.

use crate::conversions::StickerRefFfi;
use marmot_app::{
    CursorPersistence, NotificationCollectionStatus, NotificationSettings,
    NotificationSubscriptionEvent, NotificationTrafficClass, NotificationTrigger,
    NotificationUpdate, NotificationUser, NotificationWakeSource,
};

/// Durable transport-cursor persistence policy, chosen at [`crate::Marmot`]
/// construction (`Marmot::new_with_cursor_persistence`).
///
/// `Frozen` is the wake-collection posture for runtimes with a sub-second
/// drain budget on cold sockets — the iOS NSE (one runtime per push around
/// `collect_notifications_after_wake`) and the notification reply/mark-read
/// action paths. A `Frozen` pass still ingests, decrypts, and projects
/// everything; it only cannot move the durable `since` floor, so a wake that
/// drained for a fraction of a second can never make events permanently
/// unfetchable. Worst case is bounded redelivery on the next `Advance`
/// catch-up, absorbed by seen-id dedup. Foreground app runtimes must keep the
/// default `Advance`. Full semantics: `marmot_app::CursorPersistence`.
#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum CursorPersistenceFfi {
    Advance,
    Frozen,
}

impl From<CursorPersistenceFfi> for CursorPersistence {
    fn from(value: CursorPersistenceFfi) -> Self {
        match value {
            CursorPersistenceFfi::Advance => Self::Advance,
            CursorPersistenceFfi::Frozen => Self::Frozen,
        }
    }
}

#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum NotificationWakeSourceFfi {
    ApnsNse,
    FcmDataMessage,
    AndroidForegroundService,
    ManualCatchUp,
}

impl From<NotificationWakeSourceFfi> for NotificationWakeSource {
    fn from(value: NotificationWakeSourceFfi) -> Self {
        match value {
            NotificationWakeSourceFfi::ApnsNse => Self::ApnsNse,
            NotificationWakeSourceFfi::FcmDataMessage => Self::FcmDataMessage,
            NotificationWakeSourceFfi::AndroidForegroundService => Self::AndroidForegroundService,
            NotificationWakeSourceFfi::ManualCatchUp => Self::ManualCatchUp,
        }
    }
}

#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum NotificationCollectionStatusFfi {
    NewData,
    NoData,
    Failed,
}

impl From<NotificationCollectionStatus> for NotificationCollectionStatusFfi {
    fn from(value: NotificationCollectionStatus) -> Self {
        match value {
            NotificationCollectionStatus::NewData => Self::NewData,
            NotificationCollectionStatus::NoData => Self::NoData,
            NotificationCollectionStatus::Failed => Self::Failed,
        }
    }
}

#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum NotificationTriggerFfi {
    NewMessage,
    GroupInvite,
    RemovedFromGroup,
    MadeAdmin,
    RemovedAsAdmin,
}

impl From<NotificationTrigger> for NotificationTriggerFfi {
    fn from(value: NotificationTrigger) -> Self {
        match value {
            NotificationTrigger::NewMessage => Self::NewMessage,
            NotificationTrigger::GroupInvite => Self::GroupInvite,
            NotificationTrigger::RemovedFromGroup => Self::RemovedFromGroup,
            NotificationTrigger::MadeAdmin => Self::MadeAdmin,
            NotificationTrigger::RemovedAsAdmin => Self::RemovedAsAdmin,
        }
    }
}

#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum NotificationTrafficClassFfi {
    /// Every notification. An agent item notifies only while a person is
    /// needed (a waiting approval or question) or when its turn failed.
    Standard,
}

impl From<NotificationTrafficClass> for NotificationTrafficClassFfi {
    fn from(value: NotificationTrafficClass) -> Self {
        match value {
            NotificationTrafficClass::Standard => Self::Standard,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct NotificationSettingsFfi {
    pub account_ref: String,
    pub account_id_hex: String,
    pub local_notifications_enabled: bool,
    pub native_push_enabled: bool,
}

impl From<NotificationSettings> for NotificationSettingsFfi {
    fn from(value: NotificationSettings) -> Self {
        Self {
            account_ref: value.account_ref,
            account_id_hex: value.account_id_hex,
            local_notifications_enabled: value.local_notifications_enabled,
            native_push_enabled: value.native_push_enabled,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct NotificationUserFfi {
    pub account_id_hex: String,
    pub display_name: Option<String>,
    pub picture_url: Option<String>,
}

impl From<NotificationUser> for NotificationUserFfi {
    fn from(value: NotificationUser) -> Self {
        Self {
            account_id_hex: value.account_id_hex,
            display_name: value.display_name,
            picture_url: value.picture_url,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct NotificationUpdateFfi {
    pub notification_key: String,
    pub conversation_key: String,
    pub trigger: NotificationTriggerFfi,
    pub traffic_class: NotificationTrafficClassFfi,
    pub account_ref: String,
    pub account_id_hex: String,
    pub group_id_hex: String,
    pub group_name: Option<String>,
    pub is_dm: bool,
    pub is_mention: bool,
    pub message_id_hex: Option<String>,
    pub sender: NotificationUserFfi,
    pub receiver: NotificationUserFfi,
    pub preview_text: Option<String>,
    pub sticker: Option<StickerRefFfi>,
    pub reaction_emoji: Option<String>,
    pub reacted_to_preview: Option<String>,
    pub timestamp_ms: i64,
    pub is_from_self: bool,
}

impl From<NotificationUpdate> for NotificationUpdateFfi {
    fn from(value: NotificationUpdate) -> Self {
        Self {
            notification_key: value.notification_key,
            conversation_key: value.conversation_key,
            trigger: value.trigger.into(),
            traffic_class: value.traffic_class.into(),
            account_ref: value.account_ref,
            account_id_hex: value.account_id_hex,
            group_id_hex: value.group_id_hex,
            group_name: value.group_name,
            is_dm: value.is_dm,
            is_mention: value.is_mention,
            message_id_hex: value.message_id_hex,
            sender: value.sender.into(),
            receiver: value.receiver.into(),
            preview_text: value.preview_text,
            sticker: value.sticker.map(Into::into),
            reaction_emoji: value.reaction_emoji,
            reacted_to_preview: value.reacted_to_preview,
            timestamp_ms: value.timestamp_ms,
            is_from_self: value.is_from_self,
        }
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "UniFFI enums cross the FFI by value; boxing changes the binding shape"
)]
#[derive(Clone, Debug, uniffi::Enum)]
pub enum NotificationSubscriptionEventFfi {
    Notification { update: NotificationUpdateFfi },
    DrainedThrough { catch_up_id: u64 },
}

impl From<NotificationSubscriptionEvent> for NotificationSubscriptionEventFfi {
    fn from(value: NotificationSubscriptionEvent) -> Self {
        match value {
            NotificationSubscriptionEvent::Notification(update) => Self::Notification {
                update: (*update).into(),
            },
            NotificationSubscriptionEvent::DrainedThrough { catch_up_id } => {
                Self::DrainedThrough { catch_up_id }
            }
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct BackgroundNotificationCollectionFfi {
    pub status: NotificationCollectionStatusFfi,
    pub notifications: Vec<NotificationUpdateFfi>,
    pub error: Option<String>,
}

impl From<marmot_app::BackgroundNotificationCollection> for BackgroundNotificationCollectionFfi {
    fn from(value: marmot_app::BackgroundNotificationCollection) -> Self {
        Self {
            status: value.status.into(),
            notifications: value.notifications.into_iter().map(Into::into).collect(),
            error: value.error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::discriminant;

    #[test]
    fn host_wake_source_choices_preserve_native_variants() {
        for (ffi, expected) in [
            (
                NotificationWakeSourceFfi::ApnsNse,
                NotificationWakeSource::ApnsNse,
            ),
            (
                NotificationWakeSourceFfi::FcmDataMessage,
                NotificationWakeSource::FcmDataMessage,
            ),
            (
                NotificationWakeSourceFfi::AndroidForegroundService,
                NotificationWakeSource::AndroidForegroundService,
            ),
            (
                NotificationWakeSourceFfi::ManualCatchUp,
                NotificationWakeSource::ManualCatchUp,
            ),
        ] {
            assert_eq!(NotificationWakeSource::from(ffi), expected);
        }
    }

    #[test]
    fn native_collection_status_trigger_and_traffic_choices_stay_distinct() {
        for (native, expected) in [
            (
                NotificationCollectionStatus::NewData,
                NotificationCollectionStatusFfi::NewData,
            ),
            (
                NotificationCollectionStatus::NoData,
                NotificationCollectionStatusFfi::NoData,
            ),
            (
                NotificationCollectionStatus::Failed,
                NotificationCollectionStatusFfi::Failed,
            ),
        ] {
            let actual: NotificationCollectionStatusFfi = native.into();
            assert_eq!(discriminant(&actual), discriminant(&expected));
        }
        for (native, expected) in [
            (
                NotificationTrigger::NewMessage,
                NotificationTriggerFfi::NewMessage,
            ),
            (
                NotificationTrigger::GroupInvite,
                NotificationTriggerFfi::GroupInvite,
            ),
            (
                NotificationTrigger::RemovedFromGroup,
                NotificationTriggerFfi::RemovedFromGroup,
            ),
            (
                NotificationTrigger::MadeAdmin,
                NotificationTriggerFfi::MadeAdmin,
            ),
            (
                NotificationTrigger::RemovedAsAdmin,
                NotificationTriggerFfi::RemovedAsAdmin,
            ),
        ] {
            let actual: NotificationTriggerFfi = native.into();
            assert_eq!(discriminant(&actual), discriminant(&expected));
        }
        let actual: NotificationTrafficClassFfi = NotificationTrafficClass::Standard.into();
        assert_eq!(
            discriminant(&actual),
            discriminant(&NotificationTrafficClassFfi::Standard)
        );
    }
}
