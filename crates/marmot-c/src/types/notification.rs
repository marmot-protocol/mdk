//! C mirrors of the notification pipeline conversions.

use super::sticker::MarmotStickerRef;
use marmot_uniffi::conversions::{
    BackgroundNotificationCollectionFfi, CursorPersistenceFfi, NotificationCollectionStatusFfi,
    NotificationSettingsFfi, NotificationSubscriptionEventFfi, NotificationTrafficClassFfi,
    NotificationTriggerFfi, NotificationUpdateFfi, NotificationUserFfi, NotificationWakeSourceFfi,
};

use crate::macros::{c_enum, c_mirror};
use crate::memory::CFree;

c_enum! {
    /// Whether a pass may ratchet the durable transport `since` floor.
    /// Caller-supplied to `marmot_client_new_with_cursor_persistence`.
    MarmotCursorPersistence from CursorPersistenceFfi {
        /// Advance the durable floor as events arrive (foreground apps).
        Advance,
        /// Ingest without moving the floor: a sub-second drain on cold
        /// sockets must not skip events it never received.
        Frozen,
    }
}

impl From<MarmotCursorPersistence> for CursorPersistenceFfi {
    fn from(value: MarmotCursorPersistence) -> Self {
        match value {
            MarmotCursorPersistence::Advance => Self::Advance,
            MarmotCursorPersistence::Frozen => Self::Frozen,
        }
    }
}

c_enum! {
    /// What woke the background collection.
    MarmotNotificationWakeSource from NotificationWakeSourceFfi {
        ApnsNse,
        FcmDataMessage,
        AndroidForegroundService,
        ManualCatchUp,
    }
}

impl From<MarmotNotificationWakeSource> for NotificationWakeSourceFfi {
    fn from(value: MarmotNotificationWakeSource) -> Self {
        match value {
            MarmotNotificationWakeSource::ApnsNse => Self::ApnsNse,
            MarmotNotificationWakeSource::FcmDataMessage => Self::FcmDataMessage,
            MarmotNotificationWakeSource::AndroidForegroundService => {
                Self::AndroidForegroundService
            }
            MarmotNotificationWakeSource::ManualCatchUp => Self::ManualCatchUp,
        }
    }
}

c_enum! {
    /// Outcome class of a background collection.
    MarmotNotificationCollectionStatus from NotificationCollectionStatusFfi {
        NewData,
        NoData,
        Failed,
    }
}

c_enum! {
    /// What kind of activity produced the notification.
    MarmotNotificationTrigger from NotificationTriggerFfi {
        NewMessage,
        GroupInvite,
        RemovedFromGroup,
        MadeAdmin,
        RemovedAsAdmin,
    }
}

c_enum! {
    /// Traffic class for host-side filtering.
    MarmotNotificationTrafficClass from NotificationTrafficClassFfi {
        Standard,
    }
}

c_mirror! {
    /// Per-account notification switches.
    MarmotNotificationSettings from NotificationSettingsFfi,
    free marmot_notification_settings_free {
        str account_ref,
        str account_id_hex,
        copy local_notifications_enabled: bool,
        copy native_push_enabled: bool,
    }
}

c_mirror! {
    /// Sender/receiver identity attached to a notification.
    MarmotNotificationUser from NotificationUserFfi {
        str account_id_hex,
        opt_str display_name,
        opt_str picture_url,
    }
}

c_mirror! {
    /// One local-notification update.
    MarmotNotificationUpdate from NotificationUpdateFfi,
    free marmot_notification_update_free {
        str notification_key,
        str conversation_key,
        copy trigger: MarmotNotificationTrigger,
        copy traffic_class: MarmotNotificationTrafficClass,
        str account_ref,
        str account_id_hex,
        str group_id_hex,
        opt_str group_name,
        copy is_dm: bool,
        copy is_mention: bool,
        opt_str message_id_hex,
        rec sender: MarmotNotificationUser,
        rec receiver: MarmotNotificationUser,
        opt_str preview_text,
        opt_rec sticker: MarmotStickerRef,
        opt_str reaction_emoji,
        opt_str reacted_to_preview,
        copy timestamp_ms: i64,
        copy is_from_self: bool,
    }
}

c_mirror! {
    /// Result of a wake-driven background collection pass.
    MarmotBackgroundNotificationCollection from BackgroundNotificationCollectionFfi,
    free marmot_background_notification_collection_free {
        copy status: MarmotNotificationCollectionStatus,
        vec notifications/notifications_len: MarmotNotificationUpdate,
        opt_str error,
    }
}

/// One resolved notification candidate or a marker for a fully resolved catch-up
/// pass. Match the exact `catch_up_id` returned by catch-up on the same runtime.
/// Keep a bounded wake timer in case the marker is withheld after incomplete
/// input or failed projection. Free with `marmot_notification_subscription_event_free`.
#[repr(C)]
pub enum MarmotNotificationSubscriptionEvent {
    Notification { update: MarmotNotificationUpdate },
    DrainedThrough { catch_up_id: u64 },
}

impl From<NotificationSubscriptionEventFfi> for MarmotNotificationSubscriptionEvent {
    fn from(value: NotificationSubscriptionEventFfi) -> Self {
        match value {
            NotificationSubscriptionEventFfi::Notification { update } => Self::Notification {
                update: update.into(),
            },
            NotificationSubscriptionEventFfi::DrainedThrough { catch_up_id } => {
                Self::DrainedThrough { catch_up_id }
            }
        }
    }
}

impl CFree for MarmotNotificationSubscriptionEvent {
    unsafe fn free_in_place(&mut self) {
        unsafe {
            match self {
                Self::Notification { update } => update.free_in_place(),
                Self::DrainedThrough { .. } => {}
            }
        }
    }
}

/// Free a notification subscription event returned by this library. NULL is a
/// no-op.
///
/// # Safety
/// `event` must be NULL or an unfreed pointer returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_notification_subscription_event_free(
    event: *mut MarmotNotificationSubscriptionEvent,
) {
    crate::memory::free_guard(|| unsafe { crate::memory::free_boxed(event) });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::boxed;

    #[test]
    fn notification_subscription_event_deep_frees_both_variants() {
        let _guard = crate::memory::audit::test_lock();
        #[cfg(feature = "alloc-audit")]
        let start = crate::memory::audit::live_allocations();

        let drained = MarmotNotificationSubscriptionEvent::from(
            NotificationSubscriptionEventFfi::DrainedThrough { catch_up_id: 9 },
        );
        assert!(matches!(
            drained,
            MarmotNotificationSubscriptionEvent::DrainedThrough { catch_up_id: 9 }
        ));
        unsafe { marmot_notification_subscription_event_free(boxed(drained)) };

        let candidate = MarmotNotificationSubscriptionEvent::from(
            NotificationSubscriptionEventFfi::Notification {
                update: NotificationUpdateFfi {
                    notification_key: "nk".into(),
                    conversation_key: "ck".into(),
                    trigger: NotificationTriggerFfi::NewMessage,
                    traffic_class: NotificationTrafficClassFfi::Standard,
                    account_ref: "alice".into(),
                    account_id_hex: "aa".repeat(32),
                    group_id_hex: "bb".repeat(16),
                    group_name: Some("Group".into()),
                    is_dm: false,
                    is_mention: false,
                    message_id_hex: Some("cc".repeat(32)),
                    sender: NotificationUserFfi {
                        account_id_hex: "dd".repeat(32),
                        display_name: Some("Sender".into()),
                        picture_url: None,
                    },
                    receiver: NotificationUserFfi {
                        account_id_hex: "aa".repeat(32),
                        display_name: Some("Alice".into()),
                        picture_url: None,
                    },
                    preview_text: Some("hello".into()),
                    sticker: None,
                    reaction_emoji: None,
                    reacted_to_preview: None,
                    timestamp_ms: 1_700_000_000_000,
                    is_from_self: false,
                },
            },
        );
        assert!(matches!(
            candidate,
            MarmotNotificationSubscriptionEvent::Notification { .. }
        ));
        unsafe { marmot_notification_subscription_event_free(boxed(candidate)) };

        #[cfg(feature = "alloc-audit")]
        assert_eq!(crate::memory::audit::live_allocations(), start);
    }
}
