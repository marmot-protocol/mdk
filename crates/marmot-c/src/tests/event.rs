use crate::memory::{audit, boxed};
use crate::types::event::*;
use crate::types::group::MarmotEventSizeClass;
use marmot_uniffi::conversions::{GroupEventKindFfi, MarmotEventFfi};
use std::ffi::c_char;

macro_rules! assert_account_event {
    ($kind:ident, $id:literal, $label:literal) => {{
        let _lock = audit::test_lock();
        let before = audit::live_allocations();
        let event = boxed(MarmotEvent::from(MarmotEventFfi::$kind {
            account_id_hex: $id.repeat(32),
            account_label: $label.to_owned(),
        }));
        unsafe {
            let MarmotEvent::$kind {
                account_id_hex,
                account_label,
            } = &*event
            else {
                panic!("unexpected event mirror");
            };
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_id_hex).to_str().unwrap(),
                $id.repeat(32)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(*account_label).to_str().unwrap(),
                $label
            );
            marmot_event_free(event);
        }
        assert_eq!(audit::live_allocations(), before);
    }};
}

#[test]
fn history_notice_change_carries_only_its_account_and_frees_deeply() {
    assert_account_event!(HistoryNoticesChanged, "ad", "carol");
}

#[test]
fn linked_devices_change_carries_only_its_account_and_frees_deeply() {
    assert_account_event!(LinkedDevicesChanged, "ad", "carol");
}

#[test]
fn key_package_refresh_overdue_change_carries_only_its_account_and_frees_deeply() {
    assert_account_event!(KeyPackageRefreshOverdueChanged, "ae", "dave");
}

#[test]
fn relay_health_change_carries_only_its_account_and_frees_deeply() {
    assert_account_event!(RelayHealthChanged, "af", "erin");
}

#[test]
fn sign_ins_change_carries_only_its_account_and_frees_deeply() {
    assert_account_event!(UnrecognizedSignInsChanged, "ae", "dana");
}

#[test]
fn compromise_warning_change_carries_only_its_account_and_frees_deeply() {
    assert_account_event!(CompromiseWarningChanged, "af", "dana");
}

#[test]
fn device_link_change_carries_only_its_account_and_frees_deeply() {
    assert_account_event!(DeviceLinkChanged, "ad", "carol");
}

#[test]
fn chat_history_imports_change_carries_only_its_account_and_frees_deeply() {
    assert_account_event!(ChatHistoryImportsChanged, "ae", "dave");
}

#[test]
fn pending_post_link_sender_work_change_carries_only_its_account_and_frees_deeply() {
    assert_account_event!(PendingPostLinkSenderWorkChanged, "ad", "alice");
}

#[test]
fn recovery_status_change_carries_only_its_account_and_frees_deeply() {
    assert_account_event!(RecoveryStatusChanged, "af", "erin");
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

#[test]
fn device_link_activity_change_carries_only_its_account_and_frees_deeply() {
    assert_account_event!(DeviceLinkActivityChanged, "af", "erin");
}

#[test]
fn notification_subscription_event_deep_frees_both_variants() {
    use crate::commands::marmot_notification_subscription_event_free;
    use crate::types::notification::MarmotNotificationSubscriptionEvent;
    use marmot_uniffi::conversions::{
        NotificationSubscriptionEventFfi, NotificationTrafficClassFfi, NotificationTriggerFfi,
        NotificationUpdateFfi, NotificationUserFfi,
    };

    let _guard = audit::test_lock();
    let start = audit::live_allocations();

    let drained = MarmotNotificationSubscriptionEvent::from(
        NotificationSubscriptionEventFfi::DrainedThrough { catch_up_id: 9 },
    );
    assert!(matches!(
        drained,
        MarmotNotificationSubscriptionEvent::DrainedThrough { catch_up_id: 9 }
    ));
    unsafe { marmot_notification_subscription_event_free(boxed(drained)) };

    let candidate =
        MarmotNotificationSubscriptionEvent::from(NotificationSubscriptionEventFfi::Notification {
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
        });
    let MarmotNotificationSubscriptionEvent::Notification { update } = &candidate else {
        panic!("expected a notification, not a drain marker");
    };
    unsafe {
        for (field, expected) in [
            (update.notification_key, "nk"),
            (update.conversation_key, "ck"),
            (update.preview_text, "hello"),
            (update.sender.account_id_hex, &"dd".repeat(32)),
            (update.receiver.account_id_hex, &"aa".repeat(32)),
        ] {
            assert!(!field.is_null());
            assert_eq!(std::ffi::CStr::from_ptr(field).to_str(), Ok(expected));
        }
        assert_eq!(update.timestamp_ms, 1_700_000_000_000);
    }
    unsafe { marmot_notification_subscription_event_free(boxed(candidate)) };

    assert_eq!(audit::live_allocations(), start);
}
