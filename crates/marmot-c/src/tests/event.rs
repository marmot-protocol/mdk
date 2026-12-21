use crate::memory::{audit, boxed};
use crate::types::event::*;
use crate::types::group::MarmotEventSizeClass;
use marmot_uniffi::conversions::{GroupEventKindFfi, MarmotEventFfi};
use std::ffi::c_char;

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
    assert!(matches!(
        candidate,
        MarmotNotificationSubscriptionEvent::Notification { .. }
    ));
    unsafe { marmot_notification_subscription_event_free(boxed(candidate)) };

    assert_eq!(audit::live_allocations(), start);
}
