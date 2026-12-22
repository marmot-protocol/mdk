use crate::CEnum;
use crate::memory::CFree;
use crate::memory::boxed;
use crate::types::chat_list::*;
use marmot_uniffi::conversions::{
    ChatListMessageDeliveryStateFfi, ChatListMessagePreviewFfi, ChatNotificationModeFfi,
    ChatNotificationSettingsFfi, ChatPinStateFfi,
};

#[test]
fn chat_preview_retention_preserves_optional_values_and_deep_frees() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();
    for (retention_seconds, retention_expires_at) in [
        (None, None),
        (Some(0), None),
        (Some(300), Some(310)),
        (Some(300), None),
    ] {
        let mut mirror: MarmotChatListMessagePreview = ChatListMessagePreviewFfi {
            group_system: None,
            message_id_hex: "message".to_owned(),
            sender: "sender".to_owned(),
            sender_display_name: None,
            plaintext: "hello".to_owned(),
            content_tokens: marmot_uniffi::MarkdownDocumentFfi::default(),
            sticker: None,
            kind: 9,
            timeline_at: 999,
            retention_seconds,
            retention_expires_at,
            deleted: false,
            deletion_source: Default::default(),
            attachment_kind: None,
            attachment_count: 0,
            delivery_state: ChatListMessageDeliveryStateFfi::NotApplicable,
        }
        .into();
        assert_eq!(mirror.has_retention_seconds, retention_seconds.is_some());
        assert_eq!(
            mirror.retention_seconds,
            retention_seconds.unwrap_or_default()
        );
        assert_eq!(
            mirror.has_retention_expires_at,
            retention_expires_at.is_some()
        );
        assert_eq!(
            mirror.retention_expires_at,
            retention_expires_at.unwrap_or_default()
        );
        unsafe { mirror.free_in_place() };
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

#[test]
fn system_preview_deep_free_preserves_provenance_and_subject() {
    use marmot_uniffi::MarkdownDocumentFfi;
    use marmot_uniffi::conversions::{GroupSystemEventFfi, GroupSystemEventProvenanceFfi};
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();
    let mut mirror: MarmotChatListMessagePreview = ChatListMessagePreviewFfi {
        group_system: Some(GroupSystemEventFfi {
            provenance: GroupSystemEventProvenanceFfi::AuthenticatedGroupState,
            actor_display_name: Some("Actor".into()),
            subject_display_name: Some("Subject".into()),
            system_type: "member_added".into(),
            text: "Member added".into(),
            actor_account_id_hex: Some("actor".into()),
            subject_account_id_hex: Some("subject".into()),
            name: None,
            old_name: None,
            old_retention_seconds: None,
            new_retention_seconds: None,
        }),
        message_id_hex: "selected".into(),
        sender: "actor".into(),
        sender_display_name: None,
        plaintext: "raw".into(),
        content_tokens: MarkdownDocumentFfi::default(),
        sticker: None,
        kind: 1210,
        timeline_at: 50,
        retention_seconds: None,
        retention_expires_at: None,
        deleted: false,
        deletion_source: Default::default(),
        attachment_kind: None,
        attachment_count: 0,
        delivery_state: ChatListMessageDeliveryStateFfi::NotApplicable,
    }
    .into();
    unsafe {
        assert!(matches!(
            (*mirror.group_system).provenance,
            crate::types::timeline::MarmotGroupSystemEventProvenance::AuthenticatedGroupState
        ));
        assert_eq!(
            std::ffi::CStr::from_ptr((*mirror.group_system).subject_account_id_hex)
                .to_str()
                .unwrap(),
            "subject"
        );
        mirror.free_in_place();
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

#[test]
fn pin_state_deep_roundtrip() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();

    let mirror: MarmotChatPinState = ChatPinStateFfi {
        ordered_group_ids: vec!["aabb".into(), "ccdd".into()],
    }
    .into();
    assert_eq!(mirror.ordered_group_ids_len, 2);
    assert!(!mirror.ordered_group_ids.is_null());
    unsafe {
        for (index, expected) in [c"aabb", c"ccdd"].into_iter().enumerate() {
            let id = *mirror.ordered_group_ids.add(index);
            assert!(!id.is_null());
            assert_eq!(std::ffi::CStr::from_ptr(id), expected);
        }
    }

    unsafe { marmot_chat_pin_state_free(boxed(mirror)) };
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

#[test]
fn notification_settings_carry_the_timed_mute_flag() {
    let _guard = crate::memory::audit::test_lock();

    let indefinite: MarmotChatNotificationSettings = ChatNotificationSettingsFfi {
        account_ref: "npub1".into(),
        account_id_hex: "00".into(),
        group_id_hex: "aabb".into(),
        muted: true,
        muted_until_ms: None,
        updated_at_ms: 7,
        mode: ChatNotificationModeFfi::DirectMentionsOnly,
    }
    .into();
    assert!(indefinite.muted && !indefinite.has_muted_until_ms);
    assert_eq!(
        indefinite.mode,
        MarmotChatNotificationMode::DirectMentionsOnly
    );
    assert_eq!(indefinite.muted_until_ms, 0);
    unsafe { marmot_chat_notification_settings_free(boxed(indefinite)) };

    let timed: MarmotChatNotificationSettings = ChatNotificationSettingsFfi {
        account_ref: "npub1".into(),
        account_id_hex: "00".into(),
        group_id_hex: "aabb".into(),
        muted: true,
        muted_until_ms: Some(1_700_000_000_000),
        updated_at_ms: 7,
        mode: ChatNotificationModeFfi::All,
    }
    .into();
    assert!(timed.has_muted_until_ms);
    assert_eq!(timed.mode, MarmotChatNotificationMode::All);
    assert_eq!(timed.muted_until_ms, 1_700_000_000_000);
    unsafe { marmot_chat_notification_settings_free(boxed(timed)) };
}

#[test]
fn notification_mode_round_trips_and_rejects_out_of_range() {
    for (tag, mode, ffi_mode) in [
        (
            0,
            MarmotChatNotificationMode::All,
            ChatNotificationModeFfi::All,
        ),
        (
            1,
            MarmotChatNotificationMode::DirectMentionsOnly,
            ChatNotificationModeFfi::DirectMentionsOnly,
        ),
    ] {
        assert_eq!(MarmotChatNotificationMode::from_c(tag), Ok(mode));
        assert_eq!(ChatNotificationModeFfi::from(mode), ffi_mode);
        assert_eq!(MarmotChatNotificationMode::from(ffi_mode), mode);
    }
    assert_eq!(
        MarmotChatNotificationMode::from_c(2),
        Err(crate::MarmotStatus::InvalidArgument)
    );
}
