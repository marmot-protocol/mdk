use crate::memory::{CFree, audit, boxed};
use crate::types::presentation::*;
use marmot_uniffi::conversions::{
    AvatarAcquisitionStateFfi, AvatarAssetFfi, AvatarAvailabilityFfi, ChatConversationKindFfi,
    ChatListAttachmentKindFfi, ChatListAvatarFfi, ChatListRowFfi, GroupLifecycleStateFfi,
    SelfMembershipFfi,
};
use marmot_uniffi::conversions::{
    ChatListDraftPreviewFfi, ChatListRowActionsFfi, ConversationPresentationFfi,
    PresentationResolutionFfi, PresentationSourceFfi, PresentationTextFfi, PresentationVersionFfi,
    PresentedChatListSnapshotFfi, PresentedChatListUpdateFfi, PresentedChatRowFfi,
    SelectedAvatarFfi, SelectedChatPreviewFfi,
};
fn image() -> ChatListAvatarFfi {
    ChatListAvatarFfi {
        image_hash_hex: "hash".into(),
        image_key_hex: "secret".into(),
        image_nonce_hex: "nonce".into(),
        image_upload_key_hex: "upload-secret".into(),
        media_type: Some("image/png".into()),
    }
}
#[test]
fn presented_results_deep_free_every_selected_variant() {
    let _guard = audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = audit::live_allocations();
    let variants = [
        (
            PresentationTextFfi::Literal {
                text: "Name".into(),
            },
            SelectedAvatarFfi::EncryptedGroupImage {
                image: image(),
                cache_key: "encrypted-cache".into(),
            },
        ),
        (
            PresentationTextFfi::UnnamedGroup {
                member_count: Some(3),
            },
            SelectedAvatarFfi::RemoteImage {
                url: "https://example.org/avatar".into(),
                cache_key: "remote-cache".into(),
            },
        ),
        (
            PresentationTextFfi::UnavailableConversation,
            SelectedAvatarFfi::Placeholder {
                stable_seed: "seed".into(),
                source: PresentationSourceFfi::UnknownFallback,
            },
        ),
    ];
    for (expected, (title, avatar)) in variants.into_iter().enumerate() {
        let presentation = ConversationPresentationFfi {
            title,
            avatar,
            title_source: PresentationSourceFfi::Group,
            avatar_source: PresentationSourceFfi::Group,
            peer_id: Some("peer".into()),
            resolution: PresentationResolutionFfi::LastKnown,
        };
        let row = row();
        let update = PresentedChatListUpdateFfi {
            subscription_generation: "generation".into(),
            sequence: 3,
            snapshot: PresentedChatListSnapshotFfi {
                rows: vec![PresentedChatRowFfi {
                    draft_version: None,
                    preview: SelectedChatPreviewFfi::Draft {
                        draft: ChatListDraftPreviewFfi {
                            text: "draft".into(),
                            text_truncated: true,
                            attachment_count: 2,
                            attachment_kind: Some(ChatListAttachmentKindFfi::Mixed),
                        },
                    },
                    actions: ChatListRowActionsFfi {
                        can_start_leave: true,
                        ..Default::default()
                    },
                    row,
                    presentation,
                    avatar_asset: Some(AvatarAssetFfi {
                        target: "target".into(),
                        reference: Some("ref".into()),
                        availability: AvatarAvailabilityFfi::Ready,
                        acquisition: Some(AvatarAcquisitionStateFfi::Idle),
                        content_revision: 1,
                        byte_count: 4,
                    }),
                }],
                presentation_version: PresentationVersionFfi {
                    account_store_epoch: vec![1; 16],
                    revision: 2,
                },
            },
        };
        let mirror: MarmotPresentedChatListUpdate = update.into();
        assert_eq!(mirror.sequence, 3);
        assert_eq!(mirror.snapshot.rows_len, 1);
        assert!(unsafe { (*mirror.snapshot.rows).draft_version.is_null() });
        let presentation = unsafe { &(*mirror.snapshot.rows).presentation };
        match (expected, &presentation.title, &presentation.avatar) {
            (
                0,
                MarmotPresentationText::Literal { text },
                MarmotSelectedAvatar::EncryptedGroupImage { image, cache_key },
            ) => {
                assert_eq!(
                    unsafe { std::ffi::CStr::from_ptr(*text) }.to_bytes(),
                    b"Name"
                );
                assert_eq!(
                    unsafe { std::ffi::CStr::from_ptr(*cache_key) }.to_bytes(),
                    b"encrypted-cache"
                );
                assert_eq!(
                    unsafe { std::ffi::CStr::from_ptr(image.image_hash_hex) }.to_bytes(),
                    b"hash"
                );
                assert_eq!(
                    unsafe { std::ffi::CStr::from_ptr(image.image_key_hex) }.to_bytes(),
                    b"secret"
                );
                assert_eq!(
                    unsafe { std::ffi::CStr::from_ptr(image.image_nonce_hex) }.to_bytes(),
                    b"nonce"
                );
                assert_eq!(
                    unsafe { std::ffi::CStr::from_ptr(image.image_upload_key_hex) }.to_bytes(),
                    b"upload-secret"
                );
                assert_eq!(
                    unsafe { std::ffi::CStr::from_ptr(image.media_type) }.to_bytes(),
                    b"image/png"
                );
            }
            (
                1,
                MarmotPresentationText::UnnamedGroup {
                    has_member_count,
                    member_count,
                },
                MarmotSelectedAvatar::RemoteImage { url, cache_key },
            ) => {
                assert!(*has_member_count);
                assert_eq!(*member_count, 3);
                assert_eq!(
                    unsafe { std::ffi::CStr::from_ptr(*url) }.to_bytes(),
                    b"https://example.org/avatar"
                );
                assert_eq!(
                    unsafe { std::ffi::CStr::from_ptr(*cache_key) }.to_bytes(),
                    b"remote-cache"
                );
            }
            (
                2,
                MarmotPresentationText::UnavailableConversation,
                MarmotSelectedAvatar::Placeholder {
                    stable_seed,
                    source,
                },
            ) => {
                assert_eq!(
                    unsafe { std::ffi::CStr::from_ptr(*stable_seed) }.to_bytes(),
                    b"seed"
                );
                assert_eq!(*source, MarmotPresentationSource::UnknownFallback);
            }
            _ => panic!("selected presentation tags do not match source row {expected}"),
        }
        assert_eq!(presentation.title_source, MarmotPresentationSource::Group);
        assert_eq!(presentation.avatar_source, MarmotPresentationSource::Group);
        assert_eq!(
            presentation.resolution,
            MarmotPresentationResolution::LastKnown
        );
        assert_eq!(
            unsafe { std::ffi::CStr::from_ptr(presentation.peer_id) }.to_bytes(),
            b"peer"
        );
        assert_eq!(
            mirror.snapshot.presentation_version.account_store_epoch_len,
            16
        );
        unsafe {
            marmot_presented_chat_list_update_free(boxed(mirror));
        }
    }
    unsafe {
        marmot_presented_chat_list_update_free(std::ptr::null_mut());
        marmot_presented_chat_row_free(std::ptr::null_mut());
        marmot_presented_chat_list_snapshot_free(std::ptr::null_mut());
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(audit::live_allocations(), before);
}
#[test]
fn chat_list_preview_variants_preserve_fields_and_free_owned_text() {
    let _guard = audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = audit::live_allocations();
    for (expected, preview) in [
        SelectedChatPreviewFfi::Draft {
            draft: ChatListDraftPreviewFfi {
                text: "draft 🦀".into(),
                text_truncated: true,
                attachment_count: 3,
                attachment_kind: Some(ChatListAttachmentKindFfi::Audio),
            },
        },
        SelectedChatPreviewFfi::Message,
        SelectedChatPreviewFfi::Invitation,
        SelectedChatPreviewFfi::Empty,
    ]
    .into_iter()
    .enumerate()
    {
        let mut mirror: MarmotSelectedChatPreview = preview.into();
        match (expected, &mirror) {
            (0, MarmotSelectedChatPreview::Draft { draft }) => {
                assert_eq!(
                    unsafe { std::ffi::CStr::from_ptr(draft.text) }
                        .to_str()
                        .unwrap(),
                    "draft 🦀"
                );
                assert!(draft.text_truncated && draft.has_attachment_kind);
                assert_eq!(draft.attachment_count, 3);
                assert!(matches!(
                    draft.attachment_kind,
                    crate::types::chat_list::MarmotChatListAttachmentKind::Audio
                ));
            }
            (1, MarmotSelectedChatPreview::Message)
            | (2, MarmotSelectedChatPreview::Invitation)
            | (3, MarmotSelectedChatPreview::Empty) => {}
            _ => panic!("preview tag does not match source row {expected}"),
        }
        unsafe {
            mirror.free_in_place();
        }
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(audit::live_allocations(), before);
}
fn row() -> ChatListRowFfi {
    ChatListRowFfi {
        group_id_hex: "fixture".into(),
        pinned: false,
        pinned_position: None,
        archived: false,
        pending_confirmation: false,
        lifecycle_state: GroupLifecycleStateFfi::Stable,
        disbanding: false,
        disband_request: None,
        title: "fixture".into(),
        group_name: "fixture".into(),
        avatar_url: None,
        avatar: Some(image()),
        last_message: None,
        unread_count: 0,
        has_unread: false,
        manually_marked_unread: false,
        unread_mention_count: 0,
        unread_mention: false,
        first_unread_message_id_hex: None,
        last_read_message_id_hex: None,
        last_read_timeline_at: None,
        conversation_created_at: 0,
        activity_sort_at: 0,
        updated_at: 0,
        self_membership: SelfMembershipFfi::Member,
        conversation_kind: ChatConversationKindFfi::Group,
        muted: false,
        muted_until_ms: None,
        leave_request_pending: false,
        leave_requested_at_ms: None,
        leave_blocked: false,
    }
}
