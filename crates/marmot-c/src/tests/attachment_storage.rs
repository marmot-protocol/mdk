use crate::MarmotStatus;
use crate::attachment_storage::*;
use crate::memory::{audit, boxed};
use marmot_uniffi::conversions::*;
use std::ptr;

#[test]
fn body_removal_page_owns_fields() {
    let _guard = audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = audit::live_allocations();
    let states = [
        AttachmentBodyRemovalStateFfi::CleanedBySetting,
        AttachmentBodyRemovalStateFfi::Removed,
        AttachmentBodyRemovalStateFfi::CompletedUnretained,
        AttachmentBodyRemovalStateFfi::Unavailable,
    ];
    let page: MarmotAttachmentBodyRemovalPage = AttachmentBodyRemovalPageFfi {
        removals: states
            .into_iter()
            .map(|state| AttachmentBodyRemovalFfi {
                group_id_hex: "ab".repeat(16),
                message_id_hex: "cd".repeat(32),
                source_message_id_hex: "ef".repeat(32),
                attachment_index: 7,
                state,
            })
            .collect(),
        next_cursor: "durable-cursor".into(),
        reset_required: false,
        has_more: true,
    }
    .into();
    assert_eq!(page.removals_len, 4);
    assert!(!page.reset_required && page.has_more);
    assert_eq!(
        format!("{page:?}"),
        "MarmotAttachmentBodyRemovalPage { removal_count: 4, reset_required: false, has_more: true, .. }"
    );
    unsafe {
        assert_eq!(
            std::ffi::CStr::from_ptr(page.next_cursor).to_str().unwrap(),
            "durable-cursor"
        );
        for (index, removal) in std::slice::from_raw_parts(page.removals, page.removals_len)
            .iter()
            .enumerate()
        {
            assert_eq!(removal.state as u32, index as u32);
            assert_eq!(
                std::ffi::CStr::from_ptr(removal.group_id_hex)
                    .to_str()
                    .unwrap(),
                "ab".repeat(16)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(removal.message_id_hex)
                    .to_str()
                    .unwrap(),
                "cd".repeat(32)
            );
            assert_eq!(
                std::ffi::CStr::from_ptr(removal.source_message_id_hex)
                    .to_str()
                    .unwrap(),
                "ef".repeat(32)
            );
            assert_eq!(removal.attachment_index, 7);
            assert_eq!(
                format!("{removal:?}"),
                format!(
                    "MarmotAttachmentBodyRemoval {{ state: {:?}, .. }}",
                    removal.state
                )
            );
        }
        marmot_body_removal_page_free(boxed(page));
        let reset: MarmotAttachmentBodyRemovalPage = AttachmentBodyRemovalPageFfi {
            removals: Vec::new(),
            next_cursor: "captured-high-water".into(),
            reset_required: true,
            has_more: false,
        }
        .into();
        assert!(reset.removals.is_null());
        assert_eq!(reset.removals_len, 0);
        assert!(reset.reset_required && !reset.has_more);
        assert_eq!(
            std::ffi::CStr::from_ptr(reset.next_cursor)
                .to_str()
                .unwrap(),
            "captured-high-water"
        );
        marmot_body_removal_page_free(boxed(reset));
        marmot_body_removal_page_free(ptr::null_mut());
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(audit::live_allocations(), before);
}

/// NULL inputs are refused before any work; pages and their borrowed
/// cursors deep-free; a live client reads an empty account.
#[test]
fn attachment_storage_c_validates_frees_and_reads() {
    let _guard = audit::test_lock();
    keyring_core::set_default_store(keyring_core::mock::Store::new().unwrap());
    unsafe {
        let mut usage = ptr::dangling_mut();
        assert_eq!(
            marmot_attachment_storage_usage(ptr::null(), ptr::null(), &mut usage),
            MarmotStatus::NullPointer
        );
        assert!(usage.is_null());
        let mut removed = 7u64;
        assert_eq!(
            marmot_remove_chat_attachments(ptr::null(), ptr::null(), ptr::null(), &mut removed),
            MarmotStatus::NullPointer
        );
        let page: MarmotChatStoragePage = ChatStoragePageFfi {
            chats: vec![ChatAttachmentUsageFfi {
                group_id_hex: "ab".repeat(16),
                bytes: 9,
                attachment_count: 1,
            }],
            next_cursor: None,
        }
        .into();
        assert_eq!(page.chats_len, 1);
        assert!(page.next_cursor.is_null());
        marmot_chat_storage_page_free(boxed(page));
        #[cfg(feature = "alloc-audit")]
        let before = audit::live_allocations();
        let attachments: MarmotRetainedAttachmentsPage = RetainedAttachmentsPageFfi {
            attachments: vec![RetainedAttachmentSummaryFfi {
                group_id_hex: "ab".repeat(16),
                target: AttachmentLocalTargetFfi {
                    message_id_hex: "aa".repeat(32),
                    source_message_id_hex: "bb".repeat(32),
                    attachment_index: 2,
                },
                byte_count: 7,
                media_type: "image/png".into(),
                file_name: "photo.png".into(),
                received_at: 5,
            }],
            next_cursor: None,
        }
        .into();
        assert_eq!(attachments.attachments_len, 1);
        let summary = attachments.attachments.as_ref().unwrap();
        assert_eq!(summary.attachment_index, 2);
        assert_eq!(
            std::ffi::CStr::from_ptr(summary.message_id_hex).to_bytes(),
            b"aa".repeat(32)
        );
        assert_eq!(
            std::ffi::CStr::from_ptr(summary.source_message_id_hex).to_bytes(),
            b"bb".repeat(32)
        );
        marmot_retained_attachments_page_free(boxed(attachments));
        #[cfg(feature = "alloc-audit")]
        assert_eq!(audit::live_allocations(), before);
        marmot_chat_storage_page_free(ptr::null_mut());
        marmot_retained_attachments_page_free(ptr::null_mut());
        marmot_attachment_storage_usage_free(ptr::null_mut());

        let home = tempfile::tempdir().unwrap();
        let root = std::ffi::CString::new(home.path().to_str().unwrap()).unwrap();
        let relays = [c"wss://relay.example".as_ptr()];
        let mut client = ptr::null_mut();
        assert_eq!(
            crate::marmot_client_new(
                root.as_ptr(),
                relays.as_ptr(),
                1,
                crate::deployment::OwnedDeployment::white_noise().as_ptr(),
                &mut client,
            ),
            MarmotStatus::Ok
        );
        let invalid_utf8 = [0xffu8, 0];
        assert_eq!(
            marmot_remove_attachments_older_than(
                client,
                invalid_utf8.as_ptr().cast(),
                1,
                ptr::null(),
                ptr::null_mut()
            ),
            MarmotStatus::NullPointer
        );
        assert_eq!(
            marmot_attachment_storage_usage(client, c"absent".as_ptr(), &mut usage),
            MarmotStatus::UnknownAccount,
            "an unknown account is an error"
        );
        assert!(usage.is_null());
        let mut removed = 9u64;
        assert_eq!(
            marmot_remove_chat_attachments(
                client,
                c"absent".as_ptr(),
                c"abababababababababababababababab".as_ptr(),
                &mut removed
            ),
            MarmotStatus::UnknownAccount
        );
        assert_eq!(removed, 0, "a failed call clears a stale count");
        removed = 9;
        assert_eq!(
            marmot_remove_attachments_older_than(
                client,
                c"absent".as_ptr(),
                1,
                ptr::null(),
                &mut removed
            ),
            MarmotStatus::UnknownAccount
        );
        assert_eq!(removed, 0);
        let mut keep = 9u32;
        assert_eq!(
            marmot_attachment_keep_media(client, ptr::null(), &mut keep),
            MarmotStatus::NullPointer
        );
        assert_eq!(keep, 0, "cleared before the call");
        assert_eq!(
            marmot_attachment_keep_media(client, c"absent".as_ptr(), &mut keep),
            MarmotStatus::UnknownAccount
        );
        removed = 9;
        assert_eq!(
            marmot_set_attachment_keep_media(client, c"absent".as_ptr(), 4, &mut removed),
            MarmotStatus::InvalidArgument,
            "an out-of-range setting is refused before any work"
        );
        assert_eq!(removed, 0);
        assert_eq!(
            marmot_set_attachment_keep_media(
                client,
                c"absent".as_ptr(),
                MarmotAttachmentKeepMedia::ThirtyDays as u32,
                &mut removed
            ),
            MarmotStatus::UnknownAccount
        );
        assert_eq!(crate::marmot_client_shutdown(client), MarmotStatus::Ok);
        crate::marmot_client_free(client);
    }
}
