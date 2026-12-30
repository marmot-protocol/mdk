use crate::MarmotStatus;
use crate::file_media::*;
use crate::types::common::MarmotStringArray;
use crate::types::media::{MarmotMediaFileTransferPhase, MarmotMediaFileTransferProgress};

#[test]
fn file_control_and_upload_out_preflight_are_null_safe() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    unsafe {
        assert_eq!(
            marmot_media_file_transfer_control_new(std::ptr::null_mut()),
            MarmotStatus::NullPointer
        );
        let mut handle = std::ptr::null_mut();
        assert_eq!(
            marmot_media_file_transfer_control_new(&mut handle),
            MarmotStatus::Ok
        );
        let mut cancelled = 42;
        let mut bytes = 42;
        assert_eq!(
            marmot_media_file_transfer_control_is_cancelled(handle, &mut cancelled),
            MarmotStatus::Ok
        );
        assert_eq!(cancelled, 0);
        assert_eq!(
            marmot_media_file_transfer_control_processed_bytes(handle, &mut bytes),
            MarmotStatus::Ok
        );
        assert_eq!(bytes, 0);
        let mut progress = MarmotMediaFileTransferProgress {
            phase: MarmotMediaFileTransferPhase::Finishing,
            phase_bytes: 42,
            phase_total_bytes: 42,
            attempt: 42,
        };
        assert_eq!(
            marmot_media_file_transfer_control_progress(handle, &mut progress),
            MarmotStatus::Ok
        );
        assert_eq!(progress.phase, MarmotMediaFileTransferPhase::Preparing);
        assert_eq!(
            (
                progress.phase_bytes,
                progress.phase_total_bytes,
                progress.attempt
            ),
            (0, 0, 0)
        );
        assert_eq!(
            marmot_media_file_transfer_control_progress(handle, std::ptr::null_mut()),
            MarmotStatus::NullPointer
        );
        assert_eq!(
            marmot_media_file_transfer_control_cancel(handle),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_media_file_transfer_control_is_cancelled(handle, &mut cancelled),
            MarmotStatus::Ok
        );
        assert_eq!(cancelled, 1);
        marmot_media_file_transfer_control_free(handle);
        marmot_media_file_transfer_control_free(std::ptr::null_mut());
        let dangling = std::ptr::dangling();
        assert_eq!(
            marmot_upload_media_files(
                dangling,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut()
            ),
            MarmotStatus::NullPointer
        );
        assert_eq!(
            marmot_upload_media_files_with_client_token(
                dangling,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut()
            ),
            MarmotStatus::NullPointer
        );
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
    assert!(marmot_max_file_media_ciphertext_bytes() > 758_000_000);
}

#[test]
fn file_upload_inputs_validate_counts_and_preserve_borrowed_metadata() {
    let mut item = MarmotMediaFileUploadAttachmentRequest {
        source_path: c"/private/input".as_ptr(),
        has_expected_size: 255,
        expected_size: u64::MAX,
        file_name: c"sample.png".as_ptr(),
        media_type: c"image/png".as_ptr(),
        dim: c"2x3".as_ptr(),
        thumbhash: c"thumb".as_ptr(),
    };
    let tag_values = [c"alt".as_ptr(), c"caption".as_ptr()];
    let tags = [MarmotStringArray {
        values: tag_values.as_ptr(),
        values_len: tag_values.len(),
    }];
    let mut request = MarmotMediaFileUploadRequest {
        attachments: &item,
        attachments_len: 1,
        caption: c"caption 🦀".as_ptr(),
        send: 255,
        blossom_server: c"https://media.example".as_ptr(),
        message_tags: tags.as_ptr(),
        message_tags_len: tags.len(),
    };
    let decoded = unsafe { request.to_ffi() }.unwrap();
    assert_eq!(decoded.attachments.len(), 1);
    assert_eq!(decoded.attachments[0].source_path, "/private/input");
    assert_eq!(decoded.attachments[0].expected_size, Some(u64::MAX));
    assert_eq!(decoded.attachments[0].file_name, "sample.png");
    assert_eq!(decoded.attachments[0].media_type, "image/png");
    assert_eq!(decoded.attachments[0].dim.as_deref(), Some("2x3"));
    assert_eq!(decoded.attachments[0].thumbhash.as_deref(), Some("thumb"));
    assert_eq!(decoded.caption.as_deref(), Some("caption 🦀"));
    assert!(decoded.send);
    assert_eq!(
        decoded.blossom_server.as_deref(),
        Some("https://media.example")
    );
    assert_eq!(
        decoded.message_tags,
        vec![vec!["alt".to_owned(), "caption".to_owned()]]
    );
    item.has_expected_size = 0;
    item.dim = std::ptr::null();
    item.thumbhash = std::ptr::null();
    request.attachments = &item;
    request.caption = std::ptr::null();
    request.send = 0;
    request.blossom_server = std::ptr::null();
    request.message_tags = std::ptr::null();
    request.message_tags_len = 0;
    let decoded = unsafe { request.to_ffi() }.unwrap();
    assert_eq!(decoded.attachments[0].expected_size, None);
    assert_eq!(decoded.attachments[0].dim, None);
    assert_eq!(decoded.attachments[0].thumbhash, None);
    assert_eq!(decoded.caption, None);
    assert!(!decoded.send);
    assert_eq!(decoded.blossom_server, None);
    assert!(decoded.message_tags.is_empty());
    // Even an upper-bound mutation must see a real array of this size.
    let overflow_items: Vec<_> = (0..65)
        .map(|_| MarmotMediaFileUploadAttachmentRequest { ..item })
        .collect();
    request.attachments = overflow_items.as_ptr();
    for count in [0, 65] {
        request.attachments_len = count;
        assert!(matches!(
            unsafe { request.to_ffi() },
            Err(MarmotStatus::InvalidArgument)
        ));
    }
    request.attachments_len = 1;
    request.attachments = std::ptr::null();
    assert!(matches!(
        unsafe { request.to_ffi() },
        Err(MarmotStatus::NullPointer)
    ));
    let invalid = [0xffu8, 0];
    item.file_name = invalid.as_ptr().cast();
    request.attachments = &item;
    assert!(matches!(
        unsafe { request.to_ffi() },
        Err(MarmotStatus::InvalidUtf8)
    ));
    item.file_name = std::ptr::null();
    request.attachments = &item;
    assert!(matches!(
        unsafe { request.to_ffi() },
        Err(MarmotStatus::NullPointer)
    ));
    item.file_name = c"sample.png".as_ptr();
    let items: Vec<_> = (0..64)
        .map(|_| MarmotMediaFileUploadAttachmentRequest { ..item })
        .collect();
    request.attachments = items.as_ptr();
    request.attachments_len = items.len();
    assert_eq!(unsafe { request.to_ffi() }.unwrap().attachments.len(), 64);
}
