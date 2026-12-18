use crate::memory::CFree;
use crate::types::local_submissions::*;
use marmot_uniffi::{LocalSendAcceptanceFfi, LocalSendStatusFfi, MediaUploadSubmissionFfi};

#[test]
fn local_submission_records_deep_free_owned_tokens() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    let mut result = MarmotMediaUploadSubmission::from(MediaUploadSubmissionFfi {
        upload: marmot_uniffi::conversions::MediaUploadResultFfi {
            attachments: vec![],
            sent: None,
        },
        acceptance: Some(LocalSendAcceptanceFfi {
            client_token: "opaque-token".into(),
            message_id_hex: "aa".repeat(32),
        }),
    });
    assert!(!result.acceptance.is_null());
    let acceptance = unsafe { &*result.acceptance };
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(acceptance.client_token) }.to_bytes(),
        b"opaque-token"
    );
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(acceptance.message_id_hex) }
            .to_str()
            .unwrap(),
        "aa".repeat(32)
    );
    unsafe { result.free_in_place() };
    for (expected, status) in [
        LocalSendStatusFfi::Queued { message_id_hex: "cc".repeat(32) },
        LocalSendStatusFfi::EngineOwned { message_id_hex: "cc".repeat(32) },
        LocalSendStatusFfi::Completed { summary: marmot_uniffi::conversions::SendSummaryFfi {
            published: 2,
            message_ids: vec!["bb".repeat(32)],
            accept_disposition: marmot_uniffi::conversions::SendAcceptDispositionFfi::AcceptedPending,
            maintenance_disposition: marmot_uniffi::conversions::SendMaintenanceDispositionFfi::PostJoinRotationPendingRetryable,
        } },
        LocalSendStatusFfi::Rejected,
        LocalSendStatusFfi::RefusedNewMembers,
    ].into_iter().enumerate() {
        let mut mirror = MarmotLocalSendStatus::from(status);
        assert_eq!(mirror.state, expected as u32);
        if expected < 2 {
            assert_eq!(unsafe { std::ffi::CStr::from_ptr(mirror.message_id_hex) }.to_str().unwrap(), "cc".repeat(32));
        } else {
            assert!(mirror.message_id_hex.is_null());
        }
        if expected == 2 {
            assert!(!mirror.summary.is_null());
            let summary = unsafe { &*mirror.summary };
            assert_eq!(summary.published, 2);
            assert_eq!(summary.message_ids_len, 1);
            assert_eq!(unsafe { std::ffi::CStr::from_ptr(*summary.message_ids) }.to_str().unwrap(), "bb".repeat(32));
            assert_eq!(summary.accept_disposition, crate::types::account::MarmotSendAcceptDisposition::AcceptedPending);
            assert_eq!(summary.maintenance_disposition, crate::types::account::MarmotSendMaintenanceDisposition::PostJoinRotationPendingRetryable);
        } else {
            assert!(mirror.summary.is_null());
        }
        unsafe { mirror.free_in_place() };
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}
