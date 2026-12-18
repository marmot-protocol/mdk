use crate::memory::{audit, boxed};
use crate::types::history_notice::*;
use marmot_uniffi::conversions::{
    AccountRecoveryStatusFfi, HistoryNoticeCauseFfi, HistoryNoticeFfi,
};

#[test]
fn notice_list_deep_free_preserves_every_field() {
    let _lock = audit::test_lock();
    let before = audit::live_allocations();
    let list = boxed(MarmotHistoryNoticeList::from(vec![
        HistoryNoticeFfi {
            notice_id: "ab".repeat(24),
            cause: HistoryNoticeCauseFfi::EpochGap,
            group_id_hex: Some("11".repeat(16)),
            parked_at_ms: Some(7),
        },
        HistoryNoticeFfi {
            notice_id: "cd".repeat(24),
            cause: HistoryNoticeCauseFfi::DeliveryLoss,
            group_id_hex: None,
            parked_at_ms: None,
        },
    ]));
    unsafe {
        assert_eq!((*list).len, 2);
        let first = &*(*list).items;
        assert_eq!(first.cause, MarmotHistoryNoticeCause::EpochGap);
        assert!(!first.group_id_hex.is_null());
        assert!(first.has_parked_at_ms);
        assert_eq!(first.parked_at_ms, 7);
        let second = &*(*list).items.add(1);
        assert_eq!(second.cause, MarmotHistoryNoticeCause::DeliveryLoss);
        assert!(second.group_id_hex.is_null());
        assert!(!second.has_parked_at_ms);
        marmot_history_notice_list_free(list);
        marmot_history_notice_list_free(std::ptr::null_mut());
    }
    assert_eq!(audit::live_allocations(), before);
}

#[test]
fn recovery_status_deep_free_preserves_every_field() {
    let _lock = audit::test_lock();
    let before = audit::live_allocations();
    let status = boxed(MarmotAccountRecoveryStatus::from(
        AccountRecoveryStatusFfi {
            catching_up_group_ids_hex: vec!["11".repeat(16), "22".repeat(16)],
            inbox_catching_up: true,
            notices: vec![HistoryNoticeFfi {
                notice_id: "ab".repeat(24),
                cause: HistoryNoticeCauseFfi::UnprovenHistory,
                group_id_hex: None,
                parked_at_ms: Some(9),
            }],
        },
    ));
    unsafe {
        assert_eq!((*status).catching_up_group_ids_hex_len, 2);
        assert_eq!(
            std::ffi::CStr::from_ptr(*(*status).catching_up_group_ids_hex.add(1))
                .to_str()
                .unwrap(),
            "22".repeat(16)
        );
        assert!((*status).inbox_catching_up);
        assert_eq!((*status).notices_len, 1);
        let notice = &*(*status).notices;
        assert_eq!(notice.cause, MarmotHistoryNoticeCause::UnprovenHistory);
        assert!(notice.group_id_hex.is_null());
        marmot_account_recovery_status_free(status);
        marmot_account_recovery_status_free(std::ptr::null_mut());
    }
    assert_eq!(audit::live_allocations(), before);
}
