use crate::memory::{audit, boxed};
use crate::types::compromise_warning::*;
use marmot_uniffi::conversions::{CompromiseWarningItemFfi, CompromiseWarningReasonFfi};

#[test]
fn compromise_warning_item_list_deep_free_preserves_every_field() {
    let _lock = audit::test_lock();
    let before = audit::live_allocations();
    let list = boxed(MarmotCompromiseWarningItemList::from(vec![
        CompromiseWarningItemFfi {
            reason: CompromiseWarningReasonFfi::RejectedSignIn,
            slot_id_hex: "ab".repeat(32),
            key_package_ref_hex: None,
            occurred_at: 7,
        },
        CompromiseWarningItemFfi {
            reason: CompromiseWarningReasonFfi::ForeignOwnSlotKeyPackage,
            slot_id_hex: "cd".repeat(32),
            key_package_ref_hex: Some("ef".repeat(32)),
            occurred_at: 9,
        },
    ]));
    unsafe {
        assert_eq!((*list).len, 2);
        let first = &*(*list).items;
        assert_eq!(
            first.reason,
            MarmotCompromiseWarningReason::RejectedSignIn as u32
        );
        assert_eq!(
            std::ffi::CStr::from_ptr(first.slot_id_hex)
                .to_str()
                .unwrap(),
            "ab".repeat(32)
        );
        assert!(first.key_package_ref_hex.is_null());
        assert_eq!(first.occurred_at, 7);
        let second = &*(*list).items.add(1);
        assert_eq!(
            second.reason,
            MarmotCompromiseWarningReason::ForeignOwnSlotKeyPackage as u32
        );
        assert_eq!(
            std::ffi::CStr::from_ptr(second.key_package_ref_hex)
                .to_str()
                .unwrap(),
            "ef".repeat(32)
        );
        marmot_compromise_warning_item_list_free(list);
        marmot_compromise_warning_item_list_free(std::ptr::null_mut());
    }
    assert_eq!(audit::live_allocations(), before);
}
