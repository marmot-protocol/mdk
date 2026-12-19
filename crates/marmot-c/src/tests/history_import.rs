use crate::memory::{audit, boxed};
use crate::types::history_import::*;
use marmot_uniffi::conversions::{
    ChatHistoryImportFfi, ChatHistoryImportStateFfi, HistoryImportSourceFfi,
};

#[test]
fn chat_history_import_list_deep_free_preserves_every_field() {
    let _lock = audit::test_lock();
    let before = audit::live_allocations();
    let list = boxed(MarmotChatHistoryImportList::from(vec![
        ChatHistoryImportFfi {
            group_id_hex: "aa".repeat(16),
            state: ChatHistoryImportStateFfi::Receiving { retrying: true },
        },
        ChatHistoryImportFfi {
            group_id_hex: "bb".repeat(16),
            state: ChatHistoryImportStateFfi::Imported {
                from: HistoryImportSourceFfi {
                    device_slot_id_hex: "cd".repeat(32),
                    device_label: "Phone".to_owned(),
                },
                at: 42,
            },
        },
    ]));
    unsafe {
        assert_eq!((*list).len, 2);
        let first = &*(*list).items;
        assert_eq!(
            std::ffi::CStr::from_ptr(first.group_id_hex)
                .to_str()
                .unwrap(),
            "aa".repeat(16)
        );
        assert!(matches!(
            first.state,
            MarmotChatHistoryImportState::Receiving { retrying: true }
        ));
        let second = &*(*list).items.add(1);
        let MarmotChatHistoryImportState::Imported { from, at } = &second.state else {
            panic!("an import");
        };
        assert_eq!(*at, 42);
        assert_eq!(
            std::ffi::CStr::from_ptr(from.device_slot_id_hex)
                .to_str()
                .unwrap(),
            "cd".repeat(32)
        );
        assert_eq!(
            std::ffi::CStr::from_ptr(from.device_label)
                .to_str()
                .unwrap(),
            "Phone"
        );
        marmot_chat_history_import_list_free(list);
    }
    assert_eq!(audit::live_allocations(), before);
}
