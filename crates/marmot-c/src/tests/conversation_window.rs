use crate::memory::CFree;
use crate::types::conversation_window::*;
use marmot_uniffi::conversions::{
    ConversationMessageReferencesFfi, ConversationReactionFfi, ConversationReactionsFfi,
};

#[test]
fn conversation_viewer_reaction_c_mirror_preserves_flag_and_frees() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    for viewer_reacted in [false, true] {
        let ffi = ConversationReactionFfi {
            emoji: "👍".into(),
            count: 3,
            reactors: vec!["other-a".into(), "other-b".into()],
            viewer_reacted,
            reaction_message_id_hex: Some("ab".repeat(32)),
        };
        let mut mirror = MarmotConversationReaction::from(ffi);
        assert_eq!(mirror.viewer_reacted, viewer_reacted);
        assert_eq!(mirror.count, 3);
        assert_eq!(mirror.reactors_len, 2);
        unsafe { mirror.free_in_place() };
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}

#[test]
fn conversation_mentions_viewer_c_mirror_preserves_flag_and_frees() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    for mentions_viewer in [false, true] {
        let ffi = ConversationMessageReferencesFfi {
            message_id_hex: "aa".repeat(32),
            sender: Some("bb".repeat(32)),
            reply_author: None,
            mentions: vec!["cc".repeat(32)],
            mentions_truncated: true,
            mentions_viewer,
            reply_mentions: vec![],
            reply_mentions_truncated: false,
            system: None,
            reactions: ConversationReactionsFfi {
                total_count: 0,
                total_kinds: 0,
                items: vec![],
                omitted_kinds: 0,
            },
        };
        let mut mirror = MarmotConversationMessageReferences::from(ffi);
        assert_eq!(mirror.mentions_viewer, mentions_viewer);
        assert!(mirror.mentions_truncated);
        assert_eq!(mirror.mentions_len, 1);
        unsafe { mirror.free_in_place() };
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}
