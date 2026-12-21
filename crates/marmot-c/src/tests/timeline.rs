use crate::memory::CFree;
use crate::types::timeline::*;
use marmot_uniffi::conversions::{
    PollVoteFfi, PollVotePageFfi, TimelineEditHistoryPageFfi, TimelineEditSummaryFfi,
    TimelineEditVersionFfi, TimelineUserReactionFfi,
};

#[test]
fn timeline_query_inputs() {
    // Every field is an integer or a nullable borrowed pointer.
    let mut query: MarmotTimelineMessageQuery = unsafe { std::mem::zeroed() };
    let empty = unsafe { query.to_ffi() }.unwrap();
    assert!(empty.group_id_hex.is_none() && empty.search.is_none());
    assert!(empty.sender.is_none() && empty.since.is_none() && empty.until.is_none());
    assert_eq!(empty.attachment_type, 0);
    assert!(!empty.search_wall_clock);
    assert!(empty.cursor_group_id.is_none());
    assert!(empty.before.is_none() && empty.after.is_none() && empty.limit.is_none());

    query.sender = c"sender".as_ptr();
    query.has_since = 2;
    query.since = 0;
    query.has_until = 255;
    query.until = 501;
    query.attachment_type = 5;
    query.search_wall_clock = 2;
    query.cursor_group_id = c"abcd".as_ptr();
    let filters = unsafe { query.to_ffi() }.unwrap();
    assert_eq!(filters.sender.as_deref(), Some("sender"));
    assert_eq!((filters.since, filters.until), (Some(0), Some(501)));
    assert_eq!(filters.attachment_type, 5);
    assert!(filters.search_wall_clock);
    assert_eq!(filters.cursor_group_id.as_deref(), Some("abcd"));

    for attachment_type in [6, u32::MAX] {
        query.attachment_type = attachment_type;
        assert!(matches!(
            unsafe { query.to_ffi() },
            Err(crate::MarmotStatus::InvalidArgument)
        ));
    }
}

/// The complete participant list owns and deep-frees every nested field, including empty lists.
#[test]
fn complete_reaction_list_deep_frees_all_participants() {
    #[cfg(feature = "alloc-audit")]
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    let reactions = (0..4)
        .map(|index| TimelineUserReactionFfi {
            reaction_message_id_hex: format!("reaction-{index}"),
            target_message_id_hex: "target".into(),
            sender: format!("sender-{index}"),
            emoji: if index == 3 { "🔥" } else { "👍" }.into(),
            reacted_at: index,
        })
        .collect::<Vec<_>>();
    let list = MarmotTimelineUserReactionList::from(reactions);
    assert_eq!(list.len, 4);
    unsafe {
        assert_eq!(
            std::ffi::CStr::from_ptr((*list.items.add(2)).sender).to_str(),
            Ok("sender-2")
        );
        assert_eq!(
            std::ffi::CStr::from_ptr((*list.items.add(3)).emoji).to_str(),
            Ok("🔥")
        );
        marmot_timeline_user_reaction_list_free(crate::memory::boxed(list));
        marmot_timeline_user_reaction_list_free(crate::memory::boxed(
            MarmotTimelineUserReactionList::from(Vec::new()),
        ));
        marmot_timeline_user_reaction_list_free(std::ptr::null_mut());
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}

#[test]
fn accepted_edit_records_preserve_metadata_and_deep_free() {
    #[cfg(feature = "alloc-audit")]
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    let mut summary = MarmotTimelineEditSummary::from(TimelineEditSummaryFfi {
        edit_count: 2,
        latest_edit_message_id_hex: "latest".into(),
        edited_at: 8,
    });
    assert_eq!(summary.edit_count, 2);
    let mut page = MarmotTimelineEditHistoryPage::from(TimelineEditHistoryPageFfi {
        versions: vec![TimelineEditVersionFfi {
            message_id_hex: "edit".into(),
            edited_at: 4,
            plaintext: "body".into(),
        }],
        has_more_before: true,
    });
    assert_eq!(page.versions_len, 1);
    assert!(page.has_more_before);
    unsafe {
        let version = page.versions.as_ref().unwrap();
        assert_eq!(summary.edited_at, 8);
        assert_eq!(version.edited_at, 4);
        for (field, expected) in [
            (summary.latest_edit_message_id_hex, c"latest"),
            (version.message_id_hex, c"edit"),
            (version.plaintext, c"body"),
        ] {
            assert!(!field.is_null());
            assert_eq!(std::ffi::CStr::from_ptr(field), expected);
        }
        summary.free_in_place();
        page.free_in_place();
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}
#[test]
fn poll_vote_page_preserves_selections_and_deep_frees() {
    #[cfg(feature = "alloc-audit")]
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    let page = MarmotPollVotePage::from(PollVotePageFfi {
        votes: vec![PollVoteFfi {
            voter_account_id_hex: "bob".into(),
            option_ids: vec!["0".into(), "2".into()],
            voted_at: 160,
        }],
        has_more_after: true,
    });
    assert_eq!(page.votes_len, 1);
    assert!(page.has_more_after);
    unsafe {
        let vote = &*page.votes;
        assert_eq!(
            std::ffi::CStr::from_ptr(vote.voter_account_id_hex).to_str(),
            Ok("bob")
        );
        assert_eq!(vote.option_ids_len, 2);
        assert_eq!(
            std::ffi::CStr::from_ptr(*vote.option_ids.add(1)).to_str(),
            Ok("2")
        );
        assert_eq!(vote.voted_at, 160);
        marmot_poll_vote_page_free(crate::memory::boxed(page));
        marmot_poll_vote_page_free(std::ptr::null_mut());
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}
