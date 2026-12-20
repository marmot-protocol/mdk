use crate::memory::CFree;
use crate::types::directory::*;
use marmot_uniffi::conversions::{
    MatchQualityFfi, MatchedFieldFfi, SearchUpdateTriggerFfi, UserDirectorySearchResultFfi,
    UserSearchUpdateFfi,
};

#[test]
fn search_replacements_preserve_follow_attribution_and_free_all_rows() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    let result = UserDirectorySearchResultFfi {
        account_id_hex: "11".repeat(32),
        npub: "npub1test".into(),
        radius: 1,
        is_followed_by_searcher: true,
        matched_field: MatchedFieldFfi::Name,
        match_quality: MatchQualityFfi::Exact,
        provider_rank: None,
        profile: Some(marmot_uniffi::conversions::UserProfileMetadataFfi {
            name: Some("needle".into()),
            ..Default::default()
        }),
    };
    let mut update = MarmotUserSearchUpdate::from(UserSearchUpdateFfi {
        trigger: SearchUpdateTriggerFfi::CachedResultsFound,
        new_results: vec![result.clone()],
        updated_results: vec![result],
        total_result_count: 1,
    });
    assert_eq!(update.new_results_len, 1);
    assert_eq!(update.updated_results_len, 1);
    unsafe {
        assert!((*update.updated_results).is_followed_by_searcher);
        update.free_in_place();
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}
