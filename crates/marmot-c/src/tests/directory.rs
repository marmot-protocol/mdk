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
    let result = |id: &str, npub: &str, is_followed_by_searcher| UserDirectorySearchResultFfi {
        account_id_hex: id.repeat(32),
        npub: npub.into(),
        radius: 1,
        is_followed_by_searcher,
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
        new_results: vec![result("22", "npub1new", false)],
        updated_results: vec![result("11", "npub1test", true)],
        total_result_count: 2,
    });
    assert_eq!(update.new_results_len, 1);
    assert_eq!(update.updated_results_len, 1);
    unsafe {
        let new = update.new_results.as_ref().unwrap();
        let updated = update.updated_results.as_ref().unwrap();
        assert!(!new.account_id_hex.is_null() && !updated.account_id_hex.is_null());
        assert_eq!(
            std::ffi::CStr::from_ptr(new.account_id_hex)
                .to_str()
                .unwrap(),
            "22".repeat(32)
        );
        assert_eq!(
            std::ffi::CStr::from_ptr(updated.account_id_hex)
                .to_str()
                .unwrap(),
            "11".repeat(32)
        );
        assert!(!new.is_followed_by_searcher);
        assert!(updated.is_followed_by_searcher);
        update.free_in_place();
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}
