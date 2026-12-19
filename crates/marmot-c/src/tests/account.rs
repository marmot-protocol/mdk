use crate::memory::boxed;
use crate::types::account::*;
use marmot_uniffi::conversions::{
    AccountKeyPackageFfi, AccountKeyPackageInventoryEntryFfi, AccountKeyPackageLocalStateFfi,
    AccountKeyPackageRelayEventFfi, AccountSummaryFfi, GroupLeaveFailureFfi, LocalCleanupReportFfi,
    RelayFailureFfi, UserProfileMetadataFfi, WipeOutcomeFfi,
};

// One deep-roundtrip test per macro shape (nested record, vec,
// opt_str, list) — the macros generate every other type the same way.
#[test]
fn wipe_outcome_deep_roundtrip() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();

    let mirror: MarmotWipeOutcome = WipeOutcomeFfi {
        groups_left: 2,
        group_leave_failures: vec![GroupLeaveFailureFfi {
            group_id_hex: "aabb".into(),
            reason: "relay unreachable".into(),
        }],
        key_packages_deleted: 3,
        key_package_failures: vec![RelayFailureFfi {
            event_id_hex: "cc".into(),
            reason: "timeout".into(),
        }],
        local_cleanup: LocalCleanupReportFfi {
            completed: false,
            reason: Some("media cache busy".into()),
        },
        groups_left_to_siblings: 4,
        siblings_not_reached: true,
    }
    .into();
    assert_eq!(mirror.groups_left, 2);
    assert_eq!(mirror.groups_left_to_siblings, 4);
    assert!(mirror.siblings_not_reached);
    assert_eq!(mirror.group_leave_failures_len, 1);
    assert_eq!(mirror.key_package_failures_len, 1);
    assert!(!mirror.local_cleanup.completed);
    assert!(!mirror.local_cleanup.reason.is_null());
    let root = boxed(mirror);
    unsafe { marmot_wipe_outcome_free(root) };

    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

#[test]
fn profile_input_roundtrips_borrowed_fields() {
    let _guard = crate::memory::audit::test_lock();
    let owned: MarmotUserProfileMetadata = UserProfileMetadataFfi {
        name: Some("marmy".into()),
        display_name: None,
        about: Some("burrow enthusiast".into()),
        picture: None,
        banner: None,
        nip05: None,
        lud16: None,
    }
    .into();
    let ffi = unsafe { owned.to_ffi() }.expect("valid strings");
    assert_eq!(ffi.name.as_deref(), Some("marmy"));
    assert_eq!(ffi.display_name, None);
    assert_eq!(ffi.about.as_deref(), Some("burrow enthusiast"));
    let root = boxed(owned);
    unsafe { marmot_user_profile_metadata_free(root) };
}

#[test]
fn empty_lists_convert_to_null() {
    let _guard = crate::memory::audit::test_lock();
    let list: MarmotAccountSummaryList = Vec::<AccountSummaryFfi>::new().into();
    assert!(list.items.is_null());
    assert_eq!(list.len, 0);
    let root = boxed(list);
    unsafe { marmot_account_summary_list_free(root) };
}

#[test]
fn inventory_entry_list_deep_roundtrip_and_null_free() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();

    let mirror: MarmotAccountKeyPackageInventoryEntryList =
        vec![AccountKeyPackageInventoryEntryFfi {
            record: AccountKeyPackageFfi {
                account_ref: Some("device".into()),
                account_id_hex: "aa".repeat(32),
                key_package_id: "stable-slot".into(),
                key_package_ref_hex: "bb".repeat(32),
                event_id_hex: "cc".repeat(32),
                published_at: 7,
                key_package_bytes: 64,
                source_relays: vec!["wss://relay.example".into()],
                local: true,
                relay: false,
            },
            local_state: AccountKeyPackageLocalStateFfi::Current,
        }]
        .into();
    assert_eq!(mirror.len, 1);
    assert!(!mirror.items.is_null());
    let first = unsafe { &*mirror.items };
    assert_eq!(first.record.published_at, 7);
    assert_eq!(first.record.key_package_bytes, 64);
    assert!(first.record.local);
    assert!(!first.record.relay);
    assert_eq!(
        first.local_state,
        MarmotAccountKeyPackageLocalState::Current
    );
    let root = boxed(mirror);
    unsafe { marmot_account_key_package_inventory_entry_list_free(root) };
    unsafe { marmot_account_key_package_inventory_entry_list_free(std::ptr::null_mut()) };

    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

#[test]
fn relay_event_list_deep_roundtrip_and_null_free() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();

    let mirror: MarmotAccountKeyPackageRelayEventList = vec![AccountKeyPackageRelayEventFfi {
        account_id_hex: "aa".repeat(32),
        key_package_id: "stable-slot".into(),
        key_package_ref_hex: "bb".repeat(32),
        event_id_hex: "cc".repeat(32),
        created_at: 42,
        key_package_bytes: 99,
        source_relays: vec!["wss://a.example".into(), "wss://b.example".into()],
        is_current: false,
    }]
    .into();
    assert_eq!(mirror.len, 1);
    assert!(!mirror.items.is_null());
    let first = unsafe { &*mirror.items };
    assert_eq!(first.created_at, 42);
    assert_eq!(first.key_package_bytes, 99);
    assert!(!first.is_current);
    assert_eq!(first.source_relays_len, 2);
    let root = boxed(mirror);
    unsafe { marmot_account_key_package_relay_event_list_free(root) };
    unsafe { marmot_account_key_package_relay_event_list_free(std::ptr::null_mut()) };

    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}
