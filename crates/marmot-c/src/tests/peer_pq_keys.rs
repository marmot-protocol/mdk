use crate::memory::{audit, boxed};
use crate::types::peer_pq_keys::*;
use marmot_uniffi::conversions::{PeerPqKeyAlertFfi, PeerPqKeyAlertSourceFfi};

#[test]
fn peer_pq_key_alert_list_deep_free_preserves_every_field() {
    let _lock = audit::test_lock();
    let before = audit::live_allocations();
    let list = boxed(MarmotPeerPqKeyAlertList::from(vec![
        PeerPqKeyAlertFfi {
            account_id_hex: "ab".repeat(32),
            observed_pq_key_hash_hex: Some("cd".repeat(32)),
            pinned_pq_key_hash_hex: Some("ef".repeat(32)),
            group_id_hex: Some("12".repeat(16)),
            leaf_index: Some(3),
            source: PeerPqKeyAlertSourceFfi::Commit,
            first_seen_at: 7,
        },
        PeerPqKeyAlertFfi {
            account_id_hex: "34".repeat(32),
            observed_pq_key_hash_hex: None,
            pinned_pq_key_hash_hex: Some("56".repeat(32)),
            group_id_hex: None,
            leaf_index: None,
            source: PeerPqKeyAlertSourceFfi::KeyPackage,
            first_seen_at: 9,
        },
    ]));
    unsafe {
        assert_eq!((*list).len, 2);
        let first = &*(*list).items;
        assert_eq!(first.source, MarmotPeerPqKeyAlertSource::Commit as u32);
        assert_eq!(
            std::ffi::CStr::from_ptr(first.observed_pq_key_hash_hex)
                .to_str()
                .unwrap(),
            "cd".repeat(32)
        );
        assert!(first.has_leaf_index);
        assert_eq!(first.leaf_index, 3);
        let second = &*(*list).items.add(1);
        for (field, expected) in [
            (first.account_id_hex, "ab".repeat(32)),
            (first.pinned_pq_key_hash_hex, "ef".repeat(32)),
            (first.group_id_hex, "12".repeat(16)),
            (second.account_id_hex, "34".repeat(32)),
            (second.pinned_pq_key_hash_hex, "56".repeat(32)),
        ] {
            assert!(!field.is_null());
            assert_eq!(std::ffi::CStr::from_ptr(field).to_str().unwrap(), expected);
        }
        assert_eq!(first.first_seen_at, 7);
        assert_eq!(second.source, MarmotPeerPqKeyAlertSource::KeyPackage as u32);
        assert!(second.observed_pq_key_hash_hex.is_null());
        assert!(second.group_id_hex.is_null());
        assert!(!second.has_leaf_index);
        assert_eq!(second.first_seen_at, 9);
        marmot_peer_pq_key_alert_list_free(list);
        marmot_peer_pq_key_alert_list_free(std::ptr::null_mut());
    }
    assert_eq!(audit::live_allocations(), before);
}
