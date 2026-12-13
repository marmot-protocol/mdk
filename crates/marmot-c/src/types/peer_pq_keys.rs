//! C mirrors of the account's peer post-quantum key alerts (mdk#4157).

use marmot_uniffi::conversions::{PeerPqKeyAlertFfi, PeerPqKeyAlertSourceFfi};

use crate::macros::{c_enum, c_mirror};

c_enum! {
    /// Where a peer key alert's key was seen.
    MarmotPeerPqKeyAlertSource from PeerPqKeyAlertSourceFfi {
        /// A KeyPackage selected to invite the account. It was not used.
        KeyPackage,
        /// A leaf of a group this device was invited to. Accepting is
        /// refused until the key is confirmed.
        Welcome,
        /// A leaf a Commit added or replaced in a group this device is in.
        Commit,
    }
}

c_mirror! {
    /// A peer account seen with a post-quantum key outside those pinned for
    /// it, or with none while pinned. `source` is a
    /// `MarmotPeerPqKeyAlertSource` discriminant carried as `uint32_t`.
    /// `observed_pq_key_hash_hex` (NULL when the KeyPackage or leaf carried
    /// no proof) and `pinned_pq_key_hash_hex` (the key most recently pinned;
    /// the account may have others) are SHA-256 hashes in lowercase hex. `group_id_hex` and `leaf_index` are unset for a
    /// KeyPackage. `first_seen_at` is in Unix seconds.
    MarmotPeerPqKeyAlert from PeerPqKeyAlertFfi,
    list(MarmotPeerPqKeyAlertList, marmot_peer_pq_key_alert_list_free) {
        str account_id_hex,
        opt_str observed_pq_key_hash_hex,
        opt_str pinned_pq_key_hash_hex,
        opt_str group_id_hex,
        opt_copy has_leaf_index/leaf_index: u32,
        enum_val source: MarmotPeerPqKeyAlertSource,
        copy first_seen_at: u64,
    }
}

#[cfg(all(test, feature = "alloc-audit"))]
mod tests {
    use super::*;
    use crate::memory::{audit, boxed};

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
}
