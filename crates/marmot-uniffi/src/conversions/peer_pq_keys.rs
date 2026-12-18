//! The account's peer post-quantum key alerts (mdk#4157).

use marmot_app::{PeerPqKeyAlert, PeerPqKeyAlertSource};

/// Where a peer key alert's key was seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PeerPqKeyAlertSourceFfi {
    /// A KeyPackage selected to invite the account. It was not used.
    KeyPackage,
    /// A leaf of a group this device was invited to. Accepting is refused
    /// until the key is confirmed.
    Welcome,
    /// A leaf a Commit added or replaced in a group this device is in.
    Commit,
}

/// A peer account seen with a post-quantum key outside those pinned for it,
/// or with none while pinned.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PeerPqKeyAlertFfi {
    pub account_id_hex: String,
    /// SHA-256 of the key seen, 64 lowercase hex characters; `None` when the
    /// KeyPackage or leaf carried no post-quantum proof.
    pub observed_pq_key_hash_hex: Option<String>,
    /// SHA-256 of the key most recently pinned for the account, 64 lowercase
    /// hex characters; the account may have others pinned.
    pub pinned_pq_key_hash_hex: Option<String>,
    /// The group the leaf is in; `None` for a KeyPackage.
    pub group_id_hex: Option<String>,
    pub leaf_index: Option<u32>,
    pub source: PeerPqKeyAlertSourceFfi,
    /// In Unix seconds.
    pub first_seen_at: u64,
}

impl From<PeerPqKeyAlert> for PeerPqKeyAlertFfi {
    fn from(value: PeerPqKeyAlert) -> Self {
        Self {
            account_id_hex: value.account_id_hex,
            observed_pq_key_hash_hex: value.observed_pq_key_hash_hex,
            pinned_pq_key_hash_hex: value.pinned_pq_key_hash_hex,
            group_id_hex: value.group_id_hex,
            leaf_index: value.leaf_index,
            source: match value.source {
                PeerPqKeyAlertSource::KeyPackage => PeerPqKeyAlertSourceFfi::KeyPackage,
                PeerPqKeyAlertSource::Welcome => PeerPqKeyAlertSourceFfi::Welcome,
                PeerPqKeyAlertSource::Commit => PeerPqKeyAlertSourceFfi::Commit,
            },
            first_seen_at: value.first_seen_at,
        }
    }
}
