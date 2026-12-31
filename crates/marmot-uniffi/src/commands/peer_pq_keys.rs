//! The account's peer post-quantum key alerts (mdk#4157).

use crate::Marmot;
use crate::conversions::PeerPqKeyAlertFfi;
use crate::errors::MarmotKitError;

#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl Marmot {
    /// The peer key alerts on this device, the earliest first: each peer
    /// account seen with a post-quantum key outside those this device pinned
    /// for it (every key it saw on first contact, and each confirmed since),
    /// or with none while pinned. It may be someone holding the peer's
    /// signing key, a contact who lost their key, or another of the contact's
    /// devices not yet holding its account's key; ask the user to check with
    /// them. While an invite's group holds such a key, `accept_group_invite`
    /// fails with `PeerPqKeyUnconfirmed`.
    /// Answers from the account's last published state: it waits for no
    /// running work, and can miss an alert that work raised but has not
    /// published yet. Until the opening account publishes its first state,
    /// it waits for it. Refresh on `PeerPqKeyAlertsChanged`.
    pub async fn peer_pq_key_alerts(
        &self,
        account_ref: String,
    ) -> Result<Vec<PeerPqKeyAlertFfi>, MarmotKitError> {
        super::ffi_list(self.runtime.peer_pq_key_alerts(&account_ref).await)
    }

    /// Accept the key an alert observed for `peer_account_id_hex`
    /// (`observed_pq_key_hash_hex`, or `None` when it carried none), adding
    /// it to the keys pinned for the account, and drop the account's alerts
    /// for it. A held invite can be accepted once each of its keys is.
    pub async fn confirm_peer_pq_key(
        &self,
        account_ref: String,
        peer_account_id_hex: String,
        observed_pq_key_hash_hex: Option<String>,
    ) -> Result<(), MarmotKitError> {
        Ok(self
            .runtime
            .confirm_peer_pq_key(
                &account_ref,
                &peer_account_id_hex,
                observed_pq_key_hash_hex.as_deref(),
            )
            .await?)
    }

    /// Hide the alerts for `observed_pq_key_hash_hex` on
    /// `peer_account_id_hex` without accepting the key: a held invite stays
    /// refused.
    pub async fn dismiss_peer_pq_key_alert(
        &self,
        account_ref: String,
        peer_account_id_hex: String,
        observed_pq_key_hash_hex: Option<String>,
    ) -> Result<(), MarmotKitError> {
        Ok(self
            .runtime
            .dismiss_peer_pq_key_alert(
                &account_ref,
                &peer_account_id_hex,
                observed_pq_key_hash_hex.as_deref(),
            )
            .await?)
    }
}
