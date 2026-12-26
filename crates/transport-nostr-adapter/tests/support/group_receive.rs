//! Reads group messages as an account's worker does: through the account's
//! ingress, acknowledging each one.

use cgka_traits::{MemberId, TransportDelivery};

use super::{NostrTransportAdapter, ReplayBatch, ReplayBatchTake, ReplayIngress};

pub async fn open_ingress(adapter: &NostrTransportAdapter, account: &MemberId) -> ReplayIngress {
    adapter
        .open_replay_ingress(account, Vec::new())
        .await
        .unwrap()
}

/// The next batch from the account's open `ingress`, once one is ready.
pub async fn next_batch(
    adapter: &NostrTransportAdapter,
    account: &MemberId,
    ingress: &mut ReplayIngress,
) -> ReplayBatch {
    let mut changes = adapter
        .replay_changes(account)
        .await
        .expect("the account is active");
    loop {
        changes.mark_unchanged();
        if let ReplayBatchTake::Ready(batch) = ingress.take_batch(None).await {
            return batch;
        }
        changes.changed().await.unwrap();
    }
}

/// The account's next group message, once one is ready. Dropping the future
/// loses none.
pub async fn receive_group(
    adapter: &NostrTransportAdapter,
    account: &MemberId,
) -> TransportDelivery {
    let mut ingress = open_ingress(adapter, account).await;
    loop {
        let mut batch = next_batch(adapter, account, &mut ingress).await;
        if let Some(delivery) = batch.delivery().cloned() {
            batch.acknowledge().await;
            return delivery;
        }
    }
}
