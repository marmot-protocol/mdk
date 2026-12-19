//! Account-worker side of the durable delivery spill.
//!
//! Ordinary spilled rows alternate with live deliveries. Retained group rows
//! belong to the recovery owner's ordered native ingress until admitted.
//! A row is removed only
//! once its event is in the seen index, the same test dedup uses, so a newer
//! live delivery can move the cursor past a spilled one without losing it.
//! Rows whose ingest left no durable trace are retried later with backoff.

use std::collections::VecDeque;

use cgka_traits::TransportDelivery;
use storage_sqlite::{DeliverySpillDisposition, DeliverySpillLimits, SpilledDelivery};

use super::AppClient;
use crate::AppError;
use crate::unix_now_seconds;
use transport_nostr::AccountDeliveryReceive;

/// Durable spill bounds for one account database.
pub(crate) const ACCOUNT_DELIVERY_SPILL_LIMITS: storage_sqlite::DeliverySpillLimits =
    storage_sqlite::DeliverySpillLimits {
        max_rows: 8_192,
        max_bytes: 16 * 1024 * 1024,
    };

/// The relay plane's view of what the store did with one spilled delivery.
pub(crate) fn plane_spill_disposition(
    disposition: storage_sqlite::DeliverySpillDisposition,
) -> transport_nostr::DeliverySpillDisposition {
    use storage_sqlite::DeliverySpillDisposition as Stored;
    use transport_nostr::DeliverySpillDisposition as Plane;
    match disposition {
        Stored::Stored => Plane::Stored,
        Stored::AlreadySeen => Plane::AlreadySeen,
        Stored::Full => Plane::Full,
    }
}

const SPILL_READ_BATCH: usize = 32;
/// About three hours of doubling retries. A row still unadmitted after that
/// is removed and recorded as queue loss, so recovery keeps an obligation.
const SPILL_MAX_ATTEMPTS: u32 = 8;
/// Retry delay after a storage failure while reading or settling rows.
const SPILL_SETTLE_RETRY_SECS: u64 = 60;
/// Short initial retry floor (seconds) when a live delivery is first isolated
/// into durable `account_delivery_spill` after a transient ingest/receipt-check
/// failure (mdk#4018). Any subsequent failure on that spilled row uses
/// `defer_spilled_account_delivery`'s existing durable doubling backoff.
const LIVE_TRANSIENT_SPILL_INITIAL_DELAY_SECS: u64 = 2;

pub(crate) struct DeliverySpillReader {
    buffered: VecDeque<SpilledDelivery>,
    /// Due rows may exist beyond `buffered`. Starts true, so rows left by an
    /// earlier process are admitted.
    maybe_rows: bool,
    /// Earliest retry time of a deferred row.
    next_retry_at: Option<u64>,
    live_turn: bool,
    /// Row whose delivery is with ingest, and that delivery's event ID.
    in_flight: Option<(i64, String)>,
    /// Rows just became queue loss; the next receive starts its recovery.
    loss_recorded: bool,
    #[cfg(test)]
    pub(super) fail_next_read: bool,
    #[cfg(test)]
    pub(super) fail_next_discard: bool,
}

impl Default for DeliverySpillReader {
    fn default() -> Self {
        Self {
            buffered: VecDeque::new(),
            maybe_rows: true,
            next_retry_at: None,
            live_turn: false,
            in_flight: None,
            loss_recorded: false,
            #[cfg(test)]
            fail_next_read: false,
            #[cfg(test)]
            fail_next_discard: false,
        }
    }
}

impl DeliverySpillReader {
    pub(super) fn has_in_flight(&self) -> bool {
        self.in_flight.is_some()
    }
    pub(super) fn pending(&mut self) -> bool {
        // A hand-off that was never settled, after an early error or a
        // cancelled ingest, left its row stored. Read it again.
        if self.in_flight.take().is_some() {
            self.maybe_rows = true;
        }
        if self
            .next_retry_at
            .is_some_and(|at| at <= unix_now_seconds())
        {
            self.next_retry_at = None;
            self.maybe_rows = true;
        }
        !self.buffered.is_empty() || self.maybe_rows
    }

    /// Whether spilled rows became queue loss since the last receive. Like a
    /// router overflow, that loss must start recovery even on a directly
    /// owned client with no worker to select it.
    pub(super) fn take_recorded_loss(&mut self) -> bool {
        std::mem::take(&mut self.loss_recorded)
    }

    pub(super) fn loss_recorded(&self) -> bool {
        self.loss_recorded
    }
}

impl AppClient {
    pub(super) fn exclude_retained_spill(&mut self) {
        self.delivery_spill.buffered.retain(|row| {
            !self
                .recovery_owner
                .retained_spill
                .contains_key(&row.delivery.message.id)
        });
    }

    /// A delivery that is ready without waiting: while spilled rows remain,
    /// alternate a queued live delivery with the oldest spilled one.
    pub(super) fn take_ready_delivery(
        &mut self,
    ) -> Result<Option<AccountDeliveryReceive>, AppError> {
        if !self.delivery_spill.pending() {
            return Ok(None);
        }
        self.delivery_spill.live_turn = !self.delivery_spill.live_turn;
        if self.delivery_spill.live_turn
            && let Some(received) = self.adapter.try_receive_account_delivery()
        {
            return Ok(Some(received));
        }
        Ok(self
            .next_spilled_delivery()?
            .map(|delivery| AccountDeliveryReceive::Delivery(Box::new(delivery))))
    }

    fn next_spilled_delivery(&mut self) -> Result<Option<TransportDelivery>, AppError> {
        if self.delivery_spill.buffered.is_empty() && self.delivery_spill.maybe_rows {
            // Spilled rows are durable, so a failed read waits for a retry
            // instead of blocking live delivery.
            let read = self
                .app
                .account_storage(&self.state.label)
                .and_then(|storage| {
                    Ok(storage.app_storage().spilled_account_deliveries(
                        if self.recovery_owner.retained_spill.is_empty() {
                            SPILL_READ_BATCH
                        } else {
                            ACCOUNT_DELIVERY_SPILL_LIMITS.max_rows as usize
                        },
                        unix_now_seconds(),
                    )?)
                });
            #[cfg(test)]
            let read = if std::mem::take(&mut self.delivery_spill.fail_next_read) {
                Err(AppError::BlockingTask("injected spill read failure".into()))
            } else {
                read
            };
            match read {
                Ok(batch) => self.absorb_spill_batch(batch),
                Err(_) => {
                    self.delivery_spill.maybe_rows = false;
                    self.defer_spill_read("spill_read_failed");
                }
            }
        }
        Ok(self.delivery_spill.buffered.pop_front().map(|row| {
            let event_id = hex::encode(row.delivery.message.id.as_slice());
            self.delivery_spill.in_flight = Some((row.seq, event_id));
            row.delivery
        }))
    }

    /// Buffer one read. Undecodable rows become queue loss first. If that
    /// fails, the whole batch stays durable and is read again after a paced
    /// retry, so a quiet receive neither spins nor waits forever.
    fn absorb_spill_batch(&mut self, mut batch: storage_sqlite::SpilledDeliveryBatch) {
        if !batch.undecodable.is_empty() {
            if self.discard_spilled_deliveries(&batch.undecodable).is_err() {
                self.delivery_spill.maybe_rows = false;
                self.defer_spill_read("undecodable_spill_discard_failed");
                return;
            }
            tracing::warn!(
                target: "marmot_app::client::delivery_spill",
                method = "next_spilled_delivery",
                error_kind = "undecodable_spill_rows",
                discarded = batch.undecodable.len(),
                "discarded undecodable spilled deliveries as queue loss",
            );
        }
        self.delivery_spill.maybe_rows =
            batch.more && self.recovery_owner.retained_spill.is_empty();
        batch.deliveries.retain(|row| {
            !self
                .recovery_owner
                .retained_spill
                .contains_key(&row.delivery.message.id)
        });
        if let Some(at) = batch.next_retry_at {
            self.schedule_spill_retry(at);
        }
        self.delivery_spill.buffered.extend(batch.deliveries);
    }

    fn defer_spill_read(&mut self, error_kind: &'static str) {
        self.schedule_spill_retry(unix_now_seconds().saturating_add(SPILL_SETTLE_RETRY_SECS));
        tracing::warn!(
            target: "marmot_app::client::delivery_spill",
            method = "next_spilled_delivery",
            error_kind,
            "spilled deliveries kept for a later read",
        );
    }

    pub(super) fn note_spill_ready(&mut self) {
        self.delivery_spill.maybe_rows = true;
    }

    /// Settle the row handed to ingest or dedup. It is removed once its event
    /// is in the seen index (and no longer needed as an own-echo ack when the
    /// delivery is supplied); otherwise it stays for a later retry, and after
    /// its last retry it becomes queue loss. A failed settlement is retried.
    pub(super) fn settle_spilled_delivery_with(&mut self, delivery: Option<&TransportDelivery>) {
        let Some((seq, event_id)) = self.delivery_spill.in_flight.take() else {
            return;
        };
        self.settle_spill_row_with(seq, &event_id, delivery);
    }

    fn settle_spill_row_with(
        &mut self,
        seq: i64,
        event_id: &str,
        delivery: Option<&TransportDelivery>,
    ) {
        if self
            .try_settle_spill_row_with(seq, event_id, delivery)
            .is_err()
        {
            self.schedule_spill_retry(unix_now_seconds().saturating_add(SPILL_SETTLE_RETRY_SECS));
            tracing::warn!(
                target: "marmot_app::client::delivery_spill",
                method = "settle_spilled_delivery",
                error_kind = "spill_row_settlement_failed",
                "spilled delivery row kept after ingest; it will be read again",
            );
        }
    }

    /// Native ingress retains its loan and sequence mapping on settlement failure.
    pub(super) fn try_settle_spill_row(
        &mut self,
        seq: i64,
        event_id: &str,
    ) -> Result<(), AppError> {
        self.try_settle_spill_row_with(seq, event_id, None)
    }

    fn try_settle_spill_row_with(
        &mut self,
        seq: i64,
        event_id: &str,
        delivery: Option<&TransportDelivery>,
    ) -> Result<(), AppError> {
        // An unreadable receipt view proves nothing either way. The row is
        // read again later without spending one of its attempts. When the
        // delivery is available, check `skips` so a pending own-echo that is
        // already in `seen_events` is not removed before it confirms its commit.
        let admitted = self
            .transport_receipts()
            .and_then(|mut receipts| match delivery {
                Some(delivery) => receipts.skips(delivery),
                None => Ok(receipts.contains(event_id)),
            });
        let now = unix_now_seconds();
        (|| -> Result<(), AppError> {
            let admitted = admitted?;
            let storage = self.app.account_storage(&self.state.label)?.app_storage();
            if admitted {
                storage.remove_spilled_account_delivery(seq)?;
                return Ok(());
            }
            let Some(deferral) = storage.defer_spilled_account_delivery(seq, now)? else {
                return Ok(());
            };
            if deferral.attempts < SPILL_MAX_ATTEMPTS {
                self.schedule_spill_retry(deferral.not_before);
                return Ok(());
            }
            self.discard_spilled_deliveries(&[seq])?;
            tracing::warn!(
                target: "marmot_app::client::delivery_spill",
                method = "settle_spilled_delivery",
                error_kind = "spill_row_unadmitted",
                "spilled delivery was never admitted; recorded as queue loss after its last retry",
            );
            Ok(())
        })()
    }

    /// Durably park a live adapter delivery that hit a transient ingest or
    /// receipt-check failure into `account_delivery_spill` with a short
    /// initial retry floor (`LIVE_TRANSIENT_SPILL_INITIAL_DELAY_SECS`),
    /// letting `defer_spilled_account_delivery` handle any subsequent durable
    /// backoff (mdk#4018).
    ///
    /// Releases the adapter's cursor pin ONLY after the row is durably stored.
    /// Returns `Ok(Some(retry_delay_secs))` when durably parked, `Ok(None)`
    /// when the spill table is full (cursor pin preserved), or `Err` when
    /// persisting to the spill table itself failed (cursor pin preserved).
    pub(super) fn spill_failed_live_delivery(
        &mut self,
        delivery: &TransportDelivery,
    ) -> Result<Option<u64>, AppError> {
        self.spill_failed_live_delivery_with_limits(delivery, ACCOUNT_DELIVERY_SPILL_LIMITS)
    }

    fn spill_failed_live_delivery_with_limits(
        &mut self,
        delivery: &TransportDelivery,
        limits: DeliverySpillLimits,
    ) -> Result<Option<u64>, AppError> {
        let delay_secs = LIVE_TRANSIENT_SPILL_INITIAL_DELAY_SECS;
        let now = unix_now_seconds();
        let not_before = now.saturating_add(delay_secs);
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        match storage.spill_account_delivery_deferred(delivery, limits, now, not_before)? {
            DeliverySpillDisposition::Stored => {
                self.adapter.release_account_delivery(&delivery.message.id);
                self.schedule_spill_retry(not_before);
                Ok(Some(delay_secs))
            }
            DeliverySpillDisposition::Full | DeliverySpillDisposition::AlreadySeen => Ok(None),
        }
    }

    fn schedule_spill_retry(&mut self, at: u64) {
        let next = self.delivery_spill.next_retry_at.get_or_insert(at);
        *next = (*next).min(at);
    }

    /// Remove rows and record them as queue-loss evidence in one transaction,
    /// then fence the cursor until the runner's loss import has turned that
    /// evidence into ledger debt, as overflow observation does.
    pub(super) fn discard_spilled_deliveries(&mut self, seqs: &[i64]) -> Result<(), AppError> {
        use rand::RngCore;
        #[cfg(test)]
        if std::mem::take(&mut self.delivery_spill.fail_next_discard) {
            return Err(AppError::BlockingTask(
                "injected spill discard failure".into(),
            ));
        }
        let storage = self.app.account_storage(&self.state.label)?;
        let token = rand::rngs::OsRng.next_u64() & i64::MAX as u64;
        storage.app_storage().discard_spilled_account_deliveries(
            seqs,
            &self.state.label,
            token,
            unix_now_seconds(),
        )?;
        self.delivery_overflow_recovery_pending = true;
        self.delivery_overflow_recovery_marker_token
            .get_or_insert(token);
        self.delivery_spill.loss_recorded = true;
        self.synchronize_recovery_loss(&storage.app_storage())?;
        self.finish_runner_loss_import()?;
        Ok(())
    }

    /// How long a receive wait may block before a deferred row is due.
    pub(super) fn spill_retry_wait(&self) -> Option<std::time::Duration> {
        self.delivery_spill
            .next_retry_at
            .map(|at| std::time::Duration::from_secs(at.saturating_sub(unix_now_seconds())))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
    use cgka_traits::{
        MemberId, MessageId, TransportDelivery, TransportDeliveryPlane, TransportDeliverySource,
    };
    use marmot_account::AccountHome;

    use super::ACCOUNT_DELIVERY_SPILL_LIMITS;
    use super::SPILL_MAX_ATTEMPTS;
    use crate::tests::{ScriptedPushRelayClient, client_on_app_relay_plane};
    use crate::{MarmotApp, unix_now_seconds};
    use transport_nostr::MarmotRelayPlane;

    fn delivery(id: u8) -> TransportDelivery {
        TransportDelivery {
            account_id: MemberId::new(vec![0xAA; 32]),
            group_id_hint: None,
            message: TransportMessage {
                id: MessageId::new(vec![id; 32]),
                payload: vec![id; 16],
                timestamp: Timestamp(1),
                causal_deps: Vec::new(),
                source: TransportSource("nostr".to_owned()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: vec![0x42; 32],
                },
            },
            received_at: Timestamp(1),
            source: TransportDeliverySource {
                transport: TransportSource("nostr".to_owned()),
                plane: TransportDeliveryPlane::Group,
                endpoint: None,
                subscription_id: None,
                wire: None,
            },
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spilled_row_stays_until_its_event_is_seen() {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let mut app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        app.inner_mut().relay_plane =
            MarmotRelayPlane::new_with_loopback(Some(Duration::from_secs(120)), relay, true);
        let mut client = client_on_app_relay_plane(&app, "alice").await;
        let storage = app.account_storage("alice").unwrap().app_storage();
        let now = unix_now_seconds();
        storage
            .spill_account_deliveries(&[delivery(7)], ACCOUNT_DELIVERY_SPILL_LIMITS, now)
            .unwrap();

        // Ingest failed or kept no trace: the event never reached the seen
        // index, so the row stays and is deferred rather than deleted.
        client.delivery_spill.maybe_rows = true;
        assert_eq!(client.next_spilled_delivery().unwrap(), Some(delivery(7)));
        client.settle_spilled_delivery_with(None);
        assert!(
            storage
                .spilled_account_deliveries(10, now)
                .unwrap()
                .deliveries
                .is_empty(),
            "a deferred row is not due yet"
        );
        let kept = storage
            .spilled_account_deliveries(10, now + 24 * 60 * 60)
            .unwrap()
            .deliveries;
        assert_eq!(kept.len(), 1, "an unadmitted row is kept");

        assert!(
            client.spill_retry_wait().is_some(),
            "a receive wait wakes when the deferred row is due"
        );

        // Once the event is seen, settling removes the row.
        client.delivery_spill.in_flight = Some((kept[0].seq, hex::encode([7_u8; 32])));
        client.remember_seen_event(hex::encode([7_u8; 32]));
        client.settle_spilled_delivery_with(None);
        assert!(
            storage
                .spilled_account_deliveries(10, now + 24 * 60 * 60)
                .unwrap()
                .deliveries
                .is_empty()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retained_spill_inbox_fair() {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let mut app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        app.inner_mut().relay_plane =
            MarmotRelayPlane::new_with_loopback(Some(Duration::from_secs(120)), relay, true);
        let mut client = client_on_app_relay_plane(&app, "alice").await;
        let storage = app.account_storage("alice").unwrap().app_storage();
        let now = unix_now_seconds();
        let mut rows = (1..=34).map(delivery).collect::<Vec<_>>();
        let mut inbox = delivery(35);
        inbox.message.envelope = TransportEnvelope::Welcome {
            recipient: MemberId::new(vec![0xAA; 32]),
        };
        rows.push(inbox.clone());
        storage
            .spill_account_deliveries(&rows, ACCOUNT_DELIVERY_SPILL_LIMITS, now)
            .unwrap();
        // A buffered prefix from an earlier ordinary read also belongs to
        // native ingress once it registers its retained supplements.
        client.absorb_spill_batch(storage.spilled_account_deliveries(32, now).unwrap());
        let stored = storage
            .spilled_account_deliveries(100, now)
            .unwrap()
            .deliveries;
        for row in stored.iter().take(34) {
            client
                .recovery_owner
                .retained_spill
                .insert(row.delivery.message.id.clone(), row.seq);
        }
        client.exclude_retained_spill();
        assert_eq!(client.next_spilled_delivery().unwrap(), Some(inbox));
        assert!(client.next_spilled_delivery().unwrap().is_none());
        assert_eq!(
            storage
                .spilled_account_deliveries(100, now)
                .unwrap()
                .deliveries
                .len(),
            35
        );

        // Native settlement uses precisely the ordinary durable-receipt test.
        client.remember_seen_event(hex::encode([1_u8; 32]));
        client.settle_spill_row_with(stored[0].seq, &hex::encode([1_u8; 32]), None);
        client.settle_spill_row_with(stored[1].seq, &hex::encode([2_u8; 32]), None);
        let due = storage.spilled_account_deliveries(100, now).unwrap();
        assert!(!due.deliveries.iter().any(|row| row.seq == stored[0].seq));
        assert!(!due.deliveries.iter().any(|row| row.seq == stored[1].seq));
        assert!(
            storage
                .spilled_account_deliveries(100, i64::MAX as u64)
                .unwrap()
                .deliveries
                .iter()
                .any(|row| row.seq == stored[1].seq)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unreadable_receipts_keep_the_row_without_spending_an_attempt() {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let mut app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        app.inner_mut().relay_plane =
            MarmotRelayPlane::new_with_loopback(Some(Duration::from_secs(120)), relay, true);
        let mut client = client_on_app_relay_plane(&app, "alice").await;
        let storage = app.account_storage("alice").unwrap().app_storage();
        let now = unix_now_seconds();
        storage
            .spill_account_deliveries(&[delivery(3)], ACCOUNT_DELIVERY_SPILL_LIMITS, now)
            .unwrap();
        let seq = storage
            .spilled_account_deliveries(10, now)
            .unwrap()
            .deliveries[0]
            .seq;

        client.delivery_spill.in_flight = Some((seq, hex::encode([3_u8; 32])));
        client
            .history_recovery
            .test_state()
            .released_backfill_reload_pending = true;
        client.fail_next_released_backfill_reload = true;
        client.settle_spilled_delivery_with(None);
        assert_eq!(
            storage
                .spilled_account_deliveries(10, now)
                .unwrap()
                .deliveries
                .len(),
            1,
            "the row stays due: no attempt was spent"
        );
        assert!(
            client.spill_retry_wait().is_some(),
            "the row is read again later"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_spill_read_waits_instead_of_blocking_live_delivery() {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let mut app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        app.inner_mut().relay_plane =
            MarmotRelayPlane::new_with_loopback(Some(Duration::from_secs(120)), relay, true);
        let mut client = client_on_app_relay_plane(&app, "alice").await;
        let storage = app.account_storage("alice").unwrap();
        storage
            .app_storage()
            .spill_account_deliveries(
                &[delivery(4)],
                ACCOUNT_DELIVERY_SPILL_LIMITS,
                unix_now_seconds(),
            )
            .unwrap();
        client.delivery_spill.maybe_rows = true;
        client.delivery_spill.fail_next_read = true;
        assert!(
            client.next_spilled_delivery().unwrap().is_none(),
            "a failed read is not a receive error"
        );
        assert!(
            !client.delivery_spill.pending(),
            "the live queue is served meanwhile"
        );
        assert!(
            client.spill_retry_wait().is_some(),
            "the read is retried later"
        );

        // Once the retry is due the row is read normally.
        client.delivery_spill.next_retry_at = Some(0);
        assert!(client.delivery_spill.pending());
        assert_eq!(client.next_spilled_delivery().unwrap(), Some(delivery(4)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_undecodable_discard_keeps_a_paced_retry() {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let mut app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        app.inner_mut().relay_plane =
            MarmotRelayPlane::new_with_loopback(Some(Duration::from_secs(120)), relay, true);
        let mut client = client_on_app_relay_plane(&app, "alice").await;
        let storage = app.account_storage("alice").unwrap().app_storage();
        let now = unix_now_seconds();
        storage
            .spill_account_deliveries(&[delivery(6)], ACCOUNT_DELIVERY_SPILL_LIMITS, now)
            .unwrap();
        let seq = storage
            .spilled_account_deliveries(10, now)
            .unwrap()
            .deliveries[0]
            .seq;

        // The only row is undecodable and recording its loss fails.
        client.delivery_spill.fail_next_discard = true;
        client.absorb_spill_batch(storage_sqlite::SpilledDeliveryBatch {
            undecodable: vec![seq],
            ..Default::default()
        });
        assert!(
            !client.delivery_spill.pending(),
            "a failed discard does not re-read on every turn"
        );
        assert!(
            client.spill_retry_wait().is_some(),
            "a quiet receive still wakes for the retry"
        );
        assert_eq!(
            storage
                .spilled_account_deliveries(10, now)
                .unwrap()
                .deliveries
                .len(),
            1,
            "the row stays durable"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unsettled_hand_off_is_read_again() {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let mut app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        app.inner_mut().relay_plane =
            MarmotRelayPlane::new_with_loopback(Some(Duration::from_secs(120)), relay, true);
        let mut client = client_on_app_relay_plane(&app, "alice").await;
        let storage = app.account_storage("alice").unwrap();
        storage
            .app_storage()
            .spill_account_deliveries(
                &[delivery(5)],
                ACCOUNT_DELIVERY_SPILL_LIMITS,
                unix_now_seconds(),
            )
            .unwrap();
        client.delivery_spill.maybe_rows = true;
        assert_eq!(client.next_spilled_delivery().unwrap(), Some(delivery(5)));
        assert!(
            !client.delivery_spill.maybe_rows,
            "the batch held every row"
        );

        // The receive returned early or its ingest was cancelled, so the row
        // was never settled. The next receive must find it without new
        // relay traffic.
        let mut received = None;
        for _ in 0..2 {
            received = client.take_ready_delivery().unwrap();
            if received.is_some() {
                break;
            }
        }
        assert!(matches!(
            received,
            Some(transport_nostr::AccountDeliveryReceive::Delivery(d)) if *d == delivery(5)
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unadmitted_row_becomes_ledger_debt_after_its_last_retry() {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let mut app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        app.inner_mut().relay_plane =
            MarmotRelayPlane::new_with_loopback(Some(Duration::from_secs(120)), relay, true);
        let mut client = client_on_app_relay_plane(&app, "alice").await;
        let storage = app.account_storage("alice").unwrap();
        let now = unix_now_seconds();
        let lost_at = now - 600;
        let mut lost = delivery(9);
        lost.message.timestamp = Timestamp(lost_at);
        storage
            .app_storage()
            .spill_account_deliveries(&[lost], ACCOUNT_DELIVERY_SPILL_LIMITS, now)
            .unwrap();
        // Prove the inbox's whole window first, so only the discarded row's
        // loss can owe its second again.
        let inbox = client
            .recovery_runner_routes()
            .into_iter()
            .find(|route| route.route == storage_sqlite::TransportReconciliationRoute::Inbox)
            .unwrap();
        for relay in &inbox.required {
            storage
                .app_storage()
                .record_recovery_coverage(
                    &[storage_sqlite::RecoveryCoverageSlice {
                        route: &inbox.route,
                        relay,
                        since_seconds: now - 30 * 24 * 60 * 60,
                        until_seconds: now,
                        proof: storage_sqlite::RecoveryCoverageProof::Comparison,
                    }],
                    now,
                )
                .unwrap();
        }
        let owes_lost_second = |storage: &storage_sqlite::SqliteAccountStorage| {
            storage
                .app_storage()
                .recovery_coverage_debt(&inbox.route, &inbox.required, now)
                .unwrap()
                .iter()
                .any(|range| range.since_seconds <= lost_at && lost_at <= range.until_seconds)
        };
        assert!(!inbox.required.is_empty());
        assert!(!owes_lost_second(&storage));
        let seq = storage
            .app_storage()
            .spilled_account_deliveries(10, unix_now_seconds())
            .unwrap()
            .deliveries[0]
            .seq;

        for attempt in 1..=SPILL_MAX_ATTEMPTS {
            client.delivery_spill.in_flight = Some((seq, hex::encode([9_u8; 32])));
            client.settle_spilled_delivery_with(None);
            let kept = !storage
                .app_storage()
                .spilled_account_deliveries(10, u64::MAX >> 2)
                .unwrap()
                .deliveries
                .is_empty();
            assert_eq!(kept, attempt < SPILL_MAX_ATTEMPTS, "attempt {attempt}");
        }
        assert!(
            storage
                .app_storage()
                .pending_recovery_demands()
                .unwrap()
                .is_empty(),
            "the discarded row leaves no old-owner obligation"
        );
        assert!(
            owes_lost_second(&storage),
            "the discarded row's loss is ledger debt at its own second"
        );
        assert!(
            !client.delivery_overflow_recovery_pending,
            "imported ledger debt replaces the cursor's loss fence"
        );
        // A directly owned client has no worker to select that loss. Its next
        // receive must start recovery without further relay traffic.
        assert!(
            storage
                .app_storage()
                .recovery_units()
                .unwrap()
                .iter()
                .all(|unit| unit.last_served_at_seconds.is_none()),
            "the directly owned client has not attempted recovery yet"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), client.next_event()).await;
        assert!(
            storage
                .app_storage()
                .recovery_units()
                .unwrap()
                .iter()
                .any(|unit| unit.last_served_at_seconds.is_some()),
            "next_event starts ledger recovery for the new queue loss"
        );
        assert!(
            storage
                .app_storage()
                .recovery_loss_watermarks("alice", storage_sqlite::RecoveryLossCause::Queue)
                .unwrap()
                .is_empty(),
            "the import reclaimed the discarded row's evidence"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn consecutive_transient_failures_use_initial_floor_then_durable_spill_backoff_and_non_transient_surfaces()
     {
        let dir = tempfile::tempdir().unwrap();
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let mut app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        app.inner_mut().relay_plane =
            MarmotRelayPlane::new_with_loopback(Some(Duration::from_secs(120)), relay, true);
        let mut client = client_on_app_relay_plane(&app, "alice").await;
        let storage = app.account_storage("alice").unwrap().app_storage();

        // 1st transient failure on a live delivery: spilled with the short
        // 2-second initial retry floor (`attempts = 0`).
        let mut live = delivery(21);
        live.account_id = MemberId::new(hex::decode(&account.account_id_hex).unwrap());
        app.inner
            .relay_plane
            .route_account_delivery_for_test(live.clone());
        let transport_nostr::AccountDeliveryReceive::Delivery(popped) =
            tokio::time::timeout(Duration::from_secs(5), client.receive_next_delivery())
                .await
                .expect("live delivery arrives")
                .unwrap()
        else {
            panic!("expected live delivery");
        };
        let before_first = unix_now_seconds();
        client
            .history_recovery
            .test_state()
            .released_backfill_reload_pending = true;
        client.fail_next_released_backfill_reload = true;
        assert!(matches!(
            client
                .ingest_live_received_delivery(*popped)
                .await
                .expect("first transient failure spills"),
            crate::client::LiveDeliveryOutcome::DeferredToSpill(_)
        ));
        let first_retry_at = storage
            .spilled_account_deliveries(10, before_first)
            .unwrap()
            .next_retry_at
            .expect("first spill sets a deferred retry floor");
        assert!(
            first_retry_at >= before_first + super::LIVE_TRANSIENT_SPILL_INITIAL_DELAY_SECS
                && first_retry_at
                    <= unix_now_seconds() + super::LIVE_TRANSIENT_SPILL_INITIAL_DELAY_SECS,
            "first transient failure must schedule the short initial floor (got {first_retry_at} vs {before_first})"
        );

        // 2nd consecutive transient failure once the spilled row becomes due:
        // stays isolated (`DeferredToSpill`) and `defer_spilled_account_delivery`
        // moves it onto the durable 60s+ exponential spill schedule.
        let transport_nostr::AccountDeliveryReceive::Delivery(spilled_retry) =
            tokio::time::timeout(Duration::from_secs(5), client.receive_next_delivery())
                .await
                .expect("initial 2s spill floor wakes receive_next_delivery")
                .unwrap()
        else {
            panic!("expected spilled retry delivery");
        };
        assert_eq!(spilled_retry.message.id, live.message.id);
        let before_second = unix_now_seconds();
        client
            .history_recovery
            .test_state()
            .released_backfill_reload_pending = true;
        client.fail_next_released_backfill_reload = true;
        assert!(matches!(
            client
                .ingest_live_received_delivery(*spilled_retry)
                .await
                .expect("second transient failure stays isolated in spill"),
            crate::client::LiveDeliveryOutcome::DeferredToSpill(_)
        ));
        let second_retry_at = storage
            .spilled_account_deliveries(10, before_second)
            .unwrap()
            .next_retry_at
            .expect("second failure defers row onto durable backoff");
        assert!(
            second_retry_at >= before_second + 60,
            "second consecutive failure must use durable 60s+ spill backoff (got {second_retry_at} vs {before_second})"
        );

        // Non-transient ingest errors (`fail_ingest_of` -> `BlockingTask`) are
        // NOT isolated into spill: they surface `Err` and keep the cursor pin.
        let pinned_at = unix_now_seconds().saturating_sub(2_000);
        let later = unix_now_seconds().saturating_add(1_000);
        let mut fatal = delivery(22);
        fatal.account_id = MemberId::new(hex::decode(&account.account_id_hex).unwrap());
        fatal.message.timestamp = Timestamp(pinned_at);
        app.inner
            .relay_plane
            .route_account_delivery_for_test(fatal.clone());
        let transport_nostr::AccountDeliveryReceive::Delivery(popped_fatal) =
            tokio::time::timeout(Duration::from_secs(5), client.receive_next_delivery())
                .await
                .expect("fatal delivery arrives")
                .unwrap()
        else {
            panic!("expected fatal delivery");
        };
        client.fail_ingest_of = Some(popped_fatal.message.id.clone());
        let err = client
            .ingest_live_received_delivery(*popped_fatal)
            .await
            .err()
            .expect("non-transient ingest error must surface for teardown fallback");
        assert!(!err.is_transient_live_receive_error());
        let capped = client.adapter.seal_transport_cursor(Some(later), |_| true);
        assert!(
            capped.is_none_or(|cursor| cursor < later),
            "non-transient ingest error must keep the adapter cursor pin held"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_receipt_check_busy_spills_without_dropping_and_releases_pin_only_when_stored() {
        let dir = tempfile::tempdir().unwrap();
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let mut app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        app.inner_mut().relay_plane =
            MarmotRelayPlane::new_with_loopback(Some(Duration::from_secs(120)), relay, true);
        let mut client = client_on_app_relay_plane(&app, "alice").await;
        let storage = app.account_storage("alice").unwrap();
        let now = unix_now_seconds();
        let pinned_at = now.saturating_sub(2_000);
        let later = now.saturating_add(1_000);

        // Route one live delivery and arm a one-shot receipt-check Busy error.
        let mut live = delivery(11);
        live.account_id = MemberId::new(hex::decode(&account.account_id_hex).unwrap());
        live.message.timestamp = Timestamp(pinned_at);
        app.inner
            .relay_plane
            .route_account_delivery_for_test(live.clone());

        client
            .history_recovery
            .test_state()
            .released_backfill_reload_pending = true;
        client.fail_next_released_backfill_reload = true;

        // `receive_next_delivery` no longer runs fallible receipt checks, so it
        // hands the delivery to the ingest boundary intact.
        let transport_nostr::AccountDeliveryReceive::Delivery(popped) =
            tokio::time::timeout(Duration::from_secs(5), client.receive_next_delivery())
                .await
                .expect("live delivery arrives")
                .unwrap()
        else {
            panic!("expected live delivery");
        };
        assert_eq!(popped.message.id, live.message.id);
        assert!(
            client.fail_next_released_backfill_reload,
            "receive_next_delivery must not run receipt checks before returning the delivery"
        );

        // The live ingest boundary catches the transient Busy error, durably
        // spills the delivery with backoff, and releases its adapter pin.
        let outcome = client
            .ingest_live_received_delivery(*popped)
            .await
            .expect("transient receipt-check Busy must be isolated via spill");
        assert!(matches!(
            outcome,
            crate::client::LiveDeliveryOutcome::DeferredToSpill(_)
        ));
        assert!(
            client.spill_retry_wait().is_some(),
            "deferred live spill must schedule a wakeup"
        );
        let spilled = storage
            .app_storage()
            .spilled_account_deliveries(10, u64::MAX >> 2)
            .unwrap()
            .deliveries;
        assert_eq!(spilled.len(), 1);
        assert_eq!(spilled[0].delivery.message.id, live.message.id);
        assert_eq!(
            client.adapter.seal_transport_cursor(Some(later), |_| true),
            Some(later),
            "cursor pin is released once the delivery is durably spilled"
        );
        client.adapter.unseal_transport_cursor(None);

        // If spilling hits Full, the adapter cursor pin MUST stay held.
        let mut blocked = delivery(12);
        blocked.account_id = MemberId::new(hex::decode(&account.account_id_hex).unwrap());
        blocked.message.timestamp = Timestamp(pinned_at);
        app.inner
            .relay_plane
            .route_account_delivery_for_test(blocked.clone());
        let transport_nostr::AccountDeliveryReceive::Delivery(popped_blocked) =
            tokio::time::timeout(Duration::from_secs(5), client.receive_next_delivery())
                .await
                .expect("second live delivery arrives")
                .unwrap()
        else {
            panic!("expected second live delivery");
        };
        let full = client
            .spill_failed_live_delivery_with_limits(
                &popped_blocked,
                storage_sqlite::DeliverySpillLimits {
                    max_rows: 0,
                    max_bytes: 0,
                },
            )
            .unwrap();
        assert_eq!(full, None, "tight spill limits must report Full");
        let capped = client.adapter.seal_transport_cursor(Some(later), |_| true);
        assert!(
            capped.is_none_or(|cursor| cursor < later),
            "a failed/full spill must keep the adapter cursor pin held (got {capped:?} vs {later})"
        );
        client.adapter.unseal_transport_cursor(None);

        // If persisting to SQLite fails because storage is closed, the cursor
        // pin also stays held and the error surfaces for teardown fallback.
        let _ = storage.close();
        let closed_err = client
            .spill_failed_live_delivery(&popped_blocked)
            .expect_err("closed storage must fail spill write");
        assert!(!closed_err.is_transient_live_receive_error());
        let capped_after_close = client.adapter.seal_transport_cursor(Some(later), |_| true);
        assert!(
            capped_after_close.is_none_or(|cursor| cursor < later),
            "a spill write error must keep the adapter cursor pin held"
        );
    }
}
