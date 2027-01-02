//! Sealed history deliveries to this account's other devices (mdk#2628 4.2b
//! and 4.2c, D60, D76, D77): a chat's history sent through the device group
//! to one sibling and readable only by it. `history_delivery.rs` holds the
//! format.
//!
//! Only the adder sends (D76). When this device's own Commit that adds a
//! sibling to a chat is confirmed, the engine records the sibling's slot in
//! the same transaction (`SiblingAddStorage`). A maintenance pass turns each
//! such add into an owed history before sending anything, then exports the
//! chat's history in inline bundles, seals each bundle's key and hash to the
//! receiver's history key, and sends one delivery per bundle. Whether the
//! sibling asks for history is read then. A send that reached no relay leaves
//! the history owed; a delivery that branch selection withdraws, or whose
//! queued publish later fails for good, makes it owed again. There are no
//! receipts: a withdrawal is acted on only when this device hears of it, so
//! one whose device-group record was evicted, or that a crash interrupted,
//! loses that history.
//!
//! A chat an MLS `ReInit` replaced (mdk#3976) has its predecessors' history
//! sent with its own, each predecessor's in bundles that carry the `ReInit`s
//! leading to the chat (`chat_history.rs`), all counted against the same
//! bundle limits. Every delivery names the chat the receiver was added to.
//!
//! A history longer than [`MAX_INLINE_BUNDLES`], or with an event too large
//! for one, goes through Blossom instead (D77): its newest
//! [`MAX_BLOSSOM_BUNDLES`] bundles of up to 8 MiB, older ones left out, each
//! uploaded as one blob with a fresh ephemeral upload key to the first of the
//! chat's Blossom endpoints that takes it. The upload runs off the account
//! worker ([`HistoryUpload`]); its deliveries are sent once every blob is
//! uploaded, each naming its server.
//! A failed upload or send waits and tries again, uploading afresh, until the
//! history is a week old. A chat with no Blossom endpoint gets no such
//! history. Blobs are never deleted, as attachment blobs are not.
//!
//! The receiver reads a delivery only from a sibling whose leaf is tagged,
//! only when it names this device, and only when it opens with this device's
//! history key. It imports an inline bundle through 4.2a once it holds the
//! chat and parks the delivery until then. It parks a Blossom delivery's
//! servers and fetches the blob off the worker once it holds the chat
//! ([`HistoryFetch`]), trying again after a failed fetch.
//!
//! Owed and parked deliveries go after a week. A history is owed from the
//! add's confirmation, so one is still sent when branch selection later
//! withdraws that Commit; the sibling imports it only if it joins the chat.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use cgka_traits::app_components::{BLOSSOM_LOCATOR_KIND_V1, DeviceSlotId};
use cgka_traits::app_event::MarmotAppEvent;
use cgka_traits::storage::{
    OutboundFanoutStorage as _, OutboundIntentStorage as _, SiblingAddStorage as _,
};
use cgka_traits::{EpochId, GroupId, MessageId, SendIntent, StorageError, Timestamp};
use marmot_session::{PendingPostLinkSiblingWelcomes, WallClockWindow};
use storage_sqlite::{
    DeviceGroupRecord, HistoryDeliveryReoweOutcome, OwedHistoryDelivery, ParkedBundle,
    ParkedHistoryDelivery, SqliteAccountStorage, SqliteAppStorage, history_delivery_expires_at,
    history_delivery_is_expired,
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::AppClient;
use super::chat_history::{
    ExportedBundle, HistorySegment, export_history, history_segments, newest_segment_starts,
};
use super::device_group::{Exchange, LoadedExchange, device_slot};
use crate::history_bundle::{ChatPosition, HISTORY_BUNDLE_MAX_PLAINTEXT, seal_history_bundle};
use crate::history_delivery::{
    DeliveredBundle, HistoryDelivery, INLINE_BUNDLE_MAX_PLAINTEXT, KIND_HISTORY_DELIVERY,
    MAX_BLOSSOM_BUNDLES, MAX_HISTORY_DELIVERY_CONTENT_BYTES, MAX_INLINE_BUNDLES,
    blossom_server_for_endpoint, delivery_context, inline_bundle_max_plaintext_for_ciphersuite,
    inline_bundle_max_plaintext_for_sealed_len, opened_key_and_hash, sealed_plaintext,
};
use crate::media::{BlossomHttpTransport, fetch_history_blob, upload_history_blob};
use crate::{AppError, MarmotApp};

const TRACE_TARGET: &str = "marmot_app::client::history_delivery";

/// The longest ciphertext a bundle has: its most plaintext and the AEAD tag.
const MAX_BUNDLE_CIPHERTEXT_BYTES: u64 = HISTORY_BUNDLE_MAX_PLAINTEXT as u64 + 16;
/// The first wait after a failed Blossom upload, send or fetch, in seconds;
/// each further failure doubles it, up to [`MAX_BLOSSOM_RETRY_SECS`].
const BLOSSOM_RETRY_SECS: u64 = 60;
const MAX_BLOSSOM_RETRY_SECS: u64 = 60 * 60;

/// When a Blossom upload, send or fetch that failed `attempts` times before
/// is tried again.
fn blossom_retry_at(now: u64, attempts: u64) -> u64 {
    let wait = (BLOSSOM_RETRY_SECS << attempts.min(6)).min(MAX_BLOSSOM_RETRY_SECS);
    now.saturating_add(wait)
}

/// How many fetches of a parked delivery's blob have failed.
fn parked_fetch_attempts(parked: &ParkedHistoryDelivery) -> u64 {
    match &parked.bundle {
        ParkedBundle::Blossom { fetch_attempts, .. } => *fetch_attempts,
        ParkedBundle::Inline(_) => 0,
    }
}

struct TrackedHistoryDeliverySends {
    /// Carriers still queued or retrying in durable transport fanout.
    live_in_flight: HashSet<String>,
    /// Carriers that failed terminally with zero acknowledgements and are still
    /// awaiting restart replay or retained `history_delivery_failed` handoff.
    failed_handoff: HashSet<String>,
}

enum InlineBuildOutcome {
    Ready(Vec<MarmotAppEvent>),
    Oversized { sealed_len: usize },
    UseBlossom,
}

enum HistoryDeliverySendOutcome {
    /// Handed off to transport (accepted, retrying, or queued).
    Sent,
    /// Terminally rejected by every relay before leaving this pass.
    ReachedNoRelay,
    /// The owed history crossed the retention boundary before this carrier was
    /// handed off; the expired owed row was forgotten without publishing it.
    Expired,
}

/// Borrowed bundle encryption key and ciphertext digest sealed in a delivery.
/// Intentionally omits `Debug` so key bytes cannot be formatted.
#[derive(Clone, Copy)]
struct BundleSeal<'a> {
    key: &'a [u8; 32],
    ciphertext_sha256: &'a [u8; 32],
}

/// A parked history delivery opened with this device's history key.
/// Intentionally omits `Debug` so key bytes cannot be formatted.
struct OpenedParkedDelivery {
    chat: GroupId,
    from: DeviceSlotId,
    key: Zeroizing<[u8; 32]>,
    ciphertext_sha256: [u8; 32],
}

impl OpenedParkedDelivery {
    fn seal(&self) -> BundleSeal<'_> {
        BundleSeal {
            key: &self.key,
            ciphertext_sha256: &self.ciphertext_sha256,
        }
    }
}

/// Ephemeral tracking for the single in-flight detached Blossom history upload
/// so expiry can cancel it before another bundle starts and keep it counted
/// until the job exits.
pub(crate) struct ActiveHistoryUpload {
    group_id_hex: String,
    receiver_slot_hex: String,
    owed_at: u64,
    cancel: CancellationToken,
    running: Arc<AtomicBool>,
}

impl ActiveHistoryUpload {
    fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }
}

struct HistoryUploadRunGuard(Arc<AtomicBool>);

impl Drop for HistoryUploadRunGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// A history to send through Blossom, prepared on the account worker by
/// [`AppClient::prepare_history_upload`]. Running it exports, encrypts and
/// uploads each bundle off the worker, one at a time, holding only the
/// bundle keys it uploaded; [`AppClient::finish_history_upload`] then seals
/// them and sends the deliveries.
pub(crate) struct HistoryUpload {
    app: MarmotApp,
    source: DeviceGroupRecord,
    owed: OwedHistoryDelivery,
    storage: SqliteAccountStorage,
    chat: GroupId,
    servers: Vec<String>,
    transport: BlossomHttpTransport,
    allow_loopback_http: bool,
    cancel: CancellationToken,
    _run_guard: HistoryUploadRunGuard,
}

/// What a [`HistoryUpload`] uploaded, or why it stopped.
pub(crate) struct HistoryUploadOutcome {
    source: DeviceGroupRecord,
    owed: OwedHistoryDelivery,
    result: Result<Vec<UploadedBundle>, AppError>,
}

/// One uploaded bundle: what its delivery seals, and the server that holds it.
struct UploadedBundle {
    key: Zeroizing<[u8; 32]>,
    ciphertext_sha256: [u8; 32],
    server: String,
}

impl HistoryUpload {
    pub(crate) async fn run(self) -> HistoryUploadOutcome {
        let result = self.upload().await;
        let HistoryUpload {
            source,
            owed,
            _run_guard,
            ..
        } = self;
        drop(_run_guard);
        HistoryUploadOutcome {
            source,
            owed,
            result,
        }
    }

    fn is_expired_or_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
            || history_delivery_is_expired(self.owed.owed_at, self.app.wall_now_seconds())
    }

    async fn upload(&self) -> Result<Vec<UploadedBundle>, AppError> {
        if self.is_expired_or_cancelled() {
            return Err(AppError::BlobStore("history upload expired".into()));
        }
        let start_floor = self
            .owed
            .from_epoch
            .map(|epoch| (epoch, self.owed.from_timestamp.unwrap_or(0)));
        let export = |segment: Arc<HistorySegment>,
                      after: Option<ChatPosition>,
                      segment_floor: Option<(u64, u64)>| {
            let storage = self.storage.clone();
            let allow_loopback_http = self.allow_loopback_http;
            tokio::task::spawn_blocking(move || {
                export_history(
                    &storage,
                    &segment.group,
                    &segment.group_hex,
                    &segment.lineage,
                    after.as_ref(),
                    segment_floor,
                    HISTORY_BUNDLE_MAX_PLAINTEXT,
                    allow_loopback_http,
                )?
                .map(|ExportedBundle { bundle, .. }| {
                    Ok::<_, AppError>((seal_history_bundle(&bundle)?, bundle.to))
                })
                .transpose()
            })
        };
        let plan = {
            let (storage, group_id_hex) = (self.storage.clone(), hex::encode(self.chat.as_slice()));
            let allow_loopback_http = self.allow_loopback_http;
            tokio::task::spawn_blocking(move || {
                let segments = history_segments(&storage.app_storage(), &group_id_hex)?;
                let last_index = segments.len().saturating_sub(1);
                let starts = newest_segment_starts(
                    &storage,
                    &segments,
                    start_floor,
                    HISTORY_BUNDLE_MAX_PLAINTEXT,
                    MAX_BLOSSOM_BUNDLES,
                    allow_loopback_http,
                )?;
                let segments = segments.into_iter().map(Arc::new).collect::<Vec<_>>();
                Ok::<_, AppError>(
                    starts
                        .into_iter()
                        .map(|(at, start)| {
                            let floor = if at == last_index { start_floor } else { None };
                            (segments[at].clone(), start, floor)
                        })
                        .collect::<Vec<_>>(),
                )
            })
            .await
            .map_err(|_| AppError::BlockingTask("history export failed".into()))??
        };
        let mut uploaded = Vec::new();
        for (segment, start, segment_floor) in plan {
            let mut after = start;
            while uploaded.len() < MAX_BLOSSOM_BUNDLES {
                if self.is_expired_or_cancelled() {
                    return Err(AppError::BlobStore("history upload expired".into()));
                }
                let Some((sealed, to)) = export(segment.clone(), after, segment_floor)
                    .await
                    .map_err(|_| AppError::BlockingTask("history export failed".into()))??
                else {
                    break;
                };
                if self.is_expired_or_cancelled() {
                    return Err(AppError::BlobStore("history upload expired".into()));
                }
                let ciphertext_sha256_hex = hex::encode(sealed.ciphertext_sha256);
                let server = tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => {
                        return Err(AppError::BlobStore("history upload expired".into()));
                    }
                    result = upload_history_blob(
                        &self.servers,
                        Bytes::from(sealed.ciphertext),
                        &ciphertext_sha256_hex,
                        &self.transport,
                    ) => result?,
                };
                uploaded.push(UploadedBundle {
                    key: sealed.key,
                    ciphertext_sha256: sealed.ciphertext_sha256,
                    server,
                });
                after = Some(to);
            }
        }
        Ok(uploaded)
    }
}

/// A parked Blossom delivery to fetch, prepared on the account worker by
/// [`AppClient::prepare_history_fetch`]. Running it fetches the blob off the
/// worker; [`AppClient::finish_history_fetch`] imports it.
pub(crate) struct HistoryFetch {
    source: DeviceGroupRecord,
    parked: ParkedHistoryDelivery,
    servers: Vec<String>,
    ciphertext_sha256: [u8; 32],
    transport: BlossomHttpTransport,
}

/// What a [`HistoryFetch`] fetched, or why it did not.
pub(crate) struct HistoryFetchOutcome {
    source: DeviceGroupRecord,
    parked: ParkedHistoryDelivery,
    result: Result<Vec<u8>, AppError>,
}

impl HistoryFetch {
    /// Fetch the blob from each server in turn until one returns the bytes
    /// its hash names.
    pub(crate) async fn run(self) -> HistoryFetchOutcome {
        let mut result = Err(AppError::BlobStore("history blob has no server".into()));
        for server in &self.servers {
            result = fetch_history_blob(
                server,
                &self.ciphertext_sha256,
                MAX_BUNDLE_CIPHERTEXT_BYTES,
                &self.transport,
            )
            .await;
            if result.is_ok() {
                break;
            }
        }
        HistoryFetchOutcome {
            source: self.source,
            parked: self.parked,
            result,
        }
    }
}

impl AppClient {
    fn history_storage(&self) -> Result<SqliteAppStorage, AppError> {
        Ok(self.app.account_storage(&self.state.label)?.app_storage())
    }

    // Detached HTTP work is bound to the actual trust row at preparation.
    // A Made cut cannot retarget its result to the new group.
    fn history_source(&self) -> Result<Option<DeviceGroupRecord>, AppError> {
        Ok(self
            .history_storage()?
            .device_groups()?
            .into_iter()
            .find(|record| record.trust.is_trusted()))
    }

    fn history_work_is_current(
        &self,
        source: &DeviceGroupRecord,
        still_owed: impl FnOnce(&SqliteAppStorage) -> cgka_traits::storage::StorageResult<bool>,
    ) -> Result<bool, AppError> {
        let current = self.history_storage()?.device_group(&source.group_id_hex)?;
        Ok(current.as_ref() == Some(source) && still_owed(&self.history_storage()?)?)
    }

    fn tagged_history_exchange(&mut self) -> Result<Option<Exchange>, AppError> {
        Ok(self
            .device_group_exchange()?
            .filter(|exchange| exchange.tagged))
    }

    /// Upgrade any persisted pre-change history-delivery fanout whose
    /// `await_failure_projection` defaulted to `false` so terminal 0-ack
    /// failure keeps its durable record until `history_delivery_failed`
    /// commits and acknowledges it (mdk#5232).
    ///
    /// Scoped strictly to device groups when `history_delivery_sends` is
    /// non-empty so an unreadable outbox record in an ordinary chat never
    /// aborts account open and per-group quarantine stays intact.
    pub(crate) fn upgrade_legacy_history_delivery_fanouts(&self) -> Result<(), AppError> {
        let app_storage = self.history_storage()?;
        if !app_storage.has_history_delivery_sends()? {
            return Ok(());
        }
        for device_group in app_storage.device_groups()? {
            let Ok(group_bytes) = hex::decode(&device_group.group_id_hex) else {
                continue;
            };
            let device_group_id = GroupId::new(group_bytes);
            let fanouts = match self
                .engine_storage
                .list_outbound_fanouts_for_group(&device_group_id)
            {
                Ok(fanouts) => fanouts,
                // Preserve per-group quarantine if a device group's own fanout
                // table contains an unreadable record; hydration quarantines it
                // without locking the user out of healthy chats.
                Err(StorageError::Serialization(_)) => continue,
                Err(error) => return Err(error.into()),
            };
            for mut fanout in fanouts {
                let Some(application) = fanout.application_message() else {
                    continue;
                };
                if application.await_failure_projection || fanout.outcome().accepted_targets > 0 {
                    continue;
                }
                if app_storage
                    .history_delivery_send_destination(&application.app_event_id)?
                    .is_none()
                {
                    continue;
                }
                if fanout.enable_await_failure_projection() {
                    self.engine_storage.put_outbound_fanout(&fanout)?;
                }
            }
        }
        Ok(())
    }

    /// Maintenance's history-delivery pass: expire week-old deliveries,
    /// import parked ones whose chat this device now holds, owe the history
    /// of each chat this device added a sibling to, then send what is owed. A
    /// pass that fails waits for the next.
    pub(crate) async fn drive_history_deliveries(&mut self) {
        if self.runtime.maintenance_is_paused() || !self.app.device_groups_enabled() {
            return;
        }
        let result = match self
            .import_parked_history_deliveries()
            .and_then(|()| self.owe_added_siblings_history())
        {
            Ok(()) => self.send_owed_history_deliveries().await,
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "drive_history_deliveries",
                error_kind = error.privacy_safe_kind(),
                "history deliveries were not settled; retrying at the next maintenance pass"
            );
        }
    }

    /// Owe each sibling that one of this device's own confirmed Commits added
    /// to a chat the chat's history, counted from the add, then forget the
    /// add. An add a week old is forgotten unowed, as its history would have
    /// been. Owing again what is already owed changes nothing, so a crash
    /// between the two only owes it again.
    fn owe_added_siblings_history(&self) -> Result<(), AppError> {
        let account = self.app.account_storage(&self.state.label)?;
        let storage = account.app_storage();
        let now = self.wall_now_seconds();
        for add in account.sibling_adds()? {
            if !history_delivery_is_expired(add.added_at, now) {
                let group_id_hex = hex::encode(add.group_id.as_slice());
                let slot_hex = hex::encode(add.slot);
                storage.owe_history_delivery(&group_id_hex, &slot_hex, add.added_at)?;
                self.note_history_dispatch_changed();
            }
            account.forget_sibling_add(&add)?;
        }
        Ok(())
    }

    /// Send each owed history, one delivery per bundle. Each delivery's chat
    /// and receiver are recorded before it is sent, so its withdrawal can owe
    /// the history again. A delivery that reached no relay stops the pass
    /// with its history still owed; sending one twice costs the receiver only
    /// the download, since import never adds a row twice. A history that can
    /// no longer be sent is forgotten.
    async fn send_owed_history_deliveries(&mut self) -> Result<(), AppError> {
        // Siblings read nothing this device sends until its leaf is tagged.
        let Some(exchange) = self.tagged_history_exchange()? else {
            return Ok(());
        };
        let storage = self.history_storage()?;
        let mut sent = 0;
        let mut first_error = None;
        let mut held = None;
        for owed in storage.unsent_history_deliveries()? {
            // One going through Blossom is the upload's.
            if owed.blossom_due_at.is_some() {
                continue;
            }
            if history_delivery_is_expired(owed.owed_at, self.wall_now_seconds()) {
                storage.forget_history_delivery(&owed)?;
                self.mark_read_state_dirty();
                continue;
            }
            match self.history_settings_ready(&exchange, &owed, &mut held) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(error) => {
                    first_error.get_or_insert(error);
                    continue;
                }
            }
            let events = match self.inline_history_deliveries(&exchange, &owed) {
                Ok(Some(events)) => events,
                Ok(None) => {
                    storage.send_history_delivery_by_blossom(&owed, self.wall_now_seconds())?;
                    self.note_history_dispatch_changed();
                    continue;
                }
                Err(AppError::DeviceGroupRefused(reason)) => {
                    storage.forget_history_delivery(&owed)?;
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "send_owed_history_deliveries",
                        reason,
                        "an owed history cannot be sent and is forgotten"
                    );
                    continue;
                }
                Err(error) => return Err(error),
            };
            let mut expired = false;
            for event in events {
                let outcome = self
                    .send_history_delivery(&storage, &exchange, &owed, event)
                    .await?;
                held = None;
                match outcome {
                    HistoryDeliverySendOutcome::Sent => sent += 1,
                    HistoryDeliverySendOutcome::ReachedNoRelay => {
                        return first_error.map_or(Ok(()), Err);
                    }
                    HistoryDeliverySendOutcome::Expired => {
                        expired = true;
                        tracing::debug!(
                            target: TRACE_TARGET,
                            method = "send_owed_history_deliveries",
                            "an owed history expired before its next delivery and is forgotten"
                        );
                        break;
                    }
                }
            }
            if !expired {
                storage.mark_history_delivery_sent(&owed, self.wall_now_seconds())?;
            }
        }
        if sent > 0 {
            tracing::debug!(
                target: TRACE_TARGET,
                method = "send_owed_history_deliveries",
                deliveries = sent,
                "history deliveries sent"
            );
        }
        first_error.map_or(Ok(()), Err)
    }

    async fn send_history_delivery(
        &mut self,
        storage: &SqliteAppStorage,
        exchange: &Exchange,
        owed: &OwedHistoryDelivery,
        event: MarmotAppEvent,
    ) -> Result<HistoryDeliverySendOutcome, AppError> {
        let now = self.wall_now_seconds();
        if history_delivery_is_expired(owed.owed_at, now) {
            storage.forget_history_delivery(owed)?;
            self.mark_read_state_dirty();
            return Ok(HistoryDeliverySendOutcome::Expired);
        }
        storage.record_history_delivery_send_for_owed(&event.id, owed, now)?;
        if self
            .send_device_group_event(&exchange.group_id, event)
            .await?
        {
            Ok(HistoryDeliverySendOutcome::Sent)
        } else {
            Ok(HistoryDeliverySendOutcome::ReachedNoRelay)
        }
    }

    /// Readiness is checked before D76's terminal destination checks: a local
    /// settings edit still awaiting recovery neither sends nor forgets debt.
    /// Invalid destinations still reach the ordinary terminal check below.
    fn history_settings_ready(
        &mut self,
        exchange: &Exchange,
        owed: &OwedHistoryDelivery,
        held: &mut Option<Vec<GroupId>>,
    ) -> Result<bool, AppError> {
        let Ok(slot) = device_slot(&owed.receiver_slot_hex) else {
            return Ok(true);
        };
        self.device_setting_ready(exchange, &slot, held, |settings| settings.bring_history)
    }

    /// Who `owed` goes to and for which chat: the receiver, while it is a
    /// sibling that asks for history with a key this device can seal to, and
    /// the chat, while this device holds it. Refused otherwise.
    fn history_destination(
        &self,
        exchange: &Exchange,
        owed: &OwedHistoryDelivery,
    ) -> Result<(DeviceSlotId, GroupId), AppError> {
        self.history_destination_for(exchange, &owed.receiver_slot_hex, &owed.group_id_hex)
    }

    fn history_destination_for(
        &self,
        exchange: &Exchange,
        receiver_slot_hex: &str,
        group_id_hex: &str,
    ) -> Result<(DeviceSlotId, GroupId), AppError> {
        let refused = AppError::DeviceGroupRefused;
        let receiver = device_slot(receiver_slot_hex)
            .ok()
            .filter(|slot| exchange.is_sibling(slot))
            .ok_or(refused("history_delivery_receiver"))?;
        let entry = &exchange.roster.devices[&receiver];
        if !entry.settings.bring_history {
            return Err(refused("history_delivery_not_wanted"));
        }
        if entry.history_key.is_none() {
            return Err(refused("history_delivery_key"));
        }
        let chat = hex::decode(group_id_hex)
            .map(GroupId::new)
            .map_err(|_| refused("history_delivery_chat"))?;
        match self.history_chat(&chat) {
            Ok(_) => Ok((receiver, chat)),
            Err(AppError::UnknownGroup(_) | AppError::DeviceGroupRefused(_)) => {
                Err(refused("history_delivery_chat"))
            }
            // A storage failure is not a refusal: the history stays owed.
            Err(error) => Err(error),
        }
    }

    /// The deliveries that carry `owed` inline: the chat's whole history in
    /// at most [`MAX_INLINE_BUNDLES`] bundles, each sealed to the receiver.
    /// None when it needs more, or an event too large for an inline bundle,
    /// so it goes through Blossom.
    fn inline_history_deliveries(
        &self,
        exchange: &Exchange,
        owed: &OwedHistoryDelivery,
    ) -> Result<Option<Vec<MarmotAppEvent>>, AppError> {
        let (receiver, chat) = self.history_destination(exchange, owed)?;
        let device_group_ciphersuite = self.runtime.group_ciphersuite_id(&exchange.group_id)?;
        let initial_max = inline_bundle_max_plaintext_for_ciphersuite(device_group_ciphersuite)
            .min(INLINE_BUNDLE_MAX_PLAINTEXT);
        let start_floor = owed
            .from_epoch
            .map(|epoch| (epoch, owed.from_timestamp.unwrap_or(0)));
        let build = |limit| {
            self.build_inline_delivery_events(
                exchange,
                device_group_ciphersuite,
                &receiver,
                &chat,
                start_floor,
                limit,
            )
        };
        match build(initial_max)? {
            InlineBuildOutcome::Ready(events) => Ok(Some(events)),
            InlineBuildOutcome::UseBlossom => Ok(None),
            InlineBuildOutcome::Oversized { sealed_len } => {
                let tightened =
                    inline_bundle_max_plaintext_for_sealed_len(sealed_len, chat.as_slice().len())
                        .min(INLINE_BUNDLE_MAX_PLAINTEXT);
                if tightened == 0 || tightened >= initial_max {
                    return Ok(None);
                }
                match build(tightened)? {
                    InlineBuildOutcome::Ready(events) => Ok(Some(events)),
                    InlineBuildOutcome::Oversized { .. } | InlineBuildOutcome::UseBlossom => {
                        Ok(None)
                    }
                }
            }
        }
    }

    fn build_inline_delivery_events(
        &self,
        exchange: &Exchange,
        device_group_ciphersuite: u16,
        receiver: &DeviceSlotId,
        chat: &GroupId,
        start_floor: Option<(u64, u64)>,
        max_plaintext: usize,
    ) -> Result<InlineBuildOutcome, AppError> {
        let storage = self.app.account_storage(&self.state.label)?;
        let allow_loopback_http = self.app.allow_loopback_blob_endpoints();
        let mut bundles = Vec::new();
        let segments = history_segments(&storage.app_storage(), &hex::encode(chat.as_slice()))?;
        let last_index = segments.len().saturating_sub(1);
        for (at, segment) in segments.into_iter().enumerate() {
            if start_floor.is_some() && at != last_index {
                continue;
            }
            let segment_floor = if at == last_index { start_floor } else { None };
            let mut after = None;
            while let Some(exported) = export_history(
                &storage,
                &segment.group,
                &segment.group_hex,
                &segment.lineage,
                after.as_ref(),
                segment_floor,
                max_plaintext,
                allow_loopback_http,
            )? {
                if bundles.len() == MAX_INLINE_BUNDLES || exported.left_out_oversized {
                    return Ok(InlineBuildOutcome::UseBlossom);
                }
                after = Some(exported.bundle.to.clone());
                bundles.push(exported.bundle);
            }
        }
        let mut events = Vec::with_capacity(bundles.len());
        for bundle in &bundles {
            let sealed_bundle = seal_history_bundle(bundle)?;
            match self.try_history_delivery_event(
                exchange,
                device_group_ciphersuite,
                receiver,
                chat,
                BundleSeal {
                    key: &sealed_bundle.key,
                    ciphertext_sha256: &sealed_bundle.ciphertext_sha256,
                },
                DeliveredBundle::Inline(sealed_bundle.ciphertext),
            )? {
                Ok(event) => events.push(event),
                Err(sealed_len) => return Ok(InlineBuildOutcome::Oversized { sealed_len }),
            }
        }
        Ok(InlineBuildOutcome::Ready(events))
    }

    /// The delivery of one bundle to `receiver`, its key and hash sealed to
    /// the receiver's history key.
    pub(crate) fn history_delivery_event(
        &self,
        exchange: &Exchange,
        receiver: &DeviceSlotId,
        chat: &GroupId,
        key: &[u8; 32],
        ciphertext_sha256: &[u8; 32],
        bundle: DeliveredBundle,
    ) -> Result<MarmotAppEvent, AppError> {
        let device_group_ciphersuite = self.runtime.group_ciphersuite_id(&exchange.group_id)?;
        self.try_history_delivery_event(
            exchange,
            device_group_ciphersuite,
            receiver,
            chat,
            BundleSeal {
                key,
                ciphertext_sha256,
            },
            bundle,
        )?
        .map_err(|_| AppError::DeviceGroupRefused("history_delivery_too_large"))
    }

    fn try_history_delivery_event(
        &self,
        exchange: &Exchange,
        device_group_ciphersuite: u16,
        receiver: &DeviceSlotId,
        chat: &GroupId,
        seal: BundleSeal<'_>,
        bundle: DeliveredBundle,
    ) -> Result<Result<MarmotAppEvent, usize>, AppError> {
        let refused = AppError::DeviceGroupRefused;
        let history_key = exchange.roster.devices[receiver]
            .history_key
            .as_deref()
            .ok_or(refused("history_delivery_key"))?;
        let sealed = self
            .runtime
            .seal_history_for_ciphersuite(
                history_key,
                &delivery_context(&exchange.own_slot, receiver, chat.as_slice()),
                &sealed_plaintext(seal.key, seal.ciphertext_sha256),
                device_group_ciphersuite,
            )?
            .ok_or(refused("history_delivery_key"))?;
        let sealed_len = sealed.len();
        let content = HistoryDelivery {
            from: exchange.own_slot,
            to: *receiver,
            chat: chat.as_slice().to_vec(),
            sealed,
            bundle,
        }
        .encode();
        if content.len() > MAX_HISTORY_DELIVERY_CONTENT_BYTES {
            return Ok(Err(sealed_len));
        }
        Ok(Ok(self.device_group_event(KIND_HISTORY_DELIVERY, content)?))
    }

    /// The Blossom servers this device uploads `chat`'s history to: the
    /// chat's Blossom endpoints, each named as a delivery can name it, once,
    /// allowed by the transport's static contact policy. Refused when there
    /// are none; DNS and transfer failures still retry.
    fn history_blossom_servers(&self, chat: &GroupId) -> Result<Vec<String>, AppError> {
        let allow_loopback = self.app.allow_loopback_blob_endpoints();
        // A lookup failure stays an error, to retry; a chat with no media
        // policy has no Blossom endpoint, for good.
        let servers = self
            .try_encrypted_media_for_group(chat)?
            .endpoint_policy()
            .map_err(|_| AppError::DeviceGroupRefused("history_delivery_no_blossom"))?
            .default_blob_endpoints
            .into_iter()
            .filter(|endpoint| endpoint.locator_kind == BLOSSOM_LOCATOR_KIND_V1)
            .filter_map(|endpoint| blossom_server_for_endpoint(&endpoint.base_url))
            .filter(|server| crate::media::blossom_upload_endpoint_allowed(server, allow_loopback))
            .fold(Vec::new(), |mut servers, server| {
                if !servers.contains(&server) {
                    servers.push(server);
                }
                servers
            });
        if servers.is_empty() {
            return Err(AppError::DeviceGroupRefused("history_delivery_no_blossom"));
        }
        Ok(servers)
    }

    /// The next history due to go through Blossom, ready to upload off the
    /// worker. One that can no longer be sent is forgotten, including one
    /// whose chat has no Blossom endpoint.
    pub(crate) fn prepare_history_upload(&mut self) -> Result<Option<HistoryUpload>, AppError> {
        if self.runtime.maintenance_is_paused() || !self.app.device_groups_enabled() {
            return Ok(None);
        }
        let Some(exchange) = self.tagged_history_exchange()? else {
            return Ok(None);
        };
        let Some(source) = self.history_source()? else {
            return Ok(None);
        };
        let account = self.app.account_storage(&self.state.label)?;
        let storage = account.app_storage();
        let now = self.wall_now_seconds();
        // One history that fails to prepare backs off and never holds up the
        // ones behind it.
        let defer_unprepared = |owed: &OwedHistoryDelivery, error: AppError| {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "prepare_history_upload",
                error_kind = error.privacy_safe_kind(),
                "an owed history was not prepared; retrying later"
            );
            let retry_at = blossom_retry_at(now, owed.blossom_attempts);
            storage.defer_blossom_history_delivery(owed, retry_at)
        };
        let mut held = None;
        for owed in storage.due_blossom_history_deliveries(now)? {
            if history_delivery_is_expired(owed.owed_at, now) {
                storage.forget_history_delivery(&owed)?;
                self.mark_read_state_dirty();
                continue;
            }
            match self.history_settings_ready(&exchange, &owed, &mut held) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(error) => {
                    defer_unprepared(&owed, error)?;
                    continue;
                }
            }
            let prepared = self
                .history_destination(&exchange, &owed)
                .and_then(|(_, chat)| Ok((self.history_blossom_servers(&chat)?, chat)));
            let (servers, chat) = match prepared {
                Ok(prepared) => prepared,
                Err(AppError::DeviceGroupRefused(reason)) => {
                    storage.forget_history_delivery(&owed)?;
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "prepare_history_upload",
                        reason,
                        "an owed history cannot be sent and is forgotten"
                    );
                    continue;
                }
                Err(error) => {
                    defer_unprepared(&owed, error)?;
                    continue;
                }
            };
            let cancel = CancellationToken::new();
            let running = Arc::new(AtomicBool::new(true));
            self.active_history_upload = Some(Arc::new(ActiveHistoryUpload {
                group_id_hex: owed.group_id_hex.clone(),
                receiver_slot_hex: owed.receiver_slot_hex.clone(),
                owed_at: owed.owed_at,
                cancel: cancel.clone(),
                running: Arc::clone(&running),
            }));
            self.mark_read_state_dirty();
            return Ok(Some(HistoryUpload {
                app: self.app.clone(),
                source,
                owed,
                storage: account,
                chat,
                servers,
                transport: self.blossom_http_transport.clone(),
                allow_loopback_http: self.app.allow_loopback_blob_endpoints(),
                cancel,
                _run_guard: HistoryUploadRunGuard(running),
            }));
        }
        Ok(None)
    }

    /// Send the deliveries of a history whose blobs were uploaded, each
    /// naming the server that holds its blob, and mark it sent. An upload or
    /// send that failed tries again later; a history that can no longer be
    /// sent is forgotten. Returns whether completion was handled without an
    /// error, so another ready history may start at once.
    pub(crate) async fn finish_history_upload(&mut self, outcome: HistoryUploadOutcome) -> bool {
        let HistoryUploadOutcome {
            source,
            owed,
            result,
        } = outcome;
        if self.active_history_upload.as_ref().is_some_and(|active| {
            active.group_id_hex == owed.group_id_hex
                && active.receiver_slot_hex == owed.receiver_slot_hex
        }) {
            self.active_history_upload = None;
            self.mark_read_state_dirty();
        }
        let current = self.history_work_is_current(&source, |storage| {
            storage.history_delivery_is_current(&owed)
        });
        match current {
            Ok(false) => return true,
            Err(error) => {
                tracing::warn!(target: TRACE_TARGET, method = "finish_history_upload",
                    error_kind = error.privacy_safe_kind(), "history upload ownership could not be read");
                return false;
            }
            Ok(true) => {}
        }
        if history_delivery_is_expired(owed.owed_at, self.wall_now_seconds()) {
            let Ok(storage) = self.history_storage() else {
                return false;
            };
            if storage.forget_history_delivery(&owed).is_err() {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "finish_history_upload",
                    "an expired uploaded history could not be forgotten"
                );
                return false;
            }
            self.mark_read_state_dirty();
            tracing::debug!(
                target: TRACE_TARGET,
                method = "finish_history_upload",
                "an uploaded history expired before publish and is forgotten"
            );
            return true;
        }
        let Err(error) = self.send_uploaded_history(&owed, result).await else {
            return true;
        };
        tracing::warn!(
            target: TRACE_TARGET,
            method = "finish_history_upload",
            error_kind = error.privacy_safe_kind(),
            "an uploaded history was not sent; retrying later"
        );
        if let Ok(storage) = self.history_storage() {
            let now = self.wall_now_seconds();
            if history_delivery_is_expired(owed.owed_at, now) {
                let _ = storage.forget_history_delivery(&owed);
                self.mark_read_state_dirty();
            } else {
                let retry_at = blossom_retry_at(now, owed.blossom_attempts);
                let _ = storage.defer_blossom_history_delivery(&owed, retry_at);
            }
        }
        false
    }

    async fn send_uploaded_history(
        &mut self,
        owed: &OwedHistoryDelivery,
        uploaded: Result<Vec<UploadedBundle>, AppError>,
    ) -> Result<(), AppError> {
        let storage = self.history_storage()?;
        let forget = |reason| {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "finish_history_upload",
                reason,
                "an owed history cannot be sent and is forgotten"
            );
            storage.forget_history_delivery(owed)
        };
        let uploaded = match uploaded {
            Ok(uploaded) => uploaded,
            Err(AppError::DeviceGroupRefused(reason)) => return Ok(forget(reason)?),
            Err(error) => return Err(error),
        };
        let Some(exchange) = self.tagged_history_exchange()? else {
            return Err(AppError::DeviceGroupRefused("not_trusted_device_group"));
        };
        let mut held = None;
        if !self.history_settings_ready(&exchange, owed, &mut held)? {
            // The upload completed, but its new carrier can wait. Keep the
            // ordinary debt and retry/expiry policy; no sent outcome is held.
            return Ok(());
        }
        let (receiver, chat) = match self.history_destination(&exchange, owed) {
            Ok(destination) => destination,
            Err(AppError::DeviceGroupRefused(reason)) => return Ok(forget(reason)?),
            Err(error) => return Err(error),
        };
        let mut sent = 0;
        let mut expired = false;
        for bundle in &uploaded {
            if history_delivery_is_expired(owed.owed_at, self.wall_now_seconds()) {
                storage.forget_history_delivery(owed)?;
                self.mark_read_state_dirty();
                expired = true;
                break;
            }
            let event = match self.history_delivery_event(
                &exchange,
                &receiver,
                &chat,
                &bundle.key,
                &bundle.ciphertext_sha256,
                DeliveredBundle::Blossom(vec![bundle.server.clone()]),
            ) {
                Ok(event) => event,
                Err(AppError::DeviceGroupRefused(reason)) => return Ok(forget(reason)?),
                Err(error) => return Err(error),
            };
            match self
                .send_history_delivery(&storage, &exchange, owed, event)
                .await?
            {
                HistoryDeliverySendOutcome::Sent => sent += 1,
                HistoryDeliverySendOutcome::ReachedNoRelay => {
                    return Err(AppError::BlobStore(
                        "a history delivery reached no relay".into(),
                    ));
                }
                HistoryDeliverySendOutcome::Expired => {
                    expired = true;
                    break;
                }
            }
        }
        if expired {
            tracing::debug!(
                target: TRACE_TARGET,
                method = "finish_history_upload",
                sent_deliveries = sent,
                "an uploaded history expired before its next delivery and is forgotten"
            );
            return Ok(());
        }
        storage.mark_history_delivery_sent(owed, self.wall_now_seconds())?;
        tracing::debug!(
            target: TRACE_TARGET,
            method = "finish_history_upload",
            deliveries = sent,
            "history deliveries sent through Blossom"
        );
        Ok(())
    }

    /// The next parked Blossom delivery due to be fetched for a chat this
    /// device holds, ready to fetch off the worker. One whose sender is no
    /// longer a sibling, or that no longer opens, is dropped.
    pub(crate) fn prepare_history_fetch(&mut self) -> Result<Option<HistoryFetch>, AppError> {
        if self.runtime.maintenance_is_paused() || !self.app.device_groups_enabled() {
            return Ok(None);
        }
        let Some(exchange) = self.device_group_exchange()? else {
            return Ok(None);
        };
        let Some(source) = self.history_source()? else {
            return Ok(None);
        };
        let storage = self.history_storage()?;
        for parked in storage.due_parked_history_fetches(self.wall_now_seconds(), usize::MAX)? {
            let ParkedBundle::Blossom { servers, .. } = &parked.bundle else {
                continue;
            };
            if self.state.groups.get_hex(&parked.group_id_hex).is_none() {
                continue;
            }
            match self.open_parked_history_delivery(&exchange, &parked) {
                Ok(opened) => {
                    return Ok(Some(HistoryFetch {
                        source,
                        servers: servers.clone(),
                        parked,
                        ciphertext_sha256: opened.ciphertext_sha256,
                        transport: self.blossom_http_transport.clone(),
                    }));
                }
                Err(AppError::DeviceGroupRefused(reason)) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "prepare_history_fetch",
                        reason,
                        "a parked history delivery was refused"
                    );
                    storage.drop_parked_history_delivery(&parked.app_event_id)?;
                }
                Err(error) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "prepare_history_fetch",
                        error_kind = error.privacy_safe_kind(),
                        "a parked history delivery was not opened; retrying later"
                    );
                    storage.defer_parked_history_fetch(
                        &parked.app_event_id,
                        blossom_retry_at(self.wall_now_seconds(), parked_fetch_attempts(&parked)),
                    )?;
                }
            }
        }
        Ok(None)
    }

    /// Import a fetched blob and drop its parked delivery. A fetch that
    /// failed tries again later, as does an import that failed for any
    /// reason but a refusal. Returns whether the delivery was settled, so the
    /// next one may start at once.
    pub(crate) fn finish_history_fetch(&mut self, outcome: HistoryFetchOutcome) -> bool {
        let HistoryFetchOutcome {
            source,
            parked,
            result,
        } = outcome;
        let current = self.history_work_is_current(&source, |storage| {
            storage.parked_history_delivery_is_current(&parked)
        });
        match current {
            Ok(false) => return true,
            Err(error) => {
                tracing::warn!(target: TRACE_TARGET, method = "finish_history_fetch",
                    error_kind = error.privacy_safe_kind(), "history fetch ownership could not be read");
                return false;
            }
            Ok(true) => {}
        }
        // An unchanged trust row may still have no usable native exchange.
        // Keep its ordinary retry behavior; a trust cut was handled above.
        let imported = result.and_then(|ciphertext| {
            let Some(exchange) = self.device_group_exchange()? else {
                return Ok(false);
            };
            let opened = self.open_parked_history_delivery(&exchange, &parked)?;
            self.import_delivered_bundle(&opened.chat, &opened.from, opened.seal(), &ciphertext)
                .map(|()| true)
        });
        let Ok(storage) = self.history_storage() else {
            return false;
        };
        let defer = || {
            storage.defer_parked_history_fetch(
                &parked.app_event_id,
                blossom_retry_at(self.wall_now_seconds(), parked_fetch_attempts(&parked)),
            )
        };
        let mut progressed = true;
        let settled = match imported {
            Ok(true) => storage.drop_parked_history_delivery(&parked.app_event_id),
            Ok(false) => {
                progressed = false;
                defer()
            }
            Err(AppError::DeviceGroupRefused(reason)) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "finish_history_fetch",
                    reason,
                    "a parked history delivery was refused"
                );
                storage.drop_parked_history_delivery(&parked.app_event_id)
            }
            Err(error) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "finish_history_fetch",
                    error_kind = error.privacy_safe_kind(),
                    "a history blob was not imported; retrying later"
                );
                progressed = false;
                defer()
            }
        };
        if settled.is_err() {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "finish_history_fetch",
                "a parked history delivery was not settled"
            );
            return false;
        }
        progressed
    }

    /// Upload and fetch every due Blossom history in place, as the account
    /// worker does off it. Test support only.
    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) async fn drive_history_blobs(&mut self) {
        while let Ok(Some(upload)) = self.prepare_history_upload() {
            let outcome = upload.run().await;
            if !self.finish_history_upload(outcome).await {
                break;
            }
        }
        while let Ok(Some(fetch)) = self.prepare_history_fetch() {
            let outcome = fetch.run().await;
            if !self.finish_history_fetch(outcome) {
                break;
            }
        }
    }

    /// Read a delivery sent in the device group this device trusts. One for
    /// another device is ignored. One from anything but a sibling whose leaf
    /// is tagged, or that does not open with this device's history key, is
    /// refused. The bundle is imported when this device holds the chat and
    /// parked until it does.
    pub(crate) fn receive_history_delivery(
        &mut self,
        group_id: &GroupId,
        app_event_id: &str,
        sender: (EpochId, Option<u32>),
        content: &str,
    ) -> Result<(), AppError> {
        let exchange = self
            .device_group_exchange()?
            .filter(|exchange| exchange.group_id == *group_id)
            .ok_or(AppError::DeviceGroupRefused("not_trusted_device_group"))?;
        let delivery = HistoryDelivery::decode(content)?;
        if delivery.to != exchange.own_slot {
            return Ok(());
        }
        if !exchange.is_sibling(&delivery.from) {
            return Err(AppError::DeviceGroupRefused("history_delivery_sender"));
        }
        self.ensure_sent_by(group_id, &exchange.roster, sender, &delivery.from)?;
        // Opened now, so one that never opens is refused rather than parked.
        let (key, ciphertext_sha256) = self.open_history_delivery(
            &exchange,
            &delivery.from,
            &exchange.own_slot,
            &delivery.chat,
            &delivery.sealed,
        )?;
        let chat = GroupId::new(delivery.chat);
        let now = self.wall_now_seconds();
        let available = match self.history_chat(&chat) {
            Ok(_) => true,
            Err(AppError::UnknownGroup(_)) => false,
            Err(error) => return Err(error),
        };
        let bundle = match delivery.bundle {
            DeliveredBundle::Inline(bundle) if available => {
                return self.import_delivered_bundle(
                    &chat,
                    &delivery.from,
                    BundleSeal {
                        key: &key,
                        ciphertext_sha256: &ciphertext_sha256,
                    },
                    &bundle,
                );
            }
            DeliveredBundle::Inline(bundle) => ParkedBundle::Inline(bundle),
            // Fetched off the worker, once this device holds the chat; one
            // naming a chat that can carry no history is refused unfetched.
            DeliveredBundle::Blossom(servers) => ParkedBundle::Blossom {
                servers,
                fetch_due_at: now,
                fetch_attempts: 0,
            },
        };
        self.history_storage()?
            .park_history_delivery(&ParkedHistoryDelivery {
                app_event_id: app_event_id.to_owned(),
                group_id_hex: hex::encode(chat.as_slice()),
                sender_slot_hex: hex::encode(delivery.from),
                sealed: delivery.sealed,
                bundle,
                received_at: now,
            })?;
        self.note_history_dispatch_changed();
        Ok(())
    }

    /// Cancel any running detached Blossom history upload whose retention
    /// window has passed or whose destination/device-group eligibility is no
    /// longer valid. Called from explicit worker/maintenance seams so read-only
    /// `ReadState` publication never mutates upload cancellation state.
    pub(crate) fn cancel_expired_or_invalid_active_history_upload(&self) {
        let Some(active) = &self.active_history_upload else {
            return;
        };
        if !active.is_running() || active.cancel.is_cancelled() {
            return;
        }
        let now = self.wall_now_seconds();
        if history_delivery_is_expired(active.owed_at, now) || !self.app.device_groups_enabled() {
            active.cancel.cancel();
            return;
        }
        let exchange = match self.loaded_device_group_exchange() {
            Ok(LoadedExchange::Ready(exchange)) => exchange,
            Ok(LoadedExchange::Ineligible) => {
                active.cancel.cancel();
                return;
            }
            Ok(LoadedExchange::Unhydrated) | Err(_) => return,
        };
        let destination_valid = self
            .history_destination_valid_for_pending(
                &exchange,
                &active.receiver_slot_hex,
                &active.group_id_hex,
                &mut None,
                now.saturating_mul(1_000),
            )
            .map(|valid| valid.is_some())
            .unwrap_or(true);
        if !destination_valid {
            active.cancel.cancel();
        }
    }

    /// Drop week-old deliveries, then import each parked inline one whose
    /// chat this device now holds; a Blossom one waits for its fetch. A
    /// parked delivery goes once imported or refused, as when its sender is
    /// no longer a sibling; any other failure stops the pass and keeps it for
    /// the next.
    fn import_parked_history_deliveries(&mut self) -> Result<(), AppError> {
        let now = self.wall_now_seconds();
        self.cancel_expired_or_invalid_active_history_upload();
        let storage = self.history_storage()?;
        match self.active_history_delivery_send_event_ids() {
            Ok(keep_send_event_ids) => {
                storage.expire_history_deliveries_keeping_sends(now, &keep_send_event_ids)?;
            }
            Err(AppError::Storage(StorageError::Serialization(_))) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "import_parked_history_deliveries",
                    "could not decode device-group outbound fanouts; expiring owed and parked history deliveries while preserving send mappings"
                );
                storage.expire_history_deliveries_preserving_all_sends(now)?;
            }
            Err(error) => return Err(error),
        }
        let Some(exchange) = self.device_group_exchange()? else {
            return Ok(());
        };
        for group_id_hex in storage.parked_history_delivery_chats()? {
            if self.state.groups.get_hex(&group_id_hex).is_none() {
                continue;
            }
            for parked in storage.parked_history_deliveries(&group_id_hex)? {
                let ParkedBundle::Inline(bundle) = &parked.bundle else {
                    continue;
                };
                let imported = self
                    .open_parked_history_delivery(&exchange, &parked)
                    .and_then(|opened| {
                        self.import_delivered_bundle(
                            &opened.chat,
                            &opened.from,
                            opened.seal(),
                            bundle,
                        )
                    });
                match imported {
                    Ok(()) => {}
                    Err(AppError::DeviceGroupRefused(reason)) => {
                        tracing::warn!(
                            target: TRACE_TARGET,
                            method = "import_parked_history_deliveries",
                            reason,
                            "a parked history delivery was refused"
                        );
                    }
                    Err(error) => return Err(error),
                }
                storage.drop_parked_history_delivery(&parked.app_event_id)?;
            }
        }
        Ok(())
    }

    /// A parked delivery's chat, its sender while still a sibling, and its
    /// bundle key and hash, opened again with this device's history key.
    fn open_parked_history_delivery(
        &self,
        exchange: &Exchange,
        parked: &ParkedHistoryDelivery,
    ) -> Result<OpenedParkedDelivery, AppError> {
        let from = hex::decode(&parked.sender_slot_hex)
            .ok()
            .and_then(|bytes| DeviceSlotId::try_from(bytes).ok())
            .filter(|slot| exchange.is_sibling(slot))
            .ok_or(AppError::DeviceGroupRefused("history_delivery_sender"))?;
        let chat = hex::decode(&parked.group_id_hex)
            .map_err(|_| AppError::DeviceGroupRefused("history_delivery_chat"))?;
        let (key, ciphertext_sha256) =
            self.open_history_delivery(exchange, &from, &exchange.own_slot, &chat, &parked.sealed)?;
        Ok(OpenedParkedDelivery {
            chat: GroupId::new(chat),
            from,
            key,
            ciphertext_sha256,
        })
    }

    /// A delivery's bundle key and ciphertext hash, opened with this device's
    /// history key.
    fn open_history_delivery(
        &self,
        exchange: &Exchange,
        from: &DeviceSlotId,
        to: &DeviceSlotId,
        chat: &[u8],
        sealed: &[u8],
    ) -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), AppError> {
        let device_group_ciphersuite = self.runtime.group_ciphersuite_id(&exchange.group_id)?;
        let opened = self.runtime.open_history_for_ciphersuite(
            &delivery_context(from, to, chat),
            sealed,
            device_group_ciphersuite,
        )?;
        opened
            .as_deref()
            .and_then(opened_key_and_hash)
            .ok_or(AppError::DeviceGroupRefused("history_delivery_seal"))
    }

    /// Import one delivered bundle and announce what changed.
    fn import_delivered_bundle(
        &mut self,
        chat: &GroupId,
        from: &DeviceSlotId,
        seal: BundleSeal<'_>,
        bundle: &[u8],
    ) -> Result<(), AppError> {
        if let Some(update) =
            self.import_history_bundle(chat, from, seal.key, seal.ciphertext_sha256, bundle)?
        {
            self.pending_projection_updates.push(update);
        }
        Ok(())
    }

    /// Branch selection withdrew the device-group message `message_id`, of
    /// the delivery kind: when this device sent it, its history is owed again
    /// unless its retention window already expired.
    pub(crate) fn history_delivery_withdrawn(
        &mut self,
        group_id: &GroupId,
        message_id: &MessageId,
    ) -> Result<(), AppError> {
        let storage = self.history_storage()?;
        let Some(app_event_id) = storage.device_group_message_event_id(
            &hex::encode(group_id.as_slice()),
            &hex::encode(message_id.as_slice()),
        )?
        else {
            return Ok(());
        };
        let now = self.wall_now_seconds();
        match storage.owe_history_delivery_again_if_unexpired(&app_event_id, now, |attempts| {
            Some(blossom_retry_at(now, attempts))
        })? {
            HistoryDeliveryReoweOutcome::NotTracked => return Ok(()),
            HistoryDeliveryReoweOutcome::Restored(_) => {
                self.note_history_dispatch_changed();
                tracing::debug!(
                    target: TRACE_TARGET,
                    method = "history_delivery_withdrawn",
                    "a withdrawn history delivery is owed again"
                );
            }
            HistoryDeliveryReoweOutcome::Expired => {}
        }
        self.mark_read_state_dirty();
        Ok(())
    }

    /// The publish of `app_event_id` failed for good, perhaps in a drain after
    /// the send that queued it: when it was a history delivery, owe its
    /// history again unless its retention window already expired.
    pub(crate) fn history_delivery_failed(&self, app_event_id: &str) -> Result<(), AppError> {
        let storage = self.history_storage()?;
        let now = self.wall_now_seconds();
        match storage.owe_history_delivery_again_if_unexpired(app_event_id, now, |attempts| {
            Some(blossom_retry_at(now, attempts))
        })? {
            HistoryDeliveryReoweOutcome::NotTracked => return Ok(()),
            HistoryDeliveryReoweOutcome::Restored(_) => {
                self.note_history_dispatch_changed();
                tracing::debug!(
                    target: TRACE_TARGET,
                    method = "history_delivery_failed",
                    "a failed history delivery is owed again"
                );
            }
            HistoryDeliveryReoweOutcome::Expired => {}
        }
        self.mark_read_state_dirty();
        Ok(())
    }

    /// Test-policy hook: record that this device added the sibling at
    /// `receiver` to `chat`, as the engine does when its own Commit that
    /// adds it is confirmed.
    #[cfg(feature = "test-policy-overrides")]
    #[doc(hidden)]
    pub fn dev_record_sibling_add(
        &mut self,
        chat: &GroupId,
        receiver: &DeviceSlotId,
    ) -> Result<(), AppError> {
        Ok(self
            .app
            .account_storage(&self.state.label)?
            .record_sibling_adds(chat, &[*receiver], self.wall_now_seconds())?)
    }

    /// Whether `(receiver_slot_hex, group_id_hex)` still has a valid
    /// destination under [`Self::history_destination`], or is held pending an
    /// unsettled local `bring_history = true` edit on `receiver_slot_hex`
    /// (matching [`Self::history_settings_ready`] in the send loop while still
    /// checking `history_key` and `history_chat` and stopping on a settled
    /// disable).
    ///
    /// Returns `Ok(None)` when the destination is not valid, or
    /// `Ok(Some(hold_until))` when valid — where `hold_until` is the
    /// wall-clock expiry of an active device-group epoch-gap hold if validity
    /// depends on that hold.
    fn history_destination_valid_for_pending(
        &self,
        exchange: &Exchange,
        receiver_slot_hex: &str,
        group_id_hex: &str,
        device_group_hold: &mut Option<Option<Timestamp>>,
        now_ms: u64,
    ) -> Result<Option<Option<Timestamp>>, AppError> {
        let Ok(receiver) = device_slot(receiver_slot_hex) else {
            return Ok(None);
        };
        if !exchange.is_sibling(&receiver) {
            return Ok(None);
        }
        let entry = &exchange.roster.devices[&receiver];
        if entry.history_key.is_none() {
            return Ok(None);
        }
        let Ok(chat) = hex::decode(group_id_hex).map(GroupId::new) else {
            return Ok(None);
        };
        match self.history_chat(&chat) {
            Ok(_) => {}
            Err(AppError::UnknownGroup(_) | AppError::DeviceGroupRefused(_)) => return Ok(None),
            Err(error) => return Err(error),
        }
        let hold_until = if !entry.settings.bring_history {
            let (ready, hold_until) = self.device_setting_ready_for_device_group(
                exchange,
                &receiver,
                device_group_hold,
                now_ms,
                |settings| settings.bring_history,
            )?;
            if ready {
                return Ok(None);
            }
            hold_until
        } else {
            None
        };
        Ok(Some(hold_until))
    }

    pub(crate) fn active_history_upload_owed_at(&self) -> Option<u64> {
        self.active_history_upload
            .as_ref()
            .filter(|active| active.is_running())
            .map(|active| active.owed_at)
    }

    /// Whether outbound post-link sender work is currently pending or in
    /// flight on this device: owed sibling Welcomes (`kind:461`) or outbound
    /// chat history deliveries (`history_deliveries_owed` / `kind:473` /
    /// Blossom uploads). Always `false` while device groups are off or no
    /// device group is trusted (unless a detached Blossom upload is still
    /// winding down). Hydrates the trusted device group if needed.
    pub(crate) fn pending_post_link_sender_work(&mut self) -> Result<bool, AppError> {
        let active_upload_owed_at = self.active_history_upload_owed_at();
        if !self.app.device_groups_enabled() {
            return Ok(active_upload_owed_at.is_some());
        }
        let Some(exchange) = self.device_group_exchange()? else {
            return Ok(active_upload_owed_at.is_some());
        };
        self.pending_post_link_sender_work_for_exchange(&exchange, active_upload_owed_at)
            .map(|(work, _)| work)
    }

    /// Strictly read-only variant of [`Self::pending_post_link_sender_work`],
    /// returning `Ok((None, WallClockWindow::ALWAYS))` while the trusted
    /// device group is still unhydrated so `ReadState` stays unsettled and
    /// host queries fall back to the hydrating worker command. Also returns
    /// the wall-clock window over which the answer holds without a write.
    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) fn pending_post_link_sender_work_with_window(
        &self,
    ) -> Result<(Option<bool>, WallClockWindow), AppError> {
        self.pending_post_link_sender_work_with_window_for_upload(
            self.active_history_upload_owed_at(),
        )
    }

    pub(crate) fn pending_post_link_sender_work_with_window_for_upload(
        &self,
        active_upload_owed_at: Option<u64>,
    ) -> Result<(Option<bool>, WallClockWindow), AppError> {
        if !self.app.device_groups_enabled() {
            return Ok((
                Some(active_upload_owed_at.is_some()),
                WallClockWindow::ALWAYS,
            ));
        }
        let exchange = match self.loaded_device_group_exchange()? {
            LoadedExchange::Ready(exchange) => exchange,
            LoadedExchange::Unhydrated => return Ok((None, WallClockWindow::ALWAYS)),
            LoadedExchange::Ineligible => {
                return Ok((
                    Some(active_upload_owed_at.is_some()),
                    WallClockWindow::ALWAYS,
                ));
            }
        };
        let (work, window) =
            self.pending_post_link_sender_work_for_exchange(&exchange, active_upload_owed_at)?;
        Ok((Some(work), window))
    }

    fn pending_post_link_sender_work_for_exchange(
        &self,
        exchange: &Exchange,
        active_upload_owed_at: Option<u64>,
    ) -> Result<(bool, WallClockWindow), AppError> {
        let now = self.wall_now_seconds();
        let token = self.engine_storage.cgka_message_write_token()?;
        let pending_welcomes = if token.is_some()
            && *self
                .sibling_welcomes_empty_token
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                == token
        {
            PendingPostLinkSiblingWelcomes {
                welcomes: Vec::new(),
                has_stored_rows: false,
            }
        } else {
            let pending = self
                .runtime
                .pending_post_link_sibling_welcomes(Timestamp(now))?;
            if !pending.has_stored_rows
                && let Some(token) = token
                && self.engine_storage.cgka_message_write_token()? == Some(token)
            {
                *self
                    .sibling_welcomes_empty_token
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(token);
            }
            pending
        };
        let mut evaluated_against_now = pending_welcomes.has_stored_rows;
        let mut has_unbounded_work = false;
        let mut latest_expiry: Option<Timestamp> = None;
        let mut active_upload_expiry: Option<Timestamp> = None;
        let mut note_expiry = |expires_at: Timestamp| {
            latest_expiry = Some(latest_expiry.map_or(expires_at, |t| t.max(expires_at)));
        };

        if !pending_welcomes.welcomes.is_empty() {
            let excluded = self.excluded_sibling_slots(exchange)?;
            for pending in pending_welcomes.welcomes {
                if Self::sendable_sibling_welcome(&pending.welcome, exchange, &excluded).is_none() {
                    continue;
                }
                note_expiry(pending.expires_at);
            }
        }

        let account = self.app.account_storage(&self.state.label)?;
        let storage = account.app_storage();
        let now_ms = now.saturating_mul(1_000);
        let mut device_group_hold = None;
        for owed in storage.unsent_history_deliveries()? {
            evaluated_against_now = true;
            if history_delivery_is_expired(owed.owed_at, now) {
                continue;
            }
            let Some(hold_until) = self.history_destination_valid_for_pending(
                exchange,
                &owed.receiver_slot_hex,
                &owed.group_id_hex,
                &mut device_group_hold,
                now_ms,
            )?
            else {
                continue;
            };
            let expires_at = Timestamp(history_delivery_expires_at(owed.owed_at));
            note_expiry(hold_until.map_or(expires_at, |hold| expires_at.min(hold)));
        }
        for add in account.sibling_adds()? {
            evaluated_against_now = true;
            if history_delivery_is_expired(add.added_at, now) {
                continue;
            }
            let receiver_slot_hex = hex::encode(add.slot);
            let group_id_hex = hex::encode(add.group_id.as_slice());
            let Some(hold_until) = self.history_destination_valid_for_pending(
                exchange,
                &receiver_slot_hex,
                &group_id_hex,
                &mut device_group_hold,
                now_ms,
            )?
            else {
                continue;
            };
            let expires_at = Timestamp(history_delivery_expires_at(add.added_at));
            note_expiry(hold_until.map_or(expires_at, |hold| expires_at.min(hold)));
        }

        // `mark_history_delivery_sent` marks `sent_at` as soon as
        // `send_history_delivery` returns `Ok(true)`, which includes both
        // unresolved (`RetryableUnavailable`) fanouts and intents queued behind
        // a pending device-group commit (`ResolvingLocalPublish`). Keep any
        // still-retrying or queued carrier counted until a relay accepts it or
        // it fails terminally, and keep any terminal 0-ack carrier awaiting
        // restart replay or retained `history_delivery_failed` handoff counted
        // while its owed row remains unexpired.
        let tracked = self.tracked_history_delivery_sends(&exchange.group_id)?;
        for app_event_id in tracked.live_in_flight {
            let Some((group_id_hex, receiver_slot_hex)) =
                storage.history_delivery_send_destination(&app_event_id)?
            else {
                continue;
            };
            let Some(hold_until) = self.history_destination_valid_for_pending(
                exchange,
                &receiver_slot_hex,
                &group_id_hex,
                &mut device_group_hold,
                now_ms,
            )?
            else {
                continue;
            };
            if let Some(hold) = hold_until {
                evaluated_against_now = true;
                note_expiry(hold);
            } else {
                has_unbounded_work = true;
            }
        }
        for app_event_id in tracked.failed_handoff {
            let Some((group_id_hex, receiver_slot_hex, owed_at)) =
                storage.history_delivery_send_owed_row(&app_event_id)?
            else {
                continue;
            };
            evaluated_against_now = true;
            if history_delivery_is_expired(owed_at, now) {
                continue;
            }
            let Some(hold_until) = self.history_destination_valid_for_pending(
                exchange,
                &receiver_slot_hex,
                &group_id_hex,
                &mut device_group_hold,
                now_ms,
            )?
            else {
                continue;
            };
            let expires_at = Timestamp(history_delivery_expires_at(owed_at));
            note_expiry(hold_until.map_or(expires_at, |hold| expires_at.min(hold)));
        }

        // Keep any still-running detached Blossom history upload counted until
        // it stops, without mutating cancellation state inside this read-only
        // snapshot. If unexpired, bound `account_window` by its retention
        // deadline so the worker's `read_state_deadline` arm wakes to cancel it
        // promptly at expiry.
        if let Some(owed_at) = active_upload_owed_at {
            evaluated_against_now = true;
            has_unbounded_work = true;
            if !history_delivery_is_expired(owed_at, now) {
                active_upload_expiry = Some(Timestamp(history_delivery_expires_at(owed_at)));
            }
        }

        let has_pending_work = has_unbounded_work || latest_expiry.is_some();
        let until = if has_unbounded_work {
            active_upload_expiry
        } else {
            latest_expiry
        };
        let window = if evaluated_against_now || device_group_hold.is_some() || until.is_some() {
            WallClockWindow {
                from: Timestamp(now),
                until,
            }
        } else {
            WallClockWindow::ALWAYS
        };
        Ok((has_pending_work, window))
    }

    /// Active `app_event_id`s whose `history_delivery_sends` mapping must be
    /// preserved across retention cleanup because their carrier is still
    /// retrying, queued, or awaiting `history_delivery_failed` handoff.
    fn active_history_delivery_send_event_ids(&self) -> Result<Vec<String>, AppError> {
        let Some(source) = self.history_source()? else {
            return Ok(Vec::new());
        };
        let Ok(group_bytes) = hex::decode(&source.group_id_hex) else {
            return Ok(Vec::new());
        };
        let device_group_id = GroupId::new(group_bytes);
        let tracked = self.tracked_history_delivery_sends(&device_group_id)?;
        let mut ids: Vec<String> = tracked
            .live_in_flight
            .into_iter()
            .chain(tracked.failed_handoff)
            .collect();
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    fn tracked_history_delivery_sends(
        &self,
        device_group_id: &GroupId,
    ) -> Result<TrackedHistoryDeliverySends, AppError> {
        let mut live_in_flight: HashSet<String> = HashSet::new();
        let mut failed_handoff: HashSet<String> = HashSet::new();
        let mut settled_queued_intent_ids: HashSet<MessageId> = HashSet::new();
        for fanout in self
            .engine_storage
            .list_outbound_fanouts_for_group(device_group_id)?
        {
            let outcome = fanout.outcome();
            if outcome.accepted_targets == 0 {
                if outcome.outstanding_targets > 0 {
                    if let Some(application) = fanout.application_message() {
                        live_in_flight.insert(application.app_event_id.clone());
                    }
                } else {
                    if let Some(application) = fanout.application_message() {
                        failed_handoff.insert(application.app_event_id.clone());
                    }
                    if let Some(intent_id) = fanout.queued_intent_id() {
                        settled_queued_intent_ids.insert(intent_id.clone());
                    }
                }
            } else if let Some(intent_id) = fanout.queued_intent_id() {
                settled_queued_intent_ids.insert(intent_id.clone());
            }
        }
        for queued in self
            .engine_storage
            .list_queued_outbound_intents(device_group_id)?
        {
            if settled_queued_intent_ids.contains(&queued.id) {
                continue;
            }
            if let SendIntent::AppMessage { payload, .. } = &queued.intent
                && let Ok(event) = MarmotAppEvent::decode(payload)
                && event.kind == KIND_HISTORY_DELIVERY
            {
                live_in_flight.insert(event.id);
            }
        }
        for app_event_id in self.pending_failed_history_delivery_event_ids(device_group_id) {
            failed_handoff.insert(app_event_id.to_owned());
        }
        Ok(TrackedHistoryDeliverySends {
            live_in_flight,
            failed_handoff,
        })
    }

    /// Whether the most recently published `ReadState` holds a valid,
    /// wall-clock-current `pending_post_link_sender_work` boolean that differs
    /// from the last announced value (or the initial worker-open notice is
    /// still pending), updating the baseline if so. Strictly O(1) with zero
    /// storage reads, evaluated from `pending_post_link_sender_work`'s own
    /// validity even when an unrelated account read is unsettled, and always
    /// `false` while device groups are off or `pending_post_link_sender_work`
    /// itself is unsettled.
    pub(crate) fn take_published_pending_post_link_sender_work_changed(&mut self) -> bool {
        if !self.app.device_groups_enabled() {
            self.pending_post_link_sender_work_changed = false;
            return false;
        }
        let Some(work) = self.clean_read_state_pending_post_link_sender_work() else {
            return false;
        };
        let opened = std::mem::take(&mut self.pending_post_link_sender_work_changed);
        let changed = self.last_pending_post_link_sender_work != Some(work);
        self.last_pending_post_link_sender_work = Some(work);
        changed || opened
    }

    /// Whether to announce `PendingPostLinkSenderWorkChanged`: once as the
    /// client opens, then whenever [`Self::pending_post_link_sender_work`]
    /// changes. Never while device groups are off.
    pub(crate) fn take_pending_post_link_sender_work_changed(&mut self) -> bool {
        let opened = std::mem::take(&mut self.pending_post_link_sender_work_changed);
        if !self.app.device_groups_enabled() {
            return false;
        }
        let answer = self
            .clean_read_state_pending_post_link_sender_work()
            .map_or_else(|| self.pending_post_link_sender_work(), Ok);
        match answer {
            Ok(work) => {
                let changed = self.last_pending_post_link_sender_work != Some(work);
                self.last_pending_post_link_sender_work = Some(work);
                changed || opened
            }
            Err(error) => {
                tracing::debug!(
                    target: TRACE_TARGET,
                    method = "take_pending_post_link_sender_work_changed",
                    error_kind = error.privacy_safe_kind(),
                    "pending post-link sender work not compared"
                );
                opened
            }
        }
    }
}
