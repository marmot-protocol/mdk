//! Pairing as it runs on this device: its own new-device session, the
//! prompts for sign-ins it can link, the pairing messages it owes, the links
//! it approved that are not made yet, and the device group it joined until
//! its first commit there lands.
//!
//! Pairing secrets live only in the `marmot-pairing` sessions held here, in
//! memory. Nothing here persists or logs a code, key, session id, slot or
//! label; a restart ends every session.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use cgka_traits::app_components::{
    AppComponentSet, DEVICE_ROSTER_COMPONENT_ID, DEVICE_ROSTER_TEXT_MAX_LEN, DeviceEntryV1,
    DeviceRosterOperationV1, DeviceRosterUpdateV1, DeviceRosterV1, DeviceSettingsV1, DeviceSlotId,
    MAX_LEAVES_PER_ACCOUNT, decode_device_roster_v1, encode_device_roster_update_v1,
};
use cgka_traits::engine::SendIntent;
use cgka_traits::storage::{MaintenanceStorage as _, StorageError};
use cgka_traits::{
    EngineError, EpochState, GroupCapabilities, GroupId, KeyPackage, MessageId, Timestamp,
};
use marmot_pairing::{
    AccountKey, CancelReason, ConfirmedLink, EndReason, ExistingDeviceEvent, ExistingDevicePairing,
    KeyPackageEventId, KeyPackageRef, NewDeviceConfirmation, NewDeviceEvent, NewDevicePairing,
    PairingCancel, PairingError, PairingMessage, PairingReveal, PublishedKeyPackage,
    REQUEST_TTL_SECS, SESSION_TTL_SECS, SasCode, SessionId, SignatureKey, SlotId,
};
use nostr::nips::nip59::UnwrappedGift;
use nostr::prelude::PublicKey;
use rand::Rng as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use storage_sqlite::{DeviceGroupTrust, DeviceLinkOutcome, DeviceLinkRecord};
use transport_nostr_adapter::pairing::{
    InboundPairingMessage, PairingEventError, read_pairing_rumor, wrap_pairing_message,
};

use super::{
    DeviceLinkChoices, DeviceLinkEmoji, DeviceLinkEndReason, DeviceLinkOp, DeviceLinkPrompt,
    DeviceLinkPromptState, DeviceLinkSnapshot, NewDeviceLinkState,
};
use crate::AppError;
use crate::client::device_group::{
    CanonicalSlotResolution, ConfirmedDeviceLink, LINK_DEADLINE_SECS, WELCOME_WAIT_SECS,
    device_group_founding_ciphersuite, device_group_founding_profile, device_slot,
};
use crate::client::device_renames::fresh_rename_id;
use crate::client::{AppClient, WelcomeDelivery};

const TARGET: &str = "marmot_app::client::device_pairing";

/// Pairing messages the inbox holds before the client reads them. A flood
/// drops the oldest; a lost message only ends a session early.
const INBOX_CAPACITY: usize = 64;

// The new device waits for the Welcome as long as its session lived.
const _: () = assert!(WELCOME_WAIT_SECS == SESSION_TTL_SECS);

/// How long after the new device sent its confirmation this device may still
/// add it: the new device's Welcome wait, which began then, less a minute for
/// the Welcome to reach it.
const LINK_RETRY_SECS: u64 = WELCOME_WAIT_SECS - 60;

/// How often to look again for a KeyPackage a request named but the relays
/// did not have yet.
const KEY_PACKAGE_RETRY_SECS: u64 = 5;

/// How often to publish again a link's Welcome the relays have not taken.
const WELCOME_REDELIVER_SECS: u64 = 5;

/// Deadline for wrapping/signing one `kind:1059` pairing message via the
/// account's signer. Matches `media/blossom.rs` (`180 s`, covering Amber's
/// `120 s` and NIP-46's `90 s` manual approval windows) while remaining
/// capped by the entry's remaining TTL and immediately abortable via
/// cancellation, unlink, or wipe.
pub(crate) const PAIRING_OUTBOX_SIGN_TIMEOUT: Duration = Duration::from_secs(180);

/// Deadline for anonymous relay publication of one already-wrapped `kind:1059`
/// pairing message. Starts only after signing succeeds and exceeds
/// `ACCOUNT_PUBLISH_WAIT` (`25 s`) so normal relay publish timeouts settle
/// first, while preventing a hung relay from wedging single-flight pairing
/// traffic indefinitely.
pub(crate) const PAIRING_OUTBOX_PUBLISH_TIMEOUT: Duration = Duration::from_secs(30);

/// MLS group ids this device picks for a first link, in bytes: OpenMLS's own
/// length.
const DEVICE_GROUP_ID_LEN: usize = 16;

#[derive(Default)]
struct PairingInboxState {
    queue: VecDeque<InboundPairingMessage>,
    generation: u64,
}

/// Pairing messages the Welcome peeler split off the account inbox, waiting
/// for the client. Shared between the peeler and the client.
#[derive(Clone)]
pub(crate) struct PairingInbox {
    account: PublicKey,
    state: Arc<Mutex<PairingInboxState>>,
}

impl PairingInbox {
    pub(crate) fn new(account: PublicKey) -> Self {
        Self {
            account,
            state: Arc::default(),
        }
    }

    /// Keep the pairing message in `unwrapped`, if it holds one the account
    /// sent. Anything else is dropped.
    pub(crate) fn offer(&self, unwrapped: &UnwrappedGift) {
        match read_pairing_rumor(&self.account, unwrapped) {
            Ok(Some(message)) => {
                let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
                if state.queue.len() >= INBOX_CAPACITY {
                    state.queue.pop_front();
                }
                state.queue.push_back(message);
                state.generation = state.generation.wrapping_add(1);
            }
            Ok(None) => {}
            Err(error) => tracing::debug!(
                target: TARGET,
                method = "offer",
                error_kind = pairing_event_error_kind(error),
                "dropped a pairing message that could not be read"
            ),
        }
    }

    /// Whether a pairing message waits to be read (mdk#3265).
    fn holds_messages(&self) -> bool {
        !self
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .queue
            .is_empty()
    }

    fn generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .generation
    }

    /// Whether unread pairing messages arrived since `seen_generation`.
    fn has_unseen_messages(&self, seen_generation: u64) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        !state.queue.is_empty() && state.generation != seen_generation
    }

    fn take(&self) -> (Vec<InboundPairingMessage>, u64) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let messages = state.queue.drain(..).collect();
        (messages, state.generation)
    }

    /// Drain only messages belonging to `session_id`, preserving all other
    /// queued messages in FIFO order without advancing `generation`.
    fn take_for_session(&self, session_id: &SessionId) -> Vec<InboundPairingMessage> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let mut matched = Vec::new();
        let mut remaining = VecDeque::with_capacity(state.queue.len());
        while let Some(inbound) = state.queue.pop_front() {
            if inbound.message.session_id() == session_id {
                matched.push(inbound);
            } else {
                remaining.push_back(inbound);
            }
        }
        state.queue = remaining;
        matched
    }
}

fn pairing_event_error_kind(error: PairingEventError) -> &'static str {
    match error {
        PairingEventError::Signer => "signer",
        PairingEventError::NotForAccount => "not_for_account",
        PairingEventError::Unwrap => "unwrap",
        PairingEventError::ForeignSender => "foreign_sender",
        PairingEventError::Content(_) => "content",
    }
}

struct OutboxEntry {
    seq: u64,
    message: PairingMessage,
    created_at: u64,
    /// `true` once `prepare_pairing_outbox_publish` has handed this entry to a
    /// publish task (detached or inline). Once `true`, the relay may have
    /// stored or delivered the message even without returning an ACK, so
    /// cancelling or expiring must still transmit `PairingCancel`.
    handed_to_publish: bool,
    /// Wall-clock second before which a failed publish attempt must not be
    /// re-prepared on unrelated worker wakes (mdk#5228).
    retry_after: Option<u64>,
    /// Wipe generation token active when this entry was queued on a detached
    /// worker; if `sign_out_and_wipe` raises and drops its fence before the
    /// worker polls, the cancelled token retires queued and backed-off entries
    /// as well as the in-flight attempt.
    wipe_token: Option<CancellationToken>,
}

/// Outcome of a single detached or inline `kind:1059` pairing outbox publish
/// attempt (mdk#5229).
pub(crate) enum PairingOutboxPublishOutcome {
    /// At least one account inbox relay acknowledged the gift wrap.
    Sent,
    /// The entry reached its wall-clock `SESSION_TTL_SECS` expiry before or
    /// during the publish attempt and should be retired immediately.
    Expired,
    /// The publish attempt was explicitly cancelled (session cancelled/purged,
    /// client dropped, or sign-out/wipe fence raised) and must be retired
    /// without scheduling a retry.
    Cancelled,
    /// Preparation, signing, attempt timeout, or relay publish failed before
    /// the entry expired.
    Failed(AppError),
}

/// Prepared off-worker `kind:1059` pairing message publish (mdk#5229).
/// Holds only T1/T2 handles so a slow/cold anonymous publish pool or external
/// signer cannot block the account worker loop.
pub(crate) struct PreparedPairingOutboxPublish {
    seq: u64,
    is_cancel: bool,
    cancel: CancellationToken,
    transport_signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner>,
    adapter: transport_nostr::MarmotRelayPlaneAccountAdapter,
    endpoints: Vec<cgka_traits::TransportEndpoint>,
    message: PairingMessage,
    created_at: u64,
    expires_at: u64,
    #[cfg(any(test, feature = "test-support"))]
    test_session_clock: Option<crate::test_support::ManualSessionClock>,
}

fn pairing_outbox_wall_now_ms(
    #[cfg(any(test, feature = "test-support"))] test_session_clock: Option<
        &crate::test_support::ManualSessionClock,
    >,
) -> u64 {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(clock) = test_session_clock {
        return clock.wall_ms();
    }
    u64::try_from(crate::notifications::unix_now_ms()).unwrap_or(0)
}

fn pairing_outbox_remaining_until_expiry(
    expires_at: u64,
    #[cfg(any(test, feature = "test-support"))] test_session_clock: Option<
        &crate::test_support::ManualSessionClock,
    >,
) -> Option<Duration> {
    let expires_at_ms = expires_at.saturating_mul(1_000);
    let now_ms = pairing_outbox_wall_now_ms(
        #[cfg(any(test, feature = "test-support"))]
        test_session_clock,
    );
    expires_at_ms
        .checked_sub(now_ms)
        .filter(|&remaining| remaining > 0)
        .map(Duration::from_millis)
}

impl PreparedPairingOutboxPublish {
    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }

    pub(crate) fn is_cancel(&self) -> bool {
        self.is_cancel
    }

    pub(crate) async fn run(self) -> (u64, PairingOutboxPublishOutcome) {
        let Self {
            seq,
            is_cancel: _,
            cancel,
            transport_signer,
            adapter,
            endpoints,
            message,
            created_at,
            expires_at,
            #[cfg(any(test, feature = "test-support"))]
            test_session_clock,
        } = self;
        if cancel.is_cancelled() {
            return (seq, PairingOutboxPublishOutcome::Cancelled);
        }
        let Some(initial_remaining) = pairing_outbox_remaining_until_expiry(
            expires_at,
            #[cfg(any(test, feature = "test-support"))]
            test_session_clock.as_ref(),
        ) else {
            return (seq, PairingOutboxPublishOutcome::Expired);
        };
        let wrap_budget = PAIRING_OUTBOX_SIGN_TIMEOUT.min(initial_remaining);
        let wrap_hit_expiry = initial_remaining <= PAIRING_OUTBOX_SIGN_TIMEOUT;

        let event = match tokio::time::timeout(wrap_budget, async {
            tokio::select! {
                biased;
                () = cancel.cancelled() => Ok(None),
                wrapped = wrap_pairing_message(
                    transport_signer,
                    &message,
                    created_at,
                ) => {
                    wrapped
                        .map(Some)
                        .map_err(|_| AppError::Publish("could not wrap a pairing message".into()))
                }
            }
        })
        .await
        {
            Ok(Ok(Some(event))) => event,
            Ok(Ok(None)) => return (seq, PairingOutboxPublishOutcome::Cancelled),
            Ok(Err(_)) if cancel.is_cancelled() => {
                return (seq, PairingOutboxPublishOutcome::Cancelled);
            }
            Ok(Err(err)) => return (seq, PairingOutboxPublishOutcome::Failed(err)),
            Err(_) if wrap_hit_expiry => return (seq, PairingOutboxPublishOutcome::Expired),
            Err(_) => {
                return (
                    seq,
                    PairingOutboxPublishOutcome::Failed(AppError::Publish(
                        "pairing outbox signing timed out".into(),
                    )),
                );
            }
        };

        if cancel.is_cancelled() {
            return (seq, PairingOutboxPublishOutcome::Cancelled);
        }
        // Re-check wall-clock expiry right at relay handoff so an entry whose
        // wrapping crossed its TTL is never handed to a relay, and give the
        // relay publish its own bounded timeout capped by remaining TTL.
        let Some(handoff_remaining) = pairing_outbox_remaining_until_expiry(
            expires_at,
            #[cfg(any(test, feature = "test-support"))]
            test_session_clock.as_ref(),
        ) else {
            return (seq, PairingOutboxPublishOutcome::Expired);
        };
        let publish_budget = PAIRING_OUTBOX_PUBLISH_TIMEOUT.min(handoff_remaining);
        let publish_hit_expiry = handoff_remaining <= PAIRING_OUTBOX_PUBLISH_TIMEOUT;

        let outcome = match tokio::time::timeout(publish_budget, async {
            tokio::select! {
                biased;
                () = cancel.cancelled() => Ok(None),
                outcome = crate::client::push::publish_anonymous_gift_wrap_on_adapter(
                    &adapter,
                    &endpoints,
                    &event,
                ) => outcome.map(Some),
            }
        })
        .await
        {
            Ok(Ok(Some(outcome))) => outcome,
            Ok(Ok(None)) => return (seq, PairingOutboxPublishOutcome::Cancelled),
            Ok(Err(_)) if cancel.is_cancelled() => {
                return (seq, PairingOutboxPublishOutcome::Cancelled);
            }
            Ok(Err(err)) => return (seq, PairingOutboxPublishOutcome::Failed(err)),
            Err(_) if publish_hit_expiry => return (seq, PairingOutboxPublishOutcome::Expired),
            Err(_) => {
                return (
                    seq,
                    PairingOutboxPublishOutcome::Failed(AppError::Publish(
                        "pairing outbox publish timed out".into(),
                    )),
                );
            }
        };

        if outcome.accepted.is_empty() {
            return (
                seq,
                PairingOutboxPublishOutcome::Failed(AppError::Publish(
                    "no account relay acknowledged a pairing message".into(),
                )),
            );
        }
        (seq, PairingOutboxPublishOutcome::Sent)
    }
}

/// Cancels an in-flight detached pairing publish token immediately when
/// cleared, replaced, or dropped (including client drop or repair reset).
struct CancelOnDrop(Option<CancellationToken>);

impl CancelOnDrop {
    fn new(token: CancellationToken) -> Self {
        Self(Some(token))
    }

    fn cancel(mut self) {
        if let Some(token) = self.0.take() {
            token.cancel();
        }
    }

    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(token) = self.0.take() {
            token.cancel();
        }
    }
}

/// This device's pairing state. One per open account.
/// Detached-worker hooks installed by `detach_pairing_outbox` so
/// `DevicePairing::send` acquires `cancel_shutdown_hold` and stamps each
/// entry's `wipe_token` synchronously at enqueue time — closing any window
/// between enqueue and the worker's first outbox flush (mdk#5229).
#[derive(Clone)]
struct DetachedOutboxHooks {
    welcome_waves_in_flight: crate::client::welcome_waves::WelcomeWavesInFlight,
    app: crate::MarmotApp,
    account_id_hex: String,
}

/// Keeps the runtime relay plane alive across graceful shutdown (`L3`)
/// whenever `detached_outbox` has any unexpired `PairingCancel` or new-device
/// `PairingConfirm` queued or in flight. Held on `DevicePairing` rather than on
/// a single `PreparedPairingOutboxPublish` so `welcome_waves_in_flight` cannot
/// drop to zero between consecutive shutdown-drained sends, while one is queued
/// behind a non-drained entry, across `.await` points, or across 5 s retry
/// backoff (mdk#5229).
#[derive(Default)]
pub(crate) struct DevicePairing {
    /// `None` unless device groups are on.
    inbox: Option<PairingInbox>,
    /// Last `PairingInbox` generation observed by a pairing drive (including
    /// early error exits so unconsumed messages pace instead of spinning).
    inbox_checked_generation: u64,
    new_device: Option<NewDeviceLink>,
    /// Created on first use, from this device's KeyPackage slot.
    existing: Option<ExistingDevicePairing>,
    prompts: Vec<Prompt>,
    /// Messages to send, oldest first, each with its sequence number and stamp.
    outbox: VecDeque<OutboxEntry>,
    next_outbox_seq: u64,
    /// When `true`, `flush_pairing_outbox` stages one off-worker publish in
    /// `pending_outbox_publish` instead of awaiting network I/O inline on the
    /// account worker (mdk#5229). Directly owned `AppClient`s keep inline
    /// flushing (`false`).
    detached_outbox: bool,
    /// Sequence number of the `outbox` entry currently publishing off-worker,
    /// if any. While set, `flush_pairing_outbox` does not start a second
    /// concurrent publish (single-flight).
    in_flight_outbox_seq: Option<u64>,
    /// Immediate cancellation guard for the in-flight off-worker publish.
    /// Cancelling here stops a purged/retired task (e.g. a `Confirm` held in
    /// an external signer) before it can touch the relay adapter, without
    /// waiting for the account worker's next `PairingOutboxRuns::adopt` turn.
    in_flight_outbox_cancel: Option<CancelOnDrop>,
    /// Prepared off-worker publish waiting for the account worker to spawn it.
    pending_outbox_publish: Option<Box<PreparedPairingOutboxPublish>>,
    /// Keeps the runtime relay plane alive across graceful shutdown (`L3`)
    /// whenever `detached_outbox` has any unexpired `PairingCancel` or
    /// new-device `PairingConfirm` queued or in flight. Held on `DevicePairing`
    /// rather than on a single `PreparedPairingOutboxPublish` so
    /// `welcome_waves_in_flight` cannot drop to zero between consecutive
    /// shutdown-drained sends, while one is queued behind a non-drained entry,
    /// across `.await` points, or across 5 s retry backoff (mdk#5229).
    cancel_shutdown_hold: Option<crate::client::welcome_waves::WelcomeWaveHold>,
    /// Hooks installed by `detach_pairing_outbox` so `DevicePairing::send`
    /// stamps `wipe_token` and acquires `cancel_shutdown_hold` synchronously
    /// the instant a `PairingCancel` or new-device `PairingConfirm` is pushed
    /// into `outbox`.
    detached_hooks: Option<DetachedOutboxHooks>,
    /// A fresh outbound message was queued and has not been given its first
    /// flush attempt yet; wakes `Job::DevicePairing` immediately without
    /// causing a 0 ms busy-loop if a relay is down (mdk#5228, mdk#5229).
    outbox_pending_immediate_flush: bool,
    /// No KeyPackage fetch before this time.
    fetch_after: u64,
    /// Linking as hosts were last told it changed; empty when the client
    /// opens, which announces it.
    last_view: DeviceLinkSnapshot,
    /// Incoming link activity as hosts were last told it changed: what
    /// `device_link_activity` answers. None while pairing is off or the view
    /// could not be read.
    activity: Option<Vec<crate::DeviceLinkAttempt>>,
    /// When each pending link was first seen missing from its quiet device
    /// group's roster, keyed by group and slot; the settlement window counts
    /// from then. In memory, so a restart starts the window again.
    quiet_since: HashMap<(String, String), Instant>,
    /// Outcome of a surviving link ended after a restart: either removed from
    /// a joined group before its first commit landed (D40), or explicitly
    /// cancelled while its Welcome wait was still stored on disk.
    post_restart_end: Option<DeviceLinkEndReason>,
    /// The trusted device group's roster may have changed since the last
    /// drive: a failed link this device approved may still be listed there,
    /// to be taken out (mdk#3265).
    pub(crate) roster_changed: bool,
}

/// Whether a pairing outbox message must be drained within the bounded shutdown
/// grace window (`L3`) and hold `welcome_waves_in_flight` while queued or in
/// flight:
/// - `PairingCancel` prevents peers from sitting stuck until the 10-minute TTL;
/// - New-device `PairingConfirm` (`ConfirmSender::NewDevice`) is emitted once
///   the new device has already persisted its Welcome wait on disk (`Joining`),
///   and the in-memory session cannot re-emit it after a restart or client
///   replacement (mdk#5229). Existing-device `PairingConfirm` is intentionally
///   excluded: its approval session exists only in memory, so draining it on
///   teardown would leave the new device waiting for a Welcome that the torn-
///   down existing device can never commit.
fn is_shutdown_drained_pairing_message(message: &PairingMessage) -> bool {
    matches!(
        message,
        PairingMessage::Cancel(_)
            | PairingMessage::Confirm(marmot_pairing::PairingConfirm {
                sender: marmot_pairing::ConfirmSender::NewDevice,
                ..
            })
    )
}

impl DevicePairing {
    pub(crate) fn new(inbox: Option<PairingInbox>) -> Self {
        // A fresh pairing inbox starts without any observed attempts.
        let activity = inbox.as_ref().map(|_| Vec::new());
        Self {
            inbox,
            activity,
            // A failed link this device approved may still be listed: the
            // first drive after open reads the roster (mdk#3265).
            roster_changed: true,
            ..Self::default()
        }
    }

    /// Whether linking holds active pairing state in memory (excluding
    /// `roster_changed`, which is only a grouped-device failed-link roster
    /// check and starts `true` on every opened client).
    pub(crate) fn has_active_state(&self) -> bool {
        self.new_device.is_some()
            || !self.prompts.is_empty()
            || !self.outbox.is_empty()
            || !self.quiet_since.is_empty()
            || self
                .inbox
                .as_ref()
                .is_some_and(PairingInbox::holds_messages)
    }

    /// Whether linking holds anything in memory that its timers still run:
    /// a link this device is making, a prompt, an outbound message, or a
    /// settlement window (mdk#2923).
    pub(crate) fn has_state(&self) -> bool {
        self.has_active_state() || self.roster_changed
    }

    /// Whether pairing needs an immediate `Job::DevicePairing` wake rather
    /// than waiting for an existing retry timer (fresh queued outbox message
    /// or newly arrived unread `PairingInbox` delivery). `roster_changed` is
    /// deliberately excluded so failed removals and legacy accounts pace at
    /// `RETRY_WHILE_OWED` instead of spinning at 0 ms (mdk#5228, mdk#5229).
    pub(crate) fn needs_immediate_wake(&self) -> bool {
        self.outbox_pending_immediate_flush
            || self
                .inbox
                .as_ref()
                .is_some_and(|inbox| inbox.has_unseen_messages(self.inbox_checked_generation))
    }

    fn mark_inbox_attempted(&mut self) {
        if let Some(inbox) = &self.inbox {
            self.inbox_checked_generation = inbox.generation();
        }
    }

    fn has_live_in_flight_outbox(&self, now: u64) -> bool {
        self.in_flight_outbox_seq.is_some_and(|in_flight| {
            self.outbox.iter().any(|entry| {
                entry.seq == in_flight && entry.created_at.saturating_add(SESSION_TTL_SECS) > now
            })
        })
    }

    fn first_unexpired_outbox_entry(&self, now: u64) -> Option<&OutboxEntry> {
        self.outbox
            .iter()
            .find(|entry| entry.created_at.saturating_add(SESSION_TTL_SECS) > now)
    }

    fn has_unexpired_shutdown_drained_message(&self, now: u64) -> bool {
        self.outbox.iter().any(|entry| {
            is_shutdown_drained_pairing_message(&entry.message)
                && entry.created_at.saturating_add(SESSION_TTL_SECS) > now
        })
    }

    /// Earliest retry delay owed by in-memory pairing timers, bounded by
    /// `default_retry` (`RETRY_WHILE_OWED`). Never returns zero so a dead
    /// relay or unsettled commit cannot busy-spin the worker (mdk#5228).
    pub(crate) fn next_retry_delay(&self, now_wall: u64, default_retry: Duration) -> Duration {
        let mut earliest = default_retry;
        let mut consider_secs = |secs: u64| {
            earliest = earliest.min(Duration::from_secs(secs.max(1)));
        };
        if !self.has_live_in_flight_outbox(now_wall)
            && let Some(front) = self.first_unexpired_outbox_entry(now_wall)
        {
            let secs = front
                .retry_after
                .map_or(KEY_PACKAGE_RETRY_SECS, |retry_after| {
                    retry_after.saturating_sub(now_wall)
                });
            consider_secs(secs);
        }
        for prompt in &self.prompts {
            if matches!(prompt.stage, Stage::Checking) && prompt.found.is_none() {
                consider_secs(self.fetch_after.saturating_sub(now_wall));
            }
            if let Stage::RateLimited { retry_at } = prompt.stage {
                consider_secs(retry_at.saturating_sub(now_wall));
            }
            if let Some(publication) = &prompt.publication
                && now_wall < publication.wait_ends
                && !publication.welcomes.is_empty()
                && let Some(redeliver_at) = publication.redeliver_at
            {
                consider_secs(redeliver_at.saturating_sub(now_wall));
            }
            if let Some(approval) = &prompt.approval
                && now_wall < approval.retry_until
            {
                if approval.retry_after > now_wall {
                    consider_secs(approval.retry_after - now_wall);
                } else {
                    // `LinkDeviceUnsettled` sets `retry_after = 0`: retry
                    // promptly (1 s) rather than stalling 15 s or spinning.
                    consider_secs(1);
                }
            }
        }
        earliest
    }

    fn send(&mut self, message: PairingMessage, now: u64) {
        let wipe_token = if let Some(hooks) = &self.detached_hooks {
            let token = hooks.app.signing_out_cancel_token(&hooks.account_id_hex);
            if token.is_cancelled() {
                return;
            }
            Some(token)
        } else {
            None
        };
        let needs_shutdown_hold = is_shutdown_drained_pairing_message(&message);
        let seq = self.next_outbox_seq;
        self.next_outbox_seq = self.next_outbox_seq.wrapping_add(1);
        self.outbox.push_back(OutboxEntry {
            seq,
            message,
            created_at: now,
            handed_to_publish: false,
            retry_after: None,
            wipe_token,
        });
        if needs_shutdown_hold
            && self.cancel_shutdown_hold.is_none()
            && let Some(hooks) = &self.detached_hooks
        {
            self.cancel_shutdown_hold = Some(hooks.welcome_waves_in_flight.hold());
        }
        if !self.has_live_in_flight_outbox(now)
            && self.first_unexpired_outbox_entry(now).is_some_and(|entry| {
                entry
                    .retry_after
                    .is_none_or(|retry_after| now >= retry_after)
            })
        {
            self.outbox_pending_immediate_flush = true;
        }
    }

    fn prune_cancelled_wipe_entries(&mut self, now: u64) {
        if !self.detached_outbox || self.outbox.is_empty() {
            return;
        }
        let before = self.outbox.len();
        self.outbox.retain(|entry| {
            entry
                .wipe_token
                .as_ref()
                .is_none_or(|token| !token.is_cancelled())
        });
        if self.outbox.len() < before {
            self.reconcile_outbox_after_purge(now);
        }
    }

    fn clear_in_flight_outbox(&mut self) {
        self.in_flight_outbox_seq = None;
        self.pending_outbox_publish = None;
        if let Some(cancel) = self.in_flight_outbox_cancel.take() {
            cancel.cancel();
        }
    }

    fn set_in_flight_outbox(&mut self, seq: u64, prepared: PreparedPairingOutboxPublish) {
        if let Some(cancel) = self.in_flight_outbox_cancel.take() {
            cancel.cancel();
        }
        self.in_flight_outbox_seq = Some(seq);
        self.in_flight_outbox_cancel = Some(CancelOnDrop::new(prepared.cancel.clone()));
        self.pending_outbox_publish = Some(Box::new(prepared));
    }

    fn reconcile_outbox_after_purge(&mut self, now: u64) {
        if let Some(in_flight) = self.in_flight_outbox_seq
            && !self.outbox.iter().any(|entry| entry.seq == in_flight)
        {
            self.clear_in_flight_outbox();
        }
        if self.outbox.is_empty() {
            self.outbox_pending_immediate_flush = false;
            self.cancel_shutdown_hold = None;
        } else {
            if !self.has_unexpired_shutdown_drained_message(now) {
                self.cancel_shutdown_hold = None;
            }
            if !self.has_live_in_flight_outbox(now)
                && self.first_unexpired_outbox_entry(now).is_some_and(|entry| {
                    entry
                        .retry_after
                        .is_none_or(|retry_after| now >= retry_after)
                })
            {
                self.outbox_pending_immediate_flush = true;
            }
        }
    }

    /// Remove any queued or in-flight outbox entries belonging to `session_id`,
    /// clearing `in_flight_outbox_seq` / `pending_outbox_publish` if the
    /// in-flight entry was removed.
    fn purge_session_outbox(&mut self, session_id: &SessionId, now: u64) {
        self.outbox
            .retain(|entry| entry.message.session_id() != session_id);
        self.reconcile_outbox_after_purge(now);
    }

    /// Remove any stale non-cancel outbox entries belonging to `session_id`
    /// while preserving any already-queued `PairingCancel`.
    fn purge_session_non_cancel_outbox(&mut self, session_id: &SessionId, now: u64) {
        self.outbox.retain(|entry| {
            entry.message.session_id() != session_id
                || matches!(entry.message, PairingMessage::Cancel(_))
        });
        self.reconcile_outbox_after_purge(now);
    }

    /// Remove any stale outbox entries for `session_id` and queue `message`,
    /// preserving any existing shutdown hold across the purge so
    /// `welcome_waves_in_flight` never dips to `0`.
    fn send_shutdown_drained_and_purge_session(
        &mut self,
        session_id: &SessionId,
        message: PairingMessage,
        now: u64,
    ) {
        debug_assert!(is_shutdown_drained_pairing_message(&message));
        let preserved_hold = self.cancel_shutdown_hold.take();
        self.purge_session_outbox(session_id, now);
        self.cancel_shutdown_hold = preserved_hold;
        self.send(message, now);
    }

    /// Remove any stale outbox entries for `cancel.session_id` and always queue
    /// `PairingCancel`, preserving any existing shutdown hold across the purge
    /// so `welcome_waves_in_flight` never dips to `0`.
    fn send_cancel_and_purge_session(&mut self, cancel: PairingCancel, now: u64) {
        let session_id = cancel.session_id;
        self.send_shutdown_drained_and_purge_session(
            &session_id,
            PairingMessage::Cancel(cancel),
            now,
        );
    }

    /// Queue `cancel`, unless the session's `PairingMessage::Request` is still
    /// in `outbox` and has never been handed to a publish task: only in that
    /// definitely-unsent case can this helper purge the session silently
    /// without transmitting `PairingCancel` (mdk#5229). Once a validated
    /// `Answer` arrives, the `Request` is retired from `outbox` before
    /// `Reveal` is queued, so any pre-`Joining` cancellation or expiry that
    /// produces a `PairingCancel` always sends it. (Cancelling an answered
    /// link once it has reached `Joining` does not go through this helper: it
    /// remains local and retires any held `Confirm` via `purge_session_outbox`
    /// without sending an outgoing `PairingCancel`.) Otherwise remove any
    /// stale outbox entries for the session (aborting an in-flight publish if
    /// needed) and still queue `PairingCancel`.
    fn cancel_or_purge_unsent_request(&mut self, cancel: PairingCancel, now: u64) {
        let has_unattempted_request = self.outbox.iter().any(|entry| {
            !entry.handed_to_publish
                && matches!(
                    &entry.message,
                    PairingMessage::Request(request) if request.session_id == cancel.session_id
                )
        });
        if has_unattempted_request {
            self.purge_session_outbox(&cancel.session_id, now);
            return;
        }
        self.send_cancel_and_purge_session(cancel, now);
    }

    /// Retire any stale queued or in-flight `PairingRequest` for a session
    /// once a validated `Answer` produces `Reveal`, before queueing `Reveal`
    /// so it never waits behind an unacknowledged Request.
    fn queue_new_device_reveal(&mut self, reveal: PairingReveal, now: u64) {
        if let Some(link) = self.new_device.as_mut() {
            link.post_quantum_unanswered = false;
        }
        self.purge_session_outbox(&reveal.session_id, now);
        self.send(PairingMessage::Reveal(reveal), now);
    }

    /// Reconcile a new-device session ending: send or purge via
    /// `cancel_or_purge_unsent_request` when a `PairingCancel` is owed, or
    /// purge the ended session's outstanding outbox entries (clearing any
    /// in-flight slot) without enqueueing another `PairingCancel` on peer
    /// cancellation (`Ended { cancel: None, .. }`).
    fn finish_new_device_outbox(&mut self, cancel: Option<PairingCancel>, now: u64) {
        if let Some(cancel) = cancel {
            self.cancel_or_purge_unsent_request(cancel, now);
        } else if let Some(session_id) = self
            .new_device
            .as_ref()
            .map(|link| *link.pairing.session_id())
        {
            self.purge_session_outbox(&session_id, now);
        }
    }

    fn send_cannot_link(&mut self, session_id: SessionId, now: u64) {
        self.send_cancel_and_purge_session(
            PairingCancel {
                session_id,
                reason: CancelReason::CannotLink,
            },
            now,
        );
    }

    fn cancel_existing(&mut self, session_id: &SessionId) -> Option<PairingCancel> {
        self.existing.as_mut()?.cancel(session_id)
    }

    fn decline(&mut self, session_id: &SessionId, now: u64) {
        if let Some(cancel) = self.cancel_existing(session_id) {
            self.send_cancel_and_purge_session(cancel, now);
        } else {
            self.purge_session_non_cancel_outbox(session_id, now);
        }
    }

    fn prompt_mut(&mut self, session_id: &SessionId) -> Option<&mut Prompt> {
        self.prompts
            .iter_mut()
            .find(|prompt| &prompt.session_id == session_id)
    }
}

/// This device's own session as a new device.
struct NewDeviceLink {
    pairing: NewDevicePairing,
    key_package_event_id: KeyPackageEventId,
    /// The request names a post-quantum KeyPackage and no answer came yet.
    /// Such a request is never retried with a classical one (marmot#562 §1),
    /// so a `cannot_link` refusal now means the other device must update
    /// (mdk#4237).
    post_quantum_unanswered: bool,
    user_confirmed: bool,
    /// Once both users confirmed: the device group whose Welcome to wait
    /// for, and until when.
    joining: Option<(GroupId, u64)>,
    /// The user cancelled while joining. The wait ends once the engine's
    /// expectation is withdrawn, retried each drive until that succeeds.
    cancelling: bool,
    /// How the link ended; `None` while it runs.
    outcome: Option<NewDeviceOutcome>,
}

impl NewDeviceLink {
    fn owns_session(&self, session_id: &SessionId) -> bool {
        self.pairing.session_id() == session_id
    }
}

#[derive(Clone, Copy)]
enum NewDeviceOutcome {
    Linked,
    Ended(DeviceLinkEndReason),
}

/// This device's removal from its trusted device group.
pub(super) struct DeviceGroupRemoval {
    group_id: GroupId,
    /// The removal undid a failed link (D40) rather than unlinking this
    /// device (D67).
    link_failed: bool,
}

/// A sign-in that asked this device to link it.
struct Prompt {
    id: String,
    session_id: SessionId,
    key_package_event_id: KeyPackageEventId,
    key_package_ref: KeyPackageRef,
    /// The sender's timestamp, capped at `received_at`. Expiry counts from it.
    requested_at: u64,
    /// When this device read the request, by its own clock.
    received_at: u64,
    found: Option<FoundKeyPackage>,
    /// Published slot and ciphersuite from a signed event refused because of an
    /// unsupported ciphersuite, used to prune superseded prompts on fallback.
    unsupported_ciphersuite_slot: Option<(DeviceSlotId, u16)>,
    stage: Stage,
    /// When `stage` last changed.
    updated_at: u64,
    /// Both users confirmed while the device group was unsettled: the link
    /// to commit on a later drive, while it is still useful.
    approval: Option<Approval>,
    /// This device committed the link, or created the device group for it.
    /// The prompt stays linking until [`AppClient::decide_device_links`]
    /// decides the link.
    publication: Option<LinkPublication>,
    /// A later request from the same device was seen. Kept after that
    /// request's row expires, so this attempt stays superseded even if its
    /// cancel never arrived.
    superseded: bool,
    /// The device group's slots when this device read the request: an Add of
    /// one of them was already present before this request (e.g. a move
    /// request from an already-linked device). `None` when the roster could
    /// not be read.
    slots_at_request: Option<BTreeSet<DeviceSlotId>>,
}

struct Approval {
    link: ConfirmedLink,
    /// Earliest timestamp for retrying this approval (used to pace directory
    /// lookup retries without delaying `LinkDeviceUnsettled` retries).
    retry_after: u64,
    retry_until: u64,
    /// When the new device stops waiting for its Welcome.
    wait_ends: u64,
}

/// A link this device committed, or created the device group for, that is
/// not decided yet.
struct LinkPublication {
    group_id: GroupId,
    /// The Welcomes the link sent: those this device's engine tracked after
    /// the link and not before it.
    welcomes: HashSet<MessageId>,
    /// When the new device stops waiting for its Welcome.
    wait_ends: u64,
    /// Earliest time to publish an undelivered Welcome again, or `None` once
    /// every Welcome of this link has been delivered (mdk#5228).
    redeliver_at: Option<u64>,
}

/// Where a link this device approved stands in its device group's roster,
/// as the selected branch leaves it (D40).
#[derive(Debug, PartialEq, Eq)]
enum LinkVerdict {
    /// The new device's first commit set its tag signature key: the link is
    /// made, and stays made.
    Made,
    /// The roster lists the device as this device's link, and its deadline
    /// has not passed.
    Waiting,
    /// The deadline passed with no commit from the new device.
    TimedOut,
    /// The roster does not list the device as this device's link: the
    /// approving commit never landed, or lost.
    Lost,
}

struct FoundKeyPackage {
    slot: DeviceSlotId,
    canonical_slot: Option<DeviceSlotId>,
    /// The KeyPackage's `d` as published, which a sign-in rejection names.
    published_slot: String,
    key_package: KeyPackage,
}

enum Stage {
    /// Looking for the KeyPackage, checking it, or waiting to answer.
    Checking,
    RateLimited {
        retry_at: u64,
    },
    Answered,
    CannotLink(Vec<String>),
    UpdateNewDevice,
    UpdateThisDevice,
    TooManyDevices,
    Rejected,
    Linking(DeviceLinkChoices),
    Linked,
    Ended(DeviceLinkEndReason),
}

impl Stage {
    /// A refusal the new device hears as `cannot_link`.
    fn tells_new_device(&self) -> bool {
        matches!(
            self,
            Self::CannotLink(_)
                | Self::UpdateNewDevice
                | Self::UpdateThisDevice
                | Self::TooManyDevices
        )
    }

    fn is_terminal(&self) -> bool {
        self.tells_new_device() || matches!(self, Self::Rejected | Self::Linked | Self::Ended(_))
    }
}

impl Prompt {
    fn set_stage(&mut self, stage: Stage, now: u64) {
        self.stage = stage;
        self.updated_at = now;
    }

    /// Whether `other` asks for the same device: the same KeyPackage, or
    /// KeyPackages found in the same slot.
    fn same_device(&self, other: &Prompt) -> bool {
        self.key_package_ref == other.key_package_ref
            || self
                .found
                .as_ref()
                .zip(other.found.as_ref())
                .is_some_and(|(this, other)| this.slot == other.slot)
    }
}

impl AppClient {
    pub(crate) async fn device_link_live(
        &mut self,
        op: DeviceLinkOp,
        publish_before_outbox: Option<&mut (dyn FnMut(&mut Self) + Send)>,
    ) -> Result<DeviceLinkSnapshot, AppError> {
        self.device_link_live_at(op, self.wall_now_seconds(), publish_before_outbox)
            .await
    }

    /// [`Self::device_link_live`] with an explicit timestamp.
    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) async fn device_link_at(
        &mut self,
        op: DeviceLinkOp,
        now: u64,
    ) -> Result<DeviceLinkSnapshot, AppError> {
        self.device_link_live_at(op, now, None).await
    }

    async fn device_link_live_at(
        &mut self,
        op: DeviceLinkOp,
        now: u64,
        publish_before_outbox: Option<&mut (dyn FnMut(&mut Self) + Send)>,
    ) -> Result<DeviceLinkSnapshot, AppError> {
        if !self.app.device_groups_enabled() {
            return Err(AppError::DeviceGroupRefused("pairing_unsupported"));
        }
        if op == DeviceLinkOp::ResetForRepair {
            self.reset_device_group_for_repair().await?;
            return self.device_link_snapshot();
        }
        let result = match op {
            DeviceLinkOp::Start => {
                // A post-quantum device links only by its `0x0020`
                // KeyPackage (mdk#4237), which maintenance publishes in a
                // pass after the primary: a link started right after sign-in,
                // or after joining by the last one, need not wait for it.
                self.publish_missing_secondary_key_packages().await;
                self.start_new_device_link(now)
            }
            DeviceLinkOp::ConfirmMatch => self.confirm_new_device_match(now),
            DeviceLinkOp::ReportMismatch => self.report_new_device_mismatch(now),
            DeviceLinkOp::Cancel => self.cancel_new_device_link(now),
            DeviceLinkOp::Link { prompt_id, choices } => {
                self.choose_link_device(&prompt_id, choices, now)
            }
            DeviceLinkOp::ReportPromptMismatch { prompt_id } => {
                self.report_prompt_mismatch(&prompt_id, now)
            }
            DeviceLinkOp::Decline { prompt_id } => self.decline_link(&prompt_id, now),
            DeviceLinkOp::DismissMoveSibling {
                move_id,
                slot_id_hex,
            } => self.dismiss_move_sibling(&move_id, &slot_id_hex),
            DeviceLinkOp::Read => Ok(()),
            DeviceLinkOp::ResetForRepair => unreachable!("handled before the pairing drive"),
        };
        // Send what the op owes even when it was refused.
        self.drive_device_pairing_live(now, publish_before_outbox)
            .await;
        result?;
        self.device_link_snapshot()
    }

    /// Deliberate local abandonment, not a removal, Move or unlink signal.
    /// Forget's existing SQL transaction commits before native/cache cleanup;
    /// never wrap it in an outer transaction or restore the old copy on error.
    async fn reset_device_group_for_repair(&mut self) -> Result<(), AppError> {
        if self.signing_out() {
            return Err(AppError::DeviceGroupRefused("device_group_busy"));
        }
        self.follow_device_group_removal_live().await?;
        if self.device_unlinked {
            return Err(AppError::AccountHome(
                marmot_account::AccountHomeError::AccountUnlinked(self.state.label.clone()),
            ));
        }
        let account = self.app.account_storage(&self.state.label)?;
        if account
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)?
            .is_some_and(|state| state.slot_withdrawn_at.is_some())
        {
            return Err(AppError::DeviceGroupRefused("device_group_busy"));
        }
        let Some(group) = self.trusted_device_group()? else {
            return Err(AppError::DeviceGroupRefused("no_device_group"));
        };
        let storage = account.app_storage();
        let pairing_active = self
            .device_pairing
            .new_device
            .as_ref()
            .is_some_and(|link| link.outcome.is_none())
            || self.device_pairing.prompts.iter().any(|prompt| {
                !prompt.stage.is_terminal()
                    || prompt.approval.is_some()
                    || prompt.publication.is_some()
            });
        let stored_pairing = storage.device_groups()?.iter().any(|row| {
            matches!(
                row.trust,
                DeviceGroupTrust::Creating | DeviceGroupTrust::AwaitingWelcome
            )
        }) || storage
            .device_links()?
            .iter()
            .any(|link| link.outcome == DeviceLinkOutcome::Pending);
        let moving = storage
            .device_group_moves()?
            .iter()
            .any(|movement| movement.phase != storage_sqlite::DeviceGroupMovePhase::Finished);
        if pairing_active
            || stored_pairing
            || moving
            || self
                .stored_group(&group)?
                .is_none_or(|record| record.is_terminal())
            || !self.device_group_settled(&group)
            || self.runtime.has_pending_outbound_fanouts(&group)?
            || self.runtime.has_queued_outbound_intents(&group)?
        {
            return Err(AppError::DeviceGroupRefused("device_group_busy"));
        }
        self.forget_group_local(&group).await?;
        // The committed wipe retired only old device-sync preparation. Keep
        // all ordinary group caches and admitted carrier ownership intact.
        *self.sibling_chat_gaps = Default::default();
        self.received_private_key_package_generation =
            self.received_private_key_package_generation.wrapping_add(1);
        self.inactive_siblings = None;
        self.leaving_siblings.clear();
        self.sibling_welcome_retirement_cursor = None;
        self.runtime.set_key_package_announcement_group(None);
        let _ = self.runtime.set_device_tag_group(None);
        let inbox = self.device_pairing.inbox.take();
        let detached_outbox = self.device_pairing.detached_outbox;
        let detached_hooks = self.device_pairing.detached_hooks.clone();
        *self.device_pairing = DevicePairing::new(inbox);
        self.device_pairing.detached_outbox = detached_outbox;
        self.device_pairing.detached_hooks = detached_hooks;
        self.note_device_roster_changed();
        self.device_link_changed = true;
        self.device_link_activity_changed = true;
        self.mark_read_state_dirty();
        self.chat_history_imports_changed = true;
        self.refresh_device_labels(true);
        Ok(())
    }

    /// Have `flush_pairing_outbox` hand single-flight `kind:1059` publishes to
    /// the account worker instead of awaiting network I/O inline (mdk#5229).
    pub(crate) fn detach_pairing_outbox(&mut self) {
        self.device_pairing.detached_outbox = true;
        self.device_pairing.detached_hooks = Some(DetachedOutboxHooks {
            welcome_waves_in_flight: self.app.inner.welcome_waves_in_flight.clone(),
            app: self.app.clone(),
            account_id_hex: hex::encode(self.adapter.account_id().as_slice()),
        });
        self.reconcile_pairing_cancel_shutdown_hold();
    }

    /// Drop any detached outbox entries whose wipe generation token was
    /// cancelled by a `sign_out_and_wipe` fence (even if that future dropped
    /// before the worker polled), and stamp freshly queued entries with the
    /// current account wipe generation token.
    fn prune_and_stamp_outbox_wipe_tokens(&mut self, now: u64) {
        if !self.device_pairing.detached_outbox || self.device_pairing.outbox.is_empty() {
            return;
        }
        self.device_pairing.prune_cancelled_wipe_entries(now);
        if self
            .device_pairing
            .outbox
            .iter()
            .any(|entry| entry.wipe_token.is_none())
        {
            let account_id_hex = hex::encode(self.adapter.account_id().as_slice());
            let token = self.app.signing_out_cancel_token(&account_id_hex);
            for entry in &mut self.device_pairing.outbox {
                if entry.wipe_token.is_none() {
                    entry.wipe_token = Some(token.clone());
                }
            }
        }
    }

    /// Synchronize `DevicePairing::cancel_shutdown_hold` with whether detached
    /// pairing currently holds any unexpired shutdown-drained message at `now`.
    fn reconcile_pairing_cancel_shutdown_hold_at(&mut self, now: u64) {
        if self.signing_out() || self.device_unlinked {
            self.clear_pending_pairing_outbox_publish();
            return;
        }
        self.prune_and_stamp_outbox_wipe_tokens(now);
        let should_hold = self.device_pairing.detached_outbox
            && self.app.device_groups_enabled()
            && self
                .device_pairing
                .has_unexpired_shutdown_drained_message(now);
        if should_hold {
            if self.device_pairing.cancel_shutdown_hold.is_none() {
                self.device_pairing.cancel_shutdown_hold = Some(self.count_welcome_wave());
            }
        } else {
            self.device_pairing.cancel_shutdown_hold = None;
        }
    }

    pub(crate) fn reconcile_pairing_cancel_shutdown_hold(&mut self) {
        let now = self.wall_now_seconds();
        self.reconcile_pairing_cancel_shutdown_hold_at(now);
    }

    pub(crate) fn in_flight_pairing_outbox_seq(&self) -> Option<u64> {
        self.device_pairing.in_flight_outbox_seq
    }

    pub(crate) fn take_pending_pairing_outbox_publish(
        &mut self,
    ) -> Option<PreparedPairingOutboxPublish> {
        self.device_pairing
            .pending_outbox_publish
            .take()
            .map(|prepared| *prepared)
    }

    /// Drop any staged detached pairing publish, queued outbox entries, and the
    /// cancel shutdown hold, immediately cancel any in-flight publish token, and
    /// clear the single-flight slot on worker teardown, sign-out, or device unlink.
    pub(crate) fn clear_pending_pairing_outbox_publish(&mut self) {
        self.device_pairing.clear_in_flight_outbox();
        self.device_pairing.outbox.clear();
        self.device_pairing.outbox_pending_immediate_flush = false;
        self.device_pairing.cancel_shutdown_hold = None;
    }

    /// During shutdown, account stop, or client replacement, ensure the next
    /// ready, unexpired `PairingCancel` or new-device `PairingConfirm` in
    /// `outbox` is staged so it can drain within the grace window without
    /// waiting on transient non-shutdown entries.
    pub(crate) fn prepare_next_pairing_cancel_for_shutdown(&mut self) {
        let now = self.wall_now_seconds();
        if !self.device_pairing.detached_outbox
            || !self.app.device_groups_enabled()
            || self.signing_out()
            || self.device_unlinked
        {
            self.clear_pending_pairing_outbox_publish();
            return;
        }
        self.prune_and_stamp_outbox_wipe_tokens(now);
        if let Some(in_flight) = self.device_pairing.in_flight_outbox_seq {
            let still_live_shutdown_entry = self.device_pairing.outbox.iter().any(|entry| {
                entry.seq == in_flight
                    && is_shutdown_drained_pairing_message(&entry.message)
                    && entry.created_at.saturating_add(SESSION_TTL_SECS) > now
            });
            if still_live_shutdown_entry {
                self.reconcile_pairing_cancel_shutdown_hold_at(now);
                return;
            }
            self.device_pairing.clear_in_flight_outbox();
        }
        while let Some(front) = self.device_pairing.outbox.front() {
            if front.created_at.saturating_add(SESSION_TTL_SECS) <= now
                || !is_shutdown_drained_pairing_message(&front.message)
                || front
                    .retry_after
                    .is_some_and(|retry_after| now < retry_after)
            {
                self.device_pairing.outbox.pop_front();
                continue;
            }
            let (seq, message, created_at, wipe_token) = (
                front.seq,
                front.message.clone(),
                front.created_at,
                front.wipe_token.clone(),
            );
            match self.prepare_pairing_outbox_publish(seq, message, created_at, wipe_token.as_ref())
            {
                Ok(prepared) => {
                    if let Some(front) = self.device_pairing.outbox.front_mut() {
                        front.handed_to_publish = true;
                        front.retry_after = None;
                    }
                    self.device_pairing.set_in_flight_outbox(seq, prepared);
                    self.reconcile_pairing_cancel_shutdown_hold_at(now);
                    return;
                }
                Err(error) => {
                    tracing::warn!(
                        target: TARGET,
                        method = "prepare_next_pairing_cancel_for_shutdown",
                        error_kind = error.privacy_safe_kind(),
                        "could not prepare a pairing cancel publish during shutdown"
                    );
                    self.device_pairing.outbox.pop_front();
                }
            }
        }
        self.reconcile_pairing_cancel_shutdown_hold_at(now);
    }

    /// Reconcile a finished off-worker pairing outbox publish on the account
    /// worker (mdk#5229).
    pub(crate) fn settle_pairing_outbox_publish(
        &mut self,
        seq: u64,
        outcome: PairingOutboxPublishOutcome,
        allow_next_publish: bool,
    ) {
        if self.device_pairing.in_flight_outbox_seq != Some(seq) {
            return;
        }
        self.device_pairing.in_flight_outbox_seq = None;
        if let Some(cancel) = self.device_pairing.in_flight_outbox_cancel.take() {
            cancel.disarm();
        }
        let now = self.wall_now_seconds();
        match outcome {
            PairingOutboxPublishOutcome::Sent
            | PairingOutboxPublishOutcome::Expired
            | PairingOutboxPublishOutcome::Cancelled => {
                if self
                    .device_pairing
                    .outbox
                    .front()
                    .is_some_and(|entry| entry.seq == seq)
                {
                    self.device_pairing.outbox.pop_front();
                } else {
                    self.device_pairing.outbox.retain(|entry| entry.seq != seq);
                }
                if allow_next_publish
                    && !self.device_pairing.outbox.is_empty()
                    && self.app.device_groups_enabled()
                    && !self.signing_out()
                    && !self.device_unlinked
                {
                    self.prepare_next_detached_outbox_publish(now);
                }
            }
            PairingOutboxPublishOutcome::Failed(error) => {
                let mut expired = false;
                if let Some(entry) = self
                    .device_pairing
                    .outbox
                    .iter_mut()
                    .find(|entry| entry.seq == seq)
                {
                    if entry.created_at.saturating_add(SESSION_TTL_SECS) <= now {
                        expired = true;
                    } else {
                        entry.retry_after = Some(now.saturating_add(KEY_PACKAGE_RETRY_SECS));
                    }
                }
                if expired {
                    self.device_pairing.outbox.retain(|entry| entry.seq != seq);
                    if allow_next_publish
                        && !self.device_pairing.outbox.is_empty()
                        && self.app.device_groups_enabled()
                        && !self.signing_out()
                        && !self.device_unlinked
                    {
                        self.prepare_next_detached_outbox_publish(now);
                    }
                }
                tracing::warn!(
                    target: TARGET,
                    method = "flush_pairing_outbox",
                    error_kind = error.privacy_safe_kind(),
                    "could not send a pairing message; retrying later"
                );
            }
        }
        self.note_device_link_view();
    }

    /// Read the current device-link snapshot without driving pairing or
    /// sending any outbound messages (used during `startup_draining` on a
    /// grouped device to preserve D67, mdk#5228).
    pub(crate) fn device_link_snapshot_read_only(
        &mut self,
    ) -> Result<DeviceLinkSnapshot, AppError> {
        if !self.app.device_groups_enabled() {
            return Err(AppError::DeviceGroupRefused("pairing_unsupported"));
        }
        self.device_link_snapshot()
    }

    /// Stage `DeviceLinkOp::Start` without awaiting `flush_pairing_outbox` so
    /// the host `start_device_link` RPC and account worker return
    /// `WaitingForAnswer` promptly while `Job::DevicePairing` flushes the
    /// queued `PairingRequest` in the background (mdk#5229).
    pub(crate) async fn stage_device_link_start(&mut self) -> Result<DeviceLinkSnapshot, AppError> {
        if !self.app.device_groups_enabled() {
            return Err(AppError::DeviceGroupRefused("pairing_unsupported"));
        }
        if self.signing_out() {
            return Err(AppError::DeviceGroupRefused("device_group_busy"));
        }
        self.follow_device_group_removal_live().await?;
        if self.device_unlinked {
            return Err(AppError::AccountHome(
                marmot_account::AccountHomeError::AccountUnlinked(self.state.label.clone()),
            ));
        }
        let now = self.wall_now_seconds();
        if let Some(session_id) = self
            .device_pairing
            .new_device
            .as_ref()
            .filter(|link| link.outcome.is_none())
            .map(|link| *link.pairing.session_id())
        {
            let messages = self
                .device_pairing
                .inbox
                .as_ref()
                .map(|inbox| inbox.take_for_session(&session_id))
                .unwrap_or_default();
            for inbound in messages {
                self.receive_pairing_message(inbound, now).await;
            }
        }
        self.expire_pairing(now);
        self.follow_joining(now);
        if self
            .device_pairing
            .new_device
            .as_ref()
            .is_some_and(|link| link.outcome.is_none())
        {
            self.note_device_link_view();
            return Err(AppError::DeviceGroupRefused("pairing_in_progress"));
        }
        // Preserve the 0x0020 secondary KeyPackage precondition for PQ links;
        // zero network I/O when already published and unconsumed.
        self.publish_missing_secondary_key_packages().await;
        let now = self.wall_now_seconds();
        let result = self.start_new_device_link(now);
        self.note_device_link_view();
        result?;
        self.device_link_snapshot()
    }

    /// [`Self::drive_device_pairing_live`] as of `now`.
    #[cfg(test)]
    pub(crate) async fn drive_device_pairing_at(&mut self, now: u64) {
        self.drive_device_pairing_live(now, None).await;
    }

    /// Advance `base_now` by wall-clock seconds elapsed since `wall_before` so
    /// post-`.await` backoff timestamps count from when awaited I/O completed
    /// rather than when the drive began, while preserving explicit synthetic
    /// timestamps in tests when the wall clock did not move.
    fn now_after_await(&self, base_now: u64, wall_before: u64) -> u64 {
        base_now.saturating_add(self.wall_now_seconds().saturating_sub(wall_before))
    }

    pub(super) async fn drive_device_pairing_live(
        &mut self,
        now: u64,
        mut publish_before_outbox: Option<&mut (dyn FnMut(&mut Self) + Send)>,
    ) {
        if !self.app.device_groups_enabled() {
            return;
        }
        let wall_start = self.wall_now_seconds();
        let base_now = now;
        // A removal an ingest applied stops an unlinked device before
        // anything in the drive sends (D67). A failed link's undo is
        // followed below, once the link's own progress is read (D40).
        let noted = match self.note_device_group_removal_live() {
            Ok(_) if self.device_unlinked => self.follow_device_group_removal_live().await,
            noted => noted.map(|_| false),
        };
        if let Err(error) = noted {
            // Do not leave immediate-wake signals set after an early error:
            // unconsumed inbox/outbox entries remain owed and pace via
            // `next_retry_delay` instead of spinning at 0 ms (mdk#5228).
            self.device_pairing.outbox_pending_immediate_flush = false;
            self.device_pairing.mark_inbox_attempted();
            tracing::warn!(
                target: TARGET,
                method = "drive_device_pairing_at",
                error_kind = error.privacy_safe_kind(),
                "could not follow this device's removal from its device group; retrying"
            );
            self.reconcile_pairing_cancel_shutdown_hold_at(base_now);
            return;
        }
        if self.device_unlinked {
            self.clear_pending_pairing_outbox_publish();
            return;
        }
        // This drive reads the roster as it now stands (mdk#3265).
        self.device_pairing.roster_changed = false;
        let messages = if let Some(inbox) = self.device_pairing.inbox.as_ref() {
            let (messages, generation) = inbox.take();
            self.device_pairing.inbox_checked_generation = generation;
            messages
        } else {
            Vec::new()
        };
        for inbound in messages {
            let now = self.now_after_await(base_now, wall_start);
            self.receive_pairing_message(inbound, now).await;
        }
        let now = self.now_after_await(base_now, wall_start);
        self.expire_pairing(now);
        self.retry_link_approvals(now).await;
        let now = self.now_after_await(base_now, wall_start);
        self.follow_link_publications(now).await;
        let now = self.now_after_await(base_now, wall_start);
        self.check_prompts(now).await;
        let now = self.now_after_await(base_now, wall_start);
        self.follow_joining(now);
        // Publish validated incoming requests before settlement I/O (such as
        // removing an unrelated failed link in `decide_device_links`) or
        // outbox signing can hold up the drive. `DeviceLinkChanged` stays
        // after the flush below: hosts re-read the interactive snapshot
        // through this worker.
        if let Some(publish) = publish_before_outbox.as_deref_mut() {
            self.note_request_rivals();
            let view = self.device_link_snapshot();
            self.note_device_link_activity(view.as_ref().ok());
            publish(self);
        }
        if let Err(error) = self.end_welcome_waits(now) {
            tracing::warn!(
                target: TARGET,
                method = "drive_device_pairing_at",
                error_kind = error.privacy_safe_kind(),
                "could not end the Welcome waits that ran out"
            );
        }
        self.follow_device_group_joins().await;
        if self.device_unlinked {
            // An unlinked device answers nothing more (D67).
            self.clear_pending_pairing_outbox_publish();
            return;
        }
        let now = self.now_after_await(base_now, wall_start);
        if let Err(error) = self.drive_device_group_moves(now).await {
            tracing::warn!(target: TARGET, method = "drive_device_pairing_at", error_kind = error.privacy_safe_kind(), "could not advance a device-group move; retrying");
        }
        let now = self.now_after_await(base_now, wall_start);
        self.decide_device_links(now).await;
        let now = self.now_after_await(base_now, wall_start);
        self.note_request_rivals();
        self.device_pairing.prompts.retain(|prompt| {
            !prompt.stage.is_terminal() || now < prompt.updated_at.saturating_add(SESSION_TTL_SECS)
        });
        // The incoming activity is settled here. Let the worker announce it
        // before an external signer or relay can hold up an inline outbox
        // flush. `DeviceLinkChanged` runs right after `flush_pairing_outbox`
        // below, including while a detached outbox publish is in flight, since
        // detached publishes do not block host snapshot reads on this worker.
        if !self.device_pairing.outbox.is_empty()
            && let Some(publish) = publish_before_outbox
        {
            let view = self.device_link_snapshot();
            self.note_device_link_activity(view.as_ref().ok());
            publish(self);
        }
        self.flush_pairing_outbox(now).await;
        self.note_device_link_view();
    }

    /// Remember, on each prompt, the other requests from its device that are
    /// later or stamped in the same second, before a row expires and takes
    /// the evidence with it.
    fn note_request_rivals(&mut self) {
        note_rivals(&mut self.device_pairing.prompts);
    }

    /// Raise `DeviceLinkChanged` when linking, as hosts would read it,
    /// differs from what they were last told, and `DeviceLinkActivityChanged`
    /// when the incoming activity does. A snapshot that can't be read now is
    /// compared at the next drive, while the activity becomes unavailable.
    fn note_device_link_view(&mut self) {
        self.reconcile_pairing_cancel_shutdown_hold();
        let view = self.device_link_snapshot();
        self.note_device_link_activity(view.as_ref().ok());
        let Ok(view) = view else {
            return;
        };
        if view != self.device_pairing.last_view {
            self.device_pairing.last_view = view;
            self.device_link_changed = true;
        }
    }

    /// Record the incoming activity `view` shows, raising
    /// `DeviceLinkActivityChanged` when it differs from what hosts were last
    /// told.
    fn note_device_link_activity(&mut self, view: Option<&DeviceLinkSnapshot>) {
        let activity = view.map(|view| self.device_link_activity_of(view));
        if activity != self.device_pairing.activity {
            self.device_pairing.activity = activity;
            self.device_link_activity_changed = true;
            self.mark_read_state_dirty();
        }
    }

    /// The incoming activity of `view`. Another device's Add gives only
    /// slot-level roster evidence, not attempt-level evidence, so
    /// `AddedElsewhere` prompts are omitted unless this device knows the
    /// attempt ended, was superseded, or arrived for a slot already listed in
    /// the roster (e.g. a move request).
    fn device_link_activity_of(
        &mut self,
        view: &DeviceLinkSnapshot,
    ) -> Vec<crate::DeviceLinkAttempt> {
        let prompts = &self.device_pairing.prompts;
        let existing = self.device_pairing.existing.as_ref();
        let now = self.wall_now_seconds();
        let competing = existing.is_some_and(|existing| existing.competing_requests(now));
        view.prompts
            .iter()
            .filter_map(|shown| {
                let prompt = prompts.iter().find(|prompt| prompt.id == shown.prompt_id);
                let state = if matches!(shown.state, DeviceLinkPromptState::AddedElsewhere { .. }) {
                    let prompt = prompt?;
                    if prompt.stage.is_terminal() {
                        crate::DeviceLinkAttemptState::of_prompt(&prompt_state(
                            prompt, existing, competing, None, now,
                        ))?
                    } else if prompt.superseded {
                        crate::DeviceLinkAttemptState::Ended {
                            reason: DeviceLinkEndReason::CancelledElsewhere,
                        }
                    } else {
                        let slot = shown
                            .slot_id_hex
                            .as_deref()
                            .and_then(|slot| device_slot(slot).ok());
                        let already_listed = slot.is_some_and(|slot| {
                            prompt
                                .slots_at_request
                                .as_ref()
                                .is_some_and(|slots| slots.contains(&slot))
                        });
                        if already_listed {
                            crate::DeviceLinkAttemptState::of_prompt(&prompt_state(
                                prompt, existing, competing, None, now,
                            ))?
                        } else {
                            return None;
                        }
                    }
                } else {
                    crate::DeviceLinkAttemptState::of_prompt(&shown.state)?
                };
                Some(crate::DeviceLinkAttempt {
                    attempt_id: shown.prompt_id.clone(),
                    received_at: prompt.map_or(shown.requested_at, |prompt| prompt.received_at),
                    state,
                })
            })
            .collect()
    }

    async fn receive_pairing_message(&mut self, inbound: InboundPairingMessage, now: u64) {
        // While this device makes its own link, it takes no step for a device
        // asking to be linked, but that device can still cancel.
        if let Some(link) = self.device_pairing.new_device.as_mut()
            && link.outcome.is_none()
            && (link.owns_session(inbound.message.session_id())
                || !matches!(inbound.message, PairingMessage::Cancel(_)))
        {
            let event = link.pairing.receive(&inbound.message, now);
            self.on_new_device_event(event, now);
            return;
        }
        let Some(existing) = self.existing_pairing() else {
            return;
        };
        let event = existing.receive(&inbound.message, inbound.created_at, now);
        match event {
            ExistingDeviceEvent::Ignored(_) => {}
            ExistingDeviceEvent::CodeReady { session_id } => {
                self.device_pairing.purge_session_outbox(&session_id, now);
            }
            ExistingDeviceEvent::Requested { session_id, .. } => {
                let PairingMessage::Request(request) = &inbound.message else {
                    return;
                };
                // This device's own request, delivered after its session ended or fell back.
                if self
                    .device_pairing
                    .new_device
                    .as_ref()
                    .is_some_and(|link| link.owns_session(&session_id))
                {
                    self.device_pairing.cancel_existing(&session_id);
                    return;
                }
                let slots_at_request = self.trusted_device_roster().ok().map(|roster| {
                    roster.map_or_else(BTreeSet::new, |(_, roster)| {
                        roster.devices.keys().copied().collect()
                    })
                });
                self.device_pairing.prompts.push(Prompt {
                    id: new_prompt_id(),
                    session_id,
                    key_package_event_id: request.key_package_event_id,
                    key_package_ref: request.key_package_ref.clone(),
                    requested_at: inbound.created_at.min(now),
                    received_at: now,
                    found: None,
                    unsupported_ciphersuite_slot: None,
                    stage: Stage::Checking,
                    updated_at: now,
                    approval: None,
                    publication: None,
                    superseded: false,
                    slots_at_request,
                });
                self.note_request_rivals();
                // Look for the KeyPackage now, whatever an earlier miss set.
                self.device_pairing.fetch_after = 0;
            }
            ExistingDeviceEvent::Linked(link) => {
                self.device_pairing
                    .purge_session_outbox(&link.session_id, now);
                self.on_existing_linked(link, inbound.created_at, now).await;
            }
            ExistingDeviceEvent::Ended {
                session_id,
                reason,
                cancel,
            } => {
                if let Some(cancel) = cancel {
                    self.device_pairing
                        .send_cancel_and_purge_session(cancel, now);
                } else {
                    self.device_pairing.purge_session_outbox(&session_id, now);
                }
                if let Some(prompt) = self.device_pairing.prompt_mut(&session_id)
                    && !matches!(prompt.stage, Stage::Linked)
                {
                    prompt.set_stage(Stage::Ended(end_reason(&reason)), now);
                }
            }
        }
    }

    /// This device's existing-device state, created from its KeyPackage slot
    /// on first use. `None` until it has one.
    fn existing_pairing(&mut self) -> Option<&mut ExistingDevicePairing> {
        if self.device_pairing.existing.is_none() {
            let account = self.account_key().ok()?;
            let slot = self.own_slot().ok()?;
            self.device_pairing.existing =
                Some(ExistingDevicePairing::new(account, SlotId::new(slot)));
        }
        self.device_pairing.existing.as_mut()
    }

    fn account_key(&self) -> Result<AccountKey, AppError> {
        let account = self.app.account_home().account(&self.state.label)?;
        let bytes: [u8; 32] = hex::decode(&account.account_id_hex)?
            .try_into()
            .map_err(|_| AppError::DeviceGroupRefused("account_key_invalid"))?;
        Ok(AccountKey::new(bytes))
    }

    // New device.

    fn start_new_device_link(&mut self, now: u64) -> Result<(), AppError> {
        if self
            .device_pairing
            .new_device
            .as_ref()
            .is_some_and(|link| link.outcome.is_none())
        {
            return Err(AppError::DeviceGroupRefused("pairing_in_progress"));
        }
        let storage = self.app.account_storage(&self.state.label)?;
        // Only this device's strongest suite: a post-quantum device never
        // retries with its classical KeyPackage (marmot#562 §1, mdk#4237).
        let suite_id = device_group_founding_ciphersuite(&self.runtime.supported_ciphersuite_ids());
        // A secondary suite needs a published primary `0x0001` slot so the
        // existing device can resolve the canonical roster slot.
        let has_published_primary = storage
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)?
            .is_some_and(|lifecycle| {
                lifecycle.authored_event_id.is_some() && lifecycle.current_key_package_ref.is_some()
            });
        let lifecycle = if suite_id == cgka_traits::DEFAULT_CIPHERSUITE_ID || has_published_primary
        {
            storage.key_package_lifecycle(suite_id)?
        } else {
            None
        };
        // Never a KeyPackage this device already joined by: the link binds
        // its Welcome by KeyPackage alone, so a used one would also admit the
        // Welcome that installed a discarded copy of the same device group.
        let Some((key_package_event_id, key_package_ref)) = lifecycle
            .filter(|lifecycle| {
                lifecycle.last_consumed_key_package_ref.is_none()
                    || lifecycle.current_key_package_ref != lifecycle.last_consumed_key_package_ref
            })
            .and_then(|lifecycle| {
                let event_id =
                    <[u8; 32]>::try_from(lifecycle.authored_event_id?.as_slice()).ok()?;
                let key_package_ref = KeyPackageRef::new(lifecycle.current_key_package_ref?)?;
                Some((KeyPackageEventId::new(event_id), key_package_ref))
            })
        else {
            return Err(AppError::DeviceGroupRefused("key_package_not_published"));
        };
        let account_key = self.account_key()?;
        self.device_pairing.post_restart_end = None;
        let (pairing, request) =
            NewDevicePairing::start(account_key, key_package_event_id, key_package_ref, now);
        self.device_pairing.new_device = Some(NewDeviceLink {
            pairing,
            key_package_event_id,
            post_quantum_unanswered: marmot_session::is_post_quantum_ciphersuite_id(suite_id),
            user_confirmed: false,
            joining: None,
            cancelling: false,
            outcome: None,
        });
        self.device_pairing
            .send(PairingMessage::Request(request), now);
        Ok(())
    }

    fn confirm_new_device_match(&mut self, now: u64) -> Result<(), AppError> {
        let link = self
            .device_pairing
            .new_device
            .as_mut()
            .filter(|link| link.outcome.is_none() && link.joining.is_none())
            .ok_or(AppError::DeviceGroupRefused("no_link_in_progress"))?;
        let confirmation = link.pairing.confirm_match(now).map_err(pairing_refusal);
        if confirmation.is_err() {
            self.end_new_device_if_over(now);
        }
        match confirmation? {
            NewDeviceConfirmation::Waiting => {
                if let Some(link) = self.device_pairing.new_device.as_mut() {
                    link.user_confirmed = true;
                }
            }
            NewDeviceConfirmation::Linked { confirm, link } => {
                self.on_new_device_linked(confirm, link, now);
            }
        }
        Ok(())
    }

    /// This user says the codes differ: end this device's own link and tell the
    /// other device why.
    fn report_new_device_mismatch(&mut self, now: u64) -> Result<(), AppError> {
        let cancel = self
            .device_pairing
            .new_device
            .as_mut()
            .filter(|link| link.outcome.is_none() && link.joining.is_none())
            .ok_or(AppError::DeviceGroupRefused("no_link_in_progress"))?
            .pairing
            .reject_match(now)
            .map_err(pairing_refusal)?;
        self.device_pairing
            .send_cancel_and_purge_session(cancel, now);
        self.end_new_device_if_over(now);
        Ok(())
    }

    /// Cancel this device's own link. While it waits for its Welcome, a
    /// durable cancel marker is written before withdrawing the engine's
    /// expectation; if withdrawal fails, the link keeps waiting and each drive
    /// and restart replays the cancellation before any Welcome can join. After
    /// a restart, any surviving unjoined Welcome wait on disk is cancelled the
    /// same way.
    fn cancel_new_device_link(&mut self, now: u64) -> Result<(), AppError> {
        let has_active = self
            .device_pairing
            .new_device
            .as_ref()
            .is_some_and(|link| link.outcome.is_none());
        if has_active {
            let joining_session = self.device_pairing.new_device.as_ref().and_then(|link| {
                link.joining
                    .as_ref()
                    .map(|(group_id, _)| (*link.pairing.session_id(), group_id.clone()))
            });
            if let Some((session_id, group_id)) = joining_session {
                if !self.device_link_already_admitted(&group_id)? {
                    self.persist_device_link_cancel_marker(&group_id)?;
                    self.device_pairing.purge_session_outbox(&session_id, now);
                }
                if let Some(link) = self.device_pairing.new_device.as_mut() {
                    link.cancelling = true;
                }
                return self.end_joining(now);
            }
            let link = self
                .device_pairing
                .new_device
                .as_mut()
                .expect("checked active new_device");
            let session_id = *link.pairing.session_id();
            let cancel = link.pairing.cancel();
            link.outcome = Some(NewDeviceOutcome::Ended(DeviceLinkEndReason::Cancelled));
            if let Some(cancel) = cancel {
                self.device_pairing
                    .cancel_or_purge_unsent_request(cancel, now);
            } else {
                self.device_pairing.purge_session_outbox(&session_id, now);
            }
            return Ok(());
        }
        let Some(group_id) = self.pending_durable_welcome_wait()? else {
            return Err(AppError::DeviceGroupRefused("no_link_in_progress"));
        };
        self.persist_device_link_cancel_marker(&group_id)?;
        let withdrew = self.withdraw_confirmed_device_link(&group_id)?;
        if withdrew {
            self.note_durable_cancel_withdrawn(&group_id);
        }
        self.clear_device_link_cancel_marker(Some(&group_id))?;
        Ok(())
    }

    fn pending_durable_welcome_wait(&self) -> Result<Option<GroupId>, AppError> {
        use cgka_traits::storage::DeviceGroupWelcomeStorage as _;
        let account_storage = self.app.account_storage(&self.state.label)?;
        let storage = account_storage.app_storage();
        for record in storage.device_groups()? {
            if record.trust != DeviceGroupTrust::AwaitingWelcome {
                continue;
            }
            let group_id = GroupId::new(hex::decode(&record.group_id_hex)?);
            if !self.device_link_already_admitted(&group_id)? {
                return Ok(Some(group_id));
            }
        }
        for movement in storage.device_group_moves()? {
            if movement.phase != storage_sqlite::DeviceGroupMovePhase::Waiting {
                continue;
            }
            if !self.device_link_already_admitted(&movement.destination_id)?
                && account_storage
                    .device_group_welcome_expectation(&movement.destination_id)?
                    .is_some()
            {
                return Ok(Some(movement.destination_id));
            }
        }
        Ok(None)
    }

    fn on_new_device_event(&mut self, event: NewDeviceEvent, now: u64) {
        match event {
            NewDeviceEvent::Ignored(_) => {}
            NewDeviceEvent::PeerConfirmed => {
                if let Some(session_id) = self
                    .device_pairing
                    .new_device
                    .as_ref()
                    .map(|link| *link.pairing.session_id())
                {
                    self.device_pairing.purge_session_outbox(&session_id, now);
                }
            }
            NewDeviceEvent::Reveal(reveal) => {
                self.device_pairing.queue_new_device_reveal(reveal, now);
            }
            NewDeviceEvent::Linked { confirm, link } => {
                self.on_new_device_linked(confirm, link, now);
            }
            NewDeviceEvent::Ended { reason: _, cancel } => {
                self.device_pairing.finish_new_device_outbox(cancel, now);
                self.end_new_device_if_over(now);
            }
        }
    }

    /// Both users confirmed. Wait for the Welcome into the device group the
    /// existing device's confirmation named, from the leaf it named, then
    /// send this device's confirmation, which lets the existing device add it.
    fn on_new_device_linked(
        &mut self,
        confirm: marmot_pairing::PairingConfirm,
        link: ConfirmedLink,
        now: u64,
    ) {
        let Some(new_device) = self.device_pairing.new_device.as_ref() else {
            return;
        };
        let confirmed = ConfirmedDeviceLink {
            key_package_event_id_hex: hex::encode(new_device.key_package_event_id.as_bytes()),
            key_package_ref_hex: hex::encode(link.key_package_ref.as_slice()),
            device_group_id: link.device_group_id.clone(),
            welcome_sender_key: link.welcome_sender_key.as_slice().to_vec(),
        };
        let session_id = *new_device.pairing.session_id();
        let recorded = self.record_confirmed_device_link(&confirmed);
        let Some(new_device) = self.device_pairing.new_device.as_mut() else {
            return;
        };
        match recorded {
            Ok(()) => {
                new_device.joining =
                    Some((link.device_group_id, now.saturating_add(WELCOME_WAIT_SECS)));
                self.device_pairing.send_shutdown_drained_and_purge_session(
                    &session_id,
                    PairingMessage::Confirm(confirm),
                    now,
                );
            }
            Err(error) => {
                tracing::warn!(
                    target: TARGET,
                    method = "on_new_device_linked",
                    error_kind = error.privacy_safe_kind(),
                    "could not wait for the confirmed device group; cancelling the link"
                );
                new_device.outcome = Some(NewDeviceOutcome::Ended(DeviceLinkEndReason::LinkFailed));
                self.device_pairing.send_cannot_link(session_id, now);
            }
        }
    }

    pub(crate) fn note_move_link_made(&mut self, destination: &GroupId) {
        self.finish_move_link(destination, NewDeviceOutcome::Linked);
    }

    pub(crate) fn note_move_link_failed(&mut self, destination: &GroupId) {
        self.finish_move_link(
            destination,
            NewDeviceOutcome::Ended(DeviceLinkEndReason::LinkFailed),
        );
    }

    fn finish_joining_link(&mut self, outcome: NewDeviceOutcome, now: u64) {
        if let Some(link) = self.device_pairing.new_device.as_mut() {
            let session_id = *link.pairing.session_id();
            link.joining = None;
            link.outcome = Some(outcome);
            self.device_pairing.purge_session_outbox(&session_id, now);
            self.note_device_link_view();
        }
    }

    fn finish_move_link(&mut self, destination: &GroupId, outcome: NewDeviceOutcome) {
        let now = self.wall_now_seconds();
        if self.device_pairing.new_device.as_ref().is_some_and(|link| {
            link.joining
                .as_ref()
                .is_some_and(|(group, _)| group == destination)
        }) {
            self.finish_joining_link(outcome, now);
        }
    }

    /// Record a durable cancel withdrawal once background or ingest
    /// reconciliation retires the cancelled wait.
    pub(in crate::client) fn note_durable_cancel_withdrawn(&mut self, group_id: &GroupId) {
        if let Some(link) = self.device_pairing.new_device.as_mut() {
            if link
                .joining
                .as_ref()
                .is_some_and(|(joining_group, _)| joining_group == group_id)
            {
                link.joining = None;
                link.cancelling = true;
                link.outcome = Some(NewDeviceOutcome::Ended(DeviceLinkEndReason::Cancelled));
                self.note_device_link_view();
                return;
            }
            if link.outcome.is_none() {
                return;
            }
            // Clear a stale ended session before recording the cancelled durable
            // wait so `device_link_snapshot` exposes `post_restart_end`.
            self.device_pairing.new_device = None;
        }
        self.device_pairing.post_restart_end = Some(DeviceLinkEndReason::Cancelled);
        self.device_link_changed = true;
        self.note_device_link_view();
    }

    /// Record how the new-device session ended, once it has, unless it is
    /// waiting for its Welcome, where [`Self::follow_joining`] decides.
    fn end_new_device_if_over(&mut self, _now: u64) {
        let Some(link) = self.device_pairing.new_device.as_mut() else {
            return;
        };
        if link.outcome.is_some() || link.joining.is_some() {
            return;
        }
        if let Some(reason) = link.pairing.end_reason() {
            let refused_post_quantum = link.post_quantum_unanswered
                && matches!(reason, EndReason::Cancelled(CancelReason::CannotLink));
            link.outcome = Some(NewDeviceOutcome::Ended(if refused_post_quantum {
                DeviceLinkEndReason::UpdateOtherDevice
            } else {
                end_reason(reason)
            }));
        }
    }

    /// While waiting for the Welcome: done once the device group is trusted,
    /// and over if the user cancelled, the existing device withdrew the link
    /// or time ran out.
    fn follow_joining(&mut self, now: u64) {
        if let Err(error) = self.end_joining(now) {
            tracing::warn!(
                target: TARGET,
                method = "follow_joining",
                error_kind = error.privacy_safe_kind(),
                "could not withdraw a Welcome wait; retrying"
            );
        }
    }

    /// Settle a Welcome wait that is over. Ending it withdraws the engine's
    /// expectation first, and the wait stays until that succeeds; a Welcome
    /// that joined meanwhile leaves the link linked.
    fn end_joining(&mut self, now: u64) -> Result<(), AppError> {
        let Some(link) = self.device_pairing.new_device.as_ref() else {
            return Ok(());
        };
        let Some((group_id, deadline)) = link.joining.clone() else {
            return Ok(());
        };
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        if storage
            .device_group_move(&group_id)?
            .is_some_and(|movement| movement.phase == storage_sqlite::DeviceGroupMovePhase::Joined)
        {
            // Native admission already won any later Cancel, but a move is
            // still Joining until the outer drive records present Made proof.
            return Ok(());
        }
        let trusted = storage
            .device_group(&hex::encode(group_id.as_slice()))?
            .is_some_and(|record| record.trust == DeviceGroupTrust::Linked);
        let ended = if trusted {
            None
        } else if link.cancelling {
            Some(DeviceLinkEndReason::Cancelled)
        } else if link.pairing.linked().is_none() {
            Some(
                link.pairing
                    .end_reason()
                    .map_or(DeviceLinkEndReason::CancelledElsewhere, end_reason),
            )
        } else if now >= deadline {
            Some(DeviceLinkEndReason::TimedOut)
        } else {
            return Ok(());
        };
        let outcome = match ended {
            Some(reason) if self.withdraw_confirmed_device_link(&group_id)? => {
                NewDeviceOutcome::Ended(reason)
            }
            // The Welcome joined before the wait ended.
            _ => NewDeviceOutcome::Linked,
        };
        self.finish_joining_link(outcome, now);
        self.clear_device_link_cancel_marker(Some(&group_id))?;
        Ok(())
    }

    // Existing device.

    /// Find, check and answer the requests this device has not answered.
    async fn check_prompts(&mut self, now: u64) {
        for prompt in &mut self.device_pairing.prompts {
            if let Stage::RateLimited { retry_at } = prompt.stage
                && now >= retry_at
            {
                prompt.stage = Stage::Checking;
            }
        }
        let wall_before = self.wall_now_seconds();
        if self
            .device_pairing
            .prompts
            .iter()
            .any(|prompt| matches!(prompt.stage, Stage::Checking) && prompt.found.is_none())
            && now >= self.device_pairing.fetch_after
        {
            self.find_requested_key_packages(now).await;
        }
        let now = self.now_after_await(now, wall_before);
        let ready: Vec<SessionId> = self
            .device_pairing
            .prompts
            .iter()
            .filter(|prompt| matches!(prompt.stage, Stage::Checking) && prompt.found.is_some())
            .map(|prompt| prompt.session_id)
            .collect();
        for session_id in ready {
            if let Err(error) = self.check_and_answer(&session_id, now) {
                tracing::warn!(
                    target: TARGET,
                    method = "check_prompts",
                    error_kind = error.privacy_safe_kind(),
                    "could not check a sign-in's KeyPackage"
                );
            }
        }
    }

    async fn find_requested_key_packages(&mut self, now: u64) {
        let wall_before = self.wall_now_seconds();
        let (slots, raw_records) = match self
            .app
            .read_account_key_package_slots_with_records(&self.state.label)
            .await
        {
            Ok(result) => result,
            Err(error) => {
                let now = self.now_after_await(now, wall_before);
                tracing::debug!(
                    target: TARGET,
                    method = "find_requested_key_packages",
                    error_kind = error.privacy_safe_kind(),
                    "could not fetch this account's KeyPackages"
                );
                self.device_pairing.fetch_after = now.saturating_add(KEY_PACKAGE_RETRY_SECS);
                return;
            }
        };
        let now = self.now_after_await(now, wall_before);
        let account_id_hex = match self.app.account_home().account(&self.state.label) {
            Ok(account) => account.account_id_hex,
            Err(error) => {
                tracing::debug!(
                    target: TARGET,
                    method = "find_requested_key_packages",
                    error_kind = AppError::from(error).privacy_safe_kind(),
                    "could not read this account's id"
                );
                self.device_pairing.fetch_after = now.saturating_add(KEY_PACKAGE_RETRY_SECS);
                return;
            }
        };
        let own_slot = self.own_slot().ok();
        let existing_group_ciphersuite = self
            .trusted_device_roster()
            .ok()
            .flatten()
            .and_then(|(group_id, _)| self.runtime.group_ciphersuite_id(&group_id).ok());
        let supported_ciphersuites = self.runtime.supported_ciphersuite_ids();
        let is_own = |slot: DeviceSlotId, suite| {
            own_slot.is_some_and(|own| {
                slot == own
                    || (suite != cgka_traits::DEFAULT_CIPHERSUITE_ID
                        && slot == cgka_traits::app_components::derive_suite_slot(&own, suite))
            })
        };
        let refusal =
            |suite| ciphersuite_refusal(existing_group_ciphersuite, &supported_ciphersuites, suite);
        let mut own_sessions_to_drop = Vec::new();
        let mut unsupported_cancels = Vec::new();
        let mut missing = false;
        for prompt in &mut self.device_pairing.prompts {
            if !matches!(prompt.stage, Stage::Checking) || prompt.found.is_some() {
                continue;
            }
            let event_id_hex = hex::encode(prompt.key_package_event_id.as_bytes());
            let ref_hex = hex::encode(prompt.key_package_ref.as_slice());
            if let Some(matched) = slots.all_valid_key_packages.iter().find(|candidate| {
                candidate.fetched.key_package_event_id == event_id_hex
                    && candidate.fetched.key_package_ref_hex == ref_hex
            }) && let Ok(published_slot_id) = device_slot(&matched.fetched.key_package_id)
            {
                let canonical_slot =
                    match crate::client::device_group::resolve_canonical_roster_slot(
                        &account_id_hex,
                        published_slot_id,
                        matched.ciphersuite,
                        &slots.all_valid_key_packages,
                    ) {
                        CanonicalSlotResolution::Resolved(slot) => Some(slot),
                        CanonicalSlotResolution::AmbiguousPrimary => None,
                        CanonicalSlotResolution::MissingPrimary => {
                            if is_own(published_slot_id, matched.ciphersuite) {
                                own_sessions_to_drop.push(prompt.session_id);
                                continue;
                            }
                            if refusal(matched.ciphersuite).is_some() {
                                prompt.unsupported_ciphersuite_slot =
                                    Some((published_slot_id, matched.ciphersuite));
                            } else if !slots.complete {
                                missing = true;
                                continue;
                            }
                            None
                        }
                    };
                prompt.found = Some(FoundKeyPackage {
                    slot: canonical_slot.unwrap_or(published_slot_id),
                    canonical_slot,
                    published_slot: matched.fetched.key_package_id.clone(),
                    key_package: matched.fetched.key_package.clone(),
                });
                continue;
            }
            if let Some((ciphersuite, pub_slot)) = raw_records.iter().find_map(|record| {
                if record.event.kind == 30443
                    && record.event.id == event_id_hex
                    && record.event.pubkey == account_id_hex
                    && record.event.to_verified_nostr_event().is_ok()
                {
                    let tags = record.event.tag_values("mls_ciphersuite");
                    let cs = (tags.len() == 1)
                        .then(|| parse_mls_ciphersuite_tag(tags[0]))
                        .flatten()?;
                    let pub_slot = record
                        .event
                        .tag_value("d")
                        .and_then(|slot| device_slot(slot).ok());
                    Some((cs, pub_slot))
                } else {
                    None
                }
            }) && let Some(refusal) = refusal(ciphersuite)
            {
                if pub_slot.is_some_and(|slot| is_own(slot, ciphersuite)) {
                    own_sessions_to_drop.push(prompt.session_id);
                } else {
                    prompt.unsupported_ciphersuite_slot = pub_slot.map(|slot| (slot, ciphersuite));
                    prompt.set_stage(refusal.into_stage(Vec::new()), now);
                    unsupported_cancels.push(prompt.session_id);
                }
                continue;
            }
            missing = true;
        }
        if !own_sessions_to_drop.is_empty() {
            self.device_pairing
                .prompts
                .retain(|prompt| !own_sessions_to_drop.contains(&prompt.session_id));
            for session_id in own_sessions_to_drop {
                self.device_pairing.cancel_existing(&session_id);
            }
        }
        for session_id in unsupported_cancels {
            self.device_pairing.cancel_existing(&session_id);
            self.device_pairing.send_cannot_link(session_id, now);
        }
        if missing {
            self.device_pairing.fetch_after = now.saturating_add(KEY_PACKAGE_RETRY_SECS);
        }
    }

    /// Check a found KeyPackage against the device group and answer its
    /// request, or say why it can't be linked.
    fn check_and_answer(&mut self, session_id: &SessionId, now: u64) -> Result<(), AppError> {
        // A restart drops the in-memory new-device session, not its pending
        // move. It still must not answer as an approver before Made.
        if self
            .app
            .account_storage(&self.state.label)?
            .app_storage()
            .device_group_moves()?
            .iter()
            .any(move_awaits_confirmation)
        {
            return Ok(());
        }
        let own_slot = self.own_slot()?;
        let account_id_hex = self
            .app
            .account_home()
            .account(&self.state.label)?
            .account_id_hex;
        let device_group = self.trusted_device_roster()?;
        let existing_group_ciphersuite = match &device_group {
            Some((group_id, _)) => Some(self.runtime.group_ciphersuite_id(group_id)?),
            None => None,
        };
        let supported_ciphersuites = self.runtime.supported_ciphersuite_ids();
        let (required, profile_gap) = match &device_group {
            Some((group_id, _)) => self.device_group_requirements(group_id)?,
            None => (
                device_group_founding_profile(device_group_founding_ciphersuite(
                    &supported_ciphersuites,
                )),
                Vec::new(),
            ),
        };
        let roster = device_group.map(|(_, roster)| roster);
        let Some(index) = self
            .device_pairing
            .prompts
            .iter()
            .position(|prompt| &prompt.session_id == session_id)
        else {
            return Ok(());
        };
        let prompt = &self.device_pairing.prompts[index];
        let Some(found) = prompt.found.as_ref() else {
            return Ok(());
        };
        let rejected = self.link_rejected(roster.as_ref(), &found.published_slot, &found.slot)?;
        let metadata = marmot_session::key_package_metadata(&found.key_package)
            .map_err(|error| AppError::InvalidKeyPackageEvent(error.to_string()))?;
        let is_own_slot = found.slot == own_slot
            || (metadata.ciphersuite != cgka_traits::DEFAULT_CIPHERSUITE_ID
                && device_slot(&found.published_slot).is_ok_and(|raw| {
                    raw == cgka_traits::app_components::derive_suite_slot(
                        &own_slot,
                        metadata.ciphersuite,
                    )
                }));
        if metadata.credential_identity_hex != account_id_hex || is_own_slot {
            // Not a sign-in this device could link: drop it unanswered.
            self.device_pairing
                .prompts
                .retain(|prompt| &prompt.session_id != session_id);
            self.device_pairing.cancel_existing(session_id);
            return Ok(());
        }
        let refusal = if roster.as_ref().is_some_and(|roster| {
            link_slots(found.slot, &found.published_slot)
                .any(|slot| roster.devices.contains_key(&slot))
        }) {
            // Already linked; the prompt shows who added it.
            return Ok(());
        } else if rejected {
            // This device or the roster rejects either slot.
            Some(Stage::Rejected)
        } else {
            let mut missing = profile_gap;
            missing.extend(missing_capabilities(&required, &metadata));
            if let Some(refusal) = ciphersuite_refusal(
                existing_group_ciphersuite,
                &supported_ciphersuites,
                metadata.ciphersuite,
            ) {
                Some(refusal.into_stage(missing))
            } else if !missing.is_empty() || found.canonical_slot.is_none() {
                if found.canonical_slot.is_none() {
                    missing.push("primary_key_package_slot".to_string());
                }
                Some(Stage::CannotLink(missing))
            } else if roster
                .as_ref()
                .is_some_and(|roster| roster.devices.len() >= MAX_LEAVES_PER_ACCOUNT)
            {
                Some(Stage::TooManyDevices)
            } else {
                None
            }
        };
        if let Some(stage) = refusal {
            let tell_new_device = stage.tells_new_device();
            let canonical_slot = found.canonical_slot;
            self.device_pairing.prompts[index].set_stage(stage, now);
            self.device_pairing.cancel_existing(session_id);
            if tell_new_device {
                self.prune_superseded_refusal_prompts(session_id, canonical_slot);
                self.device_pairing.send_cannot_link(*session_id, now);
            }
            return Ok(());
        }
        let answered_canonical_slot = found.canonical_slot;
        let published = PublishedKeyPackage {
            event_id: prompt.key_package_event_id,
            key_package_ref: prompt.key_package_ref.clone(),
        };
        let Some(existing) = self.device_pairing.existing.as_mut() else {
            return Ok(());
        };
        let answered = existing.answer(session_id, &published, now);
        let ended = existing.end_reason(session_id).map(end_reason);
        let prompt = &mut self.device_pairing.prompts[index];
        match answered {
            Ok(answer) => {
                prompt.set_stage(Stage::Answered, now);
                self.device_pairing
                    .send(PairingMessage::Answer(answer), now);
                self.prune_superseded_refusal_prompts(session_id, answered_canonical_slot);
            }
            // Answered once the other request ends.
            Err(PairingError::CompetingRequests) => {}
            Err(PairingError::RateLimited { retry_at }) => {
                prompt.set_stage(Stage::RateLimited { retry_at }, now);
            }
            Err(PairingError::KeyPackageMismatch) => {
                prompt.set_stage(Stage::Ended(DeviceLinkEndReason::VerificationFailed), now);
            }
            Err(_) => {
                prompt.set_stage(
                    Stage::Ended(ended.unwrap_or(DeviceLinkEndReason::TimedOut)),
                    now,
                );
            }
        }
        Ok(())
    }

    fn prune_superseded_refusal_prompts(
        &mut self,
        keep_session: &SessionId,
        canonical_slot: Option<DeviceSlotId>,
    ) {
        self.device_pairing.prompts.retain(|other| {
            &other.session_id == keep_session
                || !other.stage.tells_new_device()
                || !prompt_matches_device(other, canonical_slot)
        });
    }

    fn choose_link_device(
        &mut self,
        prompt_id: &str,
        choices: DeviceLinkChoices,
        now: u64,
    ) -> Result<(), AppError> {
        if choices.label.trim().is_empty() || choices.label.len() > DEVICE_ROSTER_TEXT_MAX_LEN {
            return Err(AppError::DeviceGroupRefused("label_invalid"));
        }
        let prompt = self
            .device_pairing
            .prompts
            .iter()
            .find(|prompt| prompt.id == prompt_id)
            .filter(|prompt| matches!(prompt.stage, Stage::Answered))
            .ok_or(AppError::DeviceGroupRefused("unknown_prompt"))?;
        let found = prompt
            .found
            .as_ref()
            .ok_or(AppError::DeviceGroupRefused("unknown_prompt"))?;
        let slot = found
            .canonical_slot
            .ok_or(AppError::DeviceGroupRefused("slot_unavailable"))?;
        let session_id = prompt.session_id;
        let published_slot = found.published_slot.clone();
        let key_package = found.key_package.clone();
        // Rejected since this device answered: refuse the link as the answer
        // would have been refused, so a rejected slot never reaches a link.
        if let Err(error) = self.recheck_link(&published_slot, &slot) {
            if matches!(error, AppError::DeviceGroupRefused("sign_in_rejected")) {
                if let Some(prompt) = self.device_pairing.prompt_mut(&session_id) {
                    prompt.set_stage(Stage::Rejected, now);
                }
                // The new device was answered: end its session as Not now does.
                self.device_pairing.decline(&session_id, now);
            }
            return Err(error);
        }
        let device_group = self.trusted_device_roster()?;
        let roster = device_group.as_ref().map(|(_, roster)| roster);
        if roster.is_some_and(|roster| roster.devices.len() >= MAX_LEAVES_PER_ACCOUNT) {
            return Err(AppError::DeviceGroupRefused("too_many_devices"));
        }
        let metadata = marmot_session::key_package_metadata(&key_package)
            .map_err(|error| AppError::InvalidKeyPackageEvent(error.to_string()))?;
        let existing_group_ciphersuite = match &device_group {
            Some((group_id, _)) => Some(self.runtime.group_ciphersuite_id(group_id)?),
            None => None,
        };
        let target_ciphersuite = resolve_link_ciphersuite(
            existing_group_ciphersuite,
            &self.runtime.supported_ciphersuite_ids(),
            metadata.ciphersuite,
        )
        .ok_or(AppError::DeviceGroupRefused("unsupported_ciphersuite"))?;
        let device_group_id = device_group
            .map(|(group_id, _)| group_id)
            .unwrap_or_else(|| {
                let mut id = [0_u8; DEVICE_GROUP_ID_LEN];
                UnwrapErr(SysRng).fill_bytes(&mut id);
                GroupId::new(id.to_vec())
            });
        // This device's leaf key in the device group: its MLS signer never
        // rotates, so a first link names the key it will create the group
        // with (D28, D33).
        let signature_key = SignatureKey::new(
            self.runtime
                .own_signature_key_for_ciphersuite(target_ciphersuite)
                .map_err(|_| AppError::DeviceGroupRefused("signature_key_invalid"))?,
        )
        .ok_or(AppError::DeviceGroupRefused("signature_key_invalid"))?;
        let existing = self
            .device_pairing
            .existing
            .as_mut()
            .ok_or(AppError::DeviceGroupRefused("unknown_prompt"))?;
        if !existing.can_offer_link(&session_id, now) {
            return Err(AppError::DeviceGroupRefused("link_unavailable"));
        }
        let confirm = existing
            .confirm_link(&session_id, device_group_id, signature_key, now)
            .map_err(pairing_refusal)?;
        if let Some(prompt) = self.device_pairing.prompt_mut(&session_id) {
            prompt.set_stage(Stage::Linking(choices), now);
        }
        self.device_pairing.purge_session_outbox(&session_id, now);
        self.device_pairing
            .send(PairingMessage::Confirm(confirm), now);
        Ok(())
    }

    /// This user says the codes differ: end the prompt's session and tell the
    /// new device why.
    fn report_prompt_mismatch(&mut self, prompt_id: &str, now: u64) -> Result<(), AppError> {
        let pairing = &mut *self.device_pairing;
        let (Some(existing), Some(prompt)) = (
            pairing.existing.as_mut(),
            pairing
                .prompts
                .iter_mut()
                .find(|prompt| prompt.id == prompt_id),
        ) else {
            return Err(AppError::DeviceGroupRefused("unknown_prompt"));
        };
        let cancel = existing
            .reject_link(&prompt.session_id, now)
            .map_err(pairing_refusal)?;
        prompt.set_stage(Stage::Ended(DeviceLinkEndReason::CodesDiffer), now);
        pairing.send_cancel_and_purge_session(cancel, now);
        Ok(())
    }

    fn decline_link(&mut self, prompt_id: &str, now: u64) -> Result<(), AppError> {
        let index = self
            .device_pairing
            .prompts
            .iter()
            .position(|prompt| prompt.id == prompt_id)
            .ok_or(AppError::DeviceGroupRefused("unknown_prompt"))?;
        // Once both users confirmed, the new device waits for its Welcome and
        // no cancel reaches it, so the link runs to its outcome.
        let prompt = &self.device_pairing.prompts[index];
        if prompt.approval.is_some() || prompt.publication.is_some() {
            return Err(AppError::DeviceGroupRefused("link_in_progress"));
        }
        let prompt = self.device_pairing.prompts.remove(index);
        self.device_pairing.decline(&prompt.session_id, now);
        Ok(())
    }

    /// The new device's confirmation, sent at `sent_at`, verified: add it.
    /// That commit, or the creation on a first link, is the approval. The new
    /// device began waiting for its Welcome when it sent the confirmation, so
    /// the time to add it counts from then, or from `now` if that is earlier.
    async fn on_existing_linked(&mut self, link: ConfirmedLink, sent_at: u64, now: u64) {
        let began = sent_at.min(now);
        let approval = Approval {
            link,
            retry_after: 0,
            retry_until: began.saturating_add(LINK_RETRY_SECS),
            wait_ends: began.saturating_add(WELCOME_WAIT_SECS),
        };
        self.approve_link(approval, now).await;
    }

    /// Retry each link the device group was too unsettled to commit or whose
    /// directory read was incomplete. The engine never queues a link, so the
    /// retry lives here, bounded by the new device's Welcome wait.
    async fn retry_link_approvals(&mut self, now: u64) {
        let waiting: Vec<Approval> = self
            .device_pairing
            .prompts
            .iter_mut()
            .filter(|prompt| matches!(prompt.stage, Stage::Linking(_)))
            .filter_map(|prompt| {
                let ready = prompt.approval.as_ref().is_some_and(|approval| {
                    now >= approval.retry_after || now >= approval.retry_until
                });
                ready.then(|| prompt.approval.take()).flatten()
            })
            .collect();
        for approval in waiting {
            self.approve_link(approval, now).await;
        }
    }

    async fn approve_link(&mut self, approval: Approval, now: u64) {
        let Some(prompt) = self.device_pairing.prompt_mut(&approval.link.session_id) else {
            return;
        };
        let (Stage::Linking(choices), Some(found)) = (&prompt.stage, prompt.found.as_ref()) else {
            return;
        };
        let Some(slot) = found.canonical_slot else {
            return;
        };
        let choices = choices.clone();
        let key_package = found.key_package.clone();
        let published_slot = found.published_slot.clone();
        // Past the new device's Welcome wait, a link would add a device that
        // no longer waits for it. Before its commit, the link is checked
        // again against what this device now knows: a rejection may have
        // arrived since Confirm.
        let wall_before = self.wall_now_seconds();
        let result = if now >= approval.retry_until {
            Err(AppError::DeviceGroupRefused("link_expired"))
        } else if let Err(error) = self.recheck_link(&published_slot, &slot) {
            Err(error)
        } else {
            self.add_linked_device(
                &approval.link,
                slot,
                key_package,
                &choices,
                now,
                approval.wait_ends,
            )
            .await
        };
        let now = self.now_after_await(now, wall_before);
        let session_id = approval.link.session_id;
        match result {
            Ok((group_id, welcomes)) => {
                // A first link's founding Welcome goes out now, and a link
                // commit's once the commit is confirmed. One the relays did
                // not take is published again after the backoff, and
                // [`Self::follow_link_publications`] ends the link if it
                // never lands.
                let wall_before_welcome = self.wall_now_seconds();
                let delivered_now = match self.drive_unpublished_welcome_delivery(None).await {
                    WelcomeDelivery::Delivered => {
                        let resolving = self
                            .runtime
                            .epoch_state(&group_id)
                            .is_some_and(|state| state.is_resolving_local_publish());
                        !resolving
                            && self
                                .undelivered_welcomes(&group_id, &welcomes)
                                .is_ok_and(|undelivered| undelivered.is_empty())
                    }
                    WelcomeDelivery::Undelivered => false,
                };
                let now = self.now_after_await(now, wall_before_welcome);
                let redeliver_at = (!delivered_now && !welcomes.is_empty())
                    .then_some(now.saturating_add(WELCOME_REDELIVER_SECS));
                if let Some(prompt) = self.device_pairing.prompt_mut(&session_id) {
                    prompt.publication = Some(LinkPublication {
                        group_id,
                        welcomes,
                        wait_ends: approval.wait_ends,
                        redeliver_at,
                    });
                }
            }
            Err(error) if link_waits(&error, now, approval.retry_until) => {
                let retry_after = if link_lookup_waits(&error) {
                    now.saturating_add(KEY_PACKAGE_RETRY_SECS)
                } else {
                    0
                };
                tracing::debug!(
                    target: TARGET,
                    method = "approve_link",
                    error_kind = error.privacy_safe_kind(),
                    "the link cannot be committed yet; waiting to retry"
                );
                if let Some(prompt) = self.device_pairing.prompt_mut(&session_id) {
                    let mut approval = approval;
                    approval.retry_after = retry_after;
                    prompt.approval = Some(approval);
                }
            }
            Err(error) => {
                tracing::warn!(
                    target: TARGET,
                    method = "approve_link",
                    error_kind = error.privacy_safe_kind(),
                    "could not add a confirmed device; cancelling the link"
                );
                self.device_pairing.send_cannot_link(session_id, now);
                if let Some(prompt) = self.device_pairing.prompt_mut(&session_id) {
                    prompt.stage =
                        if matches!(error, AppError::DeviceGroupRefused("sign_in_rejected")) {
                            Stage::Rejected
                        } else {
                            Stage::Ended(DeviceLinkEndReason::LinkFailed)
                        };
                    prompt.updated_at = now;
                }
            }
        }
    }

    /// Whether the user rejected the sign-in in either slot a link names,
    /// on this device or, through the roster, on another. A secondary
    /// KeyPackage rejected as a standalone sign-in before its primary was
    /// visible stays rejected once a link resolves that primary (marmot#565,
    /// "Before answering").
    fn link_rejected(
        &self,
        roster: Option<&DeviceRosterV1>,
        published_slot: &str,
        slot: &DeviceSlotId,
    ) -> Result<bool, AppError> {
        Ok(self.rejected_sign_in_here(published_slot, slot)?
            || roster.is_some_and(|roster| {
                link_slots(*slot, published_slot)
                    .any(|slot| roster.rejected_slots.contains_key(&slot))
            }))
    }

    /// Check an answered link again before confirming it and before
    /// committing it, against this device's current state only (marmot#565,
    /// "Before answering"): neither slot it names is a device or rejected, and
    /// the device group, if any, still requires its suite's link profile.
    fn recheck_link(&mut self, published_slot: &str, slot: &DeviceSlotId) -> Result<(), AppError> {
        let group = self.trusted_device_roster()?;
        let roster = group.as_ref().map(|(_, roster)| roster);
        if roster.is_some_and(|roster| {
            link_slots(*slot, published_slot).any(|slot| roster.devices.contains_key(&slot))
        }) {
            return Err(AppError::DeviceGroupRefused("device_already_linked"));
        }
        if self.link_rejected(roster, published_slot, slot)? {
            return Err(AppError::DeviceGroupRefused("sign_in_rejected"));
        }
        if let Some((group_id, _)) = group
            && !self.device_group_requirements(&group_id)?.1.is_empty()
        {
            return Err(AppError::DeviceGroupRefused("missing_capabilities"));
        }
        Ok(())
    }

    /// The device group's required capabilities, and what they lack of the
    /// link profile at its suite ([`link_profile_gap`]).
    fn device_group_requirements(
        &self,
        group_id: &GroupId,
    ) -> Result<(GroupCapabilities, Vec<String>), AppError> {
        let required = self
            .stored_group(group_id)?
            .map(|group| group.required_capabilities)
            .unwrap_or_default();
        let gap = link_profile_gap(&required, self.runtime.group_ciphersuite_id(group_id)?);
        Ok((required, gap))
    }

    /// Add the confirmed device by the link commit, or by creating the device
    /// group on a first link. Its Welcome is never published from
    /// `wait_ends` on, when the new device stops waiting for it (D40).
    async fn add_linked_device(
        &mut self,
        link: &ConfirmedLink,
        slot: DeviceSlotId,
        key_package: KeyPackage,
        choices: &DeviceLinkChoices,
        now: u64,
        wait_ends: u64,
    ) -> Result<(GroupId, HashSet<MessageId>), AppError> {
        let key_package_ref_hex = hex::encode(link.key_package_ref.as_slice());
        let leaf_signature_key = marmot_session::key_package_metadata(&key_package)
            .map_err(|_| AppError::DeviceGroupRefused("key_package_not_confirmed"))?
            .leaf_signature_key;
        let roster_update = if self.trusted_device_group()?.as_ref() == Some(&link.device_group_id)
        {
            // A fresh rename id (3.6a): a slot linked again after a failed
            // link never matches a rename kept for its earlier entry.
            let entry = DeviceEntryV1 {
                label: choices.label.clone(),
                rename_id: Some(fresh_rename_id()),
                linked_at: now,
                linked_by: Some(self.own_slot()?),
                settings: device_settings(choices),
                announced_key_package: Some(link.key_package_ref.as_slice().to_vec()),
                // The Add binds the new device's key to the leaf it adds
                // (marmot#521).
                tag_signature_key: Some(leaf_signature_key.clone()),
                ..DeviceEntryV1::default()
            };
            let update =
                DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(slot, entry)])
                    .and_then(|update| {
                        encode_device_roster_update_v1(&update).map_err(|e| e.to_string())
                    })
                    .map_err(|_| AppError::DeviceGroupRefused("roster_invalid"))?;
            Some(update)
        } else {
            None
        };
        // Record the approval before its commit, so no crash can lose it,
        // with the KeyPackage's ref, which also finds the link's Welcome, and
        // the leaf it adds: the Add sets that key as the new device's tag key,
        // and a failed link removes that leaf. One whose commit never lands
        // fails.
        self.app
            .account_storage(&self.state.label)?
            .app_storage()
            .record_device_link(
                &hex::encode(link.device_group_id.as_slice()),
                &hex::encode(slot),
                &key_package_ref_hex,
                &hex::encode(&leaf_signature_key),
                now,
            )?;
        match roster_update {
            Some(update) => {
                self.link_device_into_group(&link.device_group_id, key_package, update, wait_ends)
                    .await?;
            }
            None => {
                let confirmed = ConfirmedDeviceLink {
                    key_package_event_id_hex: hex::encode(link.key_package_event_id.as_bytes()),
                    key_package_ref_hex,
                    device_group_id: link.device_group_id.clone(),
                    welcome_sender_key: link.welcome_sender_key.as_slice().to_vec(),
                };
                self.create_device_group(&confirmed, choices, wait_ends)
                    .await?;
            }
        }
        // The commit is made, so a failed read here must not end the link as
        // though it were not: the link's gate never reads its Welcome, which
        // is published only to reach the new device. A link that fails finds
        // its Welcome by the KeyPackage's ref again to withdraw it.
        let welcomes: HashSet<MessageId> = match self
            .runtime
            .welcomes_for_key_package(&link.device_group_id, link.key_package_ref.as_slice())
        {
            Ok(welcomes) => welcomes.into_iter().collect(),
            Err(error) => {
                tracing::warn!(
                    target: TARGET,
                    method = "add_linked_device",
                    error_kind = AppError::from(error).privacy_safe_kind(),
                    "could not read a link's Welcome; it is not published again"
                );
                HashSet::new()
            }
        };
        Ok((link.device_group_id.clone(), welcomes))
    }

    /// Add the confirmed KeyPackage to the device group in one commit that
    /// also writes its roster entry. The runtime publishes it as a group
    /// evolution, releasing its Welcome only once the commit is confirmed,
    /// now or on a later retry, so the new device never joins an epoch that
    /// rolls back, and never once the new device stopped waiting at
    /// `wait_ends`. Only a commit the runtime rolled back is an error.
    async fn link_device_into_group(
        &mut self,
        group_id: &GroupId,
        key_package: KeyPackage,
        roster_update: Vec<u8>,
        wait_ends: u64,
    ) -> Result<(), AppError> {
        let account = self.app.account_home().account(&self.state.label)?;
        self.refresh_member_inbox_routes(std::iter::once(account.account_id_hex.as_str()))?;
        let audit_context = Self::local_human_action_context(
            "link_device",
            vec!["members"],
            vec![DEVICE_ROSTER_COMPONENT_ID],
            Some(1),
        );
        let sent = match self
            .runtime
            .send_with_audit_context(
                SendIntent::LinkDevice {
                    group_id: group_id.clone(),
                    key_package,
                    roster_update,
                    deliver_until: Timestamp(wait_ends),
                },
                audit_context,
            )
            .await
            .map_err(AppError::from)
        {
            Ok(effects) => self
                .observe_recovery_evidence_then_fail_if_publish_failed(&effects)
                .await
                .map(|()| effects),
            Err(error) => Err(error),
        };
        // Refused as unsettled, the link made no commit: a commit resolving
        // in the device group is another one, and the approval waits.
        if let Err(error) = &sent
            && matches!(
                error.as_engine_error(),
                Some(EngineError::LinkDeviceUnsettled { .. })
            )
        {
            return sent.map(drop);
        }
        // The runtime rolled the commit back, or kept it to retry; only the
        // rollback ends the link. The engine never queues a link, so a
        // commit resolving in the device group now is this one.
        if self
            .runtime
            .epoch_state(group_id)
            .is_some_and(|state| state.is_resolving_local_publish())
        {
            return Ok(());
        }
        let effects = sent?;
        self.note_welcome_delivery_failures(&effects);
        Ok(())
    }

    /// Publish again each Welcome of a link this device committed, or created
    /// the device group for, that the relays have not taken, until the new
    /// device stops waiting for it. Whether the link is made is decided only
    /// by [`Self::decide_device_links`].
    async fn follow_link_publications(&mut self, now: u64) {
        let pending: Vec<SessionId> = self
            .device_pairing
            .prompts
            .iter_mut()
            .filter_map(|prompt| {
                prompt.publication.as_ref()?;
                if matches!(prompt.stage, Stage::Linking(_)) {
                    Some(prompt.session_id)
                } else {
                    // The link was decided; nothing waits for its Welcome.
                    prompt.publication = None;
                    None
                }
            })
            .collect();
        let mut now = now;
        for session_id in pending {
            let Some((group_id, welcomes)) = self
                .device_pairing
                .prompt_mut(&session_id)
                .and_then(|prompt| prompt.publication.as_ref())
                .filter(|publication| {
                    now < publication.wait_ends
                        && publication
                            .redeliver_at
                            .is_some_and(|redeliver_at| now >= redeliver_at)
                })
                .map(|publication| (publication.group_id.clone(), publication.welcomes.clone()))
            else {
                continue;
            };
            let undelivered = match self.undelivered_welcomes(&group_id, &welcomes) {
                Ok(undelivered) => undelivered,
                Err(error) => {
                    tracing::warn!(
                        target: TARGET,
                        method = "follow_link_publications",
                        error_kind = error.privacy_safe_kind(),
                        "could not read a link's Welcome; it is published again later"
                    );
                    if let Some(publication) = self
                        .device_pairing
                        .prompt_mut(&session_id)
                        .and_then(|prompt| prompt.publication.as_mut())
                    {
                        publication.redeliver_at = Some(now.saturating_add(WELCOME_REDELIVER_SECS));
                    }
                    continue;
                }
            };
            let resolving = self
                .runtime
                .epoch_state(&group_id)
                .is_some_and(|state| state.is_resolving_local_publish());
            if undelivered.is_empty() && !resolving {
                if let Some(publication) = self
                    .device_pairing
                    .prompt_mut(&session_id)
                    .and_then(|prompt| prompt.publication.as_mut())
                {
                    publication.redeliver_at = None;
                }
                continue;
            }
            if let Some(publication) = self
                .device_pairing
                .prompt_mut(&session_id)
                .and_then(|prompt| prompt.publication.as_mut())
            {
                publication.redeliver_at = Some(now.saturating_add(WELCOME_REDELIVER_SECS));
            }
            let wall_before = self.wall_now_seconds();
            for id in undelivered {
                if let Err(error) = self
                    .redeliver_welcome_internal(&hex::encode(id.as_slice()))
                    .await
                {
                    tracing::debug!(
                        target: TARGET,
                        method = "follow_link_publications",
                        error_kind = error.privacy_safe_kind(),
                        "a link's Welcome is still undelivered; it is published again later"
                    );
                }
            }
            now = self.now_after_await(now, wall_before);
            let still_resolving = self
                .runtime
                .epoch_state(&group_id)
                .is_some_and(|state| state.is_resolving_local_publish());
            let all_delivered = !still_resolving
                && self
                    .undelivered_welcomes(&group_id, &welcomes)
                    .is_ok_and(|remaining| remaining.is_empty());
            if let Some(publication) = self
                .device_pairing
                .prompt_mut(&session_id)
                .and_then(|prompt| prompt.publication.as_mut())
            {
                if all_delivered {
                    publication.redeliver_at = None;
                } else {
                    publication.redeliver_at = Some(now.saturating_add(WELCOME_REDELIVER_SECS));
                }
            }
        }
    }

    /// The Welcomes among `welcomes` that `group_id` still owes: those the
    /// engine has not seen reach the relays.
    fn undelivered_welcomes(
        &self,
        group_id: &GroupId,
        welcomes: &HashSet<MessageId>,
    ) -> Result<Vec<MessageId>, AppError> {
        Ok(self
            .runtime
            .outstanding_welcome_deliveries()?
            .into_iter()
            .filter(|(welcome_group, welcome)| {
                welcome_group == group_id && welcomes.contains(&welcome.id)
            })
            .map(|(_, welcome)| welcome.id)
            .collect())
    }

    /// Decide every link this device approved, through one gate whether its
    /// prompt is here or a restart dropped it (D40). The link is made once
    /// the new device's first commit in the device group, which sets its tag
    /// signature key in its roster entry, is on the selected branch and the
    /// group holds no unprocessed input. It fails if the approving commit
    /// never landed or lost, or if [`LINK_DEADLINE_SECS`] after the entry's
    /// `linked_at` that commit is still absent; neither the approving
    /// commit's publication nor its Welcome's delivery decides it. A failed
    /// link this device still lists is removed again on every drive until
    /// it is gone.
    async fn decide_device_links(&mut self, now: u64) {
        let window = Duration::from_millis(self.app.settlement_quiescence_ms());
        // A failed read leaves the links to the next drive, 15 s on.
        let Ok(storage) = self.app.account_storage(&self.state.label) else {
            self.device_pairing.roster_changed = true;
            return;
        };
        let storage = storage.app_storage();
        let (Ok(links), Ok(own_slot)) = (storage.device_links(), self.own_slot()) else {
            self.device_pairing.roster_changed = true;
            return;
        };
        let mut pending = Vec::new();
        for link in links {
            match link.outcome {
                DeviceLinkOutcome::Linked => continue,
                DeviceLinkOutcome::Failed => {
                    self.unlink_failed_device(&link, &own_slot, false).await;
                    continue;
                }
                DeviceLinkOutcome::Pending => {}
            }
            let key = (link.group_id_hex.clone(), link.slot_hex.clone());
            pending.push(key.clone());
            if self.approval_waits(&link) {
                // Its last attempt was refused before any commit; the retry
                // re-records it, and decides nothing until it commits or ends.
                self.device_pairing.quiet_since.remove(&key);
                continue;
            }
            let Some(outcome) = self.link_outcome(&link, &own_slot, &key, window, now) else {
                continue;
            };
            // Withdraw a failing link's Welcome before recording the failure,
            // so no failed link ever has its Welcome still publishable. While
            // the Welcome's own deadline may be ahead, a withdrawal that fails
            // records nothing: the link stays pending and the next drive
            // decides it again. That deadline is never after `linked_at` plus
            // the new device's wait, and from then on the runtime refuses the
            // Welcome, so the failure is recorded and the removal does not
            // wait for the withdrawal.
            if outcome == DeviceLinkOutcome::Failed
                && let Err(error) = self.withdraw_link_welcomes(&link)
                && now < link.linked_at.saturating_add(WELCOME_WAIT_SECS)
            {
                tracing::warn!(
                    target: TARGET,
                    method = "decide_device_links",
                    error_kind = error.privacy_safe_kind(),
                    "could not withdraw a failing link's Welcome; deciding it again"
                );
                continue;
            }
            self.device_pairing.quiet_since.remove(&key);
            if let Err(error) =
                storage.decide_device_link(&link.group_id_hex, &link.slot_hex, outcome, now)
            {
                tracing::warn!(
                    target: TARGET,
                    method = "decide_device_links",
                    error_kind = AppError::from(error).privacy_safe_kind(),
                    "could not record a decided device link"
                );
                continue;
            }
            self.end_link_prompt(&link, outcome, now);
            match outcome {
                // The post-link pass adds the new device to chats; a
                // maintenance run before this decision found nothing to add
                // and cleared the event that would have run it (mdk#3628).
                DeviceLinkOutcome::Linked => self.device_group_work_changed = true,
                DeviceLinkOutcome::Failed => {
                    self.unlink_failed_device(&link, &own_slot, true).await;
                }
                DeviceLinkOutcome::Pending => {}
            }
        }
        self.device_pairing
            .quiet_since
            .retain(|key, _| pending.contains(key));
    }

    /// Whether `link`'s approval still waits to be retried: the engine refused
    /// its commit as unsettled, which it also does for reasons the device
    /// group's quiet state does not show, such as this device's own changes
    /// queued there.
    fn approval_waits(&self, link: &DeviceLinkRecord) -> bool {
        self.device_pairing.prompts.iter().any(|prompt| {
            prompt.approval.as_ref().is_some_and(|approval| {
                hex::encode(approval.link.device_group_id.as_slice()) == link.group_id_hex
            }) && prompt
                .found
                .as_ref()
                .is_some_and(|found| hex::encode(found.slot) == link.slot_hex)
        })
    }

    /// The outcome `link` has reached, if any. Its device group must be
    /// stable with no convergence input left to process, and its roster is
    /// read only when it is the group this device trusts. A link the roster
    /// does not list fails only after the settlement window, in milliseconds,
    /// since branch selection may still bring its commit back.
    fn link_outcome(
        &mut self,
        link: &DeviceLinkRecord,
        own_slot: &DeviceSlotId,
        key: &(String, String),
        window: Duration,
        now: u64,
    ) -> Option<DeviceLinkOutcome> {
        let group_id = GroupId::new(hex::decode(&link.group_id_hex).ok()?);
        if matches!(self.stored_group(&group_id), Ok(None)) {
            // The approval never made its group: a first link whose creation
            // failed, or a crash before it.
            return Some(DeviceLinkOutcome::Failed);
        }
        let quiet = matches!(
            self.runtime.epoch_state(&group_id),
            Some(EpochState::Stable { .. })
        ) && matches!(
            self.runtime.has_pending_convergence_inputs(&group_id),
            Ok(false)
        );
        if !quiet {
            self.device_pairing.quiet_since.remove(key);
            return None;
        }
        let roster = match self.trusted_device_roster() {
            Ok(Some((trusted, roster))) if trusted == group_id => roster,
            _ => return None,
        };
        let slot = device_slot(&link.slot_hex).ok()?;
        let leaf_signature_key = hex::decode(&link.leaf_signature_key_hex).ok()?;
        let made = self
            .runtime
            .made_device_links(&group_id, &roster)
            .ok()?
            .contains(&slot);
        match link_verdict(&roster, &slot, own_slot, &leaf_signature_key, made, now) {
            LinkVerdict::Made => Some(DeviceLinkOutcome::Linked),
            LinkVerdict::Waiting => {
                self.device_pairing.quiet_since.remove(key);
                None
            }
            LinkVerdict::TimedOut => Some(DeviceLinkOutcome::Failed),
            LinkVerdict::Lost => {
                let since = *self
                    .device_pairing
                    .quiet_since
                    .entry(key.clone())
                    .or_insert_with(Instant::now);
                (since.elapsed() >= window).then_some(DeviceLinkOutcome::Failed)
            }
        }
    }

    /// Undo a failed link (D40) on every drive until it is undone: withdraw
    /// its Welcome until that succeeds, so no recovery publishes it again,
    /// and while the trusted roster still lists the device as this device's
    /// link, remove its leaf and roster entry in one commit once the group
    /// is quiet. A Welcome that cannot be withdrawn yet does not hold the
    /// removal back: one published later opens an epoch before the removal,
    /// and the new device's engine joins none once its wait ended. A removal
    /// the unsettled group refuses is tried again on the next drive.
    async fn unlink_failed_device(
        &mut self,
        link: &DeviceLinkRecord,
        own_slot: &DeviceSlotId,
        failed_now: bool,
    ) {
        if !link.welcome_withdrawn {
            self.withdraw_failed_link_welcome(link, failed_now);
        }
        let result = async {
            let group_id = GroupId::new(hex::decode(&link.group_id_hex)?);
            let slot = device_slot(&link.slot_hex)?;
            let listed = match self.trusted_device_roster()? {
                Some((trusted, roster)) if trusted == group_id => roster
                    .devices
                    .get(&slot)
                    .is_some_and(|device| device.linked_by.as_ref() == Some(own_slot)),
                _ => false,
            };
            if !listed {
                return Ok(());
            }
            // The engine reads its own tree for the leaf and removes it only
            // if it is there; the entry goes either way.
            self.unlink_device_from_group(
                &group_id,
                hex::decode(&link.leaf_signature_key_hex)?,
                vec![DeviceRosterOperationV1::RemoveDevice(slot)],
            )
            .await
        }
        .await;
        match result {
            Ok(()) => {}
            Err(error)
                if matches!(
                    error.as_engine_error(),
                    Some(EngineError::LinkDeviceUnsettled { .. })
                ) =>
            {
                // What settles it need not change the roster: read it again
                // on the next drive, 15 s on.
                self.device_pairing.roster_changed = true;
                tracing::debug!(
                    target: TARGET,
                    method = "unlink_failed_device",
                    "the device group is unsettled; the removal waits"
                );
            }
            Err(error) => {
                // The next drive reads the roster again, 15 s on.
                self.device_pairing.roster_changed = true;
                tracing::warn!(
                    target: TARGET,
                    method = "unlink_failed_device",
                    error_kind = error.privacy_safe_kind(),
                    "could not remove a device whose link failed; retrying"
                );
            }
        }
    }

    /// Withdraw a failed link's Welcome and record it withdrawn. Any failure
    /// leaves it to withdraw on the next drive.
    fn withdraw_failed_link_welcome(&mut self, link: &DeviceLinkRecord, failed_now: bool) {
        let result = (|| -> Result<(), AppError> {
            self.withdraw_link_welcomes(link)?;
            self.app
                .account_storage(&self.state.label)?
                .app_storage()
                .mark_device_link_welcome_withdrawn(&link.group_id_hex, &link.slot_hex)?;
            Ok(())
        })();
        if let Err(error) = result {
            if failed_now {
                tracing::warn!(
                    target: TARGET,
                    method = "withdraw_failed_link_welcome",
                    error_kind = error.privacy_safe_kind(),
                    "could not withdraw a failed link's Welcome; retrying"
                );
            } else {
                tracing::debug!(
                    target: TARGET,
                    method = "withdraw_failed_link_welcome",
                    error_kind = error.privacy_safe_kind(),
                    "a failed link's Welcome is still not withdrawn; retrying"
                );
            }
        }
    }

    /// Withdraw every Welcome of `link`, found by its KeyPackage's ref. The
    /// lookup needs nothing written after the commit, so a crash right after
    /// it still leaves the Welcome to find, and it reads no group state, so
    /// it works before hydration. A Welcome the engine no longer retains is
    /// withdrawn: nothing can publish it.
    fn withdraw_link_welcomes(&self, link: &DeviceLinkRecord) -> Result<(), AppError> {
        let group_id = GroupId::new(hex::decode(&link.group_id_hex)?);
        let key_package_ref = hex::decode(&link.key_package_ref_hex)?;
        for welcome in self
            .runtime
            .welcomes_for_key_package(&group_id, &key_package_ref)?
        {
            match self
                .runtime
                .withdraw_welcome(&welcome)
                .map_err(AppError::from)
            {
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.as_engine_error(),
                        Some(EngineError::Storage(StorageError::NotFound))
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// End the linking prompt of `link` with its outcome, telling the new
    /// device when the link failed.
    fn end_link_prompt(&mut self, link: &DeviceLinkRecord, outcome: DeviceLinkOutcome, now: u64) {
        let Some(prompt) = self.device_pairing.prompts.iter_mut().find(|prompt| {
            matches!(prompt.stage, Stage::Linking(_))
                && hex::encode(prompt.key_package_ref.as_slice()) == link.key_package_ref_hex
                && prompt
                    .found
                    .as_ref()
                    .is_some_and(|found| hex::encode(found.slot) == link.slot_hex)
        }) else {
            return;
        };
        prompt.publication = None;
        prompt.approval = None;
        prompt.updated_at = now;
        if outcome == DeviceLinkOutcome::Linked {
            prompt.stage = Stage::Linked;
            return;
        }
        prompt.stage = Stage::Ended(DeviceLinkEndReason::LinkFailed);
        let session_id = prompt.session_id;
        self.device_pairing.send_cannot_link(session_id, now);
    }

    /// Test hook: date every prompt's request `secs` earlier, as a code
    /// comparison that took that long would.
    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) fn backdate_link_requests(&mut self, secs: u64) {
        for prompt in &mut self.device_pairing.prompts {
            prompt.requested_at = prompt.requested_at.saturating_sub(secs);
        }
    }

    // New device, after its link's Welcome joined.

    /// Make this device's first commit in the device group it joined through
    /// a link as soon as it can, rather than on the next maintenance pass,
    /// and forget the join once that commit is on the selected branch. A
    /// device removed from its device group first follows that removal
    /// ([`Self::follow_device_group_removal_live`]).
    async fn follow_device_group_joins(&mut self) {
        if let Err(error) = self.follow_device_group_joins_inner().await {
            tracing::warn!(
                target: TARGET,
                method = "follow_device_group_joins",
                error_kind = error.privacy_safe_kind(),
                "could not follow this device's device group join; retrying"
            );
        }
    }

    async fn follow_device_group_joins_inner(&mut self) -> Result<(), AppError> {
        if self.follow_device_group_removal_live().await? {
            return Ok(());
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let trusted = self.trusted_device_group()?;
        for (group_id_hex, _) in storage.device_group_joins()? {
            let group_id = GroupId::new(hex::decode(&group_id_hex)?);
            if storage
                .device_group_move(&group_id)?
                .as_ref()
                .is_some_and(move_awaits_confirmation)
            {
                continue;
            }
            let joined = trusted
                .as_ref()
                .is_some_and(|group_id| hex::encode(group_id.as_slice()) == group_id_hex);
            let linked = joined
                && storage
                    .device_group(&group_id_hex)?
                    .is_some_and(|record| record.trust == DeviceGroupTrust::Linked);
            if !linked || self.own_first_commit_landed()? {
                storage.delete_device_group_join(&group_id_hex)?;
                continue;
            }
            self.set_device_tag_key().await?;
        }
        Ok(())
    }

    /// Forget this device's device-group copy once the group has removed
    /// this device, and say whether it did. One whose failed link the
    /// removal undid tells its user that linking failed (D40), and its next
    /// Welcome is a first join. One unlinked was stopped and marked when the
    /// removal was noted (D67). Local work only.
    pub(in crate::client) async fn follow_device_group_removal_live(
        &mut self,
    ) -> Result<bool, AppError> {
        let Some(removal) = self.note_device_group_removal_live()? else {
            return Ok(false);
        };
        self.forget_group_local(&removal.group_id).await?;
        self.linked_devices_changed = true;
        self.sync_device_tag_group()?;
        self.mark_read_state_dirty();
        if removal.link_failed {
            match self.device_pairing.new_device.as_mut() {
                Some(link) if matches!(link.outcome, Some(NewDeviceOutcome::Linked)) => {
                    link.outcome = Some(NewDeviceOutcome::Ended(DeviceLinkEndReason::LinkFailed));
                }
                Some(_) => {}
                None => {
                    self.device_pairing.post_restart_end = Some(DeviceLinkEndReason::LinkFailed);
                }
            }
        }
        Ok(true)
    }

    /// Whether this device's trusted device group has removed it. A removal
    /// that unlinks it stops the account here and marks it unlinked (D67),
    /// before anything more goes out; a failed link's undo stops nothing
    /// (D40), and lifts the stop the app set when it found the removal
    /// stored. Synchronous and repeatable, so each ingest can note a removal
    /// as it applies it.
    pub(super) fn note_device_group_removal_live(
        &mut self,
    ) -> Result<Option<DeviceGroupRemoval>, AppError> {
        // A device that started signing out before its removal reached it
        // is not unlinked, whatever the removal was, and is told nothing:
        // its sign-out finishes what it has left, then wipes, with every
        // other publish held back (D67).
        if self.signing_out() {
            self.hold_removed_sign_out_publishing()?;
            return Ok(None);
        }
        let Some(group_id) = self.app.removed_device_group(&self.state.label)? else {
            self.app.note_no_stored_device_group_removal(
                &hex::encode(self.adapter.account_id().as_slice()),
                &self.state.label,
            );
            return Ok(None);
        };
        // A classification that fails counts as an unlink: stopping is the
        // safe side, and a failed link ends in a new link either way.
        let link_failed = self.removal_undid_failed_link(&group_id).unwrap_or(false);
        if link_failed {
            self.app
                .lift_failed_link_publish_stop(&hex::encode(self.adapter.account_id().as_slice()));
        } else {
            self.mark_device_unlinked()?;
        }
        Ok(Some(DeviceGroupRemoval {
            group_id,
            link_failed,
        }))
    }

    /// Whether this device's removal undid a link that failed (D40) rather
    /// than unlinking a made one (D67). A device unlinks another only once
    /// its roster shows that device's first commit, and leaves a `removed`
    /// record for its slot; a failed link's undo drops the slot's entry and
    /// leaves none. So the roster the removal left decides, even when this
    /// device applied its first commit and the removal in one catch-up, or
    /// had selected its first commit on a branch the removal superseded.
    /// Only a device that joined the group through a link, rather than
    /// created it, can have a failed link. Its trust record says which for
    /// as long as it trusts the group; the join it holds is forgotten once
    /// its first commit lands, before a late removal can reach it
    /// (mdk#3011). A group this device trusts because a move into it was
    /// made is left by ordinary unlinking whatever the roster says, a
    /// failed link's undo included (3.7d): its trust record carries the
    /// KeyPackage of a move that reached Made. A move that ended before
    /// Made trusted nothing, so it does not count. A missing or
    /// undecodable roster counts as an unlink, and the caller counts an
    /// error as one too.
    fn removal_undid_failed_link(&mut self, group_id: &GroupId) -> Result<bool, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let Some(record) = storage.device_group(&hex::encode(group_id.as_slice()))? else {
            return Ok(false);
        };
        let moved_in = storage
            .device_group_move(group_id)?
            .is_some_and(|movement| {
                movement.rejected_slots.is_some()
                    && record.key_package_ref_hex.as_deref()
                        == Some(hex::encode(&movement.expectation.key_package_ref).as_str())
            });
        if record.trust != DeviceGroupTrust::Linked || moved_in {
            return Ok(false);
        }
        #[cfg(test)]
        if self.test_fail_roster_read {
            return Err(AppError::DeviceGroupRefused("roster_unavailable"));
        }
        if !self
            .runtime
            .ensure_group_hydrated(group_id)
            .map_err(|_| AppError::DeviceGroupRefused("roster_unavailable"))?
        {
            return Ok(false);
        }
        let Some(roster) = self
            .runtime
            .app_component(group_id, DEVICE_ROSTER_COMPONENT_ID)
            .map_err(|_| AppError::DeviceGroupRefused("roster_unavailable"))?
            .and_then(|bytes| decode_device_roster_v1(&bytes).ok())
        else {
            return Ok(false);
        };
        let slot = self.own_slot()?;
        Ok(!roster.devices.contains_key(&slot) && !roster.rejected_slots.contains_key(&slot))
    }

    /// Whether this device's first commit in its trusted device group is on
    /// the selected branch: the group is stable with no convergence input
    /// left, and this device's leaf there shows its link made (marmot#521).
    fn own_first_commit_landed(&mut self) -> Result<bool, AppError> {
        let Some((group_id, roster)) = self.trusted_device_roster()? else {
            return Ok(false);
        };
        let quiet = matches!(
            self.runtime.epoch_state(&group_id),
            Some(EpochState::Stable { .. })
        ) && !self.runtime.has_pending_convergence_inputs(&group_id)?;
        Ok(quiet
            && self
                .runtime
                .made_device_links(&group_id, &roster)?
                .contains(&self.own_slot()?))
    }

    /// End sessions whose time ran out, and send the cancels owed.
    fn expire_pairing(&mut self, now: u64) {
        let mut owed = Vec::new();
        if let Some(link) = self.device_pairing.new_device.as_mut()
            && link.outcome.is_none()
        {
            owed.extend(link.pairing.expire(now));
        }
        self.end_new_device_if_over(now);
        if let Some(existing) = self.device_pairing.existing.as_mut() {
            owed.extend(existing.expire(now));
            for prompt in &mut self.device_pairing.prompts {
                // A pending approval, and a link waiting on its publication,
                // end by their own deadlines.
                if prompt.stage.is_terminal()
                    || prompt.approval.is_some()
                    || prompt.publication.is_some()
                {
                    continue;
                }
                let ended = existing.end_reason(&prompt.session_id).map(end_reason);
                // A forgotten request ran out long ago.
                let forgotten = now
                    >= prompt
                        .requested_at
                        .saturating_add(REQUEST_TTL_SECS + SESSION_TTL_SECS);
                if let Some(reason) = ended.or(forgotten.then_some(DeviceLinkEndReason::TimedOut)) {
                    prompt.set_stage(Stage::Ended(reason), now);
                }
            }
        }
        for cancel in owed {
            self.device_pairing
                .cancel_or_purge_unsent_request(cancel, now);
        }
    }

    async fn flush_pairing_outbox(&mut self, now: u64) {
        self.device_pairing.outbox_pending_immediate_flush = false;
        if self.device_pairing.detached_outbox {
            self.prepare_next_detached_outbox_publish(now);
            return;
        }
        let mut now = now;
        while let Some(entry) = self.device_pairing.outbox.front() {
            if entry.created_at.saturating_add(SESSION_TTL_SECS) <= now {
                self.device_pairing.outbox.pop_front();
                continue;
            }
            if entry
                .retry_after
                .is_some_and(|retry_after| now < retry_after)
            {
                return;
            }
            let (seq, message, created_at, wipe_token) = (
                entry.seq,
                entry.message.clone(),
                entry.created_at,
                entry.wipe_token.clone(),
            );
            let prepared = match self.prepare_pairing_outbox_publish(
                seq,
                message,
                created_at,
                wipe_token.as_ref(),
            ) {
                Ok(prepared) => prepared,
                Err(error) => {
                    if let Some(front) = self.device_pairing.outbox.front_mut() {
                        front.retry_after = Some(now.saturating_add(KEY_PACKAGE_RETRY_SECS));
                    }
                    tracing::warn!(
                        target: TARGET,
                        method = "flush_pairing_outbox",
                        error_kind = error.privacy_safe_kind(),
                        "could not prepare a pairing message publish; retrying later"
                    );
                    return;
                }
            };
            if let Some(front) = self.device_pairing.outbox.front_mut() {
                front.handed_to_publish = true;
                front.retry_after = None;
            }
            let wall_before = self.wall_now_seconds();
            let publish_outcome = self.publish_pairing_message(prepared).await;
            now = self.now_after_await(now, wall_before);
            match publish_outcome {
                PairingOutboxPublishOutcome::Sent
                | PairingOutboxPublishOutcome::Expired
                | PairingOutboxPublishOutcome::Cancelled => {
                    self.device_pairing.outbox.pop_front();
                }
                PairingOutboxPublishOutcome::Failed(error) => {
                    if let Some(front) = self.device_pairing.outbox.front_mut() {
                        front.retry_after = Some(now.saturating_add(KEY_PACKAGE_RETRY_SECS));
                    }
                    tracing::warn!(
                        target: TARGET,
                        method = "flush_pairing_outbox",
                        error_kind = error.privacy_safe_kind(),
                        "could not send a pairing message; retrying later"
                    );
                    return;
                }
            }
        }
    }

    fn prepare_next_detached_outbox_publish(&mut self, now: u64) {
        if self.signing_out() || self.device_unlinked {
            self.clear_pending_pairing_outbox_publish();
            return;
        }
        self.prune_and_stamp_outbox_wipe_tokens(now);
        if let Some(in_flight) = self.device_pairing.in_flight_outbox_seq {
            let expired_or_missing = self
                .device_pairing
                .outbox
                .iter()
                .find(|entry| entry.seq == in_flight)
                .is_none_or(|entry| entry.created_at.saturating_add(SESSION_TTL_SECS) <= now);
            if !expired_or_missing {
                self.reconcile_pairing_cancel_shutdown_hold_at(now);
                return;
            }
            self.device_pairing
                .outbox
                .retain(|entry| entry.seq != in_flight);
            self.device_pairing.clear_in_flight_outbox();
        }
        while let Some(entry) = self.device_pairing.outbox.front() {
            if entry.created_at.saturating_add(SESSION_TTL_SECS) <= now {
                self.device_pairing.outbox.pop_front();
                continue;
            }
            if entry
                .retry_after
                .is_some_and(|retry_after| now < retry_after)
            {
                self.reconcile_pairing_cancel_shutdown_hold_at(now);
                return;
            }
            let (seq, message, created_at, wipe_token) = (
                entry.seq,
                entry.message.clone(),
                entry.created_at,
                entry.wipe_token.clone(),
            );
            match self.prepare_pairing_outbox_publish(seq, message, created_at, wipe_token.as_ref())
            {
                Ok(prepared) => {
                    if let Some(front) = self.device_pairing.outbox.front_mut() {
                        front.handed_to_publish = true;
                        front.retry_after = None;
                    }
                    self.device_pairing.set_in_flight_outbox(seq, prepared);
                    self.reconcile_pairing_cancel_shutdown_hold_at(now);
                    return;
                }
                Err(error) => {
                    if let Some(front) = self.device_pairing.outbox.front_mut() {
                        front.retry_after = Some(now.saturating_add(KEY_PACKAGE_RETRY_SECS));
                    }
                    tracing::warn!(
                        target: TARGET,
                        method = "flush_pairing_outbox",
                        error_kind = error.privacy_safe_kind(),
                        "could not prepare a pairing message publish; retrying later"
                    );
                    self.reconcile_pairing_cancel_shutdown_hold_at(now);
                    return;
                }
            }
        }
        self.reconcile_pairing_cancel_shutdown_hold_at(now);
    }

    fn prepare_pairing_outbox_publish(
        &self,
        seq: u64,
        message: PairingMessage,
        created_at: u64,
        entry_wipe_token: Option<&CancellationToken>,
    ) -> Result<PreparedPairingOutboxPublish, AppError> {
        if self.device_unlinked {
            return Err(AppError::AccountHome(
                marmot_account::AccountHomeError::AccountUnlinked(self.state.label.clone()),
            ));
        }
        if self.signing_out() {
            return Err(AppError::DeviceGroupRefused("device_group_busy"));
        }
        let account = self.app.account_home().account(&self.state.label)?;
        let cancel = entry_wipe_token.map_or_else(
            || self.app.signing_out_cancel_token(&account.account_id_hex),
            CancellationToken::child_token,
        );
        if cancel.is_cancelled() {
            return Err(AppError::DeviceGroupRefused("device_group_busy"));
        }
        let relay_lists = self
            .app
            .directory()
            .account_relay_list_status_for_account_id(&account.account_id_hex)
            .map_err(|err| {
                AppError::Publish(format!("account inbox relay list unavailable: {err}"))
            })?;
        let endpoints = self
            .app
            .account_inbox_endpoints(&self.state.label, &relay_lists);
        let endpoints = self
            .relay_plane
            .sanitize_relay_endpoints(endpoints, "device pairing publish")
            .map_err(|err| AppError::Transport(cgka_traits::TransportAdapterError::Publish(err)))?;
        let is_cancel = is_shutdown_drained_pairing_message(&message);
        Ok(PreparedPairingOutboxPublish {
            seq,
            is_cancel,
            cancel,
            transport_signer: self.transport_signer.clone(),
            adapter: self.adapter.clone(),
            endpoints,
            message,
            created_at,
            expires_at: created_at.saturating_add(SESSION_TTL_SECS),
            #[cfg(any(test, feature = "test-support"))]
            test_session_clock: self.app.inner.test_session_clock.clone(),
        })
    }

    /// Gift-wrap `prepared.message` to the account and publish it to the
    /// account's inbox relays, where every device of the account reads it.
    /// Uses the isolated unauthenticated inbox publisher so `kind:1059`
    /// pairing writes do not answer NIP-42 `AUTH` challenges on third-party
    /// relays.
    async fn publish_pairing_message(
        &self,
        prepared: PreparedPairingOutboxPublish,
    ) -> PairingOutboxPublishOutcome {
        if self.device_unlinked {
            return PairingOutboxPublishOutcome::Failed(AppError::AccountHome(
                marmot_account::AccountHomeError::AccountUnlinked(self.state.label.clone()),
            ));
        }
        if self.signing_out() {
            return PairingOutboxPublishOutcome::Failed(AppError::DeviceGroupRefused(
                "device_group_busy",
            ));
        }
        prepared.run().await.1
    }

    /// The incoming activity hosts were last told of. Reading it does no I/O.
    pub(crate) fn device_link_activity(&self) -> Option<Vec<crate::DeviceLinkAttempt>> {
        self.device_pairing.activity.clone()
    }

    // The view.

    fn device_link_snapshot(&mut self) -> Result<DeviceLinkSnapshot, AppError> {
        let now = self.wall_now_seconds();
        // Only prompts show the roster.
        let roster = if self.device_pairing.prompts.is_empty() {
            None
        } else {
            self.trusted_device_roster()?.map(|(_, roster)| roster)
        };
        let new_device = match self.device_pairing.new_device.as_ref() {
            Some(link) => Some(new_device_state(link, now)),
            None => self
                .device_pairing
                .post_restart_end
                .map(|reason| NewDeviceLinkState::Ended { reason }),
        };
        let existing = self.device_pairing.existing.as_ref();
        let competing = existing.is_some_and(|existing| existing.competing_requests(now));
        let prompts = self
            .device_pairing
            .prompts
            .iter()
            .map(|prompt| DeviceLinkPrompt {
                prompt_id: prompt.id.clone(),
                slot_id_hex: prompt
                    .found
                    .as_ref()
                    .map(|found| &found.slot)
                    .or_else(|| {
                        roster
                            .as_ref()
                            .and_then(|roster| roster_entry(prompt, roster))
                            .map(|(slot, _)| slot)
                    })
                    .map(hex::encode),
                requested_at: prompt.requested_at,
                state: prompt_state(prompt, existing, competing, roster.as_ref(), now),
            })
            .collect();
        Ok(DeviceLinkSnapshot {
            new_device,
            prompts,
            moves: self.device_group_move_views()?,
            device_group_stalled: self.device_group_stalled()?,
            chat_progress: self.link_chat_progress_views(now)?,
        })
    }
}

fn move_awaits_confirmation(movement: &storage_sqlite::DeviceGroupMoveRecord) -> bool {
    use storage_sqlite::DeviceGroupMovePhase::{Joined, Waiting};
    matches!(movement.phase, Waiting | Joined)
}

fn note_rivals(prompts: &mut [Prompt]) {
    for index in 0..prompts.len() {
        let mut superseded = false;
        for other in prompts.iter().filter(|other| other.id != prompts[index].id) {
            if prompts[index].same_device(other) && other.requested_at > prompts[index].requested_at
            {
                superseded = true;
                break;
            }
        }
        prompts[index].superseded |= superseded;
    }
}

fn new_device_state(link: &NewDeviceLink, now: u64) -> NewDeviceLinkState {
    match link.outcome {
        Some(NewDeviceOutcome::Linked) => return NewDeviceLinkState::Linked,
        Some(NewDeviceOutcome::Ended(reason)) => return NewDeviceLinkState::Ended { reason },
        None => {}
    }
    if link.joining.is_some() {
        return NewDeviceLinkState::Joining;
    }
    if let Some(code) = link.pairing.code(now) {
        return NewDeviceLinkState::Comparing { code: emoji(code) };
    }
    if link.user_confirmed {
        return NewDeviceLinkState::WaitingForOtherDevice;
    }
    match link.pairing.end_reason() {
        Some(reason) => NewDeviceLinkState::Ended {
            reason: end_reason(reason),
        },
        None => NewDeviceLinkState::WaitingForAnswer,
    }
}

fn prompt_state(
    prompt: &Prompt,
    existing: Option<&ExistingDevicePairing>,
    competing: bool,
    roster: Option<&DeviceRosterV1>,
    now: u64,
) -> DeviceLinkPromptState {
    match &prompt.stage {
        Stage::Linking(_) => return DeviceLinkPromptState::Linking,
        Stage::Linked => return DeviceLinkPromptState::Linked,
        // Only this device's own link fails, so the roster listing the
        // device, as a creation whose Welcome never landed leaves it, does
        // not mean another device added it.
        Stage::Ended(reason @ DeviceLinkEndReason::LinkFailed) => {
            return DeviceLinkPromptState::Ended { reason: *reason };
        }
        _ => {}
    }
    // Another device added it: say so rather than drop the prompt.
    if let Some((_, device)) = roster.and_then(|roster| roster_entry(prompt, roster)) {
        let added_by_label = device
            .linked_by
            .and_then(|slot| roster.and_then(|roster| roster.devices.get(&slot)))
            .map(|linker| linker.label.clone())
            .unwrap_or_default();
        return DeviceLinkPromptState::AddedElsewhere {
            device_label: device.label.clone(),
            added_by_label,
        };
    }
    match &prompt.stage {
        Stage::Checking if competing => DeviceLinkPromptState::CompetingRequests,
        Stage::Checking => DeviceLinkPromptState::Preparing,
        Stage::RateLimited { retry_at } => DeviceLinkPromptState::RateLimited {
            retry_at: *retry_at,
        },
        Stage::Answered => {
            let code = existing.and_then(|existing| existing.code(&prompt.session_id, now));
            let can_link =
                existing.is_some_and(|existing| existing.can_offer_link(&prompt.session_id, now));
            match code {
                Some(code) if can_link => DeviceLinkPromptState::Comparing { code: emoji(code) },
                _ if competing => DeviceLinkPromptState::CompetingRequests,
                _ => DeviceLinkPromptState::Preparing,
            }
        }
        Stage::CannotLink(missing) => DeviceLinkPromptState::CannotLink {
            missing: missing.clone(),
        },
        Stage::UpdateNewDevice => DeviceLinkPromptState::UpdateNewDevice,
        Stage::UpdateThisDevice => DeviceLinkPromptState::UpdateThisDevice,
        Stage::TooManyDevices => DeviceLinkPromptState::TooManyDevices,
        Stage::Rejected => DeviceLinkPromptState::Ended {
            reason: DeviceLinkEndReason::Rejected,
        },
        Stage::Ended(reason) => DeviceLinkPromptState::Ended { reason: *reason },
        Stage::Linking(_) | Stage::Linked => unreachable!("handled above"),
    }
}

/// The roster entry of the sign-in `prompt` names: the entry for its
/// KeyPackage's slot, or, before this device found that KeyPackage, the entry
/// announcing the `KeyPackageRef` its request named.
fn roster_entry<'a>(
    prompt: &Prompt,
    roster: &'a DeviceRosterV1,
) -> Option<(&'a DeviceSlotId, &'a DeviceEntryV1)> {
    match &prompt.found {
        Some(found) => roster.devices.get_key_value(&found.slot),
        None => roster.devices.iter().find(|(_, device)| {
            device.announced_key_package.as_deref() == Some(prompt.key_package_ref.as_slice())
        }),
    }
}

/// Where the link of `slot` this device approved stands in `roster` at
/// `now`. The link stands only as this device's link of the slot, whose entry
/// carries `leaf_signature_key`, the key of the leaf the link added; the
/// announced KeyPackage is no evidence, since the device replaces it whenever
/// it refreshes its KeyPackage. It is made once `made` says that leaf shows
/// it: only that device's first commit tags it (marmot#521).
fn link_verdict(
    roster: &DeviceRosterV1,
    slot: &DeviceSlotId,
    own_slot: &DeviceSlotId,
    leaf_signature_key: &[u8],
    made: bool,
    now: u64,
) -> LinkVerdict {
    let Some(device) = roster
        .devices
        .get(slot)
        .filter(|device| device.linked_by.as_ref() == Some(own_slot))
    else {
        return LinkVerdict::Lost;
    };
    if device.tag_signature_key.as_deref() == Some(leaf_signature_key) && made {
        LinkVerdict::Made
    } else if now >= device.linked_at.saturating_add(LINK_DEADLINE_SECS) {
        LinkVerdict::TimedOut
    } else {
        LinkVerdict::Waiting
    }
}

fn emoji(code: &SasCode) -> Vec<DeviceLinkEmoji> {
    code.emoji()
        .iter()
        .map(|emoji| DeviceLinkEmoji {
            emoji: emoji.emoji.to_owned(),
            description: emoji.description.to_owned(),
        })
        .collect()
}

fn end_reason(reason: &EndReason) -> DeviceLinkEndReason {
    match reason {
        EndReason::UserCancelled => DeviceLinkEndReason::Cancelled,
        EndReason::MismatchedCode => DeviceLinkEndReason::CodesDiffer,
        EndReason::MismatchedCommitment | EndReason::MismatchedConfirm | EndReason::InvalidKey => {
            DeviceLinkEndReason::VerificationFailed
        }
        EndReason::Timeout => DeviceLinkEndReason::TimedOut,
        EndReason::AnsweredElsewhere => DeviceLinkEndReason::AnsweredElsewhere,
        EndReason::Cancelled(reason) => match reason {
            CancelReason::Timeout => DeviceLinkEndReason::TimedOut,
            CancelReason::MismatchedCode => DeviceLinkEndReason::CodesDiffer,
            CancelReason::MismatchedCommitment
            | CancelReason::MismatchedConfirm
            | CancelReason::UnexpectedMessage => DeviceLinkEndReason::VerificationFailed,
            CancelReason::CannotLink => DeviceLinkEndReason::CannotLink,
            CancelReason::User
            | CancelReason::CompetingRequests
            | CancelReason::RateLimited
            | CancelReason::Other(_) => DeviceLinkEndReason::CancelledElsewhere,
        },
    }
}

/// A prompt id no earlier prompt had: random, so an id a host kept from
/// before this client reopened names no prompt after it.
fn new_prompt_id() -> String {
    let mut bytes = [0_u8; 16];
    UnwrapErr(SysRng).fill_bytes(&mut bytes);
    format!("link-{}", hex::encode(bytes))
}

fn link_lookup_waits(error: &AppError) -> bool {
    matches!(
        error,
        AppError::DirectoryLookupIncomplete(_) | AppError::RelayDirectory(_)
    )
}

/// Whether a link that failed with `error` waits for a later drive: while the
/// device group is unsettled or canonical primary discovery is incomplete, and
/// only until `retry_until`.
fn link_waits(error: &AppError, now: u64, retry_until: u64) -> bool {
    (matches!(
        error.as_engine_error(),
        Some(EngineError::LinkDeviceUnsettled { .. })
    ) || link_lookup_waits(error))
        && now < retry_until
}

fn pairing_refusal(error: PairingError) -> AppError {
    AppError::DeviceGroupRefused(match error {
        PairingError::UnknownSession => "pairing_unknown_session",
        PairingError::WrongStep => "pairing_wrong_step",
        PairingError::Expired => "pairing_expired",
        PairingError::CompetingRequests => "competing_requests",
        PairingError::RateLimited { .. } => "rate_limited",
        PairingError::KeyPackageMismatch => "key_package_mismatch",
        PairingError::InvalidGroupId => "invalid_group_id",
    })
}

fn device_settings(choices: &DeviceLinkChoices) -> DeviceSettingsV1 {
    DeviceSettingsV1 {
        add_to_all_chats: choices.add_to_all_chats,
        bring_history: choices.bring_history,
        keep_while_inactive: false,
    }
}

/// What `metadata`'s KeyPackage lacks of `required`, by name.
fn missing_capabilities(
    required: &GroupCapabilities,
    metadata: &marmot_session::KeyPackageMetadata,
) -> Vec<String> {
    let had = GroupCapabilities {
        proposals: metadata.mls_proposals.iter().copied().collect(),
        extensions: metadata.mls_extensions.iter().copied().collect(),
        app_components: AppComponentSet::new(metadata.app_components.iter().copied()),
    };
    let missing = required.missing_from(&had);
    missing
        .proposals
        .iter()
        .map(|id| format!("mls_proposal:{id:#06x}"))
        .chain(
            missing
                .extensions
                .iter()
                .map(|id| format!("mls_extension:{id:#06x}")),
        )
        .chain(
            missing
                .app_components
                .ids
                .iter()
                .map(|id| format!("app_component:{id:#06x}")),
        )
        .collect()
}

/// Which MLS ciphersuite a link uses: the existing device group's, or for a
/// first link this device's founding suite, and only when the confirmed
/// KeyPackage is at that suite (mdk#4237).
fn resolve_link_ciphersuite(
    existing_group_ciphersuite: Option<u16>,
    supported_ciphersuites: &[u16],
    key_package_ciphersuite: u16,
) -> Option<u16> {
    let link_ciphersuite = match existing_group_ciphersuite {
        Some(group_ciphersuite) => supported_ciphersuites
            .contains(&group_ciphersuite)
            .then_some(group_ciphersuite)?,
        None => device_group_founding_ciphersuite(supported_ciphersuites),
    };
    (key_package_ciphersuite == link_ciphersuite).then_some(link_ciphersuite)
}

/// Why a sign-in's KeyPackage ciphersuite can't be linked.
#[derive(Debug, PartialEq, Eq)]
enum CiphersuiteRefusal {
    /// The `mls_ciphersuite:0x....` capability the link needs.
    Missing(String),
    /// A first link founds at this device's post-quantum suite, which the
    /// sign-in's KeyPackage is not at.
    UpdateNewDevice,
    /// The sign-in's KeyPackage is at a newer suite this device doesn't
    /// support.
    UpdateThisDevice,
}

impl CiphersuiteRefusal {
    /// The prompt's stage, naming `missing` capabilities alongside a missing
    /// suite.
    fn into_stage(self, missing: Vec<String>) -> Stage {
        match self {
            Self::Missing(suite) => {
                Stage::CannotLink(std::iter::once(suite).chain(missing).collect())
            }
            Self::UpdateNewDevice => Stage::UpdateNewDevice,
            Self::UpdateThisDevice => Stage::UpdateThisDevice,
        }
    }
}

/// Why the confirmed KeyPackage's ciphersuite can't be linked, if it can't.
fn ciphersuite_refusal(
    existing_group_ciphersuite: Option<u16>,
    supported_ciphersuites: &[u16],
    key_package_ciphersuite: u16,
) -> Option<CiphersuiteRefusal> {
    if resolve_link_ciphersuite(
        existing_group_ciphersuite,
        supported_ciphersuites,
        key_package_ciphersuite,
    )
    .is_some()
    {
        return None;
    }
    if let Some(group_ciphersuite) = existing_group_ciphersuite {
        return Some(CiphersuiteRefusal::Missing(format!(
            "mls_ciphersuite:{group_ciphersuite:#06x}"
        )));
    }
    let founding = device_group_founding_ciphersuite(supported_ciphersuites);
    if !supported_ciphersuites.contains(&key_package_ciphersuite)
        && marmot_session::known_secondary_ciphersuite_ids().any(|id| id == key_package_ciphersuite)
    {
        Some(CiphersuiteRefusal::UpdateThisDevice)
    } else if marmot_session::is_post_quantum_ciphersuite_id(founding) {
        Some(CiphersuiteRefusal::UpdateNewDevice)
    } else {
        Some(CiphersuiteRefusal::Missing(format!(
            "mls_ciphersuite:{key_package_ciphersuite:#06x}"
        )))
    }
}

/// What a device group requiring `required` at `ciphersuite` lacks of that
/// suite's link profile, by name. A post-quantum device group that doesn't
/// require `0x8011` and `0x800d` takes no new link until it does (marmot#565,
/// "Link profile").
fn link_profile_gap(required: &GroupCapabilities, ciphersuite: u16) -> Vec<String> {
    device_group_founding_profile(ciphersuite)
        .app_components
        .missing_from(&required.app_components)
        .ids
        .iter()
        .map(|id| format!("device_group:app_component:{id:#06x}"))
        .collect()
}

/// The slots a link names: the primary slot the roster records the device
/// under, and the slot its KeyPackage was published in when that is another,
/// a secondary's derived slot (marmot#565, "Before answering").
fn link_slots(slot: DeviceSlotId, published_slot: &str) -> impl Iterator<Item = DeviceSlotId> {
    std::iter::once(slot).chain(
        device_slot(published_slot)
            .ok()
            .filter(|published| *published != slot),
    )
}

fn parse_mls_ciphersuite_tag(raw: &str) -> Option<u16> {
    let hex_digits = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))?;
    u16::from_str_radix(hex_digits, 16).ok()
}

fn prompt_matches_device(prompt: &Prompt, canonical_slot: Option<DeviceSlotId>) -> bool {
    let Some(canon) = canonical_slot else {
        return false;
    };
    if prompt
        .found
        .as_ref()
        .is_some_and(|found| found.canonical_slot == Some(canon))
    {
        return true;
    }
    prompt
        .unsupported_ciphersuite_slot
        .is_some_and(|(pub_slot, cs)| {
            pub_slot == canon
                || (cs != cgka_traits::DEFAULT_CIPHERSUITE_ID
                    && pub_slot == cgka_traits::app_components::derive_suite_slot(&canon, cs))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A link whose device group was unsettled or whose directory read was
    /// incomplete waits for a later drive until the new device's Welcome wait
    /// would end; any other refusal ends it at once.
    #[test]
    fn a_link_waits_only_while_the_device_group_is_unsettled_and_the_new_device_waits() {
        let engine = |error| AppError::Account(marmot_session::AccountError::Engine(error));
        let unsettled = engine(EngineError::LinkDeviceUnsettled {
            group_id: GroupId::new(vec![1; 16]),
        });
        let incomplete = AppError::DirectoryLookupIncomplete("aa".repeat(32));
        let relay_dir = AppError::RelayDirectory("fetch failed".into());
        assert!(link_waits(&unsettled, 99, 100));
        assert!(!link_waits(&unsettled, 100, 100));
        assert!(link_waits(&incomplete, 99, 100));
        assert!(!link_waits(&incomplete, 100, 100));
        assert!(link_waits(&relay_dir, 99, 100));
        assert!(!link_waits(&relay_dir, 100, 100));
        assert!(!link_waits(
            &engine(EngineError::Other("refused".into())),
            99,
            100
        ));
        assert!(!link_waits(
            &AppError::DeviceGroupRefused("roster_invalid"),
            99,
            100
        ));
        assert!(!link_waits(
            &AppError::DeviceGroupRefused("slot_unavailable"),
            99,
            100
        ));
        assert!(!link_waits(
            &AppError::DeviceGroupRefused("key_package_not_published"),
            99,
            100
        ));
    }

    /// The roster's entry for a device is the link of its latest request
    /// not cancelled, by the time the device stamped on them, whatever
    /// order they arrived in; requests stamped in the same second are not
    /// told apart; and the evidence outlives a rival's row.
    #[test]
    fn a_later_request_from_the_same_device_supersedes_an_earlier_one() {
        let prompt = |id: &str, key_package: u8, requested_at: u64, stage: Stage| Prompt {
            id: id.into(),
            session_id: SessionId::new([requested_at as u8; 32]),
            key_package_event_id: KeyPackageEventId::new([key_package; 32]),
            key_package_ref: KeyPackageRef::new(vec![key_package]).unwrap(),
            requested_at,
            received_at: 2_000,
            found: None,
            stage,
            updated_at: requested_at,
            approval: None,
            publication: None,
            unsupported_ciphersuite_slot: None,
            superseded: false,
            slots_at_request: Some(BTreeSet::new()),
        };
        let is_superseded = |prompts: &[Prompt], id: &str| {
            prompts
                .iter()
                .find(|prompt| prompt.id == id)
                .unwrap()
                .superseded
        };
        let earlier = || prompt("earlier", 1, 100, Stage::Answered);
        let later = || prompt("later", 1, 200, Stage::Answered);
        let other_device = || prompt("other", 2, 300, Stage::Answered);
        for mut prompts in [
            vec![earlier(), later(), other_device()],
            vec![later(), other_device(), earlier()],
        ] {
            note_rivals(&mut prompts);
            assert!(
                is_superseded(&prompts, "earlier"),
                "a later request from its device supersedes it"
            );
            assert!(!is_superseded(&prompts, "later"));
            assert!(
                !is_superseded(&prompts, "other"),
                "another device's request supersedes nothing"
            );
            // The later request's row expiring does not revive the earlier.
            prompts.retain(|prompt| prompt.id != "later");
            note_rivals(&mut prompts);
            assert!(is_superseded(&prompts, "earlier"));
        }
    }

    #[test]
    fn a_link_is_made_only_by_the_new_devices_first_commit_before_the_deadline() {
        let (phone, laptop, tablet) = ([1; 32], [2; 32], [3; 32]);
        let leaf_key = vec![9; 32];
        // The Add sets the key of the leaf it adds (marmot#521).
        let roster = |linked_by: DeviceSlotId, tag_key: Vec<u8>| DeviceRosterV1 {
            devices: [(
                tablet,
                DeviceEntryV1 {
                    linked_by: Some(linked_by),
                    linked_at: 1_000,
                    announced_key_package: Some(vec![7; 32]),
                    tag_signature_key: Some(tag_key),
                    ..DeviceEntryV1::default()
                },
            )]
            .into(),
            ..DeviceRosterV1::default()
        };
        let added = roster(phone, leaf_key.clone());
        let verdict = |roster: &DeviceRosterV1, made, now| {
            link_verdict(roster, &tablet, &phone, &leaf_key, made, now)
        };
        let deadline = 1_000 + LINK_DEADLINE_SECS;

        // The key the Add set is no evidence: only the leaf's first commit.
        assert_eq!(verdict(&added, false, 1_000), LinkVerdict::Waiting);
        assert_eq!(verdict(&added, false, deadline - 1), LinkVerdict::Waiting);
        assert_eq!(verdict(&added, false, deadline), LinkVerdict::TimedOut);
        // The first commit tagged the leaf: made, even past the deadline.
        assert_eq!(verdict(&added, true, deadline + 5), LinkVerdict::Made);
        // An entry that no longer names the link's leaf is not its link.
        assert_eq!(
            verdict(&roster(phone, vec![8; 32]), true, 1_000),
            LinkVerdict::Waiting
        );
        // Another device's link of the same slot won.
        assert_eq!(
            verdict(&roster(laptop, leaf_key.clone()), true, 1_000),
            LinkVerdict::Lost
        );
        assert_eq!(
            verdict(&DeviceRosterV1::default(), true, 1_000),
            LinkVerdict::Lost
        );
    }

    /// A link takes the device group's suite or, for a first link, only this
    /// device's founding suite, and a refusal says which device to update
    /// (mdk#4237).
    #[test]
    fn a_link_takes_the_device_groups_suite_or_founds_at_the_strongest() {
        use CiphersuiteRefusal::{Missing, UpdateThisDevice};
        const CLASSICAL: u16 = cgka_traits::DEFAULT_CIPHERSUITE_ID;
        const PQ: u16 = 0x0020;
        let missing = |suite: &str| Some(Missing(format!("mls_ciphersuite:{suite}")));

        // A classical-only device founds at 0x0001 and cannot take a
        // post-quantum sign-in.
        assert_eq!(
            resolve_link_ciphersuite(None, &[CLASSICAL], CLASSICAL),
            Some(CLASSICAL)
        );
        assert_eq!(ciphersuite_refusal(None, &[CLASSICAL], CLASSICAL), None);
        assert_eq!(resolve_link_ciphersuite(None, &[CLASSICAL], PQ), None);
        assert_eq!(
            ciphersuite_refusal(None, &[CLASSICAL], PQ),
            Some(UpdateThisDevice)
        );
        assert_eq!(
            ciphersuite_refusal(Some(CLASSICAL), &[CLASSICAL], PQ),
            missing("0x0001")
        );
        assert_eq!(
            ciphersuite_refusal(Some(PQ), &[CLASSICAL], PQ),
            missing("0x0020")
        );

        // A post-quantum device founds only at 0x0020.
        let both = [CLASSICAL, PQ];
        assert_eq!(resolve_link_ciphersuite(None, &both, PQ), Some(PQ));
        assert_eq!(resolve_link_ciphersuite(None, &both, CLASSICAL), None);
        assert_eq!(
            ciphersuite_refusal(None, &both, CLASSICAL),
            Some(CiphersuiteRefusal::UpdateNewDevice)
        );
        // An existing device group keeps its suite.
        assert_eq!(
            resolve_link_ciphersuite(Some(CLASSICAL), &both, CLASSICAL),
            Some(CLASSICAL)
        );
        assert_eq!(
            ciphersuite_refusal(Some(CLASSICAL), &both, PQ),
            missing("0x0001")
        );
        assert_eq!(resolve_link_ciphersuite(Some(PQ), &both, PQ), Some(PQ));
        assert_eq!(
            ciphersuite_refusal(Some(PQ), &both, CLASSICAL),
            missing("0x0020")
        );
    }

    /// An existing post-quantum device group takes a new link only while it
    /// requires the whole link profile; a classical one only needs the
    /// roster and routing it always requires (marmot#565, "Link profile",
    /// mdk#4292).
    #[test]
    fn a_device_group_takes_a_link_only_while_it_requires_its_link_profile() {
        use cgka_traits::app_components::{
            ACCOUNT_DEVICES_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            DEVICE_ROSTER_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID,
        };
        let requiring = |ids: &[u16]| GroupCapabilities {
            app_components: AppComponentSet::new(ids.iter().copied()),
            ..GroupCapabilities::default()
        };
        let device_group = [NOSTR_ROUTING_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID];

        assert!(link_profile_gap(&requiring(&device_group), 0x0001).is_empty());
        assert_eq!(
            link_profile_gap(&requiring(&device_group), 0x0020),
            [
                "device_group:app_component:0x800d",
                "device_group:app_component:0x8011"
            ]
        );
        let without_v3: Vec<u16> = device_group
            .into_iter()
            .chain([ACCOUNT_DEVICES_COMPONENT_ID])
            .collect();
        assert_eq!(
            link_profile_gap(&requiring(&without_v3), 0x0020),
            ["device_group:app_component:0x8011"]
        );
        let whole: Vec<u16> = without_v3
            .into_iter()
            .chain([ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID])
            .collect();
        assert!(link_profile_gap(&requiring(&whole), 0x0020).is_empty());
    }

    /// mdk#5228 + mdk#5229: `DevicePairing::next_retry_delay`, immediate-wake
    /// signals, and unsent-request cancel purging honor shorter internal
    /// deadlines without 0 ms hot spins or spurious 1 Hz / 5 s polling.
    #[test]
    fn device_pairing_next_retry_delay_honors_shorter_internal_deadlines() {
        let default_retry = Duration::from_secs(15);
        let now = 1_000_u64;

        let mut pairing = DevicePairing::default();
        assert_eq!(pairing.next_retry_delay(now, default_retry), default_retry);
        assert!(!pairing.needs_immediate_wake());

        // `roster_changed` keeps `has_state()` true so an idle worker wakes,
        // but MUST NOT trigger `needs_immediate_wake()` (prevents 0 ms spin on
        // failed `unlink_failed_device` / legacy `own_slot` errors).
        pairing.roster_changed = true;
        assert!(pairing.has_state());
        assert!(!pairing.needs_immediate_wake());
        assert_eq!(pairing.next_retry_delay(now, default_retry), default_retry);
        pairing.roster_changed = false;

        // Fresh outbox message requests immediate wake; after a failed flush
        // clears `outbox_pending_immediate_flush` and records `retry_after`,
        // backoff honors the remaining delay (5 s, then 3 s, never 0 ms / 15 s).
        pairing.send(
            PairingMessage::Cancel(PairingCancel {
                session_id: SessionId::from([1; 32]),
                reason: CancelReason::User,
            }),
            now,
        );
        assert!(pairing.needs_immediate_wake());
        pairing.outbox_pending_immediate_flush = false;
        assert!(!pairing.needs_immediate_wake());
        assert_eq!(
            pairing.next_retry_delay(now, default_retry),
            Duration::from_secs(KEY_PACKAGE_RETRY_SECS)
        );
        pairing.outbox[0].retry_after = Some(now + 3);
        assert_eq!(
            pairing.next_retry_delay(now, default_retry),
            Duration::from_secs(3)
        );
        pairing.outbox[0].retry_after = Some(now);
        assert_eq!(
            pairing.next_retry_delay(now, default_retry),
            Duration::from_secs(1)
        );
        pairing.outbox.clear();

        // Cancelling a session whose `PairingRequest` is still in `outbox` and
        // was never handed to publish purges it silently without `PairingCancel`.
        let account_key = AccountKey::new([7; 32]);
        let (mut new_device, request) = NewDevicePairing::start(
            account_key,
            KeyPackageEventId::from([3; 32]),
            KeyPackageRef::new(vec![4; 32]).unwrap(),
            now,
        );
        let session_id = *new_device.session_id();
        pairing.send(PairingMessage::Request(request.clone()), now);
        assert_eq!(pairing.outbox.len(), 1);
        let cancel = new_device.cancel().expect("active request yields cancel");
        pairing.cancel_or_purge_unsent_request(cancel.clone(), now);
        assert!(
            pairing.outbox.is_empty(),
            "never-handed-off PairingRequest must be purged without enqueuing PairingCancel"
        );
        assert!(!pairing.needs_immediate_wake());

        // Once the `PairingRequest` has been handed to a publish task, cancel
        // must remove the stale Request (clearing in_flight_outbox_seq and
        // cancelling its immediate CancellationToken) AND enqueue
        // `PairingCancel` because the relay may have delivered it.
        pairing.send(PairingMessage::Request(request.clone()), now);
        let req_seq = pairing.outbox[0].seq;
        let req_cancel = CancellationToken::new();
        pairing.outbox[0].handed_to_publish = true;
        pairing.in_flight_outbox_seq = Some(req_seq);
        pairing.in_flight_outbox_cancel = Some(CancelOnDrop::new(req_cancel.clone()));
        pairing.outbox_pending_immediate_flush = false;
        pairing.cancel_or_purge_unsent_request(cancel.clone(), now);
        assert_eq!(pairing.in_flight_outbox_seq, None);
        assert!(
            req_cancel.is_cancelled(),
            "purging an in-flight outbox entry must cancel its token immediately"
        );
        assert_eq!(pairing.outbox.len(), 1);
        assert!(matches!(
            pairing.outbox[0].message,
            PairingMessage::Cancel(PairingCancel {
                session_id: queued_id,
                ..
            }) if queued_id == session_id
        ));
        assert!(pairing.needs_immediate_wake());
        pairing.outbox.clear();
        pairing.outbox_pending_immediate_flush = false;

        // `send_cancel_and_purge_session` (used by `report_new_device_mismatch`)
        // always removes stale session entries and enqueues `PairingCancel`.
        pairing.send(PairingMessage::Request(request), now);
        pairing.send_cancel_and_purge_session(cancel.clone(), now);
        assert_eq!(pairing.outbox.len(), 1);
        assert!(matches!(
            pairing.outbox[0].message,
            PairingMessage::Cancel(PairingCancel {
                session_id: queued_id,
                ..
            }) if queued_id == session_id
        ));
        pairing.outbox.clear();
        pairing.outbox_pending_immediate_flush = false;

        // Once the Request is no longer in `outbox` (already sent), cancelling
        // enqueues `PairingCancel`.
        pairing.cancel_or_purge_unsent_request(cancel, now);
        assert_eq!(pairing.outbox.len(), 1);
        assert!(matches!(
            pairing.outbox[0].message,
            PairingMessage::Cancel(PairingCancel {
                session_id: queued_id,
                ..
            }) if queued_id == session_id
        ));
        pairing.outbox.clear();
        pairing.outbox_pending_immediate_flush = false;

        // Checking prompt without a found KeyPackage honors `fetch_after` (5 s).
        pairing.fetch_after = now + KEY_PACKAGE_RETRY_SECS;
        pairing.prompts.push(Prompt {
            id: "p1".into(),
            session_id: SessionId::from([2; 32]),
            key_package_event_id: KeyPackageEventId::from([3; 32]),
            key_package_ref: KeyPackageRef::new(vec![4; 32]).unwrap(),
            requested_at: now,
            received_at: now,
            found: None,
            unsupported_ciphersuite_slot: None,
            stage: Stage::Checking,
            updated_at: now,
            approval: None,
            publication: None,
            superseded: false,
            slots_at_request: None,
        });
        assert_eq!(
            pairing.next_retry_delay(now, default_retry),
            Duration::from_secs(KEY_PACKAGE_RETRY_SECS)
        );

        // Once `found` is `Some(...)`, `Stage::Checking` (e.g. CompetingRequests
        // or `move_awaits_confirmation`) must NOT poll at 1 Hz even when
        // `fetch_after == 0`.
        pairing.fetch_after = 0;
        pairing.prompts[0].found = Some(FoundKeyPackage {
            slot: [5; 32],
            canonical_slot: Some([5; 32]),
            published_slot: hex::encode([5; 32]),
            key_package: KeyPackage::new(vec![1]),
        });
        assert_eq!(pairing.next_retry_delay(now, default_retry), default_retry);

        // `Stage::RateLimited { retry_at }` honors its retry deadline.
        pairing.prompts[0].stage = Stage::RateLimited { retry_at: now + 7 };
        assert_eq!(
            pairing.next_retry_delay(now, default_retry),
            Duration::from_secs(7)
        );

        // Publication redelivery honors `redeliver_at` (3 s remaining) and
        // stops polling at 5 s once `redeliver_at` is cleared (`None`).
        pairing.prompts[0].stage = Stage::Linking(DeviceLinkChoices::new("Phone"));
        pairing.prompts[0].publication = Some(LinkPublication {
            group_id: GroupId::new(vec![9; 16]),
            welcomes: HashSet::from([MessageId::new(vec![8; 32])]),
            wait_ends: now + 120,
            redeliver_at: Some(now + 3),
        });
        assert_eq!(
            pairing.next_retry_delay(now, default_retry),
            Duration::from_secs(3)
        );
        pairing.prompts[0]
            .publication
            .as_mut()
            .unwrap()
            .redeliver_at = None;
        assert_eq!(pairing.next_retry_delay(now, default_retry), default_retry);

        // `LinkDeviceUnsettled` (`retry_after = 0`) retries in 1 s (never 0 ms, never 15 s).
        pairing.prompts[0].publication = None;
        pairing.prompts[0].approval = Some(Approval {
            link: ConfirmedLink {
                session_id: SessionId::from([2; 32]),
                key_package_event_id: KeyPackageEventId::from([3; 32]),
                key_package_ref: KeyPackageRef::new(vec![4; 32]).unwrap(),
                device_group_id: GroupId::new(vec![9; 16]),
                welcome_sender_key: marmot_pairing::SignatureKey::new(vec![6; 32]).unwrap(),
                existing_device_slot: marmot_pairing::SlotId::from([5; 32]),
            },
            retry_after: 0,
            retry_until: now + 60,
            wait_ends: now + 120,
        });
        assert_eq!(
            pairing.next_retry_delay(now, default_retry),
            Duration::from_secs(1)
        );
    }

    /// Validated `Answer` producing `Reveal` retires an unacknowledged
    /// `PairingRequest` (and clears its in-flight slot) before queueing
    /// `Reveal`; peer-originated `Ended { cancel: None }` purges an
    /// unacknowledged `PairingRequest` without enqueueing `PairingCancel` so a
    /// replacement `Start` is immediately next in `outbox`.
    #[test]
    fn answer_reveal_and_peer_cancel_purge_unacknowledged_request() {
        let now = 1_000_u64;
        let account_key = AccountKey::new([7; 32]);
        let kp_event_id = KeyPackageEventId::from([3; 32]);
        let kp_ref = KeyPackageRef::new(vec![4; 32]).unwrap();
        let published = PublishedKeyPackage {
            event_id: kp_event_id,
            key_package_ref: kp_ref.clone(),
        };

        // (a) Validated Answer producing Reveal retires an unacknowledged,
        // in-flight / backed-off Request so Reveal is immediately next.
        let mut pairing = DevicePairing::default();
        let (new_device, request) =
            NewDevicePairing::start(account_key, kp_event_id, kp_ref.clone(), now);
        let session_id = *new_device.session_id();
        pairing.new_device = Some(NewDeviceLink {
            pairing: new_device,
            key_package_event_id: kp_event_id,
            post_quantum_unanswered: true,
            user_confirmed: false,
            joining: None,
            cancelling: false,
            outcome: None,
        });
        pairing.send(PairingMessage::Request(request.clone()), now);
        let req_seq = pairing.outbox[0].seq;
        pairing.outbox[0].handed_to_publish = true;
        pairing.outbox[0].retry_after = Some(now + KEY_PACKAGE_RETRY_SECS);
        pairing.in_flight_outbox_seq = Some(req_seq);
        pairing.outbox_pending_immediate_flush = false;

        let mut existing = ExistingDevicePairing::new(account_key, SlotId::new([9; 32]));
        assert!(matches!(
            existing.receive(&PairingMessage::Request(request), now, now),
            ExistingDeviceEvent::Requested {
                session_id: requested_id,
                ..
            } if requested_id == session_id
        ));
        let answer = existing
            .answer(&session_id, &published, now)
            .expect("existing device answers valid request");

        let event = pairing
            .new_device
            .as_mut()
            .unwrap()
            .pairing
            .receive(&PairingMessage::Answer(answer), now);
        let NewDeviceEvent::Reveal(reveal) = event else {
            panic!("validated Answer must produce Reveal, got {event:?}");
        };
        pairing.queue_new_device_reveal(reveal, now);

        assert!(!pairing.new_device.as_ref().unwrap().post_quantum_unanswered);
        assert_eq!(pairing.in_flight_outbox_seq, None);
        assert_eq!(pairing.outbox.len(), 1);
        assert!(matches!(
            &pairing.outbox[0].message,
            PairingMessage::Reveal(queued) if queued.session_id == session_id
        ));
        assert_eq!(pairing.outbox[0].retry_after, None);
        assert!(pairing.needs_immediate_wake());

        // Cancelling after Reveal still transmits PairingCancel because the
        // Request was already retired from `outbox`.
        let cancel = pairing
            .new_device
            .as_mut()
            .unwrap()
            .pairing
            .cancel()
            .expect("comparing session yields cancel");
        pairing.cancel_or_purge_unsent_request(cancel, now);
        assert_eq!(pairing.outbox.len(), 1);
        assert!(matches!(
            pairing.outbox[0].message,
            PairingMessage::Cancel(PairingCancel {
                session_id: queued_id,
                ..
            }) if queued_id == session_id
        ));

        // (b) Peer-originated `Ended { cancel: None }` purges an
        // unacknowledged Request without enqueueing `PairingCancel` and
        // unblocks a replacement `Start`.
        let mut pairing = DevicePairing::default();
        let (first_device, first_request) =
            NewDevicePairing::start(account_key, kp_event_id, kp_ref.clone(), now);
        let first_session_id = *first_device.session_id();
        pairing.new_device = Some(NewDeviceLink {
            pairing: first_device,
            key_package_event_id: kp_event_id,
            post_quantum_unanswered: false,
            user_confirmed: false,
            joining: None,
            cancelling: false,
            outcome: None,
        });
        pairing.send(PairingMessage::Request(first_request), now);
        let first_seq = pairing.outbox[0].seq;
        pairing.outbox[0].handed_to_publish = true;
        pairing.outbox[0].retry_after = Some(now + KEY_PACKAGE_RETRY_SECS);
        pairing.in_flight_outbox_seq = Some(first_seq);
        pairing.outbox_pending_immediate_flush = false;

        let peer_cancel = PairingMessage::Cancel(PairingCancel {
            session_id: first_session_id,
            reason: CancelReason::User,
        });
        let event = pairing
            .new_device
            .as_mut()
            .unwrap()
            .pairing
            .receive(&peer_cancel, now);
        let NewDeviceEvent::Ended { cancel: None, .. } = event else {
            panic!("peer Cancel must produce Ended with cancel: None, got {event:?}");
        };
        pairing.finish_new_device_outbox(None, now);

        assert_eq!(pairing.in_flight_outbox_seq, None);
        assert!(
            pairing.outbox.is_empty(),
            "peer-originated Ended must purge Request without enqueueing PairingCancel"
        );
        assert!(!pairing.needs_immediate_wake());

        // Replacement Start immediately occupies the front of `outbox`.
        let (replacement_device, replacement_request) =
            NewDevicePairing::start(account_key, kp_event_id, kp_ref, now);
        let replacement_session_id = *replacement_device.session_id();
        pairing.send(PairingMessage::Request(replacement_request), now);
        assert_eq!(pairing.outbox.len(), 1);
        assert!(matches!(
            &pairing.outbox[0].message,
            PairingMessage::Request(queued) if queued.session_id == replacement_session_id
        ));
        assert_eq!(pairing.outbox[0].retry_after, None);
        assert!(pairing.needs_immediate_wake());
    }

    /// Existing-device `decline`, `send_cannot_link`, and `send_cancel_and_purge_session`
    /// purge any backed-off/in-flight `Answer`/`Confirm` entries for that session
    /// (clearing `in_flight_outbox_seq`) so stale messages can never block or
    /// outrace `Cancel`.
    #[test]
    fn existing_device_decline_and_cannot_link_purge_stale_outbox_entries() {
        let now = 1_000_u64;
        let account_key = AccountKey::new([7; 32]);
        let kp_event_id = KeyPackageEventId::from([3; 32]);
        let kp_ref = KeyPackageRef::new(vec![4; 32]).unwrap();
        let published = PublishedKeyPackage {
            event_id: kp_event_id,
            key_package_ref: kp_ref.clone(),
        };

        // (a) `decline` purges backed-off/in-flight Answer and queues Cancel at front.
        let mut pairing = DevicePairing::default();
        let mut existing = ExistingDevicePairing::new(account_key, SlotId::new([9; 32]));
        let (mut new_device, request) =
            NewDevicePairing::start(account_key, kp_event_id, kp_ref.clone(), now);
        let session_id = *new_device.session_id();
        assert!(matches!(
            existing.receive(&PairingMessage::Request(request), now, now),
            ExistingDeviceEvent::Requested { .. }
        ));
        let answer = existing
            .answer(&session_id, &published, now)
            .expect("existing answers");
        pairing.existing = Some(existing);
        pairing.send(PairingMessage::Answer(answer.clone()), now);
        let answer_seq = pairing.outbox[0].seq;
        pairing.outbox[0].handed_to_publish = true;
        pairing.outbox[0].retry_after = Some(now + KEY_PACKAGE_RETRY_SECS);
        pairing.in_flight_outbox_seq = Some(answer_seq);
        pairing.outbox_pending_immediate_flush = false;

        pairing.decline(&session_id, now);
        assert_eq!(pairing.in_flight_outbox_seq, None);
        assert_eq!(pairing.outbox.len(), 1);
        assert!(matches!(
            &pairing.outbox[0].message,
            PairingMessage::Cancel(PairingCancel {
                session_id: queued_id,
                reason: CancelReason::User,
            }) if *queued_id == session_id
        ));
        assert_eq!(pairing.outbox[0].retry_after, None);
        assert!(pairing.needs_immediate_wake());

        // Calling `decline` again when `cancel_existing` returns `None` preserves
        // the queued `Cancel` while purging any non-cancel entry for that session.
        pairing.send(PairingMessage::Answer(answer), now);
        pairing.decline(&session_id, now);
        assert_eq!(pairing.outbox.len(), 1);
        assert!(matches!(
            &pairing.outbox[0].message,
            PairingMessage::Cancel(PairingCancel {
                session_id: queued_id,
                ..
            }) if *queued_id == session_id
        ));

        // (b) `send_cannot_link` purges backed-off/in-flight Confirm and queues Cancel(CannotLink).
        let mut pairing = DevicePairing::default();
        let mut existing = ExistingDevicePairing::new(account_key, SlotId::new([9; 32]));
        let (mut new_device2, request2) =
            NewDevicePairing::start(account_key, kp_event_id, kp_ref, now);
        let session_id2 = *new_device2.session_id();
        assert!(matches!(
            existing.receive(&PairingMessage::Request(request2), now, now),
            ExistingDeviceEvent::Requested { .. }
        ));
        let answer2 = existing
            .answer(&session_id2, &published, now)
            .expect("existing answers session 2");
        let NewDeviceEvent::Reveal(reveal2) =
            new_device2.receive(&PairingMessage::Answer(answer2), now)
        else {
            panic!("expected Reveal");
        };
        assert!(matches!(
            existing.receive(&PairingMessage::Reveal(reveal2), now, now),
            ExistingDeviceEvent::CodeReady { .. }
        ));
        let confirm2 = existing
            .confirm_link(
                &session_id2,
                GroupId::new(vec![1; 16]),
                SignatureKey::new(vec![2; 32]).unwrap(),
                now,
            )
            .expect("existing confirms link");
        pairing.send(PairingMessage::Confirm(confirm2), now);
        let confirm_seq = pairing.outbox[0].seq;
        pairing.outbox[0].handed_to_publish = true;
        pairing.outbox[0].retry_after = Some(now + KEY_PACKAGE_RETRY_SECS);
        pairing.in_flight_outbox_seq = Some(confirm_seq);
        pairing.outbox_pending_immediate_flush = false;

        pairing.send_cannot_link(session_id2, now);
        assert_eq!(pairing.in_flight_outbox_seq, None);
        assert_eq!(pairing.outbox.len(), 1);
        assert!(matches!(
            &pairing.outbox[0].message,
            PairingMessage::Cancel(PairingCancel {
                session_id: queued_id,
                reason: CancelReason::CannotLink,
            }) if *queued_id == session_id2
        ));
        assert_eq!(pairing.outbox[0].retry_after, None);
        assert!(pairing.needs_immediate_wake());
        let _ = new_device.cancel();
    }

    #[test]
    fn dropped_wipe_retires_pre_flush_and_backed_off_pairing_entries_stamped_at_enqueue() {
        let dir = tempfile::tempdir().unwrap();
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let account_id_hex = hex::encode([0xAB; 32]);
        let mut pairing = DevicePairing {
            detached_outbox: true,
            detached_hooks: Some(DetachedOutboxHooks {
                welcome_waves_in_flight: app.inner.welcome_waves_in_flight.clone(),
                app: app.clone(),
                account_id_hex: account_id_hex.clone(),
            }),
            ..Default::default()
        };

        let now = 1_700_000_000u64;
        // Enqueue a fresh `PairingCancel` and a second backed-off cancel
        // synchronously before any `flush_pairing_outbox` or reconciliation
        // runs (mirroring an enqueue followed by an in-drive `.await`).
        pairing.send_cancel_and_purge_session(
            PairingCancel {
                session_id: SessionId::from([0x11; 32]),
                reason: CancelReason::User,
            },
            now,
        );
        pairing.send_cancel_and_purge_session(
            PairingCancel {
                session_id: SessionId::from([0x22; 32]),
                reason: CancelReason::User,
            },
            now,
        );
        pairing.outbox[1].retry_after = Some(now + 5);
        assert_eq!(pairing.outbox.len(), 2);
        assert!(
            pairing
                .outbox
                .iter()
                .all(|entry| entry.wipe_token.is_some()),
            "detached enqueue must stamp wipe_token synchronously on every entry"
        );
        assert_eq!(
            app.inner.welcome_waves_in_flight.count(),
            1,
            "queued shutdown-drained cancels must synchronously hold welcome_waves_in_flight"
        );

        // Raise and immediately drop the account wipe fence BEFORE any flush
        // or reconciliation runs.
        {
            let _wipe_guard = app.begin_signing_out(&account_id_hex);
            assert!(app.signing_out(&account_id_hex));
            // Enqueueing while a wipe is active must be ignored and must not
            // add entries.
            pairing.send_cancel_and_purge_session(
                PairingCancel {
                    session_id: SessionId::from([0x33; 32]),
                    reason: CancelReason::User,
                },
                now,
            );
            assert_eq!(pairing.outbox.len(), 2);
        }
        assert!(!app.signing_out(&account_id_hex));

        // Both pre-wipe entries carry the cancelled generation token even
        // after the wipe guard drops; production pruning retires both and
        // drops the shutdown hold.
        assert!(
            pairing
                .outbox
                .iter()
                .all(|entry| entry.wipe_token.as_ref().unwrap().is_cancelled())
        );
        pairing.prune_cancelled_wipe_entries(now);
        assert!(pairing.outbox.is_empty());
        assert_eq!(
            app.inner.welcome_waves_in_flight.count(),
            0,
            "retiring pre-wipe queued/backed-off cancels must release welcome_waves_in_flight"
        );
    }
}
