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
use std::time::{Duration, Instant};

use cgka_traits::app_components::{
    AppComponentSet, DEVICE_ROSTER_COMPONENT_ID, DEVICE_ROSTER_TEXT_MAX_LEN, DeviceEntryV1,
    DeviceRosterOperationV1, DeviceRosterUpdateV1, DeviceRosterV1, DeviceSettingsV1, DeviceSlotId,
    MAX_LEAVES_PER_ACCOUNT, NOSTR_ROUTING_COMPONENT_ID, decode_device_roster_v1,
    encode_device_roster_update_v1,
};
use cgka_traits::engine::SendIntent;
use cgka_traits::storage::{MaintenanceStorage as _, StorageError};
use cgka_traits::{
    EngineError, EpochState, GroupCapabilities, GroupId, KeyPackage, MemberId, MessageId, Timestamp,
};
use marmot_pairing::{
    AccountKey, CancelReason, ConfirmedLink, EndReason, ExistingDeviceEvent, ExistingDevicePairing,
    KeyPackageEventId, KeyPackageRef, NewDeviceConfirmation, NewDeviceEvent, NewDevicePairing,
    PairingCancel, PairingError, PairingMessage, PublishedKeyPackage, REQUEST_TTL_SECS,
    SESSION_TTL_SECS, SasCode, SessionId, SignatureKey, SlotId,
};
use nostr::nips::nip59::UnwrappedGift;
use nostr::prelude::PublicKey;
use rand::RngCore;
use rand::rngs::OsRng;
use storage_sqlite::{DeviceGroupTrust, DeviceLinkOutcome, DeviceLinkRecord};
use transport_nostr_adapter::pairing::{
    InboundPairingMessage, PairingEventError, read_pairing_rumor, wrap_pairing_message,
};

use super::{
    DeviceLinkChoices, DeviceLinkEmoji, DeviceLinkEndReason, DeviceLinkOp, DeviceLinkPrompt,
    DeviceLinkPromptState, DeviceLinkSnapshot, NewDeviceLinkState,
};
use crate::client::device_group::{
    CanonicalSlotResolution, ConfirmedDeviceLink, LINK_DEADLINE_SECS, WELCOME_WAIT_SECS,
    device_slot,
};
use crate::client::device_renames::fresh_rename_id;
use crate::client::{AppClient, WelcomeDelivery};
use crate::{AccountRelayListStatus, AppError, unix_now_seconds};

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

/// MLS group ids this device picks for a first link, in bytes: OpenMLS's own
/// length.
const DEVICE_GROUP_ID_LEN: usize = 16;

/// Pairing messages the Welcome peeler split off the account inbox, waiting
/// for the client. Shared between the peeler and the client.
#[derive(Clone)]
pub(crate) struct PairingInbox {
    account: PublicKey,
    queue: Arc<Mutex<VecDeque<InboundPairingMessage>>>,
}

impl PairingInbox {
    pub(crate) fn new(account: PublicKey) -> Self {
        Self {
            account,
            queue: Arc::default(),
        }
    }

    /// Keep the pairing message in `unwrapped`, if it holds one the account
    /// sent. Anything else is dropped.
    pub(crate) fn offer(&self, unwrapped: &UnwrappedGift) {
        match read_pairing_rumor(&self.account, unwrapped) {
            Ok(Some(message)) => {
                let mut queue = self.queue.lock().unwrap_or_else(|p| p.into_inner());
                if queue.len() >= INBOX_CAPACITY {
                    queue.pop_front();
                }
                queue.push_back(message);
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
            .queue
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
    }

    fn take(&self) -> Vec<InboundPairingMessage> {
        self.queue
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drain(..)
            .collect()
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

/// This device's pairing state. One per open account.
#[derive(Default)]
pub(crate) struct DevicePairing {
    /// `None` unless device groups are on.
    inbox: Option<PairingInbox>,
    new_device: Option<NewDeviceLink>,
    /// Created on first use, from this device's KeyPackage slot.
    existing: Option<ExistingDevicePairing>,
    prompts: Vec<Prompt>,
    /// Messages to send, oldest first, each with the time it was stamped.
    outbox: VecDeque<(PairingMessage, u64)>,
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

    /// Whether linking holds anything in memory that its timers still run:
    /// a link this device is making, a prompt, an outbound message, or a
    /// settlement window (mdk#2923).
    pub(crate) fn has_state(&self) -> bool {
        self.new_device.is_some()
            || !self.prompts.is_empty()
            || !self.outbox.is_empty()
            || !self.quiet_since.is_empty()
            || self
                .inbox
                .as_ref()
                .is_some_and(PairingInbox::holds_messages)
            || self.roster_changed
    }

    fn send(&mut self, message: PairingMessage, now: u64) {
        self.outbox.push_back((message, now));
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
    /// Lower-preference published KeyPackages ordered best-first, tried if a
    /// peer rejects a higher-preference suite with `CancelReason::CannotLink`.
    fallback_candidates: VecDeque<(KeyPackageEventId, KeyPackageRef)>,
    /// Previous pairing session IDs replaced by a suite fallback, so late
    /// echoes of our own superseded request never raise an existing-device prompt.
    prior_session_ids: Vec<SessionId>,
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
        self.pairing.session_id() == session_id || self.prior_session_ids.contains(session_id)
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
    /// request's row expires, so an Add of the device is never credited to
    /// this attempt afterwards.
    superseded: bool,
    /// Requests from the same device stamped in the same second as this one,
    /// seen while this prompt was listed. Nothing here orders them, since
    /// arrival order and the gift-wrap times are not the sender's.
    tied_with: Vec<String>,
    /// The device group's slots when this device read the request: an Add of
    /// one of them was not made for this request. `None` when the roster
    /// could not be read, which leaves every Add unattributed.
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
    /// No undelivered Welcome is published again before this time.
    redeliver_at: u64,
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
    TooManyDevices,
    Rejected,
    Linking(DeviceLinkChoices),
    Linked,
    Ended(DeviceLinkEndReason),
}

impl Stage {
    fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::CannotLink(_)
                | Self::TooManyDevices
                | Self::Rejected
                | Self::Linked
                | Self::Ended(_)
        )
    }
}

/// Whether an Add the roster shows can be credited to a prompt.
enum LinkCredit {
    /// It can be this attempt's link.
    Possible,
    /// Another attempt's, or this one was cancelled or superseded.
    Elsewhere,
    /// Nothing tells this attempt's Add from another's.
    Unresolved,
}

impl Prompt {
    /// Whether the cancel of this attempt ended it, so a later Add of its
    /// device came from another attempt.
    fn cancelled(&self) -> bool {
        matches!(
            self.stage,
            Stage::Rejected
                | Stage::Ended(
                    DeviceLinkEndReason::Cancelled
                        | DeviceLinkEndReason::CancelledElsewhere
                        | DeviceLinkEndReason::CodesDiffer
                        | DeviceLinkEndReason::Rejected
                )
        )
    }

    /// Whether the roster's entry for `slot`, this sign-in's device, can be
    /// this attempt's link, for the passive activity. A cancel from either
    /// side ends the new device's session, so a later Add of the same device
    /// came from another attempt. So did any Add once a later request from the
    /// same device was seen: an attempt cancelled before it joined can leave
    /// its KeyPackage for the next one, and its cancel can be lost, as one
    /// read before its request is. Requests from one device are ordered by
    /// the time it stamped on them, since a catch-up can bring them in any
    /// order. Nothing here is evidence of which of two requests stamped in the
    /// same second an Add answered, so while neither is known cancelled the Add
    /// is attributed to neither. Nor is an Add of a slot the device group
    /// listed when the request was read: a device that is already linked can
    /// ask to move.
    fn link_credit(&self, prompts: &[Prompt], slot: &DeviceSlotId) -> LinkCredit {
        if self.cancelled() || self.superseded {
            return LinkCredit::Elsewhere;
        }
        let already_listed = self
            .slots_at_request
            .as_ref()
            .is_none_or(|slots| slots.contains(slot));
        let tied = self.tied_with.iter().any(|id| {
            !prompts
                .iter()
                .any(|other| other.id == *id && other.cancelled())
        });
        if already_listed || tied {
            LinkCredit::Unresolved
        } else {
            LinkCredit::Possible
        }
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
        self.device_link_live_at(op, unix_now_seconds(), publish_before_outbox)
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
            DeviceLinkOp::Start => self.start_new_device_link(now),
            DeviceLinkOp::ConfirmMatch => self.confirm_new_device_match(now),
            DeviceLinkOp::Cancel => self.cancel_new_device_link(now),
            DeviceLinkOp::Link { prompt_id, choices } => {
                self.choose_link_device(&prompt_id, choices, now)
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
        *self.device_pairing = DevicePairing::new(inbox);
        self.note_device_roster_changed();
        self.device_link_changed = true;
        self.device_link_activity_changed = true;
        self.mark_read_state_dirty();
        self.chat_history_imports_changed = true;
        self.refresh_device_labels(true);
        Ok(())
    }

    /// [`Self::drive_device_pairing_live`] as of `now`.
    #[cfg(test)]
    pub(crate) async fn drive_device_pairing_at(&mut self, now: u64) {
        self.drive_device_pairing_live(now, None).await;
    }

    pub(super) async fn drive_device_pairing_live(
        &mut self,
        now: u64,
        publish_before_outbox: Option<&mut (dyn FnMut(&mut Self) + Send)>,
    ) {
        if !self.app.device_groups_enabled() {
            return;
        }
        // A removal an ingest applied stops an unlinked device before
        // anything in the drive sends (D67). A failed link's undo is
        // followed below, once the link's own progress is read (D40).
        let noted = match self.note_device_group_removal_live() {
            Ok(_) if self.device_unlinked => self.follow_device_group_removal_live().await,
            noted => noted.map(|_| false),
        };
        if let Err(error) = noted {
            tracing::warn!(
                target: TARGET,
                method = "drive_device_pairing_at",
                error_kind = error.privacy_safe_kind(),
                "could not follow this device's removal from its device group; retrying"
            );
            return;
        }
        if self.device_unlinked {
            return;
        }
        // This drive reads the roster as it now stands (mdk#3265).
        self.device_pairing.roster_changed = false;
        let messages = self
            .device_pairing
            .inbox
            .as_ref()
            .map(PairingInbox::take)
            .unwrap_or_default();
        for inbound in messages {
            self.receive_pairing_message(inbound, now).await;
        }
        self.expire_pairing(now);
        self.retry_link_approvals(now).await;
        self.follow_link_publications(now).await;
        self.check_prompts(now).await;
        self.follow_joining(now);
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
            return;
        }
        if let Err(error) = self.drive_device_group_moves(now).await {
            tracing::warn!(target: TARGET, method = "drive_device_pairing_at", error_kind = error.privacy_safe_kind(), "could not advance a device-group move; retrying");
        }
        self.decide_device_links(now).await;
        self.note_request_rivals();
        self.device_pairing.prompts.retain(|prompt| {
            !prompt.stage.is_terminal() || now < prompt.updated_at.saturating_add(SESSION_TTL_SECS)
        });
        // The incoming activity is settled here. Let the worker announce it
        // before an external signer or relay can hold up the owed pairing
        // messages. `DeviceLinkChanged` waits for the flush below: hosts
        // re-read the interactive snapshot through this worker.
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

    /// The incoming activity of `view`. A prompt another device added counts
    /// as linked only once the device group shows the new device's first
    /// commit, as [`Self::decide_device_links`] requires for a link this
    /// device made; until then, or when that can't be read, it is linking.
    fn device_link_activity_of(
        &mut self,
        view: &DeviceLinkSnapshot,
    ) -> Vec<crate::DeviceLinkAttempt> {
        let added_elsewhere = view
            .prompts
            .iter()
            .any(|prompt| matches!(prompt.state, DeviceLinkPromptState::AddedElsewhere { .. }));
        let made = if added_elsewhere {
            self.trusted_device_roster()
                .ok()
                .flatten()
                .and_then(|(group_id, roster)| {
                    self.runtime.made_device_links(&group_id, &roster).ok()
                })
                .unwrap_or_default()
        } else {
            Default::default()
        };
        let prompts = &self.device_pairing.prompts;
        let existing = self.device_pairing.existing.as_ref();
        let now = unix_now_seconds();
        let competing = existing.is_some_and(|existing| existing.competing_requests(now));
        view.prompts
            .iter()
            .map(|shown| {
                let prompt = prompts.iter().find(|prompt| prompt.id == shown.prompt_id);
                let slot = shown
                    .slot_id_hex
                    .as_deref()
                    .and_then(|slot| device_slot(slot).ok());
                let added_elsewhere =
                    matches!(shown.state, DeviceLinkPromptState::AddedElsewhere { .. });
                let credit = match (prompt, &slot) {
                    (Some(prompt), Some(slot)) if added_elsewhere => {
                        prompt.link_credit(prompts, slot)
                    }
                    _ => LinkCredit::Possible,
                };
                let state = match (prompt, credit) {
                    // The roster's entry is another attempt's link. Preserve
                    // this attempt's terminal outcome; a superseded live
                    // request can no longer be acted on, even if its cancel
                    // never reached us.
                    (Some(prompt), LinkCredit::Elsewhere) => {
                        if prompt.stage.is_terminal() {
                            crate::DeviceLinkAttemptState::of_prompt(
                                &prompt_state(prompt, existing, competing, None, now),
                                false,
                            )
                        } else {
                            crate::DeviceLinkAttemptState::Ended {
                                reason: DeviceLinkEndReason::CancelledElsewhere,
                            }
                        }
                    }
                    // The Add may be another attempt's: neither linked nor
                    // linking can be claimed for this one.
                    (Some(prompt), LinkCredit::Unresolved) => {
                        crate::DeviceLinkAttemptState::of_prompt(
                            &prompt_state(prompt, existing, competing, None, now),
                            false,
                        )
                    }
                    _ => {
                        let link_made = slot.is_some_and(|slot| made.contains(&slot));
                        crate::DeviceLinkAttemptState::of_prompt(&shown.state, link_made)
                    }
                };
                crate::DeviceLinkAttempt {
                    attempt_id: shown.prompt_id.clone(),
                    received_at: prompt.map_or(shown.requested_at, |prompt| prompt.received_at),
                    state,
                }
            })
            .collect()
    }

    async fn receive_pairing_message(&mut self, inbound: InboundPairingMessage, now: u64) {
        if let Some(link) = self.device_pairing.new_device.as_mut()
            && link.outcome.is_none()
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
            ExistingDeviceEvent::Ignored(_) | ExistingDeviceEvent::CodeReady { .. } => {}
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
                    if let Some(existing) = self.device_pairing.existing.as_mut() {
                        existing.cancel(&session_id);
                    }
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
                    tied_with: Vec::new(),
                    slots_at_request,
                });
                self.note_request_rivals();
                // Look for the KeyPackage now, whatever an earlier miss set.
                self.device_pairing.fetch_after = 0;
            }
            ExistingDeviceEvent::Linked(link) => {
                self.on_existing_linked(link, inbound.created_at, now).await;
            }
            ExistingDeviceEvent::Ended {
                session_id,
                reason,
                cancel,
            } => {
                if let Some(cancel) = cancel {
                    self.device_pairing
                        .send(PairingMessage::Cancel(cancel), now);
                }
                if let Some(prompt) = self.device_pairing.prompt_mut(&session_id)
                    && !matches!(prompt.stage, Stage::Linked)
                {
                    prompt.stage = Stage::Ended(end_reason(&reason));
                    prompt.updated_at = now;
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
        let preferred_suites =
            marmot_session::preferred_ciphersuite_ids(&self.runtime.supported_ciphersuite_ids());
        let has_published_primary = storage
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)?
            .is_some_and(|lifecycle| {
                lifecycle.authored_event_id.is_some() && lifecycle.current_key_package_ref.is_some()
            });
        // Never a KeyPackage this device already joined by: the link binds
        // its Welcome by KeyPackage alone, so a used one would also admit the
        // Welcome that installed a discarded copy of the same device group.
        // Secondary suites also require a published primary `0x0001` slot so
        // the existing device can resolve the canonical roster slot.
        let mut candidates = VecDeque::new();
        for suite_id in preferred_suites {
            if suite_id != cgka_traits::DEFAULT_CIPHERSUITE_ID && !has_published_primary {
                continue;
            }
            let Some(lifecycle) = storage.key_package_lifecycle(suite_id)? else {
                continue;
            };
            let unused = lifecycle.last_consumed_key_package_ref.is_none()
                || lifecycle.current_key_package_ref != lifecycle.last_consumed_key_package_ref;
            if !unused {
                continue;
            }
            if let (Some(event_id), Some(key_package_ref)) = (
                lifecycle
                    .authored_event_id
                    .as_ref()
                    .and_then(|id| <[u8; 32]>::try_from(id.as_slice()).ok()),
                lifecycle
                    .current_key_package_ref
                    .clone()
                    .and_then(KeyPackageRef::new),
            ) {
                candidates.push_back((KeyPackageEventId::new(event_id), key_package_ref));
            }
        }
        let Some((key_package_event_id, key_package_ref)) = candidates.pop_front() else {
            return Err(AppError::DeviceGroupRefused("key_package_not_published"));
        };
        let account_key = self.account_key()?;
        self.device_pairing.post_restart_end = None;
        let (pairing, request) =
            NewDevicePairing::start(account_key, key_package_event_id, key_package_ref, now);
        self.device_pairing.new_device = Some(NewDeviceLink {
            pairing,
            key_package_event_id,
            fallback_candidates: candidates,
            prior_session_ids: Vec::new(),
            user_confirmed: false,
            joining: None,
            cancelling: false,
            outcome: None,
        });
        self.device_pairing
            .send(PairingMessage::Request(request), now);
        Ok(())
    }

    fn try_fallback_new_device_link(&mut self, now: u64) -> bool {
        let Ok(account_key) = self.account_key() else {
            return false;
        };
        let Some(link) = self.device_pairing.new_device.as_mut() else {
            return false;
        };
        if link.outcome.is_some()
            || link.joining.is_some()
            || link.user_confirmed
            || link.pairing.existing_device_slot().is_some()
        {
            return false;
        }
        let Some((key_package_event_id, key_package_ref)) = link.fallback_candidates.pop_front()
        else {
            return false;
        };
        link.prior_session_ids.push(*link.pairing.session_id());
        let (pairing, request) =
            NewDevicePairing::start(account_key, key_package_event_id, key_package_ref, now);
        link.pairing = pairing;
        link.key_package_event_id = key_package_event_id;
        self.device_pairing
            .send(PairingMessage::Request(request), now);
        true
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
            let joining_group = self
                .device_pairing
                .new_device
                .as_ref()
                .and_then(|link| link.joining.as_ref().map(|(group_id, _)| group_id.clone()));
            if let Some(group_id) = joining_group {
                if !self.device_link_already_admitted(&group_id)? {
                    self.persist_device_link_cancel_marker(&group_id)?;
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
            let cancel = link.pairing.cancel();
            link.outcome = Some(NewDeviceOutcome::Ended(DeviceLinkEndReason::Cancelled));
            if let Some(cancel) = cancel {
                self.device_pairing
                    .send(PairingMessage::Cancel(cancel), now);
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
            NewDeviceEvent::Ignored(_) | NewDeviceEvent::PeerConfirmed => {}
            NewDeviceEvent::Reveal(reveal) => {
                if let Some(link) = self.device_pairing.new_device.as_mut() {
                    link.fallback_candidates.clear();
                }
                self.device_pairing
                    .send(PairingMessage::Reveal(reveal), now);
            }
            NewDeviceEvent::Linked { confirm, link } => {
                self.on_new_device_linked(confirm, link, now);
            }
            NewDeviceEvent::Ended { reason, cancel } => {
                if let Some(cancel) = cancel {
                    self.device_pairing
                        .send(PairingMessage::Cancel(cancel), now);
                }
                if matches!(reason, EndReason::Cancelled(CancelReason::CannotLink))
                    && self.try_fallback_new_device_link(now)
                {
                    return;
                }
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
                self.device_pairing
                    .send(PairingMessage::Confirm(confirm), now);
            }
            Err(error) => {
                tracing::warn!(
                    target: TARGET,
                    method = "on_new_device_linked",
                    error_kind = error.privacy_safe_kind(),
                    "could not wait for the confirmed device group; cancelling the link"
                );
                new_device.outcome = Some(NewDeviceOutcome::Ended(DeviceLinkEndReason::LinkFailed));
                self.device_pairing.send(
                    PairingMessage::Cancel(PairingCancel {
                        session_id,
                        reason: CancelReason::CannotLink,
                    }),
                    now,
                );
            }
        }
    }

    pub(crate) fn note_move_link_made(&mut self, destination: &GroupId) {
        if let Some(link) = self.device_pairing.new_device.as_mut()
            && link
                .joining
                .as_ref()
                .is_some_and(|(group, _)| group == destination)
        {
            link.joining = None;
            link.outcome = Some(NewDeviceOutcome::Linked);
        }
    }

    pub(crate) fn note_move_link_failed(&mut self, destination: &GroupId) {
        if let Some(link) = self.device_pairing.new_device.as_mut()
            && link
                .joining
                .as_ref()
                .is_some_and(|(group, _)| group == destination)
        {
            link.joining = None;
            link.outcome = Some(NewDeviceOutcome::Ended(DeviceLinkEndReason::LinkFailed));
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
            link.outcome = Some(NewDeviceOutcome::Ended(end_reason(reason)));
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
        if let Some(link) = self.device_pairing.new_device.as_mut() {
            link.joining = None;
            link.outcome = Some(outcome);
            self.note_device_link_view();
        }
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
        if self
            .device_pairing
            .prompts
            .iter()
            .any(|prompt| matches!(prompt.stage, Stage::Checking) && prompt.found.is_none())
            && now >= self.device_pairing.fetch_after
        {
            self.find_requested_key_packages(now).await;
        }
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
        let (slots, raw_records) = match self
            .app
            .read_account_key_package_slots_with_records(&self.state.label)
            .await
        {
            Ok(result) => result,
            Err(error) => {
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
        let account_id_hex = match self.app.account_home().account(&self.state.label) {
            Ok(account) => account.account_id_hex,
            Err(error) => {
                tracing::debug!(
                    target: TARGET,
                    method = "find_requested_key_packages",
                    error_kind = AppError::from(error).privacy_safe_kind(),
                    "could not read this account's id"
                );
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
                let is_own = own_slot.is_some_and(|own| {
                    published_slot_id == own
                        || (matched.ciphersuite != cgka_traits::DEFAULT_CIPHERSUITE_ID
                            && published_slot_id
                                == cgka_traits::app_components::derive_suite_slot(
                                    &own,
                                    matched.ciphersuite,
                                ))
                });
                match crate::client::device_group::resolve_canonical_roster_slot(
                    &account_id_hex,
                    published_slot_id,
                    matched.ciphersuite,
                    &slots.all_valid_key_packages,
                ) {
                    CanonicalSlotResolution::Resolved(canonical_slot) => {
                        prompt.found = Some(FoundKeyPackage {
                            slot: canonical_slot,
                            canonical_slot: Some(canonical_slot),
                            published_slot: matched.fetched.key_package_id.clone(),
                            key_package: matched.fetched.key_package.clone(),
                        });
                        continue;
                    }
                    CanonicalSlotResolution::AmbiguousPrimary => {
                        prompt.found = Some(FoundKeyPackage {
                            slot: published_slot_id,
                            canonical_slot: None,
                            published_slot: matched.fetched.key_package_id.clone(),
                            key_package: matched.fetched.key_package.clone(),
                        });
                        continue;
                    }
                    CanonicalSlotResolution::MissingPrimary => {
                        if is_own {
                            own_sessions_to_drop.push(prompt.session_id);
                        } else if missing_ciphersuite(
                            existing_group_ciphersuite,
                            &supported_ciphersuites,
                            matched.ciphersuite,
                        )
                        .is_some()
                        {
                            prompt.unsupported_ciphersuite_slot =
                                Some((published_slot_id, matched.ciphersuite));
                            prompt.found = Some(FoundKeyPackage {
                                slot: published_slot_id,
                                canonical_slot: None,
                                published_slot: matched.fetched.key_package_id.clone(),
                                key_package: matched.fetched.key_package.clone(),
                            });
                        } else if slots.complete {
                            prompt.found = Some(FoundKeyPackage {
                                slot: published_slot_id,
                                canonical_slot: None,
                                published_slot: matched.fetched.key_package_id.clone(),
                                key_package: matched.fetched.key_package.clone(),
                            });
                        } else {
                            missing = true;
                        }
                        continue;
                    }
                }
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
            }) && let Some(missing_suite) = missing_ciphersuite(
                existing_group_ciphersuite,
                &supported_ciphersuites,
                ciphersuite,
            ) {
                let is_own = own_slot.is_some_and(|own| {
                    pub_slot.is_some_and(|slot| {
                        slot == own
                            || (ciphersuite != cgka_traits::DEFAULT_CIPHERSUITE_ID
                                && slot
                                    == cgka_traits::app_components::derive_suite_slot(
                                        &own,
                                        ciphersuite,
                                    ))
                    })
                });
                if is_own {
                    own_sessions_to_drop.push(prompt.session_id);
                } else {
                    prompt.unsupported_ciphersuite_slot = pub_slot.map(|slot| (slot, ciphersuite));
                    prompt.stage = Stage::CannotLink(vec![missing_suite]);
                    prompt.updated_at = now;
                    unsupported_cancels.push(prompt.session_id);
                }
                continue;
            }
            missing |= prompt.found.is_none();
        }
        if !own_sessions_to_drop.is_empty() {
            self.device_pairing
                .prompts
                .retain(|prompt| !own_sessions_to_drop.contains(&prompt.session_id));
            for session_id in own_sessions_to_drop {
                if let Some(existing) = self.device_pairing.existing.as_mut() {
                    existing.cancel(&session_id);
                }
            }
        }
        for session_id in unsupported_cancels {
            if let Some(existing) = self.device_pairing.existing.as_mut() {
                existing.cancel(&session_id);
            }
            self.device_pairing.send(
                PairingMessage::Cancel(PairingCancel {
                    session_id,
                    reason: CancelReason::CannotLink,
                }),
                now,
            );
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
            .any(|movement| {
                matches!(
                    movement.phase,
                    storage_sqlite::DeviceGroupMovePhase::Waiting
                        | storage_sqlite::DeviceGroupMovePhase::Joined
                )
            })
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
        let required = match &device_group {
            Some((group_id, _)) => self
                .stored_group(group_id)?
                .map(|group| group.required_capabilities)
                .unwrap_or_default(),
            None => first_link_requirements(),
        };
        let roster = device_group.map(|(_, roster)| roster);
        let Some(found) = self
            .device_pairing
            .prompts
            .iter()
            .find(|prompt| &prompt.session_id == session_id)
            .and_then(|prompt| prompt.found.as_ref())
        else {
            return Ok(());
        };
        let rejected_here = self.rejected_sign_in_here(&found.published_slot, &found.slot)?;
        let Some(prompt) = self.device_pairing.prompt_mut(session_id) else {
            return Ok(());
        };
        let Some(found) = prompt.found.as_ref() else {
            return Ok(());
        };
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
            if let Some(existing) = self.device_pairing.existing.as_mut() {
                existing.cancel(session_id);
            }
            return Ok(());
        }
        let refusal = if roster
            .as_ref()
            .is_some_and(|roster| roster.devices.contains_key(&found.slot))
        {
            // Already linked; the prompt shows who added it.
            return Ok(());
        } else if rejected_here
            || roster
                .as_ref()
                .is_some_and(|roster| roster.rejected_slots.contains_key(&found.slot))
        {
            // This device rejected the slot itself, or the roster rejects it.
            Some(Stage::Rejected)
        } else {
            let mut missing: Vec<String> = missing_ciphersuite(
                existing_group_ciphersuite,
                &supported_ciphersuites,
                metadata.ciphersuite,
            )
            .into_iter()
            .collect();
            missing.extend(missing_capabilities(&required, &metadata));
            if missing.is_empty() && found.canonical_slot.is_none() {
                missing.push("primary_key_package_slot".to_string());
            }
            if !missing.is_empty() {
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
            let tell_new_device = matches!(stage, Stage::CannotLink(_) | Stage::TooManyDevices);
            let canonical_slot = found.canonical_slot;
            prompt.stage = stage;
            prompt.updated_at = now;
            if let Some(existing) = self.device_pairing.existing.as_mut() {
                existing.cancel(session_id);
            }
            if tell_new_device {
                self.prune_superseded_refusal_prompts(session_id, canonical_slot);
                self.device_pairing.send(
                    PairingMessage::Cancel(PairingCancel {
                        session_id: *session_id,
                        reason: CancelReason::CannotLink,
                    }),
                    now,
                );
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
        let Some(prompt) = self.device_pairing.prompt_mut(session_id) else {
            return Ok(());
        };
        match answered {
            Ok(answer) => {
                prompt.stage = Stage::Answered;
                prompt.updated_at = now;
                self.device_pairing
                    .send(PairingMessage::Answer(answer), now);
                self.prune_superseded_refusal_prompts(session_id, answered_canonical_slot);
            }
            // Answered once the other request ends.
            Err(PairingError::CompetingRequests) => {}
            Err(PairingError::RateLimited { retry_at }) => {
                prompt.stage = Stage::RateLimited { retry_at };
                prompt.updated_at = now;
            }
            Err(PairingError::KeyPackageMismatch) => {
                prompt.stage = Stage::Ended(DeviceLinkEndReason::VerificationFailed);
                prompt.updated_at = now;
            }
            Err(_) => {
                prompt.stage = Stage::Ended(ended.unwrap_or(DeviceLinkEndReason::TimedOut));
                prompt.updated_at = now;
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
                || !matches!(other.stage, Stage::CannotLink(_) | Stage::TooManyDevices)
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
        let (session_id, canonical_slot, published_slot, key_package) = self
            .device_pairing
            .prompts
            .iter()
            .find(|prompt| prompt.id == prompt_id)
            .filter(|prompt| matches!(prompt.stage, Stage::Answered))
            .and_then(|prompt| {
                let found = prompt.found.as_ref()?;
                Some((
                    prompt.session_id,
                    found.canonical_slot,
                    found.published_slot.clone(),
                    found.key_package.clone(),
                ))
            })
            .ok_or(AppError::DeviceGroupRefused("unknown_prompt"))?;
        let slot = canonical_slot.ok_or(AppError::DeviceGroupRefused("slot_unavailable"))?;
        let device_group = self.trusted_device_roster()?;
        let roster = device_group.as_ref().map(|(_, roster)| roster);
        if roster.is_some_and(|roster| roster.devices.contains_key(&slot)) {
            return Err(AppError::DeviceGroupRefused("device_already_linked"));
        }
        // Rejected since this device answered: refuse the link as the answer
        // would have been refused, so a rejected slot never reaches a link.
        if self.rejected_sign_in_here(&published_slot, &slot)?
            || roster.is_some_and(|roster| roster.rejected_slots.contains_key(&slot))
        {
            if let Some(prompt) = self.device_pairing.prompt_mut(&session_id) {
                prompt.stage = Stage::Rejected;
                prompt.updated_at = now;
            }
            // The new device was answered: end its session as Not now does.
            if let Some(cancel) = self
                .device_pairing
                .existing
                .as_mut()
                .and_then(|existing| existing.cancel(&session_id))
            {
                self.device_pairing
                    .send(PairingMessage::Cancel(cancel), now);
            }
            return Err(AppError::DeviceGroupRefused("sign_in_rejected"));
        }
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
                OsRng.fill_bytes(&mut id);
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
            prompt.stage = Stage::Linking(choices);
            prompt.updated_at = now;
        }
        self.device_pairing
            .send(PairingMessage::Confirm(confirm), now);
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
        if let Some(cancel) = self
            .device_pairing
            .existing
            .as_mut()
            .and_then(|existing| existing.cancel(&prompt.session_id))
        {
            self.device_pairing
                .send(PairingMessage::Cancel(cancel), now);
        }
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
        // Past the new device's Welcome wait, a link would add a device that
        // no longer waits for it.
        let result = if now < approval.retry_until {
            self.add_linked_device(
                &approval.link,
                slot,
                key_package,
                &choices,
                now,
                approval.wait_ends,
            )
            .await
        } else {
            Err(AppError::DeviceGroupRefused("link_expired"))
        };
        let session_id = approval.link.session_id;
        match result {
            Ok((group_id, welcomes)) => {
                // A first link's founding Welcome goes out now, and a link
                // commit's once the commit is confirmed. One the relays did
                // not take is published again after the backoff, and
                // [`Self::follow_link_publications`] ends the link if it
                // never lands.
                let redeliver_at = match self.drive_unpublished_welcome_delivery(None).await {
                    WelcomeDelivery::Delivered => now,
                    WelcomeDelivery::Undelivered => now.saturating_add(WELCOME_REDELIVER_SECS),
                };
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
                self.device_pairing.send(
                    PairingMessage::Cancel(PairingCancel {
                        session_id,
                        reason: CancelReason::CannotLink,
                    }),
                    now,
                );
                if let Some(prompt) = self.device_pairing.prompt_mut(&session_id) {
                    prompt.stage = Stage::Ended(DeviceLinkEndReason::LinkFailed);
                    prompt.updated_at = now;
                }
            }
        }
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
        for session_id in pending {
            let Some((group_id, welcomes)) = self
                .device_pairing
                .prompt_mut(&session_id)
                .and_then(|prompt| prompt.publication.as_ref())
                .filter(|publication| {
                    now < publication.wait_ends && now >= publication.redeliver_at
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
                    continue;
                }
            };
            if let Some(publication) = self
                .device_pairing
                .prompt_mut(&session_id)
                .and_then(|prompt| prompt.publication.as_mut())
            {
                publication.redeliver_at = now.saturating_add(WELCOME_REDELIVER_SECS);
            }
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
        self.device_pairing.send(
            PairingMessage::Cancel(PairingCancel {
                session_id,
                reason: CancelReason::CannotLink,
            }),
            now,
        );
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
                .is_some_and(|movement| {
                    matches!(
                        movement.phase,
                        storage_sqlite::DeviceGroupMovePhase::Waiting
                            | storage_sqlite::DeviceGroupMovePhase::Joined
                    )
                })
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
                    prompt.stage = Stage::Ended(reason);
                    prompt.updated_at = now;
                }
            }
        }
        for cancel in owed {
            self.device_pairing
                .send(PairingMessage::Cancel(cancel), now);
        }
    }

    async fn flush_pairing_outbox(&mut self, now: u64) {
        while let Some((message, created_at)) = self.device_pairing.outbox.front() {
            if created_at.saturating_add(SESSION_TTL_SECS) <= now {
                self.device_pairing.outbox.pop_front();
                continue;
            }
            let (message, created_at) = (message.clone(), *created_at);
            if let Err(error) = self.publish_pairing_message(&message, created_at).await {
                tracing::warn!(
                    target: TARGET,
                    method = "flush_pairing_outbox",
                    error_kind = error.privacy_safe_kind(),
                    "could not send a pairing message; retrying later"
                );
                return;
            }
            self.device_pairing.outbox.pop_front();
        }
    }

    /// Gift-wrap `message` to the account and publish it to the account's
    /// inbox relays, where every device of the account reads it.
    async fn publish_pairing_message(
        &self,
        message: &PairingMessage,
        created_at: u64,
    ) -> Result<(), AppError> {
        let account = self.app.account_home().account(&self.state.label)?;
        let event = wrap_pairing_message(self.transport_signer.clone(), message, created_at)
            .await
            .map_err(|_| AppError::Publish("could not wrap a pairing message".into()))?;
        let relay_lists = self
            .app
            .directory()
            .account_relay_list_status_for_account_id(&account.account_id_hex)
            .unwrap_or_else(|_| AccountRelayListStatus::empty());
        let endpoints = self
            .app
            .account_inbox_endpoints(&self.state.label, &relay_lists);
        let account_id = MemberId::new(hex::decode(&account.account_id_hex)?);
        let outcome = self
            .app
            .relay_client_for_account_id(&account.account_id_hex, self.transport_signer.clone())
            .publish_event_for_account(&account_id, &endpoints, &event, 1)
            .await?;
        if outcome.accepted.is_empty() {
            return Err(AppError::Publish(
                "no account relay acknowledged a pairing message".into(),
            ));
        }
        Ok(())
    }

    /// The incoming activity hosts were last told of. Reading it does no I/O.
    pub(crate) fn device_link_activity(&self) -> Option<Vec<crate::DeviceLinkAttempt>> {
        self.device_pairing.activity.clone()
    }

    // The view.

    fn device_link_snapshot(&mut self) -> Result<DeviceLinkSnapshot, AppError> {
        let now = unix_now_seconds();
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

fn note_rivals(prompts: &mut [Prompt]) {
    let cancelled: HashSet<String> = prompts
        .iter()
        .filter(|prompt| prompt.cancelled())
        .map(|prompt| prompt.id.clone())
        .collect();
    for index in 0..prompts.len() {
        let (mut superseded, mut tied) = (false, Vec::new());
        for other in prompts.iter().filter(|other| other.id != prompts[index].id) {
            if !prompts[index].same_device(other) {
                continue;
            }
            match other.requested_at.cmp(&prompts[index].requested_at) {
                std::cmp::Ordering::Greater => superseded = true,
                std::cmp::Ordering::Equal if !other.cancelled() => tied.push(other.id.clone()),
                std::cmp::Ordering::Equal | std::cmp::Ordering::Less => {}
            }
        }
        let prompt = &mut prompts[index];
        prompt.superseded |= superseded;
        prompt.tied_with.retain(|id| !cancelled.contains(id));
        for id in tied {
            if !prompt.tied_with.contains(&id) {
                prompt.tied_with.push(id);
            }
        }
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
    OsRng.fill_bytes(&mut bytes);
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

/// What a first link's device group requires of the new device, before the
/// group exists: its two app components. Creation checks the rest.
fn first_link_requirements() -> GroupCapabilities {
    GroupCapabilities {
        app_components: AppComponentSet::new([
            DEVICE_ROSTER_COMPONENT_ID,
            NOSTR_ROUTING_COMPONENT_ID,
        ]),
        ..GroupCapabilities::default()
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

/// Which MLS ciphersuite a link uses when joining an existing device group or
/// founding a new one matching the confirmed KeyPackage.
fn resolve_link_ciphersuite(
    existing_group_ciphersuite: Option<u16>,
    supported_ciphersuites: &[u16],
    key_package_ciphersuite: u16,
) -> Option<u16> {
    match existing_group_ciphersuite {
        Some(group_ciphersuite) => (key_package_ciphersuite == group_ciphersuite
            && supported_ciphersuites.contains(&group_ciphersuite))
        .then_some(group_ciphersuite),
        None => supported_ciphersuites
            .contains(&key_package_ciphersuite)
            .then_some(key_package_ciphersuite),
    }
}

/// If the confirmed KeyPackage's ciphersuite cannot be linked, return the
/// required `mls_ciphersuite:0x....` capability label.
fn missing_ciphersuite(
    existing_group_ciphersuite: Option<u16>,
    supported_ciphersuites: &[u16],
    key_package_ciphersuite: u16,
) -> Option<String> {
    if resolve_link_ciphersuite(
        existing_group_ciphersuite,
        supported_ciphersuites,
        key_package_ciphersuite,
    )
    .is_some()
    {
        return None;
    }
    let needed = existing_group_ciphersuite.unwrap_or(key_package_ciphersuite);
    Some(format!("mls_ciphersuite:{needed:#06x}"))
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
    fn a_roster_entry_is_the_link_of_the_devices_latest_live_request() {
        let slot: DeviceSlotId = [5; 32];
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
            tied_with: Vec::new(),
            slots_at_request: Some(BTreeSet::new()),
        };
        let credit = |prompts: &[Prompt], id: &str| {
            prompts
                .iter()
                .find(|prompt| prompt.id == id)
                .unwrap()
                .link_credit(prompts, &slot)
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
                matches!(credit(&prompts, "earlier"), LinkCredit::Elsewhere),
                "a later request from its device supersedes it"
            );
            assert!(matches!(credit(&prompts, "later"), LinkCredit::Possible));
            assert!(
                matches!(credit(&prompts, "other"), LinkCredit::Possible),
                "another device's request supersedes nothing"
            );
            // The later request's row expiring does not revive the earlier.
            prompts.retain(|prompt| prompt.id != "later");
            assert!(matches!(credit(&prompts, "earlier"), LinkCredit::Elsewhere));
        }
        // Two requests stamped in the same second go to neither, in either
        // arrival order, until one is known cancelled.
        for mut tied in [
            vec![earlier(), prompt("tied", 1, 100, Stage::Answered)],
            vec![prompt("tied", 1, 100, Stage::Answered), earlier()],
        ] {
            note_rivals(&mut tied);
            assert!(matches!(credit(&tied, "earlier"), LinkCredit::Unresolved));
            assert!(matches!(credit(&tied, "tied"), LinkCredit::Unresolved));
            tied.iter_mut()
                .find(|prompt| prompt.id == "earlier")
                .unwrap()
                .stage = Stage::Ended(DeviceLinkEndReason::CancelledElsewhere);
            assert!(matches!(credit(&tied, "earlier"), LinkCredit::Elsewhere));
            assert!(matches!(credit(&tied, "tied"), LinkCredit::Possible));
            // The cancelled rival expiring keeps the surviving attempt linked.
            note_rivals(&mut tied);
            tied.retain(|prompt| prompt.id != "earlier");
            assert!(matches!(credit(&tied, "tied"), LinkCredit::Possible));
        }
        // A slot the roster listed when the request was read, or a roster
        // that could not be read then, is not this request's Add.
        let mut listed = prompt("listed", 1, 100, Stage::Answered);
        listed.slots_at_request = Some(BTreeSet::from([slot]));
        assert!(matches!(
            listed.link_credit(&[], &slot),
            LinkCredit::Unresolved
        ));
        listed.slots_at_request = None;
        assert!(matches!(
            listed.link_credit(&[], &slot),
            LinkCredit::Unresolved
        ));
        // A cancel ends the new device's session; a timeout leaves it open.
        for (reason, elsewhere) in [
            (DeviceLinkEndReason::CancelledElsewhere, true),
            (DeviceLinkEndReason::Rejected, true),
            (DeviceLinkEndReason::TimedOut, false),
            (DeviceLinkEndReason::VerificationFailed, false),
        ] {
            let alone = [prompt("alone", 1, 100, Stage::Ended(reason))];
            assert_eq!(
                matches!(credit(&alone, "alone"), LinkCredit::Elsewhere),
                elsewhere
            );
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

    #[test]
    fn missing_ciphersuite_and_resolve_link_ciphersuite_match_device_group_or_supported_suites() {
        const CLASSICAL: u16 = cgka_traits::DEFAULT_CIPHERSUITE_ID;
        const PQ: u16 = 0x0020;

        assert_eq!(missing_ciphersuite(None, &[CLASSICAL], CLASSICAL), None);
        assert_eq!(
            resolve_link_ciphersuite(None, &[CLASSICAL], CLASSICAL),
            Some(CLASSICAL)
        );
        assert_eq!(
            missing_ciphersuite(None, &[CLASSICAL], PQ),
            Some("mls_ciphersuite:0x0020".to_string())
        );
        assert_eq!(resolve_link_ciphersuite(None, &[CLASSICAL], PQ), None);

        assert_eq!(missing_ciphersuite(None, &[CLASSICAL, PQ], PQ), None);
        assert_eq!(
            resolve_link_ciphersuite(None, &[CLASSICAL, PQ], PQ),
            Some(PQ)
        );
        assert_eq!(missing_ciphersuite(None, &[CLASSICAL, PQ], CLASSICAL), None);
        assert_eq!(
            resolve_link_ciphersuite(None, &[CLASSICAL, PQ], CLASSICAL),
            Some(CLASSICAL)
        );

        assert_eq!(
            missing_ciphersuite(Some(CLASSICAL), &[CLASSICAL, PQ], PQ),
            Some("mls_ciphersuite:0x0001".to_string())
        );
        assert_eq!(
            resolve_link_ciphersuite(Some(CLASSICAL), &[CLASSICAL, PQ], PQ),
            None
        );

        assert_eq!(missing_ciphersuite(Some(PQ), &[CLASSICAL, PQ], PQ), None);
        assert_eq!(
            resolve_link_ciphersuite(Some(PQ), &[CLASSICAL, PQ], PQ),
            Some(PQ)
        );
        assert_eq!(
            missing_ciphersuite(Some(PQ), &[CLASSICAL, PQ], CLASSICAL),
            Some("mls_ciphersuite:0x0020".to_string())
        );
        assert_eq!(
            resolve_link_ciphersuite(Some(PQ), &[CLASSICAL, PQ], CLASSICAL),
            None
        );

        assert_eq!(
            missing_ciphersuite(Some(PQ), &[CLASSICAL], PQ),
            Some("mls_ciphersuite:0x0020".to_string())
        );
        assert_eq!(resolve_link_ciphersuite(Some(PQ), &[CLASSICAL], PQ), None);
    }
}
