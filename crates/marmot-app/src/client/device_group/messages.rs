//! Messages between this account's devices inside the device group it trusts
//! (mdk#2628).
//!
//! Each is a Marmot app event sent as an MLS application message in the
//! device group, never a chat message. Every feature that talks to siblings
//! shares these pieces:
//!
//! - [`AppClient::send_device_group_message`] sends one and says whether it
//!   reached a relay. [`AppClient::send_device_group_event`] sends one a
//!   feature built with [`AppClient::device_group_event`], for a feature that
//!   records the event's id first.
//! - [`AppClient::observe_device_group_event`] takes each device-group event
//!   and hands a message to the feature that owns its kind. A feature adds its
//!   kinds to that one match.
//! - [`is_device_group_kind`] lists every kind sent only in a device group. A
//!   device reads one only in the device group it trusts and ignores it in any
//!   other group, so no chat projects one and no host sends one as a custom
//!   event.
//! - [`AppClient::sending_device`] reads which slot sent a message from the
//!   sending leaf's device tag (D33), through 3.1d's one tag reader, and
//!   [`AppClient::ensure_sent_by`] checks it against the sender a payload
//!   names. A message from an earlier epoch is read from that epoch's
//!   retained anchor, so one older than the retained anchors has no readable
//!   sender.
//! - [`AppClient::device_group_exchange`] names the device group, its roster,
//!   this device's slot and whether this device's own leaf is tagged, which
//!   decides whether siblings will read what it sends.
//! - [`AppClient::device_group_message_withdrawn`] hands a withdrawn message
//!   to the feature that owns its kind. The engine names a withdrawn message
//!   only by its message id (an own send's transport id, a received
//!   message's content id), so each message of a kind in
//!   [`send_withdrawal_handled`] is recorded with its kind when this device
//!   sends it (and when read for kinds in [`receive_withdrawal_handled`]). A
//!   feature adds its kind to [`send_withdrawal_handled`], adds it to
//!   [`receive_withdrawal_handled`] only if inbound withdrawals matter, and
//!   adds a dispatch arm. Records go after a week or past 4,096, so small
//!   state also acts on a withdrawn message of no recorded kind.

use std::collections::{BTreeSet, HashSet, VecDeque};

use cgka_traits::app_components::{DeviceRosterV1, DeviceSlotId, DeviceTagClaim};
use cgka_traits::app_event::MarmotAppEvent;
use cgka_traits::engine::{GroupEvent, GroupStateInvalidationReason, SendIntent};
use cgka_traits::message::{MessageState, StoredMessagePayload};
use cgka_traits::storage::{MaintenanceStorage as _, MessageStorage as _};
use cgka_traits::{EpochId, EpochPin, GroupId, MessageId, StorageError};
use marmot_session::{
    KIND_PRIVATE_KEY_PACKAGE_HAND_OFF, KIND_PRIVATE_KEY_PACKAGE_REQUEST, KIND_SIBLING_RECOVERY,
    KIND_SIBLING_WELCOME,
};

use super::device_slot;
use crate::AppError;
use crate::client::AppClient;
use crate::client::account_pq_seed::KIND_ACCOUNT_PQ_SEED;
use crate::client::link_chat_progress::KIND_LINK_CHAT_INVENTORY;
use crate::client::private_key_packages::SiblingWelcomeAdmission;
use crate::client::sibling_chat_gaps::KIND_GAP_FILL_CLAIM;
use crate::history_delivery::KIND_HISTORY_DELIVERY;
use crate::small_state::{KIND_SMALL_STATE_BROADCAST_REQUEST, KIND_SMALL_STATE_UPDATE};

const TRACE_TARGET: &str = "marmot_app::client::device_group::messages";
const MAX_HANDLED_PARKED_WITHDRAWALS: usize = 512;

/// Bounded in-memory set of parked own device-group sends already dispatched
/// on `GroupStateInvalidated` (`SupersededByBranchSelection`) (mdk#5230).
#[derive(Default)]
pub(crate) struct WithdrawnDeviceGroupMessages {
    seen: HashSet<(GroupId, MessageId)>,
    order: VecDeque<(GroupId, MessageId)>,
}

impl WithdrawnDeviceGroupMessages {
    fn contains(&self, group_id: &GroupId, message_id: &MessageId) -> bool {
        self.seen.contains(&(group_id.clone(), message_id.clone()))
    }

    fn tracked_for_group(&self, group_id: &GroupId) -> Vec<MessageId> {
        self.order
            .iter()
            .filter(|(group, _)| group == group_id)
            .map(|(_, message_id)| message_id.clone())
            .collect()
    }

    fn remove(&mut self, group_id: &GroupId, message_id: &MessageId) -> bool {
        let key = (group_id.clone(), message_id.clone());
        if self.seen.remove(&key) {
            self.order.retain(|existing| existing != &key);
            true
        } else {
            false
        }
    }

    fn insert_parked(
        &mut self,
        group_id: GroupId,
        message_id: MessageId,
        active_parked: &HashSet<MessageId>,
    ) {
        let key = (group_id.clone(), message_id);
        if self.seen.contains(&key) {
            return;
        }
        // Prefer evicting retired/non-parked entries first and never evict an
        // entry that is still actively parked in `ConvergenceDeferred`, so a
        // later branch switch never re-dispatches an already-handled parked
        // withdrawal to re-owe a completed replacement.
        while self.order.len() >= MAX_HANDLED_PARKED_WITHDRAWALS {
            let Some(stale_index) = self
                .order
                .iter()
                .position(|(group, mid)| !(group == &group_id && active_parked.contains(mid)))
            else {
                break;
            };
            if let Some(evicted) = self.order.remove(stale_index) {
                self.seen.remove(&evicted);
            }
        }
        self.order.push_back(key.clone());
        self.seen.insert(key);
    }
}

/// A device heartbeat (mdk#2628 3.6a, marmot#462).
pub(crate) const KIND_DEVICE_HEARTBEAT: u64 = 457;

/// True for a kind sent only in a device group: a heartbeat, a private
/// KeyPackage request or hand-off, a sibling Welcome, a history delivery, a
/// small-state update or broadcast request, or the account's post-quantum
/// seed. A device reads these only in the
/// device group it trusts and ignores them in any other group. Whatever kind a
/// device-group feature adds goes here too.
pub(crate) fn is_device_group_kind(kind: u64) -> bool {
    matches!(
        kind,
        KIND_DEVICE_HEARTBEAT
            | KIND_LINK_CHAT_INVENTORY
            | KIND_GAP_FILL_CLAIM
            | KIND_PRIVATE_KEY_PACKAGE_REQUEST
            | KIND_PRIVATE_KEY_PACKAGE_HAND_OFF
            | KIND_SIBLING_WELCOME
            | KIND_SIBLING_RECOVERY
            | KIND_HISTORY_DELIVERY
            | KIND_SMALL_STATE_UPDATE
            | KIND_SMALL_STATE_BROADCAST_REQUEST
            | KIND_ACCOUNT_PQ_SEED
    )
}

/// A device-group event whose wire payload has been encoded and whose
/// withdrawal-tracking row (when applicable) has already been recorded in
/// `device_group_messages`, ready to hand to
/// [`AppClient::send_prepared_device_group_event_at`].
pub(crate) struct PreparedDeviceGroupEvent {
    pub(crate) event: MarmotAppEvent,
    payload: Vec<u8>,
}

/// Outcome of sending a prepared device-group event via
/// [`AppClient::send_prepared_device_group_event_at`].
pub(crate) enum PreparedDeviceGroupSend {
    /// Sent (published, queued, or unresolved) and post-send observation succeeded.
    Sent,
    /// Definite terminal non-send (`failed_app_messages`): every relay refused
    /// publication. Each caller reconciles its own retry pacing (keeping
    /// `kind:478` exponential backoff, restoring prior `kind:459` need state,
    /// or unqueueing `kind:460` hand-off refs) and deletes the refused
    /// `device_group_messages` row without arming a 15 s retry storm.
    NotSent,
    /// Definite pre-publish refusal before any ciphertext was emitted (such as
    /// `AppMessageEpochMismatch` or `AppMessageEpochUnsettled`). The caller may
    /// safely roll back its lockout and propagate the error.
    RefusedBeforePublish(Box<AppError>),
    /// Publication succeeded or remains unresolved, then `runtime.send` or
    /// post-send event observation returned an error. The caller must keep its
    /// lockout/repeat state armed and propagate the error.
    AmbiguousOrPostPublishError(Box<AppError>),
}

/// The trusted device group this device talks to its siblings in, its
/// roster, this device's slot there, whether this device's own leaf carries
/// a device tag that reads as that slot at `pin`, the group's epoch and
/// branch when it was read, and the slots whose link the group's tree shows
/// made. Siblings read nothing this device sends until it is tagged.
pub(crate) struct Exchange {
    pub(crate) group_id: GroupId,
    pub(crate) roster: DeviceRosterV1,
    pub(crate) own_slot: DeviceSlotId,
    pub(crate) tagged: bool,
    pub(crate) pin: EpochPin,
    made: BTreeSet<DeviceSlotId>,
}

impl Exchange {
    /// Every other device the roster lists.
    pub(crate) fn siblings(&self) -> Vec<DeviceSlotId> {
        self.roster
            .devices
            .keys()
            .filter(|slot| **slot != self.own_slot)
            .copied()
            .collect()
    }

    pub(crate) fn is_sibling(&self, slot: &DeviceSlotId) -> bool {
        *slot != self.own_slot && self.roster.devices.contains_key(slot)
    }

    /// Whether the link of the device in `slot` is made, as the engine's
    /// `made_device_links` reports it: the leaf signing with the entry's key
    /// has committed in the device group since its Add, or founded it
    /// (marmot#521). The Add sets an entry's key, so a key alone says
    /// nothing about the link.
    pub(crate) fn link_made(&self, slot: &DeviceSlotId) -> bool {
        self.made.contains(slot)
    }
}

/// Outcome of reading the trusted device-group exchange without hydrating.
pub(crate) enum LoadedExchange {
    /// Device group is hydrated, active, and lists this device's slot.
    Ready(Box<Exchange>),
    /// Device group is not yet hydrated in memory.
    Unhydrated,
    /// Device group is absent, terminal, unreadable, or does not list this device.
    Ineligible,
}

impl AppClient {
    fn exchange_from_roster(
        &self,
        group_id: GroupId,
        roster: DeviceRosterV1,
    ) -> Result<Option<Exchange>, AppError> {
        let Some(own_slot) = self
            .app
            .account_storage(&self.state.label)?
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)?
            .and_then(|lifecycle| device_slot(&lifecycle.stable_slot_id).ok())
        else {
            return Ok(None);
        };
        if !roster.devices.contains_key(&own_slot) {
            return Ok(None);
        }
        let epoch = self.runtime.group_record(&group_id)?.epoch;
        // The branch the tag is read on. While a commit of this device is
        // pending, the identity is that commit's: either the tag reads as
        // untagged at this number or the engine refuses a pinned send, until
        // the commit settles.
        let pin = EpochPin {
            epoch,
            ..self.runtime.epoch_pin(&group_id)?
        };
        let own_leaf = self.runtime.own_leaf_index(&group_id)?;
        let tagged = self
            .runtime
            .member_device_tag_claim(&group_id, epoch, own_leaf, &roster)?
            == Some(DeviceTagClaim::Device(own_slot));
        let made = self.runtime.made_device_links(&group_id, &roster)?;
        Ok(Some(Exchange {
            group_id,
            roster,
            own_slot,
            tagged,
            pin,
            made,
        }))
    }

    /// The exchange this device takes part in: the trusted device group's,
    /// while the roster lists this device.
    pub(crate) fn device_group_exchange(&mut self) -> Result<Option<Exchange>, AppError> {
        let Some((group_id, roster)) = self.trusted_device_roster()? else {
            return Ok(None);
        };
        self.exchange_from_roster(group_id, roster)
    }

    /// Read-only view of the exchange when the trusted device group is already
    /// hydrated in memory, distinguishing a seeded-but-unhydrated group
    /// (`GroupNotHydrated`) from a quarantined/terminal/unlisted group
    /// (`Ineligible`) while propagating transient storage errors.
    pub(crate) fn loaded_device_group_exchange(&self) -> Result<LoadedExchange, AppError> {
        let Some(group_id) = self.rostered_device_group()? else {
            return Ok(LoadedExchange::Ineligible);
        };
        let record = match self.runtime.group_record(&group_id) {
            Ok(record) => record,
            Err(marmot_session::AccountError::Session(marmot_session::SessionError::Engine(
                cgka_traits::error::EngineError::GroupNotHydrated(_),
            ))) => return Ok(LoadedExchange::Unhydrated),
            Err(marmot_session::AccountError::Session(marmot_session::SessionError::Engine(
                cgka_traits::error::EngineError::UnknownGroup(_),
            ))) => return Ok(LoadedExchange::Ineligible),
            Err(error) => return Err(error.into()),
        };
        if record.is_terminal() {
            return Ok(LoadedExchange::Ineligible);
        }
        let bytes = match self.runtime.app_component(
            &group_id,
            cgka_traits::app_components::DEVICE_ROSTER_COMPONENT_ID,
        ) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Ok(LoadedExchange::Ineligible),
            Err(marmot_session::AccountError::Session(marmot_session::SessionError::Engine(
                cgka_traits::error::EngineError::GroupNotHydrated(_),
            ))) => return Ok(LoadedExchange::Unhydrated),
            Err(marmot_session::AccountError::Session(marmot_session::SessionError::Engine(
                cgka_traits::error::EngineError::UnknownGroup(_),
            ))) => return Ok(LoadedExchange::Ineligible),
            Err(error) => return Err(error.into()),
        };
        let Ok(roster) = cgka_traits::app_components::decode_device_roster_v1(&bytes) else {
            return Ok(LoadedExchange::Ineligible);
        };
        match self.exchange_from_roster(group_id, roster)? {
            Some(exchange) => Ok(LoadedExchange::Ready(Box::new(exchange))),
            None => Ok(LoadedExchange::Ineligible),
        }
    }

    /// Take a message from a device-group event and hand it to the feature
    /// that owns its kind. Anything else is ignored, and so is anything that
    /// feature finds not addressed to this device. A refused message is
    /// logged and dropped. An error checking or keeping a sibling Welcome, a
    /// non-refusal link-chat inventory or history-delivery error, a storage
    /// error handling a `kind:459` private KeyPackage request, or a storage
    /// error settling a `478`/`459`/`460` withdrawal fails the event's
    /// projection and is retried, as any failed projection write is.
    pub(crate) fn observe_device_group_event(
        &mut self,
        event: &GroupEvent,
    ) -> Result<(), AppError> {
        if let GroupEvent::AppMessageInvalidated {
            group_id,
            message_id,
            ..
        } = event
        {
            // The page and its carrier are recorded atomically. Retry a failed
            // invalidation before the projection acknowledges the withdrawal.
            if self
                .app
                .account_storage(&self.state.label)?
                .app_storage()
                .withdraw_link_chat_page(&hex::encode(group_id.as_slice()), message_id.as_slice())?
            {
                return Ok(());
            }
            // Discard any unconsumed stashed/held/stored `kind 479` recovery
            // Welcome carried by this withdrawn device-group message without
            // mutating chat state, active grant, or its private KeyPackage,
            // reverting any matching `AwaitingConfirmation` episode back to
            // `Granted` so a resend still heals (`marmot#574`).
            self.handle_withdrawn_sibling_recovery_welcome_carrier(message_id)?;
            if self
                .handled_parked_device_group_withdrawals
                .contains(group_id, message_id)
            {
                return Ok(());
            }
            self.device_group_message_withdrawn(group_id, message_id)?;
            return Ok(());
        }
        if let GroupEvent::GroupStateInvalidated {
            group_id, reason, ..
        } = event
        {
            // An update sent on the withdrawn commit's branch is parked with
            // that branch while it can still be selected, never withdrawn on
            // its own, so the sibling may never read it (mdk#3594). A failure
            // waits for the daily broadcast, as for a withdrawn message.
            if let Err(error) =
                self.small_state_message_withdrawn(group_id, KIND_SMALL_STATE_UPDATE)
            {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "device_group_commit_withdrawn",
                    error_kind = error.privacy_safe_kind(),
                    "a withdrawn device-group commit was not handled"
                );
            }
            if matches!(
                reason,
                GroupStateInvalidationReason::SupersededByBranchSelection
            ) {
                self.withdraw_parked_own_device_group_messages(group_id)?;
            }
            return Ok(());
        }
        let GroupEvent::MessageReceived {
            group_id,
            message_id,
            sender_leaf_index,
            epoch,
            payload,
            ..
        } = event
        else {
            return Ok(());
        };
        let Ok(message) = MarmotAppEvent::decode(payload) else {
            return Ok(());
        };
        let sender = (*epoch, *sender_leaf_index);
        let result = match message.kind {
            KIND_LINK_CHAT_INVENTORY if !message.tags.is_empty() => return Ok(()),
            KIND_LINK_CHAT_INVENTORY => {
                self.receive_link_chat_page(group_id, message_id, sender, &message.content)
            }
            KIND_DEVICE_HEARTBEAT => {
                self.receive_device_heartbeat(group_id, sender, message.created_at)
            }
            // Its linker repeats it, so a failure, like a refusal, drops it.
            KIND_ACCOUNT_PQ_SEED if !message.tags.is_empty() => Err(
                AppError::InvalidAppMessagePayload("account PQ seed tags".into()),
            ),
            KIND_ACCOUNT_PQ_SEED => {
                self.receive_account_pq_seed(group_id, sender, &message.content)
            }
            KIND_PRIVATE_KEY_PACKAGE_REQUEST => {
                self.receive_key_package_request(group_id, message_id, sender, &message.content)
            }
            KIND_GAP_FILL_CLAIM if !message.tags.is_empty() => Err(
                AppError::InvalidAppMessagePayload("gap-fill claim tags".into()),
            ),
            KIND_GAP_FILL_CLAIM => {
                self.receive_gap_fill_claim(group_id, sender, message.created_at, &message.content)
            }
            KIND_PRIVATE_KEY_PACKAGE_HAND_OFF => {
                self.receive_key_package_hand_off(group_id, sender, &message.content)
            }
            KIND_SIBLING_WELCOME => match self.admit_sibling_welcome(
                group_id,
                message_id,
                sender,
                message.created_at,
                &message.content,
            )? {
                SiblingWelcomeAdmission::Admitted(admitted) => {
                    return self.stash_sibling_welcome(&admitted);
                }
                SiblingWelcomeAdmission::NotAddressed => Ok(()),
                SiblingWelcomeAdmission::Refused(refused) => Err(refused),
            },
            KIND_SIBLING_RECOVERY => {
                if !message.tags.is_empty() {
                    Err(AppError::DeviceGroupRefused("non_empty_tags"))
                } else {
                    self.receive_sibling_recovery_message(
                        group_id,
                        message_id,
                        sender,
                        message.created_at,
                        &message.content,
                    )
                }
            }
            KIND_HISTORY_DELIVERY => {
                self.receive_history_delivery(group_id, &message.id, sender, &message.content)
            }
            KIND_SMALL_STATE_UPDATE | KIND_SMALL_STATE_BROADCAST_REQUEST => self
                .ensure_small_state_sender(group_id, sender)
                .and_then(|()| {
                    if message.kind == KIND_SMALL_STATE_UPDATE {
                        self.receive_small_state_update(group_id, epoch.0, &message.content)
                    } else {
                        self.receive_small_state_broadcast_request(group_id, &message.content)
                    }
                }),
            _ => return Ok(()),
        };
        // Only a refusal drops a delivery: with no receipts it is never sent
        // again, so any other failure fails the projection, which reads it
        // again, as for 461. A storage error persisting or answering a valid
        // `kind:459` request also retries rather than dropping the sibling's
        // demand.
        if let Err(error) = &result
            && ((matches!(
                message.kind,
                KIND_LINK_CHAT_INVENTORY | KIND_HISTORY_DELIVERY
            ) && !matches!(error, AppError::DeviceGroupRefused(_)))
                || (message.kind == KIND_PRIVATE_KEY_PACKAGE_REQUEST && is_storage_error(error)))
        {
            return result;
        }
        let result = result.and_then(|()| {
            if receive_withdrawal_handled(message.kind) {
                self.record_device_group_message(
                    group_id,
                    &message.id,
                    Some(message_id),
                    message.kind,
                )
            } else {
                Ok(())
            }
        });
        if let Err(error) = result {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "observe_device_group_event",
                kind = message.kind,
                error_kind = error.privacy_safe_kind(),
                "a device-group message was refused"
            );
        }
        Ok(())
    }

    /// Refuse a message unless the leaf that sent it, at the message's epoch,
    /// carries a device tag that reads as `from`'s in `roster` (mdk#2628 D33).
    /// A sibling whose leaf is not tagged yet is refused and not counted; it
    /// sends again once it has tagged its leaf. So is a removed device, whose
    /// tag reads as its rejected slot, and a message from an epoch that is
    /// neither current nor retained.
    pub(crate) fn ensure_sent_by(
        &mut self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        sender: (EpochId, Option<u32>),
        from: &DeviceSlotId,
    ) -> Result<(), AppError> {
        if self.sending_device(group_id, roster, sender)? == *from {
            Ok(())
        } else {
            Err(AppError::DeviceGroupRefused("sender_not_tagged"))
        }
    }

    /// The slot of the device `roster` lists whose leaf sent a message: the
    /// one that leaf's device tag reads as at the message's epoch. Refused as
    /// [`Self::ensure_sent_by`] refuses, for a kind whose payload names no
    /// sender.
    pub(crate) fn sending_device(
        &mut self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        (epoch, sender_leaf_index): (EpochId, Option<u32>),
    ) -> Result<DeviceSlotId, AppError> {
        let claim = match sender_leaf_index {
            Some(leaf) => self
                .runtime
                .member_device_tag_claim_at(group_id, epoch, leaf, roster)?,
            None => None,
        };
        match claim {
            Some(DeviceTagClaim::Device(slot)) => Ok(slot),
            _ => Err(AppError::DeviceGroupRefused("sender_not_tagged")),
        }
    }

    /// Send a device-group message of `kind` from this device. `false` means
    /// its publication failed terminally and reached no one. One published,
    /// unresolved or queued counts as sent: that same message still goes out.
    pub(crate) async fn send_device_group_message(
        &mut self,
        group_id: &GroupId,
        kind: u64,
        content: String,
    ) -> Result<bool, AppError> {
        let event = self.device_group_event(kind, content)?;
        self.send_device_group_event(group_id, event).await
    }

    /// A device-group message of `kind` from this device, not yet sent.
    pub(crate) fn device_group_event(
        &self,
        kind: u64,
        content: String,
    ) -> Result<MarmotAppEvent, AppError> {
        let account = self.app.account_home().account(&self.state.label)?;
        Ok(MarmotAppEvent::new(
            account.account_id_hex,
            self.wall_now_seconds(),
            kind,
            Vec::new(),
            content,
        ))
    }

    /// [`Self::device_group_event`] guaranteed not to collide on `app_event_id`
    /// with an already-recorded message in `group_id` (such as an identical
    /// retry in the same wall-clock second after a branch-switch withdrawal).
    /// Keeps the wire payload and empty tag list unchanged for peer
    /// compatibility by advancing `created_at` only on an exact `app_event_id`
    /// collision.
    pub(crate) fn unique_device_group_event(
        &self,
        group_id: &GroupId,
        kind: u64,
        content: String,
    ) -> Result<MarmotAppEvent, AppError> {
        let account = self.app.account_home().account(&self.state.label)?;
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_hex = hex::encode(group_id.as_slice());
        let mut created_at = self.wall_now_seconds();
        loop {
            let event = MarmotAppEvent::new(
                account.account_id_hex.clone(),
                created_at,
                kind,
                Vec::new(),
                content.clone(),
            );
            let queued_failed = self
                .pending_applied_effects
                .iter()
                .any(|pending| pending.has_failed_app_message(group_id, &event.id));
            if (!storage.has_device_group_message_event(&group_hex, &event.id)? && !queued_failed)
                || created_at == u64::MAX
            {
                return Ok(event);
            }
            created_at = created_at.saturating_add(1);
        }
    }

    /// Encode `event`, refuse a pinned send whose local commit is still
    /// resolving or whose pin already disagrees with the group's current epoch,
    /// and record its `device_group_messages` row. Callers that also persist a
    /// durable lockout before sending call this first so a failure here leaves
    /// no lockout behind; after the lockout is written, only definite
    /// non-publication (`PreparedDeviceGroupSend::NotSent` or
    /// `RefusedBeforePublish`) undoes it, while `AmbiguousOrPostPublishError`
    /// keeps the lockout armed.
    pub(crate) fn prepare_device_group_event_at(
        &self,
        group_id: &GroupId,
        event: MarmotAppEvent,
        expected_epoch: Option<EpochPin>,
    ) -> Result<PreparedDeviceGroupEvent, AppError> {
        let payload = event
            .encode()
            .map_err(|error| AppError::InvalidAppMessagePayload(error.to_string()))?;
        // The engine refuses a pinned send while this device's own commit
        // resolves (`outbound_queue_reason`) or when the current epoch/branch
        // already disagrees with `expected_epoch`. Refuse it here first so each
        // retry writes no `message_id_hex IS NULL` row.
        if let Some(pin) = expected_epoch {
            if self
                .runtime
                .epoch_state(group_id)
                .is_some_and(|state| state.is_resolving_local_publish())
            {
                return Err(AppError::from(marmot_session::SessionError::Engine(
                    cgka_traits::error::EngineError::AppMessageEpochUnsettled {
                        expected: pin.epoch,
                    },
                )));
            }
            if let Ok(current) = self.runtime.epoch_pin(group_id)
                && current != pin
            {
                return Err(AppError::from(marmot_session::SessionError::Engine(
                    cgka_traits::error::EngineError::AppMessageEpochMismatch {
                        expected: pin.epoch,
                        current: current.epoch,
                    },
                )));
            }
        }
        // Recorded before the send: the message it becomes is filled in from
        // the effects of whichever drain publishes it.
        if send_withdrawal_handled(event.kind) {
            self.record_device_group_message(group_id, &event.id, None, event.kind)?;
        }
        Ok(PreparedDeviceGroupEvent { event, payload })
    }

    /// Send an event already prepared by [`Self::prepare_device_group_event_at`].
    pub(crate) async fn send_prepared_device_group_event_at(
        &mut self,
        group_id: &GroupId,
        prepared: PreparedDeviceGroupEvent,
        expected_epoch: Option<EpochPin>,
    ) -> PreparedDeviceGroupSend {
        let event_id = prepared.event.id;
        let event_kind = prepared.event.kind;
        let effects = match self
            .runtime
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload: prepared.payload,
                expected_epoch,
                only_to_members: None,
            })
            .await
        {
            Ok(effects) => effects,
            Err(error) => {
                // `AppMessageEpochMismatch`, `AppMessageEpochUnsettled`, and
                // `QueuedOutboundAtCapacity` are definite pre-publish refusals
                // (no message was encrypted, queued, or sent). Remove only a
                // pending `message_id_hex IS NULL` row so a refusal never leaks
                // an unidentified entry (which disables
                // `note_device_group_message_ids`'s read-only fast path) and
                // never deletes an already-published row with the same
                // `app_event_id`.
                if matches!(
                    error.as_engine_error(),
                    Some(
                        cgka_traits::error::EngineError::AppMessageEpochMismatch { .. }
                            | cgka_traits::error::EngineError::AppMessageEpochUnsettled { .. }
                            | cgka_traits::error::EngineError::QueuedOutboundAtCapacity { .. }
                    )
                ) {
                    if send_withdrawal_handled(event_kind) {
                        let _ = self
                            .delete_unidentified_device_group_message_by_event(group_id, &event_id);
                    }
                    return PreparedDeviceGroupSend::RefusedBeforePublish(Box::new(error.into()));
                }
                return PreparedDeviceGroupSend::AmbiguousOrPostPublishError(Box::new(
                    error.into(),
                ));
            }
        };
        let reached = !effects
            .failed_app_messages
            .iter()
            .any(|failed| failed.group_id == *group_id && failed.app_event_id == event_id);
        let observed = self.observe_drained_session_events(&effects).await;
        // This message's terminal failure is also the drain's publish error;
        // the caller undoes its marks instead of failing.
        if !reached {
            return PreparedDeviceGroupSend::NotSent;
        }
        match observed {
            Ok(_) => PreparedDeviceGroupSend::Sent,
            Err(error) => PreparedDeviceGroupSend::AmbiguousOrPostPublishError(Box::new(error)),
        }
    }

    /// Send `event`, built with [`Self::device_group_event`], as
    /// [`Self::send_device_group_message`] does.
    pub(crate) async fn send_device_group_event(
        &mut self,
        group_id: &GroupId,
        event: MarmotAppEvent,
    ) -> Result<bool, AppError> {
        self.send_device_group_event_at(group_id, event, None).await
    }

    /// [`Self::send_device_group_event`], pinned to `expected_epoch` when
    /// one is given: the engine encrypts `event` under that epoch, on that
    /// branch, or refuses it (`AppMessageEpochUnsettled`,
    /// `AppMessageEpochMismatch`) before writing anything, and never queues
    /// it.
    pub(crate) async fn send_device_group_event_at(
        &mut self,
        group_id: &GroupId,
        event: MarmotAppEvent,
        expected_epoch: Option<EpochPin>,
    ) -> Result<bool, AppError> {
        let prepared = self.prepare_device_group_event_at(group_id, event, expected_epoch)?;
        match self
            .send_prepared_device_group_event_at(group_id, prepared, expected_epoch)
            .await
        {
            PreparedDeviceGroupSend::Sent => Ok(true),
            PreparedDeviceGroupSend::NotSent => Ok(false),
            PreparedDeviceGroupSend::RefusedBeforePublish(error)
            | PreparedDeviceGroupSend::AmbiguousOrPostPublishError(error) => Err(*error),
        }
    }

    /// Hand a device-group message that branch selection withdrew to the
    /// feature that owns its kind, when this device recorded sending or
    /// reading it. One with no record may be of any kind, its record gone, so
    /// small state is owed as for both of its kinds. Storage errors while
    /// settling `478`/`459`/`460` lockouts propagate so projection retries
    /// instead of advancing with a stale cooldown or hand-off mark.
    pub(crate) fn device_group_message_withdrawn(
        &mut self,
        group_id: &GroupId,
        message_id: &MessageId,
    ) -> Result<(), AppError> {
        self.dispatch_device_group_message_withdrawn(group_id, message_id, true, false)?;
        Ok(())
    }

    /// Settle a confirmed outbound send failure (`failed_app_messages`) for a
    /// recorded own `kind:478`, `kind:459`, or `kind:460` device-group event:
    /// `kind:478` keeps its exponential `Repeat` backoff, `kind:459` keeps its
    /// `requested_at` pacing without creating a `requested_at IS NULL` 15 s
    /// retry storm, `kind:460` unqueues every still-owned ref (including
    /// uncounted burst refs), and confirmed refused rows are deleted from
    /// `device_group_messages` once `message_id` matches.
    pub(crate) fn device_group_message_send_failed(
        &mut self,
        group_id: &GroupId,
        app_event_id: &str,
        message_id: &MessageId,
    ) -> Result<(), AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let Some((recorded_message_id_hex, kind)) = self
            .app
            .account_storage(&self.state.label)?
            .app_storage()
            .device_group_message_info_by_event(&group_id_hex, app_event_id)?
        else {
            return Ok(());
        };
        let expected_message_id_hex = hex::encode(message_id.as_slice());
        if recorded_message_id_hex
            .as_deref()
            .is_some_and(|recorded| recorded != expected_message_id_hex)
        {
            return Ok(());
        }
        match kind {
            KIND_ACCOUNT_PQ_SEED => {
                // Keep `begin_send`'s exponential `Repeat` backoff (60 s ->
                // 4x -> 24 h) armed on relay refusal instead of clearing it to
                // a 15 s loop, and delete the refused send's row.
                self.warn_delete_device_group_message_by_event(group_id, app_event_id);
                Ok(())
            }
            KIND_PRIVATE_KEY_PACKAGE_REQUEST => {
                // Keep base `requested_at` pacing on delayed relay refusal
                // (setting `requested_at = NULL` would trigger
                // `device_group_work_owed` every 15 s; full refusal backoff is
                // tracked separately), and delete the refused send's row.
                self.warn_delete_device_group_message_by_event(group_id, app_event_id);
                Ok(())
            }
            KIND_PRIVATE_KEY_PACKAGE_HAND_OFF => {
                self.private_key_package_hand_off_send_failed(group_id, app_event_id)
            }
            _ => Ok(()),
        }
    }

    /// Dispatch own device-group sends parked in `MessageState::ConvergenceDeferred`
    /// after a branch switch (`SupersededByBranchSelection`). Lost-fork own
    /// application sends stay parked rather than emitting `AppMessageInvalidated`
    /// until anchor retirement, so inspecting them here lets owning features
    /// recover immediately without double-firing on subsequent invalidations.
    /// Storage failures propagate so projection retries without recording the
    /// failed message in `handled_parked_device_group_withdrawals`.
    fn withdraw_parked_own_device_group_messages(
        &mut self,
        group_id: &GroupId,
    ) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?;
        let parked_own_ids: Vec<MessageId> = storage
            .list_messages_in_states(group_id, &[MessageState::ConvergenceDeferred], EpochId(0))?
            .into_iter()
            .filter(|record| {
                StoredMessagePayload::decode(&record.payload)
                    .is_ok_and(|payload| payload.own_application_stamp().is_some())
            })
            .map(|record| record.id)
            .collect();
        let active_parked: HashSet<MessageId> = parked_own_ids.iter().cloned().collect();
        // Prune previously tracked entries that were re-selected back onto the
        // winning branch (`Processed`) or purged (`NotFound`), so a genuinely
        // new withdrawal after re-selection still dispatches while retired
        // (`Invalidated`) entries stay suppressed until `AppMessageInvalidated`.
        for tracked_id in self
            .handled_parked_device_group_withdrawals
            .tracked_for_group(group_id)
        {
            if active_parked.contains(&tracked_id) {
                continue;
            }
            let reselected_or_gone = match storage.get_message(&tracked_id) {
                Ok(record) => record.state == MessageState::Processed,
                Err(StorageError::NotFound) => true,
                Err(_) => false,
            };
            if reselected_or_gone {
                self.handled_parked_device_group_withdrawals
                    .remove(group_id, &tracked_id);
            }
        }
        for message_id in parked_own_ids {
            if self
                .handled_parked_device_group_withdrawals
                .contains(group_id, &message_id)
            {
                continue;
            }
            if self.dispatch_device_group_message_withdrawn(group_id, &message_id, false, true)? {
                self.handled_parked_device_group_withdrawals.insert_parked(
                    group_id.clone(),
                    message_id,
                    &active_parked,
                );
            }
        }
        Ok(())
    }

    /// Prove that `message_id` in `group_id` was authored by this device via
    /// its stored `cgka_messages` own-application convergence stamp.
    fn is_own_device_group_send(
        &self,
        group_id: &GroupId,
        message_id: &MessageId,
    ) -> Result<bool, AppError> {
        match self
            .app
            .account_storage(&self.state.label)?
            .get_message(message_id)
        {
            Ok(record) => Ok(record.group_id == *group_id
                && StoredMessagePayload::decode(&record.payload)
                    .is_ok_and(|payload| payload.own_application_stamp().is_some())),
            Err(StorageError::NotFound) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn dispatch_device_group_message_withdrawn(
        &mut self,
        group_id: &GroupId,
        message_id: &MessageId,
        allow_unrecorded: bool,
        parked_only: bool,
    ) -> Result<bool, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let message_id_hex = hex::encode(message_id.as_slice());
        let info = self
            .app
            .account_storage(&self.state.label)?
            .app_storage()
            .device_group_message_info(&group_id_hex, &message_id_hex)?;
        match info {
            Some((_, kind @ (KIND_SMALL_STATE_UPDATE | KIND_SMALL_STATE_BROADCAST_REQUEST)))
                if !parked_only =>
            {
                match self.small_state_message_withdrawn(group_id, kind) {
                    Ok(()) => Ok(true),
                    Err(AppError::DeviceGroupRefused(_)) => Ok(false),
                    Err(error) => {
                        tracing::warn!(
                            target: TRACE_TARGET,
                            method = "device_group_message_withdrawn",
                            error_kind = error.privacy_safe_kind(),
                            "a withdrawn small-state message was not handled"
                        );
                        Err(error)
                    }
                }
            }
            Some((_, KIND_LINK_CHAT_INVENTORY)) if !parked_only => {
                self.repeat_withdrawn_link_chat_reports(group_id);
                Ok(true)
            }
            Some((_, KIND_HISTORY_DELIVERY)) => {
                self.history_delivery_withdrawn(group_id, message_id)?;
                Ok(true)
            }
            Some((app_event_id, KIND_ACCOUNT_PQ_SEED)) => {
                if self.is_own_device_group_send(group_id, message_id)?
                    && self.account_pq_seed.seed_withdrawn(group_id, &app_event_id)
                {
                    self.device_group_work_changed = true;
                    self.maintenance_due_dirty_from_client = true;
                }
                Ok(true)
            }
            Some((app_event_id, KIND_PRIVATE_KEY_PACKAGE_REQUEST)) => {
                if self.is_own_device_group_send(group_id, message_id)? {
                    self.private_key_package_request_withdrawn(group_id, &app_event_id)?;
                }
                Ok(true)
            }
            Some((app_event_id, KIND_PRIVATE_KEY_PACKAGE_HAND_OFF)) => {
                if self.is_own_device_group_send(group_id, message_id)? {
                    self.private_key_package_hand_off_withdrawn(group_id, &app_event_id)?;
                }
                Ok(true)
            }
            Some(_) => Ok(!parked_only),
            None if allow_unrecorded => {
                if let Err(error) = self.unrecorded_device_group_message_withdrawn(group_id) {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "device_group_message_withdrawn",
                        error_kind = error.privacy_safe_kind(),
                        "an unrecorded withdrawn device-group message was not handled"
                    );
                }
                Ok(false)
            }
            None => Ok(false),
        }
    }

    /// Fill in the transport ids that this device's recorded
    /// device-group sends became, from one drain's effects: published,
    /// unresolved or failed. Best effort: a send whose id is never filled in
    /// is not handed on if withdrawn.
    pub(crate) fn note_device_group_sent_ids(
        &self,
        effects: &marmot_session::AccountDeviceEffects,
    ) {
        let sent_id = |group: &GroupId, event: &str, id: &cgka_traits::MessageId| {
            (
                hex::encode(group.as_slice()),
                event.to_owned(),
                hex::encode(id.as_slice()),
            )
        };
        let sent: Vec<_> = effects
            .published_app_messages
            .iter()
            .map(|m| sent_id(&m.group_id, &m.app_event_id, &m.message_id))
            .chain(
                effects
                    .unresolved_app_messages
                    .iter()
                    .map(|m| sent_id(&m.group_id, &m.app_event_id, &m.message_id)),
            )
            // One that reached no one is never withdrawn; filling it in keeps
            // later drains from looking for it.
            .chain(
                effects
                    .failed_app_messages
                    .iter()
                    .map(|m| sent_id(&m.group_id, &m.app_event_id, &m.message_id)),
            )
            .collect();
        if sent.is_empty() {
            return;
        }
        if let Err(error) = self
            .app
            .account_storage(&self.state.label)
            .and_then(|storage| Ok(storage.app_storage().note_device_group_message_ids(&sent)?))
        {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "note_device_group_sent_ids",
                error_kind = error.privacy_safe_kind(),
                "device-group message ids were not recorded"
            );
        }
    }

    /// Record the kind of a device-group message this device sent or read.
    fn record_device_group_message(
        &self,
        group_id: &GroupId,
        app_event_id: &str,
        message_id: Option<&MessageId>,
        kind: u64,
    ) -> Result<(), AppError> {
        let message_id_hex = message_id.map(|message_id| hex::encode(message_id.as_slice()));
        self.app
            .account_storage(&self.state.label)?
            .app_storage()
            .record_device_group_message(
                &hex::encode(group_id.as_slice()),
                app_event_id,
                message_id_hex.as_deref(),
                kind,
                self.wall_now_seconds(),
            )?;
        Ok(())
    }

    pub(crate) fn delete_unidentified_device_group_message_by_event(
        &self,
        group_id: &GroupId,
        app_event_id: &str,
    ) -> Result<(), AppError> {
        self.app
            .account_storage(&self.state.label)?
            .app_storage()
            .delete_unidentified_device_group_message_by_event(
                &hex::encode(group_id.as_slice()),
                app_event_id,
            )?;
        Ok(())
    }

    pub(crate) fn delete_device_group_message_by_event(
        &self,
        group_id: &GroupId,
        app_event_id: &str,
    ) -> Result<(), AppError> {
        self.app
            .account_storage(&self.state.label)?
            .app_storage()
            .delete_device_group_message_by_event(
                &hex::encode(group_id.as_slice()),
                app_event_id,
            )?;
        Ok(())
    }

    pub(crate) fn warn_delete_device_group_message_by_event(
        &self,
        group_id: &GroupId,
        app_event_id: &str,
    ) {
        if let Err(error) = self.delete_device_group_message_by_event(group_id, app_event_id) {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "delete_device_group_message_by_event",
                error_kind = error.privacy_safe_kind(),
                "could not delete refused device_group_messages row"
            );
        }
    }
}

/// Whether a feature acts on a withdrawn own send of `kind`.
///
/// `478`, `459`, and `460` are recorded on send only (never on receive) so
/// inbound or unrecorded withdrawals cannot clear local outbound lockouts.
fn send_withdrawal_handled(kind: u64) -> bool {
    receive_withdrawal_handled(kind)
        || matches!(
            kind,
            KIND_ACCOUNT_PQ_SEED
                | KIND_PRIVATE_KEY_PACKAGE_REQUEST
                | KIND_PRIVATE_KEY_PACKAGE_HAND_OFF
        )
}

/// Whether `error` is a local storage error (app storage, SQLite, or engine
/// storage) rather than a refusal or payload/protocol rejection.
fn is_storage_error(error: &AppError) -> bool {
    matches!(error, AppError::Storage(_) | AppError::Sqlite(_))
        || matches!(
            error.as_engine_error(),
            Some(
                cgka_traits::error::EngineError::Storage(_)
                    | cgka_traits::error::EngineError::Peeler(
                        cgka_traits::error::PeelerError::Storage(_)
                    )
            )
        )
}

/// Whether a feature acts on a withdrawn received message of `kind`.
fn receive_withdrawal_handled(kind: u64) -> bool {
    matches!(
        kind,
        KIND_LINK_CHAT_INVENTORY
            | KIND_HISTORY_DELIVERY
            | KIND_SMALL_STATE_UPDATE
            | KIND_SMALL_STATE_BROADCAST_REQUEST
    )
}

#[cfg(test)]
mod parked_withdrawal_dedup_tests {
    use super::*;

    #[test]
    fn active_parked_withdrawals_are_never_evicted_and_reselected_ones_can_redispatch() {
        let group = GroupId::new(vec![0xAA; 32]);
        let mut tracker = WithdrawnDeviceGroupMessages::default();
        let active: HashSet<MessageId> = (0..(MAX_HANDLED_PARKED_WITHDRAWALS + 4))
            .map(|i| MessageId::new((i as u64).to_be_bytes().to_vec()))
            .collect();

        // Seed a stale (retired) entry first, then exceed the cap with active
        // parked entries: the stale entry is reclaimed while every actively
        // parked entry remains deduplicated.
        let stale = MessageId::new(vec![0xFF; 8]);
        tracker.insert_parked(group.clone(), stale.clone(), &HashSet::new());
        for i in 0..(MAX_HANDLED_PARKED_WITHDRAWALS + 4) {
            let id = MessageId::new((i as u64).to_be_bytes().to_vec());
            tracker.insert_parked(group.clone(), id, &active);
        }

        assert!(
            !tracker.contains(&group, &stale),
            "stale non-parked entry must be evicted when over capacity"
        );
        for id in &active {
            assert!(
                tracker.contains(&group, id),
                "actively parked entry must never be evicted while still ConvergenceDeferred"
            );
        }

        // Removing a re-selected entry allows a genuinely new later withdrawal
        // to dispatch again.
        let reselected = MessageId::new(0u64.to_be_bytes().to_vec());
        assert!(tracker.remove(&group, &reselected));
        assert!(!tracker.contains(&group, &reselected));
    }
}
