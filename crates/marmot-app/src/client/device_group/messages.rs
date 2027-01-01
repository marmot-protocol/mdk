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
//!   [`withdrawal_handled`] is recorded with its kind when this device sends
//!   or reads it. A feature adds its kinds to both. Records go after a week
//!   or past 4,096, so a feature also says what a withdrawn message of no
//!   recorded kind owes it.

use std::collections::BTreeSet;

use cgka_traits::app_components::{DeviceRosterV1, DeviceSlotId, DeviceTagClaim};
use cgka_traits::app_event::MarmotAppEvent;
use cgka_traits::engine::{GroupEvent, SendIntent};
use cgka_traits::storage::MaintenanceStorage as _;
use cgka_traits::{EpochId, EpochPin, GroupId, MessageId};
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
    /// logged and dropped. An error checking or keeping a sibling Welcome, or
    /// a non-refusal history-delivery error, fails the event's projection and is
    /// retried, as any failed projection write is.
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
            // Discard any unconsumed stashed/stored `kind 479` recovery
            // Welcome carried by this withdrawn device-group message without
            // mutating chat state, active grant, or its private KeyPackage
            // (`marmot#574`).
            let message_id_hex = hex::encode(message_id.as_slice());
            let app_storage = self.app.account_storage(&self.state.label)?.app_storage();
            let _ = app_storage.delete_stashed_sibling_recovery_welcome(&message_id_hex);
            let _ = app_storage.delete_held_ratchet_tree_welcome(&message_id_hex);
            let _ = self
                .runtime
                .discard_withdrawn_sibling_recovery_welcome_carrier(message_id);
            self.device_group_message_withdrawn(group_id, message_id);
            return Ok(());
        }
        if let GroupEvent::GroupStateInvalidated { group_id, .. } = event {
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
        // again, as for 461.
        if matches!(
            message.kind,
            KIND_LINK_CHAT_INVENTORY | KIND_HISTORY_DELIVERY
        ) && let Err(error) = &result
            && !matches!(error, AppError::DeviceGroupRefused(_))
        {
            return result;
        }
        let result = result.and_then(|()| {
            if withdrawal_handled(message.kind) {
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
        let kind = event.kind;
        let payload = event
            .encode()
            .map_err(|error| AppError::InvalidAppMessagePayload(error.to_string()))?;
        // The engine refuses a pinned send while this device's own commit
        // resolves (`outbound_queue_reason`). Refuse it here first, so that
        // each retry until then writes no record.
        if let Some(pin) = expected_epoch
            && self
                .runtime
                .epoch_state(group_id)
                .is_some_and(|state| state.is_resolving_local_publish())
        {
            return Err(AppError::Session(marmot_session::SessionError::Engine(
                cgka_traits::error::EngineError::AppMessageEpochUnsettled {
                    expected: pin.epoch,
                },
            )));
        }
        // Recorded before the send: the message it becomes is filled in from
        // the effects of whichever drain publishes it.
        if withdrawal_handled(kind) {
            self.record_device_group_message(group_id, &event.id, None, kind)?;
        }
        let effects = self
            .runtime
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload,
                expected_epoch,
                only_to_members: None,
            })
            .await?;
        let reached = !effects
            .failed_app_messages
            .iter()
            .any(|failed| failed.group_id == *group_id && failed.app_event_id == event.id);
        let observed = self.observe_drained_session_events(&effects).await;
        // This message's terminal failure is also the drain's publish error;
        // the caller undoes its marks instead of failing.
        if !reached {
            return Ok(false);
        }
        observed?;
        Ok(true)
    }

    /// Hand a device-group message that branch selection withdrew to the
    /// feature that owns its kind, when this device recorded sending or
    /// reading it. One with no record may be of any kind, its record gone, so
    /// small state is owed as for both of its kinds. A failure waits for that
    /// feature's own repair: small state broadcasts again at least daily.
    pub(crate) fn device_group_message_withdrawn(
        &mut self,
        group_id: &GroupId,
        message_id: &MessageId,
    ) {
        let result = self
            .app
            .account_storage(&self.state.label)
            .and_then(|storage| {
                Ok(storage.app_storage().device_group_message_kind(
                    &hex::encode(group_id.as_slice()),
                    &hex::encode(message_id.as_slice()),
                )?)
            })
            .and_then(|kind| match kind {
                Some(kind @ (KIND_SMALL_STATE_UPDATE | KIND_SMALL_STATE_BROADCAST_REQUEST)) => {
                    self.small_state_message_withdrawn(group_id, kind)
                }
                Some(KIND_LINK_CHAT_INVENTORY) => {
                    self.repeat_withdrawn_link_chat_reports(group_id);
                    Ok(())
                }
                Some(KIND_HISTORY_DELIVERY) => {
                    self.history_delivery_withdrawn(group_id, message_id)
                }
                Some(_) => Ok(()),
                None => self.unrecorded_device_group_message_withdrawn(group_id),
            });
        if let Err(error) = result {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "device_group_message_withdrawn",
                error_kind = error.privacy_safe_kind(),
                "a withdrawn device-group message was not handled"
            );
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
            // One that reached no one is never withdrawn; filling it in only
            // keeps later drains from looking for it.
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
        let noted = self
            .app
            .account_storage(&self.state.label)
            .and_then(|storage| Ok(storage.app_storage().note_device_group_message_ids(&sent)?));
        if let Err(error) = noted {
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
}

/// Whether a feature acts on a withdrawn message of `kind`: those are
/// recorded when sent or read, and [`AppClient::device_group_message_withdrawn`]
/// hands each to its feature.
fn withdrawal_handled(kind: u64) -> bool {
    matches!(
        kind,
        KIND_LINK_CHAT_INVENTORY
            | KIND_HISTORY_DELIVERY
            | KIND_SMALL_STATE_UPDATE
            | KIND_SMALL_STATE_BROADCAST_REQUEST
    )
}
