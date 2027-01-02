//! Outbound Welcomes: what this device still owes the members it added, as the
//! stored rows say.
//!
//! An Add or a new group stores its Welcomes unsealed (mdk#3498). The session seals
//! them and binds the sealed messages here. A Welcome is owed once its commit is
//! canonical, until it is delivered, withdrawn or expired, or its commit loses.
//!
//! Staging a Welcome, and promoting or retiring it together with its commit, is in
//! `message_processor/store.rs`. This module never writes group state, only the
//! Welcome's own row, its fanout and the custody of its ratchet tree blob, so a
//! Welcome can be withdrawn or expire before its group is hydrated. A sibling's
//! Welcome is no transport message; `own_account_devices.rs` owns those.

use std::collections::{HashMap, HashSet};

use cgka_traits::OutboundFanout;
use cgka_traits::engine::SealedWelcome;
use cgka_traits::error::EngineError;
use cgka_traits::message::{
    MessageRecord, MessageState, StoredMessagePayload, UnsealedWelcomeOrigin, WelcomeExpiry,
};
use cgka_traits::ratchet_tree_reference::{OutboundRatchetTreeBlobState, PendingRatchetTreeRef};
use cgka_traits::storage::{OpenMlsContentFilter, StorageError, StorageProvider};
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};

use crate::engine::Engine;

/// Unsealed owed Welcome paired with any unreleased external ratchet-tree
/// reference attached when its Commit was staged.
pub type UnsealedOwedWelcome = (
    cgka_traits::engine::OutboundWelcome,
    Option<PendingRatchetTreeRef>,
);

const TRACKED_WELCOME_STATES: &[MessageState] = &[
    MessageState::Sent,
    MessageState::Processed,
    MessageState::Failed,
];

struct StoredWelcomeBatch {
    records: HashMap<MessageId, (MessageRecord, Option<StoredMessagePayload>)>,
    origins: HashMap<MessageId, MessageRecord>,
}

impl StoredWelcomeBatch {
    fn origin_state(
        &self,
        group: &GroupId,
        payload: Option<&StoredMessagePayload>,
    ) -> MessageState {
        let origin = match payload {
            Some(StoredMessagePayload::OutboundWelcome {
                origin_commit_id: Some(origin),
                ..
            })
            | Some(StoredMessagePayload::UnsealedWelcome {
                origin: UnsealedWelcomeOrigin::ConfirmedCommit(origin),
                ..
            }) => origin,
            _ => return MessageState::Processed,
        };
        welcome_origin_state_from_record(group, self.origins.get(origin))
    }
}

fn welcome_origin_state_from_record(
    group: &GroupId,
    record: Option<&MessageRecord>,
) -> MessageState {
    match record {
        Some(record) if record.group_id != *group => MessageState::Failed,
        Some(record) => record.state,
        None => MessageState::Sent,
    }
}

/// Retained Welcome obligations and the IDs needed to reconcile their projections.
#[derive(Debug, Default)]
pub struct WelcomeDeliveryIndex {
    /// Delivery-aware Welcomes still awaiting acknowledgement.
    pub outstanding: Vec<(GroupId, TransportMessage)>,
    /// Delivery-aware and staged Welcome IDs, including completed and canceled ones.
    pub tracked_ids: Vec<MessageId>,
}

/// The Welcomes [`Engine::unrecorded_welcome_expiries`] found, and the groups
/// it could not read now.
#[derive(Debug, Default)]
pub struct UnrecordedWelcomeExpiries {
    pub ids: Vec<MessageId>,
    pub unread_groups: Vec<GroupId>,
}

/// Owed Welcomes and staged Welcome ids from one pass over the message store.
#[derive(Debug, Default)]
pub struct OutboundWelcomeWork {
    /// Delivery-aware Welcomes still awaiting acknowledgement, as
    /// [`Engine::outstanding_sent_welcomes`] lists them.
    pub owed: Vec<(GroupId, TransportMessage)>,
    /// Welcomes waiting for a Commit: staged with an unconfirmed one, or
    /// holding while their retained origin is temporarily unavailable.
    pub staged: Vec<MessageId>,
    /// Groups not read because they are not live or their rows could not be
    /// read. [`Engine::outbound_welcome_work_in`] can retry one group.
    pub unread_groups: Vec<GroupId>,
}

enum WelcomeScan {
    Strict,
    RetryUnread,
}

/// Where one retained outbound Welcome stands for delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboundWelcomeStatus {
    /// Not deliverable yet: its Commit is unconfirmed or unavailable, or its
    /// group is not live (unhydrated or quarantined).
    Waiting,
    /// Owed and deliverable now.
    Owed {
        group_id: GroupId,
        message: TransportMessage,
    },
    /// Its delivery deadline has passed undelivered, so nothing may publish
    /// it, but it is not marked expired yet ([`Engine::expire_sent_welcome`]):
    /// an acknowledgement already received may still deliver it. A clock set
    /// back before the deadline reads it as before.
    PastDeadline,
    /// Nothing is left to send, for the reason given.
    Settled(WelcomeSettlement),
}

/// Why an outbound Welcome has nothing left to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WelcomeSettlement {
    /// It met its delivery policy.
    Delivered,
    /// It was withdrawn, or retired with its staged commit when that commit
    /// was rolled back.
    Withdrawn,
    /// Its commit lost to another branch, whether or not convergence has
    /// retired its row yet.
    CommitSuperseded,
    /// It was marked expired ([`Engine::expire_sent_welcome`]): its delivery
    /// deadline passed undelivered while its commit was canonical or still
    /// pending. No clock value changes that.
    Expired,
    /// No retained delivery-aware Welcome has this id.
    Untracked,
}

/// What the sender's audit reads of one retained outbound Welcome, staged or
/// not, in any state. It holds no Welcome bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundWelcomeAuditFacts {
    pub group_id: GroupId,
    /// The Welcome's transport message id.
    pub id: MessageId,
    /// The transport that wrapped it.
    pub source: cgka_traits::transport::TransportSource,
    pub recipient: MemberId,
    /// The commit it was staged with; a founding Welcome has none.
    pub origin_commit_id: Option<MessageId>,
    /// The transport event of the KeyPackage it answers, when recorded.
    pub key_package_event_id: Option<MessageId>,
    pub state: MessageState,
}

/// What [`Engine::withdraw_sent_welcome`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WelcomeWithdrawal {
    /// The Welcome was still owed, or staged with its commit, and is now
    /// withdrawn: nothing publishes it again.
    Withdrawn,
    /// The Welcome already met its delivery policy; there is nothing to stop.
    AlreadyDelivered,
    /// The Welcome was already withdrawn, or retired with its staged commit.
    AlreadyWithdrawn,
}

impl<S: StorageProvider> Engine<S> {
    /// Replace each unsealed Welcome row with the sealed shape its origin names,
    /// keyed by the sealed transport id, and write `fanout` in the same
    /// transaction. Binding a pending commit's Welcomes together with its first
    /// fanout write means a restart sees either unsealed rows and no fanout, or
    /// both.
    pub fn bind_sealed_welcomes(
        &mut self,
        sealed: &[SealedWelcome],
        fanout: Option<&OutboundFanout>,
    ) -> Result<(), EngineError> {
        self.bind_sealed_ratchet_tree_welcomes(sealed, &[], fanout)
    }

    /// Read persisted opaque PoW re-wrap material for a retained outbound
    /// Welcome `id`, if stored.
    pub fn outbound_welcome_rewrap_material(
        &self,
        id: &MessageId,
    ) -> Result<Option<Vec<u8>>, EngineError> {
        let Some(record) = self.message_if_stored(id)? else {
            return Ok(None);
        };
        let payload = Self::decode_stored_payload(&record)?;
        Ok(payload.welcome_rewrap_material().map(<[u8]>::to_vec))
    }

    /// Replace unsealed Welcome rows with their sealed messages, writing
    /// `fanout` and releasing each external-tree delivery in `sealed`, and no
    /// other, in the same transaction. `releases` names, by its `local_id`,
    /// when each was sealed and the deadline its reference carries (`R8`), so the final deadline-bearing wrapper and custody
    /// deadline are durable before the first Welcome publish attempt.
    pub fn bind_sealed_ratchet_tree_welcomes(
        &mut self,
        sealed: &[SealedWelcome],
        releases: &[(MessageId, u64, u64)],
        fanout: Option<&OutboundFanout>,
    ) -> Result<(), EngineError> {
        let mut transport_ids = HashSet::with_capacity(sealed.len());
        if !sealed
            .iter()
            .all(|entry| transport_ids.insert(&entry.message.id))
        {
            return Err(EngineError::Backend(
                "sealed Welcomes share a transport id".into(),
            ));
        }
        if let Some(group_id) = fanout.and_then(OutboundFanout::group_id) {
            self.ensure_group_live(group_id)?;
        }
        let bound = self.storage.with_transaction(|storage| {
            let mut bound = Vec::with_capacity(sealed.len());
            for entry in sealed {
                let record = storage.get_message(&entry.local_id)?;
                self.ensure_group_live(&record.group_id)?;
                let payload = StoredMessagePayload::decode(&record.payload)
                    .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
                let StoredMessagePayload::UnsealedWelcome {
                    welcome,
                    origin,
                    key_package_ref,
                    deliver_until,
                    key_package_event_id,
                    ratchet_tree_pending,
                    ..
                } = payload
                else {
                    return Err(EngineError::InvalidWelcome);
                };
                if matches!(
                    origin,
                    UnsealedWelcomeOrigin::Founding | UnsealedWelcomeOrigin::ConfirmedCommit(_)
                ) && record.state != MessageState::Sent
                {
                    return Err(EngineError::InvalidWelcome);
                }
                if !matches!(
                    &entry.message.envelope,
                    TransportEnvelope::Welcome { recipient } if *recipient == welcome.recipient
                ) {
                    return Err(EngineError::Backend(
                        "sealed Welcome does not match its recipient".into(),
                    ));
                }
                let ratchet_tree_blob_sha256 = ratchet_tree_pending
                    .as_ref()
                    .map(|pending| pending.blob_sha256);
                if let Some(blob_sha256) = ratchet_tree_blob_sha256 {
                    let Some(&(_, released_at, available_until)) =
                        releases.iter().find(|(id, _, _)| *id == entry.local_id)
                    else {
                        return Err(EngineError::Backend(
                            "external ratchet_tree Welcome cannot bind without its release".into(),
                        ));
                    };
                    // A custody row is keyed as its Add keyed it: by the
                    // KeyPackage's event, else by its reference.
                    let key_package = key_package_event_id
                        .clone()
                        .or_else(|| key_package_ref.clone().map(MessageId::new))
                        .ok_or(EngineError::InvalidWelcome)?;
                    storage.release_ratchet_tree_delivery(
                        &blob_sha256,
                        &key_package,
                        released_at,
                        available_until,
                    )?;
                }
                let message = entry.message.clone();
                let sealed_payload = match &origin {
                    UnsealedWelcomeOrigin::StagedCommit(commit_id) => {
                        StoredMessagePayload::staged_invite_welcome(
                            message,
                            commit_id.clone(),
                            key_package_ref,
                            deliver_until,
                        )
                        .with_key_package_event_id(key_package_event_id)
                        .with_ratchet_tree_blob_sha256(ratchet_tree_blob_sha256)
                        .with_rewrap_material(entry.rewrap_material.clone())
                    }
                    UnsealedWelcomeOrigin::ConfirmedCommit(commit_id) => {
                        StoredMessagePayload::outbound_welcome(
                            message,
                            Some(commit_id.clone()),
                            key_package_ref,
                            deliver_until,
                        )
                        .with_key_package_event_id(key_package_event_id)
                        .with_ratchet_tree_blob_sha256(ratchet_tree_blob_sha256)
                        .with_rewrap_material(entry.rewrap_material.clone())
                    }
                    UnsealedWelcomeOrigin::Founding => StoredMessagePayload::outbound_welcome(
                        message,
                        None,
                        key_package_ref,
                        deliver_until,
                    )
                    .with_key_package_event_id(key_package_event_id)
                    .with_ratchet_tree_blob_sha256(ratchet_tree_blob_sha256)
                    .with_rewrap_material(entry.rewrap_material.clone()),
                    UnsealedWelcomeOrigin::LegacyCreate => {
                        StoredMessagePayload::raw_transport(message)
                    }
                };
                storage.put_message(&MessageRecord {
                    id: entry.message.id.clone(),
                    group_id: record.group_id.clone(),
                    epoch: record.epoch,
                    state: record.state,
                    payload: sealed_payload
                        .encode()
                        .map_err(|error| EngineError::Serialize(format!("{error:?}")))?,
                    deferred_peel: None,
                })?;
                storage.delete_message(&entry.local_id)?;
                bound.push((record, origin));
            }
            if let Some(fanout) = fanout {
                storage.put_outbound_fanout(fanout)?;
            }
            Ok::<_, EngineError>(bound)
        })?;
        // The sealed id is the transport id the audit trail and dedup know
        // this Welcome by from here on.
        for (entry, (record, origin)) in sealed.iter().zip(bound) {
            self.sent_message_ids.insert(entry.message.id.clone());
            let reason = match origin {
                UnsealedWelcomeOrigin::Founding => "founding_welcome_persisted",
                UnsealedWelcomeOrigin::ConfirmedCommit(_)
                | UnsealedWelcomeOrigin::StagedCommit(_)
                | UnsealedWelcomeOrigin::LegacyCreate => "persist",
            };
            self.audit_group(
                &record.group_id,
                crate::audit_helpers::message_state_transition_event(
                    hex::encode(entry.message.id.as_slice()),
                    None,
                    record.state,
                    Some(record.epoch),
                    reason,
                ),
            );
        }
        Ok(())
    }

    fn collect_evolution_welcomes<T>(
        &self,
        group_id: &GroupId,
        source_epoch: EpochId,
        select: impl Fn(StoredMessagePayload) -> Result<Option<T>, EngineError>,
    ) -> Result<Vec<T>, EngineError> {
        let mut welcomes = Vec::new();
        for record in self.storage.list_openmls_messages_in_states(
            group_id,
            &[MessageState::Sent],
            source_epoch,
            OpenMlsContentFilter::NoOpenMlsMessage,
        )? {
            if record.epoch != source_epoch {
                continue;
            }
            let payload = StoredMessagePayload::decode(&record.payload)
                .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
            if let Some(welcome) = select(payload)? {
                welcomes.push(welcome);
            }
        }
        Ok(welcomes)
    }

    /// Load the current source epoch's unsealed Welcomes staged with the
    /// immutable commit being resumed. Binding writes their sealed rows with
    /// the commit's first fanout, which hydration restores first, so a sealed
    /// staged Welcome here means a build before sealing moved to the session
    /// stopped between sealing and freezing: refused, so the restore
    /// quarantines the group.
    pub(crate) fn unsealed_welcomes_for_evolution(
        &self,
        group_id: &GroupId,
        source_epoch: EpochId,
        origin_commit_id: &MessageId,
    ) -> Result<Vec<cgka_traits::engine::OutboundWelcome>, EngineError> {
        self.collect_evolution_welcomes(group_id, source_epoch, |payload| match payload {
            StoredMessagePayload::UnsealedWelcome {
                welcome,
                origin: UnsealedWelcomeOrigin::StagedCommit(origin),
                ..
            } if origin == *origin_commit_id => Ok(Some(welcome)),
            StoredMessagePayload::StagedInviteWelcome {
                origin_commit_id: origin,
                ..
            } if origin == *origin_commit_id => Err(EngineError::Backend(
                "recovery Welcomes sealed before upgrade without a fanout".into(),
            )),
            _ => Ok(None),
        })
    }

    /// Return the stored outbound welcome for `id` along with its group.
    ///
    /// Founding Welcomes are persisted at canonical creation and invite
    /// Welcomes are promoted when their Add commit confirms, both as
    /// delivery-aware `OutboundWelcome` records. Historical `Sent`
    /// raw-transport Welcome records remain directly re-deliverable by a known
    /// id for compatibility, but are not rediscovered as outstanding after an
    /// upgrade because older versions did not persist acknowledgement
    /// completion (mdk#352).
    pub fn stored_sent_welcome(
        &self,
        id: &MessageId,
    ) -> Result<(GroupId, TransportMessage), EngineError> {
        let record = self.storage.get_message(id)?;
        self.ensure_group_live(&record.group_id)?;
        if record.state != MessageState::Sent {
            return Err(EngineError::Backend(
                "stored message is not an outbound sent record".into(),
            ));
        }
        let payload = Self::decode_stored_payload(&record)?;
        if self.welcome_origin_state(&record.group_id, &payload)? != MessageState::Processed {
            return Err(EngineError::Backend(
                "stored Welcome origin is not canonical".into(),
            ));
        }
        let message = match &payload {
            StoredMessagePayload::OutboundWelcome { message, .. } => Some(message),
            // `RawTransport` is the explicit legacy representation used before
            // delivery-aware and staged Welcome variants existed. New invite
            // paths never use it while a commit is unconfirmed.
            StoredMessagePayload::RawTransport(message) => Some(message),
            StoredMessagePayload::StagedInviteWelcome { .. }
            | StoredMessagePayload::OpenMlsWire(_)
            | StoredMessagePayload::SignedOpenMlsWire { .. }
            | StoredMessagePayload::OwnCommitWire { .. }
            | StoredMessagePayload::StagedSiblingWelcome { .. }
            | StoredMessagePayload::OutboundSiblingWelcome { .. }
            | StoredMessagePayload::StagedSiblingRecoveryWelcome { .. }
            | StoredMessagePayload::OutboundSiblingRecoveryWelcome { .. }
            | StoredMessagePayload::UnsealedWelcome { .. } => None,
        }
        .ok_or_else(|| {
            EngineError::Backend(
                "stored message is not an outbound Welcome transport record".into(),
            )
        })?;
        if !matches!(message.envelope, TransportEnvelope::Welcome { .. }) {
            return Err(EngineError::Backend(
                "stored message is not a welcome".into(),
            ));
        }
        Ok((record.group_id.clone(), message.clone()))
    }

    /// Whether `id` names a Welcome still staged with its unconfirmed invite
    /// commit (mdk#2726). Such a Welcome must not be published: it becomes
    /// deliverable only when the commit confirms and promotes it, and is
    /// retired if the commit rolls back. A missing row is not staged, so a
    /// caller publishing an artifact this engine never retained behaves as
    /// before.
    pub fn sent_welcome_awaits_commit(&self, id: &MessageId) -> Result<bool, EngineError> {
        let Some(record) = self.message_if_stored(id)? else {
            return Ok(false);
        };
        let payload = StoredMessagePayload::decode(&record.payload).ok();
        let live = self.ensure_group_live(&record.group_id).is_ok();
        let origin = self.sent_welcome_origin(&record, payload.as_ref(), live)?;
        Ok(Self::sent_welcome_awaits_commit_from_record(
            &record,
            payload.as_ref(),
            live,
            origin,
        ))
    }

    fn sent_welcome_awaits_commit_from_record(
        record: &MessageRecord,
        payload: Option<&StoredMessagePayload>,
        live: bool,
        origin: MessageState,
    ) -> bool {
        record.state == MessageState::Sent
            && (payload.is_none()
                || !live
                || origin != MessageState::Processed
                || matches!(
                    payload,
                    Some(StoredMessagePayload::StagedInviteWelcome { .. })
                ))
    }

    /// Return every retained outbound Welcome whose delivery policy has not
    /// yet been acknowledged.
    ///
    /// Founding creation and existing-group invite confirmation persist
    /// delivery-aware `OutboundWelcome` records in the same transaction that
    /// makes their group state canonical. This scan is therefore the
    /// authoritative cold-restart recovery index even if a higher-layer
    /// pending-delivery projection was not written before process termination.
    /// Historical raw `Sent` Welcome rows are deliberately excluded because
    /// their acknowledgement state is unknowable.
    pub fn outstanding_sent_welcomes(
        &self,
    ) -> Result<Vec<(GroupId, TransportMessage)>, EngineError> {
        Ok(self.scan_outbound_welcomes(WelcomeScan::Strict)?.owed)
    }

    /// [`Self::outstanding_sent_welcomes`], plus the ids of Welcomes still
    /// staged with their commits, from the same pass. A restart uses it to
    /// deliver what is owed and to watch what may become owed.
    pub fn outbound_welcome_work(&self) -> Result<OutboundWelcomeWork, EngineError> {
        self.scan_outbound_welcomes(WelcomeScan::RetryUnread)
    }

    fn scan_outbound_welcomes(
        &self,
        scan: WelcomeScan,
    ) -> Result<OutboundWelcomeWork, EngineError> {
        let mut work = OutboundWelcomeWork::default();
        for group_id in self.storage.list_groups()? {
            if self.ensure_group_live(&group_id).is_err() {
                work.unread_groups.push(group_id);
                continue;
            }
            let (owed, staged) = (work.owed.len(), work.staged.len());
            if let Err(error) = self.read_outbound_welcome_work(&group_id, &mut work) {
                if matches!(scan, WelcomeScan::Strict) {
                    return Err(error);
                }
                work.owed.truncate(owed);
                work.staged.truncate(staged);
                work.unread_groups.push(group_id);
                tracing::warn!(
                    target: "cgka_engine::outbound_welcomes",
                    method = "scan_outbound_welcomes",
                    error_kind = error.privacy_safe_kind(),
                    "group Welcome read failed"
                );
            }
        }
        Ok(work)
    }

    /// Every live group's founding Welcomes still owed and not sealed yet: a
    /// create whose session stopped, or failed to seal, before binding them.
    /// Staged and legacy-create Welcomes are left out: their Commit's first
    /// fanout binds them, or they roll back with it.
    /// The flag reports whether a live group's rows could not be read.
    pub fn unsealed_owed_welcomes(
        &self,
    ) -> Result<(Vec<cgka_traits::engine::OutboundWelcome>, bool), EngineError> {
        let (welcomes, unread) = self.unsealed_owed_welcomes_with_refs()?;
        Ok((welcomes.into_iter().map(|(w, _)| w).collect(), unread))
    }

    /// Every unsealed owed Welcome for `group_id`, paired with its optional
    /// pending external ratchet-tree reference.
    pub fn unsealed_owed_welcomes_with_refs_for_group(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<UnsealedOwedWelcome>, EngineError> {
        self.ensure_group_live(group_id)?;
        self.unsealed_owed_welcomes_with_refs_for_live_group(group_id)
    }

    fn unsealed_owed_welcomes_with_refs_for_live_group(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<UnsealedOwedWelcome>, EngineError> {
        let mut welcomes = Vec::new();
        self.visit_group_welcome_records(group_id, &[MessageState::Sent], |_, _, payload| {
            if let StoredMessagePayload::UnsealedWelcome {
                welcome,
                origin: UnsealedWelcomeOrigin::Founding | UnsealedWelcomeOrigin::ConfirmedCommit(_),
                ratchet_tree_pending,
                ..
            } = payload
            {
                welcomes.push((welcome, ratchet_tree_pending));
            }
            Ok(())
        })?;
        Ok(welcomes)
    }

    /// Every unsealed owed Welcome across all live groups, paired with its
    /// optional pending external ratchet-tree reference.
    pub fn unsealed_owed_welcomes_with_refs(
        &self,
    ) -> Result<(Vec<UnsealedOwedWelcome>, bool), EngineError> {
        let mut welcomes = Vec::new();
        let mut unread = false;
        for group_id in self.storage.list_groups()? {
            if self.ensure_group_live(&group_id).is_err() {
                continue;
            }
            match self.unsealed_owed_welcomes_with_refs_for_live_group(&group_id) {
                Ok(group_welcomes) => welcomes.extend(group_welcomes),
                Err(error) => {
                    tracing::warn!(
                        target: "cgka_engine::outbound_welcomes",
                        method = "unsealed_owed_welcomes",
                        error_kind = error.privacy_safe_kind(),
                        "group unsealed Welcome read failed"
                    );
                    unread = true;
                }
            }
        }
        Ok((welcomes, unread))
    }

    /// [`Self::outbound_welcome_work`] for one group, or `None` while the
    /// group is not live.
    pub fn outbound_welcome_work_in(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<OutboundWelcomeWork>, EngineError> {
        if self.ensure_group_live(group_id).is_err() {
            return Ok(None);
        }
        let mut work = OutboundWelcomeWork::default();
        self.read_outbound_welcome_work(group_id, &mut work)?;
        Ok(Some(work))
    }

    fn read_outbound_welcome_work(
        &self,
        group_id: &GroupId,
        work: &mut OutboundWelcomeWork,
    ) -> Result<(), EngineError> {
        self.visit_group_welcome_records(group_id, &[MessageState::Sent], |id, _, payload| {
            let origin_state = self.welcome_origin_state(group_id, &payload)?;
            match payload {
                StoredMessagePayload::OutboundWelcome { message, .. }
                    if matches!(message.envelope, TransportEnvelope::Welcome { .. }) =>
                {
                    match origin_state {
                        MessageState::Processed => work.owed.push((group_id.clone(), message)),
                        MessageState::EpochInvalidated | MessageState::Failed => {}
                        _ => work.staged.push(id),
                    }
                }
                StoredMessagePayload::StagedInviteWelcome { .. } => work.staged.push(id),
                _ => {}
            }
            Ok(())
        })
    }

    /// Where the retained outbound Welcome `id` stands for delivery at `now`.
    /// A missing row is settled: there is nothing this engine owes under it.
    /// One whose delivery deadline ([`Self::sent_welcome_deliver_until`]) is
    /// not after `now` is never published again (mdk#2628 D40, mdk#3589): it
    /// reads `PastDeadline` until it is marked, then settled as expired. A
    /// Welcome whose commit lost reads as superseded, before and after
    /// convergence retires its row, and ahead of its deadline, unless it was
    /// marked expired first.
    pub fn outbound_welcome_status(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> Result<OutboundWelcomeStatus, EngineError> {
        self.outbound_welcome_status_in(id, now, true)
    }

    /// [`Self::outbound_welcome_status`] read from the stored rows alone, for a
    /// group that is not live too: a Welcome of an unhydrated or quarantined
    /// group reads as its rows stand, staged (`Waiting`) or owed, instead of
    /// `Waiting`. For a host's view of a Welcome's delivery (mdk#1706), never
    /// for deciding whether to publish it.
    pub fn stored_outbound_welcome_status(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> Result<OutboundWelcomeStatus, EngineError> {
        self.outbound_welcome_status_in(id, now, false)
    }

    fn outbound_welcome_status_in(
        &self,
        id: &MessageId,
        now: Timestamp,
        live_group_only: bool,
    ) -> Result<OutboundWelcomeStatus, EngineError> {
        let Some(record) = self.message_if_stored(id)? else {
            return Ok(OutboundWelcomeStatus::Settled(WelcomeSettlement::Untracked));
        };
        let payload = StoredMessagePayload::decode(&record.payload).ok();
        let group_live = !live_group_only || self.ensure_group_live(&record.group_id).is_ok();
        let blob_unavailable = self.ratchet_tree_blob_unavailable(payload.as_ref(), now)?;
        Self::outbound_welcome_status_from_record(
            &record,
            payload.as_ref(),
            now,
            group_live,
            blob_unavailable,
            || match payload.as_ref() {
                Some(payload) => self.welcome_origin_state(&record.group_id, payload),
                None => Ok(MessageState::Processed),
            },
        )
    }

    fn payload_ratchet_tree_blob_sha256(payload: &StoredMessagePayload) -> Option<[u8; 32]> {
        payload.welcome_ratchet_tree_blob_sha256().or_else(|| {
            payload
                .welcome_ratchet_tree_pending()
                .map(|p| p.blob_sha256)
        })
    }

    /// Whether the tree that `payload` needs is gone, or its deadline passed.
    /// An unsealed Welcome has no deadline yet: the blob's is another
    /// delivery's, and this one gets its own when it is released.
    fn ratchet_tree_blob_unavailable(
        &self,
        payload: Option<&StoredMessagePayload>,
        now: Timestamp,
    ) -> Result<bool, EngineError> {
        let Some(sha) = payload.and_then(Self::payload_ratchet_tree_blob_sha256) else {
            return Ok(false);
        };
        let Some(blob) = self.storage.get_outbound_ratchet_tree_blob(&sha)? else {
            return Ok(true);
        };
        Ok(blob.state == OutboundRatchetTreeBlobState::Condemned
            || (payload.is_some_and(|payload| payload.welcome_ratchet_tree_pending().is_none())
                && blob.available_until.is_some_and(|until| now.0 >= until)))
    }

    /// After a Welcome was withdrawn, condemn its blob unless another delivery
    /// still needs it, also before the released ones' deadline.
    fn condemn_withdrawn_welcome_blob_in(
        storage: &S,
        group_id: &GroupId,
        blob_sha256: [u8; 32],
        now: u64,
    ) -> Result<(), EngineError> {
        let Some(blob) = storage.get_outbound_ratchet_tree_blob(&blob_sha256)? else {
            return Ok(());
        };
        if blob.state == OutboundRatchetTreeBlobState::Condemned {
            return Ok(());
        }
        for record in storage.list_openmls_messages_in_states(
            group_id,
            &[MessageState::Sent, MessageState::Processed],
            EpochId(0),
            OpenMlsContentFilter::NoOpenMlsMessage,
        )? {
            let Ok(payload) = StoredMessagePayload::decode(&record.payload) else {
                continue;
            };
            if Self::payload_ratchet_tree_blob_sha256(&payload) == Some(blob_sha256) {
                return Ok(());
            }
            match &payload {
                StoredMessagePayload::OutboundSiblingWelcome { welcome, .. } => {
                    if crate::private_key_packages::SiblingWelcome::decode(welcome)
                        .ok()
                        .and_then(|sw| sw.ratchet_tree)
                        .is_some_and(|r| r.blob_sha256 == blob_sha256)
                    {
                        return Ok(());
                    }
                }
                StoredMessagePayload::StagedSiblingWelcome {
                    origin_commit_id, ..
                } if blob.origin_commit_id.as_ref() == Some(origin_commit_id) => {
                    return Ok(());
                }
                _ => {}
            }
        }
        storage.condemn_ratchet_tree_blob(&blob_sha256, "welcome_withdrawn", true, now)?;
        Ok(())
    }

    fn outbound_welcome_status_from_record(
        record: &MessageRecord,
        payload: Option<&StoredMessagePayload>,
        now: Timestamp,
        group_live: bool,
        blob_unavailable: bool,
        origin: impl FnOnce() -> Result<MessageState, EngineError>,
    ) -> Result<OutboundWelcomeStatus, EngineError> {
        match record.state {
            MessageState::Sent => {}
            MessageState::Processed => {
                return Ok(OutboundWelcomeStatus::Settled(WelcomeSettlement::Delivered));
            }
            MessageState::Failed => {
                // An expiry mark settles it for good, whatever happens to its
                // commit later. Otherwise convergence retires an undelivered
                // Welcome with its commit when that commit loses; any other
                // retirement is a withdrawal. An origin that cannot be read
                // now is not guessed at.
                let settlement = match payload {
                    Some(payload) if payload.welcome_expiry().is_some() => {
                        WelcomeSettlement::Expired
                    }
                    Some(_) if origin()? == MessageState::EpochInvalidated => {
                        WelcomeSettlement::CommitSuperseded
                    }
                    _ => WelcomeSettlement::Withdrawn,
                };
                return Ok(OutboundWelcomeStatus::Settled(settlement));
            }
            _ => return Ok(OutboundWelcomeStatus::Settled(WelcomeSettlement::Untracked)),
        }
        // A quarantined group may recover, and an unhydrated one hydrates.
        if !group_live {
            return Ok(OutboundWelcomeStatus::Waiting);
        }
        // A `Sent` row that cannot be read may still be staged: wait.
        let Some(payload) = payload else {
            return Ok(OutboundWelcomeStatus::Waiting);
        };
        // A commit that lost settles its Welcome whatever the deadline, so an
        // expired Welcome's commit is canonical or still pending.
        let origin = origin()?;
        match origin {
            MessageState::EpochInvalidated => {
                return Ok(OutboundWelcomeStatus::Settled(
                    WelcomeSettlement::CommitSuperseded,
                ));
            }
            MessageState::Failed => {
                return Ok(OutboundWelcomeStatus::Settled(WelcomeSettlement::Withdrawn));
            }
            _ => {}
        }
        if blob_unavailable
            || crate::welcome_deadline::stored_welcome_deliver_until(payload)
                .is_some_and(|deliver_until| now >= deliver_until)
        {
            return Ok(OutboundWelcomeStatus::PastDeadline);
        }
        if origin != MessageState::Processed {
            return Ok(OutboundWelcomeStatus::Waiting);
        }
        Ok(match payload {
            StoredMessagePayload::StagedInviteWelcome { .. }
            | StoredMessagePayload::UnsealedWelcome {
                origin: UnsealedWelcomeOrigin::Founding | UnsealedWelcomeOrigin::ConfirmedCommit(_),
                ..
            } => OutboundWelcomeStatus::Waiting,
            StoredMessagePayload::OutboundWelcome { message, .. }
                if matches!(message.envelope, TransportEnvelope::Welcome { .. }) =>
            {
                OutboundWelcomeStatus::Owed {
                    group_id: record.group_id.clone(),
                    message: message.clone(),
                }
            }
            _ => OutboundWelcomeStatus::Settled(WelcomeSettlement::Untracked),
        })
    }

    /// Read stored Welcome states and deadlines in batches, without requiring
    /// live groups. Missing ids have the same `Untracked` state as the single
    /// read. Each payload is decoded once; shared origins are fetched once.
    pub fn stored_outbound_welcome_outcomes(
        &self,
        ids: &[MessageId],
        now: Timestamp,
    ) -> Result<HashMap<MessageId, (OutboundWelcomeStatus, Option<Timestamp>)>, EngineError> {
        let batch = self.stored_welcome_batch(ids)?;
        let mut outcomes = HashMap::with_capacity(ids.len());
        for id in ids {
            let Some((record, payload)) = batch.records.get(id) else {
                outcomes.insert(
                    id.clone(),
                    (
                        OutboundWelcomeStatus::Settled(WelcomeSettlement::Untracked),
                        None,
                    ),
                );
                continue;
            };
            let deadline = payload
                .as_ref()
                .and_then(crate::welcome_deadline::stored_welcome_deliver_until);
            let blob_unavailable = self.ratchet_tree_blob_unavailable(payload.as_ref(), now)?;
            let status = Self::outbound_welcome_status_from_record(
                record,
                payload.as_ref(),
                now,
                true,
                blob_unavailable,
                || Ok(batch.origin_state(&record.group_id, payload.as_ref())),
            )?;
            outcomes.insert(id.clone(), (status, deadline));
        }
        Ok(outcomes)
    }

    /// Read the withdrawal and commit holds of a batch of detached Welcomes.
    /// Missing ids have neither hold, as in the single-id accessors. Group
    /// liveness still gates a `Sent` Welcome, independently of its deadline.
    pub fn sent_welcome_publish_holds(
        &self,
        ids: &[MessageId],
    ) -> Result<HashMap<MessageId, (bool, bool)>, EngineError> {
        let batch = self.stored_welcome_batch(ids)?;
        Ok(batch
            .records
            .iter()
            .map(|(id, (record, payload))| {
                let origin = batch.origin_state(&record.group_id, payload.as_ref());
                let withdrawn =
                    Self::sent_welcome_withdrawn_from_record(record, payload.as_ref(), origin);
                let waiting = Self::sent_welcome_awaits_commit_from_record(
                    record,
                    payload.as_ref(),
                    self.ensure_group_live(&record.group_id).is_ok(),
                    origin,
                );
                (id.clone(), (withdrawn, waiting))
            })
            .collect())
    }

    fn stored_welcome_batch(&self, ids: &[MessageId]) -> Result<StoredWelcomeBatch, EngineError> {
        let records = self
            .storage
            .get_messages(ids)?
            .into_iter()
            .map(|(id, record)| {
                let payload = StoredMessagePayload::decode(&record.payload).ok();
                (id, (record, payload))
            })
            .collect::<HashMap<_, _>>();
        let origins = records
            .values()
            .filter_map(|(record, payload)| {
                if !matches!(record.state, MessageState::Sent | MessageState::Failed)
                    || (record.state == MessageState::Failed
                        && payload
                            .as_ref()
                            .is_some_and(|payload| payload.welcome_expiry().is_some()))
                {
                    return None;
                }
                match payload.as_ref() {
                    Some(StoredMessagePayload::OutboundWelcome {
                        origin_commit_id: Some(id),
                        ..
                    })
                    | Some(StoredMessagePayload::UnsealedWelcome {
                        origin: UnsealedWelcomeOrigin::ConfirmedCommit(id),
                        ..
                    }) => Some(id.clone()),
                    _ => None,
                }
            })
            .collect::<HashSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let origins = self.storage.get_messages(&origins)?;
        Ok(StoredWelcomeBatch { records, origins })
    }

    /// IDs of every delivery-aware or explicitly staged outbound Welcome
    /// retained by this engine, including completed obligations.
    ///
    /// Higher layers use this to reconcile founding/invite projection rows.
    /// Staged invite ids are tracked but not outstanding, so a pre-confirmation
    /// app projection cannot expose them for delivery. Historical raw `Sent`
    /// payloads remain outside this lifecycle.
    /// Failed Welcomes remain tracked so canceled invite projections can be cleared.
    pub fn tracked_outbound_welcome_ids(&self) -> Result<Vec<MessageId>, EngineError> {
        let mut ids = Vec::new();
        self.visit_welcome_records(TRACKED_WELCOME_STATES, |_, id, _, payload| {
            if matches!(
                payload,
                StoredMessagePayload::OutboundWelcome { .. }
                    | StoredMessagePayload::StagedInviteWelcome { .. }
            ) {
                ids.push(id);
            }
            Ok(())
        })?;
        Ok(ids)
    }

    /// Read outstanding obligations and tracked IDs in one state-filtered pass.
    pub fn welcome_delivery_index(&self) -> Result<WelcomeDeliveryIndex, EngineError> {
        let mut index = WelcomeDeliveryIndex::default();
        self.visit_welcome_records(TRACKED_WELCOME_STATES, |group_id, id, state, payload| {
            let ready = state == MessageState::Sent
                && self.welcome_origin_state(group_id, &payload)? == MessageState::Processed;
            match payload {
                StoredMessagePayload::OutboundWelcome { message, .. } => {
                    index.tracked_ids.push(id);
                    if ready && matches!(message.envelope, TransportEnvelope::Welcome { .. }) {
                        index.outstanding.push((group_id.clone(), message));
                    }
                }
                StoredMessagePayload::StagedInviteWelcome { .. } => index.tracked_ids.push(id),
                _ => {}
            }
            Ok(())
        })?;
        Ok(index)
    }

    fn visit_welcome_records(
        &self,
        states: &[MessageState],
        mut visit: impl FnMut(
            &GroupId,
            MessageId,
            MessageState,
            StoredMessagePayload,
        ) -> Result<(), EngineError>,
    ) -> Result<(), EngineError> {
        for group_id in self.storage.list_groups()? {
            if self.ensure_group_live(&group_id).is_err() {
                continue;
            }
            self.visit_group_welcome_records(&group_id, states, |id, state, payload| {
                visit(&group_id, id, state, payload)
            })?;
        }
        Ok(())
    }

    /// Visit `group_id`'s rows in `states` that carry no OpenMLS message, as no
    /// Welcome payload does ([`OpenMlsContentFilter::NoOpenMlsMessage`]). Chat
    /// history is therefore never read or decoded here (mdk#4839).
    fn visit_group_welcome_records(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        mut visit: impl FnMut(MessageId, MessageState, StoredMessagePayload) -> Result<(), EngineError>,
    ) -> Result<(), EngineError> {
        for record in self.storage.list_openmls_messages_in_states(
            group_id,
            states,
            EpochId(0),
            OpenMlsContentFilter::NoOpenMlsMessage,
        )? {
            let Ok(payload) = StoredMessagePayload::decode(&record.payload) else {
                continue;
            };
            visit(record.id, record.state, payload)?;
        }
        Ok(())
    }

    /// Mark one retained outbound Welcome's independent delivery obligation
    /// complete. The canonical group lifecycle is unaffected.
    pub fn mark_sent_welcome_delivered(&self, id: &MessageId) -> Result<(), EngineError> {
        // Validate the exact retained artifact before using `Processed` as its
        // terminal delivery state.
        let _ = self.stored_sent_welcome(id)?;
        self.update_stored_message_state(id, MessageState::Processed)
    }

    /// Withdraw one retained outbound Welcome, owed or still staged with its
    /// commit, so that nothing publishes it again: its row becomes `Failed`,
    /// as a staged Welcome's does when its commit rolls back. A staged one is
    /// then never promoted when its commit confirms. A publish already in
    /// flight cannot be recalled; its later delivered mark fails, because
    /// the row is no longer `Sent`.
    ///
    /// Only delivery-aware Welcomes (invite Welcomes, and a current-profile
    /// create's founding Welcomes) can be withdrawn. A legacy-profile
    /// create's Welcome is the create's own publication, carried on its
    /// frozen fanout, so withdrawing it could not stop it.
    ///
    /// Withdrawal touches only the Welcome's own row, never group state, so
    /// it works for a group not hydrated yet: a restart must be able to stop
    /// a Welcome before hydration reaches its group.
    pub fn withdraw_sent_welcome(&self, id: &MessageId) -> Result<WelcomeWithdrawal, EngineError> {
        let record = self.storage.get_message(id)?;
        let payload = Self::decode_stored_payload(&record)?;
        let is_welcome = match &payload {
            StoredMessagePayload::OutboundWelcome { message, .. }
            | StoredMessagePayload::StagedInviteWelcome { message, .. } => {
                matches!(message.envelope, TransportEnvelope::Welcome { .. })
            }
            // Withdrawn before it was sealed: maintenance seals only `Sent`
            // rows, and a row bound anyway keeps its `Failed` state.
            StoredMessagePayload::UnsealedWelcome { .. } => true,
            StoredMessagePayload::RawTransport(_)
            | StoredMessagePayload::OpenMlsWire(_)
            | StoredMessagePayload::SignedOpenMlsWire { .. }
            | StoredMessagePayload::OwnCommitWire { .. }
            | StoredMessagePayload::StagedSiblingWelcome { .. }
            | StoredMessagePayload::OutboundSiblingWelcome { .. }
            | StoredMessagePayload::StagedSiblingRecoveryWelcome { .. }
            | StoredMessagePayload::OutboundSiblingRecoveryWelcome { .. } => false,
        };
        if !is_welcome {
            return Err(EngineError::Backend(
                "stored message is not a delivery-aware outbound Welcome".into(),
            ));
        }
        match record.state {
            MessageState::Sent => {
                let blob_sha256 = Self::payload_ratchet_tree_blob_sha256(&payload);
                let now = self.wall_clock.now().0;
                self.storage
                    .with_transaction(|storage| -> Result<(), EngineError> {
                        storage.update_message_state(id, MessageState::Failed)?;
                        if let Some(sha) = blob_sha256 {
                            Self::condemn_withdrawn_welcome_blob_in(
                                storage,
                                &record.group_id,
                                sha,
                                now,
                            )?;
                        }
                        Ok(())
                    })?;
                self.audit_group(
                    &record.group_id,
                    crate::audit_helpers::message_state_transition_event(
                        hex::encode(id.as_slice()),
                        Some(record.state),
                        MessageState::Failed,
                        Some(record.epoch),
                        "state_update",
                    ),
                );
                Ok(WelcomeWithdrawal::Withdrawn)
            }
            MessageState::Processed => Ok(WelcomeWithdrawal::AlreadyDelivered),
            MessageState::Failed => Ok(WelcomeWithdrawal::AlreadyWithdrawn),
            _ => Err(EngineError::Backend(
                "stored message is not an outbound sent record".into(),
            )),
        }
    }

    /// Mark the retained outbound Welcome `id` expired, if it is owed for
    /// delivery (an `OutboundWelcome` whose commit is canonical, or a founding
    /// one) and its delivery deadline has passed at `now` undelivered
    /// (mdk#3589). A Welcome still staged with its unconfirmed commit is never
    /// marked: that commit's resumption counts its staged Welcomes, so it
    /// stays as it is, read by the clock, until the commit confirms and
    /// promotes it (then it can be marked) or loses (then it is superseded).
    /// One write turns its row `Failed` and marks its payload expired
    /// ([`WelcomeExpiry::Recorded`] if it was never sealed and has nothing
    /// to reconcile, otherwise [`WelcomeExpiry::Unrecorded`]),
    /// so it is settled as expired from then on whatever the clock reads:
    /// nothing publishes it again, a later delivered mark is refused, and
    /// promotion never re-owes it. A host's explicit reopening, not built
    /// yet, is the one way back: the row to `Sent` with a new deadline and no
    /// mark.
    ///
    /// Returns the Welcome's mark after the call: `None` when it was not
    /// marked (not owed, not past its deadline, delivered, withdrawn, its
    /// commit lost or pending, or no such Welcome). The caller reconciles any acknowledgement it holds
    /// first, then records the expiry once and says so with
    /// [`Self::record_sent_welcome_expiry`]. Like withdrawal, this touches
    /// only the Welcome's own row, so it works before hydration.
    pub fn expire_sent_welcome(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> Result<Option<WelcomeExpiry>, EngineError> {
        let Some(mut record) = self.message_if_stored(id)? else {
            return Ok(None);
        };
        let payload = Self::decode_stored_payload(&record)?;
        if record.state == MessageState::Failed {
            return Ok(payload.welcome_expiry());
        }
        let sealed = match &payload {
            StoredMessagePayload::OutboundWelcome { message, .. }
                if matches!(message.envelope, TransportEnvelope::Welcome { .. }) =>
            {
                true
            }
            StoredMessagePayload::UnsealedWelcome {
                origin: UnsealedWelcomeOrigin::Founding | UnsealedWelcomeOrigin::ConfirmedCommit(_),
                ..
            } => false,
            _ => return Ok(None),
        };
        let past_deadline = self.ratchet_tree_blob_unavailable(Some(&payload), now)?
            || crate::welcome_deadline::stored_welcome_deliver_until(&payload)
                .is_some_and(|deliver_until| now >= deliver_until);
        if record.state != MessageState::Sent
            || self.welcome_origin_state(&record.group_id, &payload)? != MessageState::Processed
            || !past_deadline
        {
            return Ok(None);
        }
        let blob_sha256 = Self::payload_ratchet_tree_blob_sha256(&payload);
        let mark = if sealed {
            WelcomeExpiry::Unrecorded
        } else {
            WelcomeExpiry::Recorded
        };
        record.payload = payload
            .with_welcome_expiry(Some(mark))
            .encode()
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        record.state = MessageState::Failed;
        self.storage
            .with_transaction(|storage| -> Result<(), EngineError> {
                storage.put_message(&record)?;
                if let Some(sha) = blob_sha256 {
                    crate::ratchet_tree_custody::settle_blob(
                        storage,
                        &record.group_id,
                        &sha,
                        now.0,
                    )?;
                }
                Ok(())
            })?;
        if sealed {
            self.audit_group(
                &record.group_id,
                crate::audit_helpers::message_state_transition_event(
                    hex::encode(id.as_slice()),
                    Some(MessageState::Sent),
                    MessageState::Failed,
                    Some(record.epoch),
                    "state_update",
                ),
            );
        }
        Ok(Some(mark))
    }

    /// Note that the expiry of `id` ([`Self::expire_sent_welcome`]) has been
    /// recorded: its mark becomes [`WelcomeExpiry::Recorded`], so a later
    /// start records it no more. Any other row is left alone.
    pub fn record_sent_welcome_expiry(&self, id: &MessageId) -> Result<(), EngineError> {
        let Some(mut record) = self.message_if_stored(id)? else {
            return Ok(());
        };
        let payload = Self::decode_stored_payload(&record)?;
        if record.state != MessageState::Failed
            || payload.welcome_expiry() != Some(WelcomeExpiry::Unrecorded)
        {
            return Ok(());
        }
        record.payload = payload
            .with_welcome_expiry(Some(WelcomeExpiry::Recorded))
            .encode()
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        Ok(self.storage.put_message(&record)?)
    }

    /// The Welcomes marked expired whose expiry is not recorded yet
    /// ([`WelcomeExpiry::Unrecorded`]): a stop came between the mark and its
    /// record. Read from every group's rows, live or not, with
    /// [`Self::unrecorded_welcome_expiries_in`]. A group whose rows cannot be
    /// read now is left out and named in `unread_groups`, so one unreadable
    /// row never hides another group's.
    pub fn unrecorded_welcome_expiries(&self) -> Result<UnrecordedWelcomeExpiries, EngineError> {
        let mut found = UnrecordedWelcomeExpiries::default();
        for group_id in self.storage.list_groups()? {
            match self.unrecorded_welcome_expiries_in(&group_id) {
                Ok(ids) => found.ids.extend(ids),
                Err(_) => found.unread_groups.push(group_id),
            }
        }
        Ok(found)
    }

    /// [`Self::unrecorded_welcome_expiries`] for one group. Only its `Failed`
    /// rows that carry no OpenMLS message are read
    /// ([`OpenMlsContentFilter::NoOpenMlsMessage`]): the mark is only ever
    /// written on an outbound Welcome's row, never on a failed commit,
    /// proposal or application.
    pub fn unrecorded_welcome_expiries_in(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<MessageId>, EngineError> {
        Ok(self
            .storage
            .list_openmls_messages_in_states(
                group_id,
                &[MessageState::Failed],
                EpochId(0),
                OpenMlsContentFilter::NoOpenMlsMessage,
            )?
            .into_iter()
            .filter(|record| {
                StoredMessagePayload::decode(&record.payload).is_ok_and(|payload| {
                    payload.welcome_expiry() == Some(WelcomeExpiry::Unrecorded)
                })
            })
            .map(|record| record.id)
            .collect())
    }

    /// The retained outbound Welcomes of `group_id` that answer the
    /// KeyPackage whose `KeyPackageRef` is `key_package_ref`, in the order
    /// stored: staged, owed, delivered or withdrawn. A caller that knows the
    /// KeyPackage but lost the Welcome's id, say to a crash right after the
    /// commit, finds it here to withdraw it (mdk#2628 item 3.3b, D40). A
    /// KeyPackage added again after its commit rolled back has a Welcome per
    /// attempt. Only Welcomes that recorded their KeyPackageRef are found. A
    /// Welcome not sealed yet is found under its local id, which withdrawal
    /// accepts.
    ///
    /// Like withdrawal, it reads only the Welcomes' own rows, so it works for
    /// a group not hydrated yet.
    pub fn sent_welcomes_for_key_package(
        &self,
        group_id: &GroupId,
        key_package_ref: &[u8],
    ) -> Result<Vec<MessageId>, EngineError> {
        let mut ids = Vec::new();
        for record in self.storage.list_openmls_messages_in_states(
            group_id,
            TRACKED_WELCOME_STATES,
            EpochId(0),
            OpenMlsContentFilter::NoOpenMlsMessage,
        )? {
            let Ok(payload) = StoredMessagePayload::decode(&record.payload) else {
                continue;
            };
            if payload.welcome_key_package_ref() == Some(key_package_ref) {
                ids.push(record.id);
            }
        }
        Ok(ids)
    }

    /// The invite Welcomes still staged with the unconfirmed commit
    /// `origin_commit_id`, at that commit's source epoch: those its rollback
    /// retires. A caller that took the Welcomes off the commit's publish work
    /// finds them here.
    pub fn staged_invite_welcome_ids(
        &self,
        origin_commit_id: &MessageId,
    ) -> Result<Vec<MessageId>, EngineError> {
        let commit = self.storage.get_message(origin_commit_id)?;
        self.collect_evolution_welcomes(&commit.group_id, commit.epoch, |payload| match payload {
            StoredMessagePayload::StagedInviteWelcome {
                message,
                origin_commit_id: staged_origin,
                ..
            } if staged_origin == *origin_commit_id
                && matches!(message.envelope, TransportEnvelope::Welcome { .. }) =>
            {
                Ok(Some(message.id))
            }
            _ => Ok(None),
        })
    }

    /// When the retained outbound Welcome `id`, staged or owed, stops being
    /// deliverable: a device link's at the end of the new device's wait
    /// (mdk#2628 D40), any other seven days after its staging or at its
    /// KeyPackage's end if sooner, and one stored before Welcomes kept a
    /// deadline seven days after its transport timestamp (mdk#3589). A missing row, or any other row, has none. A
    /// `Sent` row that cannot be read has none either: the publish check
    /// reads it as staged first ([`Self::sent_welcome_awaits_commit`]).
    pub fn sent_welcome_deliver_until(
        &self,
        id: &MessageId,
    ) -> Result<Option<Timestamp>, EngineError> {
        let Some(record) = self.message_if_stored(id)? else {
            return Ok(None);
        };
        Ok(StoredMessagePayload::decode(&record.payload)
            .ok()
            .and_then(|payload| crate::welcome_deadline::stored_welcome_deliver_until(&payload)))
    }

    /// Whether `id` names a retained outbound Welcome that must never be
    /// published again: withdrawn, or retired with its staged commit. A
    /// missing row is not withdrawn, so a caller publishing an artifact this
    /// engine never retained behaves as before.
    pub fn sent_welcome_withdrawn(&self, id: &MessageId) -> Result<bool, EngineError> {
        let Some(record) = self.message_if_stored(id)? else {
            return Ok(false);
        };
        let payload = StoredMessagePayload::decode(&record.payload).ok();
        let origin = self.sent_welcome_origin(&record, payload.as_ref(), true)?;
        Ok(Self::sent_welcome_withdrawn_from_record(
            &record,
            payload.as_ref(),
            origin,
        ))
    }

    fn sent_welcome_withdrawn_from_record(
        record: &MessageRecord,
        payload: Option<&StoredMessagePayload>,
        origin: MessageState,
    ) -> bool {
        // The caller is about to publish a Welcome under this id. A `Failed`
        // row it cannot read still forbids that, so fail closed.
        let Some(payload) = payload else {
            return record.state == MessageState::Failed;
        };
        if record.state != MessageState::Failed {
            return record.state == MessageState::Sent
                && matches!(payload, StoredMessagePayload::OutboundWelcome { .. })
                && matches!(
                    origin,
                    MessageState::EpochInvalidated | MessageState::Failed
                );
        }
        match payload {
            StoredMessagePayload::OutboundWelcome { message, .. }
            | StoredMessagePayload::StagedInviteWelcome { message, .. }
            | StoredMessagePayload::RawTransport(message) => {
                matches!(message.envelope, TransportEnvelope::Welcome { .. })
            }
            // A sibling or unsealed Welcome is never a transport message, so
            // no transport publish names its id.
            StoredMessagePayload::OpenMlsWire(_)
            | StoredMessagePayload::SignedOpenMlsWire { .. }
            | StoredMessagePayload::OwnCommitWire { .. }
            | StoredMessagePayload::StagedSiblingWelcome { .. }
            | StoredMessagePayload::OutboundSiblingWelcome { .. }
            | StoredMessagePayload::StagedSiblingRecoveryWelcome { .. }
            | StoredMessagePayload::OutboundSiblingRecoveryWelcome { .. }
            | StoredMessagePayload::UnsealedWelcome { .. } => false,
        }
    }

    fn sent_welcome_origin(
        &self,
        record: &MessageRecord,
        payload: Option<&StoredMessagePayload>,
        live: bool,
    ) -> Result<MessageState, EngineError> {
        if record.state == MessageState::Sent
            && live
            && let Some(payload) = payload
        {
            return self.welcome_origin_state(&record.group_id, payload);
        }
        Ok(MessageState::Processed)
    }

    /// Founding and legacy Welcomes have no ordinary Commit origin. A known
    /// origin must still be canonical before a new delivery starts; missing
    /// state holds ownership rather than guessing that it is deliverable.
    fn welcome_origin_state(
        &self,
        group_id: &GroupId,
        payload: &StoredMessagePayload,
    ) -> Result<MessageState, EngineError> {
        let origin = match payload {
            StoredMessagePayload::OutboundWelcome {
                origin_commit_id: Some(origin),
                ..
            }
            | StoredMessagePayload::UnsealedWelcome {
                origin: UnsealedWelcomeOrigin::ConfirmedCommit(origin),
                ..
            } => origin,
            _ => return Ok(MessageState::Processed),
        };
        Ok(welcome_origin_state_from_record(
            group_id,
            self.message_if_stored(origin)?.as_ref(),
        ))
    }

    /// What the sender's audit reads of the retained outbound Welcome `id`,
    /// staged or not, in any state: an audit row of a retry after delivery
    /// still names its group. `None` for a missing row or any other payload.
    /// Ungated, as [`Self::stored_message_state`] is: one row's facts are not
    /// a question about its group.
    pub fn outbound_welcome_audit_facts(
        &self,
        id: &MessageId,
    ) -> Result<Option<OutboundWelcomeAuditFacts>, EngineError> {
        self.read_welcome_audit_facts(id, None)
    }

    /// Audit a sealed Welcome before its first fanout binds the transport id.
    /// The retained local row supplies the origin and KeyPackage provenance.
    pub fn prepared_welcome_audit_facts(
        &self,
        seal: &SealedWelcome,
    ) -> Result<Option<OutboundWelcomeAuditFacts>, EngineError> {
        self.read_welcome_audit_facts(&seal.local_id, Some(&seal.message))
    }

    fn message_if_stored(&self, id: &MessageId) -> Result<Option<MessageRecord>, EngineError> {
        match self.storage.get_message(id) {
            Ok(record) => Ok(Some(record)),
            Err(StorageError::NotFound) => Ok(None),
            Err(error) => Err(EngineError::Storage(error)),
        }
    }

    fn decode_stored_payload(record: &MessageRecord) -> Result<StoredMessagePayload, EngineError> {
        StoredMessagePayload::decode(&record.payload)
            .map_err(|e| EngineError::Backend(format!("stored payload decode: {e}")))
    }

    fn read_welcome_audit_facts(
        &self,
        id: &MessageId,
        sealed: Option<&TransportMessage>,
    ) -> Result<Option<OutboundWelcomeAuditFacts>, EngineError> {
        let Some(record) = self.message_if_stored(id)? else {
            return Ok(None);
        };
        let payload = StoredMessagePayload::decode(&record.payload)
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        let (message, origin_commit_id) = match (&payload, sealed) {
            (
                StoredMessagePayload::OutboundWelcome {
                    message,
                    origin_commit_id,
                    ..
                },
                None,
            ) => (message, origin_commit_id.clone()),
            (
                StoredMessagePayload::StagedInviteWelcome {
                    message,
                    origin_commit_id,
                    ..
                },
                None,
            ) => (message, Some(origin_commit_id.clone())),
            (
                StoredMessagePayload::UnsealedWelcome {
                    welcome,
                    origin:
                        UnsealedWelcomeOrigin::StagedCommit(commit)
                        | UnsealedWelcomeOrigin::ConfirmedCommit(commit),
                    ..
                },
                Some(message),
            ) if matches!(&message.envelope,
                TransportEnvelope::Welcome { recipient } if *recipient == welcome.recipient
            ) =>
            {
                (message, Some(commit.clone()))
            }
            _ => return Ok(None),
        };
        let TransportEnvelope::Welcome { recipient } = &message.envelope else {
            return Ok(None);
        };
        Ok(Some(OutboundWelcomeAuditFacts {
            group_id: record.group_id,
            id: message.id.clone(),
            source: message.source.clone(),
            recipient: recipient.clone(),
            origin_commit_id,
            key_package_event_id: payload.welcome_key_package_event_id().cloned(),
            state: record.state,
        }))
    }
}
