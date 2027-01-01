//! Private KeyPackages in the device group (mdk#2628 item 3.4b).
//!
//! Each device issues single-use KeyPackages to every sibling in the device
//! group it trusts, and hands them over inside that group. None is ever
//! published. A sibling adds this device to a chat only with one of them
//! (3.5), never with a public KeyPackage.
//!
//! - Upkeep runs in each maintenance pass. It discards expired KeyPackages on
//!   both sides (even while maintenance is paused or cursors are frozen),
//!   stops counting issued ones that no longer advertise this
//!   client's capabilities, tops up every sibling whose stock is low, sends
//!   hand-offs that were never queued, and only then asks siblings for this
//!   device's own. A device back after a long gap therefore serves its
//!   siblings first.
//! - A device issues, hands over and asks for nothing until its own leaf in
//!   the device group carries a device tag that reads as its slot (3.1d):
//!   until then siblings would refuse what it sends, and it would issue
//!   untagged KeyPackages. A device that joins tags its leaf on its first
//!   maintenance pass; its next one serves its siblings.
//! - A request (459) or hand-off (460) is read only from the trusted device
//!   group, addressed to this device's slot, from another slot its roster
//!   lists, sent by a leaf whose device tag reads as that slot's (mdk#2628
//!   D33). Sending, dispatch by kind and that sender read are shared with
//!   every device-group message (`device_group/messages.rs`). Every KeyPackage in a hand-off must be this account's, single-use,
//!   unexpired, and tagged as that slot's too. An untagged sender is refused
//!   and not counted; it sends again once it has tagged its leaf. A request
//!   that reaches this device before it has tagged its own, or while it waits
//!   for its linker's account PQ seed (`account_pq_seed_hold`), issues nothing
//!   while held and is persisted in `private_key_package_deferred_requests`
//!   (scoped by device group, sender and ciphersuite) so upkeep fulfills the
//!   full burst once tagged and past the hold, including across reopen.
//! - A lost hand-off is repaired by the next request: a sibling with no usable
//!   KeyPackage from a device asks again at most once an hour. There are no
//!   receipts, except that an own request (`459`) or hand-off (`460`) withdrawn
//!   by device-group branch selection clears its request cooldown or exact
//!   still-counted `hand_off_queued` marks immediately so upkeep re-sends
//!   promptly (`460` ownership persists in `private_key_package_hand_off_events`
//!   across reopen), and a confirmed failed `460` unqueues every still-owned
//!   ref (including uncounted burst refs) without arming a 15 s loop. An issuer at its cap
//!   answers with the newest KeyPackages it already issued, handed over again,
//!   and this device never keeps one it has used (mdk#2628 D42).
//! - Held KeyPackages meet that need only if they can serve the chats gap
//!   filling left waiting on the sibling, while gap filling would add it now
//!   (mdk#2883). A waiting chat that can use none of them keeps the request
//!   due while the sibling's leaf in the device group advertises everything
//!   the chat requires, which the engine reads against the chat's own
//!   requirements. The answer stops counting the sibling's earlier
//!   KeyPackages and issues fresh ones, whose hand-off wakes the waiting
//!   chat; the older ones stay for chats they fit. A sibling whose leaf lacks
//!   a requirement is not asked on that chat's behalf.
//! - A sibling Welcome (461) adds this device to a chat with one of the
//!   KeyPackages it issued (3.5b). It is read like a hand-off, and also only
//!   when its relays are valid and its KeyPackage is one this device issued
//!   to its sender. The dispatch that reads it cannot wait for a join, so an
//!   admitted one is stashed (migration 0160) and each maintenance pass joins
//!   from the stash, before upkeep tops the sender's stock up again, while
//!   its carrier is still delivered. A refused one is dropped like a refused
//!   hand-off, and so is one whose carrier a branch switch withdrew. One whose
//!   checks could not be read, or admitted but not stashed, fails the event's
//!   projection, which is retried, so a failed read or write never loses it.
//! - A sibling Welcome into a chat this device still holds an active copy of,
//!   such as one ahead of the removal it follows, is held: the engine writes
//!   nothing, and the row keeps the chat's id. Each pass leaves it until that
//!   copy reads removed or unrecoverable, then joins it, with no consent
//!   asked. It goes once it can never join: its carrier withdrawn, its
//!   KeyPackage used or expired, or the chat forgotten or disbanded. A full
//!   stash makes room for a new Welcome by dropping its oldest held one.
//! - Adding a sibling to a chat (3.5b) leaves the engine owing it a sibling
//!   Welcome, built from a KeyPackage that sibling handed over. Once the
//!   Add's Commit is published, and in each maintenance pass, this device
//!   sends each owed one as a 461 in the trusted device group, while its own
//!   leaf there is tagged. It records the 461's app event id on the Welcome
//!   before the send, so one Welcome is never carried twice at once. The
//!   Welcome is delivered once a drain reports that 461 published, and owed
//!   again once it reached no one, for the next pass to send in a new 461.
//!   Delivered means one relay took the initial carrier, completing initial
//!   delivery. Under D100, a qualifying later heartbeat can repair the same
//!   retained Welcome, without another Add or KeyPackage.

use base64::Engine as _;
use cgka_traits::app_components::{DeviceSlotId, valid_sibling_welcome_relays};
use cgka_traits::engine::{EpochPin, ForwardedInvitation, SendIntent, SiblingKeyPackage};
use cgka_traits::error::{EngineError, SiblingAddRefusal};
use cgka_traits::storage::{IssuedPrivateKeyPackage, MessageStorage as _};
use cgka_traits::welcome::SiblingWelcomeJoin;
use cgka_traits::{
    EpochId, GroupId, IngestOutcome, KeyPackage, MemberId, MessageId, MessageState, StorageError,
    Timestamp,
};
use marmot_session::{
    KIND_PRIVATE_KEY_PACKAGE_HAND_OFF, KIND_PRIVATE_KEY_PACKAGE_REQUEST, KIND_SIBLING_WELCOME,
    KeyPackageMetadata, KeyPackageRequirements, MAX_PRIVATE_KEY_PACKAGE_WANT,
    PRIVATE_KEY_PACKAGE_STOCK_LOW, PRIVATE_KEY_PACKAGE_STOCK_TARGET, PrivateKeyPackageHandOff,
    PrivateKeyPackageRequest, SiblingWelcome, partition_hand_off_batches,
    private_key_package_ciphersuite_id, private_key_package_stock_for_ciphersuite,
    validate_received_private_key_package_for_ciphersuite,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use storage_sqlite::{ReceivedPrivateKeyPackage, StashedSiblingWelcome};

use super::AppClient;
use super::device_group::{Exchange, PreparedDeviceGroupSend};
use crate::AppError;

const TRACE_TARGET: &str = "marmot_app::client::private_key_packages";

// Original Welcome record ID and its current carrier ID.
type SiblingWelcomeCarrierIds = (Vec<u8>, Vec<u8>);

/// While a need lasts, a device asks the same sibling again at most this
/// often.
pub(super) const REQUEST_INTERVAL_SECS: u64 = 60 * 60;

/// Advisory selection data for one maintenance/creation pass. Entries refresh
/// when a hand-off adds stock or the trusted device-group pin changes; each
/// maintenance/creation pass starts with a new context.
#[derive(Default)]
pub(crate) struct PrivateKeyPackageSelection {
    issuers: BTreeMap<DeviceSlotId, PreparedPrivateKeyPackages>,
}

impl PrivateKeyPackageSelection {
    /// Forget only an actual claim attempt, never an advisory peek. A failed
    /// claim is retried from fresh stock next pass, rather than repeatedly
    /// attempting the same stale allocation in this pass.
    pub(crate) fn record_attempt(&mut self, issuer: &DeviceSlotId, reference: &str) {
        if let Some(stock) = self.issuers.get_mut(issuer) {
            stock
                .held
                .retain(|candidate| candidate.record.key_package_ref_hex != reference);
        }
    }

    pub(crate) fn has_unexpired_stock(&self, issuer: &DeviceSlotId, now: u64) -> bool {
        self.issuers.get(issuer).is_some_and(|stock| {
            stock
                .held
                .iter()
                .any(|candidate| candidate.record.not_after > now && candidate.not_after > now)
        })
    }
}

struct PreparedPrivateKeyPackage {
    record: ReceivedPrivateKeyPackage,
    not_after: u64,
    class: usize,
    leaf_signature_key: Vec<u8>,
}

pub(crate) struct PreparedPrivateKeyPackages {
    group: GroupId,
    pin: EpochPin,
    received_generation: u64,
    held: Vec<PreparedPrivateKeyPackage>,
    // Representatives are authenticated metadata, not unchecked wire bytes.
    // Equal signed advertisements have equal time-independent eligibility.
    classes: Vec<KeyPackageMetadata>,
    requirements: Vec<(KeyPackageRequirements, Vec<bool>)>,
}

impl PreparedPrivateKeyPackages {
    /// The signature keys the issuer's held KeyPackages carry. An MDK device
    /// signs every KeyPackage in a suite, and every leaf made from one, with
    /// that suite's one key, so these name its leaves in chats of a suite
    /// other than its device group's, whose leaves its tag key never signs.
    pub(crate) fn leaf_signature_keys(&self) -> BTreeSet<Vec<u8>> {
        self.held
            .iter()
            .map(|held| held.leaf_signature_key.clone())
            .collect()
    }

    pub(crate) fn compatible_records(
        &mut self,
        requirements: &KeyPackageRequirements,
        fixed: &BTreeSet<u16>,
        now: u64,
    ) -> Vec<&ReceivedPrivateKeyPackage> {
        let index = self
            .requirements
            .iter()
            .position(|(held, _)| held == requirements)
            .unwrap_or_else(|| {
                let matches = self
                    .classes
                    .iter()
                    .map(|metadata| requirements.supports_metadata(metadata))
                    .collect();
                self.requirements.push((requirements.clone(), matches));
                self.requirements.len() - 1
            });
        let matches = &self.requirements[index].1;
        let (usable, mut fallback): (Vec<_>, Vec<_>) = self
            .held
            .iter()
            .filter(|candidate| {
                candidate.record.not_after > now
                    && candidate.not_after > now
                    && matches[candidate.class]
                    && fixed
                        .iter()
                        .all(|id| self.classes[candidate.class].app_components.contains(id))
            })
            .map(|candidate| &candidate.record)
            .partition(|record| record.usable_at(now));
        // Received rows already use ascending expiry/ref. Before-half stock
        // stays in that order; only the unexpired fallback runs in reverse.
        fallback.reverse();
        usable.into_iter().chain(fallback).collect()
    }
}

/// Where the chat a held sibling Welcome is into stands.
enum HeldChat {
    /// This device still holds an active copy of it.
    Active,
    /// Its copy reads removed or unrecoverable: the Welcome joins now.
    LetGo,
    /// Forgotten or disbanded: the Welcome never joins.
    Gone,
}

/// What admission makes of a sibling Welcome. A read admission could not
/// make is an error, never a refusal.
pub(super) enum SiblingWelcomeAdmission {
    /// Not addressed to this device.
    NotAddressed,
    /// Refused for what it says or who sent it.
    Refused(AppError),
    Admitted(StashedSiblingWelcome),
}

/// What can supply the private KeyPackage for this sibling in this chat.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ChatStockSupport {
    Held,
    Advertised,
    Unsupported,
}

impl AppClient {
    /// Answer a sibling's request by issuing what it wants. Upkeep sends the
    /// hand-offs. A request answered before issues nothing; one that reaches
    /// this device before its own leaf is tagged or during `account_pq_seed_hold`
    /// issues nothing while held and is persisted in SQLite to fulfill once
    /// tagged and past the hold.
    pub(super) fn receive_key_package_request(
        &mut self,
        group_id: &GroupId,
        message_id: &MessageId,
        sender: (EpochId, Option<u32>),
        content: &str,
    ) -> Result<(), AppError> {
        let Some(exchange) = self.device_group_exchange()? else {
            return Ok(());
        };
        let request = PrivateKeyPackageRequest::decode(content)
            .map_err(|_| AppError::InvalidAppMessagePayload("private KeyPackage request".into()))?;
        if &exchange.group_id != group_id || request.to != exchange.own_slot {
            return Ok(());
        }
        if !exchange.is_sibling(&request.from) {
            return Err(AppError::DeviceGroupRefused("unknown_sibling"));
        }
        self.ensure_sent_by(&exchange.group_id, &exchange.roster, sender, &request.from)?;
        if !self
            .runtime
            .supported_ciphersuite_ids()
            .contains(&request.ciphersuite)
        {
            return Err(AppError::DeviceGroupRefused("unsupported_ciphersuite"));
        }
        let storage = self.app_storage()?;
        let group_id_hex = hex::encode(exchange.group_id.as_slice());
        let from_slot_hex = hex::encode(request.from);
        if !exchange.tagged || self.account_pq_seed_hold(&exchange)? {
            // Preserve the formal `SeedHoldBlocksPrivateKp` invariant (never
            // issue private KeyPackages while untagged or waiting for the
            // linker's account PQ seed), but persist the requested burst so it
            // is fulfilled promptly once the hold lifts (including across
            // reopen) instead of stalling the requester for
            // `REQUEST_INTERVAL_SECS` (mdk#5230).
            storage.upsert_deferred_private_key_package_request(
                &group_id_hex,
                &from_slot_hex,
                request.ciphersuite,
                request.want.min(MAX_PRIVATE_KEY_PACKAGE_WANT),
                &hex::encode(message_id.as_slice()),
            )?;
            return Ok(());
        }
        let deferred = storage.deferred_private_key_package_request(
            &group_id_hex,
            &from_slot_hex,
            request.ciphersuite,
        )?;
        let want = deferred
            .as_ref()
            .map_or(request.want, |deferred| request.want.max(deferred.want));
        let issued = self.runtime.issue_private_key_packages_for_ciphersuite(
            &request.from,
            want as usize,
            Some(message_id),
            self.wall_now_seconds(),
            request.ciphersuite,
        )?;
        // Delete any merged deferred row even if `issued == 0` (for example on
        // projection retry of `message_id` after a transient delete failure) so
        // an older deferred request cannot later replay and uncount this burst.
        if deferred.is_some() {
            storage.delete_deferred_private_key_package_request(
                &group_id_hex,
                &from_slot_hex,
                request.ciphersuite,
            )?;
        }
        if issued > 0 || deferred.is_some() {
            self.device_group_work_changed = true;
            self.maintenance_due_dirty_from_client = true;
        }
        tracing::debug!(
            target: TRACE_TARGET,
            method = "receive_key_package_request",
            issued,
            "answered a private KeyPackage request"
        );
        Ok(())
    }

    /// Keep the KeyPackages a sibling handed over, all or none.
    pub(super) fn receive_key_package_hand_off(
        &mut self,
        group_id: &GroupId,
        sender: (EpochId, Option<u32>),
        content: &str,
    ) -> Result<(), AppError> {
        let Some(exchange) = self.device_group_exchange()? else {
            return Ok(());
        };
        let invalid = || AppError::InvalidAppMessagePayload("private KeyPackage hand-off".into());
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(content)
            .map_err(|_| invalid())?;
        let hand_off = PrivateKeyPackageHandOff::decode(&bytes).map_err(|_| invalid())?;
        if &exchange.group_id != group_id || hand_off.to != exchange.own_slot {
            return Ok(());
        }
        if !exchange.is_sibling(&hand_off.from) {
            return Err(AppError::DeviceGroupRefused("unknown_sibling"));
        }
        self.ensure_sent_by(&exchange.group_id, &exchange.roster, sender, &hand_off.from)?;
        let account = self.app.account_home().account(&self.state.label)?;
        let account = MemberId::new(hex::decode(&account.account_id_hex)?);
        let device_group_ciphersuite = self.runtime.group_ciphersuite_id(&exchange.group_id)?;
        let supported_ciphersuites = self.runtime.supported_ciphersuite_ids();
        let now = self.wall_now_seconds();
        let issuer_slot_hex = hex::encode(hand_off.from);
        let received = hand_off
            .key_packages
            .iter()
            .map(|key_package| {
                let metadata = validate_received_private_key_package_for_ciphersuite(
                    key_package,
                    &account,
                    &exchange.roster,
                    &hand_off.from,
                    now,
                    device_group_ciphersuite,
                )
                .map_err(|_| AppError::DeviceGroupRefused("private_key_package_refused"))?;
                if !supported_ciphersuites.contains(&metadata.ciphersuite) {
                    return Err(AppError::DeviceGroupRefused("private_key_package_refused"));
                }
                Ok(ReceivedPrivateKeyPackage {
                    key_package_ref_hex: metadata.key_package_ref_hex,
                    issuer_slot_hex: issuer_slot_hex.clone(),
                    not_before: metadata.not_before,
                    not_after: metadata.not_after,
                    key_package: key_package.bytes().to_vec(),
                    received_at: now,
                })
            })
            .collect::<Result<Vec<_>, AppError>>()?;
        let storage = self.app_storage()?;
        let kept = storage.insert_received_private_key_packages(&received)?;
        if kept > 0 {
            self.received_private_key_package_generation =
                self.received_private_key_package_generation.wrapping_add(1);
            self.sibling_gap_stock_arrived(&hand_off.from);
        }
        tracing::debug!(
            target: TRACE_TARGET,
            method = "receive_key_package_hand_off",
            kept,
            "kept handed-over private KeyPackages"
        );
        Ok(())
    }

    /// Admit a sibling Welcome that adds this device to a chat, for
    /// [`Self::stash_sibling_welcome`] to keep. Beyond a hand-off's checks,
    /// its relays must pass [`valid_sibling_welcome_relays`] (one to 16
    /// relay URLs distinct once parsed, the rule the sender's Add checks
    /// too), and its KeyPackage one this device issued to the sender and
    /// still holds; the join checks that KeyPackage again. An error is a
    /// read that failed, which the caller retries rather than drop the
    /// Welcome.
    pub(super) fn admit_sibling_welcome(
        &mut self,
        group_id: &GroupId,
        message_id: &MessageId,
        sender: (EpochId, Option<u32>),
        created_at: u64,
        content: &str,
    ) -> Result<SiblingWelcomeAdmission, AppError> {
        use SiblingWelcomeAdmission::{Admitted, NotAddressed, Refused};
        let Some(exchange) = self.device_group_exchange()? else {
            return Ok(NotAddressed);
        };
        let invalid = || Refused(AppError::InvalidAppMessagePayload("sibling Welcome".into()));
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(content) else {
            return Ok(invalid());
        };
        let Ok(welcome) = SiblingWelcome::decode(&bytes) else {
            return Ok(invalid());
        };
        if &exchange.group_id != group_id || welcome.to != exchange.own_slot {
            return Ok(NotAddressed);
        }
        if !exchange.is_sibling(&welcome.from) {
            return Ok(Refused(AppError::DeviceGroupRefused("unknown_sibling")));
        }
        match self.ensure_sent_by(&exchange.group_id, &exchange.roster, sender, &welcome.from) {
            Ok(()) => {}
            Err(refused @ AppError::DeviceGroupRefused(_)) => return Ok(Refused(refused)),
            Err(error) => return Err(error),
        }
        if !valid_sibling_welcome_relays(&welcome.relays) {
            return Ok(invalid());
        }
        if !self
            .runtime
            .issued_private_key_packages()?
            .iter()
            .any(|record| {
                record.key_package_ref == welcome.key_package_ref
                    && record.recipient_slot == welcome.from
            })
        {
            return Ok(Refused(AppError::DeviceGroupRefused(
                "key_package_not_issued_to_sender",
            )));
        }
        Ok(Admitted(StashedSiblingWelcome {
            message_id_hex: hex::encode(message_id.as_slice()),
            content: bytes,
            created_at,
            received_at: self.wall_now_seconds(),
            held_group_id_hex: None,
        }))
    }

    /// Keep an admitted sibling Welcome for the next maintenance pass to
    /// join. A full stash makes room by evicting its oldest held Welcome;
    /// with none held, the new one is dropped, and its sender's resend (3.5e)
    /// is the repair.
    pub(super) fn stash_sibling_welcome(
        &mut self,
        admitted: &StashedSiblingWelcome,
    ) -> Result<(), AppError> {
        let stashed = self.app_storage()?.stash_sibling_welcome(admitted)?;
        tracing::debug!(
            target: TRACE_TARGET,
            method = "stash_sibling_welcome",
            stashed,
            "stashed a sibling Welcome"
        );
        Ok(())
    }

    /// Join a chat from every stashed sibling Welcome, oldest first, and
    /// project the joins. A Welcome leaves the stash once its join settles,
    /// whether it joined or was refused, and unjoined once its carrier is no
    /// longer delivered. One into a chat this device still holds stays, held,
    /// until that chat lets go of it or it can never join. One whose join
    /// failed stays for the next pass.
    pub(crate) async fn join_stashed_sibling_welcomes(&mut self) {
        if !self.app.device_groups_enabled() || self.runtime.maintenance_is_paused() {
            return;
        }
        if let Err(error) = self.try_join_stashed_sibling_welcomes().await {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "join_stashed_sibling_welcomes",
                error_kind = error.privacy_safe_kind(),
                "could not join from stashed sibling Welcomes"
            );
        }
    }

    async fn try_join_stashed_sibling_welcomes(&mut self) -> Result<(), AppError> {
        let stashed = self.app_storage()?.stashed_sibling_welcomes()?;
        if stashed.is_empty() {
            return Ok(());
        }
        // As for any other join, keep block updates out until the joins and
        // their projection have settled.
        let policy_lock = self.app.block_update_lock(&self.state.label).await;
        let _policy_guard = policy_lock.lock().await;
        // A join retires its chat's rejoin offers, which the host shows until
        // it is told, even when a later row's failure ends the pass.
        let offers = self.rejoin_offer_snapshot()?;
        let joined = self.join_each_stashed_sibling_welcome(stashed).await;
        self.reconcile_rejoin_offer_changes(offers)?;
        if joined? > 0 {
            // GroupJoined is journaled durably, so a failed projection is
            // repaired by the ordinary reopen and drain path.
            let summary = self.drain_pending_session_events().await?;
            self.pending_applied_sync_summary.merge(summary);
        }
        Ok(())
    }

    /// Settle each stashed row in turn; the number that joined a chat.
    async fn join_each_stashed_sibling_welcome(
        &mut self,
        stashed: Vec<StashedSiblingWelcome>,
    ) -> Result<usize, AppError> {
        let account = self.account_storage()?;
        let storage = account.app_storage();
        let issued = self.runtime.issued_private_key_packages()?;
        let now = self.wall_now_seconds();
        let (mut joined, mut held, mut refused, mut withdrawn, mut expired, mut failed) =
            (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
        for record in stashed {
            let (Ok(welcome), Ok(message_id)) = (
                SiblingWelcome::decode(&record.content),
                hex::decode(&record.message_id_hex).map(MessageId::new),
            ) else {
                storage.delete_stashed_sibling_welcome(&record.message_id_hex)?;
                refused += 1;
                continue;
            };
            // Join only while the carrier is still delivered: a branch
            // switch that withdraws it (or rolls it back) withdraws the
            // Welcome too. Should the carrier be selected again, its replay
            // stashes the Welcome again.
            match account.get_message(&message_id) {
                Ok(carrier) if carrier.state == MessageState::Processed => {}
                Ok(_) | Err(StorageError::NotFound) => {
                    storage.delete_stashed_sibling_welcome(&record.message_id_hex)?;
                    withdrawn += 1;
                    continue;
                }
                Err(_) => {
                    failed += 1;
                    continue;
                }
            }
            // A held Welcome waits for its chat's copy to let go, and goes
            // once it can never join.
            if let Some(chat) = &record.held_group_id_hex {
                let key_package_held = issued.iter().any(|issued| {
                    issued.key_package_ref == welcome.key_package_ref
                        && issued.recipient_slot == welcome.from
                        && now < issued.not_after
                });
                let chat = match hex::decode(chat) {
                    Ok(chat) if key_package_held => self.held_chat(&GroupId::new(chat)),
                    _ => Ok(HeldChat::Gone),
                };
                match chat {
                    Err(_) => {
                        failed += 1;
                        continue;
                    }
                    Ok(HeldChat::Active) => {
                        held += 1;
                        continue;
                    }
                    Ok(HeldChat::Gone) => {
                        storage.delete_stashed_sibling_welcome(&record.message_id_hex)?;
                        expired += 1;
                        continue;
                    }
                    Ok(HeldChat::LetGo) => {}
                }
            }
            if let Some(reference) = welcome.ratchet_tree.clone() {
                match self
                    .handle_stashed_sibling_welcome_v4(
                        &record,
                        &message_id,
                        &welcome,
                        &reference,
                        now,
                    )
                    .await
                {
                    Ok(super::ratchet_tree_receive::SiblingV4Disposition::Joined) => joined += 1,
                    Ok(super::ratchet_tree_receive::SiblingV4Disposition::Held) => held += 1,
                    Ok(super::ratchet_tree_receive::SiblingV4Disposition::Refused) => refused += 1,
                    Ok(super::ratchet_tree_receive::SiblingV4Disposition::Expired) => expired += 1,
                    Ok(super::ratchet_tree_receive::SiblingV4Disposition::Failed) | Err(_) => {
                        failed += 1
                    }
                }
                continue;
            }
            match self
                .runtime
                .join_sibling_welcome(&message_id, &welcome, Some(Timestamp(record.created_at)))
                .await
            {
                Ok(SiblingWelcomeJoin::Held { group_id }) => {
                    storage.hold_stashed_sibling_welcome(
                        &record.message_id_hex,
                        &hex::encode(group_id.as_slice()),
                    )?;
                    held += 1;
                }
                Ok(SiblingWelcomeJoin::Settled(outcome)) => {
                    storage.delete_stashed_sibling_welcome(&record.message_id_hex)?;
                    if matches!(outcome, IngestOutcome::Processed) {
                        joined += 1;
                    } else {
                        refused += 1;
                    }
                }
                Err(_) => failed += 1,
            }
        }
        tracing::debug!(
            target: TRACE_TARGET,
            method = "join_stashed_sibling_welcomes",
            joined,
            held,
            refused,
            withdrawn,
            expired,
            failed,
            "joined from stashed sibling Welcomes"
        );
        Ok(joined)
    }

    /// Where the chat a held sibling Welcome is into stands. A chat whose
    /// record cannot be read now, such as one awaiting hydration, is still
    /// active.
    fn held_chat(&self, chat: &GroupId) -> Result<HeldChat, AppError> {
        if self.is_group_forgotten(chat)? {
            return Ok(HeldChat::Gone);
        }
        Ok(match self.runtime.group_record(chat) {
            Ok(group) if group.disbanded.is_some() => HeldChat::Gone,
            Ok(group) if group.removed || group.unrecoverable => HeldChat::LetGo,
            Ok(_) | Err(_) => HeldChat::Active,
        })
    }

    /// Delete expired private KeyPackages on both sides, issued ones with
    /// their keys. Like [`marmot_session::AccountDeviceRuntime::sweep_expired_key_package_private_material`],
    /// this runs even while network maintenance is paused or cursors are
    /// frozen. A failure waits for the next pass.
    pub(crate) fn discard_expired_sibling_key_packages(&mut self) {
        let now = self.wall_now_seconds();
        let result = self
            .runtime
            .discard_private_key_packages(now, None)
            .map_err(AppError::from)
            .and_then(|_| {
                Ok(self
                    .app_storage()?
                    .delete_expired_received_private_key_packages(now)?)
            });
        if let Err(error) = result {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "discard_expired_sibling_key_packages",
                error_kind = error.privacy_safe_kind(),
                "could not discard expired private KeyPackages"
            );
        }
    }

    /// One upkeep pass; a failure waits for the next one.
    pub(crate) async fn sibling_key_package_upkeep(&mut self, held: &[GroupId]) {
        self.discard_expired_sibling_key_packages();
        if !self.app.device_groups_enabled() || self.runtime.maintenance_is_paused() {
            return;
        }
        if let Err(error) = self.try_sibling_key_package_upkeep(held).await {
            self.device_group_work_changed = true;
            self.maintenance_due_dirty_from_client = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "sibling_key_package_upkeep",
                error_kind = error.privacy_safe_kind(),
                "private KeyPackage upkeep failed"
            );
        }
    }

    /// Ciphersuites this device maintains private KeyPackage stock for with
    /// `sibling`: always `0x0001`, plus any additional locally supported suite
    /// advertised in `sibling`'s device-group leaf.
    fn private_stock_ciphersuites_for_sibling(
        &self,
        exchange: &Exchange,
        sibling: &DeviceSlotId,
    ) -> Vec<u16> {
        self.runtime
            .supported_ciphersuite_ids()
            .into_iter()
            .filter(|&ciphersuite| {
                ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID
                    || self
                        .runtime
                        .sibling_leaf_advertises_ciphersuite_id(
                            &exchange.group_id,
                            &exchange.roster,
                            sibling,
                            ciphersuite,
                        )
                        .unwrap_or(false)
            })
            .collect()
    }

    async fn try_sibling_key_package_upkeep(&mut self, held: &[GroupId]) -> Result<(), AppError> {
        let now = self.wall_now_seconds();
        let storage = self.app_storage()?;
        let Some(exchange) = self.device_group_exchange()? else {
            storage.clear_deferred_private_key_package_requests()?;
            storage.clear_private_key_package_hand_off_events()?;
            return Ok(());
        };
        let group_id_hex = hex::encode(exchange.group_id.as_slice());
        storage.delete_deferred_private_key_package_requests_except_group(&group_id_hex)?;
        if held.contains(&exchange.group_id) || !exchange.tagged {
            return Ok(());
        }
        // Siblings first, replacing what no longer advertises this client's
        // capabilities, unless this device still waits for its linker's
        // account seed (mdk#4174).
        if self.account_pq_seed_hold(&exchange)? {
            for sibling in exchange.siblings() {
                self.request_private_key_packages_when_needed(&exchange, &sibling, now)
                    .await?;
            }
            return Ok(());
        }
        self.runtime.uncount_outdated_private_key_packages()?;
        let supported = self.runtime.supported_ciphersuite_ids();
        for deferred in storage.list_deferred_private_key_package_requests(&group_id_hex)? {
            let Ok(slot_bytes) = hex::decode(&deferred.from_slot_hex) else {
                storage.delete_deferred_private_key_package_request(
                    &group_id_hex,
                    &deferred.from_slot_hex,
                    deferred.ciphersuite,
                )?;
                continue;
            };
            let Ok(sibling) = DeviceSlotId::try_from(slot_bytes.as_slice()) else {
                storage.delete_deferred_private_key_package_request(
                    &group_id_hex,
                    &deferred.from_slot_hex,
                    deferred.ciphersuite,
                )?;
                continue;
            };
            if !exchange.is_sibling(&sibling) || !supported.contains(&deferred.ciphersuite) {
                storage.delete_deferred_private_key_package_request(
                    &group_id_hex,
                    &deferred.from_slot_hex,
                    deferred.ciphersuite,
                )?;
                continue;
            }
            let Ok(message_id_bytes) = hex::decode(&deferred.message_id_hex) else {
                storage.delete_deferred_private_key_package_request(
                    &group_id_hex,
                    &deferred.from_slot_hex,
                    deferred.ciphersuite,
                )?;
                continue;
            };
            let message_id = MessageId::new(message_id_bytes);
            self.runtime.issue_private_key_packages_for_ciphersuite(
                &sibling,
                deferred.want as usize,
                Some(&message_id),
                now,
                deferred.ciphersuite,
            )?;
            storage.delete_deferred_private_key_package_request(
                &group_id_hex,
                &deferred.from_slot_hex,
                deferred.ciphersuite,
            )?;
        }
        let issued = self.runtime.issued_private_key_packages()?;
        for sibling in exchange.siblings() {
            for ciphersuite in self.private_stock_ciphersuites_for_sibling(&exchange, &sibling) {
                let stock =
                    private_key_package_stock_for_ciphersuite(&issued, &sibling, ciphersuite, now);
                if stock < PRIVATE_KEY_PACKAGE_STOCK_LOW {
                    self.runtime.issue_private_key_packages_for_ciphersuite(
                        &sibling,
                        PRIVATE_KEY_PACKAGE_STOCK_TARGET - stock,
                        None,
                        now,
                        ciphersuite,
                    )?;
                }
            }
        }
        self.send_private_key_package_hand_offs(&exchange).await?;
        // Then this device's own.
        for sibling in exchange.siblings() {
            self.request_private_key_packages_when_needed(&exchange, &sibling, now)
                .await?;
        }
        Ok(())
    }

    /// Send every hand-off not yet queued to a sibling the roster lists, each
    /// batch scoped to a single ciphersuite (`partition_hand_off_batches`:
    /// 1 to 20 KeyPackages and within the 28 KiB raw envelope limit). Each
    /// batch is marked queued before it is sent, so an outcome left unknown
    /// never sends it twice (a lost one is repaired by the sibling's request),
    /// and unmarked when its publication reaches no one, so the next upkeep
    /// sends it again.
    async fn send_private_key_package_hand_offs(
        &mut self,
        exchange: &Exchange,
    ) -> Result<(), AppError> {
        let storage = self.app_storage()?;
        let group_id_hex = hex::encode(exchange.group_id.as_slice());
        let issued = self.runtime.issued_private_key_packages()?;
        let live_ref_hexes: HashSet<String> = issued
            .iter()
            .map(|record| hex::encode(&record.key_package_ref))
            .collect();
        storage.retain_private_key_package_hand_off_events(&live_ref_hexes)?;
        let mut unqueued = BTreeMap::<(DeviceSlotId, u16), Vec<IssuedPrivateKeyPackage>>::new();
        for record in issued {
            if !record.hand_off_queued && exchange.is_sibling(&record.recipient_slot) {
                let ciphersuite = private_key_package_ciphersuite_id(&record.key_package)
                    .unwrap_or(cgka_traits::DEFAULT_CIPHERSUITE_ID);
                unqueued
                    .entry((record.recipient_slot, ciphersuite))
                    .or_default()
                    .push(record);
            }
        }
        for ((recipient, _ciphersuite), records) in unqueued {
            for batch in partition_hand_off_batches(&records, |record| record.key_package.len()) {
                let hand_off = PrivateKeyPackageHandOff {
                    from: exchange.own_slot,
                    to: recipient,
                    key_packages: batch
                        .iter()
                        .map(|record| KeyPackage::new(record.key_package.clone()))
                        .collect(),
                };
                let encoded = hand_off
                    .encode()
                    .map_err(|error| AppError::InvalidAppMessagePayload(error.to_string()))?;
                let content = base64::engine::general_purpose::STANDARD.encode(encoded);
                let references: Vec<_> = batch
                    .iter()
                    .map(|record| record.key_package_ref.clone())
                    .collect();
                let ref_hexes: Vec<String> = references.iter().map(hex::encode).collect();
                let event = self.unique_device_group_event(
                    &exchange.group_id,
                    KIND_PRIVATE_KEY_PACKAGE_HAND_OFF,
                    content,
                )?;
                let prepared =
                    self.prepare_device_group_event_at(&exchange.group_id, event, None)?;
                let event_id = prepared.event.id.clone();
                if let Err(error) = storage.record_private_key_package_hand_off_events(
                    &group_id_hex,
                    &event_id,
                    &ref_hexes,
                ) {
                    let _ = self.delete_unidentified_device_group_message_by_event(
                        &exchange.group_id,
                        &event_id,
                    );
                    return Err(error.into());
                }
                if let Err(error) = self
                    .runtime
                    .set_private_key_package_hand_offs_queued(&references, true)
                {
                    let _ = storage.delete_private_key_package_hand_off_events_for_event(
                        &group_id_hex,
                        &event_id,
                    );
                    let _ = self.delete_unidentified_device_group_message_by_event(
                        &exchange.group_id,
                        &event_id,
                    );
                    return Err(error.into());
                }
                match self
                    .send_prepared_device_group_event_at(&exchange.group_id, prepared, None)
                    .await
                {
                    PreparedDeviceGroupSend::Sent => {}
                    PreparedDeviceGroupSend::NotSent => {
                        // Confirmed non-publication: unqueue every reference
                        // from this unsent batch (including uncounted burst
                        // packages) and remove its tracking rows without
                        // arming a 15 s retry loop on relay refusal.
                        self.runtime
                            .set_private_key_package_hand_offs_queued(&references, false)?;
                        storage.delete_private_key_package_hand_off_events_for_event(
                            &group_id_hex,
                            &event_id,
                        )?;
                        self.warn_delete_device_group_message_by_event(
                            &exchange.group_id,
                            &event_id,
                        );
                    }
                    PreparedDeviceGroupSend::RefusedBeforePublish(error) => {
                        self.runtime
                            .set_private_key_package_hand_offs_queued(&references, false)?;
                        storage.delete_private_key_package_hand_off_events_for_event(
                            &group_id_hex,
                            &event_id,
                        )?;
                        self.device_group_work_changed = true;
                        self.maintenance_due_dirty_from_client = true;
                        return Err(*error);
                    }
                    PreparedDeviceGroupSend::AmbiguousOrPostPublishError(error) => {
                        return Err(*error);
                    }
                }
            }
        }
        Ok(())
    }

    /// Ask `sibling` for KeyPackages per needed ciphersuite when this device
    /// holds fewer usable ones of that suite than it needs (one, or a burst
    /// [`Self::want_private_key_packages_for_ciphersuite`] set), or when a chat
    /// waits for one it can use ([`Self::compatible_stock_wanted_ciphersuites`]),
    /// at most once an hour per `(sibling, ciphersuite)` while that need lasts.
    /// A met need is cleared. The request time is recorded before the request
    /// is sent; when publication reaches no one or is refused before publish,
    /// `requested_at` is cleared to `NULL` while preserving the `need` row so
    /// maintenance retries promptly.
    async fn request_private_key_packages_when_needed(
        &mut self,
        exchange: &Exchange,
        sibling: &DeviceSlotId,
        now: u64,
    ) -> Result<(), AppError> {
        let storage = self.app_storage()?;
        let issuer_slot_hex = hex::encode(sibling);
        let supported: BTreeSet<u16> = self
            .runtime
            .supported_ciphersuite_ids()
            .into_iter()
            .collect();
        let compatible_suites = self.compatible_stock_wanted_ciphersuites(exchange, sibling, now);
        let mut stored_needs = BTreeMap::new();
        for (ciphersuite, need) in
            storage.list_private_key_package_needs_for_issuer(&issuer_slot_hex)?
        {
            if supported.contains(&ciphersuite) {
                stored_needs.insert(ciphersuite, need);
            } else {
                storage.delete_private_key_package_need_for_ciphersuite(
                    &issuer_slot_hex,
                    ciphersuite,
                )?;
            }
        }
        let mut suites: BTreeSet<u16> = self
            .private_stock_ciphersuites_for_sibling(exchange, sibling)
            .into_iter()
            .collect();
        suites.extend(
            compatible_suites
                .iter()
                .copied()
                .filter(|ciphersuite| supported.contains(ciphersuite)),
        );
        suites.extend(stored_needs.keys().copied());
        let received = storage.received_private_key_packages()?;
        for ciphersuite in suites {
            let usable = received
                .iter()
                .filter(|record| {
                    record.issuer_slot_hex == issuer_slot_hex
                        && record.usable_at(now)
                        && private_key_package_ciphersuite_id(&record.key_package)
                            == Some(ciphersuite)
                })
                .count();
            let need = stored_needs.get(&ciphersuite);
            let wanted = need.map_or(1, |need| need.need);
            if usable >= wanted as usize && !compatible_suites.contains(&ciphersuite) {
                if need.is_some() {
                    storage.delete_private_key_package_need_for_ciphersuite(
                        &issuer_slot_hex,
                        ciphersuite,
                    )?;
                }
                continue;
            }
            if need
                .and_then(|need| need.requested_at)
                .is_some_and(|requested_at| {
                    now < requested_at.saturating_add(REQUEST_INTERVAL_SECS)
                })
            {
                continue;
            }
            let want = wanted
                .max(PRIVATE_KEY_PACKAGE_STOCK_TARGET as u32)
                .min(MAX_PRIVATE_KEY_PACKAGE_WANT);
            let request = PrivateKeyPackageRequest {
                from: exchange.own_slot,
                to: *sibling,
                want,
                ciphersuite,
            };
            let event = self.unique_device_group_event(
                &exchange.group_id,
                KIND_PRIVATE_KEY_PACKAGE_REQUEST,
                request.encode(),
            )?;
            let prepared = self.prepare_device_group_event_at(&exchange.group_id, event, None)?;
            let event_id = prepared.event.id.clone();
            if let Err(error) = storage.put_private_key_package_need_for_ciphersuite_with_event(
                &issuer_slot_hex,
                ciphersuite,
                wanted,
                Some(now),
                Some(&event_id),
            ) {
                let _ = self.delete_unidentified_device_group_message_by_event(
                    &exchange.group_id,
                    &event_id,
                );
                return Err(error.into());
            }
            match self
                .send_prepared_device_group_event_at(&exchange.group_id, prepared, None)
                .await
            {
                PreparedDeviceGroupSend::Sent => {}
                PreparedDeviceGroupSend::NotSent => {
                    // Restore pre-send `private_key_package_requests` state
                    // (deleting a newly created ordinary stock need row so
                    // `device_group_work_owed` stays false, while preserving an
                    // explicit caller-recorded need's prior `requested_at`),
                    // and delete the refused send's `device_group_messages` row.
                    match need {
                        Some(old) => storage.put_private_key_package_need_for_ciphersuite(
                            &issuer_slot_hex,
                            ciphersuite,
                            old.need,
                            old.requested_at,
                        )?,
                        None => storage.delete_private_key_package_need_for_ciphersuite(
                            &issuer_slot_hex,
                            ciphersuite,
                        )?,
                    }
                    self.warn_delete_device_group_message_by_event(&exchange.group_id, &event_id);
                }
                PreparedDeviceGroupSend::RefusedBeforePublish(error) => {
                    self.private_key_package_request_withdrawn(&exchange.group_id, &event_id)?;
                    return Err(*error);
                }
                PreparedDeviceGroupSend::AmbiguousOrPostPublishError(error) => {
                    return Err(*error);
                }
            }
        }
        Ok(())
    }

    /// The ciphersuites of any chats that gap filling left waiting on `sibling`
    /// that can use none of the KeyPackages this device holds from it, while
    /// the sibling's leaf in the device group advertises everything that chat
    /// requires (mdk#2883). Held stock then does not meet the need: a request
    /// makes the sibling issue fresh KeyPackages in that ciphersuite, and its
    /// client builds them with at least what its leaf advertises. A sibling
    /// that cannot serve the chat is not asked on its behalf, nor is one gap
    /// filling would not add now. A chat whose reads fail counts as not
    /// waiting, so the others and ordinary stock requests go on; gap filling
    /// reports that chat.
    fn compatible_stock_wanted_ciphersuites(
        &mut self,
        exchange: &Exchange,
        sibling: &DeviceSlotId,
        now: u64,
    ) -> BTreeSet<u16> {
        let mut first_error = None;
        let chats = self
            .chats_waiting_for_private_stock(exchange, sibling)
            .unwrap_or_else(|error| {
                first_error = Some(error);
                Vec::new()
            });
        let mut selection = PrivateKeyPackageSelection::default();
        let mut wanted = BTreeSet::new();
        for chat in chats {
            match self.chat_stock_support(&chat, exchange, sibling, now, &mut selection) {
                Ok(ChatStockSupport::Advertised) => {
                    match self.runtime.group_ciphersuite_id(&chat) {
                        Ok(ciphersuite) => {
                            wanted.insert(ciphersuite);
                        }
                        Err(error) => {
                            first_error.get_or_insert(error.into());
                        }
                    }
                }
                Ok(_) => {}
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        if let Some(error) = first_error {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "compatible_stock_wanted_ciphersuites",
                error_kind = error.privacy_safe_kind(),
                "could not read whether a waiting chat needs compatible private KeyPackages"
            );
        }
        wanted
    }

    pub(super) fn chat_stock_support(
        &self,
        chat: &GroupId,
        exchange: &Exchange,
        sibling: &DeviceSlotId,
        now: u64,
        selection: &mut PrivateKeyPackageSelection,
    ) -> Result<ChatStockSupport, AppError> {
        let requirements = self
            .runtime
            .invite_key_package_requirements(chat)
            .map_err(marmot_session::SessionError::from)?;
        let stock = self.prepared_private_key_packages(sibling, exchange, now, selection)?;
        if !stock
            .compatible_records(&requirements, &BTreeSet::new(), now)
            .is_empty()
        {
            return Ok(ChatStockSupport::Held);
        }
        let advertised = self
            .runtime
            .sibling_leaf_supports(&exchange.group_id, &exchange.roster, sibling, &requirements)
            .map_err(marmot_session::SessionError::from)?;
        Ok(if advertised {
            ChatStockSupport::Advertised
        } else {
            ChatStockSupport::Unsupported
        })
    }

    pub(crate) fn prepared_private_key_packages<'a>(
        &self,
        issuer: &DeviceSlotId,
        exchange: &Exchange,
        now: u64,
        selection: &'a mut PrivateKeyPackageSelection,
    ) -> Result<&'a mut PreparedPrivateKeyPackages, AppError> {
        let fresh = selection.issuers.get(issuer).is_some_and(|stock| {
            stock.group == exchange.group_id
                && stock.pin == exchange.pin
                && stock.received_generation == self.received_private_key_package_generation
        });
        if !fresh {
            let account = self.app.account_home().account(&self.state.label)?;
            let account = MemberId::new(hex::decode(account.account_id_hex)?);
            let device_group_ciphersuite = self.runtime.group_ciphersuite_id(&exchange.group_id)?;
            let supported_ciphersuites = self.runtime.supported_ciphersuite_ids();
            let records = self
                .app_storage()?
                .received_private_key_packages_from(&hex::encode(issuer), now)?;
            let mut stock = PreparedPrivateKeyPackages {
                group: exchange.group_id.clone(),
                pin: exchange.pin,
                received_generation: self.received_private_key_package_generation,
                held: Vec::new(),
                classes: Vec::new(),
                requirements: Vec::new(),
            };
            for record in records {
                let package = Self::received_private_key_package(&record);
                let Ok(metadata) = validate_received_private_key_package_for_ciphersuite(
                    &package,
                    &account,
                    &exchange.roster,
                    issuer,
                    now,
                    device_group_ciphersuite,
                ) else {
                    continue;
                };
                if !supported_ciphersuites.contains(&metadata.ciphersuite) {
                    continue;
                }
                let class = stock
                    .classes
                    .iter()
                    .position(|held| {
                        held.protocol_profile == metadata.protocol_profile
                            && held.ciphersuite == metadata.ciphersuite
                            && held.mls_extensions == metadata.mls_extensions
                            && held.mls_proposals == metadata.mls_proposals
                            && held.app_components == metadata.app_components
                    })
                    .unwrap_or_else(|| {
                        stock.classes.push(metadata.clone());
                        stock.classes.len() - 1
                    });
                stock.held.push(PreparedPrivateKeyPackage {
                    record,
                    not_after: metadata.not_after,
                    class,
                    leaf_signature_key: metadata.leaf_signature_key,
                });
            }
            selection.issuers.insert(*issuer, stock);
        }
        Ok(selection.issuers.get_mut(issuer).expect("prepared above"))
    }

    /// Select compatible stock from one pass's authenticated batch, using the
    /// current clock and existing usable-first/longest-fallback preference.
    /// Full current engine admission still decides every candidate returned.
    pub(crate) fn next_private_key_package_for_chat(
        &mut self,
        chat: &GroupId,
        issuer: &DeviceSlotId,
        selection: &mut PrivateKeyPackageSelection,
    ) -> Result<Option<ReceivedPrivateKeyPackage>, AppError> {
        let Some(exchange) = self.device_group_exchange()? else {
            return Ok(None);
        };
        let requirements = self
            .runtime
            .invite_key_package_requirements(chat)
            .map_err(marmot_session::SessionError::from)?;
        let now = self.wall_now_seconds();
        let stock = self.prepared_private_key_packages(issuer, &exchange, now, selection)?;
        for record in stock.compatible_records(&requirements, &BTreeSet::new(), now) {
            let sibling = SiblingKeyPackage {
                slot: *issuer,
                key_package: Self::received_private_key_package(record),
            };
            match self.runtime.sibling_add_refusal(chat, &sibling)? {
                None => return Ok(Some(record.clone())),
                Some(SiblingAddRefusal::KeyPackage) => {}
                Some(_) => return Ok(None),
            }
        }
        Ok(None)
    }

    pub(crate) fn received_private_key_package(record: &ReceivedPrivateKeyPackage) -> KeyPackage {
        KeyPackage::new(record.key_package.clone())
            .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current)
    }

    pub(crate) fn take_private_key_package_exact(
        &self,
        issuer: &DeviceSlotId,
        candidate: &ReceivedPrivateKeyPackage,
    ) -> Result<bool, AppError> {
        if candidate.issuer_slot_hex != hex::encode(issuer) {
            return Ok(false);
        }
        Ok(self
            .app_storage()?
            .take_received_private_key_package_exact(candidate, self.wall_now_seconds())?)
    }

    /// What this device's copy of `chat` says about the invitation it came
    /// in by, for the sibling it adds to show the chat as it stands here
    /// (mdk#3546).
    pub(crate) fn forwarded_invitation(&self, chat: &GroupId) -> ForwardedInvitation {
        let Some(group) = self.state_group_record(chat) else {
            return ForwardedInvitation::default();
        };
        let own = self.runtime.self_id();
        ForwardedInvitation {
            // A copy joined from an earlier sibling Welcome names this
            // account, which is no inviter to forward.
            inviter: group
                .welcomer_account_id_hex
                .and_then(|welcomer| <[u8; 32] as hex::FromHex>::from_hex(welcomer).ok())
                .filter(|welcomer| welcomer.as_slice() != own.as_slice()),
            confirmed: !group.pending_confirmation,
        }
    }

    /// Add the sibling in `sibling` to `chat` with the exact received
    /// `candidate` the caller admitted, then send the sibling Welcome owed once
    /// its Commit is published. The engine refuses the Add, writing nothing,
    /// unless both devices are tagged in the trusted device group and the
    /// chat names its relays; it checks a queued Add again at drain, and a
    /// refusal there retires the queued Add with its KeyPackage. The
    /// candidate must still be held and unexpired when claimed. Once claimed,
    /// the KeyPackage is spent either way and never handed back: an error after
    /// the engine took the Add reads the same as a refusal, and a KeyPackage
    /// returned then could reach two Welcomes. The one exception is
    /// `SiblingAddUnsettled`, which the engine answers before staging or
    /// queueing anything, so a gap fill that retries it spends no stock.
    /// Upkeep asks the sibling for more.
    pub(crate) async fn add_sibling_to_chat(
        &mut self,
        chat: &GroupId,
        sibling: &DeviceSlotId,
        candidate: ReceivedPrivateKeyPackage,
    ) -> Result<(), AppError> {
        // Candidate selection and claim publication can precede this final
        // preparation. Re-read the current generation before spending stock.
        // Already admitted/signed work has its own settlement owner.
        if !self.invitation_allows_sibling_add(chat)? {
            return Ok(());
        }
        let _ = self.runtime.ensure_group_hydrated(chat);
        let forwarded = self.forwarded_invitation(chat);
        let key_package = Self::received_private_key_package(&candidate);
        let sibling_kp = SiblingKeyPackage {
            slot: *sibling,
            key_package,
        };
        let device_group_id = self
            .device_group_exchange()
            .ok()
            .flatten()
            .map(|ex| ex.group_id);
        let epoch_state_before = self.runtime.epoch_state(chat);
        let after_epoch = epoch_state_before.as_ref().map(|state| {
            if state.is_resolving_local_publish() {
                state.epoch().0.saturating_sub(1)
            } else {
                state.epoch().0
            }
        });
        let had_queued_before = self
            .runtime
            .has_queued_outbound_intents(chat)
            .unwrap_or(false);
        let mut push_snapshot = match after_epoch {
            Some(after_epoch) => Some(self.record_push_snapshot_owed(chat, after_epoch)?),
            None => None,
        };
        match self.take_private_key_package_exact(sibling, &candidate) {
            Ok(true) => {}
            Ok(false) => {
                if let Some(snapshot) = push_snapshot.take() {
                    self.restore_push_snapshot_owed(snapshot);
                }
                return Err(AppError::DeviceGroupRefused("no_private_key_package"));
            }
            Err(error) => {
                if let Some(snapshot) = push_snapshot.take() {
                    self.restore_push_snapshot_owed(snapshot);
                }
                return Err(error);
            }
        }
        let audit_context = Self::local_human_action_context(
            "add_own_account_devices",
            vec!["members"],
            Vec::new(),
            Some(1),
        );
        let intent = SendIntent::AddOwnAccountDevices {
            group_id: chat.clone(),
            siblings: vec![sibling_kp],
            forwarded,
        };
        let sent = self
            .runtime
            .send_add_own_account_devices_with_ratchet_tree_delivery(
                intent,
                device_group_id.as_ref(),
                audit_context,
            )
            .await
            .map_err(AppError::from);
        if let Err(error) = &sent {
            if let Some(snapshot) = push_snapshot.take()
                && self.runtime.epoch_state(chat) == epoch_state_before
                && (had_queued_before
                    || !self
                        .runtime
                        .has_queued_outbound_intents(chat)
                        .unwrap_or(true))
            {
                self.restore_push_snapshot_owed(snapshot);
            }
            if (matches!(
                error.as_engine_error(),
                Some(EngineError::SiblingAddUnsettled { .. })
            ) || matches!(error, AppError::RatchetTreeBlobUploadFailed))
                && self
                    .app_storage()?
                    .return_received_private_key_package(&candidate, self.wall_now_seconds())?
            {
                // Back in stock as a hand-off would put it: this pass's selection
                // sees it again, and a chat waiting for this sibling's stock wakes.
                self.received_private_key_package_generation =
                    self.received_private_key_package_generation.wrapping_add(1);
                self.sibling_gap_stock_arrived(sibling);
            }
        }
        let effects = sent?;
        if let Err(error) = self
            .observe_recovery_evidence_then_fail_if_publish_failed(&effects)
            .await
        {
            if let Some(snapshot) = push_snapshot.take()
                && effects.queued.is_empty()
                && self.runtime.epoch_state(chat).is_some_and(|state| {
                    !state.is_resolving_local_publish() && Some(state.epoch().0) == after_epoch
                })
            {
                self.restore_push_snapshot_owed(snapshot);
            }
            return Err(error);
        }
        self.push_registration_share_queued |= push_snapshot.is_some() && effects.queued.is_empty();
        // The shared sender reads its device group's hold itself, and
        // leaves the durable Welcome owed if that readiness cannot be read.
        self.send_owed_sibling_welcomes(&[]).await;
        Ok(())
    }

    /// Send each sibling Welcome this device owes as a 461 in the trusted
    /// device group; a failure waits for the next pass.
    pub(crate) async fn send_owed_sibling_welcomes(&mut self, held: &[GroupId]) {
        if !self.app.device_groups_enabled() || self.runtime.maintenance_is_paused() {
            return;
        }
        if let Err(error) = self.try_send_owed_sibling_welcomes(held).await {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "send_owed_sibling_welcomes",
                error_kind = error.privacy_safe_kind(),
                "could not send owed sibling Welcomes"
            );
        }
    }

    fn retire_ended_sibling_welcome_resends(
        &mut self,
    ) -> Result<Vec<SiblingWelcomeCarrierIds>, AppError> {
        // Retirement prepares/sends nothing and remains possible while DG
        // readiness holds new carriers. The engine durably terminalizes expiry
        // before we forget timing/high-water state.
        let storage = self.app_storage()?;
        let batch = storage
            .sibling_welcome_resend_batch(self.sibling_welcome_retirement_cursor.as_deref(), 32)?;
        if batch.is_empty() {
            self.sibling_welcome_retirement_cursor = None;
        }
        let account_storage = self.account_storage()?;
        let mut retained = Vec::new();
        for (id, carrier) in batch {
            let original_id = MessageId::new(id.clone());
            let is_recovery = match cgka_traits::storage::MessageStorage::get_message(
                &account_storage,
                &original_id,
            ) {
                Ok(record) => matches!(
                    cgka_traits::message::StoredMessagePayload::decode(&record.payload),
                    Ok(cgka_traits::message::StoredMessagePayload::OutboundSiblingRecoveryWelcome {
                        ..
                    })
                ),
                Err(cgka_traits::storage::StorageError::NotFound) => false,
                Err(error) => return Err(error.into()),
            };
            let ended = if is_recovery {
                self.runtime.sibling_recovery_welcome_resend_has_ended(
                    &original_id,
                    Timestamp(self.wall_now_seconds()),
                )?
            } else {
                self.runtime.sibling_welcome_resend_has_ended(
                    &original_id,
                    Timestamp(self.wall_now_seconds()),
                )?
            };
            if ended {
                storage.delete_sibling_welcome_resend(&id)?;
            } else {
                retained.push((id.clone(), carrier));
            }
            self.sibling_welcome_retirement_cursor = Some(id);
        }
        Ok(retained)
    }

    /// Nothing goes out until this device's own leaf is tagged, since its
    /// sibling would refuse it. Each 461 is pinned to the epoch whose tag was
    /// read: the engine encrypts it under that epoch or refuses it before
    /// writing anything, and never queues it behind a commit that may change
    /// the tag. A refused one leaves its Welcome owed, with no carrier, and
    /// the pass stops there; the next pass reads the tag again. A Welcome
    /// carried by a 461 this process sent waits for that 461's outcome; one
    /// carried before the app last stopped is sent again, since its 461 may
    /// never have left. One from a slot other than this device's, or to a
    /// device the roster no longer lists, waits until it expires.
    async fn try_send_owed_sibling_welcomes(&mut self, held: &[GroupId]) -> Result<(), AppError> {
        let resends = match self.retire_ended_sibling_welcome_resends() {
            Ok(retained) => retained,
            Err(error) => {
                tracing::warn!(target: TRACE_TARGET, method = "try_send_owed_sibling_welcomes",
                    error_kind = error.privacy_safe_kind(), "could not retire ended sibling Welcome timing");
                Vec::new()
            }
        };
        let Some(exchange) = self.device_group_exchange()? else {
            return Ok(());
        };
        let now_ms = super::recovery::wall_now_ms()?;
        // Immediate post-create/post-Add callers have no precomputed hold
        // list. Read this device group directly even then; an error defers
        // sending through the outer error path, never treating unknown as
        // an empty hold. Other groups need not be hydrated to deliver a 461.
        if held.contains(&exchange.group_id)
            || !exchange.tagged
            || self.epoch_gap_holds_group(&exchange.group_id, now_ms)?
        {
            return Ok(());
        }
        let account_storage = self.account_storage()?;
        let storage = account_storage.app_storage();
        let mut gone = None;
        for (id, carrier) in &resends {
            use cgka_traits::message::{MessageState, StoredMessagePayload};
            use cgka_traits::storage::{MessageStorage as _, StorageError};
            let original_id = MessageId::new(id.clone());
            let (is_recovery, target) = match account_storage.get_message(&original_id) {
                Ok(record) if record.state != MessageState::Failed => {
                    match StoredMessagePayload::decode(&record.payload) {
                        Ok(StoredMessagePayload::OutboundSiblingWelcome { welcome, .. }) => (
                            false,
                            SiblingWelcome::decode(&welcome)
                                .ok()
                                .map(|welcome| welcome.to),
                        ),
                        Ok(StoredMessagePayload::OutboundSiblingRecoveryWelcome {
                            recovery_welcome,
                            ..
                        }) => (
                            true,
                            std::str::from_utf8(&recovery_welcome)
                                .ok()
                                .and_then(|s| {
                                    marmot_session::SiblingRecoveryMessage::decode(s).ok()
                                })
                                .and_then(|msg| match msg {
                                    marmot_session::SiblingRecoveryMessage::RecoveryWelcome(rw) => {
                                        Some(rw.to)
                                    }
                                    _ => None,
                                }),
                        ),
                        _ => (false, None), // The engine retains its existing terminal/decode handling.
                    }
                }
                Ok(_) | Err(StorageError::NotFound) => (false, None),
                Err(error) => return Err(error.into()),
            };
            if let Some(entry) = target.and_then(|slot| exchange.roster.devices.get(&slot))
                && !storage.sibling_welcome_resend_is_due(id, entry.linked_at)?
            {
                continue;
            }
            if let Some(target) = target
                && !exchange.roster.devices.contains_key(&target)
            {
                // Expiry/origin retirement still precedes a temporary hold.
                let ended = if is_recovery {
                    self.runtime.sibling_recovery_welcome_resend_has_ended(
                        &original_id,
                        Timestamp(now_ms / 1_000),
                    )?
                } else {
                    self.runtime
                        .sibling_welcome_resend_has_ended(&original_id, Timestamp(now_ms / 1_000))?
                };
                if ended {
                    storage.delete_sibling_welcome_resend(id)?;
                    continue;
                }
                if gone.is_none() {
                    gone = Some(self.gone_device_slots(&exchange.group_id, &exchange.roster)?);
                }
                if !gone.as_ref().is_some_and(|slots| slots.contains(&target)) {
                    continue;
                }
            }
            let outcome = if is_recovery {
                self.runtime.rearm_sibling_recovery_welcome(
                    &original_id,
                    carrier,
                    Timestamp(now_ms / 1_000),
                    &exchange.roster,
                )?
            } else {
                self.runtime.rearm_sibling_welcome(
                    &original_id,
                    carrier,
                    Timestamp(now_ms / 1_000),
                    &exchange.roster,
                )?
            };
            match outcome {
                marmot_session::SiblingWelcomeResendOutcome::Complete => {
                    storage.delete_sibling_welcome_resend(id)?;
                }
                marmot_session::SiblingWelcomeResendOutcome::Rearmed => {
                    if is_recovery {
                        self.device_group_work_changed = true;
                    }
                }
                marmot_session::SiblingWelcomeResendOutcome::Held => {}
            }
        }
        let excluded = self.excluded_sibling_slots(&exchange)?;
        let mut sent = 0usize;
        let owed_list = self
            .runtime
            .owed_sibling_welcomes(Timestamp(self.wall_now_seconds()))?;
        let owed_ids: std::collections::HashSet<&MessageId> =
            owed_list.iter().map(|owed| &owed.id).collect();
        {
            use cgka_traits::storage::MessageStorage as _;
            self.sibling_welcome_retry_at.retain(|id, _| {
                owed_ids.contains(id)
                    || self
                        .engine_storage
                        .get_message(id)
                        .is_ok_and(|record| record.state == cgka_traits::MessageState::Sent)
            });
        }
        if !owed_list.is_empty()
            && self
                .runtime
                .epoch_state(&exchange.group_id)
                .is_some_and(|state| state.is_resolving_local_publish())
        {
            self.device_group_work_changed = true;
            return Ok(());
        }
        let now_secs = self.wall_now_seconds();
        for owed in owed_list {
            if self
                .sibling_welcome_retry_at
                .get(&owed.id)
                .is_some_and(|&(_, retry_at)| retry_at > now_secs)
            {
                continue;
            }
            if let Some(carrier) = &owed.carrier
                && (self.sibling_welcome_carriers.contains(carrier)
                    || !self
                        .runtime
                        .sibling_welcome_send_failed(&owed.id, carrier)?)
            {
                continue;
            }
            let Some(welcome) = Self::sendable_sibling_welcome(&owed, &exchange, &excluded) else {
                continue;
            };
            let mut event = self.device_group_event(
                KIND_SIBLING_WELCOME,
                base64::engine::general_purpose::STANDARD.encode(&owed.content),
            )?;
            if let Some((reserved, created_at)) =
                storage.sibling_welcome_carrier_reservation(owed.id.as_slice())?
            {
                event = cgka_traits::MarmotAppEvent::new(
                    event.pubkey,
                    created_at,
                    event.kind,
                    event.tags,
                    event.content,
                );
                if hex::decode(&event.id)?.as_slice() != reserved.as_slice() {
                    return Err(StorageError::Backend(
                        "reserved sibling Welcome carrier differs".into(),
                    )
                    .into());
                }
            }
            let carrier = hex::decode(&event.id)?;
            // Reserve the actual rumor's time and attach its exact carrier
            // together, before any external effect. A backward clock holds a
            // new generation; an unexposed retry may reuse its reservation.
            let carried = self.runtime.reserve_sibling_welcome_carrier(
                &owed.id,
                &exchange.group_id,
                &welcome.to,
                &carrier,
                event.created_at,
            )?;
            if !carried {
                continue;
            }
            self.sibling_welcome_carriers.insert(carrier.clone());
            // A 461 whose send failed, or whose outcome is unknown after an
            // error, leaves the Welcome owed again: a second 461 for it
            // joins nothing twice.
            let result = self
                .send_device_group_event_at(&exchange.group_id, event, Some(exchange.pin))
                .await;
            if matches!(result, Ok(true)) {
                sent += 1;
                continue;
            }
            let cleared = self.runtime.sibling_welcome_send_failed(&owed.id, &carrier);
            // Keep the in-flight marker across a failed clear only for
            // `Ok(false)` (where a retained effects batch will replay and
            // settle the refusal with backoff). On `Err`, no retained refusal
            // batch will clear the marker; leaving it set would strand the
            // Welcome until restart.
            if result.is_err() || cleared.is_ok() {
                self.sibling_welcome_carriers.remove(&carrier);
            }
            let cleared = cleared?;
            if matches!(result, Ok(false)) {
                // Record refusal backoff only when this call clears the stored
                // carrier; `settle_sibling_welcome_carriers` records it when
                // drain observation settled the carrier first.
                if cleared {
                    self.record_sibling_welcome_refusal_backoff(&owed.id);
                }
                continue;
            }
            // Refused before anything was encrypted: the epoch moved or is
            // about to, so the tag read is stale. Stop this pass cleanly
            // without queuing, and mark device-group work owed (with a prompt
            // retry on a settled mismatch) so remaining Welcomes are never
            // stranded.
            if let Err(error) = &result {
                match error.as_engine_error() {
                    Some(EngineError::AppMessageEpochMismatch { .. }) => {
                        self.device_group_work_changed = true;
                        let retry_at = self.wall_now_seconds().saturating_add(1);
                        self.device_group_retry_at = Some(
                            self.device_group_retry_at
                                .map_or(retry_at, |next| next.min(retry_at)),
                        );
                        break;
                    }
                    Some(EngineError::AppMessageEpochUnsettled { .. }) => {
                        self.device_group_work_changed = true;
                        break;
                    }
                    _ => {}
                }
            }
            result?;
        }
        if sent > 0 {
            tracing::debug!(
                target: TRACE_TARGET,
                method = "send_owed_sibling_welcomes",
                sent,
                "sent sibling Welcomes"
            );
        }
        Ok(())
    }

    fn sendable_sibling_welcome(
        owed: &marmot_session::OwedSiblingWelcome,
        exchange: &Exchange,
        excluded: &std::collections::HashSet<DeviceSlotId>,
    ) -> Option<SiblingWelcome> {
        let welcome = SiblingWelcome::decode(&owed.content).ok()?;
        if welcome.from != exchange.own_slot
            || !exchange.is_sibling(&welcome.to)
            || excluded.contains(&welcome.to)
            || !exchange
                .roster
                .devices
                .get(&welcome.to)
                .is_some_and(|entry| {
                    matches!(
                        entry.status,
                        cgka_traits::app_components::DeviceStatusV1::Active
                            | cgka_traits::app_components::DeviceStatusV1::Inactive
                    )
                })
            || !exchange.link_made(&welcome.to)
        {
            return None;
        }
        Some(welcome)
    }

    /// Whether any outbound sibling Welcome is sendable now (not already
    /// in-flight in this process, matching this device's slot and an active
    /// or inactive made sibling). Strictly read-only (never persists withdrawn
    /// retirements) and O(1) when no stored outbound sibling Welcomes exist.
    /// Backed-off Welcomes (after `Ok(false)` relay refusal) and Welcomes
    /// blocked by an epoch-gap hold report their wake time via `at` rather
    /// than keeping `owed` armed every 15 s.
    pub(crate) fn has_sendable_owed_sibling_welcomes(
        &self,
        held: &[(GroupId, Timestamp)],
    ) -> Result<(bool, Option<u64>), AppError> {
        let token = self.engine_storage.cgka_message_write_token()?;
        if let Some(token) = token
            && *self
                .sibling_welcomes_empty_token
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                == Some(token)
        {
            return Ok((false, None));
        }
        let now_secs = self.wall_now_seconds();
        let peek = self
            .runtime
            .peek_owed_sibling_welcomes(Timestamp(now_secs))?;
        if !peek.has_stored_rows {
            if let Some(token) = token
                && self.engine_storage.cgka_message_write_token()? == Some(token)
            {
                *self
                    .sibling_welcomes_empty_token
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(token);
            }
            return Ok((false, None));
        }
        let mut candidates = Vec::new();
        for owed in peek.owed {
            if let Some(carrier) = &owed.carrier
                && (self.sibling_welcome_carriers.contains(carrier)
                    || self.runtime.sibling_welcome_carrier_in_flight(carrier)?)
            {
                continue;
            }
            candidates.push(owed);
        }
        if candidates.is_empty() {
            return Ok((false, None));
        }
        let Some(group_id) = self.trusted_device_group()? else {
            return Ok((false, None));
        };
        let hold_until = held
            .iter()
            .find(|(group, _)| *group == group_id)
            .map(|(_, until)| until.0);
        let exchange = match self.loaded_device_group_exchange()? {
            super::device_group::LoadedExchange::Ready(exchange) => exchange,
            super::device_group::LoadedExchange::Unhydrated => {
                // Device group not yet hydrated in memory: let the next pass
                // hydrate and evaluate eligibility (respecting any active hold).
                return Ok(match hold_until {
                    Some(until) => (false, Some(until)),
                    None => (true, None),
                });
            }
            super::device_group::LoadedExchange::Ineligible => {
                return Ok((false, None));
            }
        };
        if !exchange.tagged {
            return Ok((false, None));
        }
        let excluded = self.excluded_sibling_slots(&exchange)?;
        let mut immediately_owed = false;
        let mut earliest_at: Option<u64> = None;
        for owed in &candidates {
            if Self::sendable_sibling_welcome(owed, &exchange, &excluded).is_none() {
                continue;
            }
            let retry_at = self
                .sibling_welcome_retry_at
                .get(&owed.id)
                .map(|&(_, at)| at)
                .filter(|&at| at > now_secs);
            match (retry_at, hold_until) {
                (Some(at), Some(hold)) => {
                    let wake = at.max(hold);
                    earliest_at = Some(earliest_at.map_or(wake, |prev| prev.min(wake)));
                }
                (Some(at), None) => {
                    earliest_at = Some(earliest_at.map_or(at, |prev| prev.min(at)));
                }
                (None, Some(hold)) => {
                    earliest_at = Some(earliest_at.map_or(hold, |prev| prev.min(hold)));
                }
                (None, None) => {
                    immediately_owed = true;
                }
            }
        }
        Ok((immediately_owed, earliest_at))
    }

    /// Extract decoded published/failed app-event carrier ids for the
    /// account's device tag group from `effects`. Returns `None` when no
    /// device tag group is active or `effects` carries no messages for it.
    pub(crate) fn device_group_effect_carriers(
        &self,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Option<DeviceGroupEffectCarriers> {
        let device_group = self.runtime.device_tag_group()?;
        let carrier = |group_id: &GroupId, app_event_id: &str| {
            (group_id == device_group)
                .then(|| hex::decode(app_event_id).ok())
                .flatten()
        };
        let published: Vec<Vec<u8>> = effects
            .published_app_messages
            .iter()
            .filter_map(|message| carrier(&message.group_id, &message.app_event_id))
            .collect();
        let failed: Vec<Vec<u8>> = effects
            .failed_app_messages
            .iter()
            .filter_map(|message| carrier(&message.group_id, &message.app_event_id))
            .collect();
        if published.is_empty() && failed.is_empty() {
            return None;
        }
        Some(DeviceGroupEffectCarriers { published, failed })
    }

    fn record_sibling_welcome_refusal_backoff(&mut self, id: &MessageId) {
        // All device-group relays refused this 461 (for example, `too-large` or
        // temporary rejection). Pace retries with exponential backoff
        // (60 s -> 4 m -> 16 m -> 1 h) instead of republishing every 15 s until
        // KeyPackage expiry (mdk#5231).
        let attempts = self
            .sibling_welcome_retry_at
            .get(id)
            .map_or(0, |&(attempts, _)| attempts)
            .saturating_add(1);
        let shift = attempts.saturating_sub(1).min(3).saturating_mul(2);
        let delay = (60u64 << shift).min(60 * 60);
        let retry_at = self.wall_now_seconds().saturating_add(delay);
        self.sibling_welcome_retry_at
            .insert(id.clone(), (attempts, retry_at));
    }

    /// Settle every sibling Welcome a 461 in `effects` carried: delivered
    /// once published, owed again once it reached no one. A 461 goes only
    /// to the device group this device tags from, so effects from other
    /// groups read nothing. Each carrier is held in the in-flight set before
    /// the fallible lookup (including post-restart resumed fanouts) until the
    /// lookup and its settlement succeed, unmatched non-Welcome carriers are
    /// removed once lookup succeeds, and refusal backoff is recorded only
    /// when settlement clears the stored carrier.
    pub(crate) fn settle_sibling_welcome_carriers(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<(), AppError> {
        let Some(DeviceGroupEffectCarriers { published, failed }) =
            self.device_group_effect_carriers(effects)
        else {
            return Ok(());
        };
        for carrier in published.iter().chain(&failed) {
            self.sibling_welcome_carriers.insert(carrier.clone());
        }
        #[cfg(test)]
        if std::mem::take(&mut self.fail_next_sibling_welcome_carrier_lookup) {
            return Err(StorageError::Busy(
                "injected sibling Welcome carrier lookup failure".into(),
            )
            .into());
        }
        let carriers: Vec<&[u8]> = published.iter().chain(&failed).map(Vec::as_slice).collect();
        let carried = self
            .runtime
            .carried_sibling_welcomes_for_carriers(&carriers)?;
        for carrier in published.iter().chain(&failed) {
            if !carried.iter().any(|(_, c)| c == carrier) {
                self.sibling_welcome_carriers.remove(carrier);
            }
        }
        for (id, carrier) in carried {
            if published.contains(&carrier) {
                if let Some(observation) = effects
                    .published_app_messages
                    .iter()
                    .find(|message| {
                        hex::decode(&message.app_event_id).ok().as_deref() == Some(&carrier)
                    })
                    .and_then(|message| message.publication_observation)
                {
                    self.app_storage()?.record_sibling_welcome_publication(
                        id.as_slice(),
                        &carrier,
                        observation,
                    )?;
                }
                self.runtime.sibling_welcome_delivered(&id, &carrier)?;
                self.sibling_welcome_retry_at.remove(&id);
                self.sibling_welcome_carriers.remove(&carrier);
            } else if failed.contains(&carrier) {
                let cleared = self.runtime.sibling_welcome_send_failed(&id, &carrier)?;
                self.sibling_welcome_carriers.remove(&carrier);
                if cleared {
                    self.record_sibling_welcome_refusal_backoff(&id);
                }
            }
        }
        Ok(())
    }

    /// Need `want` usable KeyPackages of `ciphersuite` from `issuer`, a burst
    /// for adding it to many chats (3.5). A larger need than before is asked
    /// for at the next upkeep, not an hour after the last request.
    pub(crate) fn want_private_key_packages_for_ciphersuite(
        &mut self,
        issuer: &DeviceSlotId,
        ciphersuite: u16,
        want: u32,
    ) -> Result<(), AppError> {
        if !self
            .runtime
            .supported_ciphersuite_ids()
            .contains(&ciphersuite)
        {
            return Ok(());
        }
        let storage = self.app_storage()?;
        let issuer_slot_hex = hex::encode(issuer);
        let want = want.clamp(1, MAX_PRIVATE_KEY_PACKAGE_WANT);
        let need =
            storage.private_key_package_need_for_ciphersuite(&issuer_slot_hex, ciphersuite)?;
        if need.as_ref().is_some_and(|need| need.need >= want) {
            return Ok(());
        }
        storage.put_private_key_package_need_for_ciphersuite(
            &issuer_slot_hex,
            ciphersuite,
            want,
            None,
        )?;
        Ok(())
    }

    /// Discard everything exchanged with `sibling` (3.6): the KeyPackages
    /// issued to it, keys included, and those it handed over. Removing a
    /// device (`device_removal`) calls this for each `removed` slot.
    pub(crate) fn discard_private_key_packages_of(
        &mut self,
        sibling: &DeviceSlotId,
    ) -> Result<(), AppError> {
        let sibling_hex = hex::encode(sibling);
        self.runtime
            .discard_private_key_packages(self.wall_now_seconds(), Some(sibling))?;
        let storage = self.app_storage()?;
        if let Ok(issued) = self.runtime.issued_private_key_packages() {
            let live_ref_hexes: HashSet<String> = issued
                .iter()
                .map(|record| hex::encode(&record.key_package_ref))
                .collect();
            let _ = storage.retain_private_key_package_hand_off_events(&live_ref_hexes);
        }
        storage.delete_received_private_key_packages_from(&sibling_hex)?;
        Ok(())
    }

    /// Clear `requested_at` and `last_request_event_id` when an own kind `459`
    /// request is withdrawn by device-group branch selection so unmet stock
    /// needs re-request promptly instead of waiting `REQUEST_INTERVAL_SECS`
    /// (mdk#5230).
    ///
    /// Matches by exact `last_request_event_id` across reopen, even when
    /// multiple requests were sent in the same second or a 3-device fork
    /// temporarily removes that sibling from `exchange.siblings()`.
    pub(crate) fn private_key_package_request_withdrawn(
        &mut self,
        group_id: &GroupId,
        app_event_id: &str,
    ) -> Result<(), AppError> {
        if self.trusted_device_group()?.as_ref() != Some(group_id) {
            return Ok(());
        }
        if self
            .app_storage()?
            .clear_private_key_package_request_by_event(app_event_id)?
        {
            self.device_group_work_changed = true;
            self.maintenance_due_dirty_from_client = true;
        }
        Ok(())
    }

    /// Unmark `hand_off_queued` for still-counted KeyPackages owned by an own
    /// kind `460` hand-off that was withdrawn by device-group branch selection
    /// so upkeep re-sends them promptly (mdk#5230).
    ///
    /// Ownership is persisted durably in `private_key_package_hand_off_events`,
    /// so both in-process and post-reopen withdrawals unqueue only the exact
    /// withdrawn batch's still-counted references.
    pub(crate) fn private_key_package_hand_off_withdrawn(
        &mut self,
        group_id: &GroupId,
        app_event_id: &str,
    ) -> Result<(), AppError> {
        if self.trusted_device_group()?.as_ref() != Some(group_id) {
            return Ok(());
        }
        let group_id_hex = hex::encode(group_id.as_slice());
        let storage = self.app_storage()?;
        let owned_hexes =
            storage.private_key_package_hand_off_refs_for_event(&group_id_hex, app_event_id)?;
        if owned_hexes.is_empty() {
            return Ok(());
        }
        let owned_refs: HashSet<Vec<u8>> = owned_hexes
            .into_iter()
            .filter_map(|ref_hex| hex::decode(ref_hex).ok())
            .collect();
        let mut matching_refs = Vec::new();
        let mut had_counted = false;
        for record in self.runtime.issued_private_key_packages()? {
            if record.counted && owned_refs.contains(&record.key_package_ref) {
                had_counted = true;
                if record.hand_off_queued {
                    matching_refs.push(record.key_package_ref);
                }
            }
        }
        if !matching_refs.is_empty() {
            self.runtime
                .set_private_key_package_hand_offs_queued(&matching_refs, false)?;
        }
        storage
            .delete_private_key_package_hand_off_events_for_event(&group_id_hex, app_event_id)?;
        if had_counted {
            self.device_group_work_changed = true;
            self.maintenance_due_dirty_from_client = true;
        }
        Ok(())
    }

    /// Unmark `hand_off_queued` for every still-owned KeyPackage reference
    /// belonging to a kind `460` hand-off that failed terminally with zero
    /// relay acknowledgements (including uncounted packages from an
    /// out-of-order burst), delete its ownership and `device_group_messages`
    /// rows, and avoid arming a 15 s relay-refusal retry loop (mdk#5230).
    pub(crate) fn private_key_package_hand_off_send_failed(
        &mut self,
        group_id: &GroupId,
        app_event_id: &str,
    ) -> Result<(), AppError> {
        if self.trusted_device_group()?.as_ref() != Some(group_id) {
            return Ok(());
        }
        let group_id_hex = hex::encode(group_id.as_slice());
        let storage = self.app_storage()?;
        let owned_hexes =
            storage.private_key_package_hand_off_refs_for_event(&group_id_hex, app_event_id)?;
        if !owned_hexes.is_empty() {
            let owned_refs: HashSet<Vec<u8>> = owned_hexes
                .into_iter()
                .filter_map(|ref_hex| hex::decode(ref_hex).ok())
                .collect();
            let matching_refs: Vec<Vec<u8>> = self
                .runtime
                .issued_private_key_packages()?
                .into_iter()
                .filter(|record| {
                    record.hand_off_queued && owned_refs.contains(&record.key_package_ref)
                })
                .map(|record| record.key_package_ref)
                .collect();
            if !matching_refs.is_empty() {
                self.runtime
                    .set_private_key_package_hand_offs_queued(&matching_refs, false)?;
            }
            storage.delete_private_key_package_hand_off_events_for_event(
                &group_id_hex,
                app_event_id,
            )?;
        }
        self.warn_delete_device_group_message_by_event(group_id, app_event_id);
        Ok(())
    }
}

pub(crate) struct DeviceGroupEffectCarriers {
    pub(crate) published: Vec<Vec<u8>>,
    pub(crate) failed: Vec<Vec<u8>>,
}
