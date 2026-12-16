//! Adding linked siblings to chats (mdk#2628 3.5c/3.5d, D14/D70).
//! A new chat includes eligible siblings from private stock in its founding
//! Add; the post-link pass below handles older chats the approver already holds.
//!
//! Once a link this device approved is made, this device, and only it, adds
//! the new device to each of its chats that takes a same-account Add, when
//! the new device's "add to all my chats" setting is on (device-group.md,
//! "Approving"). Each Add uses one of the private KeyPackages the new device
//! handed this device, never a published one, and its sibling Welcome goes
//! out as a 461 (3.5b-2); the chat's history follows from the confirmed Add
//! (4.2b). Other devices add it only through gap filling (3.5e), and leave
//! it to this device while this device is active (mdk#3537): for
//! [`LINK_CHAT_ADD_SECS`] after the roster's `linked_at`, until this
//! device's last heartbeat, or that `linked_at`, is
//! [`APPROVER_ACTIVE_SECS`](super::device_heartbeats::APPROVER_ACTIVE_SECS)
//! old, in the chats this device holds a leaf in. This pass publishes no
//! gap-fill claim; it, and this device's own gap filling, pass over a chat
//! while another linked device holds a live claim to add the new device
//! there, whatever its slot, as after this device came back to find its
//! siblings had taken over.
//! A sibling from before that rule still fills at once.
//!
//! - Each maintenance pass reads the chats anew: every chat this device is in
//!   and can commit in, in chat-list order, so the chats the user sees first
//!   get the device first, and a restart picks up where it stopped.
//! - A chat already holds the device when one of this account's leaves there
//!   carries the device's tag, or has the signature key the device tags with,
//!   as a leaf from an invite before the link, which carries no tag, does: an
//!   MDK device signs every KeyPackage and leaf in a suite with that suite's
//!   one key. A chat of another suite than the device group's, such as a
//!   classical chat from before a post-quantum link, holds the device by its
//!   key in that suite, which its handed-over private KeyPackages carry: its
//!   leaf there may carry the tag of an abandoned device group. A client
//!   whose leaves are not signed with its tag key can hold an untagged leaf
//!   from before its link under another key. That chat gets a second
//!   leaf, whose 461 the device holds while its own copy is active (D72): a
//!   stated limit.
//! - A device this device's user decided to remove gets no Add while that
//!   removal waits to commit, or after branch selection drops it.
//! - Nor does a device in a slot a roster state this device applied held as
//!   `removed`, whichever device decided that removal, while this device
//!   keeps the key that record carried (`held_as_removed`): after branch
//!   selection drops the record, and for a later link of the slot
//!   (device-group.md, "Adding the new device to chats").
//! - A chat with this device's commit queued, in flight or settling waits for
//!   a later pass, so an Add is never doubled.
//! - A chat holding an invitation decision waits until this device's
//!   broadcast has sent that decision to the new device, so the decision goes
//!   out ahead of the chat's Welcome and the device does not show a chat its
//!   account accepted as an invitation (mdk#3556).
//! - Before a chat takes a KeyPackage, the engine checks the Add against the
//!   KeyPackage it would use, writing nothing. A chat that would refuse takes
//!   none: one that takes no same-account Add at all is listed by
//!   [`AppClient::chats_closed_to_linked_devices`], and the inventory the
//!   new device gets counts them; one whose requirements the device's
//!   KeyPackages don't meet is passed over.
//! - It asks the new device for one KeyPackage per chat still owed (at most
//!   100 a request), beyond the usual stock of 10, and adds at most
//!   [`LINK_CHAT_ADDS_PER_PASS`] chats a pass.
//! - The work lasts [`LINK_CHAT_ADD_SECS`] after the link was made. Gap
//!   filling covers what is left after that.

use cgka_traits::GroupId;
use cgka_traits::app_components::{DeviceRosterV1, DeviceSlotId, DeviceStatusV1, DeviceTagClaim};
use cgka_traits::engine::SiblingKeyPackage;
use std::collections::{BTreeSet, HashSet};
use storage_sqlite::{ChatListQuery, DeviceLinkOutcome, ReceivedPrivateKeyPackage};

use super::AppClient;
use super::device_group::{Exchange, device_slot};
use super::private_key_packages::{ChatStockSupport, PrivateKeyPackageSelection};
use crate::{
    AppError, ChatClosedToLinkedDevices, ChatClosedToLinkedDevicesReason, unix_now_seconds,
};

const TRACE_TARGET: &str = "marmot_app::client::linked_device_chats";

/// The most chats one maintenance pass adds a new device to. Each Add is a
/// chat Commit, a 461 and the chat's history in the device group; capping to
/// one per pass with a randomized cooldown between passes spreads onboarding
/// across time so relays do not see a synchronized burst of Adds across every
/// chat an account holds.
pub(crate) const LINK_CHAT_ADDS_PER_PASS: usize = 1;

/// Randomized cooldown between linked-device chat Adds while more chats remain
/// owed, avoiding back-to-back onboarding Commit bursts.
pub(crate) const LINK_CHAT_ADD_PACE_MIN_SECS: u64 = 2;
pub(crate) const LINK_CHAT_ADD_PACE_MAX_SECS: u64 = 10;

/// Per-`(chat, device)` retry backoff after a failed onboarding Add so a single
/// persistently failing chat cannot monopolize `LINK_CHAT_ADDS_PER_PASS = 1`
/// and hold back later chats or sibling gap filling.
pub(crate) const LINK_CHAT_ADD_FAILURE_BACKOFF_SECS: u64 = 60;

/// How long after a link is made the approving device keeps adding the new
/// device to its chats: as long as it owes the device a chat's history
/// (D76), which each Add sends.
pub(crate) const LINK_CHAT_ADD_SECS: u64 = 7 * 24 * 60 * 60;

/// A new device this device adds to its chats.
pub(super) struct NewDevice {
    pub(super) link_ref: String,
    pub(super) slot: DeviceSlotId,
    /// The signature key the device tags its leaves with.
    tag_signature_key: Vec<u8>,
    /// The device's signature keys in other suites, from its handed-over
    /// private KeyPackages: its leaves in a chat of another suite than the
    /// device group's carry one of these, not its tag key (mdk#3973).
    stock_signature_keys: BTreeSet<Vec<u8>>,
    pub(super) expires_at: u64,
}

enum LinkMembership {
    Missing,
    Present,
    Ineligible,
}

impl AppClient {
    /// One pass; a failure waits for the next one. Return how many Add
    /// attempts used the per-pass budget, so gap filling shares its remainder.
    pub(crate) async fn add_linked_devices_to_chats(
        &mut self,
        held: &[GroupId],
        selection: &mut PrivateKeyPackageSelection,
    ) -> usize {
        if !self.app.device_groups_enabled() || self.runtime.maintenance_is_paused() {
            return 0;
        }
        let now = unix_now_seconds();
        self.link_chat_add_failed_until
            .retain(|_, until| *until > now);
        if let Err(error) = self.prune_link_chat_progress(now) {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "prune_link_chat_progress",
                error_kind = error.privacy_safe_kind(),
                "could not prune expired link progress"
            );
        }
        if self.link_chat_add_due_at.is_some_and(|at| now < at) {
            self.send_recorded_acceptances().await;
            // Hold the pass budget so sibling gap filling respects the cooldown.
            return LINK_CHAT_ADDS_PER_PASS;
        }
        self.link_chat_add_due_at = None;
        let mut budget = LINK_CHAT_ADDS_PER_PASS;
        let mut more_owed = false;
        if let Err(error) = self
            .try_add_linked_devices_to_chats(held, &mut budget, &mut more_owed, selection)
            .await
        {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "add_linked_devices_to_chats",
                error_kind = error.privacy_safe_kind(),
                "could not add linked devices to chats"
            );
        }
        let used = LINK_CHAT_ADDS_PER_PASS - budget;
        if used > 0
            && more_owed
            && !self
                .runtime
                .maintenance_timing()
                .contention_jitter_max
                .is_zero()
        {
            let delay = cgka_traits::EntropySource::sample_inclusive(
                &cgka_traits::OsEntropy,
                LINK_CHAT_ADD_PACE_MIN_SECS,
                LINK_CHAT_ADD_PACE_MAX_SECS,
            );
            self.link_chat_add_due_at = Some(unix_now_seconds().saturating_add(delay));
        }
        self.send_recorded_acceptances().await;
        used
    }

    /// Each device and each chat is handled on its own: one that fails never
    /// holds the others back, and the first failure is returned at the end.
    async fn try_add_linked_devices_to_chats(
        &mut self,
        held: &[GroupId],
        budget: &mut usize,
        more_owed: &mut bool,
        selection: &mut PrivateKeyPackageSelection,
    ) -> Result<(), AppError> {
        let Some(exchange) = self.device_group_exchange()? else {
            return Ok(());
        };
        if held.contains(&exchange.group_id) || !exchange.tagged {
            return Ok(());
        }
        let new_devices = self.devices_to_add_to_chats(&exchange, unix_now_seconds())?;
        if new_devices.is_empty() {
            return Ok(());
        }
        let (chats, mut scan_complete) = self.sibling_commit_chats_in_list_order()?;
        let mut first_error: Option<AppError> = None;
        let closed = match self.closed_chats(&chats) {
            Ok(closed) => closed.into_iter().map(|(chat, _)| chat).collect(),
            Err(error) => {
                scan_complete = false;
                first_error.get_or_insert(error);
                Vec::new()
            }
        };
        // Chats whose acceptance this scan recorded: no device is added to
        // them before that acceptance is sent, after the scan.
        let mut awaiting_acceptance = HashSet::new();
        for mut device in new_devices {
            match self.device_setting_ready(&exchange, &device.slot, |settings| {
                settings.add_to_all_chats
            }) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(error) => {
                    first_error.get_or_insert(error);
                    continue;
                }
            }
            // Unreadable stock names no key here: an Add takes that stock
            // too, and reports the failure for this device.
            device.stock_signature_keys = self
                .prepared_private_key_packages(
                    &device.slot,
                    &exchange,
                    unix_now_seconds(),
                    selection,
                )
                .map(|stock| stock.leaf_signature_keys())
                .unwrap_or_default();
            let mut owed = Vec::new();
            let mut expected = Vec::new();
            let mut stock_wanted = std::collections::BTreeMap::<u16, u32>::new();
            let mut complete = scan_complete;
            for chat in &chats {
                match self.link_chat_membership(&exchange.roster, &device, chat) {
                    Ok(LinkMembership::Missing) => {
                        match self.chat_stock_support(
                            chat,
                            &exchange,
                            &device.slot,
                            unix_now_seconds(),
                            selection,
                        ) {
                            Ok(ChatStockSupport::Unsupported) => {}
                            Ok(_) => {
                                match self.runtime.group_ciphersuite_id(chat) {
                                    Ok(ciphersuite) => {
                                        let count = stock_wanted.entry(ciphersuite).or_default();
                                        *count = count.saturating_add(1);
                                    }
                                    Err(error) => {
                                        first_error.get_or_insert(error.into());
                                    }
                                }
                                owed.push(chat.clone());
                                expected.push(chat);
                            }
                            Err(error) => {
                                complete = false;
                                first_error.get_or_insert(error);
                            }
                        }
                    }
                    Ok(LinkMembership::Present) => {
                        self.link_chat_add_failed_until
                            .remove(&(chat.clone(), device.slot));
                        expected.push(chat);
                    }
                    Ok(LinkMembership::Ineligible) => {}
                    Err(error) => {
                        complete = false;
                        first_error.get_or_insert(error);
                    }
                }
            }
            let mut remaining = owed.len();
            let now = unix_now_seconds();
            let mut actionable_remaining = owed
                .iter()
                .filter(|chat| {
                    !self
                        .link_chat_add_failed_until
                        .get(&((*chat).clone(), device.slot))
                        .is_some_and(|&until| now < until)
                })
                .count();
            for (ciphersuite, count) in stock_wanted {
                if let Err(error) =
                    self.want_private_key_packages_for_ciphersuite(&device.slot, ciphersuite, count)
                {
                    first_error.get_or_insert(error);
                }
            }
            for chat in owed {
                if *budget == 0 {
                    break;
                }
                if self
                    .link_chat_add_failed_until
                    .get(&(chat.clone(), device.slot))
                    .is_some_and(|&until| now < until)
                {
                    continue;
                }
                // A sibling took this chat over by gap filling while this
                // device was away: leave it the Add (mdk#3537).
                if self
                    .approver_claim_wait(&exchange, &chat, &device.slot, unix_now_seconds())
                    .is_some()
                {
                    continue;
                }
                match self.group_quiet(&chat) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(error) => {
                        first_error.get_or_insert(error);
                        continue;
                    }
                }
                if awaiting_acceptance.contains(&chat) {
                    continue;
                }
                match self.record_unrecorded_acceptance(&chat) {
                    Ok(false) => {}
                    Ok(true) => {
                        awaiting_acceptance.insert(chat.clone());
                        continue;
                    }
                    Err(error) => {
                        first_error.get_or_insert(error);
                        continue;
                    }
                }
                match self.sibling_holds_decision(&chat, &exchange.roster, &device.slot) {
                    Ok(true) => {}
                    Ok(false) => {
                        self.device_group_work_changed = true;
                        continue;
                    }
                    Err(error) => {
                        first_error.get_or_insert(error);
                        continue;
                    }
                }
                let candidate =
                    match self.next_private_key_package_for_chat(&chat, &device.slot, selection) {
                        Ok(Some(candidate)) => candidate,
                        Ok(None) => {
                            if !selection.has_unexpired_stock(&device.slot, unix_now_seconds()) {
                                break;
                            }
                            continue;
                        }
                        Err(error) => {
                            first_error.get_or_insert(error);
                            continue;
                        }
                    };
                *budget -= 1;
                selection.record_attempt(&device.slot, &candidate.key_package_ref_hex);
                let result = self
                    .add_sibling_to_chat(&chat, &device.slot, candidate)
                    .await;
                if let Err(error) = result {
                    let retry_at =
                        unix_now_seconds().saturating_add(LINK_CHAT_ADD_FAILURE_BACKOFF_SECS);
                    self.link_chat_add_failed_until
                        .insert((chat.clone(), device.slot), retry_at);
                    actionable_remaining = actionable_remaining.saturating_sub(1);
                    first_error.get_or_insert(error);
                } else {
                    self.link_chat_add_failed_until
                        .remove(&(chat.clone(), device.slot));
                    if complete {
                        // Spending stock or queuing the Add is not confirmation.
                        match self.link_chat_membership(&exchange.roster, &device, &chat) {
                            Ok(LinkMembership::Present) => {
                                remaining -= 1;
                                actionable_remaining = actionable_remaining.saturating_sub(1);
                            }
                            Ok(_) => {}
                            Err(error) => {
                                complete = false;
                                first_error.get_or_insert(error);
                            }
                        }
                    }
                }
            }
            if actionable_remaining > 0 {
                *more_owed = true;
            }
            // A closed chat that already holds this device stayed behind for
            // no one; one at the account's leaf limit is expected instead.
            let mut closed_count = 0;
            for chat in closed.iter().filter(|chat| !expected.contains(chat)) {
                match self.chat_holds_device(&exchange.roster, &device, chat) {
                    Ok(true) => {}
                    Ok(false) => closed_count += 1,
                    Err(error) => {
                        complete = false;
                        first_error.get_or_insert(error);
                    }
                }
            }
            if complete
                && let Err(error) = self
                    .report_link_chats(&exchange, &device, &expected, remaining, closed_count)
                    .await
            {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Creator ciphersuite candidates ordered from highest to lowest preference
    /// (`foundation/key-packages.md#selection-and-lifecycle` step 3), intersected
    /// with the suites advertised by every non-excluded linked own-account sibling
    /// leaf in the trusted device group (`features/device-group.md#creating-a-chat`).
    /// Classical suites only while push holds post-quantum groups back
    /// ([`AppClient::post_quantum_push_hold`]) and a classical suite is configured.
    pub(super) fn founding_candidate_ciphersuites(&mut self, relays: &[String]) -> Vec<u16> {
        let mut preferred =
            marmot_session::preferred_ciphersuite_ids(&self.runtime.supported_ciphersuite_ids());
        let is_pq = marmot_session::is_post_quantum_ciphersuite_id;
        if preferred.iter().any(|&suite| is_pq(suite))
            && preferred.iter().any(|&suite| !is_pq(suite))
            && let Some(reason) = self.post_quantum_push_hold()
        {
            preferred.retain(|&suite| !is_pq(suite));
            tracing::info!(
                target: "marmot_app::client::push_v2_readiness",
                method = "founding_candidate_ciphersuites",
                reason,
                "a new group founds on a classical suite"
            );
        }
        if preferred.len() <= 1
            || !self.app.device_groups_enabled()
            || !cgka_traits::app_components::valid_sibling_welcome_relays(relays)
            || self.runtime.new_protocol_profile() != cgka_traits::group::ProtocolProfile::Current
        {
            return preferred;
        }
        let classical_fallback = if preferred.contains(&cgka_traits::DEFAULT_CIPHERSUITE_ID) {
            vec![cgka_traits::DEFAULT_CIPHERSUITE_ID]
        } else {
            vec![preferred[0]]
        };
        if self.sync_device_tag_group().is_err() {
            return classical_fallback;
        }
        let exchange = match self.device_group_exchange() {
            Ok(Some(exchange)) => exchange,
            Ok(None) => return preferred,
            Err(_) => return classical_fallback,
        };
        let Ok(now_ms) = super::recovery::wall_now_ms() else {
            return classical_fallback;
        };
        if self.runtime.device_tag_group() != Some(&exchange.group_id)
            || !exchange.tagged
            || match self.epoch_gap_holds_group(&exchange.group_id, now_ms) {
                Ok(held) => held,
                Err(_) => return classical_fallback,
            }
        {
            return preferred;
        }
        let Ok(excluded) = self.excluded_sibling_slots(&exchange) else {
            return classical_fallback;
        };
        let mut allowed = preferred.clone();
        for slot in exchange.siblings() {
            let entry = &exchange.roster.devices[&slot];
            if excluded.contains(&slot)
                || !matches!(
                    entry.status,
                    DeviceStatusV1::Active | DeviceStatusV1::Inactive
                )
                || !exchange.link_made(&slot)
            {
                continue;
            }
            match self.runtime.sibling_leaf_advertised_ciphersuites(
                &exchange.group_id,
                &exchange.roster,
                &slot,
            ) {
                Ok(advertised) if !advertised.is_empty() => {
                    allowed.retain(|suite_id| {
                        *suite_id == cgka_traits::DEFAULT_CIPHERSUITE_ID
                            || advertised.contains(suite_id)
                    });
                }
                _ => {
                    allowed.retain(|suite_id| *suite_id == cgka_traits::DEFAULT_CIPHERSUITE_ID);
                }
            }
        }
        if allowed.is_empty() {
            classical_fallback
        } else {
            allowed
        }
    }

    /// Private KeyPackages for a new chat's founding Add (3.5d) without
    /// consuming stock yet. Call [`Self::consume_founding_sibling_key_packages`]
    /// once the founding creation is about to proceed or has committed so an
    /// aborted pre-commit creation leaves private stock intact (`#3516` PR 5).
    pub(crate) fn preview_founding_sibling_key_packages(
        &mut self,
        request: &cgka_traits::engine::CreateGroupRequest,
        selected_ciphersuite: Option<u16>,
        optional_components: &[cgka_traits::app_components::AppComponentData],
        constructable: &cgka_traits::capabilities::GroupCapabilities,
        relays: &[String],
    ) -> Vec<(SiblingKeyPackage, ReceivedPrivateKeyPackage)> {
        match self.select_founding_sibling_key_packages(
            request,
            selected_ciphersuite,
            optional_components,
            constructable,
            relays,
        ) {
            Ok(selected) => selected,
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::client::linked_device_chats",
                    method = "founding_sibling_key_packages",
                    error_kind = error.privacy_safe_kind(),
                    "new chat omits siblings whose eligibility could not be read"
                );
                Vec::new()
            }
        }
    }

    /// Consume previously selected founding sibling private KeyPackages.
    pub(crate) fn consume_founding_sibling_key_packages(
        &mut self,
        selected: Vec<(SiblingKeyPackage, ReceivedPrivateKeyPackage)>,
    ) -> Vec<SiblingKeyPackage> {
        let mut taken_siblings = Vec::with_capacity(selected.len());
        for (sibling, candidate) in selected {
            match self.take_private_key_package_exact(&sibling.slot, &candidate) {
                Ok(true) => taken_siblings.push(sibling),
                // Expiry or a failed read/write while taking one candidate
                // omits it. Never retry creation or return a possibly spent
                // package to stock; other admitted candidates remain usable.
                result => {
                    if let Err(error) = result {
                        tracing::warn!(
                            target: "marmot_app::client::linked_device_chats",
                            method = "founding_sibling_key_packages",
                            error_kind = error.privacy_safe_kind(),
                            "new chat omits a sibling whose private stock could not be taken"
                        );
                    }
                    let ciphersuite =
                        marmot_session::private_key_package_ciphersuite_id(&candidate.key_package)
                            .unwrap_or(cgka_traits::DEFAULT_CIPHERSUITE_ID);
                    self.want_founding_private_key_package(&sibling.slot, ciphersuite);
                }
            }
        }
        taken_siblings
    }

    /// Atomically claim every previously selected founding sibling private
    /// KeyPackage before committing an external founding group (`Codex` Round 2 #2).
    /// Fails closed in a single transaction (without committing the group or
    /// partially consuming sibling stock) if any stock write fails or a
    /// selected package is no longer held.
    pub(crate) fn claim_founding_sibling_key_packages_strict(
        &mut self,
        selected: &[(SiblingKeyPackage, ReceivedPrivateKeyPackage)],
    ) -> Result<(), AppError> {
        #[cfg(test)]
        if std::mem::take(&mut self.fail_next_founding_sibling_claim) {
            return Err(AppError::Storage(cgka_traits::StorageError::Backend(
                "injected founding sibling stock claim failure".into(),
            )));
        }
        if selected.is_empty() {
            return Ok(());
        }
        let mut mismatch_idx = None;
        let mut candidates = Vec::with_capacity(selected.len());
        for (idx, (sibling, candidate)) in selected.iter().enumerate() {
            if candidate.issuer_slot_hex != hex::encode(sibling.slot) {
                mismatch_idx = Some(idx);
                break;
            }
            candidates.push(candidate);
        }
        let failed_idx = match mismatch_idx {
            Some(idx) => Some(idx),
            None => self
                .app
                .account_storage(&self.state.label)?
                .app_storage()
                .take_received_private_key_packages_exact_all(&candidates, unix_now_seconds())?,
        };
        if let Some(idx) = failed_idx {
            let (sibling, candidate) = &selected[idx];
            let ciphersuite =
                marmot_session::private_key_package_ciphersuite_id(&candidate.key_package)
                    .unwrap_or(cgka_traits::DEFAULT_CIPHERSUITE_ID);
            self.want_founding_private_key_package(&sibling.slot, ciphersuite);
            return Err(AppError::from(marmot_session::SessionError::from(
                cgka_traits::EngineError::Backend(
                    "founding sibling private key package no longer available before commit".into(),
                ),
            )));
        }
        Ok(())
    }

    fn want_founding_private_key_package(&mut self, slot: &DeviceSlotId, ciphersuite: u16) {
        if let Err(error) = self.want_private_key_packages_for_ciphersuite(slot, ciphersuite, 1) {
            tracing::warn!(
                target: "marmot_app::client::linked_device_chats",
                method = "founding_sibling_key_packages",
                error_kind = error.privacy_safe_kind(),
                "could not request replacement private stock for a new chat"
            );
        }
    }

    fn select_founding_sibling_key_packages(
        &mut self,
        request: &cgka_traits::engine::CreateGroupRequest,
        selected_ciphersuite: Option<u16>,
        optional_components: &[cgka_traits::app_components::AppComponentData],
        constructable: &cgka_traits::capabilities::GroupCapabilities,
        relays: &[String],
    ) -> Result<Vec<(SiblingKeyPackage, ReceivedPrivateKeyPackage)>, AppError> {
        use cgka_traits::app_components::{ACCOUNT_DEVICES_COMPONENT_ID, default_group_components};
        if !self.app.device_groups_enabled()
            || !cgka_traits::app_components::valid_sibling_welcome_relays(relays)
            || self.runtime.new_protocol_profile() != cgka_traits::group::ProtocolProfile::Current
            || !constructable
                .app_components
                .contains(ACCOUNT_DEVICES_COMPONENT_ID)
        {
            return Ok(Vec::new());
        }
        // A deferred open has not yet named the engine's tag source. Name it
        // before taking stock, rather than relying only on our roster read.
        self.sync_device_tag_group()?;
        let Some(exchange) = self.device_group_exchange()? else {
            return Ok(Vec::new());
        };
        if self.runtime.device_tag_group() != Some(&exchange.group_id)
            || !exchange.tagged
            || self.epoch_gap_holds_group(&exchange.group_id, super::recovery::wall_now_ms()?)?
        {
            return Ok(Vec::new());
        }
        let excluded = self.excluded_sibling_slots(&exchange)?;
        let requirements = match selected_ciphersuite {
            Some(ciphersuite) => self
                .runtime
                .create_key_package_requirements_for_ciphersuite(request, ciphersuite),
            None => self.runtime.create_key_package_requirements(request),
        }
        .map_err(marmot_session::SessionError::from)?;
        let target_ciphersuite = u16::from(requirements.ciphersuite());
        // This is advisory selection only. The engine fixes its requirements
        // before adding these siblings and checks them again. Default
        // components negotiate only when all ordinary founders support them;
        // explicit requirements and the selected image must stay supported.
        let mut fixed = default_group_components()
            .into_iter()
            .filter(|id| constructable.app_components.contains(*id))
            .collect::<std::collections::BTreeSet<_>>();
        fixed.insert(ACCOUNT_DEVICES_COMPONENT_ID);
        fixed.extend(
            request
                .app_components
                .iter()
                .map(|entry| entry.component_id),
        );
        fixed.extend(optional_components.iter().map(|entry| entry.component_id));
        let mut selection = PrivateKeyPackageSelection::default();
        let mut selected = Vec::new();
        for slot in exchange.siblings() {
            let entry = &exchange.roster.devices[&slot];
            if excluded.contains(&slot)
                || !matches!(
                    entry.status,
                    DeviceStatusV1::Active | DeviceStatusV1::Inactive
                )
                || !exchange.link_made(&slot)
            {
                continue;
            }
            let now = unix_now_seconds();
            let stock =
                self.prepared_private_key_packages(&slot, &exchange, now, &mut selection)?;
            let mut compatible = None;
            for record in stock.compatible_records(&requirements, &fixed, now) {
                let key_package = Self::received_private_key_package(record);
                // The metadata cache rejects only stable incompatibility.
                // Lifetime and actual bytes are checked again before claim.
                if requirements.validate_private_sibling(&key_package).is_err() {
                    continue;
                }
                compatible = Some((SiblingKeyPackage { slot, key_package }, record.clone()));
                break;
            }
            if let Some(candidate) = compatible {
                selected.push(candidate);
            } else if target_ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID
                || self
                    .runtime
                    .sibling_leaf_advertises_ciphersuite_id(
                        &exchange.group_id,
                        &exchange.roster,
                        &slot,
                        target_ciphersuite,
                    )
                    .unwrap_or(false)
            {
                self.want_founding_private_key_package(&slot, target_ciphersuite);
            }
        }
        Ok(selected)
    }

    /// Local link outcomes govern only entries this device currently
    /// approved (the same ownership condition as failed-link undo). Another
    /// approver's later link is not blocked by this device's old outcome.
    /// Pending removals and remembered removed keys remain independent.
    pub(crate) fn excluded_sibling_slots(
        &self,
        exchange: &Exchange,
    ) -> Result<std::collections::HashSet<DeviceSlotId>, AppError> {
        let group_id_hex = hex::encode(exchange.group_id.as_slice());
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let links = storage
            .device_links()?
            .into_iter()
            .filter(|link| link.group_id_hex == group_id_hex)
            .filter_map(|link| {
                device_slot(&link.slot_hex)
                    .ok()
                    .map(|slot| (slot, link.outcome))
            })
            .collect::<std::collections::HashMap<_, _>>();
        let mut removed = storage
            .device_removals()?
            .into_iter()
            .filter(|removal| removal.group_id_hex == group_id_hex)
            .filter_map(|removal| device_slot(&removal.slot_hex).ok())
            .collect::<std::collections::HashSet<_>>();
        removed.extend(
            self.remembered_tag_keys(&exchange.group_id)?
                .into_iter()
                .filter(|key| key.held_as_removed)
                .map(|key| key.slot),
        );
        removed.extend(
            exchange
                .roster
                .devices
                .iter()
                .filter(|(slot, entry)| {
                    entry.linked_by == Some(exchange.own_slot)
                        && links.get(*slot) != Some(&DeviceLinkOutcome::Linked)
                })
                .map(|(slot, _)| *slot),
        );
        Ok(removed)
    }

    /// The devices whose links this device approved and decided made less
    /// than [`LINK_CHAT_ADD_SECS`] ago, in this device group, that the roster
    /// lists as active and linked by this device, with "add to all my chats"
    /// on and their link made in its current tree, which a branch dropping
    /// the device's first commit undoes (marmot#521). A device this device's user
    /// decided to remove is none of them, while its removal waits to commit
    /// or is made again; nor is one in a slot a roster state this device
    /// applied held as `removed`, while this device keeps that record's key.
    pub(super) fn devices_to_add_to_chats(
        &self,
        exchange: &Exchange,
        now: u64,
    ) -> Result<Vec<NewDevice>, AppError> {
        let group_id_hex = hex::encode(exchange.group_id.as_slice());
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let excluded = self.excluded_sibling_slots(exchange)?;
        Ok(storage
            .device_links()?
            .into_iter()
            .filter(|link| {
                link.outcome == DeviceLinkOutcome::Linked
                    && link.group_id_hex == group_id_hex
                    && link
                        .decided_at
                        .is_some_and(|at| now < at.saturating_add(LINK_CHAT_ADD_SECS))
            })
            .filter_map(|link| {
                let slot = device_slot(&link.slot_hex).ok()?;
                let expires_at = link.decided_at?.saturating_add(LINK_CHAT_ADD_SECS);
                if excluded.contains(&slot) {
                    return None;
                }
                let entry = exchange.roster.devices.get(&slot)?;
                (entry.linked_by == Some(exchange.own_slot)
                    && entry.status == DeviceStatusV1::Active
                    && entry.settings.add_to_all_chats
                    && exchange.link_made(&slot))
                .then(|| entry.tag_signature_key.clone())?
                .map(|tag_signature_key| NewDevice {
                    slot,
                    expires_at,
                    link_ref: link.key_package_ref_hex,
                    tag_signature_key,
                    stock_signature_keys: BTreeSet::new(),
                })
            })
            .collect())
    }

    /// Whether `chat` takes a same-account Add and doesn't hold `device` yet.
    fn link_chat_membership(
        &self,
        roster: &DeviceRosterV1,
        device: &NewDevice,
        chat: &GroupId,
    ) -> Result<LinkMembership, AppError> {
        use cgka_traits::error::SiblingAddRefusal;
        if !self.invitation_allows_sibling_add(chat)? {
            return Ok(LinkMembership::Ineligible);
        }
        let refusal = self.runtime.chat_sibling_add_refusal(chat)?;
        if refusal.is_some_and(|r| r != SiblingAddRefusal::AccountLeaves) {
            return Ok(LinkMembership::Ineligible);
        }
        Ok(if self.chat_holds_device(roster, device, chat)? {
            // A successful Add can itself fill the last account leaf.
            LinkMembership::Present
        } else if refusal.is_some() {
            LinkMembership::Ineligible
        } else {
            LinkMembership::Missing
        })
    }

    /// Whether `chat` already holds a leaf of `device`, by its tag, its tag
    /// signature key, or its signature key in another suite.
    fn chat_holds_device(
        &self,
        roster: &DeviceRosterV1,
        device: &NewDevice,
        chat: &GroupId,
    ) -> Result<bool, AppError> {
        Ok(self
            .runtime
            .own_account_leaf_claims(chat, roster)?
            .into_iter()
            .any(|(key, claim)| {
                claim == DeviceTagClaim::Device(device.slot)
                    || key == device.tag_signature_key
                    || device.stock_signature_keys.contains(&key)
            }))
    }

    /// [`Self::sibling_commit_chats`], in the order the chat list shows them.
    fn sibling_commit_chats_in_list_order(&self) -> Result<(Vec<GroupId>, bool), AppError> {
        let order: std::collections::HashMap<String, usize> = self
            .app
            .account_storage(&self.state.label)?
            .app_storage()
            .chat_list_rows(ChatListQuery {
                include_archived: true,
            })?
            .into_iter()
            .enumerate()
            .map(|(position, row)| (row.group_id_hex, position))
            .collect();
        let (mut chats, complete) = self.sibling_commit_chat_scan();
        chats.sort_by_key(|chat| {
            order
                .get(&hex::encode(chat.as_slice()))
                .copied()
                .unwrap_or(usize::MAX)
        });
        Ok((chats, complete))
    }

    /// The chats this device is in that take no same-account Add, so no
    /// device of this account can be added to them, each with its reason
    /// and what turning account-devices on waits on there: they don't
    /// require `marmot.group.account-devices.v1`, name no relays a sibling
    /// Welcome can carry, or already hold `max_leaves_per_account` leaves of
    /// this account. A chat admin can turn the first on; removing a device
    /// frees its leaves. Empty while device groups are off or this device
    /// trusts none.
    pub(crate) fn chats_closed_to_linked_devices(
        &mut self,
    ) -> Result<Vec<ChatClosedToLinkedDevices>, AppError> {
        if !self.app.device_groups_enabled() || self.trusted_device_roster()?.is_none() {
            return Ok(Vec::new());
        }
        self.closed_chats(&self.sibling_commit_chats())?
            .into_iter()
            .map(|(chat, reason)| {
                Ok(ChatClosedToLinkedDevices {
                    group_id_hex: hex::encode(chat.as_slice()),
                    reason,
                    activation: self
                        .runtime
                        .account_devices_activation_refusal(&chat)?
                        .into(),
                })
            })
            .collect()
    }

    /// The chats of `chats` that take no same-account Add, with the reason.
    fn closed_chats(
        &self,
        chats: &[GroupId],
    ) -> Result<Vec<(GroupId, ChatClosedToLinkedDevicesReason)>, AppError> {
        use cgka_traits::error::SiblingAddRefusal;
        let mut closed = Vec::new();
        for chat in chats {
            let reason = match self.runtime.chat_sibling_add_refusal(chat)? {
                None => continue,
                Some(SiblingAddRefusal::AccountDevicesNotRequired) => {
                    ChatClosedToLinkedDevicesReason::AccountDevicesOff
                }
                Some(SiblingAddRefusal::ChatRelays) => ChatClosedToLinkedDevicesReason::ChatRelays,
                Some(SiblingAddRefusal::AccountLeaves) => {
                    ChatClosedToLinkedDevicesReason::DeviceLimitReached
                }
                // The chat read returns only the three above; the others are
                // about one sibling or KeyPackage.
                Some(_) => continue,
            };
            closed.push((chat.clone(), reason));
        }
        Ok(closed)
    }
}
