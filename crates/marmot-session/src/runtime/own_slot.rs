//! The own-slot check's runtime half (mdk#2628 item 3.4,
//! `foundation/key-packages.md`, "A publication the device did not make").
//!
//! Anyone holding the account key can publish into this device's slot. The
//! host reads the slot from every relay and hands over each current
//! publication there that this device did not make. Relays keep the newest
//! publication in a slot, so this device replaces such a publication with a
//! newer KeyPackage of its own, announced first like any other.
//!
//! - **One rule.** [`AccountDeviceRuntime::slot_publication_superseded`] is
//!   the only test of whether a publication of this device's own is still
//!   current in the slot: one at or before the slot's withdrawal, or at or
//!   before the newest foreign publication found (and the current
//!   publication at that time, which some relay no longer serves). Every
//!   step that stages, publishes, resends or republishes asks it.
//! - **Out of reach.** A foreign publication whose time is past what this
//!   device would sign cannot be outranked. It never feeds the rule, so it
//!   never holds back this device's refreshes. This device asks the relays
//!   to delete that event by id (D63). A relay that accepts is left with an
//!   empty slot, so the refresh that refills it is made due, durably, before
//!   the request goes out, and put back if no relay accepts.
//! - Otherwise the finding lives in memory only: the host reads the slot
//!   again at open, and finds any foreign publication still there.
//! - **An emptied slot.** A relay that accepted this device's current
//!   publication can come to serve nothing in the slot: it honored a
//!   deletion by id it never acknowledged, or one made while a replacement
//!   was already on its way; it honored a slot withdrawal that rolled back
//!   for want of an acknowledgement; or someone holding the account key
//!   deleted the slot by its address. No foreign publication shows it, so
//!   the host also hands over each relay whose read of the slot finished and
//!   returned nothing there, and
//!   [`AccountDeviceRuntime::refill_emptied_slot`] makes a new KeyPackage
//!   due when one of them accepted the current publication. A new one, not
//!   the current one again: a deletion by address covers every publication
//!   in the slot up to its time, the current one included. Only a
//!   publication at least a day old is refilled. A refill is a new
//!   publication, so a relay that accepts KeyPackages and keeps none costs a
//!   KeyPackage a day, not one per read or per restart.

use cgka_traits::{
    DEFAULT_CIPHERSUITE_ID, KeyPackageLifecycleState, MessageId, Timestamp, TransportAdapter,
    TransportEndpoint, TransportFanoutAttemptState,
};

use super::{AccountDeviceRuntime, KEY_PACKAGE_MAX_FUTURE_SKEW_SECS, TRACE_TARGET};
use crate::error::AccountResult;
use crate::key_package::{KeyPackageEventDeletion, KeyPackagePublisher};
use crate::routing::TransportRoutingPolicy;

/// How old this device's current publication must be before a relay that
/// serves nothing in the slot gets a new one.
const SLOT_REFILL_MIN_AGE_SECS: u64 = 24 * 60 * 60;
/// The relay acknowledged this event before a read found it serving an older one.
pub(super) const STALE_KEY_PACKAGE_READBACK: &str = "stale_readback";

/// A current publication in this device's slot that this device did not
/// make, as the host's read of the slot found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignSlotPublication {
    pub event_id: MessageId,
    pub created_at: Timestamp,
}

/// What [`AccountDeviceRuntime::replace_foreign_slot_publications`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForeignSlotOutcome {
    /// This device's current publication is to be replaced by a newer one.
    pub replacing: bool,
    /// Publications too far in the future to outrank.
    pub beyond_skew: usize,
    /// Of those, the ones whose deletion some relay accepted.
    pub deleted: usize,
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    /// Replace `foreign`, publications in this device's slot it did not make,
    /// with a newer KeyPackage of its own, which maintenance publishes. One
    /// whose time is past what this device would sign is deleted by id
    /// instead. Nothing happens while the slot is withdrawn or maintenance
    /// is paused.
    pub async fn replace_foreign_slot_publications(
        &mut self,
        foreign: &[ForeignSlotPublication],
    ) -> AccountResult<ForeignSlotOutcome> {
        self.replace_foreign_slot_publications_for(DEFAULT_CIPHERSUITE_ID, foreign)
            .await
    }

    /// Replace `foreign` publications in this device's slot for `ciphersuite`
    /// with a newer KeyPackage of its own, or delete publications too far
    /// ahead to outrank.
    pub async fn replace_foreign_slot_publications_for(
        &mut self,
        ciphersuite: u16,
        foreign: &[ForeignSlotPublication],
    ) -> AccountResult<ForeignSlotOutcome> {
        let mut outcome = ForeignSlotOutcome::default();
        if foreign.is_empty() || self.key_package_slot_withdrawn || self.maintenance_paused {
            return Ok(outcome);
        }
        let latest_signable = self
            .wall_clock
            .now()
            .0
            .saturating_add(KEY_PACKAGE_MAX_FUTURE_SKEW_SECS);
        let (outrankable, beyond): (Vec<_>, Vec<_>) = foreign
            .iter()
            .partition(|publication| publication.created_at.0 < latest_signable);
        if let Some(newest) = outrankable
            .iter()
            .map(|publication| publication.created_at)
            .max()
        {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "replace_foreign_slot_publications",
                ciphersuite,
                count = outrankable.len(),
                "this device's key package slot serves a publication it did not make; replacing it"
            );
            outcome.replacing =
                self.supersede_slot_publications_through_for(ciphersuite, newest)?;
        }
        outcome.beyond_skew = beyond.len();
        for publication in beyond {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "replace_foreign_slot_publications",
                ciphersuite,
                "this device's key package slot serves a publication it did not make, dated too far ahead to replace; deleting it"
            );
            if self
                .delete_slot_publication_for(ciphersuite, &publication.event_id)
                .await?
            {
                outcome.deleted += 1;
                outcome.replacing = true;
            }
        }
        Ok(outcome)
    }

    /// Make a new KeyPackage due, which maintenance publishes, when one of
    /// `empty`, the relays whose read of this device's slot finished and
    /// returned nothing there, accepted this device's current publication.
    /// Nothing happens while a replacement is on its way or already due,
    /// while the slot is withdrawn or maintenance is paused, or while the
    /// current publication is less than a day old. Returns whether one was
    /// made due.
    pub fn refill_emptied_slot(&mut self, empty: &[TransportEndpoint]) -> AccountResult<bool> {
        self.refill_emptied_slot_for(DEFAULT_CIPHERSUITE_ID, empty)
    }

    /// [`Self::refill_emptied_slot`] for `ciphersuite`. When the primary slot
    /// (`0x0001`) triggers a refill after an emptying deletion, active derived
    /// secondary slots are also marked for fresh republication with a timestamp
    /// strictly newer than `now` (`foundation/key-packages.md`, "A publication
    /// the device did not make").
    pub fn refill_emptied_slot_for(
        &mut self,
        ciphersuite: u16,
        empty: &[TransportEndpoint],
    ) -> AccountResult<bool> {
        if empty.is_empty() || self.key_package_slot_withdrawn || self.maintenance_paused {
            return Ok(false);
        }
        let Some(lifecycle) = self.session.key_package_lifecycle_for(ciphersuite)? else {
            return Ok(false);
        };
        let Some(published) = lifecycle
            .authored_event_id
            .as_ref()
            .and(lifecycle.authored_event_created_at)
        else {
            return Ok(false);
        };
        if lifecycle.pending_replacement.is_some()
            || self.current_publication_superseded_for(ciphersuite, &lifecycle)
        {
            return Ok(false);
        }
        let emptied = lifecycle
            .publication_targets
            .iter()
            .filter(|target| {
                (target.state == TransportFanoutAttemptState::Accepted
                    || target.failure_code.as_deref() == Some(STALE_KEY_PACKAGE_READBACK))
                    && empty.contains(&target.endpoint)
            })
            .count();
        if emptied == 0 {
            return Ok(false);
        }
        let now = self.wall_clock.now();
        if now.0 < published.0.saturating_add(SLOT_REFILL_MIN_AGE_SECS) {
            tracing::debug!(
                target: TRACE_TARGET,
                method = "refill_emptied_slot",
                ciphersuite,
                relay_count = emptied,
                "relays that accepted this device's key package serve nothing in its slot; it is less than a day old, so waiting"
            );
            return Ok(false);
        }
        if self.make_refresh_due_for(ciphersuite, now)?.is_none() {
            return Ok(false);
        }
        if ciphersuite == DEFAULT_CIPHERSUITE_ID {
            for secondary_cs in self.session.secondary_ciphersuite_ids() {
                if let Some(secondary) = self.session.key_package_lifecycle_for(secondary_cs)?
                    && (secondary.authored_event_id.is_some()
                        || secondary
                            .pending_replacement
                            .as_ref()
                            .is_some_and(|pending| pending.signed_event.is_some()))
                {
                    let supersede_at = secondary
                        .pending_replacement
                        .as_ref()
                        .filter(|pending| pending.signed_event.is_some())
                        .map_or(now, |pending| pending.authored_created_at.max(now));
                    self.make_refresh_due_for(secondary_cs, now)?;
                    self.supersede_slot_publications_through_for(secondary_cs, supersede_at)?;
                }
            }
        }
        tracing::warn!(
            target: TRACE_TARGET,
            method = "refill_emptied_slot",
            ciphersuite,
            relay_count = emptied,
            "relays that accepted this device's key package serve nothing in its slot; publishing a new one"
        );
        Ok(true)
    }

    /// Retry the exact current signed event at relays that acknowledged it
    /// but whose completed read serves an earlier event of this device.
    /// The host checks the winner against its current lifecycle snapshot
    /// before asking for repair. Keep each relay's existing retry backoff.
    pub fn replay_key_package_to_stale_relays(
        &mut self,
        stale: &[TransportEndpoint],
    ) -> AccountResult<bool> {
        self.replay_key_package_to_stale_relays_for(DEFAULT_CIPHERSUITE_ID, stale)
    }

    /// [`Self::replay_key_package_to_stale_relays`] for `ciphersuite`.
    pub fn replay_key_package_to_stale_relays_for(
        &mut self,
        ciphersuite: u16,
        stale: &[TransportEndpoint],
    ) -> AccountResult<bool> {
        if stale.is_empty() || self.key_package_slot_withdrawn || self.maintenance_paused {
            return Ok(false);
        }
        let Some(mut lifecycle) = self.session.key_package_lifecycle_for(ciphersuite)? else {
            return Ok(false);
        };
        if lifecycle.pending_replacement.is_some()
            || self
                .current_key_package_republish_fallback_for(ciphersuite, &lifecycle)
                .is_some()
            || self.current_key_package_replacement_due_for(
                ciphersuite,
                &lifecycle,
                self.wall_clock.now(),
            )
        {
            return Ok(false);
        }
        let mut replayed = 0usize;
        for target in &mut lifecycle.publication_targets {
            if target.state == TransportFanoutAttemptState::Accepted
                && stale.contains(&target.endpoint)
                && self
                    .routing
                    .key_package_endpoints()
                    .contains(&target.endpoint)
            {
                target.state = TransportFanoutAttemptState::AttemptedFailed;
                target.failure_code = Some(STALE_KEY_PACKAGE_READBACK.into());
                replayed += 1;
            }
        }
        if replayed > 0 {
            lifecycle.phase = cgka_traits::MaintenancePhase::Fanout;
            self.session
                .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
            tracing::info!(
                target: TRACE_TARGET,
                method = "replay_key_package_to_stale_relays",
                ciphersuite,
                relay_count = replayed,
                "relays that accepted this device's key package serve an earlier one; replaying the current event"
            );
        }
        Ok(replayed > 0)
    }

    /// Whether this device's publication at `created_at` no longer stands in
    /// `ciphersuite`'s slot: the slot's withdrawal covers it, or a foreign
    /// publication at least as new was found there.
    pub(super) fn slot_publication_superseded_for(
        &self,
        ciphersuite: u16,
        lifecycle: &KeyPackageLifecycleState,
        created_at: Timestamp,
    ) -> bool {
        super::withdrawn_with_slot(lifecycle, created_at)
            || self
                .slot_superseded_through
                .get(&ciphersuite)
                .is_some_and(|through| created_at <= *through)
    }

    /// Whether this device's current publication for `ciphersuite` no longer
    /// stands in its slot, so it is replaced rather than sent again.
    pub(super) fn current_publication_superseded_for(
        &self,
        ciphersuite: u16,
        lifecycle: &KeyPackageLifecycleState,
    ) -> bool {
        super::effective_slot_withdrawn_at(lifecycle).is_some()
            || lifecycle
                .authored_event_created_at
                .is_some_and(|created_at| {
                    self.slot_publication_superseded_for(ciphersuite, lifecycle, created_at)
                })
    }

    /// The time the next publication must be later than, for the foreign
    /// publications found. One this device can no longer outrank, because
    /// its clock went back, is dropped rather than blocking every refresh.
    pub(super) fn slot_superseded_through_signable_for(
        &mut self,
        ciphersuite: u16,
        now: Timestamp,
    ) -> Option<Timestamp> {
        let through = *self.slot_superseded_through.get(&ciphersuite)?;
        if through.0 < now.0.saturating_add(KEY_PACKAGE_MAX_FUTURE_SKEW_SECS) {
            return Some(through);
        }
        tracing::warn!(
            target: TRACE_TARGET,
            method = "slot_superseded_through_signable",
            ciphersuite,
            "a foreign key package publication is now too far ahead to outrank; no longer replacing it"
        );
        self.slot_superseded_through.remove(&ciphersuite);
        None
    }

    /// A publication of this device's own at `created_at` became current:
    /// once it is newer than every foreign one found, none needs replacing.
    pub(super) fn note_slot_publication_for(&mut self, ciphersuite: u16, created_at: Timestamp) {
        if self
            .slot_superseded_through
            .get(&ciphersuite)
            .is_some_and(|through| *through < created_at)
        {
            self.slot_superseded_through.remove(&ciphersuite);
        }
    }

    /// Supersede every publication of this device's own up to `foreign`
    /// and its current one. Returns whether there was one to supersede.
    fn supersede_slot_publications_through_for(
        &mut self,
        ciphersuite: u16,
        foreign: Timestamp,
    ) -> AccountResult<bool> {
        let current = self
            .session
            .key_package_lifecycle_for(ciphersuite)?
            .and_then(|lifecycle| lifecycle.authored_event_created_at);
        let through = current.map_or(foreign, |current| current.max(foreign));
        let next = self
            .slot_superseded_through
            .get(&ciphersuite)
            .map_or(through, |earlier| (*earlier).max(through));
        self.slot_superseded_through.insert(ciphersuite, next);
        Ok(current.is_some())
    }

    /// Ask every KeyPackage relay to delete `event_id`. Returns whether one
    /// accepted, and with it that this device's KeyPackage is to be
    /// replaced: a relay that dropped this device's publication for the
    /// deleted one serves nothing in the slot now.
    async fn delete_slot_publication_for(
        &mut self,
        ciphersuite: u16,
        event_id: &MessageId,
    ) -> AccountResult<bool> {
        let mut endpoints = self.routing.key_package_endpoints().to_vec();
        if let Some(lifecycle) = self.session.key_package_lifecycle_for(ciphersuite)? {
            for target in &lifecycle.publication_targets {
                if !endpoints.contains(&target.endpoint) {
                    endpoints.push(target.endpoint.clone());
                }
            }
        }
        if endpoints.is_empty() {
            return Ok(false);
        }
        let now = self.wall_clock.now();
        let refresh_at = self.make_refresh_due_for(ciphersuite, now)?;
        let deletion = KeyPackageEventDeletion {
            account_id: self.session.self_id().clone(),
            event_id: event_id.clone(),
            created_at: now,
            endpoints,
        };
        let (accepted, externally_exposed) =
            match self.key_packages.delete_key_package_event(&deletion).await {
                Ok(receipt) => (receipt.accepted.len(), false),
                Err(error) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "delete_slot_publication",
                        ciphersuite,
                        error_kind = "key_package_event_deletion",
                        externally_exposed = error.externally_exposed,
                        "could not ask the relays to delete a foreign key package publication"
                    );
                    (0, error.externally_exposed)
                }
            };
        tracing::info!(
            target: TRACE_TARGET,
            method = "delete_slot_publication",
            ciphersuite,
            endpoint_count = deletion.endpoints.len(),
            accepted_count = accepted,
            "asked the relays to delete a foreign key package publication"
        );
        if accepted == 0
            && !externally_exposed
            && let Some(previous) = refresh_at
        {
            // Nothing was exposed to any relay: the slot holds what it held.
            self.restore_refresh_for(ciphersuite, now, previous)?;
        }
        Ok(accepted > 0)
    }

    /// Make this device's KeyPackage refresh due at `now`, durably, so a
    /// restart still refills the slot. Returns the refresh time it replaced,
    /// or `None` when this device has no KeyPackage lifecycle.
    fn make_refresh_due_for(
        &mut self,
        ciphersuite: u16,
        now: Timestamp,
    ) -> AccountResult<Option<Option<Timestamp>>> {
        let Some(mut lifecycle) = self.session.key_package_lifecycle_for(ciphersuite)? else {
            return Ok(None);
        };
        let replaced = lifecycle.refresh_at.replace(now);
        self.session
            .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
        Ok(Some(replaced))
    }

    /// Put back the refresh time [`Self::make_refresh_due_for`] replaced, unless
    /// something rescheduled the refresh since.
    fn restore_refresh_for(
        &mut self,
        ciphersuite: u16,
        due_at: Timestamp,
        replaced: Option<Timestamp>,
    ) -> AccountResult<()> {
        let Some(mut lifecycle) = self.session.key_package_lifecycle_for(ciphersuite)? else {
            return Ok(());
        };
        if lifecycle.refresh_at == Some(due_at) {
            lifecycle.refresh_at = replaced;
            self.session
                .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
        }
        Ok(())
    }
}
