//! Slot announcements (mdk#2628 item 3.4).
//!
//! While this device trusts a device group, every KeyPackage it puts in its
//! publication slot is first named in its own roster entry there
//! (`announced_key_package`). A sibling that finds a new KeyPackage in a known
//! slot then tells a refresh, which the roster names, from a replacement by
//! someone else holding the account key, which it does not.
//!
//! The host names the device group; this runtime announces and publishes. The
//! gate reads the roster each time a KeyPackage would go out, never a copy, so
//! an announcement that convergence dropped holds publication back until it
//! is made again. With no device group, publication runs as before.

use cgka_traits::engine::SendIntent;
use cgka_traits::maintenance::KeyPackageLifecycleState;
use cgka_traits::{DEFAULT_CIPHERSUITE_ID, GroupId, Timestamp, TransportAdapter};

use super::device_roster::DeviceRosterEdit;
use super::{AccountDeviceEffects, AccountDeviceRuntime, TRACE_TARGET};
use crate::error::{AccountError, AccountResult};
use crate::key_package::KeyPackagePublisher;
use crate::routing::TransportRoutingPolicy;

/// How long, in seconds, a device holds its first KeyPackage in a suite
/// after its own device-group leaf starts advertising that suite
/// ([`AccountDeviceRuntime::secondary_advertisement_dwell_ends`]).
pub(super) const SECONDARY_ADVERTISEMENT_DWELL_SECS: u64 = 15 * 60;

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    /// Name the device group this device announces its KeyPackages in, or
    /// `None` when it trusts none. The host sets it whenever that changes.
    /// While one is set, no KeyPackage of this device reaches its slot until
    /// this device's roster entry there names it.
    pub fn set_key_package_announcement_group(&mut self, group_id: Option<GroupId>) {
        self.key_package_announcement_group = group_id;
    }

    /// The device group this device announces its KeyPackages in.
    pub fn key_package_announcement_group(&self) -> Option<&GroupId> {
        self.key_package_announcement_group.as_ref()
    }

    /// Whether `key_package_ref` may reach this device's slot: no device
    /// group is set, or this device's roster entry there names it.
    pub(super) fn key_package_announced(&mut self, key_package_ref: &[u8]) -> AccountResult<bool> {
        let Some(group_id) = self.key_package_announcement_group.clone() else {
            return Ok(true);
        };
        let Some(slot) = self.own_device_slot()? else {
            return Ok(false);
        };
        // Every failure to read the roster holds publication back.
        Ok(self
            .merged_device_roster(&group_id)
            .and_then(|mut roster| roster.devices.remove(&slot))
            .is_some_and(|entry| entry.announced_key_package.as_deref() == Some(key_package_ref)))
    }

    /// Refuse to publish `key_package_ref` until it is announced.
    pub(super) fn ensure_key_package_announced(
        &mut self,
        key_package_ref: &[u8],
    ) -> AccountResult<()> {
        if self.key_package_announced(key_package_ref)? {
            Ok(())
        } else {
            Err(AccountError::KeyPackageAnnouncementPending)
        }
    }

    /// Whether this device's own LeafNode in its device group advertises
    /// `ciphersuite` in `capabilities.ciphersuites`. With no device group set,
    /// no advertisement is needed.
    pub(super) fn secondary_ciphersuite_advertised_in_device_group(
        &mut self,
        ciphersuite: u16,
    ) -> AccountResult<bool> {
        let Some(group_id) = self.key_package_announcement_group.clone() else {
            return Ok(true);
        };
        if self.session.ensure_group_hydrated(&group_id).is_err() {
            return Ok(false);
        }
        Ok(self.secondary_advertisement_settled(&group_id, ciphersuite))
    }

    /// Whether this device's own leaf in device group `group_id` advertises
    /// `ciphersuite` and siblings have had time to learn it
    /// ([`Self::secondary_advertisement_dwell_ends`]).
    pub(super) fn secondary_advertisement_settled(
        &self,
        group_id: &GroupId,
        ciphersuite: u16,
    ) -> bool {
        let advertised = self
            .session
            .own_leaf_advertises_ciphersuite_id(group_id, ciphersuite)
            .unwrap_or(false);
        advertised
            && self
                .secondary_advertisement_dwell_ends(group_id, ciphersuite)
                .is_none()
    }

    /// When the wait before this device's first KeyPackage in `ciphersuite`
    /// ends, while its own leaf in device group `group_id` advertises the
    /// suite and the wait is not over; `None` once it is, or when this device
    /// has published in the suite before.
    ///
    /// A sibling takes this device's KeyPackage in the suite's derived slot
    /// as its own only once the sibling's copy of the device group shows this
    /// device's leaf advertising the suite. Before then it lists the slot as
    /// an unrecognized sign-in, and a sibling on an older build decides that
    /// with its own code, so only this order protects it. The leaf
    /// advertises the suite from the commit that refreshed it; the wait lets
    /// that commit reach siblings ahead of the KeyPackage (#3973).
    pub(super) fn secondary_advertisement_dwell_ends(
        &self,
        group_id: &GroupId,
        ciphersuite: u16,
    ) -> Option<Timestamp> {
        let lifecycle = self
            .session
            .key_package_lifecycle_for(ciphersuite)
            .ok()
            .flatten();
        self.secondary_advertisement_dwell_status(
            group_id,
            ciphersuite,
            lifecycle.as_ref(),
            self.wall_clock.now(),
        )
        .ok()
        .and_then(|(_, ends)| ends)
    }

    /// Evaluate once whether this device's own leaf in `group_id` advertises
    /// `ciphersuite` and, if so, when any first-publication dwell ends, using
    /// an already-loaded `lifecycle` snapshot and single `now` sample so a
    /// planner never re-reads storage or splits its clock across readiness and
    /// deadline checks (mdk#3265).
    ///
    /// A missing or quarantined device group (`EngineError::UnknownGroup`)
    /// reports `Ok((false, None))` and clears dwell state; transient or
    /// unhydrated read errors preserve the recorded dwell start and propagate
    /// `Err` so the worker keeps its earlier armed deadline instead of
    /// disarming.
    pub(super) fn secondary_advertisement_dwell_status(
        &self,
        group_id: &GroupId,
        ciphersuite: u16,
        lifecycle: Option<&KeyPackageLifecycleState>,
        now: Timestamp,
    ) -> AccountResult<(bool, Option<Timestamp>)> {
        let key = (group_id.clone(), ciphersuite);
        let advertised = match self
            .session
            .own_leaf_advertises_ciphersuite_id(group_id, ciphersuite)
        {
            Ok(advertised) => advertised,
            Err(crate::SessionError::Engine(cgka_traits::error::EngineError::UnknownGroup(_))) => {
                false
            }
            Err(error) => return Err(error.into()),
        };
        let mut seen = self
            .secondary_advertised_since
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let published_before = lifecycle.is_some_and(|lifecycle| {
            lifecycle.authored_event_id.is_some() || lifecycle.current_key_package_ref.is_some()
        });
        if !advertised || published_before {
            seen.remove(&key);
            return Ok((advertised, None));
        }
        let since = *seen.entry(key).or_insert(now);
        let ends = Timestamp(since.0.saturating_add(SECONDARY_ADVERTISEMENT_DWELL_SECS));
        Ok((advertised, (now < ends).then_some(ends)))
    }

    /// Maintenance's second KeyPackage step while a device group is set: ensure
    /// this device's own LeafNode in the device group advertises every locally
    /// supported ciphersuite before secondary KeyPackage publication runs
    /// (`features/device-group.md`, "Slot announcements").
    pub(super) async fn advertise_ciphersuites_for_maintenance(
        &mut self,
        held: &[GroupId],
    ) -> AccountResult<AccountDeviceEffects> {
        let Some(group_id) = self.key_package_announcement_group.clone() else {
            return Ok(AccountDeviceEffects::default());
        };
        if self.key_package_slot_withdrawn || self.maintenance_is_paused() {
            return Ok(AccountDeviceEffects::default());
        }
        if self.session.ensure_group_hydrated(&group_id).is_err() {
            return Ok(AccountDeviceEffects::default());
        }
        if !matches!(
            self.session.own_leaf_ciphersuites_stale(&group_id),
            Ok(true)
        ) {
            return Ok(AccountDeviceEffects::default());
        }
        if !self.device_group_takes_commit(&group_id, held)? {
            return Ok(AccountDeviceEffects::default());
        }
        match self.send(SendIntent::SelfUpdate { group_id }).await {
            Ok(effects) => {
                tracing::debug!(
                    target: TRACE_TARGET,
                    method = "advertise_ciphersuites",
                    "updated own leaf capabilities in device group"
                );
                Ok(effects)
            }
            Err(_) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "advertise_ciphersuites",
                    error_kind = "leaf_update",
                    "could not advertise supported ciphersuites in device group; maintenance retries"
                );
                Ok(AccountDeviceEffects::default())
            }
        }
    }

    /// Maintenance's first KeyPackage step while a device group is set: stage
    /// a due replacement, so there is a reference to announce, then announce
    /// it. The publication steps after this one find it announced once the
    /// roster commit is confirmed. Paused maintenance makes no new commit, so
    /// the announcement waits for resume; so does the publication.
    pub(super) async fn announce_key_package_for_maintenance(
        &mut self,
        held: &[GroupId],
    ) -> AccountResult<AccountDeviceEffects> {
        if self.key_package_announcement_group.is_none()
            || self.key_package_slot_withdrawn
            || self.maintenance_is_paused()
        {
            return Ok(AccountDeviceEffects::default());
        }
        if self.key_package_network_maintenance_due_for(DEFAULT_CIPHERSUITE_ID)? {
            let endpoints = self.routing.key_package_endpoints().to_vec();
            if let Err(error) = self.prepare_key_package_replacement(endpoints, false).await {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "announce_key_package",
                    error_kind = if matches!(error, AccountError::ClockSkewBlocked) {
                        "clock_skew_blocked"
                    } else {
                        "key_package_prepare"
                    },
                    "could not stage the key package to announce; maintenance retries"
                );
                return Ok(AccountDeviceEffects::default());
            }
        } else if self.key_package_preparation_due_for(DEFAULT_CIPHERSUITE_ID)? {
            // Preparation is owed (for example an unsigned or obsolete pending
            // replacement, or a current KeyPackage due for replacement) but no
            // writable KeyPackage route is configured to prepare it yet. Do not
            // fall through and announce an unpublishable reference.
            return Ok(AccountDeviceEffects::default());
        }
        match self.announce_key_package_holding(held).await {
            Ok(effects) => Ok(effects),
            Err(_) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "announce_key_package",
                    error_kind = "roster_update",
                    "could not announce this device's key package; maintenance retries"
                );
                Ok(AccountDeviceEffects::default())
            }
        }
    }

    fn announcement_ref(
        &self,
        lifecycle: KeyPackageLifecycleState,
        now: Timestamp,
    ) -> Option<Vec<u8>> {
        match lifecycle.pending_replacement {
            Some(ref pending)
                if pending.signed_event.is_none()
                    || self.pending_replacement_obsolete(&lifecycle, pending, now) =>
            {
                None
            }
            Some(pending) => Some(pending.key_package_ref),
            None => lifecycle.current_key_package_ref,
        }
    }

    /// Announce, in this device's roster entry, the KeyPackage this device is
    /// about to publish, or has published: its pending replacement, otherwise
    /// its current one, along with what this device says about itself
    /// ([`Self::set_device_self_report`]) and its history key (4.1). The
    /// returned effects carry the roster commit.
    ///
    /// Does nothing when no device group is set, the entry already reads so,
    /// the pending replacement is still unsigned or already obsolete, or the
    /// device group cannot take a commit from this device now: it is in
    /// `held`, quarantined, or settling, or an earlier change of this device's
    /// there is still queued or unconfirmed. A later call retries.
    pub async fn announce_key_package_holding(
        &mut self,
        held: &[GroupId],
    ) -> AccountResult<AccountDeviceEffects> {
        let Some(group_id) = self.key_package_announcement_group.clone() else {
            return Ok(AccountDeviceEffects::default());
        };
        let Some(lifecycle) = self.session.key_package_lifecycle()? else {
            return Ok(AccountDeviceEffects::default());
        };
        let now = self.wall_clock.now();
        let Some(key_package_ref) = self.announcement_ref(lifecycle, now) else {
            return Ok(AccountDeviceEffects::default());
        };
        let Some(slot) = self.own_device_slot()? else {
            tracing::debug!(
                target: TRACE_TARGET,
                method = "announce_key_package",
                reason = "slot_unavailable",
                "cannot announce this device's key package yet; its publication waits"
            );
            return Ok(AccountDeviceEffects::default());
        };
        let report = self.device_self_report.clone();
        let history_key = self.own_history_key_for_group(&group_id, "announce_key_package");
        match self
            .edit_device_roster_entry(&group_id, &slot, held, |entry| {
                entry.announced_key_package = Some(key_package_ref);
                report.apply(entry);
                if let Some(history_key) = history_key {
                    entry.history_key = Some(history_key);
                }
            })
            .await?
        {
            DeviceRosterEdit::Committed(effects) => {
                tracing::debug!(
                    target: TRACE_TARGET,
                    method = "announce_key_package",
                    "announced this device's key package and self-report in its device group"
                );
                Ok(*effects)
            }
            DeviceRosterEdit::Unchanged => Ok(AccountDeviceEffects::default()),
            // A busy device group, such as one whose convergence is pending,
            // can hold the announcement for minutes: say so too, beside the
            // blocker `edit_device_roster_entry` names (mdk#3973).
            DeviceRosterEdit::Blocked(blocked) => {
                tracing::debug!(
                    target: TRACE_TARGET,
                    method = "announce_key_package",
                    reason = blocked.reason(),
                    "cannot announce this device's key package yet; its publication waits"
                );
                Ok(AccountDeviceEffects::default())
            }
        }
    }

    /// Whether [`Self::republish_key_package`] would publish a fresh
    /// KeyPackage rather than the current one, so the host announces that
    /// one instead ([`Self::announce_fresh_key_package_holding`]).
    ///
    /// It does while this device's tag signature key is unsettled: this
    /// device's next Commit in its device group makes its link, and every
    /// untagged KeyPackage is stale from then on. Announcing the current one
    /// would make that Commit and leave nothing announced to publish, so the
    /// host stages a fresh one instead, which waits for the key (mdk#2628
    /// 3.1d).
    pub fn key_package_republish_falls_back(&mut self) -> AccountResult<bool> {
        if !self.device_tag_key_settled()? {
            return Ok(true);
        }
        let Some(lifecycle) = self.session.key_package_lifecycle()? else {
            return Ok(true);
        };
        Ok(lifecycle.pending_replacement.is_none()
            && !lifecycle.stable_slot_id.is_empty()
            && (lifecycle.authored_signed_event.is_none()
                || lifecycle.current_key_package.is_none()
                || self
                    .current_key_package_republish_fallback(&lifecycle)
                    .is_some()))
    }

    /// [`Self::announce_key_package_holding`] for the KeyPackage the next
    /// [`Self::publish_fresh_key_package`] sends: stage it first, unless a
    /// usable replacement is already staged, so the announcement names it.
    pub async fn announce_fresh_key_package_holding(
        &mut self,
        held: &[GroupId],
    ) -> AccountResult<AccountDeviceEffects> {
        if self.key_package_announcement_group.is_none() {
            return Ok(AccountDeviceEffects::default());
        }
        let endpoints = self.routing.key_package_endpoints().to_vec();
        self.prepare_key_package_replacement(endpoints, false)
            .await?;
        self.announce_key_package_holding(held).await
    }

    /// Whether this device's KeyPackage refresh is overdue because its
    /// announcement is held back, so the host can warn the user (D31 choice
    /// 6). That is: a device group is set and the slot isn't withdrawn, the
    /// KeyPackage this device would publish (the pending replacement, else the
    /// current one) is not announced, or none may be staged while this
    /// device's tag signature key is unsettled (mdk#2628 3.1d), and this
    /// device's newest publication in the slot is older than the weekly
    /// refresh bound, or there is none. A
    /// publication is then always owed, so retry backoff at the relays never
    /// hides it. A routine refresh announces and publishes in one maintenance
    /// pass, so it never shows. One that is announced but failing at the
    /// relays is not held back by the announcement, so it does not count.
    pub fn key_package_refresh_overdue(&mut self) -> AccountResult<bool> {
        if self.key_package_announcement_group.is_none() || self.key_package_slot_withdrawn {
            return Ok(false);
        }
        let now = self.wall_clock.now();
        let refresh_aged = |published: Option<cgka_traits::Timestamp>| {
            published.is_none_or(|published| {
                published
                    .0
                    .saturating_add(super::KEY_PACKAGE_REFRESH_MAX_SECS)
                    <= now.0
            })
        };
        let tag_key_settled = self.device_tag_key_settled()?;
        let primary_overdue = match self.session.key_package_lifecycle()? {
            None => !tag_key_settled,
            Some(lifecycle) => {
                let announced = match lifecycle
                    .pending_replacement
                    .as_ref()
                    .map(|pending| pending.key_package_ref.clone())
                    .or_else(|| lifecycle.current_key_package_ref.clone())
                {
                    Some(key_package_ref) => self.key_package_announced(&key_package_ref)?,
                    None => true,
                };
                (!announced || !tag_key_settled)
                    && refresh_aged(lifecycle.authored_event_created_at)
            }
        };
        if primary_overdue {
            return Ok(true);
        }
        for ciphersuite in self.session.secondary_ciphersuite_ids() {
            if !self.secondary_ciphersuite_advertised_in_device_group(ciphersuite)?
                || !tag_key_settled
            {
                let published = self
                    .session
                    .key_package_lifecycle_for(ciphersuite)?
                    .and_then(|lifecycle| lifecycle.authored_event_created_at);
                if refresh_aged(published) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Read-only equivalent of [`Self::announce_key_package_holding`] over
    /// already hydrated device-group state for [`Self::maintenance_due`].
    pub(super) fn key_package_announcement_due_hydrated(
        &self,
        group_id: &GroupId,
        now: cgka_traits::Timestamp,
    ) -> AccountResult<bool> {
        if self
            .session
            .own_leaf_ciphersuites_stale(group_id)
            .unwrap_or(false)
        {
            return Ok(true);
        }
        if self.routing.key_package_endpoints().is_empty()
            && self.key_package_preparation_due_for(DEFAULT_CIPHERSUITE_ID)?
        {
            return Ok(false);
        }
        let Some(lifecycle) = self.session.key_package_lifecycle()? else {
            return Ok(false);
        };
        let Some(key_package_ref) = self.announcement_ref(lifecycle, now) else {
            return Ok(false);
        };
        let Some(slot) = self.own_device_slot()? else {
            return Ok(false);
        };
        let Some(entry) = self
            .merged_device_roster_hydrated(group_id)
            .and_then(|mut roster| roster.devices.remove(&slot))
        else {
            return Ok(false);
        };
        Ok(
            entry.announced_key_package.as_deref() != Some(key_package_ref.as_slice())
                || entry.client != self.device_self_report.client
                || entry.platform != self.device_self_report.platform,
        )
    }
}
