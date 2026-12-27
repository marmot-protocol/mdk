//! Turning on `marmot.group.account-devices.v1` in an existing group without
//! the user asking (account-devices-v1.md, "Activation in an existing group";
//! marmot#528).
//!
//! While the host turns it on (`set_account_devices_auto_activation`), a
//! maintenance pass reads each live group's activation eligibility from the
//! engine, the same answer the host's readiness read gives: `None` means this
//! device's account is an active admin and the group can take the component
//! now. A group found eligible gets a due time a random delay of up to
//! [`MaintenanceTiming::account_devices_activation_delay_max`] away, so the
//! devices of several admins do not all commit at once. When it comes due, and
//! the group can take a commit from this device, the pass checks eligibility
//! again and sends `SendIntent::EnableAccountDevices`, which the engine checks
//! a third time on the state its Commit is prepared on.
//!
//! The due time lives in memory only: a restart notices the group again and
//! draws a new delay. A send that fails, or an activation that loses branch
//! selection or is given up, leaves no due time behind, and no due time is
//! drawn while the group cannot take a commit from this device, so the first
//! recheck that finds the selected branch eligible and the group free draws a
//! new delay too. Eligibility is read
//! on the component recheck's interval, except for a group that already has a
//! due time, which is read on every pass until it is activated or refused.

use std::collections::HashMap;

use cgka_traits::engine::SendIntent;
use cgka_traits::{EngineError, GroupId, Timestamp, TransportAdapter};

use super::{
    AccountDeviceEffects, AccountDeviceRuntime, MaintenanceDue, MaintenanceTiming, TRACE_TARGET,
    boxed, skips_group_this_tick,
};
use crate::error::AccountResult;
use crate::key_package::KeyPackagePublisher;
use crate::routing::TransportRoutingPolicy;

/// Activations one maintenance pass may send, so that many groups coming due
/// together are paced across passes.
const MAX_ACCOUNT_DEVICES_ACTIVATIONS_PER_PASS: usize = 1;

/// Whether this device activates account-devices in eligible groups on its
/// own, and when each group found eligible is due. In memory only.
#[derive(Default)]
pub(super) struct AccountDevicesActivation {
    /// The host turns it on; off by default.
    enabled: bool,
    /// By the wall clock. Empty while it is off.
    due: HashMap<GroupId, Timestamp>,
}

impl AccountDevicesActivation {
    pub(super) fn schedule(&mut self, group_id: &GroupId, at: Timestamp) {
        self.due.insert(group_id.clone(), at);
    }

    pub(super) fn is_scheduled(&self, group_id: &GroupId) -> bool {
        self.due.contains_key(group_id)
    }

    pub(super) fn forget_group(&mut self, group_id: &GroupId) {
        self.due.remove(group_id);
    }

    /// Forget every group that is not one of `live_groups`.
    pub(super) fn retain_groups(&mut self, live_groups: &[GroupId]) {
        self.due
            .retain(|group_id, _| live_groups.contains(group_id));
    }
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    /// Turn automatic account-devices activation on or off for this device.
    /// Off forgets every due time; a group still eligible when it is turned
    /// on again draws a new delay.
    pub fn set_account_devices_auto_activation(&mut self, enabled: bool) {
        self.account_devices_activation.enabled = enabled;
        if !enabled {
            self.account_devices_activation.due.clear();
        }
    }

    /// Whether automatic account-devices activation is on.
    pub fn account_devices_auto_activation(&self) -> bool {
        self.account_devices_activation.enabled
    }

    /// Note `group_id`'s eligibility, read on the component recheck
    /// (`recheck`) or because it already has a due time: draw a due time for a
    /// group newly found eligible that can take a commit from this device now,
    /// and drop the due time of one that no longer is eligible. A group whose state cannot be read keeps its due time and is
    /// read again on the next pass.
    pub(super) fn schedule_account_devices_activation(
        &mut self,
        group_id: &GroupId,
        now: Timestamp,
        recheck: bool,
    ) -> AccountResult<()> {
        if !self.account_devices_activation.enabled
            || (!recheck && !self.account_devices_activation.is_scheduled(group_id))
        {
            return Ok(());
        }
        // A removed, disbanded or unrecoverable copy never takes a commit, and
        // the engine's eligibility read does not say so: a due time kept for
        // it would wake maintenance for good.
        let Some(group) = skips_group_this_tick(self.session.group_record(group_id))? else {
            return Ok(());
        };
        if group.is_terminal() || group.unrecoverable {
            self.account_devices_activation.forget_group(group_id);
            return Ok(());
        }
        let Some(refusal) = skips_group_this_tick(
            self.session
                .account_devices_activation_refusal(group_id)
                .map_err(Into::into),
        )?
        else {
            return Ok(());
        };
        if refusal.is_some() {
            self.account_devices_activation.forget_group(group_id);
            return Ok(());
        }
        // A group that cannot take a commit from this device now, its own
        // activation still pending included, is noticed on a later recheck,
        // so an activation given up after a long wait gets a full new delay.
        if !self.account_devices_activation.is_scheduled(group_id)
            && self.device_group_takes_commit(group_id, &[])?
        {
            let delay_ms = self
                .entropy
                .sample_inclusive(0, self.maintenance_timing.activation_delay_max_ms());
            let at = Timestamp(now.0.saturating_add(delay_ms.div_ceil(1_000)));
            self.account_devices_activation.schedule(group_id, at);
        }
        Ok(())
    }

    /// The pass's last step: send the activation of each group whose due time
    /// has come and that can take a commit from this device now, at most
    /// [`MAX_ACCOUNT_DEVICES_ACTIVATIONS_PER_PASS`]. A group that cannot take
    /// one yet keeps its due time for a later pass. A failed send is logged;
    /// the group draws a new delay once it is found eligible again.
    pub(super) async fn activate_due_account_devices(
        &mut self,
        held: &[GroupId],
        output: &mut AccountDeviceEffects,
    ) -> AccountResult<()> {
        if !self.account_devices_activation.enabled || self.maintenance_is_paused() {
            return Ok(());
        }
        let now = self.wall_clock.now();
        let mut due: Vec<_> = self
            .account_devices_activation
            .due
            .iter()
            .filter(|(_, at)| **at <= now)
            .map(|(group_id, at)| (*at, group_id.clone()))
            .collect();
        due.sort_by_key(|(at, _)| *at);
        let mut sent = 0usize;
        for (_, group_id) in due {
            if sent >= MAX_ACCOUNT_DEVICES_ACTIVATIONS_PER_PASS {
                break;
            }
            // A departure that cannot be read waits for a later pass too.
            let staying = matches!(self.departure_pending(&group_id), Ok(false));
            if !staying || !self.device_group_takes_commit(&group_id, held)? {
                continue;
            }
            self.account_devices_activation.forget_group(&group_id);
            sent += 1;
            let result = boxed(|| {
                self.send(SendIntent::EnableAccountDevices {
                    group_id: group_id.clone(),
                })
            })
            .await;
            match result {
                Ok(effects) => output.absorb_account_effects(effects),
                Err(error) => tracing::warn!(
                    target: TRACE_TARGET,
                    method = "activate_due_account_devices",
                    error_kind = error
                        .as_engine_error()
                        .map_or("other", EngineError::privacy_safe_kind),
                    "automatic account-devices activation was not sent; a later pass checks again"
                ),
            }
        }
        Ok(())
    }

    /// Each due activation, for [`Self::maintenance_due`]: a held group's
    /// waits for its hold to end, as its self-update does, and one in a group
    /// this device is leaving or disbanding waits for that to end.
    pub(super) fn account_devices_activations_due(
        &self,
        held: &[(GroupId, Timestamp)],
        due: &mut MaintenanceDue,
    ) {
        if !self.account_devices_activation.enabled {
            return;
        }
        for (group_id, at) in &self.account_devices_activation.due {
            if matches!(self.departure_pending(group_id), Ok(true)) {
                continue;
            }
            let hold = held
                .iter()
                .find(|(held, _)| held == group_id)
                .map(|(_, until)| *until);
            due.at(hold.map_or(*at, |until| until.max(*at)));
        }
    }
}

impl MaintenanceTiming {
    fn activation_delay_max_ms(self) -> u64 {
        u64::try_from(self.account_devices_activation_delay_max.as_millis()).unwrap_or(u64::MAX)
    }
}
