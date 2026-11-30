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
//! selection, leaves no due time behind, so the next pass that finds the
//! selected branch still eligible draws a new delay too. Eligibility is read
//! on the component recheck's interval, except for a group that already has a
//! due time, which is read on every pass until it is activated or refused.

use cgka_traits::engine::SendIntent;
use cgka_traits::{EngineError, GroupId, Timestamp, TransportAdapter};

use super::{
    AccountDeviceEffects, AccountDeviceRuntime, MaintenanceTiming, TRACE_TARGET, boxed,
    skips_group_this_tick,
};
use crate::error::AccountResult;
use crate::key_package::KeyPackagePublisher;
use crate::routing::TransportRoutingPolicy;

/// Activations one maintenance pass may send, so that many groups coming due
/// together are paced across passes.
const MAX_ACCOUNT_DEVICES_ACTIVATIONS_PER_PASS: usize = 1;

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
        self.account_devices_auto_activation = enabled;
        if !enabled {
            self.account_devices_activation_due.clear();
        }
    }

    /// Whether automatic account-devices activation is on.
    pub fn account_devices_auto_activation(&self) -> bool {
        self.account_devices_auto_activation
    }

    /// Note `group_id`'s eligibility, read on the component recheck
    /// (`recheck`) or because it already has a due time: draw a due time for a
    /// group newly found eligible, and drop the due time of one that no
    /// longer is. A group whose state cannot be read keeps its due time and is
    /// read again on the next pass.
    pub(super) fn schedule_account_devices_activation(
        &mut self,
        group_id: &GroupId,
        now: Timestamp,
        recheck: bool,
    ) -> AccountResult<()> {
        if !self.account_devices_auto_activation
            || (!recheck && !self.account_devices_activation_due.contains_key(group_id))
        {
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
            self.account_devices_activation_due.remove(group_id);
            return Ok(());
        }
        if !self.account_devices_activation_due.contains_key(group_id) {
            let delay_ms = self
                .entropy
                .sample_inclusive(0, self.maintenance_timing.activation_delay_max_ms());
            let at = Timestamp(now.0.saturating_add(delay_ms.div_ceil(1_000)));
            self.account_devices_activation_due
                .insert(group_id.clone(), at);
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
        if !self.account_devices_auto_activation || self.maintenance_paused {
            return Ok(());
        }
        let now = self.wall_clock.now();
        let mut due: Vec<_> = self
            .account_devices_activation_due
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
            // A pending departure refuses every send but its own; one that
            // cannot be read waits for a later pass too.
            let staying = matches!(self.session.leave_in_progress(&group_id), Ok(false))
                && matches!(self.session.disbanding_in_progress(&group_id), Ok(false));
            if !staying || !self.device_group_takes_commit(&group_id, held)? {
                continue;
            }
            self.account_devices_activation_due.remove(&group_id);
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

    /// The earliest due activation, for [`Self::maintenance_due`].
    pub(super) fn account_devices_activation_next_due(&self) -> Option<Timestamp> {
        if !self.account_devices_auto_activation {
            return None;
        }
        self.account_devices_activation_due.values().min().copied()
    }
}

impl MaintenanceTiming {
    fn activation_delay_max_ms(self) -> u64 {
        u64::try_from(self.account_devices_activation_delay_max.as_millis()).unwrap_or(u64::MAX)
    }
}
