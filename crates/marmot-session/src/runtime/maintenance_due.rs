//! When session maintenance next has work (mdk#3265). The account worker
//! sleeps until [`MaintenanceDue::at`] instead of running maintenance on every
//! 15 s tick. `at` holds only stored times. Work owed with no stored time (a
//! send failure, an in-memory retry, a KeyPackage to build, a deadline still
//! to sample) is [`MaintenanceDue::retry_while_owed`], which the worker
//! retries 15 s after its last run while it lasts, as the tick did. Reporting
//! such work as due "now" would read as new work on every re-read and run
//! maintenance back to back. The one time computed from the current time, the
//! 10-minute component recheck, follows the same rule once it is overdue.
//!
//! Work the run would skip for now, because maintenance is paused or this
//! device is leaving or disbanding the group, is not reported at all. The
//! worker reads the due times again after whatever ends that wait.
use super::*;
use crate::session::OutboundWelcomeStatus;

/// The result of [`AccountDeviceRuntime::maintenance_due`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MaintenanceDue {
    /// The earliest stored time at which maintenance has work. Only stored
    /// times: a time at or before now is work that came due then.
    pub at: Option<Timestamp>,
    /// Work with no stored time is owed: it is retried 15 s after the last
    /// run while it lasts.
    pub retry_while_owed: bool,
}

impl MaintenanceDue {
    /// Owed work with no stored time.
    pub(super) fn owed(&mut self) {
        self.retry_while_owed = true;
    }

    pub(super) fn at(&mut self, at: Timestamp) {
        self.at = Some(self.at.map_or(at, |earliest| earliest.min(at)));
    }

    fn at_opt(&mut self, at: Option<Timestamp>) {
        if let Some(at) = at {
            self.at(at);
        }
    }
}

/// When a fanout target's backoff ends, from the same rule the retry uses,
/// or `None` once it needs no retry.
fn target_retry_at(target: &TransportFanoutTarget) -> Option<Timestamp> {
    // The delay from time zero is the instant the backoff ends.
    transport_retry_delay_ms(target, 0).map(|ends_ms| Timestamp(ends_ms.div_ceil(1_000)))
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: crate::routing::TransportRoutingPolicy,
    K: crate::key_package::KeyPackagePublisher,
{
    /// When [`Self::run_due_maintenance_holding`] next has work. `held` gives
    /// each group the caller holds from new self-updates and when that hold
    /// ends (mdk#2258, mdk#4161): a held group's owed self-update is due then, not
    /// every 15 s. It reads every live group's maintenance state and every
    /// obligation, so the caller runs it once per wake, not per loop turn.
    pub fn maintenance_due(&self, held: &[(GroupId, Timestamp)]) -> AccountResult<MaintenanceDue> {
        let mut due = MaintenanceDue::default();
        let now = self.wall_clock.now();
        self.key_package_due(now, &mut due)?;
        self.device_group_roster_due(now, held, &mut due)?;
        self.transport_fanouts_due(&mut due)?;
        self.watched_welcomes_due(now, &mut due);
        // An unfinished search for unrecorded Welcome expiries is owed too,
        // retried on each pass until it reads (`welcome_delivery`).
        if !self.maintenance_is_paused() {
            self.reinit_offers_due(now, &mut due);
        }
        if !self.pending_leaf_reconciliations.is_empty()
            || (!self.maintenance_is_paused() && self.reinit_work_owed())
            || self.welcome_expiries_unfinished()
            || !self.sealing_commits.is_empty()
            || self.seal_rollback_batch.is_some()
        {
            due.owed();
        }
        let (recovery_at, coordinating) = self.group_recovery_due(held)?;
        due.at_opt(recovery_at.map(Timestamp));
        if coordinating {
            due.owed();
        }
        let obligations = self.session.maintenance_obligations()?;
        let founding_welcomes_unfinished = self.session.founding_welcomes_unfinished();
        let live_groups = if !self.maintenance_is_paused() || founding_welcomes_unfinished {
            self.session.live_group_ids()?
        } else {
            Vec::new()
        };
        if (founding_welcomes_unfinished && !live_groups.is_empty())
            || self.session.held_tree_welcome_is_ready()?
        {
            due.owed();
        }
        if self
            .unread_welcome_groups
            .iter()
            .any(|group| self.session.engine.check_group_live(group).is_ok())
        {
            due.owed();
        }
        if !self.maintenance_is_paused() && !live_groups.is_empty() {
            let open_obligations = OpenObligationGroups::from_obligations(&obligations);
            let elapsed = self.monotonic_clock.elapsed();
            for group_id in live_groups {
                let Some(state) = skips_group_this_tick(self.session.group_maintenance(&group_id))?
                else {
                    continue;
                };
                let state = state.as_ref();
                // The component check repeats on its own interval, and the
                // run skips a group whose own leaf is still being reconciled.
                // An overdue check is owed, not due now: a time computed from
                // now would read as new work on every re-read until a run
                // checks the group, and some runs return before they do. A
                // wait still to come is rounded up, so it never reads as now.
                if !self.pending_leaf_reconciliations.contains_key(&group_id) {
                    match self.component_migration_checked_at.get(&group_id) {
                        Some(checked) => {
                            let wait = COMPONENT_MIGRATION_RECHECK
                                .saturating_sub(elapsed.saturating_sub(*checked));
                            if wait.is_zero() {
                                due.owed();
                            } else {
                                let secs = u64::try_from(wait.as_millis().div_ceil(1_000))
                                    .unwrap_or(u64::MAX);
                                due.at(Timestamp(now.0.saturating_add(secs)));
                            }
                        }
                        None => due.owed(),
                    }
                }
                due.at_opt(self.reinit_auto_upgrade_due_at(
                    &group_id,
                    state.and_then(|state| state.reinit_auto_upgrade.as_ref()),
                    held,
                ));
                let Some(state) = state.filter(|state| state.periodic_enrolled) else {
                    continue;
                };
                if open_obligations.contains(&group_id) {
                    continue;
                }
                // A missing deadline is sampled on the next run.
                match state.next_periodic_rotation_at {
                    Some(at) => due.at(at),
                    None => due.owed(),
                }
            }
        }
        if !self.maintenance_is_paused() {
            self.account_devices_activations_due(held, &mut due);
        }
        let mut delivery_rows = None;
        for obligation in obligations
            .iter()
            .filter(|obligation| obligation_open(obligation))
        {
            self.obligation_due(obligation, held, &mut delivery_rows, &mut due)?;
        }
        Ok(due)
    }

    fn obligation_due(
        &self,
        obligation: &MaintenanceObligation,
        held: &[(GroupId, Timestamp)],
        delivery_rows: &mut Option<GroupMaintenanceRows>,
        due: &mut MaintenanceDue,
    ) -> AccountResult<()> {
        if self
            .pending_leaf_reconciliations
            .contains_key(&obligation.group_id)
        {
            return Ok(());
        }
        let Some(group) = skips_group_this_tick(self.session.group_record(&obligation.group_id))?
        else {
            return Ok(());
        };
        // A terminal group's obligation is failed on the next run.
        if group.is_terminal() {
            due.owed();
            return Ok(());
        }
        if self.departure_pending(&obligation.group_id)? {
            return Ok(());
        }
        if self.pause_holds(obligation)? {
            // The run still marks it overdue once its target passes.
            if !obligation.overdue {
                due.at_opt(obligation.operational_target_at);
            }
            return Ok(());
        }
        match obligation.phase {
            MaintenancePhase::CatchUp => due.at_opt(obligation.eose_deadline_at),
            MaintenancePhase::EoseTimeout | MaintenancePhase::Grace => {
                match obligation.grace_until {
                    Some(at) => due.at(at),
                    None => due.owed(),
                }
            }
            MaintenancePhase::Quiet => match obligation.quiet_since {
                Some(since) => due.at(Timestamp(
                    since
                        .0
                        .saturating_add(self.maintenance_timing.quiet.as_secs()),
                )),
                None => due.owed(),
            },
            MaintenancePhase::Jitter => match obligation.not_before {
                Some(at) => due.at(at),
                None => due.owed(),
            },
            _ => {
                // A held group's self-update waits for its hold to end.
                if let Some((_, until)) =
                    held.iter().find(|(group, _)| *group == obligation.group_id)
                {
                    due.at(*until);
                } else if let Some(until) =
                    self.commit_delivery_hold_until(&obligation.group_id, delivery_rows)?
                {
                    due.at(until);
                } else {
                    due.owed();
                }
            }
        }
        Ok(())
    }

    /// When the commit-delivery hold on `group_id`'s self-update ends, if
    /// one holds it now.
    fn commit_delivery_hold_until(
        &self,
        group_id: &GroupId,
        delivery_rows: &mut Option<GroupMaintenanceRows>,
    ) -> AccountResult<Option<Timestamp>> {
        let now = self.wall_clock.now();
        let rows = match delivery_rows {
            Some(rows) => rows,
            None => delivery_rows.insert(self.group_maintenance_rows()?),
        };
        Ok(self
            .undelivered_commit_until_in(group_id, Some(rows))?
            .0
            .map(|commit| {
                Timestamp(
                    commit
                        .since
                        .0
                        .saturating_add(COMMIT_DELIVERY_SELF_UPDATE_HOLD_SECS),
                )
            })
            .filter(|until| *until > now))
    }

    fn device_group_roster_due(
        &self,
        now: Timestamp,
        held: &[(GroupId, Timestamp)],
        due: &mut MaintenanceDue,
    ) -> AccountResult<()> {
        if self.maintenance_is_paused() || self.key_package_slot_withdrawn {
            return Ok(());
        }
        let quarantined = self.session.quarantined_groups();
        let is_quarantined = |group_id: &GroupId| quarantined.iter().any(|(q, _)| q == group_id);
        let held_until = |group_id: &GroupId| {
            held.iter()
                .find(|(g, _)| g == group_id)
                .map(|(_, until)| *until)
        };

        let tag_key_unsettled = if let Some(group_id) = self.device_tag_group.as_ref()
            && !is_quarantined(group_id)
            && !self.device_tag_key_settled_hydrated()?
        {
            match held_until(group_id) {
                Some(until) => due.at(until),
                None => due.owed(),
            }
            true
        } else {
            false
        };

        if !tag_key_unsettled
            && let Some(group_id) = self.key_package_announcement_group.as_ref()
            && !is_quarantined(group_id)
            && self.key_package_announcement_due_hydrated(group_id, now)?
        {
            match held_until(group_id) {
                Some(until) => due.at(until),
                None => due.owed(),
            }
        }

        if let Some(group_id) = self.device_tag_group.as_ref()
            && !is_quarantined(group_id)
            && let Some(next_expiry) = self.next_removed_slot_expiry_hydrated(group_id)
        {
            match held_until(group_id) {
                Some(until) => due.at(until.max(next_expiry)),
                None => due.at(next_expiry),
            }
        }
        Ok(())
    }

    fn key_package_due(&self, now: Timestamp, due: &mut MaintenanceDue) -> AccountResult<()> {
        let current_endpoints = self.routing.key_package_endpoints();
        let lifecycles = self.session.key_package_lifecycles()?;
        // Private material expires across every persisted suite whether or not
        // maintenance is paused, withdrawn, or currently configured for it.
        for lifecycle in lifecycles.values() {
            due.at_opt(lifecycle.current_not_after);
            due.at_opt(
                lifecycle
                    .pending_replacement
                    .as_ref()
                    .map(|pending| pending.not_after),
            );
            for material in &lifecycle.retained_private_material {
                due.at(material.delete_at());
            }
        }
        if self.key_package_slot_withdrawn {
            return Ok(());
        }
        let active_suites = self.session.supported_ciphersuite_ids();
        if !self.maintenance_is_paused() {
            for (cs, state) in &lifecycles {
                if Self::disabled_secondary_slot_needs_withdrawal(&active_suites, *cs, state)
                    && !self.collect_slot_withdrawal_endpoints(state).is_empty()
                {
                    match self.disabled_secondary_withdrawal_retry.get(cs) {
                        Some((_, retry_at)) => due.at(*retry_at),
                        None => due.owed(),
                    }
                }
            }
        }
        if current_endpoints.is_empty() {
            return Ok(());
        }
        let primary = lifecycles.get(&cgka_traits::DEFAULT_CIPHERSUITE_ID);
        for ciphersuite in active_suites {
            if !self.ciphersuite_ready_for_lifecycle_schedule(primary, ciphersuite) {
                // A first KeyPackage waiting for siblings to learn the suite
                // goes out when the wait ends.
                if let Some(group_id) = self.key_package_announcement_group.as_ref() {
                    due.at_opt(self.secondary_advertisement_dwell_ends(group_id, ciphersuite));
                }
                continue;
            }
            let Some(lifecycle) = lifecycles.get(&ciphersuite) else {
                if !self.maintenance_is_paused() {
                    due.owed();
                }
                continue;
            };
            // The current publication's unacknowledged relays, at their backoff.
            if self.lifecycle_has_pending_fanout_for(
                ciphersuite,
                lifecycle,
                now,
                &current_endpoints,
            ) {
                let replacement_due =
                    self.current_key_package_replacement_due_for(ciphersuite, lifecycle, now);
                for target in &lifecycle.publication_targets {
                    if !current_endpoints.contains(&target.endpoint)
                        || (replacement_due && super::is_stale_key_package_replay(target))
                    {
                        continue;
                    }
                    if target.state == TransportFanoutAttemptState::PolicyProhibited {
                        due.owed();
                    } else {
                        due.at_opt(target_retry_at(target));
                    }
                }
            }
            // Paused maintenance finishes publishing what is prepared and
            // prepares nothing new, as the run does.
            match lifecycle.pending_replacement.as_ref() {
                Some(pending)
                    if self.pending_replacement_obsolete_for(
                        ciphersuite,
                        lifecycle,
                        pending,
                        now,
                    ) || pending.signed_event.is_none() =>
                {
                    if !self.maintenance_is_paused() {
                        due.owed();
                    }
                }
                Some(pending) => {
                    if has_newly_authorized_pending_target(&pending.targets, &current_endpoints) {
                        due.owed();
                    } else {
                        for target in &pending.targets {
                            if current_endpoints.contains(&target.endpoint) {
                                due.at_opt(target_retry_at(target));
                            }
                        }
                    }
                }
                None if self.maintenance_is_paused() => {}
                None if self.current_key_package_replacement_due_for(
                    ciphersuite,
                    lifecycle,
                    now,
                ) =>
                {
                    due.owed();
                }
                None => {
                    if let Some(consumed_due) =
                        self.consumed_key_package_replacement_due_at(ciphersuite, lifecycle, now)
                    {
                        if consumed_due <= now {
                            due.owed();
                        } else {
                            due.at(consumed_due);
                        }
                    }
                    due.at_opt(super::key_package_refresh_next_due(lifecycle));
                }
            }
        }
        Ok(())
    }

    fn transport_fanouts_due(&self, due: &mut MaintenanceDue) -> AccountResult<()> {
        let mut confirmed = None::<Vec<cgka_traits::MessageId>>;
        for fanout in self.session.transport_fanout_schedules()? {
            // A detached Welcome wave owns its reserved fanout until it
            // finishes or is abandoned (`finish_transport_fanout` skips it),
            // so its unattempted targets must not wake maintenance every 15 s
            // while the wave is still running.
            if self.session.detached_welcome_publishes.contains(&fanout.id) {
                continue;
            }
            due.at_opt(fanout.bounded_until);
            // An unconfirmed evolution's relays wait for its confirmation.
            // The run re-derives a confirmation whose marker write failed,
            // so this does too.
            if let Some(evolution_id) = fanout.evolution_id.as_ref()
                && !fanout.evolution_confirmed
            {
                if confirmed.is_none() {
                    confirmed = Some(
                        self.session
                            .group_evolutions()?
                            .into_iter()
                            .filter(|evolution| evolution.phase == GroupEvolutionPhase::Confirmed)
                            .map(|evolution| evolution.id)
                            .collect(),
                    );
                }
                if !confirmed
                    .as_ref()
                    .is_some_and(|confirmed| confirmed.contains(evolution_id))
                {
                    continue;
                }
            }
            for target in &fanout.targets {
                due.at_opt(target_retry_at(target));
            }
        }
        Ok(())
    }

    /// Schedule each watched Welcome according to its actual readiness:
    ///
    /// - A Welcome held by an in-flight detached wave wakes when that wave
    ///   completes.
    /// - A Welcome held by a durable `TransportFanout` uses the fanout's
    ///   backoff and expiry already recorded by [`Self::transport_fanouts_due`],
    ///   plus its Welcome delivery deadline; only an interrupted delivery mark
    ///   (accepted count already meets `required_acks`) stays immediately owed,
    ///   and when maintenance is unpaused a non-empty fanout with zero accepted
    ///   and every target settled also wakes at the recipient's `refresh_only`
    ///   `retry_at`.
    /// - An unheld `Owed` Welcome whose recipient is paced by
    ///   `welcome_route_retries` wakes at `retry_at` (or its delivery deadline
    ///   if sooner).
    /// - A `Waiting` Welcome wakes at its delivery deadline (its commit fanout
    ///   or hydration wakes it sooner when it becomes deliverable).
    /// - An unheld unpaced `Owed` Welcome, a `Settled` Welcome awaiting
    ///   notification/audit, an unheld `PastDeadline` Welcome ready to expire,
    ///   or an unreadable status stays immediately owed.
    fn watched_welcomes_due(&self, now: Timestamp, due: &mut MaintenanceDue) {
        for id in &self.watched_welcomes {
            let status = match self.session.outbound_welcome_status(id, now) {
                Ok(status) => status,
                Err(_) => {
                    due.owed();
                    continue;
                }
            };
            match status {
                OutboundWelcomeStatus::PastDeadline => {
                    if !self.session.detached_welcome_publishes.contains(id) {
                        due.owed();
                    }
                }
                OutboundWelcomeStatus::Settled(_) => due.owed(),
                OutboundWelcomeStatus::Waiting => {
                    match self.session.sent_welcome_deliver_until(id) {
                        Ok(deadline) => due.at_opt(deadline),
                        Err(_) => due.owed(),
                    }
                }
                OutboundWelcomeStatus::Owed { message, .. } => {
                    if self.session.detached_welcome_publishes.contains(id) {
                        continue;
                    }
                    match self.session.sent_welcome_deliver_until(id) {
                        Ok(deadline) => due.at_opt(deadline),
                        Err(_) => due.owed(),
                    }
                    match self.session.transport_fanout(id) {
                        Ok(Some(fanout)) => {
                            let accepted = accepted_fanout_targets(&fanout);
                            if accepted >= fanout.required_acks.max(1) {
                                due.owed();
                            } else if !self.maintenance_is_paused()
                                && accepted == 0
                                && !fanout.targets.is_empty()
                                && fanout.targets.iter().all(fanout_target_settled)
                            {
                                due.at_opt(self.welcome_route_refresh_retry_at(&message));
                            }
                        }
                        Ok(None) => match self.welcome_route_retry_at(&message) {
                            Some(retry_at) => due.at(retry_at),
                            None => due.owed(),
                        },
                        Err(_) => due.owed(),
                    }
                }
            }
        }
    }
}
