//! What the account worker's scheduled jobs owe, read cheaply, so each runs
//! on its own wake or deadline instead of on every maintenance tick
//! (mdk#2923 step B). Memory and at most a few indexed reads; a failed read
//! counts as owed, so the job still runs.
use super::AppClient;
use cgka_traits::storage::SiblingAddStorage as _;
use tokio::sync::broadcast;

/// A change [`DeviceGroupWakes`] carries to the account workers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DeviceGroupWake {
    /// A live KeyPackage of this account id arrived: its sign-in check comes
    /// due within a minute.
    SignInNudged(String),
    /// This account label's user changed small state outside its worker.
    SmallStateEdited(String),
    /// External onboarding, setup completion, or relay-list replication state
    /// changed for this account label or account id hex, which can alter
    /// `MaintenancePasses` or `maintenance_due` (mdk#3265).
    MaintenanceStateChanged(String),
}

/// Changes made outside an account worker that can make its device-group
/// maintenance owed (mdk#3265). Each worker hears every account's and keeps
/// its own.
#[derive(Debug)]
pub(crate) struct DeviceGroupWakes(broadcast::Sender<DeviceGroupWake>);

impl Default for DeviceGroupWakes {
    fn default() -> Self {
        Self(broadcast::channel(64).0)
    }
}

impl DeviceGroupWakes {
    pub(crate) fn sign_in_nudged(&self, account_id_hex: &str) {
        let _ = self
            .0
            .send(DeviceGroupWake::SignInNudged(account_id_hex.to_owned()));
    }

    pub(crate) fn small_state_edited(&self, label: &str) {
        let _ = self
            .0
            .send(DeviceGroupWake::SmallStateEdited(label.to_owned()));
    }

    pub(crate) fn maintenance_state_changed(&self, account_ref: &str) {
        let _ = self.0.send(DeviceGroupWake::MaintenanceStateChanged(
            account_ref.to_owned(),
        ));
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<DeviceGroupWake> {
        self.0.subscribe()
    }
}

/// What [`AppClient::epoch_gap_hold_ends`] found across the live groups.
pub(crate) struct EpochGapHolds {
    /// Each group whose due self-update the epoch-gap hold holds, and when
    /// that hold ends.
    pub(crate) held: Vec<(cgka_traits::GroupId, cgka_traits::Timestamp)>,
    /// A group could not be read now.
    pub(crate) group_unread: bool,
}

impl AppClient {
    /// Whether the content-report backfill has batches left for the opened
    /// database. Memory only once it has finished.
    pub(crate) fn content_report_backfill_owed(&self) -> bool {
        self.app
            .account_storage(&self.state.label)
            .map_or(true, |storage| {
                self.content_report_backfill_done != Some(storage.app_storage().connection_serial())
            })
    }

    /// Whether linking has anything its timers still run: state in memory,
    /// a pairing message to read, a roster change to check failed links
    /// against, or stored linking still under way (mdk#3265). A settled
    /// device group and its decided links owe nothing. Never while device
    /// groups are off.
    pub(crate) fn device_pairing_owed(&self) -> bool {
        if self.app.device_groups_enabled() && !self.signing_out() {
            return self.device_pairing.has_state()
                || self
                    .app
                    .account_storage(&self.state.label)
                    .and_then(|storage| Ok(storage.app_storage().device_pairing_state_exists()?))
                    .unwrap_or(true);
        }
        false
    }

    /// Whether `Job::DevicePairing` should wake immediately rather than wait
    /// for a previously armed retry timer (mdk#5228, mdk#5229).
    pub(crate) fn device_pairing_needs_immediate_wake(&self) -> bool {
        self.app.device_groups_enabled()
            && !self.signing_out()
            && !self.device_unlinked()
            && self.device_pairing.needs_immediate_wake()
    }

    /// Whether full `Job::DevicePairing` driving (including outbound pairing
    /// publishes) is safe during `startup_draining`: true only when this
    /// device definitely has no trusted device group (fail closed on storage
    /// errors so D67 offline-removal safety is preserved, mdk#5228).
    pub(crate) fn device_pairing_allowed_during_startup(&self) -> bool {
        self.app.device_groups_enabled()
            && !self.signing_out()
            && !self.device_unlinked()
            && matches!(self.trusted_device_group(), Ok(None))
    }

    /// Whether `Job::DevicePairing` has genuine pairing work to drive during
    /// `startup_draining` on an ungrouped device: active in-memory pairing
    /// state (excluding `roster_changed`, which only applies to a grouped
    /// device's roster check and starts `true` on every opened client) or
    /// persisted pairing state (fail closed on storage errors, mdk#5228).
    pub(crate) fn device_pairing_startup_work_owed(&self) -> bool {
        if self.app.device_groups_enabled() && !self.signing_out() && !self.device_unlinked() {
            return self.device_pairing.has_active_state()
                || self
                    .app
                    .account_storage(&self.state.label)
                    .and_then(|storage| Ok(storage.app_storage().device_pairing_state_exists()?))
                    .unwrap_or(false);
        }
        false
    }

    /// Next monotonic deadline for `Job::DevicePairing`, honoring shorter
    /// internal pairing deadlines (5 s KeyPackage/Welcome/outbox retries, 1 s
    /// unsettled retry) instead of unconditionally waiting 15 s (mdk#5228).
    /// Never returns `Some(now)` so a completed drive cannot busy-spin.
    pub(crate) fn device_pairing_next_deadline(
        &self,
        now_wall: u64,
        now: tokio::time::Instant,
        default_retry: std::time::Duration,
    ) -> Option<tokio::time::Instant> {
        if !self.device_pairing_owed() {
            return None;
        }
        Some(
            now + self
                .device_pairing
                .next_retry_delay(now_wall, default_retry),
        )
    }

    /// Whether push gossip waits on fetch time or jitter now: a join window
    /// open, an announce owed, a due announce retry, a repair ask held, or an
    /// inviter push snapshot waiting on its jitter window. `false` while push
    /// gossip is held ([`Self::push_gossip_held`]). Future announce retries
    /// rest on [`Self::next_push_wall_deadline_secs`] instead of polling here.
    pub(crate) fn push_timing_owed(&self) -> bool {
        if self.push_gossip_held() {
            return false;
        }
        let now_ms = self.push_now_ms();
        self.push_repairs.holds_asks()
            || self.has_pending_push_snapshot_jitter()
            || self
                .app
                .account_storage(&self.state.label)
                .and_then(|storage| Ok(storage.app_storage().push_gossip_timing_pending(now_ms)?))
                .unwrap_or(true)
    }

    /// Earliest strictly future wall-clock second for a scheduled
    /// unresponded-announce retry, so `Job::Push` rests cleanly until the
    /// backoff expires instead of polling every 15 s (#4666).
    pub(crate) fn next_push_wall_deadline_secs(&self) -> Option<u64> {
        if self.push_gossip_held() {
            return None;
        }
        let now_ms = self.push_now_ms();
        let next_ms = self
            .app
            .account_storage(&self.state.label)
            .ok()?
            .app_storage()
            .next_push_announce_retry_after_ms()
            .ok()??;
        if next_ms <= now_ms {
            return None;
        }
        u64::try_from(next_ms.saturating_add(999) / 1_000).ok()
    }

    /// Next deadline for `Job::Push`: `None` when nothing is owed, otherwise
    /// the earliest of the 15 s fallback `retry`, any pending fetch-clock wait
    /// (catch-up timeout, settle, or 5 s join-window sampling), and any
    /// pending jittered snapshot or repair-reply deadline.
    pub(crate) fn next_push_job_deadline(
        &self,
        now: tokio::time::Instant,
        fallback: Option<tokio::time::Instant>,
    ) -> Option<tokio::time::Instant> {
        if !self.push_timing_owed() {
            return None;
        }
        let jitter_deadline = self.next_push_jitter_wait().map(|wait| now + wait);
        let fetch_deadline = self.next_push_fetch_clock_wait().map(|wait| now + wait);
        [fallback, jitter_deadline, fetch_deadline]
            .into_iter()
            .flatten()
            .min()
    }

    /// Evaluate KeyPackage catch-up readiness and its earliest timed deadline
    /// from one snapshot and wall-clock sample, gated on
    /// [`super::MaintenancePasses::Run`] (mdk#2923, mdk#3265).
    ///
    /// Transient onboarding-state storage/I/O errors propagate as `Err` rather
    /// than collapsing to a disarmed plan so the worker preserves any
    /// already-armed catch-up deadline while maintenance stays blocked;
    /// permanent onboarding and host-recovery holds return a disarmed plan.
    pub(crate) fn key_package_catch_up_plan(
        &self,
    ) -> Result<marmot_session::KeyPackageCatchUpPlan, super::AppError> {
        if self.try_maintenance_passes()? != super::MaintenancePasses::Run {
            return Ok(marmot_session::KeyPackageCatchUpPlan::default());
        }
        Ok(self.runtime.key_package_maintenance_catch_up_plan()?)
    }

    /// What the KeyPackage catch-up's schedule reads: whether a catch-up is
    /// due now, when it next comes due by time alone, and whether a secondary
    /// suite read was incomplete (gated on `MaintenancePasses::Run`). `None`
    /// when a read fails, which counts as a change.
    pub(crate) fn key_package_catch_up_state(
        &self,
    ) -> Option<marmot_session::KeyPackageCatchUpPlan> {
        self.key_package_catch_up_plan().ok()
    }

    /// When history dispatch next has work, in unix seconds: a restore
    /// waiting for a slot now; with device groups on and maintenance
    /// running, the earliest history upload or fetch deadline, and while
    /// backups may be configured the backup pass's and condemned blobs'.
    /// `None` when nothing is owed.
    pub(crate) fn history_dispatch_next_at(&self) -> Option<u64> {
        if self.backup_restore.waiting() {
            return Some(0);
        }
        if !self.app.device_groups_enabled() || self.runtime.maintenance_is_paused() {
            return None;
        }
        self.app
            .account_storage(&self.state.label)
            .and_then(|storage| {
                Ok(storage
                    .app_storage()
                    .history_dispatch_next_at(self.backups_may_be_configured())?)
            })
            .unwrap_or(Some(0))
    }

    /// Whether backups may be configured: unless the backup pass last found
    /// none, under the same trusted roster epoch or kept-key state as now.
    /// Unknown counts as configured, so a configured account's first pass
    /// is due at once.
    fn backups_may_be_configured(&self) -> bool {
        match &self.backups.found_off {
            Some(eligibility) => self.backup_eligibility().as_ref() != Some(eligibility),
            None => true,
        }
    }

    /// Whether the backup pass found backups off and what decides that has
    /// changed since: a recovery key kept or forgotten, or a commit to the
    /// trusted device group, whose roster carries the account's key. The
    /// worker then wakes history dispatch to read its deadline again.
    pub(crate) fn backup_eligibility_changed(&self) -> bool {
        self.backups.found_off.is_some() && self.backups_may_be_configured()
    }

    /// A history delivery was owed, parked or backed off: the worker
    /// re-reads the dispatch deadline on its next turn.
    pub(crate) fn note_history_dispatch_changed(&self) {
        self.history_dispatch_changed
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// When an external ratchet-tree fetch or expiry check is next due, in
    /// unix seconds. Runs regardless of whether device groups are enabled.
    pub(crate) fn ratchet_tree_fetch_next_at(&self) -> Option<u64> {
        if self.signing_out()
            || matches!(
                self.maintenance_passes(),
                Ok(super::MaintenancePasses::Unlinked
                    | super::MaintenancePasses::SignOutHeld
                    | super::MaintenancePasses::Frozen)
            )
            || self.ratchet_tree_receive.in_flight.len()
                >= self.ratchet_tree_receive.budgets.max_concurrent_fetches
        {
            return None;
        }
        self.app
            .account_storage(&self.state.label)
            .and_then(|storage| {
                Ok(storage
                    .app_storage()
                    .held_ratchet_tree_next_due_excluding(&self.ratchet_tree_receive.in_flight)?)
            })
            .unwrap_or(Some(0))
    }

    /// An external ratchet-tree delivery was held or changed: wake
    /// `Job::RatchetTreeFetch` on the worker's next turn.
    pub(crate) fn note_ratchet_tree_fetch_changed(&self) {
        self.ratchet_tree_fetch_changed
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Whether an app-owned local submission waits to be published.
    pub(crate) fn local_submission_pending(&self) -> bool {
        self.app
            .account_storage(&self.state.label)
            .and_then(|storage| Ok(storage.app_storage().next_local_submission()?))
            .map_or(true, |next| next.is_some())
    }
}

impl AppClient {
    /// When session maintenance (`run_due_maintenance`) next has work
    /// (mdk#3265): the session's own deadlines, each held self-update at
    /// the end of its epoch-gap or upload hold, private KeyPackage expiries, and the
    /// app's retries, which with no stored time are owed every 15 s while
    /// they last. It reads every live group, so the worker runs it once per
    /// wake. A failed read counts as owed with no stored time: maintenance
    /// retries 15 s after its last run, never back to back.
    #[cfg(test)]
    pub(crate) fn maintenance_due(&self) -> marmot_session::MaintenanceDue {
        self.try_maintenance_due()
            .unwrap_or(marmot_session::MaintenanceDue {
                at: None,
                retry_while_owed: true,
            })
    }

    /// Each live group whose due self-update the epoch-gap hold holds now,
    /// with the second that hold ends: 24 h after the gap opened (mdk#2258).
    /// Also whether a live group with an active-window epoch gap could not be
    /// read now, such as one not yet hydrated, which leaves the others' due
    /// times standing and counts as owed.
    pub(crate) fn epoch_gap_hold_ends(&self) -> Result<EpochGapHolds, super::AppError> {
        let gaps = self.app_storage()?.epoch_gap_recovery_open_sinces()?;
        if gaps.is_empty() {
            return Ok(EpochGapHolds {
                held: Vec::new(),
                group_unread: false,
            });
        }
        let now_ms = super::recovery::wall_now_ms()?;
        let mut live_groups: Option<std::collections::HashSet<cgka_traits::GroupId>> = None;
        let mut held = Vec::new();
        let mut group_unread = false;
        for gap in gaps {
            let Some(until_secs) = epoch_gap_hold_until_secs(gap.opened_at_ms, now_ms) else {
                continue;
            };
            let live = match live_groups.as_ref() {
                Some(live) => live,
                None => live_groups.insert(self.runtime.live_group_ids()?.into_iter().collect()),
            };
            let group_id = cgka_traits::GroupId::new(gap.group_id);
            if !live.contains(&group_id) {
                continue;
            }
            let Ok(record) = self.runtime.group_record(&group_id) else {
                group_unread = true;
                continue;
            };
            if gap.stalled_epoch >= record.epoch.0 {
                held.push((group_id, cgka_traits::Timestamp(until_secs)));
            }
        }
        Ok(EpochGapHolds { held, group_unread })
    }

    pub(crate) fn try_maintenance_due(
        &self,
    ) -> Result<marmot_session::MaintenanceDue, super::AppError> {
        let EpochGapHolds { held, group_unread } = self.epoch_gap_hold_ends()?;
        let mut session_held = held.clone();
        super::upload_holds::merge_holds(&mut session_held, self.upload_held_groups());
        let mut due = self.runtime.maintenance_due(&session_held)?;
        let mut at = |at: u64| {
            due.at = Some(due.at.map_or(cgka_traits::Timestamp(at), |earliest| {
                earliest.min(cgka_traits::Timestamp(at))
            }));
        };
        if let Some(expiry) = self.runtime.private_key_packages_next_expiry()? {
            at(expiry);
        }
        let maintenance_passes_run = !self.runtime.maintenance_is_paused()
            && self.try_maintenance_passes()? == super::MaintenancePasses::Run;
        if maintenance_passes_run
            && let Some(next) = self.app.relay_list_replication_due_at(&self.state.label)?
        {
            at(next);
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        if let Some(expiry) = storage.received_private_key_packages_next_expiry()? {
            at(expiry);
        }
        let mut reinvite_owed = false;
        for record in self.runtime.pending_reinvites()? {
            match record.reinvite.as_ref() {
                Some(retry) => at(retry.next_attempt_at_ms.div_ceil(1_000)),
                None => reinvite_owed = true,
            }
        }
        // Device-group passes run at their own times and retry only what
        // they still owe with no time (mdk#3265).
        let device_groups = self.device_group_due(&held)?;
        if let Some(next) = device_groups.at {
            at(next);
        }
        // Automatic rejoin retries only run when maintenance passes are active,
        // and only act on offers for removed/unrecoverable groups (never manual
        // rejoin offers awaiting user confirmation on healthy live groups).
        let rejoin_retry_owed =
            maintenance_passes_run && self.runtime.has_retryable_rejoin_offers()?;
        let invite_plan_owed = if maintenance_passes_run {
            let now_ms = super::recovery::wall_now_ms()?;
            let mut owed = false;
            for schedule in self.due_invite_plan_schedules()? {
                let Ok(group_bytes) = hex::decode(&schedule.group_id_hex) else {
                    continue;
                };
                let group_id = cgka_traits::GroupId::new(group_bytes);
                if !self.host_may_see_group(&group_id)
                    || super::group_is_terminal(&self.runtime, &group_id)
                {
                    continue;
                }
                if let Some(commit_id_hex) = schedule.in_flight_commit_id_hex.as_deref() {
                    if !self
                        .invite_plan_commit_is_still_pending(&group_id, commit_id_hex)
                        .unwrap_or(false)
                    {
                        owed = true;
                    }
                } else if schedule.next_attempt_at_ms <= now_ms {
                    owed = true;
                } else {
                    at(schedule.next_attempt_at_ms.div_ceil(1_000));
                }
            }
            owed
        } else {
            false
        };
        if group_unread
            || reinvite_owed
            || device_groups.owed
            || rejoin_retry_owed
            || invite_plan_owed
        {
            due.retry_while_owed = true;
        }
        Ok(due)
    }

    /// When the device-group passes of `run_due_maintenance` next have work
    /// (mdk#3265), with device groups on and maintenance running.
    ///
    /// By time: the sign-in check, for every account. With a trusted device
    /// group also its heartbeat, small-state broadcast, private KeyPackage
    /// request pacing, a leaving sibling's decision, gap filling and a
    /// recently linked device's inventory pages. Times a week or more out
    /// (history expiry, inactivity, takeover) ride the run the jittered
    /// heartbeat brings, at most 75 minutes late.
    ///
    /// Owed with no time: an invitation decision changed or held, and with a
    /// trusted device group device-group work stored unsent or undone, a
    /// sendable outbound sibling Welcome (not in flight, backed off, or held),
    /// a sibling added to a chat, a device-group event, a link this device
    /// made, a small-state edit or a pass's failure since the last run. Each
    /// retries 15 s after the last run.
    ///
    /// `held` is each live group whose self-update an epoch gap holds, with
    /// the second that hold ends: a held device group sends no heartbeat
    /// until then.
    pub(crate) fn device_group_due(
        &self,
        held: &[(cgka_traits::GroupId, cgka_traits::Timestamp)],
    ) -> Result<DeviceGroupDue, super::AppError> {
        let mut due = DeviceGroupDue::default();
        // Where maintenance runs no pass, nothing it owes can be done, so
        // none of it holds the 15 s retry.
        if !self.app.device_groups_enabled()
            || self.runtime.maintenance_is_paused()
            || self.try_maintenance_passes()? != super::MaintenancePasses::Run
        {
            return Ok(due);
        }
        let mut at = |next: u64| due.at = Some(due.at.map_or(next, |at| at.min(next)));
        let account_id_hex = hex::encode(self.runtime.self_id().as_slice());
        if let Some(next) = self.sign_in_schedule.next_due_unix(
            self.app.inner.sign_in_nudges.peek(&account_id_hex),
            tokio::time::Instant::now(),
            self.wall_now_seconds(),
        ) {
            at(next);
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        // An invitation answered here applies here, linked or not. Keep the
        // 15 s maintenance fallback armed while answers wait for a settling
        // device-group epoch even though per-turn retries pause until it settles.
        let mut owed = self.invitation_decisions_changed
            || self.invitation_answers_await_epoch
            || self.invitation_work_held;
        // The rest only a linked device sends or applies: an unlinked one
        // keeps its decisions and edits unsent until it links. A sibling this
        // device added to a chat is owed that chat's history.
        if let Some(group_id) = self.trusted_device_group()? {
            let (sibling_welcomes_owed, sibling_welcomes_at) =
                self.has_sendable_owed_sibling_welcomes(held)?;
            if let Some(next) = sibling_welcomes_at {
                at(next);
            }
            owed |= self.device_group_work_changed
                || self.small_state_edited
                || !self.pending_sibling_recovery_offers.is_empty()
                || storage.device_group_work_owed(self.wall_now_seconds())?
                || sibling_welcomes_owed
                || !self
                    .app
                    .account_storage(&self.state.label)?
                    .sibling_adds()?
                    .is_empty();
            let group_id_hex = hex::encode(group_id.as_slice());
            let heartbeat = match storage.device_heartbeat_sent()? {
                Some(sent) if sent.group_id_hex == group_id_hex => {
                    Some(self.next_device_heartbeat_at(&sent))
                }
                // None sent from this group yet: owed once the device tags
                // from it, which settling its join or its tag commit sets.
                _ if self.runtime.device_tag_group() == Some(&group_id) => Some(0),
                _ => None,
            };
            if let Some(next) = heartbeat {
                // A held device group sends none until its hold ends.
                let hold_end = held
                    .iter()
                    .find(|(held, _)| *held == group_id)
                    .map_or(0, |(_, until)| until.0);
                at(next.max(hold_end));
            }
            if let Some(schedule) = storage.small_state_schedule()? {
                at(crate::small_state::broadcast_next_at(&schedule));
            }
            if let Some(requested) = storage.private_key_package_earliest_request()? {
                at(requested.saturating_add(super::private_key_packages::REQUEST_INTERVAL_SECS));
            }
            if let Some(next_sibling_recovery) = self.sibling_recovery_next_due_secs(&storage)? {
                at(next_sibling_recovery);
            }
            for next in self
                .leaving_siblings
                .values()
                .copied()
                .chain(self.sibling_chat_gaps.next_due())
                .chain(self.device_group_retry_at)
                .chain(self.link_chat_progress.next_due())
                .chain(self.link_chat_add_due_at)
                .chain(self.link_chat_add_failed_until.values().copied())
                .chain(self.account_pq_seed.next_due())
            {
                at(next);
            }
        }
        due.owed = owed;
        Ok(due)
    }
}

/// Whole-second wall deadline for an open epoch-gap hold, or `None` once that
/// rounded second has arrived. Keeping the hold active until `until_secs`
/// prevents a fractional-second hold expiry from exposing an earlier underlying
/// self-update deadline before the scheduled release turn (mdk#3265).
fn epoch_gap_hold_until_secs(open_since_ms: u64, now_ms: u64) -> Option<u64> {
    let until_ms = open_since_ms.saturating_add(super::EPOCH_GAP_SELF_UPDATE_HOLD_MS);
    let until_secs = until_ms.div_ceil(1_000);
    (now_ms / 1_000 < until_secs).then_some(until_secs)
}

#[cfg(test)]
mod epoch_gap_hold_due_tests {
    use super::epoch_gap_hold_until_secs;
    use crate::client::EPOCH_GAP_SELF_UPDATE_HOLD_MS;

    #[test]
    fn epoch_gap_hold_stays_aligned_through_rounded_second_boundary() {
        let fractional_since = 1_000_500;
        let until_ms = fractional_since + EPOCH_GAP_SELF_UPDATE_HOLD_MS;
        let until_secs = until_ms.div_ceil(1_000);
        assert_eq!(until_ms % 1_000, 500);
        assert_eq!(
            epoch_gap_hold_until_secs(fractional_since, until_ms),
            Some(until_secs),
            "at fractional-ms expiry, the rounded wall second has not yet arrived"
        );
        assert_eq!(
            epoch_gap_hold_until_secs(fractional_since, until_secs * 1_000 - 1),
            Some(until_secs)
        );
        assert_eq!(
            epoch_gap_hold_until_secs(fractional_since, until_secs * 1_000),
            None,
            "once the rounded wall second arrives, the hold releases"
        );

        let aligned_since = 1_000_000;
        let aligned_until_ms = aligned_since + EPOCH_GAP_SELF_UPDATE_HOLD_MS;
        let aligned_until_secs = aligned_until_ms / 1_000;
        assert_eq!(
            epoch_gap_hold_until_secs(aligned_since, aligned_until_ms - 1),
            Some(aligned_until_secs)
        );
        assert_eq!(
            epoch_gap_hold_until_secs(aligned_since, aligned_until_ms),
            None
        );
    }
}

/// What [`AppClient::device_group_due`] found: the earliest time a device-
/// group pass has work, and whether one owes work with no time.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DeviceGroupDue {
    pub(crate) at: Option<u64>,
    pub(crate) owed: bool,
}
