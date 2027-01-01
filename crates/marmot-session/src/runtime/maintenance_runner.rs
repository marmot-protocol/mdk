//! Maintenance pass orchestration, obligation scheduling, quiet/jitter
//! windows, own-leaf rotation reconciliation, and supersession recovery.

use super::*;

/// Local scheduling windows for own-leaf maintenance rotations.
///
/// These are anti-contention and catch-up delays, not protocol policy. A
/// rotation waits until the group has been free of valid state-bearing input
/// for `quiet`, then a sampled delay of up to `contention_jitter_max` spreads
/// simultaneous rotations apart so freshly joined devices do not all commit in
/// the same second. For `PostJoin` obligations in groups with more than
/// `POST_JOIN_JITTER_SCALE_THRESHOLD` members, the effective post-quiet delay
/// scales with group size (up to 15 minutes) when `contention_jitter_max` is at
/// least the default 30-second window. Production always runs the defaults. Test
/// harnesses that drive [`AccountDeviceRuntime::run_due_maintenance`] explicitly
/// may shorten them through [`AccountDeviceRuntime::with_maintenance_timing`].
/// Periodic rotation scheduling, its 24 to 36 day cadence and 15 minute jitter,
/// is not covered by this type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaintenanceTiming {
    /// Minimum time a group must stay free of valid commits and proposals
    /// before an obligation may rotate.
    pub quiet: Duration,
    /// Upper bound of the sampled post-quiet delay for manual rotations and
    /// small-group post-join rotations (large-group post-join obligations scale
    /// above this default up to 15 minutes). Persisted deadlines have
    /// whole-second granularity.
    pub contention_jitter_max: Duration,
    /// How long a post-join obligation waits for the retained-history
    /// subscription's end-of-stored-events marker before giving up on it.
    pub eose_timeout: Duration,
    /// Grace after end-of-stored-events, or its timeout, before the quiet
    /// window starts.
    pub post_eose_grace: Duration,
    /// Upper bound of the random delay between finding a group eligible for
    /// automatic account-devices activation and committing it.
    pub account_devices_activation_delay_max: Duration,
    /// Upper bound of each random delay before an automatic `ReInit` step:
    /// between finding a group ready for it and sending its `kind 462`
    /// request, and again before committing the `ReInit`.
    pub reinit_auto_upgrade_delay_max: Duration,
}

impl MaintenanceTiming {
    /// Every window zero: a manual or post-join rotation publishes within a
    /// few consecutive maintenance sweeps. For harnesses that call
    /// `run_due_maintenance` directly, never for production runtimes.
    pub const fn immediate() -> Self {
        Self {
            quiet: Duration::ZERO,
            contention_jitter_max: Duration::ZERO,
            eose_timeout: Duration::ZERO,
            post_eose_grace: Duration::ZERO,
            account_devices_activation_delay_max: Duration::ZERO,
            reinit_auto_upgrade_delay_max: Duration::ZERO,
        }
    }

    fn contention_jitter_max_ms(self) -> u64 {
        u64::try_from(self.contention_jitter_max.as_millis()).unwrap_or(u64::MAX)
    }
}

impl Default for MaintenanceTiming {
    fn default() -> Self {
        Self {
            quiet: Duration::from_secs(MAINTENANCE_QUIET_SECS),
            contention_jitter_max: Duration::from_millis(
                cgka_traits::maintenance::POST_JOIN_CONTENTION_JITTER_MAX_MS,
            ),
            eose_timeout: Duration::from_secs(MAINTENANCE_EOSE_TIMEOUT_SECS),
            post_eose_grace: Duration::from_secs(MAINTENANCE_POST_EOSE_GRACE_SECS),
            account_devices_activation_delay_max: Duration::from_secs(
                ACCOUNT_DEVICES_ACTIVATION_DELAY_MAX_SECS,
            ),
            reinit_auto_upgrade_delay_max: Duration::from_secs(REINIT_AUTO_UPGRADE_DELAY_MAX_SECS),
        }
    }
}

fn saturating_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn effective_contention_jitter_ms(
    sampled_jitter_ms: u64,
    configured_max_ms: u64,
    trigger: MaintenanceTrigger,
    member_count: usize,
) -> u64 {
    if trigger == MaintenanceTrigger::Periodic {
        return sampled_jitter_ms;
    }
    let default_max_ms = cgka_traits::maintenance::POST_JOIN_CONTENTION_JITTER_MAX_MS;
    if trigger == MaintenanceTrigger::PostJoin
        && configured_max_ms >= default_max_ms
        && member_count > POST_JOIN_JITTER_SCALE_THRESHOLD
    {
        let scaled_max_ms = (member_count as u64)
            .saturating_mul(POST_JOIN_JITTER_PER_MEMBER_MS)
            .min(POST_JOIN_JITTER_SCALED_MAX_MS)
            .max(configured_max_ms);
        let capped = sampled_jitter_ms.min(default_max_ms);
        return u64::try_from(
            (u128::from(capped) * u128::from(scaled_max_ms)) / u128::from(default_max_ms),
        )
        .unwrap_or(scaled_max_ms);
    }
    sampled_jitter_ms.min(configured_max_ms)
}

pub(super) fn obligation_open(obligation: &MaintenanceObligation) -> bool {
    !matches!(
        obligation.phase,
        MaintenancePhase::Complete | MaintenancePhase::Failed
    )
}

/// Groups that currently have at least one open [`MaintenanceObligation`],
/// indexed once per account pass so per-group checks stay `O(1)` instead of
/// rescanning every terminal and open obligation row (mdk#5207).
#[derive(Clone, Debug, Default)]
pub(super) struct OpenObligationGroups {
    groups: std::collections::HashSet<GroupId>,
}

impl OpenObligationGroups {
    pub(super) fn from_obligations(obligations: &[MaintenanceObligation]) -> Self {
        let mut groups = std::collections::HashSet::new();
        for obligation in obligations {
            if obligation_open(obligation) {
                groups.insert(obligation.group_id.clone());
            }
        }
        Self { groups }
    }

    pub(super) fn contains(&self, group_id: &GroupId) -> bool {
        self.groups.contains(group_id)
    }

    pub(super) fn record(&mut self, obligation: &MaintenanceObligation) {
        if obligation_open(obligation) {
            self.groups.insert(obligation.group_id.clone());
        }
    }
}

fn obligation_owns_in_flight_self_update(
    evolutions: &[DurableGroupEvolution],
    obligation_id: &cgka_traits::MessageId,
) -> bool {
    evolutions.iter().any(|evolution| {
        matches!(
            &evolution.semantic,
            GroupEvolutionSemantic::SelfUpdate {
                obligation_id: Some(id),
                ..
            } if id == obligation_id
        ) && matches!(
            evolution.phase,
            GroupEvolutionPhase::Prepared | GroupEvolutionPhase::Attempting
        )
    })
}

/// Neutral deltas since the last drain. Durable state loads are never transitions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaintenanceActivity {
    /// Bounded neutral execution samples; counters remain complete on overflow.
    pub attempt_durations: Vec<MaintenanceAttemptDuration>,
    pub retired_key_packages: u64,
    pub self_update_attempts: u64,
    pub key_package_attempts: u64,
    pub key_package_failed_attempts: u64,
    pub failed_attempts: u64,
    pub completed_transitions: u64,
    pub deferred_transitions: u64,
    pub failed_transitions: u64,
}
/// One actual scheduler execution, without any account or obligation identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaintenanceAttemptDuration {
    pub key_package: bool,
    pub failed: bool,
    pub duration: std::time::Duration,
}
impl MaintenanceActivity {
    /// Merge neutral execution deltas without wrapping counters.
    pub fn absorb(&mut self, previous: Self) {
        let remaining = 256usize.saturating_sub(self.attempt_durations.len());
        self.attempt_durations
            .extend(previous.attempt_durations.into_iter().take(remaining));
        self.retired_key_packages = self
            .retired_key_packages
            .saturating_add(previous.retired_key_packages);
        self.self_update_attempts = self
            .self_update_attempts
            .saturating_add(previous.self_update_attempts);
        self.key_package_attempts = self
            .key_package_attempts
            .saturating_add(previous.key_package_attempts);
        self.key_package_failed_attempts = self
            .key_package_failed_attempts
            .saturating_add(previous.key_package_failed_attempts);
        self.failed_attempts = self
            .failed_attempts
            .saturating_add(previous.failed_attempts);
        self.completed_transitions = self
            .completed_transitions
            .saturating_add(previous.completed_transitions);
        self.deferred_transitions = self
            .deferred_transitions
            .saturating_add(previous.deferred_transitions);
        self.failed_transitions = self
            .failed_transitions
            .saturating_add(previous.failed_transitions);
    }
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    pub fn maintenance_status(&self, group_id: &GroupId) -> AccountResult<GroupMaintenanceStatus> {
        self.maintenance_status_in(group_id, None)
    }

    /// [`Self::maintenance_status`], taking the account-wide rows from
    /// `rows` when given instead of loading them for this one group.
    pub fn maintenance_status_in(
        &self,
        group_id: &GroupId,
        rows: Option<&GroupMaintenanceRows>,
    ) -> AccountResult<GroupMaintenanceStatus> {
        let mut obligations = self.session.maintenance_obligations_for_group(group_id)?;
        if self.maintenance_is_paused() {
            // Pause is intentionally process-local. Project it in status
            // without overwriting the durable phase/deadlines needed by resume.
            for obligation in &mut obligations {
                if !matches!(
                    obligation.phase,
                    MaintenancePhase::Complete | MaintenancePhase::Failed
                ) {
                    obligation.phase = MaintenancePhase::Paused;
                }
            }
        }
        Ok(GroupMaintenanceStatus {
            group_id: group_id.clone(),
            state: self.session.group_maintenance(group_id)?,
            obligations,
            evolutions: self.session.group_evolutions_for_group(group_id)?,
            fanouts: match rows {
                Some(rows) => rows.fanouts(group_id).to_vec(),
                None => self
                    .session
                    .transport_fanouts()?
                    .into_iter()
                    .filter(|fanout| fanout.group_id.as_ref() == Some(group_id))
                    .collect(),
            },
            paused: self.maintenance_is_paused(),
        })
    }

    pub fn periodic_maintenance_policy(&self) -> AccountResult<PeriodicMaintenancePolicy> {
        Ok(self.session.periodic_maintenance_policy()?)
    }

    pub fn set_periodic_maintenance_policy(
        &self,
        policy: PeriodicMaintenancePolicy,
    ) -> AccountResult<()> {
        Ok(self.session.put_periodic_maintenance_policy(policy)?)
    }

    pub fn pause_maintenance(&mut self) {
        self.maintenance_paused_watch.send_if_modified(|paused| {
            if *paused {
                false
            } else {
                *paused = true;
                true
            }
        });
    }

    pub fn resume_maintenance(&mut self) {
        self.maintenance_paused_watch.send_if_modified(|paused| {
            if !*paused {
                false
            } else {
                *paused = false;
                true
            }
        });
    }

    pub fn maintenance_is_paused(&self) -> bool {
        *self.maintenance_paused_watch.borrow()
    }

    /// Whether a pause keeps maintenance from driving `obligation`: while
    /// paused it only finishes a self-update that is already in flight.
    pub(super) fn pause_holds(&self, obligation: &MaintenanceObligation) -> AccountResult<bool> {
        if !self.maintenance_is_paused() {
            return Ok(false);
        }
        let evolutions = skips_group_this_tick(
            self.session
                .group_evolutions_for_group(&obligation.group_id),
        )?;
        Ok(evolutions.is_none_or(|evolutions| {
            !obligation_owns_in_flight_self_update(&evolutions, &obligation.id)
        }))
    }

    /// Whether this device is leaving `group_id` or disbanding it. The group
    /// then refuses every send but the departure's own.
    pub(super) fn departure_pending(&self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self.session.leave_in_progress(group_id)?
            || self.session.disbanding_in_progress(group_id)?)
    }

    /// Read-only live subscription to [`Self::maintenance_is_paused`] so the
    /// recovery runner and background housekeeping tasks observe pause/resume
    /// transitions immediately when [`Self::pause_maintenance`] or
    /// [`Self::resume_maintenance`] runs.
    pub fn subscribe_maintenance_paused(&self) -> tokio::sync::watch::Receiver<bool> {
        self.maintenance_paused_watch.subscribe()
    }

    pub fn set_block_in_place_on_multi_thread(&mut self, enabled: bool) {
        self.session.set_block_in_place_on_multi_thread(enabled);
    }

    pub fn block_in_place_on_multi_thread(&self) -> bool {
        self.session.block_in_place_on_multi_thread()
    }

    pub fn schedule_manual_self_update(
        &mut self,
        group_id: &GroupId,
    ) -> AccountResult<cgka_traits::MessageId> {
        use sha2::{Digest, Sha256};
        let group = self.session.group_record(group_id)?;
        // There is no leaf left to rotate, and the engine's send gate answers
        // any intent for a terminal copy with exactly this error. Refuse here
        // rather than persist an obligation the sweep can only fail.
        if group.is_terminal() {
            return Err(cgka_traits::EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from: if group.removed {
                        "Removed"
                    } else {
                        "Disbanded"
                    },
                    to: "SelfUpdate",
                    reason: "terminal local group copy has no leaf to rotate",
                },
            )
            .into());
        }
        if let Some(mut existing) = self
            .session
            .maintenance_obligations_for_group(group_id)?
            .into_iter()
            .find(obligation_open)
        {
            // Coalesce onto an open obligation so we never stage competing
            // self-updates for one group, but do not let a manual request
            // inherit a Periodic obligation's 15-minute jitter or low priority
            // (for example, a background leaf refresh queued right after
            // reopen). PostJoin keeps its own trigger and safety gates.
            if existing.trigger == MaintenanceTrigger::Periodic {
                let now = self.wall_clock.now();
                let manual_jitter_ms = self
                    .entropy
                    .sample_inclusive(0, self.maintenance_timing.contention_jitter_max_ms());
                existing.trigger = MaintenanceTrigger::Manual;
                existing.sampled_jitter_ms = manual_jitter_ms;
                if existing.phase == MaintenancePhase::Jitter
                    && existing.last_failure_code.as_deref() != Some("event_too_large")
                {
                    let jitter_secs = manual_jitter_ms.saturating_add(999) / 1_000;
                    let capped_not_before = Timestamp(now.0.saturating_add(jitter_secs));
                    existing.not_before = Some(match existing.not_before {
                        Some(current) => current.min(capped_not_before),
                        None => capped_not_before,
                    });
                }
                self.persist_maintenance_obligation(&existing)?;
            }
            return Ok(existing.id);
        }
        let now = self.wall_clock.now();
        let mut hasher = Sha256::new();
        hasher.update(b"marmot-manual-self-update-v1");
        hasher.update((group_id.as_slice().len() as u64).to_be_bytes());
        hasher.update(group_id.as_slice());
        hasher.update(now.0.to_be_bytes());
        hasher.update(self.entropy.next_u64().to_be_bytes());
        let id = cgka_traits::MessageId::new(hasher.finalize().to_vec());
        self.persist_quiet_obligation(group_id, &id, MaintenanceTrigger::Manual, now)?;
        self.maintenance_quiet_monotonic
            .insert(id.clone(), self.monotonic_clock.elapsed());
        Ok(id)
    }

    fn persist_quiet_obligation(
        &self,
        group_id: &GroupId,
        id: &cgka_traits::MessageId,
        trigger: MaintenanceTrigger,
        now: Timestamp,
    ) -> AccountResult<MaintenanceObligation> {
        let obligation = MaintenanceObligation {
            id: id.clone(),
            group_id: group_id.clone(),
            trigger,
            phase: MaintenancePhase::Quiet,
            created_at: now,
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: Some(now),
            own_leaf_baseline_hash: Some(self.session.own_leaf_hash(group_id)?),
            sampled_jitter_ms: self.entropy.sample_inclusive(
                0,
                match trigger {
                    MaintenanceTrigger::Periodic => 15 * 60 * 1_000,
                    _ => self.maintenance_timing.contention_jitter_max_ms(),
                },
            ),
            not_before: None,
            attempt_count: 0,
            semantic_rearm_count: 0,
            last_failure_code: None,
        };
        self.persist_maintenance_obligation(&obligation)?;
        Ok(obligation)
    }

    /// Record successful installation of the temporary post-join history
    /// subscription. The five-minute EOSE deadline starts here.
    pub fn mark_post_join_subscription_installed(&self, group_id: &GroupId) -> AccountResult<()> {
        let now = self.wall_clock.now();
        for mut obligation in self.session.maintenance_obligations_for_group(group_id)? {
            if obligation.trigger == MaintenanceTrigger::PostJoin
                && obligation.phase == MaintenancePhase::CatchUp
                && obligation.eose_deadline_at.is_none()
            {
                obligation.eose_deadline_at = Some(Timestamp(
                    now.0
                        .saturating_add(self.maintenance_timing.eose_timeout.as_secs()),
                ));
                self.persist_maintenance_obligation(&obligation)?;
            }
        }
        Ok(())
    }

    pub fn mark_post_join_eose(&self, group_id: &GroupId) -> AccountResult<()> {
        for obligation in self.post_join_eose_updates(group_id)? {
            self.persist_maintenance_obligation(&obligation)?;
        }
        Ok(())
    }

    /// Prepare the domain transition without writing. The exclusive account
    /// worker can atomically persist these records with its recovery proof on
    /// one storage connection. Already-running grace timers are left unchanged.
    pub fn post_join_eose_updates(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<Vec<MaintenanceObligation>> {
        let now = self.wall_clock.now();
        let mut updates = Vec::new();
        for mut obligation in self.session.maintenance_obligations_for_group(group_id)? {
            if obligation.trigger == MaintenanceTrigger::PostJoin
                && matches!(
                    obligation.phase,
                    MaintenancePhase::CatchUp | MaintenancePhase::EoseTimeout
                )
            {
                obligation.phase = MaintenancePhase::Grace;
                obligation.grace_until = Some(Timestamp(
                    now.0
                        .saturating_add(self.maintenance_timing.post_eose_grace.as_secs()),
                ));
                updates.push(obligation);
            }
        }
        Ok(updates)
    }

    /// The group's post-join history fetch. Its completion with
    /// [`PostJoinHistoryFetchOutcome::Fetched`] means this device has fetched
    /// and processed the group messages its delivery endpoints hold from its
    /// join epoch on. A replacement Welcome starts a new fetch, so an earlier
    /// copy's completion never answers for the current one. `None` for a
    /// created group and for copies joined before fetches were recorded.
    pub fn post_join_history_fetch(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<Option<PostJoinHistoryFetch>> {
        Ok(self
            .session
            .group_maintenance(group_id)?
            .and_then(|state| state.post_join_history))
    }

    /// Group ids that currently owe a post-join history fetch or still hold a
    /// `PostJoin` obligation in `CatchUp`/`EoseTimeout`.
    #[doc(hidden)]
    pub fn owed_post_join_group_ids(&self) -> SessionResult<Vec<GroupId>> {
        self.session.owed_post_join_group_ids()
    }

    /// Whether `group_id` currently owes a post-join history fetch or still
    /// holds a `PostJoin` obligation in `CatchUp`/`EoseTimeout`.
    #[doc(hidden)]
    pub fn group_has_owed_post_join(&self, group_id: &GroupId) -> SessionResult<bool> {
        self.session.group_has_owed_post_join(group_id)
    }

    /// Record that the subscription for the group's owed post-join history
    /// fetch is installed, and return that fetch's id. Its deadline starts
    /// here, and again at every installation. The self-update obligation's
    /// own deadline is [`Self::mark_post_join_subscription_installed`]'s.
    pub fn start_post_join_history_fetch(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<Option<cgka_traits::MessageId>> {
        let Some(mut state) = self.session.group_maintenance(group_id)? else {
            return Ok(None);
        };
        let Some(fetch) = state
            .post_join_history
            .as_mut()
            .filter(|fetch| fetch.completion.is_none())
        else {
            return Ok(None);
        };
        fetch.deadline_at =
            Some(Timestamp(self.wall_clock.now().0.saturating_add(
                self.maintenance_timing.eose_timeout.as_secs(),
            )));
        let id = fetch.obligation_id.clone();
        self.session.put_group_maintenance(&state)?;
        Ok(Some(id))
    }

    /// End the owed post-join history fetch `fetch` as fetched: its
    /// subscription reached end-of-stored-events and everything it delivered
    /// has been processed. Returns the recorded completion, or `None` when
    /// `fetch` is no longer the group's owed fetch.
    pub fn finish_post_join_history_fetch(
        &self,
        group_id: &GroupId,
        fetch: &cgka_traits::MessageId,
    ) -> AccountResult<Option<PostJoinHistoryFetchCompletion>> {
        self.end_post_join_history_fetch(group_id, fetch, PostJoinHistoryFetchOutcome::Fetched)
    }

    /// End the owed post-join history fetch `fetch` as expired once the
    /// deadline its installation set has passed. Only for a fetch whose
    /// subscription has reached no end-of-stored-events. Returns the recorded
    /// completion, or `None` while the fetch goes on.
    pub fn expire_post_join_history_fetch(
        &self,
        group_id: &GroupId,
        fetch: &cgka_traits::MessageId,
    ) -> AccountResult<Option<PostJoinHistoryFetchCompletion>> {
        self.end_post_join_history_fetch(
            group_id,
            fetch,
            PostJoinHistoryFetchOutcome::DeadlineExpired,
        )
    }

    fn end_post_join_history_fetch(
        &self,
        group_id: &GroupId,
        fetch: &cgka_traits::MessageId,
        outcome: PostJoinHistoryFetchOutcome,
    ) -> AccountResult<Option<PostJoinHistoryFetchCompletion>> {
        let Some(mut state) = self.session.group_maintenance(group_id)? else {
            return Ok(None);
        };
        // A fetch that is no longer the group's current one is left alone.
        let Some(current) = state
            .post_join_history
            .as_mut()
            .filter(|current| current.obligation_id == *fetch && current.completion.is_none())
        else {
            return Ok(None);
        };
        if outcome == PostJoinHistoryFetchOutcome::DeadlineExpired
            && !current
                .deadline_at
                .is_some_and(|deadline| deadline <= self.wall_clock.now())
        {
            return Ok(None);
        }
        let completion = PostJoinHistoryFetchCompletion {
            outcome,
            completed_at_ms: self.wall_clock.now_ms(),
        };
        current.completion = Some(completion);
        self.session.put_group_maintenance(&state)?;
        Ok(Some(completion))
    }

    /// Only call this for authenticated, valid MLS commits or proposals.
    pub fn note_valid_state_bearing_input(&mut self, group_id: &GroupId) -> AccountResult<()> {
        let now = self.wall_clock.now();
        for obligation in self.session.maintenance_obligations_for_group(group_id)? {
            self.reset_obligation_quiet(obligation, now)?;
        }
        Ok(())
    }

    fn reset_obligation_quiet(
        &mut self,
        mut obligation: MaintenanceObligation,
        now: Timestamp,
    ) -> AccountResult<()> {
        if !matches!(
            obligation.phase,
            MaintenancePhase::CatchUp
                | MaintenancePhase::EoseTimeout
                | MaintenancePhase::Grace
                | MaintenancePhase::Quiet
                | MaintenancePhase::Jitter
                | MaintenancePhase::Retry
                | MaintenancePhase::Overdue
        ) {
            return Ok(());
        }
        // A retrying obligation that already owns an in-flight `SelfUpdate`
        // evolution must keep resuming it until convergence supersedes it.
        if obligation.phase == MaintenancePhase::Retry {
            let evolutions = self
                .session
                .group_evolutions_for_group(&obligation.group_id)?;
            if obligation_owns_in_flight_self_update(&evolutions, &obligation.id) {
                return Ok(());
            }
        }
        obligation.phase = MaintenancePhase::Quiet;
        obligation.quiet_since = Some(now);
        obligation.not_before = None;
        self.persist_maintenance_obligation(&obligation)?;
        self.maintenance_quiet_monotonic
            .insert(obligation.id, self.monotonic_clock.elapsed());
        Ok(())
    }

    /// Advance durable maintenance state and publish work whose safety windows
    /// have elapsed. Callers may invoke this from any timer cadence; all
    /// deadlines and sampled jitter are persisted.
    pub async fn run_due_maintenance(&mut self) -> AccountResult<AccountDeviceEffects> {
        self.run_due_maintenance_holding(&[]).await
    }

    /// [`Self::run_due_maintenance`], but no new self-update commit is
    /// authored for a `held` group. The caller holds a group it knows has
    /// moved past this device's local epoch: a commit from that epoch forks the
    /// group (mdk#2258). It also holds a group it uploads media for, which a
    /// commit would make it upload again (mdk#4161). A held obligation stays owed and retries on a later
    /// sweep; publication of an already-staged commit is not held.
    pub async fn run_due_maintenance_holding(
        &mut self,
        held: &[GroupId],
    ) -> AccountResult<AccountDeviceEffects> {
        use sha2::{Digest, Sha256};

        let _reads = self.session.maintenance_read_scope();
        self.session.refresh_welcome_holds();
        self.sweep_expired_key_package_private_material()?;
        self.reconcile_confirmed_own_leaf_rotations(&[]);
        let mut output = AccountDeviceEffects::default();
        if !self.sealing_commits.is_empty() {
            self.seal_rollback_batch
                .get_or_insert_with(Default::default);
        }
        let mut rollbacks = self
            .seal_rollback_batch
            .as_ref()
            .map(|parked| SealRollbackDelivery {
                parked: Arc::clone(parked),
                batch: std::mem::take(
                    &mut *parked.lock().unwrap_or_else(|error| error.into_inner()),
                ),
            });
        if let Some(delivery) = &mut rollbacks {
            let batch = &mut delivery.batch;
            boxed(|| self.settle_dropped_seals(batch)).await;
            boxed(|| self.publish_queue(&mut batch.output, &mut batch.queue, None)).await?;
        }
        // Hydration recreates the publication edge for a surviving staged
        // evolution. Consume that edge before consulting the semantic
        // obligation below. Otherwise a successful retry can confirm the
        // pending evolution, drain the still-buffered hydration work as part
        // of confirmation, and attempt to confirm the same PendingStateRef a
        // second time. The durable fanout backoff in publish_one still makes
        // this safe to call before a failed target is retryable.
        if self
            .session
            .recover_pending_application_authority()
            .is_err()
        {
            tracing::warn!(target: TRACE_TARGET, method = "run_due_maintenance",
                error_kind = "source_authority_retry", "source authority remains retryable");
        }
        let recovered = self.session.drain();
        if !recovered.is_empty() {
            let recovered = boxed(|| self.publish_session_effects(recovered)).await?;
            output.absorb_account_effects(recovered);
        }
        let now = self.wall_clock.now();
        // Before anything reads an evolution or an obligation: repair the
        // supersessions whose announcement never reached
        // `reconcile_superseded_maintenance`. This is the maintenance sweep, so
        // it is where a stranded evolution would otherwise do its damage.
        let superseded = self.reconcile_superseded_maintenance_from_state(now)?;
        output.superseded_intents.extend(superseded);
        // A device sets its tag signature key before it stages a KeyPackage,
        // so the KeyPackage is built tagged (mdk#2628 3.1d). Until the merged
        // roster carries the key, nothing is staged, announced or published.
        let tag_key = boxed(|| self.set_device_tag_key_for_maintenance(held)).await;
        output.absorb_account_effects(tag_key);
        let tag_key_settled = self.device_tag_key_settled()?;
        // While a device group is set, its roster names a primary KeyPackage
        // before it reaches the slot (mdk#2628 3.4), and its own leaf
        // advertises any newly configured secondary ciphersuites before a
        // secondary slot publishes.
        if tag_key_settled {
            let announced = boxed(|| self.announce_key_package_for_maintenance(held)).await?;
            output.absorb_account_effects(announced);
            let advertised = boxed(|| self.advertise_ciphersuites_for_maintenance(held)).await?;
            output.absorb_account_effects(advertised);
        }
        if !self.maintenance_is_paused() && !self.key_package_slot_withdrawn {
            self.withdraw_disabled_secondary_slots().await?;
        }
        for ciphersuite in self.session.supported_ciphersuite_ids() {
            // Fanout of an already-acknowledged exact event is publication
            // recovery, not a new preparation, so it continues while paused.
            if self.key_package_has_pending_fanout_for(ciphersuite)? {
                let started = self.monotonic_clock.elapsed();
                let result = self.retry_key_package_fanout_for(ciphersuite).await;
                self.note_key_package_maintenance_attempt(result.is_err());
                self.note_maintenance_duration(started, true, result.is_err());
                if let Err(error) = &result {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "run_due_maintenance",
                        ciphersuite,
                        error_kind = error.key_package_failure_kind("key_package_fanout_retry"),
                        "key package exact-event fanout remains retryable"
                    );
                }
            }
            let key_package_due =
                tag_key_settled && self.key_package_network_maintenance_due_for(ciphersuite)?;
            // Paused maintenance may finish existing publication intent, but an
            // obsolete pending replacement requires fresh private material and
            // therefore waits for resume like every other new preparation.
            let key_package_prepared =
                self.has_prepared_key_package_replacement_for(ciphersuite)?;
            if key_package_due && (!self.maintenance_is_paused() || key_package_prepared) {
                let started = self.monotonic_clock.elapsed();
                let mode = if self.maintenance_is_paused() {
                    KeyPackagePreparationMode::PreparedOnly
                } else {
                    KeyPackagePreparationMode::PrepareIfNeeded
                };
                match self.publish_key_package_for_mode(ciphersuite, mode).await {
                    // The prepared replacement became obsolete before staging
                    // ran while paused; leave fresh preparation for resume.
                    Ok(None) => {}
                    // Nothing went out: the announcement/capability update
                    // above is not confirmed yet, and a later pass publishes.
                    Err(AccountError::KeyPackageAnnouncementPending) => tracing::debug!(
                        target: TRACE_TARGET,
                        method = "run_due_maintenance",
                        ciphersuite,
                        "key package publication waits for its announcement"
                    ),
                    result => {
                        self.note_key_package_maintenance_attempt(result.is_err());
                        self.note_maintenance_duration(started, true, result.is_err());
                        if let Err(error) = result {
                            tracing::warn!(
                                target: TRACE_TARGET,
                                method = "run_due_maintenance",
                                ciphersuite,
                                error_kind = if matches!(error, AccountError::ClockSkewBlocked) {
                                    "clock_skew_blocked"
                                } else {
                                    error.key_package_failure_kind("key_package_retry")
                                },
                                "key package maintenance remains retryable"
                            );
                        }
                    }
                }
            }
        }
        self.retry_confirmed_transport_fanouts(&mut output).await?;
        boxed(|| self.deliver_watched_welcomes(&mut output)).await?;
        // Roster housekeeping waits behind the KeyPackage steps' commits
        // (mdk#2628 3.1d).
        let expired = boxed(|| self.drop_expired_removed_slots_for_maintenance(held)).await;
        output.absorb_account_effects(expired);

        // Old groups have no enrollment row and are intentionally excluded.
        let mut active_obligations = self.session.maintenance_obligations()?;
        let live_groups = if self.maintenance_is_paused() {
            Vec::new()
        } else {
            self.session.live_group_ids()?
        };
        let mut open_obligations = if live_groups.is_empty() {
            OpenObligationGroups::default()
        } else {
            OpenObligationGroups::from_obligations(&active_obligations)
        };
        for group_id in &live_groups {
            if self.pending_leaf_reconciliations.contains_key(group_id) {
                continue;
            }
            let Some(Some(mut state)) =
                skips_group_this_tick(self.session.group_maintenance(group_id))?
            else {
                continue;
            };
            if !state.periodic_enrolled {
                continue;
            }
            if open_obligations.contains(group_id) {
                continue;
            }
            if state.next_periodic_rotation_at.is_none() {
                let baseline = Self::periodic_baseline(&state, &active_obligations, None, now);
                state.next_periodic_rotation_at =
                    Some(self.fresh_periodic_deadline(group_id, baseline)?);
                self.session.put_group_maintenance(&state)?;
            }
            if let Some(deadline) = state.next_periodic_rotation_at.filter(|at| *at <= now) {
                let mut hasher = Sha256::new();
                hasher.update(b"marmot-periodic-self-update-v1");
                hasher.update((group_id.as_slice().len() as u64).to_be_bytes());
                hasher.update(group_id.as_slice());
                hasher.update(deadline.0.to_be_bytes());
                let id = cgka_traits::MessageId::new(hasher.finalize().to_vec());
                let obligation = self.persist_quiet_obligation(
                    group_id,
                    &id,
                    MaintenanceTrigger::Periodic,
                    now,
                )?;
                open_obligations.record(&obligation);
                active_obligations.push(obligation);
                self.maintenance_quiet_monotonic
                    .insert(id, self.monotonic_clock.elapsed());
            }
        }

        if !self.maintenance_is_paused() {
            self.schedule_leaf_refreshes(
                now,
                &live_groups,
                &mut active_obligations,
                &mut open_obligations,
            )?;
        }

        let mut obligations = active_obligations;
        let mut delivery_rows = None;
        obligations.sort_by_key(|obligation| {
            let priority = match obligation.trigger {
                MaintenanceTrigger::Manual => 0u8,
                MaintenanceTrigger::PostJoin => 1,
                MaintenanceTrigger::Periodic => 2,
            };
            (
                obligation.attempt_count,
                priority,
                obligation.not_before.unwrap_or(obligation.created_at),
                obligation.created_at,
            )
        });
        let mut self_updates_started = 0usize;
        for mut obligation in obligations {
            if self
                .pending_leaf_reconciliations
                .contains_key(&obligation.group_id)
            {
                continue;
            }
            if !obligation_open(&obligation) {
                continue;
            }
            // An obligation outlives the membership it was minted under:
            // disenrollment is event-driven only, so a removal this device
            // never saw as an event leaves it live against a terminal record.
            // Driving it means a `SelfUpdate` the removed-copy send gate is
            // guaranteed to refuse — `Retry` + `maintenance_send_failed` with
            // no attempt cap, every tick forever. Reach the event-driven
            // cleanup's verdict here instead.
            let Some(group) =
                skips_group_this_tick(self.session.group_record(&obligation.group_id))?
            else {
                continue;
            };
            if group.is_terminal() {
                obligation.phase = MaintenancePhase::Failed;
                obligation.last_failure_code = Some("local_member_removed".into());
                self.persist_maintenance_obligation(&obligation)?;
                self.maintenance_quiet_monotonic.remove(&obligation.id);
                self.rearmed_stale_jitter.remove(&obligation.id);
                continue;
            }
            // A pending departure makes it wait rather than fail: the removal
            // landing ends it through the terminal verdict above, and a reorg
            // that restores the membership must find its rotation still owed.
            if self.departure_pending(&obligation.group_id)? {
                continue;
            }
            if let Some(baseline) = &obligation.own_leaf_baseline_hash
                && baseline.as_slice()
                    != self.session.own_leaf_hash(&obligation.group_id)?.as_slice()
            {
                // A reopen can lose the event, but not the live obligation's
                // evidence that the selected local leaf already rotated.
                self.pending_leaf_reconciliations
                    .entry(obligation.group_id.clone())
                    .or_insert(None);
                self.reconcile_confirmed_own_leaf_rotations(&[]);
                continue;
            }
            let original = obligation.clone();
            if obligation
                .operational_target_at
                .is_some_and(|target| target <= now)
            {
                obligation.overdue = true;
            }

            if self.pause_holds(&obligation)? {
                self.persist_if_changed(&original, &obligation)?;
                continue;
            }

            match obligation.phase {
                MaintenancePhase::CatchUp => {
                    if obligation
                        .eose_deadline_at
                        .is_some_and(|deadline| deadline <= now)
                    {
                        obligation.phase = MaintenancePhase::EoseTimeout;
                        obligation.grace_until = Some(Timestamp(
                            now.0
                                .saturating_add(self.maintenance_timing.post_eose_grace.as_secs()),
                        ));
                    }
                    self.persist_if_changed(&original, &obligation)?;
                    continue;
                }
                MaintenancePhase::EoseTimeout | MaintenancePhase::Grace => {
                    if obligation
                        .grace_until
                        .is_some_and(|deadline| deadline <= now)
                    {
                        obligation.phase = MaintenancePhase::Quiet;
                        obligation.quiet_since = Some(now);
                        self.maintenance_quiet_monotonic
                            .insert(obligation.id.clone(), self.monotonic_clock.elapsed());
                    }
                    self.persist_if_changed(&original, &obligation)?;
                    continue;
                }
                MaintenancePhase::Quiet => {
                    let quiet_long_enough = self
                        .maintenance_quiet_monotonic
                        .get(&obligation.id)
                        .map(|started| {
                            self.monotonic_clock.elapsed().saturating_sub(*started)
                                >= self.maintenance_timing.quiet
                        })
                        .unwrap_or_else(|| {
                            obligation.quiet_since.is_some_and(|started| {
                                now.0.saturating_sub(started.0)
                                    >= self.maintenance_timing.quiet.as_secs()
                            })
                        });
                    if quiet_long_enough {
                        // Periodic rotations keep their own wide spread; post-join
                        // contention jitter scales with large group size while
                        // respecting smaller configured windows such as immediate
                        // test timings (mdk#2102).
                        let jitter_secs =
                            self.contention_jitter_secs(&obligation, group.members.len());
                        obligation.phase = MaintenancePhase::Jitter;
                        obligation.not_before = Some(Timestamp(now.0.saturating_add(jitter_secs)));
                    }
                    self.persist_if_changed(&original, &obligation)?;
                    continue;
                }
                MaintenancePhase::Jitter => {
                    if obligation.not_before.is_none_or(|deadline| deadline > now) {
                        self.persist_if_changed(&original, &obligation)?;
                        continue;
                    }
                    if obligation.trigger == MaintenanceTrigger::PostJoin
                        && !obligation.overdue
                        && group.members.len() > POST_JOIN_JITTER_SCALE_THRESHOLD
                        && let Some(deadline) = obligation.not_before
                        && now.0.saturating_sub(deadline.0) > POST_JOIN_STALE_JITTER_GRACE_SECS
                        && self.rearmed_stale_jitter.insert(obligation.id.clone())
                    {
                        let jitter_secs =
                            self.contention_jitter_secs(&obligation, group.members.len());
                        if jitter_secs > 0 {
                            obligation.not_before =
                                Some(Timestamp(now.0.saturating_add(jitter_secs)));
                            self.persist_if_changed(&original, &obligation)?;
                            continue;
                        }
                    }
                }
                MaintenancePhase::PendingPublication | MaintenancePhase::Retry => {
                    let Some(evolutions) = skips_group_this_tick(
                        self.session
                            .group_evolutions_for_group(&obligation.group_id),
                    )?
                    else {
                        continue;
                    };
                    if let Some(evolution) = evolutions.into_iter().find(|evolution| {
                        evolution.phase != GroupEvolutionPhase::SupersededByConvergence
                            && matches!(
                                &evolution.semantic,
                                GroupEvolutionSemantic::SelfUpdate {
                                    obligation_id,
                                    ..
                                } if obligation_id.as_ref() == Some(&obligation.id)
                            )
                    }) {
                        if evolution.phase == GroupEvolutionPhase::Confirmed {
                            self.complete_maintenance_obligation(&mut obligation, now)?;
                            continue;
                        }
                        // The exact commit is a pending frozen fanout. Resume it
                        // rather than staging a second rotation over it.
                        if let Some(message_id) = evolution.signed_message_id.as_ref()
                            && self
                                .session
                                .outbound_fanouts_for_group(&obligation.group_id)?
                                .iter()
                                .any(|fanout| {
                                    fanout.message_id() == message_id
                                        && matches!(fanout.mls_state(), FanoutMlsState::Pending(_))
                                })
                        {
                            let started = self.start_self_update_attempt();
                            delivery_rows = None;
                            let resumed = boxed(|| {
                                self.resume_outbound_fanouts_for_group(Some(&obligation.group_id))
                            })
                            .await
                            .map(|(effects, _blocked_groups)| effects);
                            let (resumed, confirmed) =
                                self.finish_self_update_attempt(started, resumed, None)?;
                            output.absorb_account_effects(resumed);
                            if confirmed {
                                self.complete_maintenance_obligation(&mut obligation, now)?;
                            } else {
                                obligation.phase = MaintenancePhase::PendingPublication;
                                self.persist_if_changed(&original, &obligation)?;
                            }
                            continue;
                        }
                        if let (Some(pending), Some(message_id)) =
                            (evolution.pending_ref, evolution.signed_message_id)
                            && let Some(fanout) = self.session.transport_fanout(&message_id)?
                        {
                            let retry = SessionEffects {
                                events: Vec::new(),
                                publish: vec![PublishWork::AutoPublish {
                                    msg: fanout.exact_message,
                                    pending,
                                    welcomes: Vec::new(),
                                }],
                                queued: Vec::new(),
                                pending_convergence: Vec::new(),
                            };
                            let started = self.start_self_update_attempt();
                            delivery_rows = None;
                            let retried = boxed(|| self.publish_session_effects(retry)).await;
                            let (retried, confirmed) =
                                self.finish_self_update_attempt(started, retried, Some(pending))?;
                            output.absorb_account_effects(retried);
                            if !confirmed {
                                obligation.phase = MaintenancePhase::PendingPublication;
                                obligation.attempt_count =
                                    obligation.attempt_count.saturating_add(1);
                                self.persist_if_changed(&original, &obligation)?;
                            }
                            continue;
                        }
                    }
                    obligation.phase = MaintenancePhase::Retry;
                }
                MaintenancePhase::Paused
                | MaintenancePhase::Overdue
                | MaintenancePhase::ClockSkewBlocked
                | MaintenancePhase::Fanout
                | MaintenancePhase::SupersededByConvergence => {
                    obligation.phase = MaintenancePhase::Retry;
                }
                MaintenancePhase::Complete | MaintenancePhase::Failed => continue,
            }

            if self_updates_started >= MAX_SELF_UPDATES_PER_PASS {
                self.persist_if_changed(&original, &obligation)?;
                continue;
            }

            if self
                .session
                .has_pending_convergence_inputs(&obligation.group_id)?
                || self
                    .session
                    .quarantined_groups()
                    .iter()
                    .any(|(group_id, _)| group_id == &obligation.group_id)
            {
                obligation.phase = MaintenancePhase::Retry;
                obligation.last_failure_code = Some("safety_gate".into());
                self.persist_if_changed(&original, &obligation)?;
                continue;
            }
            if held.contains(&obligation.group_id) {
                obligation.phase = MaintenancePhase::Retry;
                obligation.last_failure_code = Some("caller_hold".into());
                self.persist_if_changed(&original, &obligation)?;
                continue;
            }
            // Each owed or refused commit holds on its own `since`: an old
            // refusal must not let a self-update build at once on a commit
            // that confirmed a minute ago and is still owed (mdk#2333).
            if delivery_rows.is_none() {
                delivery_rows = Some(self.group_maintenance_rows()?);
            }
            if self
                .undelivered_commits_in(&obligation.group_id, delivery_rows.as_ref())?
                .0
                .iter()
                .any(|commit| {
                    now.0.saturating_sub(commit.since.0) < COMMIT_DELIVERY_SELF_UPDATE_HOLD_SECS
                })
            {
                obligation.phase = MaintenancePhase::Retry;
                obligation.last_failure_code = Some("commit_delivery_hold".into());
                self.persist_if_changed(&original, &obligation)?;
                continue;
            }

            self_updates_started += 1;
            let started = self.start_self_update_attempt();
            // Publication can confirm/retire fanouts, evolutions and refusals.
            // Later obligations must see those writes in this same pass.
            delivery_rows = None;
            let sent = boxed(|| {
                self.send(SendIntent::SelfUpdate {
                    group_id: obligation.group_id.clone(),
                })
            })
            .await;
            match self.finish_self_update_attempt(started, sent, None) {
                Ok((effects, confirmed)) => {
                    let refused_for_size = effects
                        .failures
                        .iter()
                        .any(|failure| failure.oversized.is_some());
                    output.absorb_account_effects(effects);
                    if confirmed {
                        continue;
                    }
                    if refused_for_size {
                        // The same tree builds the same oversized commit:
                        // wait for a peer's commit or the backoff (mdk#4282).
                        obligation.phase = MaintenancePhase::Jitter;
                        obligation.not_before = Some(Timestamp(
                            now.0.saturating_add(OVERSIZED_SELF_UPDATE_RETRY_SECS),
                        ));
                        obligation.last_failure_code = Some("event_too_large".into());
                    } else {
                        obligation.phase = MaintenancePhase::PendingPublication;
                    }
                }
                Err(error) => {
                    obligation.phase = MaintenancePhase::Retry;
                    obligation.last_failure_code = Some(
                        match error {
                            AccountError::Transport(_) => "maintenance_transport_failed",
                            _ => "maintenance_send_failed",
                        }
                        .into(),
                    );
                }
            }
            obligation.attempt_count = obligation.attempt_count.saturating_add(1);
            self.persist_if_changed(&original, &obligation)?;
        }
        boxed(|| self.activate_due_account_devices(held, &mut output)).await?;
        if !self.maintenance_is_paused() {
            boxed(|| self.answer_owed_reinit_requests(&mut output)).await?;
            boxed(|| self.send_due_reinit_auto_upgrades(&live_groups, held, &mut output)).await?;
            boxed(|| self.complete_owed_reinit_phase2(&mut output)).await?;
        }
        if let Some(mut delivery) = rollbacks {
            self.seal_rollback_batch = None;
            let mut recovered = std::mem::take(&mut delivery.batch.output);
            recovered.extend(output);
            return Ok(recovered);
        }
        Ok(output)
    }

    /// Queue a self-update when an own leaf is missing supported components,
    /// and an automatic account-devices activation when a group can take one
    /// (`runtime/account_devices_activation.rs`). The normal quiet period,
    /// contention jitter, and commit holds apply to the self-update.
    ///
    /// This pass only schedules. A group whose state cannot be read is skipped
    /// for this tick; it never stops maintenance for the rest of the account.
    fn schedule_leaf_refreshes(
        &mut self,
        now: Timestamp,
        live_groups: &[GroupId],
        active_obligations: &mut Vec<MaintenanceObligation>,
        open_obligations: &mut OpenObligationGroups,
    ) -> AccountResult<()> {
        self.account_devices_activation.retain_groups(live_groups);
        for group_id in live_groups {
            if self.pending_leaf_reconciliations.contains_key(group_id) {
                continue;
            }
            let elapsed = self.monotonic_clock.elapsed();
            let recheck = self
                .component_migration_checked_at
                .get(group_id)
                .is_none_or(|checked| {
                    elapsed.saturating_sub(*checked) >= COMPONENT_MIGRATION_RECHECK
                });
            if recheck {
                self.component_migration_checked_at
                    .insert(group_id.clone(), elapsed);
            }
            let scheduled = if recheck {
                self.schedule_leaf_refresh(group_id, now, active_obligations, open_obligations)
            } else {
                Ok(())
            }
            .and_then(|()| self.schedule_account_devices_activation(group_id, now, recheck))
            .and_then(|()| self.schedule_reinit_auto_upgrade(group_id, now, recheck));
            if let Err(error) = scheduled {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "schedule_leaf_refreshes",
                    error_kind = error
                        .as_engine_error()
                        .map_or("other", EngineError::privacy_safe_kind),
                    "leaf refresh scheduling skipped a group this tick"
                );
            }
        }
        Ok(())
    }

    fn schedule_leaf_refresh(
        &mut self,
        group_id: &GroupId,
        now: Timestamp,
        active_obligations: &mut Vec<MaintenanceObligation>,
        open_obligations: &mut OpenObligationGroups,
    ) -> AccountResult<()> {
        use sha2::{Digest, Sha256};

        let elapsed = self.monotonic_clock.elapsed();
        let Some(stored) = skips_group_this_tick(self.session.group_maintenance(group_id))? else {
            return Ok(());
        };
        let Some(missing) =
            skips_group_this_tick(self.session.own_leaf_missing_app_components(group_id))?
        else {
            return Ok(());
        };
        let Some(ciphersuites_stale) =
            skips_group_this_tick(self.session.own_leaf_ciphersuites_stale(group_id))?
        else {
            return Ok(());
        };
        // Any self-update already in flight refreshes the leaf too.
        if (!missing.is_empty() || ciphersuites_stale) && !open_obligations.contains(group_id) {
            let mut hasher = Sha256::new();
            hasher.update(b"marmot-leaf-refresh-self-update-v1");
            hasher.update((group_id.as_slice().len() as u64).to_be_bytes());
            hasher.update(group_id.as_slice());
            hasher.update(now.0.to_be_bytes());
            let id = cgka_traits::MessageId::new(hasher.finalize().to_vec());
            if self.session.maintenance_obligation(&id)?.is_none() {
                let obligation = self.persist_quiet_obligation(
                    group_id,
                    &id,
                    MaintenanceTrigger::Periodic,
                    now,
                )?;
                open_obligations.record(&obligation);
                active_obligations.push(obligation);
                self.maintenance_quiet_monotonic.insert(id, elapsed);
            }
        }

        // Older builds stored a separate deadline before queuing the obligation.
        if let Some(mut state) = stored
            && state.leaf_refresh_due_at.is_some()
        {
            state.leaf_refresh_due_at = None;
            self.session.put_group_maintenance(&state)?;
        }
        Ok(())
    }

    fn contention_jitter_secs(&self, obligation: &MaintenanceObligation, members: usize) -> u64 {
        effective_contention_jitter_ms(
            obligation.sampled_jitter_ms,
            self.maintenance_timing.contention_jitter_max_ms(),
            obligation.trigger,
            members,
        )
        .saturating_add(999)
            / 1_000
    }

    pub(super) fn activity(&self) -> std::sync::MutexGuard<'_, MaintenanceActivity> {
        self.maintenance_activity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn start_self_update_attempt(&self) -> Duration {
        self.activity().self_update_attempts += 1;
        self.monotonic_clock.elapsed()
    }

    fn finish_self_update_attempt(
        &self,
        started: Duration,
        result: AccountResult<AccountDeviceEffects>,
        expected: Option<PendingStateRef>,
    ) -> AccountResult<(AccountDeviceEffects, bool)> {
        let effects = result.inspect_err(|_| {
            self.note_maintenance_duration(started, false, true);
            self.activity().failed_attempts += 1;
        })?;
        let any_confirmed = effects
            .pending
            .iter()
            .any(|r| matches!(r, PendingResolution::Confirmed { .. }));
        self.note_maintenance_duration(
            started,
            false,
            !effects.failures.is_empty() && !any_confirmed,
        );
        let confirmed = expected.map_or(any_confirmed, |id| {
            effects
                .pending
                .iter()
                .any(|r| matches!(r, PendingResolution::Confirmed { pending } if *pending == id))
        });
        if !confirmed && !effects.failures.is_empty() {
            let mut activity = self.activity();
            activity.failed_attempts = activity.failed_attempts.saturating_add(1);
        }
        Ok((effects, confirmed))
    }

    fn note_maintenance_duration(
        &self,
        started: std::time::Duration,
        key_package: bool,
        failed: bool,
    ) {
        let duration = self.monotonic_clock.elapsed().saturating_sub(started);
        let mut activity = self.activity();
        if activity.attempt_durations.len() < 256 {
            activity.attempt_durations.push(MaintenanceAttemptDuration {
                key_package,
                failed,
                duration,
            });
        }
    }

    fn note_key_package_maintenance_attempt(&self, failed: bool) {
        let mut activity = self.activity();
        activity.key_package_attempts = activity.key_package_attempts.saturating_add(1);
        if failed {
            activity.key_package_failed_attempts =
                activity.key_package_failed_attempts.saturating_add(1);
        }
    }

    pub fn take_maintenance_activity(&self) -> MaintenanceActivity {
        std::mem::take(&mut *self.activity())
    }
    fn persist_maintenance_obligation(&self, after: &MaintenanceObligation) -> AccountResult<()> {
        let before = self
            .session
            .maintenance_obligation(&after.id)?
            .map(|v| v.phase);
        self.session.put_maintenance_obligation(after)?;
        if before.as_ref() != Some(&after.phase) {
            let mut activity = self.activity();
            let count = match after.phase {
                MaintenancePhase::Complete => &mut activity.completed_transitions,
                MaintenancePhase::Failed => &mut activity.failed_transitions,
                MaintenancePhase::Retry
                | MaintenancePhase::ClockSkewBlocked
                | MaintenancePhase::EoseTimeout
                | MaintenancePhase::Paused => &mut activity.deferred_transitions,
                _ => return Ok(()),
            };
            *count = count.saturating_add(1);
        }
        Ok(())
    }

    fn persist_if_changed(
        &self,
        before: &MaintenanceObligation,
        after: &MaintenanceObligation,
    ) -> AccountResult<()> {
        if before != after {
            self.persist_maintenance_obligation(after)?;
        }
        Ok(())
    }

    pub fn maintenance_run_summary(
        &self,
        effects: &AccountDeviceEffects,
    ) -> AccountResult<cgka_traits::MaintenanceRunSummary> {
        let obligations = self.session.maintenance_obligations()?;
        let lifecycles = self.session.key_package_lifecycles()?;
        let fanouts = self.session.transport_fanouts()?;
        let pending_replacements = lifecycles
            .values()
            .filter(|state| state.pending_replacement.is_some())
            .count();
        let deferred =
            obligations.iter().filter(|o| obligation_open(o)).count() + pending_replacements;
        // Self-update commits publish through frozen fanouts (mdk#2255);
        // legacy records only finish rotations staged before that change.
        let evolution_commits = self
            .session
            .group_evolutions()?
            .into_iter()
            .filter_map(|evolution| evolution.signed_message_id)
            .collect::<HashSet<_>>();
        let frozen_ambiguous = self
            .session
            .outbound_fanouts()?
            .iter()
            .filter(|fanout| {
                evolution_commits.contains(fanout.message_id()) && fanout.possible_exposure()
            })
            .count();
        let ambiguous_key_package_replacements = lifecycles
            .values()
            .filter(|state| {
                state.pending_replacement.as_ref().is_some_and(|pending| {
                    pending.last_failure_code.as_deref() == Some("ambiguous_exposure")
                })
            })
            .count();
        let ambiguous_exposure = fanouts
            .iter()
            .filter(|fanout| fanout.possible_exposure)
            .count()
            + frozen_ambiguous
            + ambiguous_key_package_replacements;
        let failures = effects.failures.len()
            + obligations
                .iter()
                .filter(|obligation| obligation.phase == MaintenancePhase::Failed)
                .count();
        Ok(cgka_traits::MaintenanceRunSummary {
            published: saturating_u32(effects.reports.len()),
            message_ids: effects
                .reports
                .iter()
                .map(|report| report.message_id.clone())
                .collect(),
            deferred: saturating_u32(deferred),
            ambiguous_exposure: saturating_u32(ambiguous_exposure),
            failures: saturating_u32(failures),
        })
    }

    fn complete_maintenance_obligation(
        &mut self,
        obligation: &mut MaintenanceObligation,
        completed_at: Timestamp,
    ) -> AccountResult<()> {
        if let Some(mut state) = self.session.group_maintenance(&obligation.group_id)? {
            state.last_own_leaf_rotation_at = Some(completed_at);
            state.next_periodic_rotation_at = if state.periodic_enrolled {
                Some(self.fresh_periodic_deadline(&obligation.group_id, completed_at)?)
            } else {
                None
            };
            self.session.put_group_maintenance(&state)?;
        }
        // Keep a live retry owner until the deadline write has succeeded.
        obligation.phase = MaintenancePhase::Complete;
        obligation.last_failure_code = None;
        self.persist_maintenance_obligation(obligation)?;
        self.maintenance_quiet_monotonic.remove(&obligation.id);
        self.rearmed_stale_jitter.remove(&obligation.id);
        Ok(())
    }

    /// The account-wide rows [`Self::maintenance_status_in`] and
    /// [`Self::undelivered_commit_until_in`] filter by group, loaded once: a
    /// caller answering for many groups scans the account once rather than
    /// once per group (mdk#3273).
    pub fn group_maintenance_rows(&self) -> AccountResult<GroupMaintenanceRows> {
        let mut rows = GroupMaintenanceRows::default();
        let mut names_an_evolution = false;
        for fanout in self.session.group_transport_fanouts()? {
            names_an_evolution |= fanout.evolution_id.is_some();
            if let Some(group_id) = fanout.group_id.clone() {
                rows.fanouts.entry(group_id).or_default().push(fanout);
            }
        }
        for refusal in self.session.commit_refusals()? {
            rows.commit_refusals
                .entry(refusal.group_id.clone())
                .or_default()
                .push(refusal);
        }
        // Only a fanout naming an evolution consults the confirmed ones.
        if names_an_evolution {
            for evolution in self.session.group_evolutions()? {
                if evolution.phase == GroupEvolutionPhase::Confirmed {
                    rows.confirmed_evolutions
                        .entry(evolution.group_id)
                        .or_default()
                        .insert(evolution.id);
                }
            }
        }
        Ok(rows)
    }

    /// Reconcile against the final canonical local leaf after all batch effects,
    /// since branch selection can restore a copy terminated earlier in the batch.
    pub(super) fn reconcile_confirmed_own_leaf_rotations(&mut self, events: &[GroupEvent]) {
        for event in events {
            let (group_id, restored_at) = match event {
                GroupEvent::EpochChanged { group_id, .. }
                | GroupEvent::LocalGroupCopyTerminated { group_id, .. } => (group_id, None),
                GroupEvent::LocalGroupCopyRestored { group_id } => {
                    (group_id, Some(self.wall_clock.now()))
                }
                _ => continue,
            };
            if let Some(owned) = self.pending_leaf_reconciliations.get_mut(group_id) {
                if restored_at.is_some() {
                    *owned = restored_at;
                }
            } else {
                self.pending_leaf_reconciliations
                    .insert(group_id.clone(), restored_at);
            }
        }
        let mut pending = std::mem::take(&mut self.pending_leaf_reconciliations);
        pending.retain(|group_id, restored_at| {
            if self
                .reconcile_own_leaf_group(group_id, *restored_at)
                .is_err()
            {
                tracing::warn!(target: TRACE_TARGET,
                    method = "reconcile_confirmed_own_leaf_rotations",
                    error_kind = "maintenance_reconciliation_retry",
                    "committed group maintenance reconciliation remains owned for retry");
                return true;
            }
            false
        });
        self.pending_leaf_reconciliations = pending;
    }

    pub(super) fn with_session_tx<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> AccountResult<T>,
    ) -> AccountResult<T> {
        Self::session_transaction(&self.session.storage.clone(), || f(self))
    }

    pub(super) fn session_transaction<T>(
        storage: &storage_sqlite::SqliteAccountStorage,
        f: impl FnOnce() -> AccountResult<T>,
    ) -> AccountResult<T> {
        use cgka_traits::storage::StorageProvider as _;
        enum TxErr {
            Account(AccountError),
            Storage(StorageError),
        }
        impl From<StorageError> for TxErr {
            fn from(error: StorageError) -> Self {
                Self::Storage(error)
            }
        }
        match storage.with_transaction(|_| f().map_err(TxErr::Account)) {
            Ok(value) => Ok(value),
            Err(TxErr::Account(error)) => Err(error),
            Err(TxErr::Storage(error)) => Err(SessionError::from(error).into()),
        }
    }

    fn reconcile_own_leaf_group(
        &mut self,
        group_id: &GroupId,
        restored_at: Option<Timestamp>,
    ) -> AccountResult<()> {
        let now = self.wall_clock.now();
        // A surviving sibling keeps the account in the roster, but it
        // cannot supply this copy's removed local leaf for rotation.
        let local_member_present = !self.session.group_record(group_id)?.is_terminal()
            && self
                .session
                .canonical_group_membership(group_id)?
                .local_leaf_active;
        let obligations = self.session.maintenance_obligations_for_group(group_id)?;
        let state = self.session.group_maintenance(group_id)?;
        let has_open_obligations = obligations.iter().any(obligation_open);
        if !local_member_present {
            let clear_deadline = state
                .as_ref()
                .is_some_and(|state| state.next_periodic_rotation_at.is_some());
            if !has_open_obligations && !clear_deadline {
                return Ok(());
            }
            let failed_ids = self.with_session_tx(|this| {
                let mut failed_ids = Vec::new();
                for mut obligation in obligations.into_iter().filter(obligation_open) {
                    obligation.phase = MaintenancePhase::Failed;
                    obligation.last_failure_code = Some("local_member_removed".into());
                    this.persist_maintenance_obligation(&obligation)?;
                    failed_ids.push(obligation.id);
                }
                if let Some(mut state) = state {
                    // Enrollment is policy, not current membership. Preserve it
                    // for a later canonical restoration; terminal groups are
                    // excluded from the maintenance tick's live group set.
                    state.next_periodic_rotation_at = None;
                    this.session.put_group_maintenance(&state)?;
                }
                Ok(failed_ids)
            })?;
            for id in failed_ids {
                self.maintenance_quiet_monotonic.remove(&id);
                self.rearmed_stale_jitter.remove(&id);
            }
            return Ok(());
        }
        let needs_deadline = state.as_ref().is_some_and(|state| {
            state.periodic_enrolled && state.next_periodic_rotation_at.is_none()
        });
        if !needs_deadline && !has_open_obligations {
            return Ok(());
        }
        let current = self.session.own_leaf_hash(group_id)?;
        self.with_session_tx(|this| {
            if let Some(mut state) = state
                && state.periodic_enrolled
                && state.next_periodic_rotation_at.is_none()
            {
                let baseline = Self::periodic_baseline(&state, &obligations, restored_at, now);
                state.next_periodic_rotation_at =
                    Some(this.fresh_periodic_deadline(group_id, baseline)?);
                this.session.put_group_maintenance(&state)?;
            }
            for mut obligation in obligations.into_iter().filter(obligation_open) {
                if obligation
                    .own_leaf_baseline_hash
                    .as_ref()
                    .is_some_and(|baseline| baseline.as_slice() != current.as_slice())
                {
                    this.complete_maintenance_obligation(&mut obligation, now)?;
                } else {
                    this.reset_obligation_quiet(obligation, now)?;
                }
            }
            Ok(())
        })
    }

    fn periodic_baseline(
        state: &cgka_traits::maintenance::GroupMaintenanceState,
        obligations: &[MaintenanceObligation],
        restored_at: Option<Timestamp>,
        now: Timestamp,
    ) -> Timestamp {
        if let Some(restored_at) = restored_at {
            return restored_at;
        }
        if obligations.iter().any(|obligation| {
            obligation.group_id == state.group_id
                && obligation.phase == MaintenancePhase::Failed
                && obligation.last_failure_code.as_deref() == Some("local_member_removed")
        }) {
            return now;
        }
        state.last_own_leaf_rotation_at.unwrap_or(now)
    }

    fn fresh_periodic_deadline(
        &mut self,
        group_id: &GroupId,
        baseline: Timestamp,
    ) -> AccountResult<Timestamp> {
        let earliest = baseline.0.saturating_add(PERIODIC_MIN_SECS);
        let latest = baseline.0.saturating_add(PERIODIC_MAX_SECS);
        let first = baseline.0.saturating_add(
            self.entropy
                .sample_inclusive(PERIODIC_MIN_SECS, PERIODIC_MAX_SECS),
        );
        let mut deadline = first;
        loop {
            let mut hasher = Sha256::new();
            hasher.update(b"marmot-periodic-self-update-v1");
            hasher.update((group_id.as_slice().len() as u64).to_be_bytes());
            hasher.update(group_id.as_slice());
            hasher.update(deadline.to_be_bytes());
            let id = cgka_traits::MessageId::new(hasher.finalize().to_vec());
            if self.session.maintenance_obligation(&id)?.is_none() {
                return Ok(Timestamp(deadline));
            }
            deadline = if deadline < latest {
                deadline + 1
            } else {
                earliest
            };
            if deadline == first {
                return Err(cgka_traits::EngineError::Backend(
                    "periodic deadline exhausted".into(),
                )
                .into());
            }
        }
    }

    /// Retire the evolutions behind commits this batch announced as
    /// superseded, and decide what becomes of the intent behind each own
    /// commit (mdk#1734). Returns the per-commit decisions for the effects.
    pub(super) fn reconcile_superseded_maintenance(
        &mut self,
        events: &[GroupEvent],
    ) -> AccountResult<Vec<SupersededIntentReport>> {
        let superseded = events
            .iter()
            .filter_map(|event| match event {
                GroupEvent::GroupStateInvalidated {
                    group_id,
                    invalidated_commit_id,
                    ..
                } => Some((group_id.clone(), invalidated_commit_id.clone())),
                _ => None,
            })
            .collect::<Vec<_>>();
        if superseded.is_empty() {
            return Ok(Vec::new());
        }

        let now = self.wall_clock.now();
        let mut reports = Vec::new();
        for (group_id, invalidated_commit_id) in superseded {
            let evolutions = self.session.group_evolutions_for_group(&group_id)?;
            for evolution in evolutions.into_iter().filter(|evolution| {
                evolution.signed_message_id.as_ref() == Some(&invalidated_commit_id)
                    && evolution.phase != GroupEvolutionPhase::SupersededByConvergence
            }) {
                self.mark_evolution_superseded(evolution, now)?;
            }
            if let Some(report) = self
                .session
                .reissue_superseded_own_commit(&invalidated_commit_id)?
            {
                reports.push(report);
            }
        }
        Ok(reports)
    }

    /// Re-derive a supersession whose `GroupStateInvalidated` announcement was
    /// never consumed, from the disposition the engine already made durable.
    ///
    /// [`Self::reconcile_superseded_maintenance`] is purely event-driven, and
    /// engine events live in an in-memory buffer. The convergence apply
    /// transaction persists a superseded commit's disposition, and only *then*
    /// does this layer publish the pass's outbound work — awaited transport
    /// round trips, any of which can also return `Err` and abandon the batch —
    /// before the event reconciler runs. A process death or an error anywhere in
    /// that window loses the announcement, and both withdrawal emitters announce
    /// at most once: `emit_rolled_back_commits` skips a commit an earlier pass
    /// already parked, and `emit_superseded_processed_commits` durably retires
    /// its record so no later pass sees it as previously applied.
    ///
    /// A stranded evolution is not inert. [`Self::run_due_maintenance`] takes
    /// the first non-superseded `SelfUpdate` evolution behind an obligation: a
    /// `Confirmed` one completes the obligation outright, so the leaf rotation it
    /// owed is dropped and the next periodic rotation is rescheduled from a leaf
    /// that never actually changed; a `Prepared`/`Attempting` one keeps
    /// republishing the exact commit convergence already withdrew.
    ///
    /// Same philosophy as `AppClient::reconcile_branch_selection_withdrawals`,
    /// and derivable for the same reason: an evolution and its commit's
    /// disposition live in one account database, so the answer is a total
    /// function of stored state rather than information this layer can lose.
    /// `ConvergenceDeferred` (parked off the selected branch) and
    /// `EpochInvalidated` (terminally retired) are exactly what the two
    /// withdrawal emitters leave behind; every other state means the commit is
    /// still live or still in flight, and is left alone.
    ///
    /// Flips forward only, exactly as the event path does. Re-adoption has no
    /// account-layer consumer at all — `GroupStateRevalidated` is not handled
    /// here — and the event path never un-marks a superseded evolution, so
    /// neither does this. It is therefore a fixed point: a converged account
    /// writes nothing, and a flipped evolution is skipped on every later run.
    pub(super) fn reconcile_superseded_maintenance_from_state(
        &mut self,
        now: Timestamp,
    ) -> AccountResult<Vec<SupersededIntentReport>> {
        // A refusal of a withdrawn commit no longer warns; drop its record.
        for refusal in self.session.commit_refusals()? {
            if self.commit_withdrawn(&refusal.commit_id)?
                && self.session.check_group_live(&refusal.group_id).is_ok()
            {
                self.session.delete_commit_refusal(&refusal)?;
            }
        }
        for evolution in self.session.group_evolutions()? {
            if evolution.phase == GroupEvolutionPhase::SupersededByConvergence {
                continue;
            }
            let Some(commit_id) = &evolution.signed_message_id else {
                continue;
            };
            if !self.commit_withdrawn(commit_id)? {
                continue;
            }
            self.mark_evolution_superseded(evolution, now)?;
        }
        // Own commits carry their intent separately from evolutions; derive
        // their supersession from the same stored dispositions (mdk#1734).
        Ok(self.session.reissue_superseded_own_commits_from_state()?)
    }

    /// Retire an evolution that branch selection superseded, and settle the
    /// self-update obligation behind it.
    ///
    /// Sole writer of [`GroupEvolutionPhase::SupersededByConvergence`], shared
    /// by the event-driven and state-derived reconcilers so the two cannot
    /// disagree about what a supersession does.
    fn mark_evolution_superseded(
        &mut self,
        mut evolution: DurableGroupEvolution,
        now: Timestamp,
    ) -> AccountResult<()> {
        let group_id = evolution.group_id.clone();
        evolution.phase = GroupEvolutionPhase::SupersededByConvergence;
        self.session.put_group_evolution(&evolution)?;

        let GroupEvolutionSemantic::SelfUpdate { obligation_id, .. } = evolution.semantic else {
            return Ok(());
        };
        let Some(obligation_id) = obligation_id else {
            return Ok(());
        };
        let Some(mut obligation) = self.session.maintenance_obligation(&obligation_id)? else {
            return Ok(());
        };
        // `Failed` is terminal here, and deliberately `Complete` is not.
        //
        // [`Self::reconcile_confirmed_own_leaf_rotations`] fails every live
        // obligation in a group whose epoch change shows this device is no
        // longer a member, stamping `local_member_removed`. There is no local
        // leaf left to rotate, so no self-update can ever satisfy it. The same
        // fork parks the commits it displaced, so the state-derived reconciler
        // reaches that obligation with a genuine supersession — and re-arming it
        // to `Quiet` would put `run_due_maintenance` back on a `SelfUpdate` in a
        // group the device has left, failing once per tick forever and
        // invisibly: `MaintenanceRunSummary.failures` counts only obligations
        // sitting in `Failed`.
        //
        // A `Complete` obligation gets no such guard because un-completing it is
        // the point. A withdrawn commit takes back the very rotation that
        // completed the obligation behind it, and re-arming there is this
        // branch's PCS re-arm mechanism, not a bug. Completion by some *other*
        // rotation is already idempotent through the leaf-hash discriminator
        // below: that rotation left `own_leaf_hash` different from the
        // evolution's `own_leaf_before_hash`, so the branch taken is
        // `complete_maintenance_obligation` again.
        if obligation.phase == MaintenancePhase::Failed {
            return Ok(());
        }
        let selected_branch_rotated_own_leaf =
            evolution
                .own_leaf_before_hash
                .as_ref()
                .is_some_and(|before| {
                    self.session
                        .own_leaf_hash(&group_id)
                        .is_ok_and(|current| current.as_slice() != before.as_slice())
                });
        if selected_branch_rotated_own_leaf {
            self.complete_maintenance_obligation(&mut obligation, now)?;
        } else {
            obligation.phase = MaintenancePhase::Quiet;
            obligation.quiet_since = Some(now);
            obligation.not_before = None;
            obligation.semantic_rearm_count = obligation.semantic_rearm_count.saturating_add(1);
            obligation.last_failure_code = Some("superseded_by_convergence".into());
            self.maintenance_quiet_monotonic
                .insert(obligation.id.clone(), self.monotonic_clock.elapsed());
            self.persist_maintenance_obligation(&obligation)?;
        }
        Ok(())
    }
}
