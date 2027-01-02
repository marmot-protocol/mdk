//! Frozen `OutboundFanout` staging, publication, echo/read-back confirmation,
//! secondary relay retry scheduling, and pending/undelivered commit queries.

use super::*;

pub(super) struct PendingFanoutContinuation {
    pub(super) pending: PendingStateRef,
    pub(super) kind: FanoutPendingKind,
    pub(super) post_confirmation_welcomes: Vec<TransportMessage>,
    /// Sealed Welcomes whose unsealed rows the first fanout write replaces,
    /// in the same transaction.
    pub(super) bind: CommitWelcomeSeals,
}

#[derive(Default)]
pub(super) struct CommitWelcomeSeals {
    pub(super) sealed: Vec<SealedWelcome>,
    pub(super) audited: HashSet<cgka_traits::MessageId>,
}

pub(super) enum QueuedSealRefusal {
    TooLarge {
        refusal: InviteRefusal,
        welcome_ids: Vec<cgka_traits::MessageId>,
    },
    RatchetTreeUploadRefused {
        intent_id: cgka_traits::MessageId,
    },
}

#[derive(Default)]
pub(super) struct SealRollbackBatch {
    pub(super) output: AccountDeviceEffects,
    pub(super) queue: VecDeque<PublishWork>,
}

pub(super) struct SealRollbackDelivery {
    pub(super) parked: Arc<std::sync::Mutex<SealRollbackBatch>>,
    pub(super) batch: SealRollbackBatch,
}

impl Drop for SealRollbackDelivery {
    fn drop(&mut self) {
        *self
            .parked
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = std::mem::take(&mut self.batch);
    }
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    /// The commit a group's delivery answer names (mdk#2255, mdk#2333): the
    /// oldest confirmed commit a group relay refused that the user has not
    /// acknowledged, or else the oldest one some group relay still owes. A
    /// commit confirms on its first acknowledgement, so members who read only
    /// the other relays cannot follow the group until they accept it. Owed
    /// relays keep being retried with the exact event; a refusal is final and
    /// warns until [`Self::acknowledge_commit_refusals`]. A commit convergence
    /// withdrew from the selected branch no longer gates the group, nor does
    /// any refusal once the group is disbanded.
    pub fn undelivered_commit(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<Option<UndeliveredCommit>> {
        Ok(self.undelivered_commit_until(group_id)?.0)
    }

    /// [`Self::undelivered_commit`], and the wall-clock window its answer
    /// holds in without a write (mdk#3273): from the clock reading it was
    /// computed at until a legacy self-update fanout's bound passes.
    pub fn undelivered_commit_until(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<(Option<UndeliveredCommit>, WallClockWindow)> {
        self.undelivered_commit_until_in(group_id, None)
    }

    /// The group's own commit that has not confirmed yet, if any (mdk#2332).
    /// The engine stages one commit at a time, so a group has at most one,
    /// and no other group change can be staged while it is pending. MDK's own
    /// commits are included, with no origin. The commit is
    /// [`PendingCommitState::Stuck`] once its first attempt is past the
    /// read-back bound while some relay may hold it and none has
    /// acknowledged it, and [`PendingCommitState::Sending`] otherwise. Only a
    /// live group answers (mdk#2602): a seeded group fails with
    /// `GroupNotHydrated` and a quarantined one with `UnknownGroup`, because
    /// the engine hides their fanouts.
    pub fn pending_commit(&self, group_id: &GroupId) -> AccountResult<Option<PendingCommit>> {
        self.session.check_group_live(group_id)?;
        let now_ms = self.wall_clock.now_ms();
        let Some(fanout) = self
            .session
            .outbound_fanouts_for_group(group_id)?
            .into_iter()
            .find(|fanout| {
                is_group_commit(fanout) && matches!(fanout.mls_state(), FanoutMlsState::Pending(_))
            })
        else {
            return Ok(None);
        };
        let endpoints = fanout.request().target.endpoints();
        let mut unconfirmed_endpoints = Vec::new();
        let mut owed_endpoints = Vec::new();
        for (index, endpoint) in endpoints.iter().enumerate() {
            let status = fanout.target_status(index);
            if status == Some(cgka_traits::FanoutTargetStatus::Accepted) {
                continue;
            }
            if fanout.target_may_hold_event(index) {
                unconfirmed_endpoints.push(endpoint.clone());
            } else if status.is_some_and(cgka_traits::FanoutTargetStatus::is_outstanding) {
                owed_endpoints.push(endpoint.clone());
            }
        }
        let first_attempt_at_ms = fanout.first_attempt_at_ms();
        let stuck = first_attempt_at_ms
            .is_some_and(|first| now_ms.saturating_sub(first) >= PENDING_COMMIT_READ_BACK_AFTER_MS)
            && fanout.outcome().accepted_targets == 0
            && !unconfirmed_endpoints.is_empty();
        let (origin, intent_kind) = if let Some(intent_id) = fanout.queued_intent_id() {
            (
                Some(cgka_traits::storage::ChangeOrigin::QueuedIntent {
                    intent_id: intent_id.clone(),
                }),
                self.session
                    .queued_intent_kind(group_id, intent_id)?
                    .map(str::to_owned),
            )
        } else if let Some(kind) = fanout.host_change_kind() {
            (
                Some(cgka_traits::storage::ChangeOrigin::Direct),
                Some(kind.to_owned()),
            )
        } else {
            (None, None)
        };
        Ok(Some(PendingCommit {
            message_id: fanout.message_id().clone(),
            origin,
            intent_kind,
            first_attempt_at: first_attempt_at_ms.map(|ms| Timestamp(ms / 1_000)),
            state: if stuck {
                PendingCommitState::Stuck
            } else {
                PendingCommitState::Sending
            },
            unconfirmed_endpoints,
            owed_endpoints,
            refused_endpoints: fanout.pending_final_answers(),
            endpoint_count: endpoints.len(),
        }))
    }

    /// [`Self::undelivered_commit_until`], taking the account-wide rows from
    /// `rows` when given instead of loading them for this one group.
    pub fn undelivered_commit_until_in(
        &self,
        group_id: &GroupId,
        rows: Option<&GroupMaintenanceRows>,
    ) -> AccountResult<(Option<UndeliveredCommit>, WallClockWindow)> {
        let (commits, window) = self.undelivered_commits_in(group_id, rows)?;
        let named = commits
            .iter()
            .position(|commit| !commit.refused_endpoints.is_empty())
            .or_else(|| (!commits.is_empty()).then_some(0))
            .map(|index| commits[index].clone());
        Ok((named, window))
    }

    /// Every confirmed own commit of `group_id` that some group relay owes,
    /// or that a group relay refused and the user has not acknowledged, oldest
    /// first, and the wall-clock window the list holds in without a write.
    /// The gate refuses a group change while any of them gates, and the
    /// self-update hold waits on each one's own `since` (mdk#2333). Empty
    /// for a group the engine has not hydrated yet, whose fanouts stay
    /// frozen until it is: hydrate it first to learn what it owes.
    pub fn undelivered_commits_in(
        &self,
        group_id: &GroupId,
        rows: Option<&GroupMaintenanceRows>,
    ) -> AccountResult<(Vec<UndeliveredCommit>, WallClockWindow)> {
        let now = self.wall_clock.now();
        let mut changes_at: Option<Timestamp> = None;
        // The ungated lists: the group-scoped lookup fails for a stored group
        // the engine has not hydrated yet. Such a group may still owe a
        // commit; its fanouts below are listed only once it is hydrated.
        let loaded;
        let rows = match rows {
            Some(rows) => rows,
            None => {
                loaded = self.group_maintenance_rows()?;
                &loaded
            }
        };
        let mut commits = Vec::new();
        // A refusal is read only where the group's fanouts are: a group the
        // engine does not hold live lists none.
        let mut stored_refusals = if self.session.check_group_live(group_id).is_ok() {
            rows.commit_refusals(group_id)
                .iter()
                .map(|refusal| (refusal.fanout_id.clone(), refusal))
                .collect::<HashMap<_, _>>()
        } else {
            HashMap::new()
        };
        for mut fanout in self.session.outbound_fanouts_for_group(group_id)? {
            if !is_confirmed_group_commit(&fanout)
                || self.commit_withdrawn(fanout_commit_id(&fanout))?
            {
                continue;
            }
            // A row stored before the successor edge may still hold an exposed
            // target a size answer refused. Read it as the next drive stores
            // it, a refusal, without writing here (mdk#2333).
            fanout.end_size_refused_targets();
            let endpoints = fanout.request().target.endpoints();
            let now_ms = self.wall_clock.now_ms();
            let secondary_deadline_ms = secondary_retention_deadline_ms(&fanout);
            let secondary_expired =
                secondary_deadline_ms.is_some_and(|deadline| now_ms >= deadline);
            let owed_endpoints = if secondary_expired {
                Vec::new()
            } else {
                endpoints
                    .iter()
                    .zip(fanout.target_statuses())
                    .filter(|(_, status)| status.is_outstanding())
                    .map(|(endpoint, _)| endpoint.clone())
                    .collect::<Vec<_>>()
            };
            if !owed_endpoints.is_empty()
                && let Some(deadline_ms) = secondary_deadline_ms
            {
                let expires_at = Timestamp(deadline_ms.div_ceil(1_000));
                changes_at = Some(changes_at.map_or(expires_at, |prior| prior.min(expires_at)));
            }
            // The stored record, and any refusal this fanout holds that a
            // pass has not merged yet.
            let refused_endpoints = match stored_refusals.remove(fanout.message_id()) {
                Some(stored) if stored.acknowledged => Vec::new(),
                Some(stored) => {
                    let mut live = stored.clone();
                    live.merge(fanout.refused_targets());
                    live.refused
                }
                None => fanout.refused_targets(),
            };
            if !owed_endpoints.is_empty() || !refused_endpoints.is_empty() {
                commits.push(UndeliveredCommit {
                    message_id: fanout.message_id().clone(),
                    since: commit_confirmed_at(&fanout),
                    owed_endpoints,
                    refused_endpoints,
                    endpoint_count: endpoints.len(),
                });
            }
        }
        // Refused commits whose fanout is gone.
        let mut unfanned = stored_refusals.into_values().collect::<Vec<_>>();
        unfanned.sort_by(|a, b| a.fanout_id.as_slice().cmp(b.fanout_id.as_slice()));
        for refusal in unfanned {
            if refusal.acknowledged || self.commit_withdrawn(&refusal.commit_id)? {
                continue;
            }
            commits.push(UndeliveredCommit {
                message_id: refusal.fanout_id.clone(),
                since: refusal.since,
                owed_endpoints: Vec::new(),
                refused_endpoints: refusal.refused.clone(),
                endpoint_count: usize::try_from(refusal.relay_count).unwrap_or(usize::MAX),
            });
        }
        // A disband that settles keeps the group's record: its refusals are
        // moot, and no longer warn or gate.
        if commits
            .iter()
            .any(|commit| !commit.refused_endpoints.is_empty())
            && self.session.group_record(group_id)?.disbanded.is_some()
        {
            for commit in &mut commits {
                commit.refused_endpoints.clear();
            }
            commits.retain(|commit| !commit.owed_endpoints.is_empty());
        }
        // Self-updates staged before the frozen-fanout migration.
        let none_confirmed = HashSet::new();
        let confirmed_evolutions = rows
            .confirmed_evolutions
            .get(group_id)
            .unwrap_or(&none_confirmed);
        for fanout in rows.fanouts(group_id) {
            let Some(evolution_id) = fanout.evolution_id.as_ref() else {
                continue;
            };
            if let Some(until) = fanout.bounded_until.filter(|until| *until > now) {
                changes_at = Some(changes_at.map_or(until, |earliest| earliest.min(until)));
            }
            if fanout.bounded_until.is_some_and(|until| until <= now)
                || !(fanout.evolution_confirmed || confirmed_evolutions.contains(evolution_id))
                || self.commit_withdrawn(&fanout.id)?
            {
                continue;
            }
            let owed_endpoints = fanout
                .targets
                .iter()
                .filter(|target| !fanout_target_settled(target))
                .map(|target| target.endpoint.clone())
                .collect::<Vec<_>>();
            if !owed_endpoints.is_empty() {
                let first_accepted = fanout
                    .targets
                    .iter()
                    .filter(|target| target.state == TransportFanoutAttemptState::Accepted)
                    .filter_map(|target| target.last_attempt_at)
                    .min()
                    .unwrap_or(fanout.created_at);
                commits.push(UndeliveredCommit {
                    message_id: fanout.id.clone(),
                    since: first_accepted,
                    owed_endpoints,
                    refused_endpoints: Vec::new(),
                    endpoint_count: fanout.targets.len(),
                });
            }
        }
        // Oldest first; a stable sort keeps storage order among ties.
        commits.sort_by_key(|commit| commit.since);
        Ok((
            commits,
            WallClockWindow {
                from: now,
                until: changes_at,
            },
        ))
    }

    /// Acknowledge every relay refusal of `group_id`'s confirmed commits
    /// (mdk#2333): none warns or gates again, including a later refusal of
    /// the same commit by another relay. A refusal whose commit's fanout is
    /// gone is deleted; the rest stay, marked, until that fanout is.
    pub fn acknowledge_commit_refusals(&self, group_id: &GroupId) -> AccountResult<()> {
        self.merge_group_commit_refusals(group_id)?;
        self.session.acknowledge_commit_refusals(group_id)?;
        Ok(())
    }

    /// The group's changes that were not delivered (mdk#2332), oldest first.
    /// Each is a change whose caller was given an unresolved result and whose
    /// commit was then rolled back: a queued intent the drain retired, or a
    /// host's change that returned `CompletionUnknown`. A record stays until
    /// [`Self::acknowledge_change_not_delivered`] or the group's local state
    /// is removed; another commit confirming does not clear it.
    pub fn group_changes_not_delivered(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<Vec<cgka_traits::storage::ChangeNotDelivered>> {
        Ok(self.session.changes_not_delivered(group_id)?)
    }

    /// Delete the group's not-delivered record for `commit_id` (mdk#2332),
    /// saying whether there was one.
    pub fn acknowledge_change_not_delivered(
        &self,
        group_id: &GroupId,
        commit_id: &cgka_traits::MessageId,
    ) -> AccountResult<bool> {
        Ok(self
            .session
            .acknowledge_change_not_delivered(group_id, commit_id)?)
    }

    /// A disband request deletes every fanout of a group whose epoch is not
    /// pending. Each confirmed commit's refusals are merged first, so a
    /// request that then fails leaves them recorded (mdk#2333).
    pub(super) fn record_commit_refusals_before_disband(
        &self,
        intent: &SendIntent,
    ) -> AccountResult<()> {
        let SendIntent::Disband { group_id } = intent else {
            return Ok(());
        };
        self.merge_group_commit_refusals(group_id)
    }

    /// Merge each of the group's confirmed commits' refused relays into its
    /// refusal record. A fanout stored by a release before the successor edge
    /// may still hold an exposed target a size answer refused; it is ended
    /// and stored first, as a drive would, so its refusal is merged too
    /// (mdk#2333). A crash between the two leaves the target ended, and the
    /// next pass over the fanout merges it.
    fn merge_group_commit_refusals(&self, group_id: &GroupId) -> AccountResult<()> {
        for mut fanout in self.session.outbound_fanouts_for_group(group_id)? {
            if fanout.end_size_refused_targets() {
                self.session.put_outbound_fanout(&fanout)?;
            }
            if let Some(refusal) = commit_refusal_of(&fanout) {
                self.session.merge_commit_refusal(&refusal)?;
            }
        }
        Ok(())
    }

    /// Whether convergence withdrew this own commit from the selected branch:
    /// the same stored dispositions `reconcile_superseded_maintenance_from_state`
    /// reads, so the answer survives a lost announcement and a restart.
    pub(super) fn commit_withdrawn(
        &self,
        commit_id: &cgka_traits::MessageId,
    ) -> AccountResult<bool> {
        Ok(matches!(
            self.session.stored_message_state(commit_id)?,
            Some(MessageState::ConvergenceDeferred | MessageState::EpochInvalidated)
        ))
    }

    /// Whether retained publications still prevent staging queued sends.
    ///
    /// Pending MLS confirmation and outstanding targets below required quorum
    /// are barriers; secondary replication after quorum is not, nor is a
    /// message that gives way. This inspects every retained fanout, including
    /// newer work behind an older retry. It does not establish that convergence
    /// inputs or other engine gates cleared.
    /// Unhydrated or unavailable group state is an error, never an empty outbox.
    pub fn queued_outbound_intents_blocked_by_fanouts(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<bool> {
        self.session.group_record(group_id)?;
        Ok(self
            .session
            .outbound_fanouts_for_group(group_id)?
            .iter()
            .any(|fanout| {
                let outcome = fanout.outcome();
                matches!(fanout.mls_state(), FanoutMlsState::Pending(_))
                    || (!fanout.gives_way()
                        && outcome.outstanding_targets > 0
                        && outcome.accepted_targets < fanout.request().required_acks.max(1))
            }))
    }

    pub fn has_pending_outbound_fanouts(&self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self
            .session
            .outbound_fanouts_for_group(group_id)?
            .iter()
            .any(|fanout| {
                let outcome = fanout.outcome();
                let has_unreserved_outstanding = (0..fanout.request().target.endpoints().len())
                    .any(|index| {
                        fanout
                            .target_status(index)
                            .is_some_and(|status| status.is_outstanding())
                            && !self.outbound_fanout_target_detached(fanout.message_id(), index)
                    });
                has_unreserved_outstanding
                    || matches!(fanout.mls_state(), FanoutMlsState::Pending(_))
                    || !fanout.pending_post_confirmation_welcomes().is_empty()
                    || (outcome.accepted_targets > 0 && fanout.application_message().is_some())
                    || matches!(
                        fanout_retirement(fanout, &outcome),
                        FanoutRetirement::AwaitProjection(_)
                            | FanoutRetirement::AwaitFailureProjection(_)
                    )
            }))
    }

    /// Whether push gossip to the group goes out by itself as soon as a relay
    /// the group uses answers, so that nobody needs to send it again (mdk#5101).
    ///
    /// The outbox sends in order, each message only to the relays it was frozen
    /// with. So everything below quorum, up to and including the gossip, has to
    /// wait for every relay the group uses now: one that refused a message for
    /// good may still take a new send. A send that is still queued counts
    /// whatever it is, because a new one would join it.
    pub fn outbox_will_send_push_gossip(&self, group_id: &GroupId) -> AccountResult<bool> {
        if self
            .session
            .has_queued_intent_awaiting_preparation(group_id)?
        {
            return Ok(true);
        }
        let mut unsent = self.outbound_fanouts_in_send_order(Some(group_id))?;
        unsent.retain(|fanout| {
            let outcome = fanout.outcome();
            outcome.outstanding_targets > 0 && !fanout_met_quorum(fanout, &outcome)
        });
        let Some(gossip) = unsent.iter().position(OutboundFanout::gives_way) else {
            return Ok(false);
        };
        let mut routes = self.routing.group_subscriptions().into_iter();
        let Some(current) =
            routes.find(|route| route.group_id == *group_id && route.retained_since.is_none())
        else {
            return Ok(false);
        };
        let status = |fanout: &OutboundFanout, relay: &TransportEndpoint| {
            let relays = fanout.request().target.endpoints();
            fanout.target_status(relays.iter().position(|target| target == relay)?)
        };
        let waiting = cgka_traits::FanoutTargetStatus::is_outstanding;
        let relays = &current.endpoints;
        Ok(!relays.is_empty()
            && relays.iter().all(|relay| {
                unsent[..=gossip]
                    .iter()
                    .all(|fanout| status(fanout, relay).is_some_and(waiting))
            }))
    }

    /// Retained fanouts, one group's or all, in the order a pass sends them:
    /// as staged, but messages that give way after everything else, so that
    /// one of them below quorum holds back only others of its kind.
    fn outbound_fanouts_in_send_order(
        &self,
        group_id: Option<&GroupId>,
    ) -> AccountResult<Vec<OutboundFanout>> {
        let mut fanouts = match group_id {
            Some(group_id) => self.session.outbound_fanouts_for_group(group_id)?,
            None => self.session.outbound_fanouts()?,
        };
        fanouts.sort_by_key(OutboundFanout::gives_way);
        Ok(fanouts)
    }

    /// Return the earliest durable retry cutoff up to the first fanout below
    /// quorum or awaiting MLS confirmation, including earlier retained Welcomes.
    ///
    /// `None` means the group has no network retry cutoff to honor. It may
    /// still have local-only work, such as acknowledgement cleanup for an
    /// accepted application-message fanout or Welcome preparation without a
    /// stored attempt cutoff; callers should schedule that on their ordinary
    /// retry delay. A zero delay means at least one exact event
    /// is eligible now (including after a connectivity-restored wake).
    pub fn outbound_fanout_retry_delay_ms(&self, group_id: &GroupId) -> AccountResult<Option<u64>> {
        let now_ms = self.wall_clock.now_ms();
        let mut earliest = None;
        for fanout in self.outbound_fanouts_in_send_order(Some(group_id))? {
            let outcome = fanout.outcome();
            if matches!(
                fanout_retirement(&fanout, &outcome),
                FanoutRetirement::AwaitProjection(_) | FanoutRetirement::AwaitFailureProjection(_)
            ) {
                // Local projection acknowledgement cleanup should not wait
                // behind an unrelated transport backoff in the same group.
                return Ok(None);
            }
            if matches!(fanout.mls_state(), FanoutMlsState::Confirmed)
                && !fanout.pending_post_confirmation_welcomes().is_empty()
            {
                let Some(delay) = self
                    .welcome_retry_delay_ms(fanout.pending_post_confirmation_welcomes(), now_ms)?
                else {
                    return Ok(None);
                };
                earliest = Some(earliest.map_or(delay, |prior: u64| prior.min(delay)));
            }
            if outcome.outstanding_targets == 0 {
                if matches!(fanout.mls_state(), FanoutMlsState::Pending(_)) {
                    return Ok(None);
                }

                continue;
            }
            let mut has_unreserved_outstanding = false;
            for index in fanout.outstanding_target_indexes() {
                if self.outbound_fanout_target_detached(fanout.message_id(), index) {
                    continue;
                }
                has_unreserved_outstanding = true;
                if let Some(delay_ms) = frozen_fanout_target_retry_delay_ms(&fanout, index, now_ms)
                {
                    earliest = Some(earliest.map_or(delay_ms, |prior: u64| prior.min(delay_ms)));
                }
            }
            if has_unreserved_outstanding
                && let Some(deadline_ms) = secondary_retention_deadline_ms(&fanout)
            {
                let ttl_delay = deadline_ms.saturating_sub(now_ms);
                earliest = Some(earliest.map_or(ttl_delay, |prior: u64| prior.min(ttl_delay)));
            }
            // The first fanout still below its required acknowledgements, or
            // awaiting MLS confirmation, is the group-scoped ordering barrier,
            // so later NotAttempted records cannot pull this cutoff forward and
            // cause a scheduler polling loop. A fanout that met quorum and owes
            // only secondary replication is not a barrier: the fanouts behind
            // it are driven in the same pass, so their clocks count too
            // (mdk#2762).
            if matches!(fanout.mls_state(), FanoutMlsState::Pending(_))
                || outcome.accepted_targets < fanout.request().required_acks.max(1)
            {
                return Ok(earliest);
            }
        }
        Ok(earliest)
    }

    fn welcome_retry_delay_ms(
        &self,
        welcomes: &[TransportMessage],
        now_ms: u64,
    ) -> AccountResult<Option<u64>> {
        let mut earliest = None;
        for welcome in welcomes {
            let Some(fanout) = self.session.transport_fanout(&welcome.id)? else {
                // No durable attempt cutoff exists yet. Use the ordinary
                // scheduler delay for preparation or local bookkeeping.
                return Ok(None);
            };
            for target in &fanout.targets {
                if let Some(delay_ms) = transport_retry_delay_ms(target, now_ms) {
                    if target.last_attempt_at.is_none() {
                        return Ok(None);
                    }
                    earliest = Some(earliest.map_or(delay_ms, |prior: u64| prior.min(delay_ms)));
                }
            }
        }
        Ok(earliest)
    }

    /// Resume every incomplete frozen fanout, as
    /// [`Self::outbound_fanouts_in_send_order`] lists them.
    pub async fn resume_outbound_fanouts(&mut self) -> AccountResult<AccountDeviceEffects> {
        self.resume_outbound_fanouts_for_group(None)
            .await
            .map(|(effects, _blocked_groups)| effects)
    }

    /// Notify only after the ordinary durable-fanout path records acceptance.
    pub(super) fn record_published_application_fanout(
        &self,
        fanout: &OutboundFanout,
        output: &mut AccountDeviceEffects,
    ) {
        let previous_count = output.published_app_messages.len();
        record_published_application_fanout(fanout, output);
        if output.published_app_messages.len() == previous_count {
            return;
        }
        let observer = self
            .publication_progress
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if let Some(observer) = observer {
            (observer.observe)(
                self.session.group_authority_view(),
                output
                    .published_app_messages
                    .last()
                    .expect("recorded publication"),
            );
        }
    }

    /// Retire terminal accepted application fanouts only after the app has
    /// durably finalized their optimistic projections.
    ///
    /// Until this acknowledgement arrives, restart drains replay the same
    /// publication metadata. App projection is idempotent, so a crash between
    /// its database commit and this call leaves a harmless replay instead of a
    /// permanently pending message. A fanout whose queued intent has not
    /// retired stays too, for the pass that retires it (mdk#2332).
    pub fn acknowledge_published_app_messages(
        &self,
        published_messages: &[PublishedApplicationMessage],
    ) -> AccountResult<()> {
        // A transport adapter may replace the published id, so it need not
        // equal the frozen fanout's primary key. Index the publications, then
        // visit each group's F fanouts once for its M acknowledgements.
        let mut groups = Vec::new();
        let mut publications: HashMap<_, HashSet<_>> = HashMap::new();
        for published in published_messages {
            if !publications.contains_key(&published.group_id) {
                groups.push(&published.group_id);
            }
            publications
                .entry(&published.group_id)
                .or_default()
                .insert((published.app_event_id.as_str(), &published.message_id));
        }
        for group_id in groups {
            let publications = &publications[group_id];
            for fanout in self.session.outbound_fanouts_for_group(group_id)? {
                let outcome = fanout.outcome();
                if let FanoutRetirement::AwaitProjection(application) =
                    fanout_retirement(&fanout, &outcome)
                    && publications
                        .contains(&(application.app_event_id.as_str(), &outcome.message_id))
                    && !self.names_unretired_queued_intent(&fanout)?
                {
                    self.session.delete_outbound_fanout(fanout.message_id())?;
                }
            }
        }
        Ok(())
    }

    /// Retire terminal 0-ack application fanouts that opted into
    /// `await_failure_projection` only after the app has durably recorded
    /// their failure handoff.
    ///
    /// Until this acknowledgement arrives, restart drains replay the same
    /// `FailedApplicationMessage` without republishing any network bytes.
    /// A fanout whose queued intent has not retired stays too, for the pass
    /// that retires it.
    pub fn acknowledge_failed_app_messages(
        &self,
        failed_messages: &[FailedApplicationMessage],
    ) -> AccountResult<()> {
        let mut groups = Vec::new();
        let mut failures: HashMap<_, HashSet<_>> = HashMap::new();
        for failed in failed_messages {
            if !failures.contains_key(&failed.group_id) {
                groups.push(&failed.group_id);
            }
            failures
                .entry(&failed.group_id)
                .or_default()
                .insert((failed.app_event_id.as_str(), &failed.message_id));
        }
        for group_id in groups {
            let failures = &failures[group_id];
            for fanout in self.session.outbound_fanouts_for_group(group_id)? {
                let outcome = fanout.outcome();
                if let FanoutRetirement::AwaitFailureProjection(application) =
                    fanout_retirement(&fanout, &outcome)
                    && failures.contains(&(application.app_event_id.as_str(), &outcome.message_id))
                    && !self.names_unretired_queued_intent(&fanout)?
                {
                    self.session.delete_outbound_fanout(fanout.message_id())?;
                }
            }
        }
        Ok(())
    }

    /// The signal by which the owner of the current pass asks it to yield to
    /// a waiting send, if the pass has one.
    pub(super) fn relay_wait_yield(&self) -> Option<RelayWaitYield> {
        self.publication_progress
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .map(|progress| progress.relay_wait_yield.clone())
    }

    /// Whether the owner has asked the current pass to yield the work that
    /// may wait, secondary retries and messages that give way, to a waiting
    /// send.
    pub fn relay_wait_yield_requested(&self) -> bool {
        self.relay_wait_yield()
            .is_some_and(|signal| signal.now_or_never().is_some())
    }

    /// The yield signal when the current pass is also permitted to defer new
    /// queued outbound drains (used by bounded single-group catch-up so caller
    /// cancellation or deadline expiration does not start new outbound work,
    /// without altering ordinary scheduled convergence passes; mdk#5128).
    pub(super) fn outbound_drain_yield(&self) -> Option<RelayWaitYield> {
        self.publication_progress
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .filter(|progress| progress.defer_outbound_on_yield)
            .map(|progress| progress.relay_wait_yield.clone())
    }

    pub(super) fn outbound_drain_yield_requested(&self) -> bool {
        self.outbound_drain_yield()
            .is_some_and(|signal| signal.now_or_never().is_some())
    }

    /// Whether `delivery` is a group relay's copy of this account's own commit
    /// that is still pending, from one of the commit's relays not yet recorded
    /// as holding it: the copy whose ingest acknowledges that relay and
    /// confirms the commit (mdk#2332). A host that skips events it already
    /// holds before ingest must still ingest this one; it may skip every other
    /// copy of an own event.
    ///
    /// A group the session opened only seeded is judged by its stored
    /// fanouts, without hydrating it: the ingest that follows hydrates it and
    /// reports what hydration announces, which a skipped copy never would.
    /// So a commit a previous process left pending counts.
    pub fn takes_own_echo(&self, delivery: &TransportDelivery) -> AccountResult<bool> {
        Ok(self.own_echo_target(delivery)?.is_some()
            || self.seeded_own_echo_group(delivery)?.is_some())
    }

    /// The group of a copy that would be an own echo once its group, which
    /// the session opened only seeded (mdk#1161), is hydrated: a stored
    /// pending commit holds the copy's exact event and its relay among the
    /// targets that take an acknowledgement. Read without hydrating.
    fn seeded_own_echo_group<'a>(
        &self,
        delivery: &'a TransportDelivery,
    ) -> AccountResult<Option<&'a GroupId>> {
        let Some((group_id, endpoint)) = group_relay_copy(delivery) else {
            return Ok(None);
        };
        Ok(echo_target_among(
            self.session.seeded_group_outbound_fanouts(group_id)?,
            delivery,
            endpoint,
        )
        .map(|_| group_id))
    }

    /// The pending commit whose exact event `delivery` carries, and its
    /// relay's index among the commit's targets, when `delivery` is a group
    /// relay's copy and that relay is not yet recorded as holding the commit.
    /// A copy under another event id, from a relay that is not a target, or
    /// in a group not resolving a publication of its own, has none.
    fn own_echo_target(
        &self,
        delivery: &TransportDelivery,
    ) -> AccountResult<Option<(OutboundFanout, usize)>> {
        let Some((group_id, endpoint)) = group_relay_copy(delivery) else {
            return Ok(None);
        };
        // Only a group whose own publication is unresolved holds a pending
        // commit, so no other copy reads storage.
        if !self
            .session
            .epoch_state(group_id)
            .is_some_and(|state| state.is_resolving_local_publish())
        {
            return Ok(None);
        }
        Ok(echo_target_among(
            self.session.outbound_fanouts_for_group(group_id)?,
            delivery,
            endpoint,
        ))
    }

    /// The account's own subscription received a pending commit's exact event
    /// from `delivery`'s relay (mdk#2332). That relay holds the commit,
    /// whatever it answered the publish, so it acknowledged it: its target is
    /// recorded `Accepted` by echo, and the group's fanouts are driven, which
    /// confirms the commit. A copy under another event id, from a relay that
    /// is not a target, or in a group not resolving a publication of its own,
    /// shows nothing ([`Self::own_echo_target`], the rule
    /// [`Self::takes_own_echo`] applies too). The adapter's local loop-back of
    /// a publish that asked for an acknowledgement names only relays whose
    /// receipts it got, so it adds no acknowledgement the publish did not
    /// make; every commit attempt asks for one.
    ///
    /// The engine answers an own echo from its stored record without
    /// hydrating the group, so a commit a previous process left pending in a
    /// group this session opened only seeded (mdk#1161) is hidden until the
    /// group hydrates. When the group's stored fanouts show the copy is an
    /// echo, it is hydrated here, and what hydration announces goes out with
    /// this ingest's effects. A group that fails to hydrate is quarantined,
    /// and the copy then acknowledges nothing.
    pub(super) async fn acknowledge_own_echo(
        &mut self,
        delivery: &TransportDelivery,
    ) -> AccountResult<AccountDeviceEffects> {
        let mut output = AccountDeviceEffects::default();
        if let Some(group_id) = self.seeded_own_echo_group(delivery)? {
            self.session.ensure_group_hydrated(group_id)?;
            let hydrated = self.session.drain();
            if !hydrated.is_empty() {
                output.extend(self.publish_session_effects(hydrated).await?);
            }
        }
        let Some((mut fanout, index)) = self.own_echo_target(delivery)? else {
            return Ok(output);
        };
        if !fanout.acknowledge_target(index, FanoutAcknowledgement::Echo)? {
            return Ok(output);
        }
        self.session
            .put_observed_outbound_fanout(&mut fanout, self.wall_clock.now_ms())?;
        tracing::debug!(
            target: TRACE_TARGET,
            method = "acknowledge_own_echo",
            "own echo acknowledged a pending commit"
        );
        let group_id = fanout.group_id().cloned();
        output.extend(
            self.resume_outbound_fanouts_for_group(group_id.as_ref())
                .await?
                .0,
        );
        Ok(output)
    }

    pub(super) async fn resume_outbound_fanouts_for_group(
        &mut self,
        group_id: Option<&GroupId>,
    ) -> AccountResult<(AccountDeviceEffects, HashSet<GroupId>)> {
        let fanouts = self.outbound_fanouts_in_send_order(group_id)?;
        let mut output = AccountDeviceEffects::default();
        let mut queue = VecDeque::new();
        let mut blocked_groups = HashSet::new();
        for fanout in fanouts {
            if fanout
                .group_id()
                .is_some_and(|fanout_group| blocked_groups.contains(fanout_group))
            {
                continue;
            }
            let outcome = fanout.outcome();
            let retirement = fanout_retirement(&fanout, &outcome);
            if matches!(retirement, FanoutRetirement::Keep) {
                let fanout_group = fanout.group_id().cloned();
                let status = Box::pin(self.drive_outbound_fanout(
                    fanout,
                    &mut output,
                    &mut queue,
                    None,
                    RollbackPass::Later,
                ))
                .await?;
                if status.retry_deferred
                    && (!status.met_required_acks || self.relay_wait_yield_requested())
                    && let Some(fanout_group) = fanout_group
                {
                    // Preserve per-group staging order. An older exact event
                    // that is still in durable backoff below its required
                    // acknowledgements is a barrier for newer fanouts in this
                    // group, but must not block unrelated groups during an
                    // account-wide drain. Secondary replication after quorum
                    // is not a barrier, as for queued intents: a send one relay
                    // accepted must not hold later sends behind another
                    // relay's backoff of up to an hour (mdk#2762). Once the
                    // owner asks secondary work to yield for a foreground
                    // send, the pass stops here as before, so it does not go
                    // on to wait on later fanouts' stalled relays instead.
                    blocked_groups.insert(fanout_group);
                }
            } else if matches!(retirement, FanoutRetirement::AwaitProjection(_)) {
                // A crash after the accepting result was saved, before its
                // intent was retired (mdk#2332).
                self.retire_drained_queued_intent(&fanout);
                self.record_published_application_fanout(&fanout, &mut output);
                output.fanout.push(outcome);
            } else if matches!(retirement, FanoutRetirement::AwaitFailureProjection(_)) {
                // A crash or app projection failure after the terminal
                // rejection was saved, before the app acknowledged handling
                // the failure. Preserve the PublishFailure classification for
                // callers without replaying network publishes.
                self.retire_drained_queued_intent(&fanout);
                let reason = "insufficient publish acknowledgements".to_owned();
                let limits = self.adapter.event_size_limits();
                output.failures.push(PublishFailure {
                    oversized: OversizedEvent::of_fanout(&fanout, limits.as_ref()),
                    no_usable_relay: has_no_usable_relay(&fanout),
                    message_id: fanout
                        .published_message_id()
                        .unwrap_or_else(|| fanout.message_id())
                        .clone(),
                    reason: reason.clone(),
                });
                record_failed_application_fanout(&fanout, reason, &mut output);
                output.fanout.push(outcome);
            } else if !self.retire_drained_queued_intent(&fanout) {
                // Kept, still naming its intent, for the next pass.
                output.fanout.push(outcome);
            } else {
                // Complete when found: a crash after its last result was saved.
                // A fanout that met its acknowledgements, such as a confirmed
                // commit, did not fail; the pass that completed it reported it.
                if !frozen_fanout_report(&fanout).met_required_acks() {
                    let reason = "insufficient publish acknowledgements".to_owned();
                    let limits = self.adapter.event_size_limits();
                    output.failures.push(PublishFailure {
                        oversized: OversizedEvent::of_fanout(&fanout, limits.as_ref()),
                        no_usable_relay: has_no_usable_relay(&fanout),
                        message_id: fanout
                            .published_message_id()
                            .unwrap_or_else(|| fanout.message_id())
                            .clone(),
                        reason: reason.clone(),
                    });
                    record_failed_application_fanout(&fanout, reason, &mut output);
                }
                self.retire_outbound_fanout_if_settled(&fanout, &outcome);
                output.fanout.push(outcome);
            }
        }
        self.publish_queue(&mut output, &mut queue, None).await?;
        self.reconcile_confirmed_own_leaf_rotations(&output.events);
        let superseded = self.reconcile_superseded_maintenance(&output.events)?;
        output.superseded_intents.extend(superseded);
        Ok((output, blocked_groups))
    }

    /// Re-arm a drained intent whose event was never staged, as when its
    /// publish target could not be resolved: no fanout names the intent, so
    /// the next drain prepares it again. A staged event's fanout names its
    /// intent and retires it once the event resolves (mdk#2332).
    pub(super) fn rearm_unstaged_queued_intent(
        &mut self,
        intent: Option<QueuedIntentRef>,
        status: PublishStatus,
    ) {
        if let Some(intent) = intent
            && status.staged_nothing()
        {
            self.session.retry_regenerated_queued_intent(&intent);
        }
    }

    /// Whether `fanout` names a queued intent that has not retired yet, as
    /// after a failed retirement (mdk#2332). The fanout is then the intent's
    /// only durable link to the message already sent, so it stays until a
    /// later pass retires the intent; deleting it first would let a drain
    /// after a restart prepare the intent again.
    fn names_unretired_queued_intent(&self, fanout: &OutboundFanout) -> AccountResult<bool> {
        let (Some(group_id), Some(intent_id)) = (fanout.group_id(), fanout.queued_intent_id())
        else {
            return Ok(false);
        };
        Ok(self.session.is_queued_outbound_intent(&QueuedIntentRef {
            group_id: group_id.clone(),
            intent_id: intent_id.clone(),
        })?)
    }

    /// Retire the queued intent a resolved application message or proposal
    /// was drained from (mdk#2332): once a relay accepted the event, or every
    /// relay refused it for good. A commit's intent retires with the commit.
    /// Returns false when the intent could not be deleted: the fanout must
    /// then stay stored, still naming it, for a later pass to retry, since a
    /// drain that found the intent unnamed would prepare it a second time.
    pub(super) fn retire_drained_queued_intent(&mut self, fanout: &OutboundFanout) -> bool {
        let outcome = fanout.outcome();
        let (Some(group_id), Some(intent_id)) = (fanout.group_id(), fanout.queued_intent_id())
        else {
            return true;
        };
        if !matches!(fanout.mls_state(), FanoutMlsState::NotApplicable)
            || (outcome.accepted_targets == 0 && outcome.outstanding_targets > 0)
        {
            return true;
        }
        let intent = QueuedIntentRef {
            group_id: group_id.clone(),
            intent_id: intent_id.clone(),
        };
        if self.session.retire_drained_queued_intent(&intent).is_err() {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "retire_drained_queued_intent",
                error_kind = "queued_intent_cleanup",
                "resolved queued send could not clear its durable intent; retrying on a later pass"
            );
            return false;
        }
        true
    }

    /// Confirm a published commit, retrying on transient backend contention.
    ///
    /// `confirm_published` is the apply half of publish-before-apply: by the
    /// time it runs the commit is already on the wire, so abandoning it on a
    /// transient `SQLITE_BUSY` would leave the local device behind an epoch the
    /// group has accepted — a self-inflicted fork seam. The engine's confirm
    /// path is structured to be retry-safe (the in-memory state-machine
    /// transition only runs after its durable storage transaction commits), so
    /// re-running after a lock blip converges. The backend already blocks up to
    /// its `busy_timeout` per attempt; these few extra attempts cover the rare
    /// case where contention outlives that window. A non-transient error, or
    /// exhausted attempts, propagates as before.
    pub(super) async fn confirm_published_retrying(
        &mut self,
        pending: PendingStateRef,
    ) -> AccountResult<SessionEffects> {
        const MAX_CONFIRM_ATTEMPTS: u32 = 4;
        let mut attempt = 0;
        loop {
            match self.session.confirm_published(pending).await {
                Ok(effects) => return Ok(effects),
                Err(e) if e.is_transient() && attempt + 1 < MAX_CONFIRM_ATTEMPTS => {
                    attempt += 1;
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "confirm_published_retrying",
                        attempt,
                        "confirm hit a transient backend lock; retrying"
                    );
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    async fn confirm_published_fanout_retrying(
        &mut self,
        pending: PendingStateRef,
        fanout: &mut OutboundFanout,
        retire_if_settled: bool,
    ) -> AccountResult<SessionEffects> {
        const MAX_CONFIRM_ATTEMPTS: u32 = 4;
        let mut attempt = 0;
        loop {
            let result = if retire_if_settled {
                self.session
                    .confirm_published_fanout_and_retire(pending, fanout)
                    .await
            } else {
                self.session.confirm_published_fanout(pending, fanout).await
            };
            match result {
                Ok(effects) => return Ok(effects),
                Err(e) if e.is_transient() && attempt + 1 < MAX_CONFIRM_ATTEMPTS => {
                    attempt += 1;
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "confirm_published_fanout_retrying",
                        attempt,
                        "fanout confirm hit a transient backend lock; retrying"
                    );
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    pub(super) async fn publish_pending(
        &mut self,
        message: TransportMessage,
        pending: PendingStateRef,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
        context: Option<AuditEventContext>,
    ) -> AccountResult<()> {
        if let Some(fanout) = self.legacy_evolution_fanout(&message.id)? {
            // A crash can land after the first relay acknowledgement was
            // saved but before MLS confirmation. Apply it before retrying.
            let accepted = fanout
                .targets
                .iter()
                .any(|target| target.state == TransportFanoutAttemptState::Accepted);
            drop(fanout);
            if accepted {
                return self
                    .confirm_legacy_evolution(&message.id, pending, output, queue)
                    .await;
            }
            return self
                .publish_legacy_evolution(message, &[], pending, output, queue, context)
                .await;
        }

        // `marmot#574`: a restored unattempted sibling-recovery Commit (e.g.
        // after a crash while awaiting relay-limit discovery) MUST repeat
        // pre-publish deliverability and `Lifetime.not_after` checks before
        // freezing a fanout so restart never publishes an expired Commit or
        // removes the requester's old leaf when the replacement Welcome cannot
        // be delivered.
        if cgka_traits::OutboundFanoutStorage::outbound_fanout(&self.session.storage, &message.id)
            .map_err(SessionError::from)?
            .is_none()
            && let Ok(group_id) = self.session.pending_group_id(pending)
        {
            // Register ownership BEFORE the fallible Welcome lookup so any
            // storage error cannot strand the already-drained `AutoPublish`
            // Commit without a maintenance rollback owner.
            self.note_sealing_commit(pending);
            let staged_json_bytes = match self.session.staged_sibling_recovery_welcome_bytes(
                &group_id,
                &message.id,
                self.wall_clock.now(),
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    let _ = self
                        .rollback_unstaged_pending(Some(pending), output, queue)
                        .await;
                    self.note_ratchet_tree_custody_changed();
                    return Err(error.into());
                }
            };
            if let Some(json_bytes) = staged_json_bytes {
                if self.session.staged_sibling_recovery_welcome_expired(
                    &group_id,
                    &message.id,
                    self.wall_clock.now(),
                )? {
                    self.rollback_unstaged_pending(Some(pending), output, queue)
                        .await?;
                    self.note_ratchet_tree_custody_changed();
                    return Ok(());
                }
                let device_group_id = match self.device_tag_group.clone() {
                    Some(dg) => Some(dg),
                    None => {
                        let mut found = None;
                        for gid in self.session.live_group_ids()? {
                            match self.session.app_component(
                                &gid,
                                cgka_traits::app_components::DEVICE_ROSTER_COMPONENT_ID,
                            ) {
                                Ok(Some(_)) => {
                                    found = Some(gid);
                                    break;
                                }
                                Ok(None) => {}
                                Err(error)
                                    if matches!(
                                        error.as_engine_error(),
                                        EngineError::GroupNotHydrated(_)
                                            | EngineError::UnknownGroup(_)
                                    ) => {}
                                Err(error) => return Err(error.into()),
                            }
                        }
                        found
                    }
                };
                let has_device_group_route = device_group_id
                    .as_ref()
                    .is_some_and(|dg_id| self.has_admitted_device_group_publish_endpoints(dg_id));
                // Fail closed when deferred hydration or unset routing means
                // the device group's delivery limits cannot be checked: roll
                // back the unexposed Commit instead of publishing without a
                // deliverability check.
                if !has_device_group_route {
                    self.rollback_unstaged_pending(Some(pending), output, queue)
                        .await?;
                    self.note_ratchet_tree_custody_changed();
                    return Ok(());
                }
                let raw_equiv = json_bytes.saturating_mul(3) / 4;
                let (_, relay_oversized, _) = self
                    .evaluate_sibling_welcome_delivery_details(device_group_id.as_ref(), raw_equiv)
                    .await;
                if relay_oversized
                    || json_bytes > cgka_engine::sibling_recovery::MAX_SIBLING_RECOVERY_BODY_BYTES
                    || self.session.staged_sibling_recovery_welcome_expired(
                        &group_id,
                        &message.id,
                        self.wall_clock.now(),
                    )?
                {
                    self.rollback_unstaged_pending(Some(pending), output, queue)
                        .await?;
                    self.note_ratchet_tree_custody_changed();
                    return Ok(());
                }
            }
        }

        // A pending MLS state has one frozen group-message artifact. Its first
        // relay acknowledgement releases MLS inside `drive_outbound_fanout`;
        // remaining targets continue as an independent durable obligation.
        Box::pin(self.publish_one(message, Some(pending), None, output, queue, context)).await?;
        Ok(())
    }

    pub(super) async fn publish_one(
        &mut self,
        message: TransportMessage,
        pending: Option<PendingStateRef>,
        application_message: Option<OutboundApplicationMessage>,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
        context: Option<AuditEventContext>,
    ) -> AccountResult<PublishStatus> {
        let continuation = match pending {
            Some(pending) => Some(PendingFanoutContinuation {
                pending,
                kind: self.session.pending_fanout_kind(pending)?,
                post_confirmation_welcomes: Vec::new(),
                bind: CommitWelcomeSeals::default(),
            }),
            None => None,
        };
        self.publish_one_with_post_confirmation_welcomes(
            message,
            continuation,
            application_message,
            output,
            queue,
            context,
        )
        .await
    }

    pub(super) async fn publish_one_with_post_confirmation_welcomes(
        &mut self,
        message: TransportMessage,
        continuation: Option<PendingFanoutContinuation>,
        application_message: Option<OutboundApplicationMessage>,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
        context: Option<AuditEventContext>,
    ) -> AccountResult<PublishStatus> {
        let stage_started = application_message.as_ref().map(|_| Instant::now());
        let pending = continuation.as_ref().map(|next| next.pending);
        if matches!(message.envelope, TransportEnvelope::GroupMessage { .. }) || pending.is_some() {
            let target = match self.routing.publish_target(&message) {
                Ok(target) => target,
                Err(error) => {
                    output.failures.push(PublishFailure {
                        oversized: None,
                        no_usable_relay: false,
                        message_id: message.id,
                        reason: error.to_string(),
                    });
                    self.rollback_unstaged_pending(pending, output, queue)
                        .await?;
                    return Ok(PublishStatus::default());
                }
            };
            let (fanout, pre_marked_due) = match self.stage_outbound_fanout(
                message,
                target,
                continuation,
                application_message,
            ) {
                Ok(staged) => staged,
                Err(error) => {
                    self.rollback_unstaged_pending(pending, output, queue)
                        .await?;
                    return Err(error);
                }
            };
            if let Some(started) = stage_started {
                // Sum only local application-message preparation, before relay I/O.
                output.local_accept_duration =
                    Some(output.local_accept_duration.unwrap_or_default() + started.elapsed());
            }
            Box::pin(self.drive_outbound_fanout_inner(
                fanout,
                output,
                queue,
                context,
                RollbackPass::Staging,
                pre_marked_due,
            ))
            .await
        } else {
            self.publish_legacy_one(message, output, context).await
        }
    }

    fn stage_outbound_fanout(
        &mut self,
        message: TransportMessage,
        target: TransportPublishTarget,
        continuation: Option<PendingFanoutContinuation>,
        application_message: Option<OutboundApplicationMessage>,
    ) -> AccountResult<(OutboundFanout, Option<Vec<usize>>)> {
        let (pending, pending_kind, post_confirmation_welcomes, bind) = match continuation {
            Some(continuation) => (
                Some(continuation.pending),
                Some(continuation.kind),
                continuation.post_confirmation_welcomes,
                continuation.bind,
            ),
            None => (None, None, Vec::new(), CommitWelcomeSeals::default()),
        };
        let required_acks = self.routing.required_acks(&target);
        let pending_group_id = pending
            .map(|id| self.session.pending_group_id(id))
            .transpose()?;
        let pending_origin_message_id = if pending_kind == Some(FanoutPendingKind::CreateGroup) {
            None
        } else {
            pending
                .map(|id| self.session.pending_origin_message_id(id))
                .transpose()?
        };
        let mut fanout = OutboundFanout::stage_with_post_confirmation_welcomes(
            TransportPublishRequest {
                account_id: self.session.self_id(),
                message,
                target,
                required_acks,
            },
            pending,
            pending_group_id,
            self.wall_clock.now_ms(),
            pending_origin_message_id,
            pending_kind,
            post_confirmation_welcomes,
        )?;
        // A drained commit names its queued intent in the same record, so
        // a restart still retires the intent with the commit (mdk#2332).
        // So does a drained application message or proposal: its intent
        // retires when the event resolves, on whichever pass that is, and
        // no drain prepares the intent again meanwhile.
        let drained_intent = match pending {
            Some(pending) => self.session.drained_queued_intent_id(pending),
            None => self
                .session
                .regenerated_queued_intent_id(fanout.message_id()),
        };
        if let Some(intent_id) = drained_intent {
            fanout.set_queued_intent(intent_id)?;
        }
        // A host's direct change is named on the same record, so a
        // rollback after this call returns is recorded (mdk#2332).
        if let Some(intent_kind) =
            pending.and_then(|pending| self.session.host_change_kind(pending))
        {
            fanout.set_host_change(intent_kind)?;
        }
        if let Some(application_message) = application_message {
            fanout.set_application_message(application_message)?;
        }
        // Non-commits (e.g. application messages) do not run per-relay
        // size checks and start sending immediately after freezing, so mark
        // their initial due targets `Attempting` before the first durable
        // write to avoid an immediate back-to-back rewrite of the same row.
        // A message that gives way is not marked here, because it may not be
        // sent now.
        let mut pre_marked_due: Option<Vec<usize>> = None;
        if bind.sealed.is_empty()
            && pending.is_none()
            && !is_group_commit(&fanout)
            && !fanout.gives_way()
        {
            let now_ms = self.wall_clock.now_ms();
            if !is_secondary_retention_expired(&fanout, now_ms)
                && !is_secondary_retention_eligible(&fanout)
            {
                let due = due_fanout_targets(&fanout, now_ms)
                    .filter(|&index| {
                        !self.outbound_fanout_target_detached(fanout.message_id(), index)
                    })
                    .collect::<Vec<_>>();
                if !due.is_empty() {
                    for &index in &due {
                        fanout.mark_attempt_started_at(index, now_ms)?;
                    }
                    pre_marked_due = Some(due);
                }
            }
        }
        // The first fanout write binds its sealed Welcomes and records
        // their delivery ledger rows in the same transaction, so a restart
        // finds both or neither.
        if bind.sealed.is_empty() {
            self.session.put_outbound_fanout(&fanout)?;
        } else {
            let welcome_ids = bind
                .sealed
                .iter()
                .map(|seal| seal.message.id.clone())
                .collect::<Vec<_>>();
            let records = self.with_session_tx(|this| {
                this.session
                    .bind_sealed_welcomes(&bind.sealed, Some(&fanout))?;
                Ok(this.insert_new_welcome_delivery_records(&welcome_ids))
            })?;
            for record in &records {
                self.queue_welcome_delivery_change(record);
            }
        }
        if let Some(pending) = pending {
            self.forget_sealing_commit(pending);
        }
        // Welcomes of a create or commit first reach the runtime here,
        // once their sealed rows exist.
        if !bind.sealed.is_empty() {
            self.note_retained_welcomes_already_recorded(
                bind.sealed.iter().map(|seal| &seal.message),
                Some(&bind.audited),
            );
        }
        Ok((fanout, pre_marked_due))
    }

    pub(super) async fn rollback_unstaged_pending(
        &mut self,
        pending: Option<PendingStateRef>,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
    ) -> AccountResult<()> {
        if let Some(pending) = pending {
            let rollback = self.session.publish_failed(pending).await;
            self.finish_unstaged_rollback(pending, &rollback);
            let effects = rollback?;
            output
                .pending
                .push(PendingResolution::RolledBack { pending });
            output.absorb_session_effects(effects, queue);
        }
        Ok(())
    }

    /// Note the commit before asking the signer. A seal does not transfer
    /// ownership: a later size check or a rollback can still wait before the
    /// commit has a fanout.
    pub(super) async fn seal_commit_welcomes(
        &mut self,
        pending: PendingStateRef,
        welcomes: &[OutboundWelcome],
    ) -> Result<Vec<SealedWelcome>, cgka_traits::error::PeelerError> {
        if !welcomes.is_empty() {
            self.note_sealing_commit(pending);
        }
        let adapter = &self.adapter;
        let routing = &self.routing;
        self.session
            .seal_welcomes_with_pow(welcomes, |recipient| {
                welcome_pow::target_welcome_pow_difficulty(adapter, routing, recipient)
            })
            .await
    }

    pub(super) fn note_sealing_commit(&mut self, pending: PendingStateRef) {
        if !self.sealing_commits.contains(&pending) {
            self.sealing_commits.push(pending);
        }
    }

    /// Drop the note [`Self::seal_commit_welcomes`] keeps for `pending`.
    pub(super) fn forget_sealing_commit(&mut self, pending: PendingStateRef) {
        self.sealing_commits.retain(|noted| *noted != pending);
    }

    pub(super) fn finish_unstaged_rollback(
        &mut self,
        pending: PendingStateRef,
        rollback: &SessionResult<SessionEffects>,
    ) {
        if rollback.is_ok()
            || rollback
                .as_ref()
                .is_err_and(|error| matches!(error.as_engine_error(), EngineError::UnknownPending))
        {
            self.forget_sealing_commit(pending);
            self.prepared_welcome_seals.remove(&pending);
            if let Some(QueuedSealRefusal::RatchetTreeUploadRefused { intent_id }) =
                self.queued_seal_refusals.remove(&pending)
            {
                self.clear_queued_ratchet_tree_upload_backoff(&intent_id);
            }
        }
    }

    pub(super) async fn rollback_sealing_commit(
        &mut self,
        pending: PendingStateRef,
    ) -> SessionResult<SessionEffects> {
        let rollback = match self.queued_seal_refusals.get(&pending) {
            Some(QueuedSealRefusal::TooLarge {
                refusal,
                welcome_ids,
            }) => {
                let unretired = self.unretired_welcomes(welcome_ids.iter().cloned());
                let oversized = refusal.oversized;
                let rollback = refuse_too_large(
                    &mut self.session,
                    pending,
                    None,
                    oversized,
                    RollbackPass::Staging,
                )
                .await;
                let retired = self.retired_welcomes(unretired);
                if !retired.is_empty() {
                    let Some(QueuedSealRefusal::TooLarge {
                        refusal,
                        welcome_ids,
                    }) = self.queued_seal_refusals.remove(&pending)
                    else {
                        unreachable!("known TooLarge refusal");
                    };
                    self.record_v5_welcomes_refused(&retired, &refusal);
                    self.queued_seal_refusals.insert(
                        pending,
                        QueuedSealRefusal::TooLarge {
                            refusal,
                            welcome_ids,
                        },
                    );
                }
                rollback
            }
            Some(QueuedSealRefusal::RatchetTreeUploadRefused { .. }) => {
                self.session
                    .publish_failed_ratchet_tree_upload_refused(pending)
                    .await
            }
            None => self.session.publish_failed(pending).await,
        };
        self.finish_unstaged_rollback(pending, &rollback);
        rollback
    }

    /// Roll back commits whose call dropped before handing them off. A
    /// failed or canceled rollback stays owed until the engine no longer
    /// holds the commit.
    pub(super) async fn settle_dropped_seals(&mut self, batch: &mut SealRollbackBatch) {
        for pending in self.sealing_commits.clone() {
            match self.rollback_sealing_commit(pending).await {
                Ok(effects) => {
                    self.note_ratchet_tree_custody_changed();
                    batch
                        .output
                        .pending
                        .push(PendingResolution::RolledBack { pending });
                    batch
                        .output
                        .absorb_session_effects(effects, &mut batch.queue);
                }
                Err(error) if matches!(error.as_engine_error(), EngineError::UnknownPending) => {}
                Err(error) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "settle_dropped_seals",
                        error_kind = error.as_engine_error().privacy_safe_kind(),
                        "dropped-seal rollback failed; retried next pass"
                    );
                }
            }
        }
    }

    /// Drive one frozen fanout's pass. `pass` says whether it runs inside the
    /// call that staged it, which returns a rollback to its caller, or later,
    /// when a rollback of a host's change is recorded instead (mdk#2332).
    pub(super) async fn drive_outbound_fanout(
        &mut self,
        fanout: OutboundFanout,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
        context: Option<AuditEventContext>,
        pass: RollbackPass,
    ) -> AccountResult<PublishStatus> {
        self.drive_outbound_fanout_inner(fanout, output, queue, context, pass, None)
            .await
    }

    async fn drive_outbound_fanout_inner(
        &mut self,
        mut fanout: OutboundFanout,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
        mut context: Option<AuditEventContext>,
        pass: RollbackPass,
        pre_marked_due: Option<Vec<usize>>,
    ) -> AccountResult<PublishStatus> {
        // Durable application identity connects first publication and exact
        // retries to the same logical send, including after process restart.
        if let Some(application) = fanout.application_message() {
            context.get_or_insert_with(Default::default).operation_id =
                Some(marmot_forensics::application_send_operation_id(
                    application.group_id.as_slice(),
                    &application.app_event_id,
                ));
        }
        // A confirmed commit stored with an exposed target a size refusal
        // already answered, by a release before this rule, ends that target
        // before any retry is chosen (mdk#2333). Confirmation does the same.
        if fanout.end_size_refused_targets() {
            self.session.put_outbound_fanout(&fanout)?;
        }
        let mut fanout_retired_on_confirm = self
            .resolve_outbound_fanout_mls(
                &mut fanout,
                output,
                queue,
                context.clone(),
                pass,
                MlsSettlementPoint::BeforeSend,
            )
            .await?;
        let now_ms = self.wall_clock.now_ms();
        if self
            .read_back_pending_commit(&mut fanout, now_ms, context.clone())
            .await?
        {
            fanout_retired_on_confirm |= self
                .resolve_outbound_fanout_mls(
                    &mut fanout,
                    output,
                    queue,
                    context.clone(),
                    pass,
                    MlsSettlementPoint::AfterReadBack,
                )
                .await?;
        }
        // Bounded retention TTL for secondary catch-up relays on already-confirmed
        // commits and already-accepted application messages. NEVER runs for
        // unconfirmed (`Pending`) commits or targets owned by an in-flight
        // detached tail.
        if is_secondary_retention_expired(&fanout, now_ms) {
            let expirable = fanout
                .outstanding_target_indexes()
                .into_iter()
                .filter(|&index| !self.outbound_fanout_target_detached(fanout.message_id(), index))
                .collect::<Vec<_>>();
            if !expirable.is_empty() && fanout.abandon_secondary_targets(&expirable)? > 0 {
                self.session.put_outbound_fanout(&fanout)?;
            }
        }
        let relay_wait_yield = (fanout.gives_way() || is_secondary_retention_eligible(&fanout))
            .then(|| self.relay_wait_yield())
            .flatten();
        let yield_before_attempt = relay_wait_yield
            .as_ref()
            .is_some_and(|signal| signal.clone().now_or_never().is_some());
        let expired_unexposed_sibling_recovery =
            self.unexposed_sibling_recovery_commit_expired(&fanout)?;
        let due = if yield_before_attempt || expired_unexposed_sibling_recovery {
            Vec::new()
        } else {
            due_fanout_targets(&fanout, now_ms)
                .filter(|&index| !self.outbound_fanout_target_detached(fanout.message_id(), index))
                .collect::<Vec<_>>()
        };
        let attempted_any = !due.is_empty();
        if !due.is_empty() {
            // A commit too large for a relay is refused there before that
            // target is marked, so the refusal leaves no attempt that might
            // have left. A target already left `Attempting` by an interrupted
            // attempt is not exempt: the refusal ends it possibly exposed
            // (mdk#2332). Each target is checked on its own and sent once its
            // check passes, so a slow check, such as a connection probe to a
            // relay of unknown limit, holds back no other target's send.
            let commit = is_group_commit(&fanout);
            let mut pass_failed = Vec::new();
            let due_relay_urls = due
                .iter()
                .map(|&index| Ok(fanout_endpoint(&fanout, index)?.0.clone()))
                .collect::<AccountResult<Vec<_>>>()?;
            if !commit {
                let mut marked_any = false;
                let attempt_started_ms = self.wall_clock.now_ms();
                for &index in &due {
                    let already_marked = pre_marked_due
                        .as_ref()
                        .is_some_and(|marked| marked.contains(&index));
                    if !already_marked {
                        fanout.mark_attempt_started_at(index, attempt_started_ms)?;
                        marked_any = true;
                    }
                }
                if marked_any {
                    self.session.put_outbound_fanout(&fanout)?;
                }
            }
            // Every pass is audited, including secondary retries after the
            // first acknowledgement confirmed the pending MLS state (mdk#2255).
            self.record_audit_event(
                fanout.group_id(),
                context.clone(),
                AuditEventKind::PublishAttempt {
                    msg_id: hex::encode(fanout.message_id().as_slice()),
                    artifact_kind: None,
                    target_kind: "frozen_group_fanout".into(),
                    relay_url: None,
                    relay_urls: due_relay_urls,
                    required_acks: fanout.request().required_acks as u64,
                    transport: Some(publish_wire_metadata(&fanout.request().message)),
                },
            );

            // Publish every outstanding endpoint concurrently as
            // single-endpoint requests with `required_acks: 1`, the same
            // per-endpoint contract the old sequential loop used. A
            // multi-endpoint batch cannot be used here: the adapter treats an
            // unmet `required_acks` as a whole-call error that discards the
            // successful receipts, so an ordinary partial acceptance would
            // read as "every endpoint failed" and roll back a commit that
            // already reached a relay. Per-endpoint requests keep each
            // endpoint's outcome independent while removing the
            // one-awaited-ack-at-a-time serialization.
            let account_id = fanout.request().account_id.clone();
            let message = fanout.request().message.clone();
            let target = fanout.request().target.clone();
            let mut accepted = fanout.outcome().accepted_targets;
            let ack_goal = fanout.request().required_acks.max(1);
            // An already-met quorum alone must not cancel every retry. Only
            // explicit foreground pressure may interrupt this secondary tail.
            let finish_retries = accepted >= ack_goal;
            let mut pass_accepted = Vec::new();
            let detached_adapter = self.detached_fanout_tails_adapter.clone();
            let adapter = &self.adapter;
            // A commit's target is first checked for size, then, once marked,
            // sent; any other target is sent at once, marked above. When
            // detached tails are enabled, sends capture an `Arc<dyn TransportAdapter>`
            // so in-flight secondary relays can be moved into a detached tail
            // once quorum is met without cancelling their sockets.
            let make_check = |endpoint: TransportEndpoint| -> SizeCheckFuture<'_> {
                let message = message.clone();
                let target = publish_target_with_endpoints(&target, vec![endpoint]);
                async move {
                    adapter
                        .commit_size_refusals(&message, &target)
                        .await
                        .into_iter()
                        .find(|failure| target.endpoints().contains(&failure.endpoint))
                }
                .boxed()
            };
            let make_send = |endpoint: TransportEndpoint| -> OutboundPublishFuture<'_> {
                let attempt = TransportPublishRequest {
                    account_id: account_id.clone(),
                    message: message.clone(),
                    target: publish_target_with_endpoints(&target, vec![endpoint]),
                    required_acks: 1,
                };
                if let Some(detached_adapter) = detached_adapter.as_ref() {
                    let detached_adapter = Arc::clone(detached_adapter);
                    OutboundPublishFuture::Detached(
                        async move {
                            publish_fanout_attempt(&*detached_adapter, attempt, commit).await
                        }
                        .boxed(),
                    )
                } else {
                    OutboundPublishFuture::Borrowed(
                        async move { publish_fanout_attempt(adapter, attempt, commit).await }
                            .boxed(),
                    )
                }
            };
            let mut checking: Vec<(usize, SizeCheckFuture<'_>)> = Vec::new();
            let mut sending: Vec<(usize, OutboundPublishFuture<'_>)> = Vec::new();
            for &index in &due {
                let endpoint = fanout_endpoint(&fanout, index)?.clone();
                if commit {
                    checking.push((index, make_check(endpoint)));
                } else {
                    sending.push((index, make_send(endpoint)));
                }
            }
            let mut ready: VecDeque<FanoutStep> = VecDeque::new();
            let mut pending_sends: Vec<(usize, OutboundPublishFuture<'_>)> = Vec::new();
            let mut fanout_dirty = false;
            let mut observed_at_ms: Option<u64> = None;
            let mut deferred_observed_at_ms: Option<u64> = None;
            loop {
                if ready.is_empty() {
                    // Drain immediately ready receipts after reaching quorum, but
                    // do not hold confirmation or Welcomes behind a stalled relay.
                    // Unfinished attempts either detach into a background tail (when
                    // enabled and quorum is met) or stay durable for exact-event retry.
                    let quorum_exit = if accepted >= ack_goal && !finish_retries {
                        drain_ready_sending_now(&mut sending, &mut ready);
                        ready.is_empty()
                    } else {
                        false
                    };
                    let drained_all = ready.is_empty()
                        && checking.is_empty()
                        && sending.is_empty()
                        && pending_sends.is_empty();
                    let exiting = quorum_exit || drained_all;
                    if fanout_dirty || observed_at_ms.is_some() {
                        // When every target finished and confirmation will
                        // immediately delete this settled commit fanout in the
                        // confirm transaction, skip the throwaway intermediate
                        // `put_observed_outbound_fanout` commit (keeping a
                        // fallback write if confirm returns an error).
                        let defer_to_confirm = exiting
                            && checking.is_empty()
                            && sending.is_empty()
                            && pending_sends.is_empty()
                            && matches!(
                                mls_settlement(&fanout, MlsSettlementPoint::PassFinished),
                                MlsSettlement::Confirm(_)
                            )
                            && can_retire_fanout_on_confirm(&fanout);
                        if defer_to_confirm {
                            deferred_observed_at_ms = observed_at_ms.take();
                            fanout_dirty = false;
                        } else if let Some(ts) = observed_at_ms.take() {
                            self.session.put_observed_outbound_fanout(&mut fanout, ts)?;
                            fanout_dirty = false;
                        } else if fanout_dirty {
                            self.session.put_outbound_fanout(&fanout)?;
                            fanout_dirty = false;
                        }
                    }
                    if !pending_sends.is_empty() {
                        sending.append(&mut pending_sends);
                    }
                    if exiting {
                        break;
                    }
                    if ready.is_empty() {
                        if let Some(signal) = &relay_wait_yield {
                            // Only relay futures are yielded/cancelled. No engine
                            // transaction or confirmation future is dropped, and
                            // ready receipts win ties.
                            let yielded = {
                                let polled =
                                    poll_fanout_steps(&mut checking, &mut sending, &mut ready)
                                        .fuse();
                                let requested = signal.clone().fuse();
                                futures::pin_mut!(polled, requested);
                                futures::select_biased! {
                                    () = polled => false,
                                    () = requested => true,
                                }
                            };
                            if yielded {
                                drain_ready_sending_now(&mut sending, &mut ready);
                                if ready.is_empty() {
                                    break;
                                }
                            }
                        } else {
                            poll_fanout_steps(&mut checking, &mut sending, &mut ready).await;
                        }
                    }
                }
                let Some(step) = ready.pop_front() else {
                    break;
                };
                match step {
                    FanoutStep::Checked {
                        index,
                        refusal: Some(failure),
                    } => {
                        pass_failed.push(PublishRelayFailure {
                            relay_url: failure.endpoint.0.clone(),
                            reason: failure.reason.clone(),
                        });
                        fanout.record_refusal_before_attempt(
                            index,
                            failure,
                            self.wall_clock.now_ms(),
                        )?;
                        fanout_dirty = true;
                    }
                    FanoutStep::Checked {
                        index,
                        refusal: None,
                    } => {
                        // `marmot#574`: if `Lifetime.not_after` passed while
                        // awaiting relay size checks on an unexposed
                        // sibling-recovery Commit, stop before marking the
                        // first attempt so `abandon_unsent_pending_commit`
                        // atomically rolls back the Commit and condemns any
                        // external blob without contacting any relay.
                        if self.unexposed_sibling_recovery_commit_expired(&fanout)? {
                            checking.clear();
                            ready.clear();
                            pending_sends.clear();
                            break;
                        }
                        // Past quorum, a send started now would be cancelled or
                        // immediately detached before finishing; the target stays
                        // unmarked for the next pass. The attempt is dated now,
                        // not when the pass began: a slow check must not move the
                        // commit's first attempt, and with it the read-back bound,
                        // earlier (mdk#2332).
                        if accepted < ack_goal || finish_retries {
                            let endpoint = fanout_endpoint(&fanout, index)?.clone();
                            fanout.mark_attempt_started_at(index, self.wall_clock.now_ms())?;
                            fanout_dirty = true;
                            pending_sends.push((index, make_send(endpoint)));
                        }
                    }
                    FanoutStep::Sent { index, result } => {
                        let endpoint = fanout_endpoint(&fanout, index)?.clone();
                        let relay_url = endpoint.0.clone();
                        let now_ms = self.wall_clock.now_ms();
                        let (newly_accepted, failure) = apply_outbound_fanout_target_result(
                            &mut fanout,
                            index,
                            endpoint,
                            result,
                            now_ms,
                        )?;
                        accepted += usize::from(newly_accepted);
                        match failure {
                            Some(failure) => pass_failed.push(failure),
                            None => pass_accepted.push(relay_url),
                        }
                        observed_at_ms = Some(now_ms);
                    }
                }
            }
            let had_pending_work = !checking.is_empty() || !sending.is_empty();
            // Still-pending size checks were never marked Attempting in this pass.
            drop(checking);
            drop(pending_sends);
            let mut detached_sending: Vec<(usize, DetachedPublishFuture)> = Vec::new();
            if !sending.is_empty() && accepted >= ack_goal && detached_adapter.is_some() {
                detached_sending = sending
                    .into_iter()
                    .filter_map(|(index, future)| {
                        future
                            .into_detached()
                            .map(|detached| (index, spawn_detached_publish(detached)))
                    })
                    .collect();
            } else {
                drop(sending);
            }

            if had_pending_work {
                // Any due target still `Attempting` that was not handed off to a
                // detached tail had its in-flight publish cancelled and may have
                // reached a relay. Back off its exact-event retry instead of
                // immediately blocking the worker again.
                let mut recorded_cancelled = false;
                let cancelled_at_ms = self.wall_clock.now_ms();
                for &index in &due {
                    let handed_off = detached_sending
                        .iter()
                        .any(|(detached_index, _)| *detached_index == index);
                    if !handed_off
                        && fanout.target_status(index)
                            == Some(cgka_traits::FanoutTargetStatus::Attempting)
                    {
                        let failure =
                            ambiguous_endpoint_failure(fanout_endpoint(&fanout, index)?.clone());
                        pass_failed.push(PublishRelayFailure {
                            relay_url: failure.endpoint.0.clone(),
                            reason: failure.reason.clone(),
                        });
                        fanout.record_target_failure_at(index, failure, cancelled_at_ms)?;
                        recorded_cancelled = true;
                    }
                }
                if recorded_cancelled {
                    self.session.put_outbound_fanout(&fanout)?;
                }
            }
            let report = frozen_fanout_report(&fanout);
            // Record this artifact before confirmation releases any frozen
            // Welcome continuations, preserving transport chronology in the
            // returned effects while keeping the MLS edge atomic below.
            self.record_audit_event(
                fanout.group_id(),
                context.clone(),
                AuditEventKind::PublishOutcome {
                    msg_id: hex::encode(report.message_id.as_slice()),
                    artifact_kind: None,
                    target_kind: "frozen_group_fanout".into(),
                    relay_url: None,
                    accepted_relay_urls: pass_accepted,
                    failed_relays: pass_failed,
                    required_acks: report.required_acks as u64,
                    met_required_acks: report.met_required_acks(),
                    transport: Some(publish_wire_metadata(&fanout.request().message)),
                    event_age_secs: publish_event_age_secs(
                        &fanout.request().message,
                        self.wall_clock.now(),
                    ),
                },
            );
            output.reports.push(report);
            let resolve_result = self
                .resolve_outbound_fanout_mls(
                    &mut fanout,
                    output,
                    queue,
                    context.clone(),
                    pass,
                    MlsSettlementPoint::PassFinished,
                )
                .await;
            // Only detach remaining secondary sends once MLS is no longer
            // pending (matching OutboundFanout.tla::DetachedOnlyAfterQuorum).
            // If MLS resolution failed or stayed Pending, drop the in-flight
            // futures and record ambiguous failures so those targets enter
            // backoff rather than staying immediately due as `Attempting`.
            if !detached_sending.is_empty() {
                if resolve_result.is_ok()
                    && !matches!(fanout.mls_state(), FanoutMlsState::Pending(_))
                {
                    let in_flight = detached_sending
                        .into_iter()
                        .filter_map(|(index, future)| {
                            if fanout.target_status(index)
                                != Some(cgka_traits::FanoutTargetStatus::Attempting)
                            {
                                return None;
                            }
                            let endpoint = fanout.target_endpoint(index).cloned()?;
                            Some(DetachedFanoutTarget {
                                index,
                                endpoint,
                                held_attempt: fanout.take_held_attempt(index),
                                future,
                            })
                        })
                        .collect::<Vec<_>>();
                    if !in_flight.is_empty() {
                        self.queue_detached_outbound_fanout_tail(PreparedOutboundFanoutTail::new(
                            fanout.message_id().clone(),
                            fanout.group_id().cloned(),
                            context.clone(),
                            in_flight,
                        ));
                    }
                } else {
                    let dropped_indices: Vec<usize> =
                        detached_sending.iter().map(|(index, _)| *index).collect();
                    drop(detached_sending);
                    let dropped_at_ms = self.wall_clock.now_ms();
                    let mut recorded_dropped = false;
                    for index in dropped_indices {
                        if fanout.target_status(index)
                            == Some(cgka_traits::FanoutTargetStatus::Attempting)
                        {
                            let Some(endpoint) = fanout.target_endpoint(index).cloned() else {
                                continue;
                            };
                            let failure = ambiguous_endpoint_failure(endpoint);
                            if fanout
                                .record_target_failure_at(index, failure, dropped_at_ms)
                                .is_ok()
                            {
                                recorded_dropped = true;
                            }
                        }
                    }
                    if recorded_dropped {
                        let _ = self.session.put_outbound_fanout(&fanout);
                    }
                }
            }
            if resolve_result.is_err()
                && let Some(observed_at_ms) = deferred_observed_at_ms
            {
                let _ = self
                    .session
                    .put_observed_outbound_fanout(&mut fanout, observed_at_ms);
            }
            fanout_retired_on_confirm |= resolve_result?;
        }
        boxed(|| {
            self.abandon_unsent_pending_commit(&mut fanout, output, queue, context.clone(), pass)
        })
        .await?;

        let report = frozen_fanout_report(&fanout);
        let fanout_outcome = fanout.outcome();
        let possible_ambiguous_exposure = fanout.possible_exposure();
        let status = PublishStatus {
            met_required_acks: report.met_required_acks(),
            accepted_by_any_endpoint: report.accepted_count() > 0,
            possible_ambiguous_exposure,
            retry_deferred: fanout_outcome.outstanding_targets > 0,
            terminal_failure: report.accepted_count() == 0
                && fanout_outcome.outstanding_targets == 0,
            withdrawn: false,
            awaits_commit: false,
        };
        let publish_failure_reason =
            if fanout_outcome.outstanding_targets > 0 && !status.met_required_acks {
                output.unresolved_publishes.push(UnresolvedPublish {
                    message_id: report.message_id.clone(),
                    reason: if possible_ambiguous_exposure {
                        UnresolvedPublishReason::AcknowledgementUnknown
                    } else {
                        UnresolvedPublishReason::RetryableUnavailable
                    },
                });
                None
            } else if !status.met_required_acks {
                let reason = "insufficient publish acknowledgements".to_owned();
                let limits = self.adapter.event_size_limits();
                output.failures.push(PublishFailure {
                    oversized: OversizedEvent::of_fanout(&fanout, limits.as_ref()),
                    no_usable_relay: has_no_usable_relay(&fanout),
                    message_id: report.message_id.clone(),
                    reason: reason.clone(),
                });
                Some(reason)
            } else {
                None
            };
        if matches!(
            fanout.request().message.envelope,
            TransportEnvelope::Welcome { .. }
        ) {
            if status.met_required_acks {
                self.mark_welcome_delivered_best_effort(fanout.message_id());
            } else if attempted_any
                && matches!(fanout.mls_state(), FanoutMlsState::Confirmed)
                && !self.welcome_past_deadline_now(fanout.message_id())
                && let Some(recipient) = welcome_recipient(&fanout.request().message)
            {
                let limits = self.adapter.event_size_limits();
                output.welcome_failures.push(WelcomeDeliveryFailure {
                    size_class: OversizedEvent::of_fanout(&fanout, limits.as_ref())
                        .map(|cause| cause.size_class),
                    message_id: fanout.message_id().clone(),
                    recipient,
                    group_id: fanout.group_id().cloned(),
                    reason: publish_failure_reason
                        .clone()
                        .unwrap_or_else(|| "welcome publish failed".into()),
                });
            }
        }
        if status.accepted_by_any_endpoint {
            self.record_published_application_fanout(&fanout, output);
        } else if let Some(reason) = publish_failure_reason {
            record_failed_application_fanout(&fanout, reason, output);
        } else if let Some(application) = fanout.application_message()
            && status.retry_deferred
        {
            output
                .unresolved_app_messages
                .push(UnresolvedApplicationMessage {
                    group_id: application.group_id.clone(),
                    app_event_id: application.app_event_id.clone(),
                    message_id: report.message_id.clone(),
                    reason: if possible_ambiguous_exposure {
                        UnresolvedPublishReason::AcknowledgementUnknown
                    } else {
                        UnresolvedPublishReason::RetryableUnavailable
                    },
                });
        }
        let has_unreserved_outstanding = fanout
            .outstanding_target_indexes()
            .into_iter()
            .any(|index| !self.outbound_fanout_target_detached(fanout.message_id(), index));
        if has_unreserved_outstanding
            && let Some(group_id) = fanout.group_id()
            && !output.pending_convergence.contains(group_id)
        {
            // The exact event is already durable, but the app worker still
            // needs a scheduling edge that survives the current command. It
            // will query the stored fanout before arming and retry these same
            // bytes when the per-target delay expires.
            output.pending_convergence.push(group_id.clone());
        }
        output.fanout.push(fanout_outcome.clone());
        if !fanout_retired_on_confirm {
            self.retire_outbound_fanout_if_settled(&fanout, &fanout_outcome);
        }
        Ok(status)
    }

    /// Read a pending commit back from each relay that may hold it and whose
    /// retry is due, once the commit's first send attempt is
    /// [`PENDING_COMMIT_READ_BACK_AFTER_MS`] old (mdk#2332). A relay that
    /// returns the exact event holds it, so it acknowledges the commit by
    /// read-back. Any other answer changes nothing: the relay is resent to as
    /// before, and nothing rolls back. Returns whether it saved a new acceptance.
    ///
    /// The caller checks the quorum gate against the updated fanout.
    ///
    /// The first read while no relay has acknowledged the commit, the state
    /// [`PendingCommitState::Stuck`] reports, audits that it went stuck
    /// (mdk#3460). That is recorded on the stored fanout before the read is
    /// sent, so a restart does not audit it again. Below a goal of more than
    /// one acknowledgement, a commit some relay acknowledged is not stuck.
    async fn read_back_pending_commit(
        &mut self,
        fanout: &mut OutboundFanout,
        now_ms: u64,
        context: Option<AuditEventContext>,
    ) -> AccountResult<bool> {
        if !is_group_commit(fanout)
            || !matches!(fanout.mls_state(), FanoutMlsState::Pending(_))
            || fanout.first_attempt_at_ms().is_none_or(|first| {
                now_ms.saturating_sub(first) < PENDING_COMMIT_READ_BACK_AFTER_MS
            })
        {
            return Ok(false);
        }
        let read = due_fanout_targets(fanout, now_ms)
            .filter(|&index| fanout.target_may_hold_event(index))
            .collect::<Vec<_>>();
        if read.is_empty() {
            return Ok(false);
        }
        if fanout.outcome().accepted_targets == 0 && fanout.record_stuck(now_ms) {
            self.session.put_outbound_fanout(fanout)?;
            self.record_pending_commit_change(fanout, context, PendingCommitChange::Stuck, now_ms);
        }
        let read_endpoints = read
            .iter()
            .map(|&index| fanout_endpoint(fanout, index).cloned())
            .collect::<AccountResult<Vec<_>>>()?;
        let answers = self
            .adapter
            .read_back(
                &fanout.request().account_id,
                &fanout.request().message,
                &read_endpoints,
            )
            .await;
        let mut found = 0_usize;
        for (&index, answer) in read.iter().zip(answers) {
            if answer == TransportReadBack::Found
                && fanout.acknowledge_target(index, FanoutAcknowledgement::ReadBack)?
            {
                found += 1;
            }
        }
        tracing::debug!(
            target: TRACE_TARGET,
            method = "read_back_pending_commit",
            read = read.len(),
            found,
            "read a pending commit back"
        );
        if found == 0 {
            return Ok(false);
        }
        // The acceptance is observed when the read answered.
        self.session
            .put_observed_outbound_fanout(fanout, self.wall_clock.now_ms())?;
        Ok(true)
    }

    /// Whether `fanout` is an unexposed (`accepted_targets == 0 && !possible_exposure`)
    /// pending sibling-recovery Commit whose `Lifetime.not_after` (`deliver_until`)
    /// has already passed (`marmot#574`).
    fn unexposed_sibling_recovery_commit_expired(
        &self,
        fanout: &OutboundFanout,
    ) -> AccountResult<bool> {
        if !is_group_commit(fanout)
            || fanout.outcome().accepted_targets > 0
            || fanout.possible_exposure()
        {
            return Ok(false);
        }
        let Some(group_id) = fanout.group_id() else {
            return Ok(false);
        };
        if fanout.pending_ref().is_none() {
            return Ok(false);
        }
        let commit_id = fanout
            .pending_origin_message_id()
            .unwrap_or_else(|| fanout.message_id());
        Ok(self.session.staged_sibling_recovery_welcome_expired(
            group_id,
            commit_id,
            self.wall_clock.now(),
        )?)
    }

    /// Give up a pending commit that reached no relay (mdk#2332). Past the
    /// bound, when no target accepted the commit, none may hold it
    /// ([`OutboundFanout::possible_exposure`]) and some are still owed, every
    /// relay refused it, was sent nothing, or was never reached. If one of
    /// them has answered since the bound, the device is online and the relays
    /// it never reached are down: those targets end `Abandoned` and the commit
    /// rolls back, retiring a queued intent as `not_delivered`. An answer is a
    /// definitive refusal of an attempt started since the bound, or, read at
    /// most hourly, any answer to a read of the commit from its relays. A read
    /// only shows that the device is online; whether the commit may roll back
    /// is the exposure record's alone (mdk#1577). A read that returns the
    /// commit confirms it. Offline, nothing changes and the commit waits —
    /// except for an unexposed sibling-recovery Commit whose `Lifetime.not_after`
    /// has passed (`marmot#574`), which rolls back immediately and condemns any
    /// uploaded external ratchet-tree blob even offline.
    pub(super) async fn abandon_unsent_pending_commit(
        &mut self,
        fanout: &mut OutboundFanout,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
        context: Option<AuditEventContext>,
        pass: RollbackPass,
    ) -> AccountResult<()> {
        let now_ms = self.wall_clock.now_ms();
        let targets = fanout.request().target.endpoints().len();
        let pending = if self.unexposed_sibling_recovery_commit_expired(fanout)? {
            let Some(pending) = fanout.pending_ref() else {
                return Ok(());
            };
            pending
        } else {
            match unsent_commit_recovery(fanout, now_ms) {
                UnsentCommitRecovery::Wait => return Ok(()),
                UnsentCommitRecovery::RollBack(pending) => pending,
                UnsentCommitRecovery::ReadForReachability(pending) => {
                    // Record the read before it is sent, so a restart while it is in
                    // flight does not read again within the hour.
                    fanout.record_reachability_read(now_ms);
                    self.session.put_outbound_fanout(fanout)?;
                    let answers = self
                        .adapter
                        .read_back(
                            &fanout.request().account_id,
                            &fanout.request().message,
                            fanout.request().target.endpoints(),
                        )
                        .await;
                    let mut found = 0_usize;
                    let mut answered = 0_usize;
                    for (index, answer) in answers.into_iter().enumerate().take(targets) {
                        match answer {
                            TransportReadBack::Found => {
                                answered += 1;
                                found +=
                                    usize::from(fanout.acknowledge_target(
                                        index,
                                        FanoutAcknowledgement::ReadBack,
                                    )?);
                            }
                            TransportReadBack::NotFound => answered += 1,
                            TransportReadBack::NoAnswer => {}
                        }
                    }
                    tracing::debug!(
                        target: TRACE_TARGET,
                        method = "abandon_unsent_pending_commit",
                        read = targets,
                        answered,
                        found,
                        "read an unsent pending commit back to learn whether the device is online"
                    );
                    if found > 0 {
                        // The acceptance is observed when the read answered.
                        self.session
                            .put_observed_outbound_fanout(fanout, self.wall_clock.now_ms())?;
                        self.resolve_outbound_fanout_mls(
                            fanout,
                            output,
                            queue,
                            context,
                            pass,
                            MlsSettlementPoint::PassFinished,
                        )
                        .await?;
                        return Ok(());
                    }
                    if answered == 0 {
                        return Ok(());
                    }
                    pending
                }
            }
        };
        let mut abandoned = fanout.clone();
        let count = abandoned.abandon_unsent_targets()?;
        let effects =
            give_up_unsent_commit(&mut self.session, pending, &mut abandoned, pass).await?;
        *fanout = abandoned;
        self.record_pending_commit_change(fanout, context, PendingCommitChange::GivenUp, now_ms);
        self.note_ratchet_tree_custody_changed();
        tracing::info!(
            target: TRACE_TARGET,
            method = "abandon_unsent_pending_commit",
            abandoned = count,
            targets,
            "gave up a pending commit that reached no relay"
        );
        output
            .pending
            .push(PendingResolution::RolledBack { pending });
        output.absorb_session_effects(effects, queue);
        Ok(())
    }

    async fn resolve_outbound_fanout_mls(
        &mut self,
        fanout: &mut OutboundFanout,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
        context: Option<AuditEventContext>,
        pass: RollbackPass,
        point: MlsSettlementPoint,
    ) -> AccountResult<bool> {
        let mut retired_on_confirm = false;
        match mls_settlement(fanout, point) {
            MlsSettlement::Confirm(pending) => {
                let retire_now = can_retire_fanout_on_confirm(fanout);
                let effects = self
                    .confirm_published_fanout_retrying(pending, fanout, retire_now)
                    .await?;
                retired_on_confirm = retire_now;
                // A commit no relay's `OK` confirmed is audited once, as it
                // confirms, however a restart split its acknowledgement from
                // this confirmation (mdk#3460).
                if let Some(change) = confirmed_without_ok(fanout) {
                    self.record_pending_commit_change(
                        fanout,
                        context.clone(),
                        change,
                        self.wall_clock.now_ms(),
                    );
                }
                output
                    .pending
                    .push(PendingResolution::Confirmed { pending });
                output.absorb_session_effects(effects, queue);
            }
            MlsSettlement::RollBack(pending) => {
                let limits = self.adapter.event_size_limits();
                let oversized = OversizedEvent::of_fanout(fanout, limits.as_ref());
                // The commit's staged Welcomes, which a host's invite does not
                // carry on the fanout.
                let unretired = oversized
                    .map(|_| self.unretired_welcomes(self.staged_welcomes_of_fanout(fanout)));
                let effects = roll_back_failed_fanout(
                    &mut self.session,
                    pending,
                    fanout,
                    pass,
                    limits.as_ref(),
                )
                .await?;
                if let (Some(oversized), Some(unretired)) = (oversized, unretired) {
                    let retired = self.retired_welcomes(unretired);
                    self.record_v5_welcomes_refused(&retired, &InviteRefusal::from(oversized));
                }
                output
                    .pending
                    .push(PendingResolution::RolledBack { pending });
                output.absorb_session_effects(effects, queue);
            }
            MlsSettlement::Keep => {}
        }
        if fanout.mls_state() != FanoutMlsState::Confirmed {
            return Ok(retired_on_confirm);
        }
        if !fanout.pending_post_confirmation_welcomes().is_empty() {
            let welcomes = fanout.pending_post_confirmation_welcomes().to_vec();
            let group_id = fanout.group_id().cloned();
            self.publish_welcome_fanout(welcomes, group_id, output, context)
                .await?;
            if fanout.mark_post_confirmation_welcomes_released() {
                self.session.put_outbound_fanout(fanout)?;
            }
        } else if fanout.group_id().is_some_and(|gid| {
            self.session
                .ratchet_tree_custody()
                .outbound_blob_for_commit(gid, fanout.message_id())
                .ok()
                .flatten()
                .is_some()
        }) && self.seal_owed_welcomes().await?
        {
            self.drive_watched_welcomes(output).await?;
        }
        Ok(retired_on_confirm)
    }
}

async fn publish_fanout_attempt(
    adapter: &dyn TransportAdapter,
    attempt: TransportPublishRequest,
    commit: bool,
) -> Result<TransportPublishReport, TransportAdapterError> {
    if commit {
        adapter.publish_commit(attempt).await
    } else {
        adapter.publish(attempt).await
    }
}

fn fanout_endpoint(fanout: &OutboundFanout, index: usize) -> AccountResult<&TransportEndpoint> {
    fanout.target_endpoint(index).ok_or_else(|| {
        AccountError::Transport(TransportAdapterError::Other(
            "fanout target index is out of bounds".into(),
        ))
    })
}

/// The group and relay a group relay's copy of an event names. The adapter
/// routes every group copy by its group, so each one names it; a copy from
/// another plane, or with no relay, is none.
fn group_relay_copy(delivery: &TransportDelivery) -> Option<(&GroupId, &TransportEndpoint)> {
    if delivery.source.plane != TransportDeliveryPlane::Group {
        return None;
    }
    Some((
        delivery.group_id_hint.as_ref()?,
        delivery.source.endpoint.as_ref()?,
    ))
}

/// Among `fanouts`, the pending commit whose exact event `delivery` carries,
/// and `endpoint`'s index among its targets, when that target takes an
/// acknowledgement.
fn echo_target_among(
    fanouts: Vec<OutboundFanout>,
    delivery: &TransportDelivery,
    endpoint: &TransportEndpoint,
) -> Option<(OutboundFanout, usize)> {
    fanouts
        .into_iter()
        .find(|fanout| fanout.is_frozen_event(&delivery.message.id))
        .and_then(|fanout| {
            let index = fanout.target_index_of(endpoint)?;
            fanout
                .takes_acknowledgement(index)
                .then_some((fanout, index))
        })
}

/// How one of this device's group commits that just confirmed was
/// acknowledged, when no relay's `OK` is among its acceptances (mdk#3460):
/// by a read-back when one is among them, otherwise by the account's own
/// echo. `None` when a relay's `OK` is among them, which the commit's
/// publish rows show.
fn confirmed_without_ok(fanout: &OutboundFanout) -> Option<PendingCommitChange> {
    if !is_group_commit(fanout) {
        return None;
    }
    let mut accepted = false;
    let mut read_back = false;
    for index in 0..fanout.request().target.endpoints().len() {
        if fanout.target_status(index) != Some(cgka_traits::FanoutTargetStatus::Accepted) {
            continue;
        }
        accepted = true;
        match fanout.target_acknowledgement(index) {
            None => return None,
            Some(FanoutAcknowledgement::ReadBack) => read_back = true,
            Some(FanoutAcknowledgement::Echo) => {}
        }
    }
    accepted.then_some(if read_back {
        PendingCommitChange::ReadBackConfirmed
    } else {
        PendingCommitChange::EchoConfirmed
    })
}

/// Whether `fanout` carries one of this device's group commits, a group
/// evolution or a disband, rather than an application message or a Welcome.
fn is_group_commit(fanout: &OutboundFanout) -> bool {
    matches!(
        fanout.pending_kind(),
        Some(FanoutPendingKind::GroupEvolution | FanoutPendingKind::Disband)
    ) && matches!(
        fanout.request().message.envelope,
        TransportEnvelope::GroupMessage { .. }
    )
}

#[derive(Clone, Copy)]
enum MlsSettlementPoint {
    BeforeSend,
    AfterReadBack,
    PassFinished,
}

enum MlsSettlement {
    Keep,
    Confirm(PendingStateRef),
    RollBack(PendingStateRef),
}

fn mls_settlement(fanout: &OutboundFanout, point: MlsSettlementPoint) -> MlsSettlement {
    let Some(pending) = fanout.pending_ref() else {
        return MlsSettlement::Keep;
    };
    let outcome = fanout.outcome();
    if outcome.accepted_targets > 0 {
        // Do not let a receipt saved mid-pass skip the remaining quorum
        // attempts on restart. A finished pass can merge below quorum.
        let confirm = match point {
            MlsSettlementPoint::BeforeSend => {
                outcome.fanout_complete || fanout_met_quorum(fanout, &outcome)
            }
            MlsSettlementPoint::AfterReadBack => fanout_met_quorum(fanout, &outcome),
            MlsSettlementPoint::PassFinished => true,
        };
        if confirm {
            return MlsSettlement::Confirm(pending);
        }
    } else if outcome.fanout_complete && !fanout.possible_exposure() {
        return MlsSettlement::RollBack(pending);
    }
    MlsSettlement::Keep
}

enum UnsentCommitRecovery {
    Wait,
    ReadForReachability(PendingStateRef),
    RollBack(PendingStateRef),
}

fn unsent_commit_recovery(fanout: &OutboundFanout, now_ms: u64) -> UnsentCommitRecovery {
    let Some(pending) = fanout.pending_ref().filter(|_| is_group_commit(fanout)) else {
        return UnsentCommitRecovery::Wait;
    };
    let Some(bound_at) = fanout
        .first_attempt_at_ms()
        .map(|first| first.saturating_add(PENDING_COMMIT_READ_BACK_AFTER_MS))
        .filter(|&bound| now_ms >= bound)
    else {
        return UnsentCommitRecovery::Wait;
    };
    let outcome = fanout.outcome();
    if outcome.accepted_targets != 0 || outcome.fanout_complete || fanout.possible_exposure() {
        return UnsentCommitRecovery::Wait;
    }
    let refused_since_bound = (0..fanout.request().target.endpoints().len()).any(|index| {
        fanout.target_status(index) == Some(cgka_traits::FanoutTargetStatus::Failed)
            && fanout.target_failure(index).is_some_and(|failure| {
                failure.kind == TransportEndpointFailureKind::TerminalRejected
            })
            && fanout
                .target_last_attempt_at_ms(index)
                .is_some_and(|attempted| attempted >= bound_at)
    });
    if refused_since_bound {
        UnsentCommitRecovery::RollBack(pending)
    } else if fanout.reachability_read_at_ms().is_some_and(|read| {
        now_ms.saturating_sub(read) < PENDING_COMMIT_REACHABILITY_READ_INTERVAL_MS
    }) {
        UnsentCommitRecovery::Wait
    } else {
        UnsentCommitRecovery::ReadForReachability(pending)
    }
}

pub(super) enum FanoutRetirement<'a> {
    Keep,
    AwaitProjection(&'a OutboundApplicationMessage),
    AwaitFailureProjection(&'a OutboundApplicationMessage),
    Retire,
}

fn can_retire_fanout_on_confirm(fanout: &OutboundFanout) -> bool {
    let outcome = fanout.outcome();
    outcome.fanout_complete
        && outcome.accepted_targets > 0
        && outcome.failed_targets == 0
        && fanout.refused_targets().is_empty()
        && fanout.pending_post_confirmation_welcomes().is_empty()
        && fanout.application_message().is_none()
        && !matches!(
            fanout.request().message.envelope,
            TransportEnvelope::Welcome { .. }
        )
}

pub(super) fn fanout_retirement<'a>(
    fanout: &'a OutboundFanout,
    outcome: &OutboundFanoutOutcome,
) -> FanoutRetirement<'a> {
    if !outcome.fanout_complete
        || fanout.pending_ref().is_some()
        || (fanout.mls_state() == FanoutMlsState::Confirmed
            && !fanout.pending_post_confirmation_welcomes().is_empty())
    {
        FanoutRetirement::Keep
    } else if let Some(application) = fanout.application_message() {
        if outcome.accepted_targets > 0 {
            FanoutRetirement::AwaitProjection(application)
        } else if application.await_failure_projection {
            FanoutRetirement::AwaitFailureProjection(application)
        } else {
            FanoutRetirement::Retire
        }
    } else {
        FanoutRetirement::Retire
    }
}

fn fanout_met_quorum(fanout: &OutboundFanout, outcome: &OutboundFanoutOutcome) -> bool {
    outcome.accepted_targets >= fanout.request().required_acks.max(1)
}

pub(super) fn exponential_retry_delay_ms(base_ms: u64, max_ms: u64, attempt_count: u32) -> u64 {
    let shift = attempt_count.saturating_sub(1).min(31);
    base_ms
        .saturating_mul(1_u64.checked_shl(shift).unwrap_or(u64::MAX))
        .min(max_ms)
}

/// Whether `fanout` is eligible for bounded secondary-relay TTL expiration:
/// MLS is no longer `Pending` and quorum (`required_acks.max(1)`) is already
/// met. Unconfirmed (`Pending`) commits NEVER qualify.
fn is_secondary_retention_eligible(fanout: &OutboundFanout) -> bool {
    !matches!(fanout.mls_state(), FanoutMlsState::Pending(_))
        && fanout_met_quorum(fanout, &fanout.outcome())
}

/// When `fanout`'s secondary catch-up relays expire (in Unix milliseconds),
/// measured from first acceptance so a commit that waited offline before
/// confirming still gets the full secondary catch-up window.
fn secondary_retention_deadline_ms(fanout: &OutboundFanout) -> Option<u64> {
    if !is_secondary_retention_eligible(fanout) {
        return None;
    }
    let first_accepted_ms = fanout
        .first_acceptance_observation()
        .map(|observation| observation.at_ms)
        .or_else(|| {
            (0..fanout.target_statuses().len())
                .filter(|&index| {
                    fanout.target_status(index) == Some(cgka_traits::FanoutTargetStatus::Accepted)
                })
                .filter_map(|index| fanout.target_last_attempt_at_ms(index))
                .min()
        })
        .unwrap_or_else(|| fanout.created_at_ms());
    Some(first_accepted_ms.saturating_add(FROZEN_FANOUT_SECONDARY_RETENTION_MS))
}

pub(super) fn is_secondary_retention_expired(fanout: &OutboundFanout, now_ms: u64) -> bool {
    secondary_retention_deadline_ms(fanout).is_some_and(|deadline| now_ms >= deadline)
}

pub(super) fn due_fanout_targets(
    fanout: &OutboundFanout,
    now_ms: u64,
) -> impl Iterator<Item = usize> + '_ {
    (0..fanout.target_statuses().len())
        .filter(move |&index| frozen_fanout_target_retry_delay_ms(fanout, index, now_ms) == Some(0))
}

fn frozen_fanout_target_retry_delay_ms(
    fanout: &OutboundFanout,
    index: usize,
    now_ms: u64,
) -> Option<u64> {
    use cgka_traits::FanoutTargetStatus;

    match fanout.target_status(index) {
        Some(FanoutTargetStatus::NotAttempted | FanoutTargetStatus::Attempting) => Some(0),
        Some(
            status @ (FanoutTargetStatus::PossiblyExposed
            | FanoutTargetStatus::RetryableUnavailable),
        ) => {
            // The delay follows the last recorded failure, not the status: a
            // relay's retryable answer exposes the target, yet retries as
            // promptly as a connection never made (mdk#2332). Below-quorum and
            // unconfirmed (`Pending`) fanouts stay on the prompt 5s cadence so
            // a relay recovery never stalls a user send behind exponential
            // backoff; secondary catch-up targets on already-confirmed commits
            // and accepted messages back off exponentially (`5s -> 10s -> ... -> 1h`)
            // so dead secondary relays cannot spin forever.
            let retries_promptly = fanout.target_failure(index).map_or(
                status == FanoutTargetStatus::RetryableUnavailable,
                |failure| failure.kind == TransportEndpointFailureKind::RetryableUnavailable,
            );
            let attempt_count = fanout.target_attempt_count(index);
            let delay_ms = if retries_promptly {
                if is_secondary_retention_eligible(fanout) {
                    exponential_retry_delay_ms(
                        FROZEN_FANOUT_UNAVAILABLE_RETRY_BASE_MS,
                        FROZEN_FANOUT_UNAVAILABLE_RETRY_MAX_MS,
                        attempt_count,
                    )
                } else {
                    FROZEN_FANOUT_UNAVAILABLE_RETRY_BASE_MS
                }
            } else {
                exponential_retry_delay_ms(
                    FROZEN_FANOUT_AMBIGUOUS_RETRY_BASE_MS,
                    FROZEN_FANOUT_AMBIGUOUS_RETRY_MAX_MS,
                    attempt_count,
                )
            };
            fanout
                .target_last_attempt_at_ms(index)
                .map_or(Some(0), |last| {
                    Some(last.saturating_add(delay_ms).saturating_sub(now_ms))
                })
        }
        Some(
            FanoutTargetStatus::Accepted
            | FanoutTargetStatus::Failed
            | FanoutTargetStatus::Abandoned,
        )
        | None => None,
    }
}

/// Whether `fanout` is one of this device's confirmed group commits: the
/// fanouts a commit-delivery answer reads. Application messages have no MLS
/// state, and Welcomes go to inboxes.
fn is_confirmed_group_commit(fanout: &OutboundFanout) -> bool {
    matches!(
        fanout.request().message.envelope,
        TransportEnvelope::GroupMessage { .. }
    ) && fanout.mls_state() == FanoutMlsState::Confirmed
}

/// The stored commit whose disposition says whether convergence withdrew the
/// fanout's commit.
fn fanout_commit_id(fanout: &OutboundFanout) -> &cgka_traits::MessageId {
    fanout
        .pending_origin_message_id()
        .unwrap_or_else(|| fanout.message_id())
}

/// When the commit confirmed: its accepting attempt's start, measured from the
/// first acknowledgement, not staging, which can be hours earlier.
fn commit_confirmed_at(fanout: &OutboundFanout) -> Timestamp {
    let first_accepted_ms = (0..fanout.target_statuses().len())
        .filter(|&index| {
            fanout.target_status(index) == Some(cgka_traits::FanoutTargetStatus::Accepted)
        })
        .filter_map(|index| fanout.target_last_attempt_at_ms(index))
        .min()
        .unwrap_or_else(|| fanout.created_at_ms());
    Timestamp(first_accepted_ms / 1_000)
}

/// The refusal record a confirmed commit's fanout holds now: its relays that
/// refused it for good (mdk#2333). `None` when none has.
pub(super) fn commit_refusal_of(fanout: &OutboundFanout) -> Option<CommitRefusal> {
    if !is_confirmed_group_commit(fanout) {
        return None;
    }
    let refused = fanout.refused_targets();
    if refused.is_empty() {
        return None;
    }
    Some(CommitRefusal {
        fanout_id: fanout.message_id().clone(),
        commit_id: fanout_commit_id(fanout).clone(),
        group_id: fanout.group_id()?.clone(),
        since: commit_confirmed_at(fanout),
        relay_count: u32::try_from(fanout.request().target.endpoints().len()).unwrap_or(u32::MAX),
        refused,
        acknowledged: false,
    })
}

pub(super) fn frozen_fanout_report(fanout: &OutboundFanout) -> TransportPublishReport {
    let endpoints = fanout.request().target.endpoints();
    let mut accepted = Vec::new();
    let mut failed = Vec::new();
    for (index, (endpoint, status)) in endpoints.iter().zip(fanout.target_statuses()).enumerate() {
        match status {
            cgka_traits::FanoutTargetStatus::Accepted => {
                accepted.push(TransportEndpointReceipt {
                    endpoint: endpoint.clone(),
                    accepted_at: None,
                    // Reconstructed state does not retain the original OK detail.
                    ack_kind: None,
                });
            }
            cgka_traits::FanoutTargetStatus::Failed
            | cgka_traits::FanoutTargetStatus::Abandoned => {
                failed.push(fanout.target_failure(index).cloned().unwrap_or_else(|| {
                    let possibly_exposed = fanout.target_may_hold_event(index);
                    TransportEndpointFailure {
                        pre_send: false,
                        size_class: None,
                        required_pow_difficulty: None,
                        endpoint: endpoint.clone(),
                        reason: if possibly_exposed {
                            "publish attempt ended after possible exposure".into()
                        } else {
                            "publish attempt failed before exposure".into()
                        },
                        kind: if possibly_exposed {
                            TransportEndpointFailureKind::PossiblyExposed
                        } else {
                            TransportEndpointFailureKind::NotExposed
                        },
                        rejection_category: None,
                    }
                }));
            }
            cgka_traits::FanoutTargetStatus::NotAttempted
            | cgka_traits::FanoutTargetStatus::Attempting => {}
            cgka_traits::FanoutTargetStatus::PossiblyExposed
            | cgka_traits::FanoutTargetStatus::RetryableUnavailable => {
                if let Some(failure) = fanout.target_failure(index) {
                    failed.push(failure.clone());
                }
            }
        }
    }
    TransportPublishReport {
        message_id: fanout
            .published_message_id()
            .unwrap_or_else(|| fanout.message_id())
            .clone(),
        accepted,
        failed,
        required_acks: fanout.request().required_acks,
    }
}

/// Replay the app-visible acknowledgement derived from a durable accepted
/// fanout. The projection is an idempotent upsert, so emitting this on every
/// recovery pass is safe until the app explicitly acknowledges persistence.
pub(super) fn record_published_application_fanout(
    fanout: &OutboundFanout,
    output: &mut AccountDeviceEffects,
) {
    if fanout.outcome().accepted_targets == 0 {
        return;
    }
    let Some(application) = fanout.application_message() else {
        return;
    };
    let message_id = fanout
        .published_message_id()
        .unwrap_or_else(|| fanout.message_id())
        .clone();
    output
        .published_app_messages
        .push(PublishedApplicationMessage {
            group_id: application.group_id.clone(),
            app_event_id: application.app_event_id.clone(),
            message_id,
            publication_observation: fanout.first_acceptance_observation(),
            source_epoch: application.source_epoch,
            retention: application.retention,
            authority: application.authority,
        });
}

/// Report a terminal application publish with the app-event identity retained
/// on its durable fanout. This remains replayable across the crash window
/// between persisting the terminal target states and deleting the fanout.
fn record_failed_application_fanout(
    fanout: &OutboundFanout,
    reason: String,
    output: &mut AccountDeviceEffects,
) {
    let Some(application) = fanout.application_message() else {
        return;
    };
    let message_id = fanout
        .published_message_id()
        .unwrap_or_else(|| fanout.message_id())
        .clone();
    output.failed_app_messages.push(FailedApplicationMessage {
        group_id: application.group_id.clone(),
        app_event_id: application.app_event_id.clone(),
        message_id,
        reason,
    });
}

/// Whether a failed publish to `attempted` proves its attempt reached no
/// relay: the error names a failure for every endpoint attempted, and each one
/// proves nothing of the attempt was sent (mdk#3305). Any other error may have
/// followed a send.
pub(super) fn publish_error_reached_no_relay(
    error: &TransportAdapterError,
    attempted: &[TransportEndpoint],
) -> bool {
    let failures = error.publish_endpoint_failures();
    !attempted.is_empty()
        && attempted.iter().all(|endpoint| {
            let mut answers = failures
                .iter()
                .filter(|failure| &failure.endpoint == endpoint)
                .peekable();
            answers.peek().is_some() && answers.all(TransportEndpointFailure::proves_nothing_sent)
        })
}

/// [`AccountDeviceSession::publish_refused_as_too_large`] for `oversized`,
/// boxed in this plain function. `Box::pin` called in an async body still
/// builds the future in that body's poll frame, and every poll of the body
/// then carries it, the paths that never refuse included. The drain and
/// fanout bodies that call these helpers run within a few KiB of a test
/// thread's stack, so they hold only the box (mdk#2334).
#[inline(never)]
pub(super) fn refuse_too_large<'a>(
    session: &'a mut AccountDeviceSession,
    pending: PendingStateRef,
    fanout: Option<&'a mut OutboundFanout>,
    oversized: OversizedEvent,
    pass: RollbackPass,
) -> Pin<Box<impl Future<Output = SessionResult<SessionEffects>> + 'a>> {
    Box::pin(session.publish_refused_as_too_large(
        pending,
        fanout,
        oversized.artifact,
        oversized.size_class,
        pass,
    ))
}

/// Roll back `pending`, which no relay of `fanout` accepted, boxed as
/// [`refuse_too_large`] is. A commit every relay refused for its size cannot
/// fit on a retry: one drained from the queue is retired, not re-drained
/// (mdk#2334).
#[inline(never)]
fn roll_back_failed_fanout<'a>(
    session: &'a mut AccountDeviceSession,
    pending: PendingStateRef,
    fanout: &'a mut OutboundFanout,
    pass: RollbackPass,
    limits: &'a dyn cgka_traits::EventSizeLimits,
) -> Pin<Box<impl Future<Output = SessionResult<SessionEffects>> + 'a>> {
    Box::pin(async move {
        match OversizedEvent::of_fanout(fanout, limits) {
            Some(oversized) => {
                session
                    .publish_refused_as_too_large(
                        pending,
                        Some(fanout),
                        oversized.artifact,
                        oversized.size_class,
                        pass,
                    )
                    .await
            }
            None => session.publish_failed_fanout(pending, fanout, pass).await,
        }
    })
}

/// Roll back `pending`, a commit that reached no relay and was given up,
/// boxed as [`refuse_too_large`] is (mdk#2332): `fanout` carries its unsent
/// targets' `Abandoned` edge, and a queued intent it was drained from is
/// retired as `not_delivered`.
#[inline(never)]
fn give_up_unsent_commit<'a>(
    session: &'a mut AccountDeviceSession,
    pending: PendingStateRef,
    fanout: &'a mut OutboundFanout,
    pass: RollbackPass,
) -> Pin<Box<impl Future<Output = SessionResult<SessionEffects>> + 'a>> {
    Box::pin(session.publish_not_delivered(pending, fanout, pass))
}

/// Whether a finished group fanout found no relay this device may send to
/// (mdk#3305): no target accepted it, none is outstanding, none may hold it,
/// and the transport refused every target for the endpoint itself before
/// sending ([`TransportEndpointFailure::is_endpoint_prohibited`]), as the
/// host-safety rule refuses a private-network relay. The transport refuses
/// every attempt there, so no retry or relay answer changes the outcome.
fn has_no_usable_relay(fanout: &OutboundFanout) -> bool {
    let targets = fanout.request().target.endpoints().len();
    targets != 0
        && !fanout.possible_exposure()
        && fanout.outcome().accepted_targets == 0
        && fanout.outcome().outstanding_targets == 0
        && (0..targets).all(|index| {
            fanout
                .target_failure(index)
                .is_some_and(TransportEndpointFailure::is_endpoint_prohibited)
        })
}

impl OversizedEvent {
    pub(super) fn of_fanout(
        fanout: &OutboundFanout,
        limits: &dyn cgka_traits::EventSizeLimits,
    ) -> Option<Self> {
        if fanout.possible_exposure()
            || fanout.outcome().accepted_targets != 0
            || fanout.outcome().outstanding_targets != 0
        {
            return None;
        }
        let failures = (0..fanout.request().target.endpoints().len())
            .map(|index| fanout.target_failure(index).cloned())
            .collect::<Option<Vec<_>>>()?;
        let is_welcome = matches!(
            fanout.request().message.envelope,
            TransportEnvelope::Welcome { .. }
        );
        let size_class = if is_welcome {
            cgka_traits::EventSizeClass::from_rejected_welcome_targets(
                fanout.request().target.endpoints(),
                &failures,
                limits,
            )?
        } else {
            cgka_traits::EventSizeClass::from_rejected_targets(
                fanout.request().target.endpoints(),
                &failures,
            )?
        };
        let artifact = if is_welcome {
            OversizedArtifact::Welcome
        } else if fanout.application_message().is_some() {
            OversizedArtifact::ApplicationMessage
        } else if matches!(
            fanout.pending_kind(),
            Some(FanoutPendingKind::GroupEvolution | FanoutPendingKind::Disband)
        ) {
            OversizedArtifact::Commit
        } else {
            OversizedArtifact::Other
        };
        Some(Self {
            artifact,
            size_class,
        })
    }
}
