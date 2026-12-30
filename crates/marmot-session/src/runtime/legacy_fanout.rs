//! Legacy `DurableTransportFanout` publication, Welcome delivery task
//! plumbing, and pre-`#2255` evolution retry helpers.

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct PublishStatus {
    pub(super) met_required_acks: bool,
    pub(super) accepted_by_any_endpoint: bool,
    pub(super) possible_ambiguous_exposure: bool,
    pub(super) retry_deferred: bool,
    pub(super) terminal_failure: bool,
    /// The Welcome was withdrawn or retired, so nothing was published and
    /// nothing is owed.
    pub(super) withdrawn: bool,
    /// The Welcome is staged with its unconfirmed commit, so nothing was
    /// published and nothing is recorded or owed yet.
    pub(super) awaits_commit: bool,
}

impl PublishStatus {
    fn from_legacy_fanout(
        fanout: &DurableTransportFanout,
        accepted: usize,
        required_acks: usize,
    ) -> Self {
        let met_required_acks = accepted >= required_acks.max(1);
        Self {
            met_required_acks,
            accepted_by_any_endpoint: accepted > 0,
            possible_ambiguous_exposure: fanout.possible_exposure,
            retry_deferred: !met_required_acks
                && fanout.targets.iter().any(|target| {
                    matches!(
                        target.state,
                        TransportFanoutAttemptState::Unattempted
                            | TransportFanoutAttemptState::AttemptedFailed
                    )
                }),
            ..Self::default()
        }
    }

    /// Whether the publish staged no fanout: nothing accepted, nothing
    /// refused for good, and nothing left to retry. A staged fanout always
    /// ends in one of those.
    pub(super) fn staged_nothing(&self) -> bool {
        !self.accepted_by_any_endpoint && !self.terminal_failure && !self.retry_deferred
    }
}

pub(super) enum PreparedLegacyPublish {
    Complete(PublishStatus),
    Network(Box<PreparedLegacyPublishAttempt>),
}

pub(super) enum LegacyPublishCompletion {
    Complete(PublishStatus),
    Network(
        Box<PreparedLegacyPublishAttempt>,
        Result<TransportPublishReport, TransportAdapterError>,
    ),
    /// What the relays a settled pass left answering said since.
    Remaining(Box<RemainingPass>),
}

pub(super) struct PreparedLegacyPublishAttempt {
    pub(super) message_id: cgka_traits::MessageId,
    pub(super) msg_id_hex: String,
    pub(super) v5_welcome: Option<V5WelcomePass>,
    pub(super) wire: AuditTransportWire,
    pub(super) artifact_kind: Option<MessageArtifactKind>,
    pub(super) publish_context: AuditEventContext,
    pub(super) fanout: DurableTransportFanout,
    pub(super) retry_endpoints: Vec<TransportEndpoint>,
    pub(super) accepted_before: usize,
    pub(super) required_acks: usize,
    pub(super) target_kind: String,
    pub(super) relay_urls: Vec<String>,
    /// The group its audit rows name: the target's, or a Welcome's own.
    pub(super) audit_group_id: Option<GroupId>,
    /// A device link's Welcome's delivery deadline: a batch does not start
    /// the attempt from then on.
    pub(super) deliver_until: Option<Timestamp>,
    /// Persisted opaque re-wrap material (for Nostr, the signed kind-13 seal)
    /// loaded at prepare time so reactive PoW retries survive restarts and
    /// large invite batches without calling the account signer again.
    pub(super) rewrap_material: Option<Arc<[u8]>>,
    /// Per-Welcome cache sharing mined PoW wrappers across concurrent endpoint
    /// requests and exposing the highest mined wrap for fanout persistence.
    pub(super) pow_wraps: Arc<welcome_pow::PowWrapCache>,
    /// Endpoints whose sends completed in Pass 1 (before any remaining relays
    /// were split into `RemainingPass`); `None` when Pass 1 owns all
    /// `retry_endpoints`.
    pub(super) answered_endpoints: Option<Vec<TransportEndpoint>>,
    pub(super) request: TransportPublishRequest,
}

pub(super) struct WelcomePublishMetadata {
    pub(super) recipient: Option<MemberId>,
    pub(super) welcome_id: cgka_traits::MessageId,
    /// The group this Welcome joins, when its wave knows it.
    pub(super) group_id: Option<GroupId>,
    pub(super) effects: AccountDeviceEffects,
}

pub(super) struct PreparedWelcomePublish {
    pub(super) group_id: Option<GroupId>,
    pub(super) metadata: Vec<WelcomePublishMetadata>,
    pub(super) completions: Vec<Option<LegacyPublishCompletion>>,
    pub(super) pending: VecDeque<(usize, Box<PreparedLegacyPublishAttempt>)>,
    /// Records each attempt's start, when its relay I/O begins.
    pub(super) audit: SharedRecorder,
}

pub(super) struct CompletedWelcomePublish {
    pub(super) group_id: Option<GroupId>,
    pub(super) metadata: Vec<WelcomePublishMetadata>,
    pub(super) completions: Vec<Option<LegacyPublishCompletion>>,
    /// Records the finished row of a pass whose results are dropped.
    pub(super) audit: SharedRecorder,
}

/// Relay-only half of a prepared Welcome retry.
///
/// The account worker may run this task independently of its serialized
/// engine/SQLite owner. Preparation has already retained the exact event and
/// endpoint snapshot; [`AccountDeviceRuntime::finish_welcome_publish_task`]
/// must reconcile the returned completion before another retry is started.
#[doc(hidden)]
#[must_use = "a prepared Welcome publish task must be run and reconciled"]
pub struct PreparedWelcomePublishTask {
    pub(super) message_ids: Vec<cgka_traits::MessageId>,
    pub(super) run: WelcomeTaskRun,
}

pub(super) enum WelcomeTaskRun {
    /// A wave's passes, each started once its hold allows.
    Wave {
        adapter: Arc<dyn TransportAdapter>,
        sealer: Arc<dyn cgka_traits::peeler::InboxSealer>,
        wall_clock: Arc<dyn WallClock>,
        prepared: PreparedWelcomePublish,
        holds: DetachedWelcomeHolds,
        selection: Arc<futures::lock::Mutex<()>>,
    },
    /// The relays a wave's passes left answering
    /// ([`CompletedWelcomePublishTask::take_remaining`]).
    Remaining(RemainingWelcomeSends<'static>),
}

/// Opaque relay results from [`PreparedWelcomePublishTask::run`].
#[doc(hidden)]
pub struct CompletedWelcomePublishTask {
    pub(super) completed: CompletedWelcomePublish,
    pub(super) message_ids: Vec<cgka_traits::MessageId>,
    pub(super) remaining: Option<RemainingWelcomeSends<'static>>,
}

impl CompletedWelcomePublishTask {
    /// The relays this task's passes were still waiting on when each pass
    /// had met its Welcome's policy, as a task of their own that keeps
    /// asking them. Their Welcomes' reservations go with it, so this task's
    /// finish settles each pass at once, and the returned task's finish, or
    /// its abandonment, releases them. Left untaken, they stop when this task
    /// is finished, and maintenance retries them after their backoff.
    pub fn take_remaining(&mut self) -> Option<PreparedWelcomePublishTask> {
        let mut remaining = self.remaining.take()?;
        if remaining.is_empty() {
            return None;
        }
        remaining.start();
        let message_ids = remaining.message_ids();
        self.message_ids.retain(|id| !message_ids.contains(id));
        Some(PreparedWelcomePublishTask {
            message_ids,
            run: WelcomeTaskRun::Remaining(remaining),
        })
    }

    /// Drop the results of every Welcome whose group `gone` names, so that
    /// finishing this task changes nothing of a group the host left or
    /// deleted while the task ran. Their records stay as preparation left
    /// them, as an abandoned task leaves them; finishing still releases every
    /// reservation. A dropped pass that reached relays still records its
    /// finished audit row from the answers it got. Returns how many results
    /// were dropped.
    pub fn drop_gone_groups(&mut self, gone: impl Fn(&GroupId) -> bool) -> usize {
        let completed = &mut self.completed;
        let before = completed.metadata.len();
        let audit = &completed.audit;
        let (metadata, completions) = std::mem::take(&mut completed.metadata)
            .into_iter()
            .zip(std::mem::take(&mut completed.completions))
            .filter(|(metadata, completion)| {
                if !metadata.group_id.as_ref().is_some_and(&gone) {
                    return true;
                }
                if let Some(completion) = completion {
                    record_dropped_completion(audit, completion);
                }
                false
            })
            .unzip();
        completed.metadata = metadata;
        completed.completions = completions;
        let mut dropped = before - completed.metadata.len();
        if let Some(remaining) = self.remaining.as_mut() {
            dropped += remaining.drop_gone_groups(&gone);
            if remaining.is_empty() {
                self.remaining = None;
            }
        }
        dropped
    }
}

/// The finished row of a pass that reached relays and whose results are
/// dropped unreconciled.
fn record_dropped_completion(audit: &SharedRecorder, completion: &LegacyPublishCompletion) {
    match completion {
        LegacyPublishCompletion::Network(attempt, result) => {
            if let Some(pass) = &attempt.v5_welcome {
                let owned_endpoints = attempt
                    .answered_endpoints
                    .as_deref()
                    .unwrap_or(&attempt.retry_endpoints);
                pass.record_dropped(
                    audit,
                    result,
                    &attempt.retry_endpoints,
                    attempt.required_acks,
                    Some(&attempt.pow_wraps),
                    owned_endpoints,
                );
            }
        }
        LegacyPublishCompletion::Remaining(pass) => pass.record_dropped(audit),
        LegacyPublishCompletion::Complete(_) => {}
    }
}

impl PreparedWelcomePublishTask {
    /// Exact message ids reserved by this task while relay I/O is in flight.
    pub fn message_ids(&self) -> &[cgka_traits::MessageId] {
        &self.message_ids
    }

    /// Run only the bounded relay publication phase. This owns no engine or
    /// SQLite state and is therefore safe to poll beside the account worker.
    /// A wave returns once each of its passes is done; the relays a pass was
    /// still waiting on are left in the result
    /// ([`CompletedWelcomePublishTask::take_remaining`]), still asking.
    pub async fn run(self) -> CompletedWelcomePublishTask {
        match self.run {
            WelcomeTaskRun::Wave {
                adapter,
                sealer,
                wall_clock,
                prepared,
                holds,
                selection,
            } => {
                // Each relay request owns the adapter, sealer, and wall clock,
                // so a relay still answering (or retrying with NIP-13 PoW) can
                // outlive this wave while still checking expiry and holds.
                let send_wall_clock = wall_clock.clone();
                let send =
                    move |request, pow_args: welcome_pow::PowRetryArgs| -> RelayPublish<'static> {
                        let adapter = adapter.clone();
                        let sealer = sealer.clone();
                        let wall_clock = send_wall_clock.clone();
                        async move {
                            welcome_pow::publish_welcome_with_pow_retry(
                                adapter.as_ref(),
                                sealer.as_ref(),
                                wall_clock.as_ref(),
                                &pow_args,
                                request,
                            )
                            .await
                        }
                        .boxed()
                    };
                let (completed, remaining) = prepared
                    .publish(&send, wall_clock.as_ref(), Some(&holds), Some(&selection))
                    .await;
                CompletedWelcomePublishTask {
                    completed,
                    message_ids: self.message_ids,
                    remaining,
                }
            }
            WelcomeTaskRun::Remaining(remaining) => CompletedWelcomePublishTask {
                completed: remaining.run().await,
                message_ids: self.message_ids,
                remaining: None,
            },
        }
    }
}

impl PreparedWelcomePublish {
    pub(super) fn network_message_ids(&self) -> Vec<cgka_traits::MessageId> {
        self.pending
            .iter()
            .map(|(_, attempt)| attempt.message_id.clone())
            .collect()
    }

    /// Check the owner's current hold before starting each queued attempt.
    /// Already-started relay I/O still completes under its original contract.
    ///
    /// Each attempt asks its relays through `send`, one request per relay when
    /// it has more than its goal (`relay_sends`), and is done once their
    /// answers meet its goal or all have answered. A relay that answers while
    /// the wave still runs joins its pass. The relays still answering once
    /// every pass is done are returned, still asking.
    pub(super) async fn publish<'a, S>(
        mut self,
        send: &S,
        wall_clock: &dyn WallClock,
        holds: Option<&DetachedWelcomeHolds>,
        selection: Option<&Arc<futures::lock::Mutex<()>>>,
    ) -> (CompletedWelcomePublish, Option<RemainingWelcomeSends<'a>>)
    where
        S: Fn(TransportPublishRequest, welcome_pow::PowRetryArgs) -> RelayPublish<'a> + Sync,
    {
        let audit = &self.audit;
        let publish = |index, mut attempt: Box<PreparedLegacyPublishAttempt>| async move {
            let mut selection_guard = match selection {
                Some(selection) => Some(selection.lock().await),
                None => None,
            };
            let mut publishing: Option<futures::future::BoxFuture<'_, _>> = None;
            let result = futures::future::poll_fn(|cx| {
                if let Some(publishing) = publishing.as_mut() {
                    return publishing.poll_unpin(cx).map(Ok);
                }
                // Keep the permit locked through the adapter's first poll:
                // native selection cannot revoke it between check and start.
                let holds_guard =
                    holds.map(|holds| holds.lock().unwrap_or_else(|error| error.into_inner()));
                let hold = if attempt
                    .deliver_until
                    .is_some_and(|deliver_until| wall_clock.now() >= deliver_until)
                {
                    Some(WelcomeHold::Expired)
                } else {
                    holds_guard
                        .as_ref()
                        .and_then(|holds| holds.get(&attempt.message_id).copied().flatten())
                };
                if let Some(hold) = hold {
                    return std::task::Poll::Ready(Err(hold));
                }
                if let Some(pass) = attempt.v5_welcome.as_mut() {
                    pass.start(audit);
                }
                let pow_args = welcome_pow::PowRetryArgs {
                    canonical_message_id: attempt.message_id.clone(),
                    rewrap_material: attempt.rewrap_material.clone(),
                    wrap_cache: Arc::clone(&attempt.pow_wraps),
                    deliver_until: attempt.deliver_until,
                    holds: holds.cloned(),
                    selection: selection.cloned(),
                };
                let send_for_attempt = |request| send(request, pow_args.clone());
                let mut future = until_met(
                    relay_sends(&send_for_attempt, &attempt.request),
                    attempt.request.required_acks,
                )
                .boxed();
                let result = future.poll_unpin(cx).map(Ok);
                publishing = Some(future);
                drop(holds_guard);
                drop(selection_guard.take());
                result
            })
            .await;
            (index, attempt, result)
        };
        let mut in_flight = FuturesUnordered::new();
        while in_flight.len() < WELCOME_PUBLISH_CONCURRENCY {
            let Some((index, attempt)) = self.pending.pop_front() else {
                break;
            };
            in_flight.push(publish(index, attempt));
        }
        // Each done pass, by index, with its answers so far, and the answers
        // still to come from the relays a done pass was waiting on.
        let mut done: Vec<(usize, Box<PreparedLegacyPublishAttempt>, Vec<_>)> = Vec::new();
        let mut late = FuturesUnordered::new();
        while !in_flight.is_empty() {
            let next = futures::future::poll_fn(|cx| {
                if let std::task::Poll::Ready(Some(answer)) = late.poll_next_unpin(cx) {
                    return std::task::Poll::Ready(Err(answer));
                }
                in_flight.poll_next_unpin(cx).map(Ok)
            })
            .await;
            let (index, attempt, result) = match next {
                Ok(Some(started)) => started,
                Ok(None) => break,
                Err((index, answer)) => {
                    if let Some((_, _, answers)) = done.iter_mut().find(|done| done.0 == index) {
                        answers.push(answer);
                    }
                    continue;
                }
            };
            match result {
                Ok((answers, sends)) => {
                    for send in sends {
                        late.push(async move { (index, send.await) }.boxed());
                    }
                    done.push((index, attempt, answers));
                }
                Err(WelcomeHold::AwaitsCommit) => {
                    self.completions[index] =
                        Some(LegacyPublishCompletion::Complete(PublishStatus {
                            awaits_commit: true,
                            ..PublishStatus::default()
                        }));
                }
                Err(_) => {
                    self.completions[index] =
                        Some(LegacyPublishCompletion::Complete(PublishStatus {
                            withdrawn: true,
                            ..PublishStatus::default()
                        }));
                }
            }
            if let Some((next_index, next_attempt)) = self.pending.pop_front() {
                in_flight.push(publish(next_index, next_attempt));
            }
        }

        let mut remaining =
            RemainingWelcomeSends::new(late, self.group_id.clone(), self.audit.clone());
        for (index, mut attempt, answers) in done {
            remaining.push(
                index,
                &attempt,
                self.metadata[index].group_id.clone(),
                &answers,
            );
            attempt.answered_endpoints = Some(
                answers
                    .iter()
                    .flat_map(|(asked, _)| asked.iter().cloned())
                    .collect(),
            );
            let result = join_relay_answers(&attempt.request, answers);
            self.completions[index] = Some(LegacyPublishCompletion::Network(attempt, result));
        }

        (
            CompletedWelcomePublish {
                group_id: self.group_id,
                metadata: self.metadata,
                completions: self.completions,
                audit: self.audit.clone(),
            },
            (!remaining.is_empty()).then_some(remaining),
        )
    }
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    pub(super) async fn publish_legacy_evolution(
        &mut self,
        commit: TransportMessage,
        welcomes: &[OutboundWelcome],
        pending: PendingStateRef,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
        context: Option<AuditEventContext>,
    ) -> AccountResult<()> {
        let commit_id = commit.id.clone();
        let status = self.publish_legacy_one(commit, output, context).await?;
        if status.met_required_acks || status.accepted_by_any_endpoint {
            self.confirm_legacy_evolution(&commit_id, pending, output, queue)
                .await?;
            debug_assert!(welcomes.is_empty());
        } else if !status.possible_ambiguous_exposure && !status.retry_deferred {
            let effects = self.session.publish_failed(pending).await?;
            output
                .pending
                .push(PendingResolution::RolledBack { pending });
            output.absorb_session_effects(effects, queue);
        }
        Ok(())
    }

    pub(super) async fn confirm_legacy_evolution(
        &mut self,
        message_id: &cgka_traits::MessageId,
        pending: PendingStateRef,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
    ) -> AccountResult<()> {
        let effects = self.confirm_published_retrying(pending).await?;
        output
            .pending
            .push(PendingResolution::Confirmed { pending });
        output.absorb_session_effects(effects, queue);
        self.mark_transport_fanout_evolution_confirmed(message_id);
        self.finish_transport_fanout(message_id, output).await
    }

    pub(super) async fn publish_group_created(
        &mut self,
        welcomes: Vec<OutboundWelcome>,
        pending: PendingStateRef,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
        context: Option<AuditEventContext>,
    ) -> AccountResult<()> {
        if welcomes.is_empty() {
            let effects = self.confirm_published_retrying(pending).await?;
            output
                .pending
                .push(PendingResolution::Confirmed { pending });
            output.absorb_session_effects(effects, queue);
            return Ok(());
        }
        let sealed = match self.seal_commit_welcomes(pending, &welcomes).await {
            Ok(sealed) => sealed,
            Err(error) => {
                // Legacy creation already staged the founding Add. No Welcome
                // reached a relay, so roll back to the solo group.
                self.rollback_unstaged_pending(Some(pending), output, queue)
                    .await?;
                return Err(EngineError::Peeler(error).into());
            }
        };
        let mut messages = sealed.iter().map(|sealed| sealed.message.clone());
        let first_welcome = messages.next().expect("a nonempty create sealed a Welcome");
        let post_confirmation_welcomes = messages.collect();
        Box::pin(self.publish_one_with_post_confirmation_welcomes(
            first_welcome,
            Some(PendingFanoutContinuation {
                pending,
                kind: FanoutPendingKind::CreateGroup,
                post_confirmation_welcomes,
                bind: CommitWelcomeSeals {
                    sealed,
                    ..Default::default()
                },
            }),
            None,
            output,
            queue,
            context,
        ))
        .await?;
        Ok(())
    }

    pub(super) async fn publish_founding_group_created(
        &mut self,
        welcomes: Vec<TransportMessage>,
        output: &mut AccountDeviceEffects,
        context: Option<AuditEventContext>,
    ) -> AccountResult<()> {
        let group_id = output.events.iter().find_map(|event| match event {
            GroupEvent::GroupCreated { group_id } => Some(group_id.clone()),
            _ => None,
        });
        self.publish_welcome_fanout(welcomes, group_id, output, context)
            .await
    }

    pub(super) async fn publish_group_evolution(
        &mut self,
        commit: TransportMessage,
        welcomes: Vec<OutboundWelcome>,
        pending: PendingStateRef,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
        context: Option<AuditEventContext>,
    ) -> AccountResult<()> {
        if self.legacy_evolution_fanout(&commit.id)?.is_some() {
            return self
                .publish_legacy_evolution(commit, &welcomes, pending, output, queue, context)
                .await;
        }

        if let Some(sealed) = self.prepared_welcome_seals.remove(&pending) {
            self.note_sealing_commit(pending);
            let kind = self.session.pending_fanout_kind(pending)?;
            // The host owns delivery of these exact bytes after confirmation.
            Box::pin(self.publish_one_with_post_confirmation_welcomes(
                commit,
                Some(PendingFanoutContinuation {
                    pending,
                    kind,
                    post_confirmation_welcomes: Vec::new(),
                    bind: sealed,
                }),
                None,
                output,
                queue,
                context,
            ))
            .await?;
            return Ok(());
        }

        let (commit, welcomes, pending) = match self
            .maybe_upgrade_drained_queued_intent_to_external(
                commit, welcomes, pending, output, queue,
            )
            .await?
        {
            ratchet_tree_delivery::DrainedQueuedInviteAction::Continue {
                commit,
                welcomes,
                pending,
            } => (commit, welcomes, pending),
            ratchet_tree_delivery::DrainedQueuedInviteAction::Handled => return Ok(()),
        };

        // External-reference Welcomes defer sealing until Commit confirmation
        // so `available_until` starts at Welcome release (`R8`).
        let is_external_ref = match self.session.pending_group_id(pending).and_then(|gid| {
            Ok(self
                .session
                .ratchet_tree_custody()
                .outbound_blob_for_commit(&gid, &commit.id)?)
        }) {
            Ok(blob) => blob.is_some(),
            Err(error) => {
                self.rollback_unstaged_pending(Some(pending), output, queue)
                    .await?;
                return Err(error.into());
            }
        };
        // A Welcome that cannot be sealed rolls its commit back before any
        // relay I/O, as a publish that reached no relay would.
        let sealed = if is_external_ref {
            Vec::new()
        } else {
            match self.seal_commit_welcomes(pending, &welcomes).await {
                Ok(sealed) => sealed,
                Err(error) => {
                    self.rollback_unstaged_pending(Some(pending), output, queue)
                        .await?;
                    return Err(EngineError::Peeler(error).into());
                }
            }
        };
        let welcomes: Vec<TransportMessage> =
            sealed.iter().map(|sealed| sealed.message.clone()).collect();
        // A queued invite the drain prepared is judged as a direct invite
        // is, before its commit is published: one whose commit or Welcome
        // fits none of its relays is retired unsent (mdk#2334).
        if self.session.pending_is_queued_invite(pending)?
            && let Some(refusal) = self.oversized_invite_events(&commit, &welcomes)
        {
            self.note_sealing_commit(pending);
            self.queued_seal_refusals.insert(
                pending,
                QueuedSealRefusal::TooLarge {
                    refusal,
                    welcome_ids: welcomes.iter().map(|welcome| welcome.id.clone()).collect(),
                },
            );
            // Bind for the refusal audit if possible. A bind error does not
            // undo the size verdict or let the queue stage the invite again.
            match self.session.bind_sealed_welcomes(&sealed, None) {
                Ok(()) => self.note_retained_welcomes(welcomes.iter(), None),
                Err(error) => log_refused_welcome_bind(&error),
            }
            let effects = self.rollback_sealing_commit(pending).await?;
            output
                .pending
                .push(PendingResolution::RolledBack { pending });
            output.absorb_session_effects(effects, queue);
            return Ok(());
        }

        Box::pin(self.publish_one_with_post_confirmation_welcomes(
            commit,
            Some(PendingFanoutContinuation {
                pending,
                kind: self.session.pending_fanout_kind(pending)?,
                post_confirmation_welcomes: welcomes,
                bind: CommitWelcomeSeals {
                    sealed,
                    ..Default::default()
                },
            }),
            None,
            output,
            queue,
            context,
        ))
        .await?;
        Ok(())
    }

    /// Self-update commits staged before mdk#2255 were published through the
    /// legacy `DurableTransportFanout`. Those exact events finish on the path
    /// that already holds their attempt and exposure history. Every new group
    /// evolution uses the frozen `OutboundFanout`, like every other commit.
    pub(super) fn legacy_evolution_fanout(
        &self,
        message_id: &cgka_traits::MessageId,
    ) -> AccountResult<Option<DurableTransportFanout>> {
        Ok(self
            .session
            .transport_fanout(message_id)?
            .filter(|fanout| fanout.evolution_id.is_some()))
    }

    fn mark_transport_fanout_evolution_confirmed(&self, message_id: &cgka_traits::MessageId) {
        let Ok(Some(mut fanout)) = self.session.transport_fanout(message_id) else {
            return;
        };
        fanout.evolution_confirmed = true;
        if let Err(error) = self.session.put_transport_fanout(&fanout) {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "mark_transport_fanout_evolution_confirmed",
                transient = error.is_transient(),
                "confirmed evolution fanout remains conservatively unconfirmed"
            );
        }
    }

    pub(super) async fn retry_confirmed_transport_fanouts(
        &mut self,
        output: &mut AccountDeviceEffects,
    ) -> AccountResult<()> {
        let now = self.wall_clock.now();
        let mut due_welcomes: Vec<(Option<GroupId>, TransportMessage)> = Vec::new();
        for fanout in self.session.transport_fanouts()? {
            if self.session.detached_welcome_publishes.contains(&fanout.id) {
                continue;
            }
            if matches!(
                fanout.exact_message.envelope,
                TransportEnvelope::Welcome { .. }
            ) {
                if let Some(due_welcome) = self.plan_maintenance_welcome_fanout(fanout, now)? {
                    due_welcomes.push(due_welcome);
                }
                continue;
            }
            if fanout
                .bounded_until
                .is_some_and(|bounded_until| bounded_until <= now)
            {
                self.session.delete_transport_fanout(&fanout.id)?;
                continue;
            }
            if let Some(evolution_id) = fanout.evolution_id.as_ref()
                && !fanout.evolution_confirmed
            {
                // The marker write after confirmation is best-effort. Re-derive
                // it from the evolution the confirm transaction itself wrote,
                // so a failed marker cannot strand the remaining relays.
                let confirmed = self
                    .session
                    .group_evolutions()?
                    .into_iter()
                    .any(|evolution| {
                        &evolution.id == evolution_id
                            && evolution.phase == GroupEvolutionPhase::Confirmed
                    });
                if !confirmed {
                    continue;
                }
                self.mark_transport_fanout_evolution_confirmed(&fanout.id);
            }
            self.finish_transport_fanout(&fanout.id, output).await?;
        }
        if !due_welcomes.is_empty() {
            self.publish_welcome_fanout_with_groups(due_welcomes, output, None)
                .await?;
        }
        Ok(())
    }

    /// Reconcile retention, live inbox routing, and due targets for one stored
    /// Welcome `DurableTransportFanout` during maintenance. Returns
    /// `Some((group_id, message))` when at least one target is due to retry
    /// (routed through `publish_welcome_fanout_with_groups`).
    fn plan_maintenance_welcome_fanout(
        &self,
        mut fanout: DurableTransportFanout,
        now: Timestamp,
    ) -> AccountResult<Option<(Option<GroupId>, TransportMessage)>> {
        let accepted = accepted_fanout_targets(&fanout);
        let met_policy = accepted >= fanout.required_acks.max(1);
        match self.welcome_hold(&fanout.id, &fanout.exact_message.envelope)? {
            Some(WelcomeHold::Withdrawn | WelcomeHold::Expired) => {
                self.settle_met_welcome(&fanout.exact_message, accepted, fanout.required_acks);
                if !self.welcome_still_owes_met_policy(&fanout, accepted) {
                    self.session.delete_transport_fanout(&fanout.id)?;
                }
                return Ok(None);
            }
            Some(WelcomeHold::AwaitsCommit) => return Ok(None),
            None => {}
        }
        if met_policy {
            let secondary_expired = fanout.bounded_until.map_or_else(
                || {
                    now.0
                        >= fanout
                            .created_at
                            .0
                            .saturating_add(TRANSPORT_FANOUT_RETENTION_SECS)
                },
                |bounded_until| bounded_until <= now,
            );
            if secondary_expired {
                self.settle_met_welcome(&fanout.exact_message, accepted, fanout.required_acks);
                if !self.welcome_still_owes_met_policy(&fanout, accepted) {
                    self.session.delete_transport_fanout(&fanout.id)?;
                }
                return Ok(None);
            }
        } else {
            if fanout
                .bounded_until
                .is_some_and(|bounded_until| bounded_until <= now)
            {
                // Legacy pre-consolidation Welcome fanout rows carried a 24h
                // retention window even while the Welcome remained owed for up
                // to 7 days, which reset `attempt_count` daily. Preserve
                // attempt history by extending `bounded_until` to `deliver_until`.
                if let Some(deliver_until) = self.session.sent_welcome_deliver_until(&fanout.id)?
                    && deliver_until > now
                {
                    fanout.bounded_until = Some(deliver_until);
                    self.session.put_transport_fanout(&fanout)?;
                } else {
                    self.session.delete_transport_fanout(&fanout.id)?;
                    return Ok(None);
                }
            }
            match self.routing.publish_target(&fanout.exact_message) {
                Ok(current_target) => {
                    let mut existing_by_endpoint = fanout
                        .targets
                        .iter()
                        .cloned()
                        .map(|target| (target.endpoint.clone(), target))
                        .collect::<HashMap<_, _>>();
                    let mut refreshed = Vec::with_capacity(current_target.endpoints().len());
                    for endpoint in current_target.endpoints() {
                        refreshed.push(
                            existing_by_endpoint
                                .remove(endpoint)
                                .unwrap_or_else(|| new_fanout_target(endpoint.clone())),
                        );
                    }
                    for (_, target) in existing_by_endpoint {
                        if target.state == TransportFanoutAttemptState::Accepted {
                            refreshed.push(target);
                        }
                    }
                    let new_required_acks = self.routing.required_acks(&current_target);
                    if refreshed != fanout.targets
                        || new_required_acks != fanout.required_acks
                        || current_target != fanout.target
                    {
                        fanout.targets = refreshed;
                        fanout.required_acks = new_required_acks;
                        fanout.target = current_target;
                        self.session.put_transport_fanout(&fanout)?;
                    }
                }
                Err(crate::routing::TransportRoutingError::MissingInboxRoute(
                    crate::routing::MissingInboxRouteCause::EmptyList
                    | crate::routing::MissingInboxRouteCause::NoneUsable,
                )) if accepted == 0 => {
                    // Recipient explicitly has no usable inbox relays (e.g.
                    // kind-10050 updated to empty). Drop the stale cached
                    // fanout so `deliver_watched_welcomes` records
                    // `no_eligible_route` and paces directory lookup.
                    self.session.delete_transport_fanout(&fanout.id)?;
                    return Ok(None);
                }
                Err(_) => {}
            }
        }
        let has_due_target = fanout
            .targets
            .iter()
            .any(|target| transport_fanout_target_retry_due(target, now));
        if has_due_target {
            let group_id = match fanout.group_id {
                Some(group_id) => Some(group_id),
                None => match self.session.stored_sent_welcome(&fanout.id) {
                    Ok((group_id, _)) => Some(group_id),
                    Err(crate::SessionError::Engine(cgka_traits::error::EngineError::Storage(
                        error,
                    ))) if !matches!(error, cgka_traits::StorageError::NotFound) => {
                        return Err(crate::SessionError::Engine(
                            cgka_traits::error::EngineError::Storage(error),
                        )
                        .into());
                    }
                    // Already-settled (`Processed` / `Failed`) or absent
                    // Welcomes legitimately have no outbound `Sent` record.
                    Err(_) => None,
                },
            };
            Ok(Some((group_id, fanout.exact_message)))
        } else {
            if accepted == 0 && welcome_all_targets_failed(&fanout) {
                self.update_welcome_route_refresh_state(&fanout, 0);
            }
            self.settle_met_welcome(&fanout.exact_message, accepted, fanout.required_acks);
            Ok(None)
        }
    }

    /// Complete the endpoint snapshot for an already-persisted exact event.
    ///
    /// Group evolutions call this only after the first accepted acknowledgement
    /// has been applied locally. These attempts therefore cannot reopen the MLS
    /// pending state or change the canonical branch.
    pub(super) async fn finish_transport_fanout(
        &self,
        message_id: &cgka_traits::MessageId,
        output: &mut AccountDeviceEffects,
    ) -> AccountResult<()> {
        if self.session.detached_welcome_publishes.contains(message_id) {
            return Ok(());
        }
        let Some(mut fanout) = self.session.transport_fanout(message_id)? else {
            return Ok(());
        };
        match self.welcome_hold(message_id, &fanout.exact_message.envelope)? {
            // A withdrawn or expired Welcome's remaining retries go with it,
            // once a saved acceptance that meets its policy is reconciled: an
            // expired Welcome the relays took is delivered, not expired. One
            // whose mark cannot land now keeps that acceptance, unpublished.
            Some(WelcomeHold::Withdrawn | WelcomeHold::Expired) => {
                let accepted = accepted_fanout_targets(&fanout);
                self.settle_met_welcome(&fanout.exact_message, accepted, fanout.required_acks);
                if !self.welcome_still_owes_met_policy(&fanout, accepted) {
                    self.session.delete_transport_fanout(message_id)?;
                }
                return Ok(());
            }
            // A staged one keeps them for when its commit confirms.
            Some(WelcomeHold::AwaitsCommit) => return Ok(()),
            None => {}
        }
        let remaining = fanout
            .targets
            .iter()
            .filter(|target| transport_fanout_target_retry_due(target, self.wall_clock.now()))
            .map(|target| target.endpoint.clone())
            .collect::<Vec<_>>();
        if remaining.is_empty() {
            // Its stored acceptances may meet the policy, though a stop
            // interrupted the mark.
            self.settle_met_welcome(
                &fanout.exact_message,
                accepted_fanout_targets(&fanout),
                fanout.required_acks,
            );
        } else {
            let required_acks = fanout.required_acks.max(1);
            let accepted_before = accepted_fanout_targets(&fanout);
            // Secondary retries are audited like the first pass, so a relay
            // that never received the exact event is visible (mdk#2255).
            let msg_id_hex = hex::encode(message_id.as_slice());
            let wire = publish_wire_metadata(&fanout.exact_message);
            let is_welcome = matches!(
                fanout.exact_message.envelope,
                TransportEnvelope::Welcome { .. }
            );
            let artifact_kind = is_welcome.then_some(MessageArtifactKind::Welcome);
            let target_kind = publish_target_kind(&fanout.target).to_string();
            let publish_context = AuditEventContext {
                operation_id: Some(format!("publish-{msg_id_hex}")),
                ..AuditEventContext::default()
            };
            let welcome_facts = self.welcome_audit_facts(&fanout.exact_message);
            let audit_group_id = fanout
                .group_id
                .clone()
                .or_else(|| welcome_facts.as_ref().map(|facts| facts.group_id.clone()));
            let send_message = fanout.pow_message.as_ref().unwrap_or(&fanout.exact_message);
            let mut v5_welcome = self.v5_welcome_pass(
                welcome_facts,
                send_message,
                &remaining,
                required_acks,
                accepted_before,
                audit_v5::RouteSource::RetainedTarget,
            );
            // The pass's per-endpoint results, joined for its finished row
            // and a Welcome's delivery record: each report, and the endpoint
            // failures an adapter error names. One that names none leaves the
            // row's results incomplete.
            let collects_pass_report = v5_welcome.is_some() || is_welcome;
            let mut pass_report = TransportPublishReport {
                message_id: message_id.clone(),
                accepted: Vec::new(),
                failed: Vec::new(),
                required_acks,
            };
            self.record_audit_event(
                audit_group_id.as_ref(),
                Some(publish_context.clone()),
                AuditEventKind::PublishAttempt {
                    msg_id: msg_id_hex.clone(),
                    artifact_kind,
                    target_kind: target_kind.clone(),
                    relay_url: None,
                    relay_urls: remaining
                        .iter()
                        .map(|endpoint| endpoint.0.clone())
                        .collect(),
                    required_acks: fanout.required_acks as u64,
                    transport: Some(wire.clone()),
                },
            );
            // The audit writes above may have waited past the deadline.
            if is_welcome && self.welcome_past_deadline(message_id)? {
                return Ok(());
            }
            let mut pass_accepted = Vec::new();
            let mut pass_failed = Vec::new();
            // Concurrent single-endpoint publishes with `required_acks: 1`,
            // the per-endpoint contract the old sequential loop used; see
            // `drive_outbound_fanout` for why a multi-endpoint batch would
            // turn partial acceptance into a whole-call error.
            let adapter = &self.adapter;
            let sealer = self.session.sealer.as_ref();
            let wall_clock = self.wall_clock.as_ref();
            let account_id = self.session.self_id();
            let rewrap_material = if is_welcome {
                self.session
                    .outbound_welcome_rewrap_material(message_id)?
                    .map(Arc::<[u8]>::from)
            } else {
                None
            };
            let deliver_until = if is_welcome {
                self.session.sent_welcome_deliver_until(message_id)?
            } else {
                None
            };
            let pow_wraps = Arc::new(welcome_pow::PowWrapCache::default());
            let pow_args = welcome_pow::PowRetryArgs {
                canonical_message_id: fanout.id.clone(),
                rewrap_material,
                wrap_cache: Arc::clone(&pow_wraps),
                deliver_until,
                holds: None,
                selection: None,
            };
            let attempts = remaining.iter().map(|endpoint| {
                let request = TransportPublishRequest {
                    account_id: account_id.clone(),
                    message: send_message.clone(),
                    target: publish_target_with_endpoints(&fanout.target, vec![endpoint.clone()]),
                    required_acks: 1,
                };
                let pow_args = &pow_args;
                async move {
                    (
                        endpoint.clone(),
                        welcome_pow::publish_welcome_with_pow_retry(
                            adapter, sealer, wall_clock, pow_args, request,
                        )
                        .await,
                    )
                }
            });
            if let Some(pass) = v5_welcome.as_mut() {
                pass.start(&self.audit);
            }
            let mut pass_failures = Vec::new();
            for (endpoint, result) in futures::future::join_all(attempts).await {
                match result {
                    Ok(report) => {
                        if report
                            .accepted
                            .iter()
                            .any(|receipt| receipt.endpoint == endpoint)
                        {
                            pass_accepted.push(endpoint.0.clone());
                        } else {
                            pass_failed.push(PublishRelayFailure {
                                relay_url: endpoint.0.clone(),
                                reason: report
                                    .failed
                                    .iter()
                                    .find(|failure| failure.endpoint == endpoint)
                                    .map_or_else(
                                        || "publish acknowledgement unknown".to_owned(),
                                        |failure| failure.reason.clone(),
                                    ),
                            });
                        }
                        apply_report_to_fanout(
                            &mut fanout,
                            std::slice::from_ref(&endpoint),
                            &report,
                            self.wall_clock.now(),
                        );
                        if !report.met_required_acks() {
                            pass_failures.push(PublishFailure {
                                oversized: None,
                                no_usable_relay: false,
                                message_id: report.message_id.clone(),
                                reason: "fanout endpoint did not acknowledge".into(),
                            });
                        }
                        if collects_pass_report {
                            pass_report.accepted.extend(report.accepted.iter().cloned());
                            pass_report.failed.extend(report.failed.iter().cloned());
                        }
                        output.reports.push(report);
                    }
                    Err(error) => {
                        if collects_pass_report {
                            pass_report
                                .failed
                                .extend(error.publish_endpoint_failures().iter().cloned());
                        }
                        pass_failed.push(PublishRelayFailure {
                            relay_url: endpoint.0.clone(),
                            reason: error.to_string(),
                        });
                        // See `finish_prepared_legacy_publish`.
                        if !publish_error_reached_no_relay(&error, std::slice::from_ref(&endpoint))
                        {
                            fanout.possible_exposure = true;
                        }
                        let endpoint_failure = error
                            .publish_endpoint_failures()
                            .iter()
                            .find(|failure| failure.endpoint == endpoint);
                        if let Some(target) = fanout
                            .targets
                            .iter_mut()
                            .find(|target| target.endpoint == endpoint)
                        {
                            target.attempt_count = target.attempt_count.saturating_add(1);
                            target.last_attempt_at = Some(self.wall_clock.now());
                            target.state = TransportFanoutAttemptState::AttemptedFailed;
                            target.failure_code = Some(
                                if is_welcome
                                    && endpoint_failure.is_some_and(is_terminal_rejected_failure)
                                {
                                    TERMINAL_REJECTED_FAILURE_CODE
                                } else {
                                    "adapter_error"
                                }
                                .into(),
                            );
                        }
                        pass_failures.push(PublishFailure {
                            oversized: None,
                            no_usable_relay: false,
                            message_id: message_id.clone(),
                            reason: "fanout adapter error".into(),
                        });
                    }
                }
            }
            persist_higher_pow_wrap(&mut fanout, &pow_wraps, self.session.sealer.as_ref());
            let outcome = WelcomePassAuditOutcome {
                report: Some(&pass_report),
                attempted: &remaining,
                pow_wraps: Some(&pow_wraps),
                owned_endpoints: &remaining,
            };
            self.put_pass_fanout(&fanout, &v5_welcome, outcome)?;
            let accepted_total = accepted_fanout_targets(&fanout);
            let met_required_acks = accepted_total >= required_acks;
            if !met_required_acks {
                output.failures.extend(pass_failures);
            }
            self.record_audit_event(
                audit_group_id.as_ref(),
                Some(publish_context),
                AuditEventKind::PublishOutcome {
                    msg_id: msg_id_hex,
                    artifact_kind,
                    target_kind,
                    relay_url: None,
                    accepted_relay_urls: pass_accepted,
                    failed_relays: pass_failed,
                    required_acks: fanout.required_acks as u64,
                    met_required_acks,
                    transport: Some(wire),
                    event_age_secs: publish_event_age_secs(
                        &fanout.exact_message,
                        self.wall_clock.now(),
                    ),
                },
            );
            // A Welcome is delivered by whichever attempt meets its policy,
            // this retry included, so it stops being owed now rather than at
            // the next open.
            self.settle_met_welcome(&fanout.exact_message, accepted_total, required_acks);
            self.update_welcome_route_refresh_state(&fanout, pass_report.accepted.len());
            // After the mark, so retention is what this pass left stored.
            self.record_v5_welcome_publish_finished(
                &v5_welcome,
                outcome,
                Some(accepted_total),
                required_acks,
            );
        }
        Ok(())
    }

    pub(super) async fn publish_legacy_one(
        &self,
        message: TransportMessage,
        output: &mut AccountDeviceEffects,
        context: Option<AuditEventContext>,
    ) -> AccountResult<PublishStatus> {
        self.publish_one_with_retry_policy(message, output, context, false)
            .await
    }

    pub(super) async fn publish_one_with_retry_policy(
        &self,
        message: TransportMessage,
        output: &mut AccountDeviceEffects,
        context: Option<AuditEventContext>,
        retry_immediately: bool,
    ) -> AccountResult<PublishStatus> {
        match self.prepare_legacy_publish(message, output, context, retry_immediately)? {
            PreparedLegacyPublish::Complete(status) => Ok(status),
            PreparedLegacyPublish::Network(mut attempt) => {
                // Preparation's writes may have waited past the deadline.
                if attempt
                    .deliver_until
                    .is_some_and(|deliver_until| self.wall_clock.now() >= deliver_until)
                {
                    return Ok(PublishStatus {
                        withdrawn: true,
                        ..PublishStatus::default()
                    });
                }
                if let Some(pass) = attempt.v5_welcome.as_mut() {
                    pass.start(&self.audit);
                }
                let pow_args = welcome_pow::PowRetryArgs {
                    canonical_message_id: attempt.message_id.clone(),
                    rewrap_material: attempt.rewrap_material.clone(),
                    wrap_cache: Arc::clone(&attempt.pow_wraps),
                    deliver_until: attempt.deliver_until,
                    holds: None,
                    selection: None,
                };
                let result = welcome_pow::publish_welcome_with_pow_retry(
                    &self.adapter,
                    self.session.sealer.as_ref(),
                    self.wall_clock.as_ref(),
                    &pow_args,
                    attempt.request.clone(),
                )
                .await;
                self.finish_prepared_legacy_publish(*attempt, result, output)
                    .await
            }
        }
    }

    pub(super) fn prepare_legacy_publish(
        &self,
        message: TransportMessage,
        output: &mut AccountDeviceEffects,
        context: Option<AuditEventContext>,
        retry_immediately: bool,
    ) -> AccountResult<PreparedLegacyPublish> {
        let message_id = message.id.clone();
        if self
            .session
            .detached_welcome_publishes
            .contains(&message_id)
        {
            return Ok(PreparedLegacyPublish::Complete(PublishStatus {
                retry_deferred: true,
                ..PublishStatus::default()
            }));
        }
        // Every Welcome publish passes here, whichever path still holds the
        // Welcome, or through maintenance's retry of its fanout.
        match self.welcome_hold(&message_id, &message.envelope)? {
            Some(WelcomeHold::Withdrawn | WelcomeHold::Expired) => {
                return Ok(PreparedLegacyPublish::Complete(PublishStatus {
                    withdrawn: true,
                    ..PublishStatus::default()
                }));
            }
            Some(WelcomeHold::AwaitsCommit) => {
                return Ok(PreparedLegacyPublish::Complete(PublishStatus {
                    awaits_commit: true,
                    ..PublishStatus::default()
                }));
            }
            None => {}
        }
        let deliver_until = match &message.envelope {
            TransportEnvelope::Welcome { .. } => {
                self.session.sent_welcome_deliver_until(&message_id)?
            }
            TransportEnvelope::GroupMessage { .. } => None,
        };
        let msg_id_hex = hex::encode(message_id.as_slice());
        // Capture the outbound wire envelope before `message` is moved into the
        // publish request. The post-wrap relay event id / ephemeral pubkey are
        // produced inside the transport adapter and are not available here, so
        // only the transport source and transport group id are recorded.
        let wire = publish_wire_metadata(&message);
        // A welcome is unambiguously a welcome; a group message could be a
        // commit/proposal/app message, which is not distinguishable from the
        // transport envelope alone, so it is left unattributed here.
        let artifact_kind = match &message.envelope {
            TransportEnvelope::Welcome { .. } => Some(MessageArtifactKind::Welcome),
            TransportEnvelope::GroupMessage { .. } => None,
        };
        let mut publish_context = context.unwrap_or_default();
        publish_context.operation_id = Some(format!("publish-{msg_id_hex}"));
        let welcome_facts = self.welcome_audit_facts(&message);
        let existing_fanout = self.session.transport_fanout(&message_id)?;
        let route_source = if existing_fanout.is_some() {
            audit_v5::RouteSource::RetainedTarget
        } else {
            audit_v5::RouteSource::ResolvedInbox
        };
        if let Some(fanout) = existing_fanout.as_ref() {
            let compacted_settled_welcome = matches!(
                fanout.exact_message.envelope,
                TransportEnvelope::Welcome { .. }
            ) && fanout.exact_message.payload.is_empty()
                && fanout.exact_message.id == message.id
                && fanout.exact_message.timestamp == message.timestamp
                && fanout.exact_message.causal_deps == message.causal_deps
                && fanout.exact_message.source == message.source
                && fanout.exact_message.envelope == message.envelope
                && !fanout.targets.is_empty()
                && fanout.targets.iter().all(fanout_target_settled)
                && accepted_fanout_targets(fanout) >= fanout.required_acks.max(1);
            if compacted_settled_welcome {
                let accepted_before = accepted_fanout_targets(fanout);
                self.settle_met_welcome(&message, accepted_before, fanout.required_acks);
                return Ok(PreparedLegacyPublish::Complete(
                    PublishStatus::from_legacy_fanout(
                        fanout,
                        accepted_before,
                        fanout.required_acks,
                    ),
                ));
            }
            if fanout.exact_message != message {
                return Err(AccountError::Transport(TransportAdapterError::Publish(
                    "persisted exact transport event does not match retry input".into(),
                )));
            }
        }
        let target = if let Some(fanout) = existing_fanout.as_ref() {
            fanout.target.clone()
        } else {
            let routed = self.routing.publish_target(&message);
            self.note_welcome_route(&message, routed.as_ref().map(|_| ()));
            match routed {
                Ok(target) => target,
                Err(e) => {
                    let lookup_failed = self.welcome_route_lookup_failed(&message);
                    self.record_v5_welcome_not_started(
                        welcome_facts.clone(),
                        welcome_routes::route_not_started_reason(&e, lookup_failed),
                    );
                    if matches!(message.envelope, TransportEnvelope::Welcome { .. }) {
                        self.record_welcome_route_failure(&message.id, lookup_failed);
                    }
                    self.record_audit_event(
                        welcome_facts.as_ref().map(|facts| &facts.group_id),
                        Some(publish_context),
                        AuditEventKind::PublishFailure {
                            msg_id: msg_id_hex,
                            artifact_kind,
                            stage: "routing".into(),
                            target_kind: "unknown".into(),
                            relay_url: None,
                            relay_urls: Vec::new(),
                            required_acks: None,
                            reason: e.to_string(),
                            detail: None,
                            transport: Some(wire),
                        },
                    );
                    output.failures.push(PublishFailure {
                        oversized: None,
                        no_usable_relay: false,
                        message_id,
                        reason: e.to_string(),
                    });
                    return Ok(PreparedLegacyPublish::Complete(PublishStatus::default()));
                }
            }
        };
        let required_acks = existing_fanout
            .as_ref()
            .map(|fanout| fanout.required_acks)
            .unwrap_or_else(|| self.routing.required_acks(&target));
        let target_kind = publish_target_kind(&target).to_string();
        let relay_urls = publish_target_relay_urls(&target);
        let target_group_id = publish_target_group_id(&target);
        let audit_group_id = target_group_id
            .clone()
            .or_else(|| welcome_facts.as_ref().map(|facts| facts.group_id.clone()));
        let fanout = if let Some(fanout) = existing_fanout {
            fanout
        } else {
            DurableTransportFanout {
                id: message_id.clone(),
                group_id: target_group_id.clone(),
                // Welcomes are never group evolutions. In particular a
                // founding Welcome must not scan every group's journal.
                evolution_id: if matches!(message.envelope, TransportEnvelope::Welcome { .. }) {
                    None
                } else {
                    self.session
                        .group_evolutions()?
                        .into_iter()
                        .find(|evolution| evolution.signed_message_id.as_ref() == Some(&message_id))
                        .map(|evolution| evolution.id)
                },
                exact_message: message.clone(),
                pow_message: None,
                target: target.clone(),
                targets: target
                    .endpoints()
                    .iter()
                    .cloned()
                    .map(new_fanout_target)
                    .collect(),
                required_acks,
                evolution_confirmed: false,
                possible_exposure: false,
                created_at: self.wall_clock.now(),
                bounded_until: Some(
                    deliver_until.unwrap_or_else(|| self.fanout_retention_deadline()),
                ),
            }
        };
        // Exact signed bytes and the endpoint snapshot are durable before the
        // first network call.
        self.session.put_transport_fanout(&fanout)?;
        if let Some(evolution_id) = fanout.evolution_id.as_ref()
            && let Some(mut evolution) = self
                .session
                .group_evolutions()?
                .into_iter()
                .find(|evolution| &evolution.id == evolution_id)
            && evolution.phase == GroupEvolutionPhase::Prepared
        {
            evolution.phase = GroupEvolutionPhase::Attempting;
            self.session.put_group_evolution(&evolution)?;
        }

        let retry_endpoints = fanout
            .targets
            .iter()
            .filter(|target| {
                (retry_immediately && target.state == TransportFanoutAttemptState::AttemptedFailed)
                    || transport_fanout_target_retry_due(target, self.wall_clock.now())
            })
            .map(|target| target.endpoint.clone())
            .collect::<Vec<_>>();
        let accepted_before = accepted_fanout_targets(&fanout);
        if retry_endpoints.is_empty() {
            let status = PublishStatus::from_legacy_fanout(&fanout, accepted_before, required_acks);
            self.settle_met_welcome(&message, accepted_before, required_acks);
            return Ok(PreparedLegacyPublish::Complete(status));
        }
        // Recorded only for a pass that asks a relay: one whose every relay is
        // still inside its backoff asks none.
        self.record_audit_event(
            audit_group_id.as_ref(),
            Some(publish_context.clone()),
            AuditEventKind::PublishAttempt {
                msg_id: msg_id_hex.clone(),
                artifact_kind,
                target_kind: target_kind.clone(),
                relay_url: None,
                relay_urls: relay_urls.clone(),
                required_acks: required_acks as u64,
                transport: Some(wire.clone()),
            },
        );
        let attempt_target = publish_target_with_endpoints(&target, retry_endpoints.clone());
        let attempt_required_acks = required_acks
            .max(1)
            .saturating_sub(accepted_before)
            .max(1)
            .min(retry_endpoints.len());

        let rewrap_material = if matches!(message.envelope, TransportEnvelope::Welcome { .. }) {
            self.session
                .outbound_welcome_rewrap_material(&message_id)?
                .map(Arc::<[u8]>::from)
        } else {
            None
        };
        let request_message = fanout.pow_message.clone().unwrap_or(message);
        let v5_welcome = self.v5_welcome_pass(
            welcome_facts,
            &request_message,
            &retry_endpoints,
            required_acks,
            accepted_before,
            route_source,
        );
        Ok(PreparedLegacyPublish::Network(Box::new(
            PreparedLegacyPublishAttempt {
                message_id,
                msg_id_hex,
                v5_welcome,
                wire,
                artifact_kind,
                publish_context,
                fanout,
                retry_endpoints,
                accepted_before,
                required_acks,
                target_kind,
                relay_urls,
                audit_group_id,
                deliver_until,
                rewrap_material,
                pow_wraps: Arc::new(welcome_pow::PowWrapCache::default()),
                answered_endpoints: None,
                request: TransportPublishRequest {
                    account_id: self.session.self_id(),
                    message: request_message,
                    target: attempt_target,
                    required_acks: attempt_required_acks,
                },
            },
        )))
    }

    /// Save a publish pass's fanout bookkeeping, and a Welcome's delivery
    /// counts in the same transaction (mdk#1706). When that fails after the
    /// relays answered, the pass's finished row still records their answers,
    /// with no stored total, before the error returns.
    pub(super) fn put_pass_fanout(
        &self,
        fanout: &DurableTransportFanout,
        v5_welcome: &Option<V5WelcomePass>,
        outcome: WelcomePassAuditOutcome<'_>,
    ) -> AccountResult<()> {
        self.put_pass_fanout_counting(
            fanout,
            v5_welcome,
            outcome,
            welcome_outcomes::PassCounts {
                attempted: outcome.attempted,
                report: outcome.report,
                counts_attempt: true,
            },
        )
    }

    /// [`Self::put_pass_fanout`], counting the pass on the delivery record
    /// as `counts` says.
    pub(super) fn put_pass_fanout_counting(
        &self,
        fanout: &DurableTransportFanout,
        v5_welcome: &Option<V5WelcomePass>,
        outcome: WelcomePassAuditOutcome<'_>,
        counts: welcome_outcomes::PassCounts<'_>,
    ) -> AccountResult<()> {
        // Test-only fault injection (`arm_finish_stage_failure`): the write
        // fails with transient contention.
        // The counts and the retry record are one write, all or nothing: a
        // delivery record that cannot be read fails the save like any storage
        // error in it, never leaving the retry record saved without its
        // counts. As for any failed save, the pass is retried and a relay
        // that already stored the Welcome answers duplicate.
        let written: AccountResult<()> =
            if self.finish_stage_failure.as_ref() == Some(&fanout.exact_message.id) {
                Err(
                    SessionError::from(StorageError::Busy("injected finish-stage failure".into()))
                        .into(),
                )
            } else {
                let now = self.wall_clock.now();
                self.welcome_delivery_group(fanout)
                    .and_then(|group| {
                        let delivery = group.map(|group| {
                            (
                                group,
                                &fanout.exact_message.id,
                                |record: &mut cgka_traits::maintenance::WelcomeDeliveryRecord| {
                                    welcome_outcomes::record_pass(record, fanout, &counts, now)
                                },
                            )
                        });
                        Ok(self
                            .session
                            .put_transport_fanout_with_welcome_delivery(fanout, delivery)?)
                    })
                    .map(|saved| {
                        if let Some(saved) = &saved {
                            self.queue_welcome_delivery_change(saved);
                        }
                    })
            };
        if written.is_err() {
            self.record_v5_welcome_publish_finished(
                v5_welcome,
                outcome,
                None,
                fanout.required_acks,
            );
        }
        written
    }

    pub(super) async fn finish_prepared_legacy_publish(
        &self,
        attempt: PreparedLegacyPublishAttempt,
        result: Result<TransportPublishReport, TransportAdapterError>,
        output: &mut AccountDeviceEffects,
    ) -> AccountResult<PublishStatus> {
        let PreparedLegacyPublishAttempt {
            message_id,
            msg_id_hex,
            v5_welcome,
            wire,
            artifact_kind,
            publish_context,
            mut fanout,
            retry_endpoints,
            accepted_before,
            required_acks,
            target_kind,
            relay_urls,
            audit_group_id,
            deliver_until: _,
            rewrap_material: _,
            pow_wraps,
            answered_endpoints,
            request: _,
        } = attempt;
        let owned_endpoints = answered_endpoints.as_deref().unwrap_or(&retry_endpoints);
        persist_higher_pow_wrap(&mut fanout, &pow_wraps, self.session.sealer.as_ref());
        // Diagnostic only: no exposure, retry or rollback decision below reads
        // it. Legacy publication's coarse durable prior-attempt records cannot
        // reconstruct a definitive earlier refusal. A crash before finish
        // bookkeeping or expired records can hide an earlier exposure: this
        // diagnosis explains the observed attempt, not delivery.
        let limits = self.adapter.event_size_limits();
        let oversized =
            OversizedEvent::of_first_legacy_welcome_attempt(&fanout, &result, limits.as_ref());
        let endpoint_report;
        let report = match &result {
            Ok(report) => Some(report),
            Err(error) => {
                // An error may follow a send, so it is a possible exposure
                // unless it proves, for every relay this attempt named, that
                // nothing was sent, as the host-safety rule's refusal of a
                // relay does (mdk#3305). That is how a report's per-relay
                // failures are read, which never set the flag: whether the
                // adapter answers with a report or an error depends on how
                // many of the request's relays it could send to, not on what
                // reached one. The proof covers this attempt only. An earlier
                // attempt's recorded exposure stays, since nothing clears the
                // flag, but one a crash hid before its bookkeeping stays
                // hidden. So the status below still owes the targets this
                // error left unaccepted, and a pre-mdk#2255 evolution commit
                // is never rolled back on an error, as before.
                if !publish_error_reached_no_relay(error, &retry_endpoints) {
                    fanout.possible_exposure = true;
                }
                // Keep each endpoint's typed cause when the adapter reported
                // one (mdk#2264); only whole-call errors stay coarse.
                endpoint_report = (!error.publish_endpoint_failures().is_empty()).then(|| {
                    TransportPublishReport {
                        message_id: error
                            .publish_message_id()
                            .cloned()
                            .unwrap_or_else(|| message_id.clone()),
                        accepted: Vec::new(),
                        failed: error.publish_endpoint_failures().to_vec(),
                        required_acks,
                    }
                });
                endpoint_report.as_ref()
            }
        };
        if let Some(report) = report {
            apply_report_to_fanout(&mut fanout, &retry_endpoints, report, self.wall_clock.now());
        } else {
            for target in &mut fanout.targets {
                if retry_endpoints.contains(&target.endpoint)
                    && target.state != TransportFanoutAttemptState::Accepted
                {
                    target.attempt_count = target.attempt_count.saturating_add(1);
                    target.last_attempt_at = Some(self.wall_clock.now());
                    target.state = TransportFanoutAttemptState::AttemptedFailed;
                    target.failure_code = Some("adapter_error".into());
                }
            }
        }
        let accepted_total = if result.is_ok() {
            accepted_fanout_targets(&fanout)
        } else {
            accepted_before
        };
        let published = accepted_total >= required_acks.max(1);
        let is_welcome = matches!(
            fanout.exact_message.envelope,
            TransportEnvelope::Welcome { .. }
        );
        let settle_welcome = result.is_ok() && is_welcome && published;
        if settle_welcome && accepted_before < required_acks.max(1) {
            let secondary_until = self.fanout_retention_deadline();
            fanout.bounded_until = Some(
                fanout
                    .bounded_until
                    .map_or(secondary_until, |existing| existing.min(secondary_until)),
            );
        }
        let outcome = WelcomePassAuditOutcome {
            report,
            attempted: &retry_endpoints,
            pow_wraps: Some(&pow_wraps),
            owned_endpoints,
        };
        let persist = || -> AccountResult<()> {
            self.put_pass_fanout(&fanout, &v5_welcome, outcome)?;
            // Whichever attempt meets a Welcome's policy marks it
            // delivered in the same transaction; the finished row then
            // reports what the mark left stored.
            self.settle_met_welcome(&fanout.exact_message, accepted_total, required_acks);
            Ok(())
        };
        if settle_welcome {
            Self::session_transaction(&self.session.storage, persist)?;
        } else {
            persist()?;
        }
        if result.is_err() {
            self.update_welcome_route_refresh_state(&fanout, 0);
        }
        self.record_v5_welcome_publish_finished(
            &v5_welcome,
            outcome,
            Some(accepted_total),
            required_acks,
        );
        if let Some(report) = report {
            self.record_audit_event(
                audit_group_id.as_ref(),
                Some(publish_context.clone()),
                AuditEventKind::PublishOutcome {
                    msg_id: if result.is_ok() {
                        hex::encode(report.message_id.as_slice())
                    } else {
                        msg_id_hex.clone()
                    },
                    artifact_kind,
                    target_kind: target_kind.clone(),
                    relay_url: None,
                    accepted_relay_urls: report
                        .accepted
                        .iter()
                        .map(|receipt| receipt.endpoint.0.clone())
                        .collect(),
                    failed_relays: report
                        .failed
                        .iter()
                        .map(|failure| PublishRelayFailure {
                            relay_url: failure.endpoint.0.clone(),
                            reason: failure.reason.clone(),
                        })
                        .collect(),
                    required_acks: report.required_acks as u64,
                    met_required_acks: published,
                    transport: Some(wire.clone()),
                    event_age_secs: publish_event_age_secs(
                        &fanout.exact_message,
                        self.wall_clock.now(),
                    ),
                },
            );
        }
        let had_endpoint_report = report.is_some();
        let report = match result {
            Ok(report) => report,
            Err(error) => {
                if !published || !had_endpoint_report {
                    self.record_audit_event(
                        audit_group_id.as_ref(),
                        Some(publish_context),
                        AuditEventKind::PublishFailure {
                            msg_id: msg_id_hex,
                            artifact_kind,
                            stage: "adapter".into(),
                            target_kind,
                            relay_url: None,
                            relay_urls,
                            required_acks: Some(required_acks as u64),
                            // `Display` always reads "publish failed: ..." and
                            // never passes the audit category allowlist.
                            reason: error.privacy_safe_kind().into(),
                            detail: None,
                            transport: Some(wire),
                        },
                    );
                }
                if !published {
                    output.failures.push(PublishFailure {
                        oversized,
                        no_usable_relay: false,
                        message_id,
                        reason: error.to_string(),
                    });
                }
                return Ok(PublishStatus::from_legacy_fanout(
                    &fanout,
                    accepted_before,
                    required_acks,
                ));
            }
        };
        let accepted_by_any_endpoint = accepted_total > 0;
        self.update_welcome_route_refresh_state(&fanout, report.accepted.len());
        if !published {
            self.record_audit_event(
                audit_group_id.as_ref(),
                Some(publish_context),
                AuditEventKind::PublishFailure {
                    msg_id: hex::encode(report.message_id.as_slice()),
                    artifact_kind,
                    stage: "required_acks".into(),
                    target_kind,
                    relay_url: None,
                    relay_urls,
                    required_acks: Some(report.required_acks as u64),
                    reason: "insufficient publish acknowledgements".into(),
                    detail: None,
                    transport: Some(wire),
                },
            );
            output.failures.push(PublishFailure {
                oversized,
                no_usable_relay: false,
                message_id: report.message_id.clone(),
                reason: "insufficient publish acknowledgements".into(),
            });
        }
        output.reports.push(report);
        if fanout.evolution_id.is_none() && (self.detached_welcome_adapter.is_none() || !is_welcome)
        {
            self.finish_transport_fanout(&message_id, output).await?;
        }
        Ok(PublishStatus {
            met_required_acks: published,
            accepted_by_any_endpoint,
            possible_ambiguous_exposure: fanout.possible_exposure,
            terminal_failure: !published && !accepted_by_any_endpoint && !fanout.possible_exposure,
            ..PublishStatus::default()
        })
    }

    pub(super) fn update_welcome_route_refresh_state(
        &self,
        fanout: &DurableTransportFanout,
        accepted_total: usize,
    ) {
        if accepted_total > 0 {
            self.note_welcome_delivered_to_route(&fanout.exact_message);
        } else if welcome_all_targets_failed(fanout) {
            self.note_welcome_all_targets_failed(&fanout.exact_message);
        }
    }

    fn fanout_retention_deadline(&self) -> Timestamp {
        Timestamp(
            self.wall_clock
                .now()
                .0
                .saturating_add(TRANSPORT_FANOUT_RETENTION_SECS),
        )
    }
}

pub(super) fn accepted_fanout_targets(fanout: &DurableTransportFanout) -> usize {
    fanout
        .targets
        .iter()
        .filter(|target| target.state == TransportFanoutAttemptState::Accepted)
        .count()
}

pub(super) fn transport_fanout_target_retry_due(
    target: &TransportFanoutTarget,
    now: Timestamp,
) -> bool {
    transport_retry_delay_ms(target, now.0.saturating_mul(1_000)) == Some(0)
}

pub(super) fn transport_retry_delay_ms(target: &TransportFanoutTarget, now_ms: u64) -> Option<u64> {
    if fanout_target_settled(target) {
        return None;
    }
    let backoff_ms = exponential_retry_delay_ms(
        FROZEN_FANOUT_AMBIGUOUS_RETRY_BASE_MS,
        FROZEN_FANOUT_AMBIGUOUS_RETRY_MAX_MS,
        target.attempt_count,
    );
    Some(target.last_attempt_at.map_or(0, |last| {
        last.0
            .saturating_mul(1_000)
            .saturating_add(backoff_ms)
            .saturating_sub(now_ms)
    }))
}

pub(super) fn persist_higher_pow_wrap(
    fanout: &mut DurableTransportFanout,
    pow_wraps: &welcome_pow::PowWrapCache,
    sealer: &dyn InboxSealer,
) {
    let Some((mined_pow, mined_msg)) = pow_wraps.highest_wrap() else {
        return;
    };
    let existing_pow = fanout.pow_message.as_ref().map_or_else(
        || sealer.message_pow_difficulty(&fanout.exact_message),
        |msg| sealer.message_pow_difficulty(msg),
    );
    if mined_pow > existing_pow {
        fanout.pow_message = Some(mined_msg);
    }
}

/// The welcome recipient carried in the message's transport envelope, if the
/// message is a welcome.
pub(super) fn welcome_recipient(message: &TransportMessage) -> Option<MemberId> {
    match &message.envelope {
        TransportEnvelope::Welcome { recipient } => Some(recipient.clone()),
        TransportEnvelope::GroupMessage { .. } => None,
    }
}

/// Whether `fanout` is a Welcome whose every cached target has failed (`0`
/// accepted and none left unattempted).
fn welcome_all_targets_failed(fanout: &DurableTransportFanout) -> bool {
    matches!(
        fanout.exact_message.envelope,
        TransportEnvelope::Welcome { .. }
    ) && !fanout.targets.is_empty()
        && fanout.targets.iter().all(|target| {
            matches!(
                target.state,
                TransportFanoutAttemptState::AttemptedFailed
                    | TransportFanoutAttemptState::PolicyProhibited
            )
        })
}

/// Whether `failure` is a terminal relay rejection (`TerminalRejected`, i.e.
/// `invalid:` including oversized event refusals, `blocked:`, `restricted:`,
/// `unsupported:`, or `duplicate:`) that scheduled maintenance should stop
/// retrying automatically, excluding retryable categories (`pow:`,
/// `rate-limited:`, `auth-required:`). A newly discovered inbox relay route can
/// still recover automatically, and manual `redeliver_welcome` on the Rust app
/// API / CLI can retry a refused relay if relay policy changes (mdk#5185).
pub(super) fn is_terminal_rejected_failure(failure: &TransportEndpointFailure) -> bool {
    failure.kind == TransportEndpointFailureKind::TerminalRejected
        && failure.required_pow_difficulty.is_none()
        && !matches!(
            failure.rejection_category,
            Some(
                TransportEndpointRejectionCategory::Pow
                    | TransportEndpointRejectionCategory::RateLimited
                    | TransportEndpointRejectionCategory::AuthRequired
            )
        )
}

pub(super) fn failure_code_for_endpoint_failure(
    failure: Option<&TransportEndpointFailure>,
) -> &'static str {
    if failure.is_some_and(is_terminal_rejected_failure) {
        TERMINAL_REJECTED_FAILURE_CODE
    } else if failure.is_none_or(|failure| failure.reason.is_empty()) {
        "publish_failed"
    } else {
        "transport_rejected"
    }
}

fn apply_report_to_fanout(
    fanout: &mut DurableTransportFanout,
    attempted: &[TransportEndpoint],
    report: &TransportPublishReport,
    attempted_at: Timestamp,
) {
    let is_welcome = matches!(
        fanout.exact_message.envelope,
        TransportEnvelope::Welcome { .. }
    );
    for target in &mut fanout.targets {
        if target.state == TransportFanoutAttemptState::Accepted
            || !attempted.contains(&target.endpoint)
        {
            continue;
        }
        let accepted = report
            .accepted
            .iter()
            .any(|receipt| receipt.endpoint == target.endpoint);
        let failed = report
            .failed
            .iter()
            .find(|failure| failure.endpoint == target.endpoint);
        target.attempt_count = target.attempt_count.saturating_add(1);
        target.last_attempt_at = Some(attempted_at);
        if accepted {
            target.state = TransportFanoutAttemptState::Accepted;
            target.failure_code = None;
        } else {
            target.state = TransportFanoutAttemptState::AttemptedFailed;
            // Persist a coarse category only. Detailed transport errors may
            // contain endpoint-specific or otherwise identifying data.
            // Scope terminal retirement strictly to Welcome fanouts so legacy
            // pre-#2255 group evolution recovery stays unchanged (mdk#5185).
            target.failure_code = Some(
                if is_welcome {
                    failure_code_for_endpoint_failure(failed)
                } else if failed.is_none_or(|failure| failure.reason.is_empty()) {
                    "publish_failed"
                } else {
                    "transport_rejected"
                }
                .into(),
            );
        }
    }
}

impl OversizedEvent {
    pub(super) fn of_first_legacy_welcome_attempt(
        fanout: &DurableTransportFanout,
        result: &Result<TransportPublishReport, TransportAdapterError>,
        limits: &dyn cgka_traits::EventSizeLimits,
    ) -> Option<Self> {
        if !matches!(
            fanout.exact_message.envelope,
            TransportEnvelope::Welcome { .. }
        ) || fanout.possible_exposure
            || fanout.targets.iter().any(|target| {
                target.attempt_count != 0 || target.state == TransportFanoutAttemptState::Accepted
            })
        {
            return None;
        }
        let failures: &[TransportEndpointFailure] = match result {
            Ok(report) if report.accepted.is_empty() => &report.failed,
            Ok(_) => return None,
            Err(error) => error.publish_endpoint_failures(),
        };
        let size_class = cgka_traits::EventSizeClass::from_rejected_welcome_targets(
            fanout.target.endpoints(),
            failures,
            limits,
        )?;
        Some(Self {
            artifact: OversizedArtifact::Welcome,
            size_class,
        })
    }
}
