//! Account recovery seams. The recovery runner owns every history fetch
//! (mdk#2660 phase 4); this module keeps the account's native replay ingress
//! and flushes the recovery observations each seam owes the ledger.
use std::time::Duration;

use super::AppClient;
use crate::AppError;
#[cfg(test)]
use crate::unix_now_seconds;

use cgka_traits::storage::{StorageError, StorageProvider, StorageResult};

pub(crate) struct AccountRecoveryOwner {
    pub(super) native_batch: Option<transport_nostr_adapter::ReplayBatch>,
    pub(super) native_ingress: Option<transport_nostr_adapter::ReplayIngress>,
    pub(super) retained_spill: std::collections::HashMap<cgka_traits::MessageId, i64>,
    pub(super) native_cursor_target: Option<u64>,
    pub(super) native_receive_pending: bool,
    replay_sync: ReplaySynchronization,
    /// The replay generation the last full synchronization saw, authorized or
    /// not. The adapter bumps its generation only when its replay sources
    /// change; native progress re-sends the same one (mdk#2923 telemetry).
    replay_observed_generation: Option<u64>,
    /// The adapter's fence ticket at the last synchronization. It moves when
    /// a live count is admitted, which can be after its generation was
    /// synchronized (mdk#3333).
    replay_fence_ticket: Option<transport_nostr_adapter::ReplayFenceTicket>,
    /// The adapter's fence-held-frame generation at the last synchronization.
    /// It moves when a buffered live frame becomes held behind an already
    /// armed fence, so a `CursorPersistence::Frozen` wake-collection runner
    /// wakes to fetch only that held group.
    replay_fence_held_generation: Option<u64>,
    /// The adapter's live-tail-ended generation at the last synchronization.
    /// It moves when a standing live count ends on disconnect or post-EOSE
    /// `CLOSED`, so a paused recovery runner wakes to refresh recovery status
    /// even when no fence was armed and no frame or ledger write occurs.
    replay_live_tail_ended_generation: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplaySynchronization {
    Owed,
    Inactive(u64),
    Authorized(u64),
}

/// Wall-clock milliseconds, the precision recovery timestamps are stored at.
pub(crate) fn wall_now_ms() -> StorageResult<u64> {
    duration_ms(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default(),
    )
}

fn duration_ms(value: Duration) -> StorageResult<u64> {
    u64::try_from(value.as_millis()).map_err(|_| {
        StorageError::Serialization("recovery duration outside supported range".into())
    })
}

impl AccountRecoveryOwner {
    /// The last replay generation a synchronization saw is authorized. A new
    /// generation arrives on the adapter's replay watch, which wakes the
    /// worker, so this needs no adapter read.
    fn replay_settled(&self) -> bool {
        self.replay_observed_generation
            .is_some_and(|generation| self.native_replay_authorizes(generation))
    }

    pub(super) fn native_replay_authorizes(&self, generation: u64) -> bool {
        self.replay_sync == ReplaySynchronization::Authorized(generation)
    }

    /// Whether a full synchronization of `generation` would repeat the last
    /// one: it is authorized, or it was synchronized inactive and the adapter
    /// is still inactive. Activation re-runs it even without a new generation.
    fn native_replay_synchronized(&self, generation: u64, active: bool) -> bool {
        self.native_replay_authorizes(generation)
            || (!active && self.replay_sync == ReplaySynchronization::Inactive(generation))
    }

    pub(crate) fn open() -> Self {
        Self {
            native_batch: None,
            native_ingress: None,
            retained_spill: std::collections::HashMap::new(),
            native_cursor_target: None,
            native_receive_pending: false,
            replay_sync: ReplaySynchronization::Owed,
            replay_observed_generation: None,
            replay_fence_ticket: None,
            replay_fence_held_generation: None,
            replay_live_tail_ended_generation: None,
        }
    }

    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) fn test_replay_complete(&self) -> bool {
        matches!(self.replay_sync, ReplaySynchronization::Authorized(_))
    }
}

impl AppClient {
    /// Native ingress remains ordered. Its original windows become durable
    /// ledger debt, without legacy replay obligations or a coverage claim.
    /// The actual seal still checks this generation, placement and held frames
    /// under the plane's existing locks.
    async fn synchronize_runner_native_replay(
        &mut self,
        observation: transport_nostr_adapter::ReplayAdmissionStatus<'_>,
    ) -> Result<(), AppError> {
        let generation = observation.generation();
        let changed_generation = !self.recovery_owner.native_replay_authorizes(generation);
        self.recovery_owner.replay_sync = ReplaySynchronization::Owed;
        let active = observation.active();
        let floor = self
            .wall_now_seconds()
            .saturating_sub(storage_sqlite::TRANSPORT_RECONCILIATION_RETENTION_SECS);
        let routing = self.routing.snapshot();
        let mut goals = std::collections::BTreeMap::<u64, Vec<_>>::new();
        for source in observation.sources() {
            let routes = goals.entry(source.since().max(floor)).or_default();
            let mut groups = source.group_routes().peekable();
            if groups.peek().is_none() {
                routes.push(storage_sqlite::TransportReconciliationRoute::Inbox);
            } else {
                routes.extend(
                    groups
                        .copied()
                        .filter(|route| {
                            routing.group_routes.iter().any(|current| {
                                current.transport_group_id.as_slice() == route.as_slice()
                            })
                        })
                        .map(storage_sqlite::TransportReconciliationRoute::Group),
                );
            }
        }
        drop(observation);
        #[cfg(test)]
        if let Some((reached, release)) = self.test_replay_sync_gate.take() {
            let _ = reached.send(());
            let _ = release.await;
        }
        let storage = self.app.account_storage(&self.state.label)?;
        let app = storage.app_storage();
        self.synchronize_recovery_loss(&app)?;
        self.finish_runner_loss_import()?;
        storage.with_transaction(|_| {
            for (since, routes) in &goals {
                app.widen_recovery_coverage_goals(
                    routes,
                    *since,
                    storage_sqlite::CopyFloorReason::Clamp,
                )?;
            }
            Ok::<_, StorageError>(())
        })?;
        if changed_generation {
            self.wake_recovery_runner();
        }
        self.record_native_coverage(&app).await;
        // Permission means the input is placed or durably owed, never that a
        // full live EOSE proved complete history. A stale generation cannot seal.
        self.recovery_owner.replay_sync = if active {
            ReplaySynchronization::Authorized(generation)
        } else {
            ReplaySynchronization::Inactive(generation)
        };
        Ok(())
    }

    /// Copy limited native source facts, then persist without holding the
    /// adapter guard. The cursor seal rechecks the copied generation and current
    /// pending/loss facts; this is never exhaustive history or loss evidence.
    pub(crate) async fn synchronize_native_replay(&mut self) -> Result<(), AppError> {
        let adapter = self.adapter.clone();
        let observation = adapter.replay_admission().await;
        let generation = observation.generation();
        // The generation this pass synchronizes, recorded from the same
        // guarded snapshot it classifies and processes: the next full pass for
        // a later one counts as a source change (mdk#2923 telemetry).
        let previous = self
            .recovery_owner
            .replay_observed_generation
            .replace(generation);
        // A count admitted since the last look may have armed a fence, which
        // holds its groups' live frames until the runner answers it. Its EOSE
        // can arrive after the generation was synchronized, so wake the
        // runner even when the generation needs no new pass (mdk#3333).
        let ticket = observation.fence_ticket();
        let held_gen = observation.fence_held_generation();
        let tail_ended_gen = observation.live_tail_ended_generation();
        let ticket_changed =
            self.recovery_owner.replay_fence_ticket.replace(ticket) != Some(ticket);
        let held_changed = self
            .recovery_owner
            .replay_fence_held_generation
            .replace(held_gen)
            != Some(held_gen);
        let prev_tail_ended_gen = self
            .recovery_owner
            .replay_live_tail_ended_generation
            .replace(tail_ended_gen);
        let tail_ended_changed = prev_tail_ended_gen != Some(tail_ended_gen);
        let mut woke_for_ended_tails = false;
        if tail_ended_changed {
            let since = prev_tail_ended_gen.unwrap_or(0);
            match observation.live_tail_ended_units_since(since) {
                Some(units) if !units.is_empty() => {
                    let ended = units.into_iter().map(|(group_route, endpoint)| {
                        let route = match group_route {
                            Some(id) => storage_sqlite::TransportReconciliationRoute::Group(id),
                            None => storage_sqlite::TransportReconciliationRoute::Inbox,
                        };
                        crate::client::history_recovery::recovery_runner::UnitKey {
                            route,
                            relay: transport_nostr::canonical_relay(endpoint.as_str()),
                        }
                    });
                    self.routing.note_ended_live_tails(ended);
                    woke_for_ended_tails = true;
                }
                Some(_) => {}
                None => {
                    self.routing.note_ended_live_tails_all();
                    woke_for_ended_tails = true;
                }
            }
        }
        if !woke_for_ended_tails && (ticket_changed || held_changed || tail_ended_changed) {
            self.wake_recovery_runner();
        }
        if self
            .recovery_owner
            .native_replay_synchronized(generation, observation.active())
            && !self.delivery_loss_blocks_cursor()
        {
            return Ok(());
        }
        // Each full synchronization is timed under its trigger: a changed
        // source set (a new generation) or a retry of one that did not
        // authorize, each with or without admission still pending. Success
        // means it authorized the generation (mdk#2923).
        let reason = match (
            previous == Some(generation),
            observation.pending || observation.spill_pending,
        ) {
            (false, false) => crate::RuntimePerformanceOperation::ReplaySyncSourcesChanged,
            (false, true) => crate::RuntimePerformanceOperation::ReplaySyncSourcesChangedPending,
            (true, false) => crate::RuntimePerformanceOperation::ReplaySyncRetry,
            (true, true) => crate::RuntimePerformanceOperation::ReplaySyncRetryPending,
        };
        let span = self
            .runtime_telemetry
            .as_ref()
            .map(|telemetry| telemetry.observe(reason));
        let result = self.synchronize_runner_native_replay(observation).await;
        if let Some(span) = span {
            // The adapter may have moved on while this ran; the pass succeeded
            // if the generation it holds now is authorized.
            let current = self.adapter.replay_admission().await.generation();
            span.finish(match &result {
                Err(_) => marmot_observability::Outcome::Failure,
                Ok(()) if self.recovery_owner.native_replay_authorizes(current) => {
                    marmot_observability::Outcome::Success
                }
                Ok(()) => marmot_observability::Outcome::NotReady,
            });
        }
        result
    }

    /// Floor of a joined group's post-join maintenance REQ: the creation of the
    /// Welcome that installed this copy, less the clock-skew allowance.
    ///
    /// The member cannot open anything older than its join epoch, and the
    /// commits it must see before its first self-update were made after that
    /// Welcome, however late the member processed it. So the anchor is the
    /// Welcome, which the engine clamps to no later than the join, and never
    /// the local join time. `None`, a full-history request, when the copy has
    /// no Welcome time.
    pub(crate) fn post_join_maintenance_since(
        &self,
        group_id: &cgka_traits::GroupId,
    ) -> Option<cgka_traits::transport::Timestamp> {
        self.runtime
            .group_record(group_id)
            .ok()?
            .local_copy_welcome_created_at
            .map(|created_at| crate::history_floor(created_at.0))
    }

    /// Imported ledger debt replaces the cursor's loss fence. This is a
    /// durable handoff, not proof of recovery and not a recovery-success metric.
    pub(crate) fn finish_runner_loss_import(&mut self) -> Result<bool, AppError> {
        let storage = self.app.account_storage(&self.state.label)?;
        let app = storage.app_storage();
        let entries = app
            .converted_recovery_loss()?
            .into_iter()
            .filter(|entry| entry.account_label == self.state.label)
            .collect::<Vec<_>>();
        let observed = self.adapter.pending_delivery_overflow();
        if let Some(observed) = observed {
            self.delivery_overflow_recovery_pending = true;
            let contains = |cause, token, count| {
                entries.iter().any(|entry| {
                    entry.cause == cause
                        && entry.watermarks.iter().any(|watermark| {
                            watermark.marker_token == token && watermark.observed_count == count
                        })
                })
            };
            if (observed.dropped > 0
                && !contains(
                    storage_sqlite::RecoveryLossCause::Queue,
                    observed.marker_token,
                    observed.dropped,
                ))
                || (observed.notification_losses > 0
                    && !contains(
                        storage_sqlite::RecoveryLossCause::NotificationConsumer,
                        observed.notification_token,
                        0,
                    ))
            {
                return Ok(false);
            }
            // Exact current counters, durable marker, no marker writer still
            // running and no queued signal. The plane holds all these checks
            // under its own lock; a concurrent new omission keeps its guard.
            if !self.adapter.finish_delivery_overflow_recovery(observed) {
                return Ok(false);
            }
        }
        let restore_token = observed.map(|observed| observed.marker_token).or_else(|| {
            entries
                .iter()
                .flat_map(|entry| &entry.watermarks)
                .next()
                .map(|mark| mark.marker_token)
        });
        let reclaimed = storage.with_transaction(|_| {
            for entry in &entries {
                if !app.reclaim_converted_recovery_loss(entry)? {
                    return Err(StorageError::NotFound);
                }
            }
            Ok::<_, StorageError>(())
        });
        if let Err(error) = reclaimed {
            self.delivery_overflow_recovery_pending = true;
            if let Some(token) = restore_token {
                self.adapter.restore_delivery_overflow_guard(token);
            }
            return Err(error.into());
        }
        let pending = self.adapter.pending_delivery_overflow();
        self.delivery_overflow_recovery_pending = pending.is_some();
        self.delivery_overflow_recovery_marker_token = pending.map(|pending| pending.marker_token);
        Ok(!self.delivery_overflow_recovery_pending)
    }

    /// Whether recovery may contact any relay of the account's routes. With
    /// none, no grant can be selected, so no caller should wait for a credit.
    pub(crate) fn recovery_endpoints_admitted(&self) -> bool {
        let routing = self.routing.snapshot();
        !self
            .adapter
            .recovery_admitted_endpoints(&routing.local_inbox_endpoints)
            .is_empty()
            || routing.group_routes.iter().any(|route| {
                !self
                    .adapter
                    .recovery_admitted_endpoints(&route.endpoints)
                    .is_empty()
            })
    }

    /// Whether the recovery seam still has work to repeat: a buffered
    /// epoch-gap arm write, an unauthorized replay generation, delivery loss
    /// that blocks the cursor, or a recovery demand the seam itself still owes
    /// (a pending terminal-group `EpochGap` retirement or an active non-`EpochGap`
    /// demand). Non-terminal `EpochGap` rows are driven by the recovery runner
    /// on `account_recovery_epoch_gaps.next_retry_at_seconds`, so they must not
    /// keep the 15 s worker seam polling while sleeping in backoff (mdk#3941,
    /// mdk#3265). Memory and at most one read, no writer; a failed read counts
    /// as owed.
    ///
    /// While the adapter is inactive (offline, or no relays) the replay
    /// generation never authorizes, so this stays true, and the worker keeps
    /// the tick's 15 s cadence for the seam; since mdk#3238 a repeat pass
    /// returns early and writes nothing.
    pub(crate) fn recovery_owed(&self) -> bool {
        self.recovery_owed_given(None)
    }

    /// Same as [`Self::recovery_owed`], reusing the pending recovery demands
    /// slice the caller has just read instead of querying SQLite twice.
    ///
    /// Active non-terminal `EpochGap` rows sleep in runner-owned backoff
    /// (`account_recovery_epoch_gaps.next_retry_at_seconds`) and do not keep
    /// the 15 s seam polling, while pending terminal-group retirements and
    /// non-`EpochGap` active demands still do.
    pub(crate) fn recovery_owed_given(
        &self,
        demands: Option<&[storage_sqlite::RecoveryDemand]>,
    ) -> bool {
        if self.history_recovery.has_buffered_epoch_gap_arms()
            || !self.recovery_owner.replay_settled()
            || self.delivery_loss_blocks_cursor()
        {
            return true;
        }
        match demands {
            Some(demands) => self.has_seam_owed_recovery_demands(demands),
            None => self
                .app
                .account_storage(&self.state.label)
                .and_then(|storage| {
                    Ok(self.has_seam_owed_recovery_demands(
                        &storage.app_storage().pending_recovery_demands()?,
                    ))
                })
                .unwrap_or(true),
        }
    }

    /// Whether `demands` contains any obligation the 15 s recovery seam itself
    /// must repeat: a pending `EpochGap` retirement for a terminal group
    /// (active or parked), or any active non-`EpochGap` demand. Active
    /// non-terminal `EpochGap` rows are runner-owned and sleep on
    /// `account_recovery_epoch_gaps.next_retry_at_seconds`.
    fn has_seam_owed_recovery_demands(&self, demands: &[storage_sqlite::RecoveryDemand]) -> bool {
        demands.iter().any(|demand| match demand.cause {
            storage_sqlite::RecoveryCause::EpochGap => {
                demand.group_id.as_ref().is_some_and(|group| {
                    crate::client::group_is_terminal(
                        &self.runtime,
                        &cgka_traits::GroupId::new(group.clone()),
                    )
                })
            }
            _ => demand.eligibility != storage_sqlite::RecoveryEligibility::NeedsDeepRepair,
        })
    }

    /// Whether `demands` contains any obligation the ledger still reports as
    /// pending/deferred: any active (non-parked) demand, or a parked `EpochGap`
    /// demand for a terminal group whose retirement has not landed yet.
    pub(in crate::client) fn has_actionable_recovery_demands(
        &self,
        demands: &[storage_sqlite::RecoveryDemand],
    ) -> bool {
        demands.iter().any(|demand| {
            demand.eligibility != storage_sqlite::RecoveryEligibility::NeedsDeepRepair
                || (demand.cause == storage_sqlite::RecoveryCause::EpochGap
                    && demand.group_id.as_ref().is_some_and(|group| {
                        crate::client::group_is_terminal(
                            &self.runtime,
                            &cgka_traits::GroupId::new(group.clone()),
                        )
                    }))
        })
    }

    /// Whether post-join history collection has work: a collection in
    /// progress, or a projected candidate group whose post-join fetch or
    /// catch-up is still open and not already cached as skipped (terminal or
    /// unrecoverable). One read; a failed read counts as owed (mdk#2923).
    /// Nothing is owed while cursors are frozen or maintenance is paused,
    /// since the advance then holds and fetches nothing.
    pub(crate) fn post_join_owed(&self) -> bool {
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen
            || self.runtime.maintenance_is_paused()
        {
            return false;
        }
        if self.history_recovery.has_post_join_collections() {
            return true;
        }
        let Ok(candidate_ids) = self.runtime.owed_post_join_group_ids() else {
            return true;
        };
        let projected_candidates: Vec<cgka_traits::GroupId> = candidate_ids
            .into_iter()
            .filter(|group_id| self.is_post_join_projected(group_id))
            .collect();
        if projected_candidates.is_empty() {
            return false;
        }
        let skipped = self.history_recovery.post_join_skipped_groups();
        if skipped.is_empty() {
            return true;
        }
        let generations = self
            .runtime
            .group_change_generations(projected_candidates.iter());
        projected_candidates
            .into_iter()
            .zip(generations)
            .any(|(group_id, generation)| {
                !skipped
                    .get(&group_id)
                    .is_some_and(|stamp| generation.state.unchanged_since(stamp))
            })
    }

    /// Flush recovery observations at a recovery seam: synchronize native
    /// replay facts, import loss, retry buffered epoch-gap arms and consume
    /// released receipts. A wake-collection
    /// (`CursorPersistence::Frozen`) process leaves them to an Advance runtime.
    /// The recovery runner owns every history fetch (mdk#2660 phase 4).
    pub(crate) async fn refresh_account_recovery(&mut self) -> Result<(), AppError> {
        self.synchronize_native_replay().await?;
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen {
            return Ok(());
        }
        let storage = self.app.account_storage(&self.state.label)?;
        self.synchronize_recovery_loss(&storage.app_storage())?;
        // Failed detector persistence is retried here. These observations
        // carry demand only; SQL remains the retry authority.
        self.flush_epoch_gap_arms()?;
        drop(self.transport_receipts()?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn native_app() -> impl Future<
        Output = (
            tempfile::TempDir,
            crate::MarmotApp,
            Arc<crate::tests::ScriptedPushRelayClient>,
        ),
    > {
        crate::client::boxed(|| async {
            let dir = tempfile::tempdir().unwrap();
            crate::AccountHome::open(dir.path())
                .create_account("alice")
                .unwrap();
            let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
            // These tests answer each REQ themselves, to see the owner before
            // and after its EOSE.
            relay.hold_replies(Some(crate::tests::every_reply));
            let mut app = crate::MarmotApp::with_relay(dir.path(), "wss://relay.example")
                .with_test_relay_client(relay.clone());
            app.inner_mut().relay_plane =
                crate::MarmotRelayPlane::new_with_directory_fetcher_for_test(
                    Some(Duration::from_secs(120)),
                    relay.clone(),
                    relay.clone(),
                    app.inner.config.allow_loopback_relay_endpoints,
                );
            relay.connect_relays(&["wss://relay.example"]).await;
            (dir, app, relay)
        })
    }

    async fn native_fixture() -> (
        tempfile::TempDir,
        crate::MarmotApp,
        Arc<crate::tests::ScriptedPushRelayClient>,
        AppClient,
    ) {
        let (dir, app, relay) = native_app().await;
        let client = crate::tests::client_on_app_relay_plane(&app, "alice").await;
        (dir, app, relay, client)
    }

    fn spans_for(
        telemetry: &marmot_observability::PerformanceRecorder,
        op: crate::RuntimePerformanceOperation,
    ) -> (u64, u64) {
        telemetry
            .snapshot()
            .runtime_operations
            .into_iter()
            .find(|snapshot| snapshot.operation == op)
            .map(|snapshot| (snapshot.completed, snapshot.successes))
            .unwrap()
    }

    /// #2793: an unadmitted, unfloored inbox scope an earlier owner left
    /// behind must not broaden a newly current group's live REQ after
    /// conversion. The runner keeps the inbox debt without inheriting its
    /// query floor.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn runner_owned_inbox_debt_does_not_lower_a_new_groups_live_req() {
        use cgka_traits::transport::Timestamp;
        use transport_nostr_adapter::NostrSubscription;
        let (_dir, app, relay) = native_app().await;
        // Durable inbox loss predating the saved cursor: opening the account
        // imports it into inbox ledger debt without lowering a new group's live
        // REQ floor.
        let cursor = unix_now_seconds().saturating_sub(60);
        let mut state = app.load_state("alice").unwrap();
        state.last_transport_timestamp = Some(cursor);
        app.save_state(&state).unwrap();
        let ledger = app.account_storage("alice").unwrap().app_storage();
        let inbox = storage_sqlite::TransportReconciliationRoute::Inbox;
        let older = cursor.saturating_sub(600);
        ledger
            .record_account_recovery_loss_routed(
                "alice",
                storage_sqlite::RecoveryLossCause::Queue,
                7,
                1,
                cursor,
                Some(older),
                Some(&[(inbox.clone(), older)]),
            )
            .unwrap();

        let mut client = crate::tests::client_on_app_relay_plane(&app, "alice").await;
        let before = relay.accepted_subscriptions().len();
        let group = client
            .create_group("new route while inbox owes", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let live_since = relay
            .accepted_subscriptions()
            .into_iter()
            .skip(before)
            .filter_map(|subscription| match subscription {
                NostrSubscription::Group {
                    group_id, since, ..
                } if group_id == group => Some(since),
                NostrSubscription::GroupBatch { routes, since, .. }
                    if routes.iter().any(|route| route.group_id == group) =>
                {
                    Some(since)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(
            !live_since.is_empty(),
            "a real live group REQ must have been issued"
        );
        let expected = Some(Timestamp(cursor.saturating_sub(120)));
        assert!(
            live_since.iter().all(|since| *since == expected),
            "new group's live REQs {live_since:?}, expected {expected:?}"
        );
        assert!(
            ledger.recovery_coverage_goal(&inbox).unwrap().unwrap() < cursor - 120,
            "inbox debt stays older than the new group's live range"
        );
        assert!(
            ledger
                .recovery_coverage_ranges(&inbox, "wss://relay.example")
                .unwrap()
                .is_empty(),
            "the inbox has not answered or proved coverage"
        );
        assert!(
            ledger
                .pending_recovery_demands()
                .unwrap()
                .iter()
                .all(|demand| demand.cause != storage_sqlite::RecoveryCause::SubscriptionReplay)
        );
    }

    /// Each full replay synchronization is timed under its trigger: opening
    /// the transport syncs a new generation, a sync on a generation that did
    /// not authorize is a retry, and an authorized generation records nothing
    /// (mdk#2923).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn native_replay_synchronization_is_timed_by_trigger() {
        use crate::RuntimePerformanceOperation as Op;
        let (_dir, _app, relay, mut client) = native_fixture().await;
        let telemetry = marmot_observability::PerformanceRecorder::default();
        client.runtime_telemetry = Some(telemetry.clone());
        let spans = |op| spans_for(&telemetry, op);
        client.prepare_transport().await.unwrap();
        assert!(
            spans(Op::ReplaySyncSourcesChanged).0 >= 1,
            "opening the transport syncs its first generation"
        );
        relay.answer_held_replies().await;
        client.synchronize_native_replay().await.unwrap();
        let generation = client.adapter.replay_admission().await.generation();
        assert!(client.recovery_owner.native_replay_authorizes(generation));

        let (retries, retry_successes) = spans(Op::ReplaySyncRetry);
        let changed = spans(Op::ReplaySyncSourcesChanged);
        client.recovery_owner.replay_sync = ReplaySynchronization::Owed;
        client.synchronize_native_replay().await.unwrap();
        assert_eq!(
            spans(Op::ReplaySyncRetry),
            (retries + 1, retry_successes + 1),
            "the same generation again is a retry, and it authorizes"
        );
        assert_eq!(spans(Op::ReplaySyncSourcesChanged), changed);

        client.synchronize_native_replay().await.unwrap();
        assert_eq!(
            spans(Op::ReplaySyncRetry),
            (retries + 1, retry_successes + 1),
            "an authorized generation records nothing"
        );
    }

    /// An inactive adapter's generation never authorizes, but a repeat pass
    /// on it while still inactive has nothing new to record and is skipped,
    /// so an offline account's idle ticks take no writer (mdk#3238).
    /// Activation re-runs the pass even on the same generation.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_inactive_generation_is_synchronized_once_until_activation() {
        use crate::RuntimePerformanceOperation as Op;
        let telemetry = marmot_observability::PerformanceRecorder::default();
        let passes = || {
            telemetry
                .snapshot()
                .runtime_operations
                .into_iter()
                .filter(|snapshot| {
                    matches!(
                        snapshot.operation,
                        Op::ReplaySyncSourcesChanged
                            | Op::ReplaySyncSourcesChangedPending
                            | Op::ReplaySyncRetry
                            | Op::ReplaySyncRetryPending
                    )
                })
                .map(|snapshot| snapshot.completed)
                .sum::<u64>()
        };
        let (_dir, app, relay, mut client) = native_fixture().await;
        client.runtime_telemetry = Some(telemetry.clone());
        client.prepare_transport().await.unwrap();
        relay.answer_held_replies().await;
        client.synchronize_native_replay().await.unwrap();
        // Offline: the account's route set is gone from the adapter.
        app.inner
            .relay_plane
            .deactivate_account_context(client.adapter.account_id())
            .await
            .unwrap();
        let inactive = client.adapter.replay_admission().await;
        assert!(!inactive.active());
        let generation = inactive.generation();
        drop(inactive);
        let before = passes();
        client.synchronize_native_replay().await.unwrap();
        assert_eq!(passes(), before + 1, "the first inactive pass runs in full");
        assert!(!client.recovery_owner.native_replay_authorizes(generation));
        client.synchronize_native_replay().await.unwrap();
        assert_eq!(
            passes(),
            before + 1,
            "a repeat on the same inactive generation is skipped"
        );

        // Reconnecting synchronizes the account again until it authorizes.
        client.prepare_transport().await.unwrap();
        relay.answer_held_replies().await;
        client.synchronize_native_replay().await.unwrap();
        let generation = client.adapter.replay_admission().await.generation();
        assert!(client.recovery_owner.native_replay_authorizes(generation));
    }

    /// A pass records the generation it synchronized, not one the adapter
    /// moved to while it ran: the first full pass for the later generation
    /// still counts as a source change (mdk#2923).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_generation_change_during_a_pass_counts_as_a_source_change() {
        use crate::RuntimePerformanceOperation as Op;
        let (_dir, _app, relay, mut client) = native_fixture().await;
        let telemetry = marmot_observability::PerformanceRecorder::default();
        client.runtime_telemetry = Some(telemetry.clone());
        let changed = || spans_for(&telemetry, Op::ReplaySyncSourcesChanged).0;
        client.prepare_transport().await.unwrap();
        relay.answer_held_replies().await;
        client.synchronize_native_replay().await.unwrap();
        let first = client.adapter.replay_admission().await.generation();
        assert!(client.recovery_owner.native_replay_authorizes(first));

        // A full pass on the first generation, which the adapter leaves for
        // the second while the pass is paused after its snapshot.
        client.recovery_owner.replay_sync = ReplaySynchronization::Owed;
        let (reached_tx, reached) = tokio::sync::oneshot::channel();
        let (release, release_rx) = tokio::sync::oneshot::channel();
        client.test_replay_sync_gate = Some((reached_tx, release_rx));
        let adapter = client.adapter.clone();
        let (pass, ()) = tokio::join!(client.synchronize_native_replay(), async move {
            reached.await.unwrap();
            adapter.change_replay_sources_for_test().await;
            release.send(()).unwrap();
        });
        pass.unwrap();
        let second = client.adapter.replay_admission().await.generation();
        assert_ne!(second, first, "the adapter moved on during the pass");
        assert_eq!(
            client.recovery_owner.replay_observed_generation,
            Some(first)
        );

        assert!(!client.recovery_owner.native_replay_authorizes(second));
        assert_eq!(
            client
                .adapter
                .seal_transport_cursor(Some(unix_now_seconds()), |status| {
                    client
                        .recovery_owner
                        .native_replay_authorizes(status.generation())
                }),
            None,
            "the stale pass cannot authorize a save on the replacement source"
        );
        let before = changed();
        client.synchronize_native_replay().await.unwrap();
        assert_eq!(changed(), before + 1, "the second generation's first pass");
        assert!(client.recovery_owner.native_replay_authorizes(second));
    }

    /// Neither an active sleeping `EpochGap` (driven by the recovery runner on
    /// `account_recovery_epoch_gaps.next_retry_at_seconds`) nor a parked
    /// (`NeedsDeepRepair`) `EpochGap` keeps the 15 s recovery seam owed. Only
    /// seam-owned work does: buffered arm writes, unsettled replay,
    /// cursor-blocking delivery loss, or pending terminal-group retirement.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn parked_epoch_gap_demand_does_not_keep_recovery_owed() {
        let (_dir, app, relay, mut client) = native_fixture().await;
        let group = client
            .create_group("parked-gap", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        client.prepare_transport().await.unwrap();
        relay.answer_held_replies().await;
        client.synchronize_native_replay().await.unwrap();
        assert!(!client.recovery_owed(), "settled account starts quiet");

        let storage = app.account_storage("alice").unwrap();
        let epoch = client.runtime.group_record(&group).unwrap().epoch.0;
        storage
            .app_storage()
            .arm_epoch_backfill_intents(&[storage_sqlite::StoredEpochBackfillIntent {
                group_id_hex: hex::encode(group.as_slice()),
                stalled_epoch: epoch,
            }])
            .unwrap();
        assert!(
            !client.recovery_owed(),
            "active non-terminal epoch-gap demand is runner-owned and must not keep the 15 s seam owed"
        );
        assert_eq!(
            client.refresh_pending_recovery().await.unwrap(),
            crate::client::EpochBackfillRunOutcome::Deferred
        );
        assert_eq!(client.recovery_seam_owed, Some(false));

        // Seam-owned work still keeps the 15 s retry owed: buffered arm writes,
        // unsettled replay, and cursor-blocking delivery loss.
        client
            .history_recovery
            .test_state()
            .pending_recovery_arm_writes
            .insert(group.clone(), epoch);
        assert!(
            client.recovery_owed(),
            "buffered epoch-gap arm write must keep recovery owed"
        );
        client
            .history_recovery
            .test_state()
            .pending_recovery_arm_writes
            .clear();
        assert!(!client.recovery_owed());

        let saved_sync = client.recovery_owner.replay_sync;
        client.recovery_owner.replay_sync = ReplaySynchronization::Owed;
        assert!(
            client.recovery_owed(),
            "unsettled replay must keep recovery owed"
        );
        client.recovery_owner.replay_sync = saved_sync;
        assert!(!client.recovery_owed());

        client.delivery_overflow_recovery_pending = true;
        assert!(
            client.recovery_owed(),
            "cursor-blocking delivery loss must keep recovery owed"
        );
        client.delivery_overflow_recovery_pending = false;
        assert!(!client.recovery_owed());

        let gap_id = storage
            .app_storage()
            .pending_recovery_demands()
            .unwrap()
            .into_iter()
            .find(|demand| demand.cause == storage_sqlite::RecoveryCause::EpochGap)
            .expect("armed epoch-gap demand")
            .ticket
            .id;
        crate::client::history_recovery::history_notices::park_recovery_for_test(&storage, gap_id);

        assert!(
            !client.recovery_owed(),
            "parked epoch-gap demand must not keep the 15 s recovery seam owed"
        );
        assert_eq!(
            client.refresh_pending_recovery().await.unwrap(),
            crate::client::EpochBackfillRunOutcome::NotPending
        );
        assert_eq!(client.recovery_seam_owed, Some(false));

        // If the group becomes terminal while the parked demand is still in
        // storage (for example after a transient retirement failure), the seam
        // stays owed until retirement clears the row.
        {
            use cgka_traits::storage::GroupStorage;
            let mut record = storage.get_group(&group).unwrap();
            record.removed = true;
            storage.put_group(&record).unwrap();
        }
        assert!(
            client.recovery_owed(),
            "parked epoch-gap demand for a terminal group must keep recovery owed until retired"
        );
        client.fail_next_terminal_recovery_retire = true;
        assert_eq!(
            client.refresh_pending_recovery().await.unwrap(),
            crate::client::EpochBackfillRunOutcome::Deferred
        );
        assert_eq!(client.recovery_seam_owed, Some(true));
        // The retry pass retires the terminal row and quiesces the seam.
        assert_eq!(
            client.refresh_pending_recovery().await.unwrap(),
            crate::client::EpochBackfillRunOutcome::NotPending
        );
        assert_eq!(client.recovery_seam_owed, Some(false));
        assert!(!client.recovery_owed());
    }

    /// When a group's live REQ receives EOSE and then `CLOSED` before the
    /// recovery runner surveys it (coalesced between two surveys),
    /// `synchronize_native_replay` must forward the exact ended `(route, relay)`
    /// unit into `AppTransportRouting` and wake the recovery runner (`mdk#4625`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn synchronize_native_replay_forwards_coalesced_eose_and_closed_ended_live_tail_units() {
        let (_dir, app, relay, mut client) = native_fixture().await;
        let group = client
            .create_group("coalesced-eose-closed", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let group_hex = hex::encode(group.as_slice());
        let nostr_group_id: [u8; 32] = hex::decode(
            &app.load_state("alice")
                .unwrap()
                .groups
                .iter()
                .find(|record| record.group_id_hex == group_hex)
                .expect("created group persisted")
                .nostr_routing
                .nostr_group_id_hex,
        )
        .unwrap()
        .try_into()
        .unwrap();
        let route = storage_sqlite::TransportReconciliationRoute::Group(nostr_group_id);

        // Open transport while replies are held so no EOSE has arrived yet, and
        // establish the pre-EOSE `replay_live_tail_ended_generation` baseline.
        client.prepare_transport().await.unwrap();
        client.synchronize_native_replay().await.unwrap();
        let mut wake = client.routing.recovery_runner_wake().subscribe();
        let _ = wake.borrow_and_update();

        // Find the live group REQ id and endpoint, then coalesce EOSE + CLOSED
        // before calling `synchronize_native_replay`.
        let (group_sub_id, endpoint) = {
            let obs = client.adapter.replay_admission().await;
            obs.sources()
                .find_map(|source| {
                    source
                        .group_routes()
                        .any(|r| *r == nostr_group_id)
                        .then(|| {
                            let ep = source.endpoints().next().expect("group endpoint");
                            (source.id().to_owned(), ep.endpoint().clone())
                        })
                })
                .expect("active group live REQ")
        };

        relay.answer_held_replies().await;
        relay
            .close_subscription(&endpoint, &group_sub_id, "request refused")
            .await;

        client.synchronize_native_replay().await.unwrap();
        assert!(
            wake.has_changed().unwrap(),
            "coalesced EOSE+CLOSED must wake the recovery runner"
        );
        let ended = client
            .routing
            .recovery_runner_ended_live_tails()
            .lock()
            .unwrap()
            .units
            .clone();
        assert!(
            ended.contains(&crate::client::history_recovery::recovery_runner::UnitKey {
                route,
                relay: transport_nostr::canonical_relay(endpoint.as_str()),
            }),
            "synchronize_native_replay must forward the exact ended (route, relay) unit (len={})",
            ended.len()
        );
    }
}
