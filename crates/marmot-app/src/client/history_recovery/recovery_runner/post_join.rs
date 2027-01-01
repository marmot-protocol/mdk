//! Post-join collection belongs to the same runner as ordinary history debt.
//! A Welcome copy uses targeted group-subscription sync (never an account-wide
//! activation teardown, comparison grant, or native backward pager). Raw EOSE
//! starts maintenance grace; only the admitted coverage ledger ends that copy's
//! history fetch.

use std::collections::HashSet;

use cgka_traits::storage::StorageProvider;
use cgka_traits::{GroupId, MaintenancePhase, MaintenanceStorage, MaintenanceTrigger, MessageId};
use storage_sqlite::{TRANSPORT_RECONCILIATION_RETENTION_SECS, TransportReconciliationRoute};

use crate::AppError;
use crate::client::AppClient;

/// Ephemeral observation of a durable joined-copy fetch. A restart reconstructs
/// it with a fresh query; it never moves the durable grace or fetch deadline.
/// No identities from this structure are diagnostics.
pub(crate) struct Collection {
    copy: MessageId,
    pub(super) route: TransportReconciliationRoute,
    // Original requested range, never truncated for a completion claim.
    since: u64,
    required: Vec<String>,
    boundary: bool,
    // A complete-range certificate, distinct from the first raw boundary.
    acquired: bool,
    pub(super) until: u64,
    pub(super) active: bool,
    pub(super) collecting: bool,
}

impl AppClient {
    /// Whether `group_id` is projected and therefore eligible for post-join
    /// history collection. Shared with [`AppClient::post_join_owed`] so
    /// unprojected candidates (including groups that ended before their first
    /// projection) do not keep the worker waking every 15 s.
    pub(in crate::client) fn is_post_join_projected(&self, group_id: &GroupId) -> bool {
        self.state.groups.contains(group_id)
    }

    /// Whether `group_id` is currently skipped by post-join because it is
    /// terminal or unrecoverable, refreshing its cached `ChangeStamp` in place
    /// on a stamp miss so unrelated state writes on a still-skipped group do
    /// not falsely report owed post-join work or trip the missed-wake watchdog.
    pub(in crate::client) fn post_join_group_is_skipped(
        &self,
        group_id: &GroupId,
        stamp: marmot_session::ChangeStamp,
    ) -> bool {
        {
            let skipped = self
                .history_recovery
                .state
                .post_join_skipped_groups
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if skipped
                .get(group_id)
                .is_some_and(|cached| stamp.unchanged_since(cached))
            {
                return true;
            }
        }
        match self.runtime.group_record(group_id) {
            Ok(record) if record.is_terminal() || record.unrecoverable => {
                self.history_recovery
                    .state
                    .post_join_skipped_groups
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(group_id.clone(), stamp);
                true
            }
            Ok(_) => {
                self.history_recovery
                    .state
                    .post_join_skipped_groups
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(group_id);
                false
            }
            Err(error) => {
                let app_error = AppError::from(error);
                let unrecoverable = self.unrecoverable_fact(group_id, Err(&app_error));
                if unrecoverable.value {
                    if unrecoverable.settled {
                        self.history_recovery
                            .state
                            .post_join_skipped_groups
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .insert(group_id.clone(), stamp);
                    }
                    true
                } else {
                    self.history_recovery
                        .state
                        .post_join_skipped_groups
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(group_id);
                    false
                }
            }
        }
    }

    pub(crate) fn advance_runner_post_join(
        &mut self,
    ) -> futures::future::BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            let candidate_ids = self.runtime.owed_post_join_group_ids()?;
            let projected_candidates: Vec<GroupId> = candidate_ids
                .into_iter()
                .filter(|group_id| self.is_post_join_projected(group_id))
                .collect();
            if projected_candidates.is_empty()
                && self.history_recovery.state.runner_post_join.is_empty()
            {
                self.history_recovery
                    .state
                    .post_join_skipped_groups
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
                return Ok(());
            }
            let candidate_set: HashSet<&GroupId> = projected_candidates.iter().collect();
            self.history_recovery
                .state
                .post_join_skipped_groups
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|group_id, _| candidate_set.contains(group_id));

            let generations = self
                .runtime
                .group_change_generations(projected_candidates.iter());

            let mut eligible = Vec::new();
            for (group_id, generation) in projected_candidates.into_iter().zip(generations) {
                if self.post_join_group_is_skipped(&group_id, generation.state) {
                    continue;
                }
                eligible.push(group_id);
            }

            if eligible.is_empty() {
                self.history_recovery.state.runner_post_join.clear();
                return Ok(());
            }

            let storage = self.app.account_storage(&self.state.label)?;
            let app = storage.app_storage();
            let now = self.wall_now_seconds();
            let routes = self.recovery_runner_routes_at(now)?;
            let mut waiting = HashSet::new();
            for group_id in eligible {
                let fetch = self.runtime.post_join_history_fetch(&group_id)?;
                let obligations = self.runtime.maintenance_obligations_for_group(&group_id)?;
                let prerequisite = obligations.iter().find(|job| {
                    job.trigger == MaintenanceTrigger::PostJoin
                        && matches!(
                            job.phase,
                            MaintenancePhase::CatchUp
                                | MaintenancePhase::EoseTimeout
                                | MaintenancePhase::Grace
                        )
                });
                let owed = fetch
                    .as_ref()
                    .is_some_and(|fetch| fetch.completion.is_none());
                if !owed && prerequisite.is_none_or(|job| job.phase == MaintenancePhase::Grace) {
                    continue;
                }
                // Keep the current copy's identity even after its fetch ends. An
                // earlier copy's still-early self-update obligation cannot name it.
                let Some(copy) = fetch
                    .as_ref()
                    .map(|fetch| fetch.obligation_id.clone())
                    .or_else(|| prerequisite.map(|job| job.id.clone()))
                else {
                    continue;
                };
                let Some(route) = routes.iter().find(|route| {
                    route.group_id.as_deref() == Some(group_id.as_slice())
                        && route.goal_until.is_none()
                }) else {
                    continue;
                };
                if route.required.is_empty() {
                    continue;
                }
                waiting.insert(group_id.clone());
                if self
                    .history_recovery
                    .state
                    .runner_post_join
                    .get(&group_id)
                    .is_some_and(|collection| {
                        collection.copy == copy
                            && collection.route == route.route
                            && collection.required == route.required
                    })
                {
                    continue;
                }
                let since = self
                    .post_join_maintenance_since(&group_id)
                    .map_or(0, |stamp| stamp.0);
                let floor = since.max(now.saturating_sub(TRANSPORT_RECONCILIATION_RETENTION_SECS));
                // Earlier-copy coverage is not a query for this copy. The mark
                // also prevents an already-running old quantum from re-crediting
                // it. This creates debt without resetting any retry budget.
                app.uncover_recovery_coverage(
                    std::slice::from_ref(&route.route),
                    floor,
                    storage_sqlite::CopyFloorReason::Clamp,
                )?;
                self.history_recovery.state.runner_post_join.insert(
                    group_id,
                    Collection {
                        copy,
                        route: route.route.clone(),
                        since,
                        required: route.required.clone(),
                        boundary: false,
                        acquired: false,
                        until: now,
                        active: false,
                        collecting: true,
                    },
                );
            }
            self.history_recovery
                .state
                .runner_post_join
                .retain(|group, _| waiting.contains(group));
            if self.history_recovery.state.runner_post_join.is_empty() {
                return Ok(());
            }
            if self
                .history_recovery
                .state
                .runner_post_join
                .values()
                .any(|collection| !collection.active)
            {
                // Consume the uncover mark against any pre-existing live
                // generations first, breaking ONLY the newly joined/rejoined
                // route(s) on those old generations. Then subscribe or repack
                // ONLY those route families via targeted group sync (never
                // forcing an account-wide `require_fresh_activation()` teardown
                // of the inbox and unrelated healthy group subscriptions).
                self.record_native_coverage(&app).await;
                let already_present = {
                    let observation = self.adapter.replay_admission().await;
                    self.history_recovery
                        .state
                        .runner_post_join
                        .values()
                        .filter(|collection| !collection.active)
                        .filter_map(|collection| match collection.route {
                            TransportReconciliationRoute::Group(route_id)
                                if observation.sources().any(|source| {
                                    source.group_routes().any(|id| *id == route_id)
                                }) =>
                            {
                                Some(route_id)
                            }
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                };
                if !already_present.is_empty() {
                    self.adapter
                        .mark_group_routes_for_reissue(&already_present)
                        .await;
                }
                if let Err(error) = self.sync_runtime_groups().await {
                    if error.is_account_not_active() {
                        self.prepare_transport().await?;
                    } else {
                        return Err(error);
                    }
                }
                for collection in self.history_recovery.state.runner_post_join.values_mut() {
                    collection.active = true;
                }
                self.routing.wake_recovery_runner();
            }
            // Installation is the engine's collection-start hook. Under this
            // owner it means the targeted group-subscription sync and its
            // runnable debt, rather than a grant-owned temporary subscription.
            for group_id in self.history_recovery.state.runner_post_join.keys() {
                if self
                    .runtime
                    .post_join_history_fetch(group_id)?
                    .is_some_and(|fetch| fetch.completion.is_none() && fetch.deadline_at.is_none())
                {
                    self.runtime.start_post_join_history_fetch(group_id)?;
                }
                self.runtime
                    .mark_post_join_subscription_installed(group_id)?;
            }
            self.synchronize_native_replay().await?;
            self.synchronize_recovery_loss(&app)?;
            self.record_native_coverage(&app).await;
            let observation = self.adapter.replay_admission().await;
            let staged = app.staged_recovery_routes()?;
            for (group_id, collection) in &mut self.history_recovery.state.runner_post_join {
                let Some(route) = routes.iter().find(|route| route.route == collection.route)
                else {
                    continue;
                };
                let TransportReconciliationRoute::Group(route_id) = collection.route else {
                    continue;
                };
                let sources = observation
                    .sources()
                    .filter(|source| source.group_routes().any(|id| *id == route_id))
                    .collect::<Vec<_>>();
                let boundary = observation.loss.is_none()
                    && !sources.is_empty()
                    && route.required.iter().all(|relay| {
                        sources
                            .iter()
                            .flat_map(|source| source.endpoints())
                            .any(|endpoint| {
                                transport_nostr::canonical_relay(&endpoint.endpoint().0) == *relay
                                    && endpoint.live_count().is_some()
                            })
                    });
                // This owner cannot certify an older prefix merely because
                // an earlier copy left certificates below the retained window.
                let proven = collection.since
                    >= now.saturating_sub(TRANSPORT_RECONCILIATION_RETENTION_SECS)
                    && app.recovery_coverage_covers(
                        &collection.route,
                        &route.required,
                        collection.since,
                        collection.until,
                    )?;
                // A raw EOSE may describe only a clamped page. It starts
                // maintenance grace, but only the whole requested range ends
                // the query deadline. Once acquired, processing may finish
                // after that deadline; later loss still revokes Fetched.
                collection.acquired |= proven;
                collection.boundary |= boundary || proven;
                let covered = proven
                    && !staged.contains(&collection.route)
                    && sources.iter().all(|source| source.placed());
                let updates = if collection.boundary {
                    self.runtime.post_join_eose_updates(group_id)?
                } else {
                    Vec::new()
                };
                if !updates.is_empty() {
                    storage.with_transaction(|storage| {
                        for update in &updates {
                            storage.put_maintenance_obligation(update)?;
                        }
                        Ok::<_, cgka_traits::storage::StorageError>(())
                    })?;
                }
                let fetch = self.runtime.post_join_history_fetch(group_id)?;
                if fetch.is_some_and(|fetch| {
                    fetch.obligation_id == collection.copy && fetch.completion.is_none()
                }) {
                    if covered {
                        self.runtime
                            .finish_post_join_history_fetch(group_id, &collection.copy)?;
                        collection.collecting = false;
                    } else if !collection.acquired
                        && self
                            .runtime
                            .expire_post_join_history_fetch(group_id, &collection.copy)?
                            .is_some()
                    {
                        collection.collecting = false;
                    }
                } else if collection.boundary {
                    collection.collecting = false;
                }
            }
            Ok(())
        })
    }
}
