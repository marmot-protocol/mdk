use std::collections::HashSet;

use cgka_traits::MARMOT_APP_EVENT_KIND_POLL;
use cgka_traits::app_components::{
    GROUP_AVATAR_URL_COMPONENT_ID, GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
    GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
    GROUP_MESSAGE_RETENTION_COMPONENT_ID, GROUP_PROFILE_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID,
};
use cgka_traits::app_event::MarmotAppEvent as MarmotInnerEvent;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::storage::{GroupStorage, MessageStorage, StorageProvider};
use cgka_traits::{GroupId, TransportGroupSubscription};
use storage_sqlite::StoredNostrRoute;

use crate::groups::{
    CARRIED_OPAQUE_COMPONENTS, EventGroupProjection, GroupConfirmationProjection, add_group,
    event_group_id, is_carried_opaque_component,
};
use crate::{
    AppError, AppGroupAdminPolicyComponent, AppGroupAvatarUrlComponent,
    AppGroupEncryptedMediaComponent, AppGroupImageInput, AppGroupMessageRetentionComponent,
    AppGroupNostrRoutingComponent, AppGroupOpaqueComponent, AppGroupProfileComponent,
    AppGroupRecord, AppMessageProjection, AppPriorNostrRoute, AppProjectionUpdate,
    AppTransportRouting, ChatListUpdateTrigger, SecureDeleteExpiredResult,
};

use super::AppClient;

#[derive(Clone, Debug)]
pub(crate) struct VerifiedReInitOrigin {
    pub(crate) edge: cgka_traits::GroupReInitLineageEdge,
    pub(crate) welcome_verified: bool,
    pub(crate) joined_via_welcome: bool,
}

/// Captures in-memory `AppClient` projection state mutated inside an outermost
/// `with_app_storage_tx` closure so any error — including a failed outer SQLite
/// `COMMIT` after `save_state` cleared dirty sets — restores exact retry state.
struct AppStorageTxSnapshot {
    state_groups: crate::group_mirror::GroupMirror,
    stale_projection_groups: HashSet<GroupId>,
    pending_applied_effects: std::collections::VecDeque<super::sync::PendingAppliedEffects>,
    pending_application_event_acks: HashSet<cgka_traits::MessageId>,
    pending_group_projection_updates: HashSet<String>,
    pending_local_group_deletion_frontier_clears: std::collections::HashMap<String, u64>,
    pending_settled_scrub_groups: Vec<GroupId>,
    pending_retention_prune_groups: Vec<GroupId>,
    pending_reinit_stitch_after_commit: bool,
    retained_projection_failures: u32,
    pending_projection_updates: Vec<crate::AppProjectionUpdate>,
    pending_applied_sync_summary: crate::SyncSummary,
    pending_runtime_group_subscription_refresh: bool,
    saved_transport_timestamp: Option<u64>,
    pending_seen_event_count: usize,
    observed_commit_version: Option<u64>,
    pending_member_add_push_shares: HashSet<GroupId>,
    pending_own_add_push_snapshots: std::collections::HashMap<GroupId, u64>,
}

impl AppStorageTxSnapshot {
    fn capture(client: &AppClient) -> Self {
        Self {
            state_groups: client.state.groups.clone(),
            stale_projection_groups: client.stale_projection_groups.clone(),
            pending_applied_effects: client.pending_applied_effects.clone(),
            pending_application_event_acks: client.pending_application_event_acks.clone(),
            pending_group_projection_updates: client.pending_group_projection_updates.clone(),
            pending_local_group_deletion_frontier_clears: client
                .pending_local_group_deletion_frontier_clears
                .clone(),
            pending_settled_scrub_groups: client.pending_settled_scrub_groups.clone(),
            pending_retention_prune_groups: client.pending_retention_prune_groups.clone(),
            pending_reinit_stitch_after_commit: client.pending_reinit_stitch_after_commit,
            retained_projection_failures: client.retained_projection_failures,
            pending_projection_updates: client.pending_projection_updates.clone(),
            pending_applied_sync_summary: client.pending_applied_sync_summary.clone(),
            pending_runtime_group_subscription_refresh: client
                .pending_runtime_group_subscription_refresh,
            saved_transport_timestamp: client.saved_transport_timestamp,
            pending_seen_event_count: client.pending_seen_event_count,
            observed_commit_version: client.observed_commit_version,
            pending_member_add_push_shares: client.pending_member_add_push_shares.clone(),
            pending_own_add_push_snapshots: client.pending_own_add_push_snapshots.clone(),
        }
    }

    fn restore(self, client: &mut AppClient) {
        client.state.groups = self.state_groups;
        client.stale_projection_groups = self.stale_projection_groups;
        client.pending_applied_effects = self.pending_applied_effects;
        client.pending_application_event_acks = self.pending_application_event_acks;
        client.pending_group_projection_updates = self.pending_group_projection_updates;
        client.pending_local_group_deletion_frontier_clears =
            self.pending_local_group_deletion_frontier_clears;
        client.pending_settled_scrub_groups = self.pending_settled_scrub_groups;
        client.pending_retention_prune_groups = self.pending_retention_prune_groups;
        client.pending_reinit_stitch_after_commit = self.pending_reinit_stitch_after_commit;
        client.retained_projection_failures = self.retained_projection_failures;
        client.pending_projection_updates = self.pending_projection_updates;
        client.pending_applied_sync_summary = self.pending_applied_sync_summary;
        client.pending_runtime_group_subscription_refresh =
            self.pending_runtime_group_subscription_refresh;
        client.saved_transport_timestamp = self.saved_transport_timestamp;
        client.pending_seen_event_count = self.pending_seen_event_count;
        client.observed_commit_version = self.observed_commit_version;
        client.pending_member_add_push_shares = self.pending_member_add_push_shares;
        client.pending_own_add_push_snapshots = self.pending_own_add_push_snapshots;
    }
}

impl AppClient {
    /// Run `f` inside one `app_storage` SQLite write transaction. At the
    /// outermost boundary, snapshots in-memory projection mirror and dirty
    /// queues and restores them if `f` or SQLite `COMMIT` fails.
    pub(crate) fn with_app_storage_tx<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let storage = self.app_storage()?;
        let outermost = !storage.is_current_thread_transaction_owner();
        let snapshot = outermost.then(|| AppStorageTxSnapshot::capture(self));
        let result = storage.with_transaction(|| f(self));
        if let Some(snapshot) = snapshot {
            if result.is_err() {
                snapshot.restore(self);
            } else if std::mem::take(&mut self.pending_reinit_stitch_after_commit) {
                let stitched = self.stitch_reinit_continuity_after_commit();
                self.pending_projection_updates.extend(stitched);
            }
        }
        result
    }

    pub(crate) fn with_app_storage_tx_ref<T>(
        &self,
        f: impl FnOnce(&Self) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let storage = self.app_storage()?;
        storage.with_transaction(|| f(self))
    }

    /// Project a fresh send intent optimistically, before the publish is tried.
    ///
    /// Inner app-event ids are NIP-01 hashes over
    /// (pubkey, created_at, kind, tags, content) with second-granular
    /// `created_at`, so a resend of identical text inside the same second as a
    /// failed send mints that send's *exact* id and lands on the row
    /// `retract_failed_local_projection` tombstoned as `local_publish_failed`.
    /// `record_app_event`'s upsert keeps invalidation terminal by design — it
    /// cannot tell a retry from a relay redelivery, a backfill replay, or a
    /// re-synthesized system row — so reviving that row needs an explicit clear
    /// carrying evidence the upsert lacks. A fresh send intent is that evidence,
    /// and only this function sees one: replay seams re-record rows without ever
    /// entering a send.
    ///
    /// **Record first, then clear**, because the two writes commit separately
    /// and only this order is truthful at every prefix. The record alone
    /// preserves the tombstone, so a failing record, a failing clear, and a
    /// crash between the two commits all leave the row `Failed` — the state the
    /// user last saw, still retryable. Clearing first would commit a revival the
    /// send never earned: a live `pending` row with no publish attempt behind
    /// it, which nothing short of a terminal-group sweep re-invalidates. See
    /// `docs/marmot-architecture/overview/multi-step-state-changes.md`.
    ///
    /// The clear reprojects the same row against the post-record snapshot, so
    /// its update supersedes the record's and exactly one flip is forwarded;
    /// with no tombstone to clear, the record's update is the only one.
    ///
    /// Only the pre-publish projection clears. The post-publish one runs on a
    /// row this call already revived, and anything that invalidated it *during*
    /// the send — the terminal-group sweep, a convergence withdrawal — is a
    /// verdict the send flow has no evidence to overturn. The one later
    /// revival is publish finalization's, on a relay acceptance of the row's
    /// own fanout (`revive_published_local_send`).
    pub(crate) fn record_send_intent_projection(
        &self,
        group_id: &GroupId,
        sender: &str,
        event: &MarmotInnerEvent,
    ) -> Result<crate::AppProjectionUpdate, AppError> {
        self.with_app_storage_tx_ref(|this| {
            let recorded =
                this.record_local_app_event_projection(group_id, sender, event, None, None, false)?;
            Ok(this
                .app
                .clear_timeline_local_publish_failure(
                    &this.state.label,
                    &hex::encode(group_id.as_slice()),
                    &event.id,
                )?
                .unwrap_or(recorded))
        })
    }

    /// `advance_read_marker`: pre-publish projections must pass `false` so a
    /// failed publish never leaves the group read marker advanced past inbound
    /// unreads or pointing at an invalidated own message (#338); only the
    /// post-publish success projection advances it.
    pub(crate) fn record_local_app_event_projection(
        &self,
        group_id: &GroupId,
        sender: &str,
        event: &MarmotInnerEvent,
        source_message_id_hex: Option<String>,
        source_state: Option<(
            u64,
            crate::AppMessageRetentionDecision,
            Option<cgka_traits::app_event::AppMessageAuthority>,
        )>,
        advance_read_marker: bool,
    ) -> Result<crate::AppProjectionUpdate, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let (source_epoch, retention, authority) = source_state
            .map(|(epoch, retention, authority)| (Some(epoch), Some(retention), authority))
            .unwrap_or((None, None, None));
        // Stamped on the sender's own store too, so a moderation delete of
        // another member's message survives local reprojection instead of
        // resurrecting the target.
        let moderation_grant = authority.is_some_and(|a| a.moderation_grant);
        let message_projection = AppMessageProjection {
            authority,
            message_id_hex: event.id.clone(),
            source_message_id_hex,
            direction: "sent".to_owned(),
            group_id_hex,
            sender: sender.to_owned(),
            plaintext: event.content.clone(),
            kind: event.kind,
            tags: event.tags.clone(),
            source_epoch,
            retention,
            recorded_at: Some(event.created_at),
            // Only synthesized kind-1210 system rows carry an origin commit;
            // ordinary sent app events do not.
            origin_commit_id: None,
            moderation_grant,
        };
        let should_mark_read = advance_read_marker
            && (event.kind == MARMOT_APP_EVENT_KIND_POLL
                || cgka_traits::is_chat_message(event.kind, &event.tags));
        let persist = |this: &Self| -> Result<crate::AppProjectionUpdate, AppError> {
            // Publication carries the engine-stamped source authority.
            let update = if advance_read_marker {
                this.app
                    .record_account_app_event_refreshing_moderation_grant(
                        &this.state.label,
                        &message_projection,
                    )?
            } else {
                this.app
                    .record_account_app_event(&this.state.label, &message_projection)?
            };
            if should_mark_read {
                let read_marker = this.app.mark_timeline_message_read(
                    &this.state.label,
                    &message_projection.group_id_hex,
                    &event.id,
                );
                if let Err(err) = read_marker {
                    let error_code = read_marker_error_code(&err);
                    tracing::warn!(
                        target: "marmot_app::messages",
                        method = "record_local_app_event_projection",
                        error_code = %error_code,
                        "local read marker update skipped after local send projection",
                    );
                }
            }
            Ok(update)
        };
        if should_mark_read {
            self.with_app_storage_tx_ref(persist)
        } else {
            persist(self)
        }
    }

    /// Send-time preflight only. The engine stamps final authorization at
    /// encryption, and receivers consume that authenticated source-state proof.
    pub(crate) fn delete_moderation_grant(&self, group_id: &GroupId, sender_hex: &str) -> bool {
        let Ok(group) = self.runtime.group_record(group_id) else {
            return false;
        };
        let Ok(admins) = self.runtime.admin_pubkeys(group_id) else {
            return false;
        };
        crate::groups::delete_moderation_grant(&group, &admins, sender_hex)
    }

    pub(crate) fn state_group_record(&self, group_id: &GroupId) -> Option<AppGroupRecord> {
        self.state.groups.get(group_id).cloned()
    }

    pub(crate) fn has_local_group_deletion_frontier(
        &self,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        Ok(self
            .app_storage()?
            .local_group_deletion_frontier(&group_id_hex)?
            .is_some())
    }
    /// Suppress projection updates for an intentionally hidden live group while
    /// keeping its durable transport routes active. `batch_start_frontier`
    /// remains authoritative for the whole effects batch, even if an earlier
    /// fresh event has already rebuilt the in-memory group. A terminal disband
    /// removes both the routes and the now-redundant app-only deletion marker.
    pub(crate) fn suppress_local_deleted_group_event(
        &mut self,
        event: &cgka_traits::engine::GroupEvent,
        batch_start_frontier: Option<u64>,
    ) -> Result<Option<bool>, AppError> {
        self.note_sibling_chat_gap_event(event);
        let group_id = event_group_id(event);
        // A device group is never projected, whatever its events say. Its
        // join settles whether it is one.
        let projected = self.state.groups.contains(group_id);
        if !projected
            && self.is_device_group(group_id)?
            && (!matches!(event, cgka_traits::engine::GroupEvent::GroupJoined { .. })
                || self.settle_held_device_group(group_id)?)
        {
            self.note_device_roster_changed();
            // Its roster may now hold a slot this device rejected, or have
            // lost a rejection it made (mdk#2628 3.2).
            self.recheck_sign_in_rejections();
            self.observe_device_group_event(event)?;
            return Ok(Some(self.ensure_device_group_route(group_id)?));
        }
        if batch_start_frontier.is_none()
            && (projected || !self.has_local_group_deletion_frontier(group_id)?)
        {
            return Ok(None);
        }
        let terminal = matches!(
            event,
            cgka_traits::engine::GroupEvent::GroupStateChanged {
                change: cgka_traits::engine::GroupStateChange::GroupDisbanded
                    | cgka_traits::engine::GroupStateChange::GroupReinitialized { .. },
                ..
            }
        ) || super::group_is_terminal(&self.runtime, group_id);
        if terminal {
            return Ok(Some(self.routing.replace_group_routes(
                group_id,
                Vec::<TransportGroupSubscription>::new(),
            )));
        }
        if projected {
            // rebuilt the in-memory group. Historical events are still judged
            // against the batch-start frontier and stay suppressed.
            return Ok(Some(false));
        }
        Ok(Some(self.ensure_local_deleted_group_route(group_id)?))
    }

    /// Terminal events in one engine-effects batch all stay suppressed by the
    /// marker. Remove it only after that batch drains so a trailing epoch/state
    /// event cannot rebuild the projection or reinstall a terminal route.
    pub(crate) fn clear_terminal_local_group_deletion_frontiers(
        &self,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<(), AppError> {
        let storage = self.account_storage()?;
        for event in &effects.events {
            let cgka_traits::engine::GroupEvent::GroupStateChanged {
                group_id,
                change:
                    cgka_traits::engine::GroupStateChange::GroupDisbanded
                    | cgka_traits::engine::GroupStateChange::GroupReinitialized { .. },
                ..
            } = event
            else {
                continue;
            };
            if !self.state.groups.contains(group_id) {
                storage
                    .app_storage()
                    .clear_local_group_deletion_frontier(&hex::encode(group_id.as_slice()))?;
            }
        }
        Ok(())
    }

    /// Wake the worker's `PostJoin` job when a group enters `state.groups` for
    /// the first time and already has owed post-join work waiting in storage.
    pub(super) fn wake_post_join_if_newly_projected(&mut self, group_id: &GroupId) {
        if self.post_join_wake_owed
            || self.app.cursor_persistence() == crate::CursorPersistence::Frozen
            || self.runtime.maintenance_is_paused()
        {
            return;
        }
        if self
            .runtime
            .group_has_owed_post_join(group_id)
            .unwrap_or(true)
        {
            self.post_join_wake_owed = true;
        }
    }

    pub(crate) fn refresh_group(&mut self, group_id: &GroupId) {
        if !self.state.groups.contains(group_id) {
            match self.is_device_group(group_id) {
                Ok(true) => {
                    let _ = self.ensure_device_group_route(group_id);
                    return;
                }
                Err(_) => return,
                Ok(false) => {}
            }
            match self.has_local_group_deletion_frontier(group_id) {
                Ok(true) => {
                    let _ = self.ensure_local_deleted_group_route(group_id);
                    return;
                }
                // Refresh is best-effort. Fail closed instead of letting a
                // storage read failure resurrect a deliberately deleted group.
                Err(_) => return,
                Ok(false) => {}
            }
        }
        if self.remember_founding_invitation(group_id).is_err() {
            return;
        }
        let previous = self.state_group_record(group_id);
        let group_metadata = self.runtime.group_record(group_id).ok();
        let Ok(projection) = self.event_group_projection(group_id, group_metadata.as_ref()) else {
            return;
        };
        add_group(
            &mut self.state,
            group_id,
            &projection,
            GroupConfirmationProjection::Preserve,
        );
        if previous.is_none() {
            self.wake_post_join_if_newly_projected(group_id);
        }
        if previous.as_ref() != self.state.groups.get(group_id) {
            self.mark_group_projection_dirty(group_id);
        }
    }

    pub(crate) fn add_group(&mut self, group_id: &GroupId) -> Result<(), AppError> {
        self.remember_founding_invitation(group_id)?;
        let previous = self.state_group_record(group_id);
        let group_metadata = self.runtime.group_record(group_id).ok();
        let projection = self.event_group_projection(group_id, group_metadata.as_ref())?;
        let (reinit_predecessor, confirmation) =
            self.reinit_confirmation_for_added_group(group_id, previous.as_ref())?;
        add_group(&mut self.state, group_id, &projection, confirmation);
        if previous.is_none() {
            self.wake_post_join_if_newly_projected(group_id);
        }
        if let Some(edge) = reinit_predecessor {
            self.retire_reinitialized_group_push_and_state(&edge.predecessor_group_id)?;
        }
        if previous != self.state_group_record(group_id) {
            self.mark_group_projection_dirty(group_id);
        }
        let group_id_hex = hex::encode(group_id.as_slice());
        let subscriptions = self
            .state
            .groups
            .get_hex(&group_id_hex)
            .ok_or_else(|| AppError::UnknownGroup(group_id_hex))?
            .transport_subscriptions(group_id)?;
        self.routing.replace_group_routes(group_id, subscriptions);
        Ok(())
    }

    /// Build the current and retained-prior subscriptions for an intentionally
    /// hidden live group. The deletion frontier keeps each authenticated prior
    /// route paired with the relay set that carried it.
    ///
    /// The current route comes first, as it does for every group, so it
    /// resumes from the account cursor; the frontier's copy of it is not
    /// history. Each retained route carries the floor of its recorded switch.
    fn local_deleted_group_subscriptions(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<TransportGroupSubscription>, AppError> {
        if super::group_is_terminal(&self.runtime, group_id) {
            return Ok(Vec::new());
        }
        let storage = self.account_storage()?;
        let stored_fallback = || -> Result<Vec<TransportGroupSubscription>, AppError> {
            let Some(current) = storage
                .app_storage()
                .local_group_deletion_prior_nostr_routes(&hex::encode(group_id.as_slice()))?
                .into_iter()
                .filter(|route| route.replaced_at.is_none())
                .max_by_key(|route| route.last_epoch)
            else {
                return Ok(Vec::new());
            };
            let current = prior_nostr_route(current).subscription(group_id)?;
            self.local_deleted_group_subscriptions_from(&storage, group_id, current)
        };
        if self.skips_quarantined_group_reads(group_id) {
            // No live routing component until it rehydrates (mdk#2318). Its
            // delete stored the then-current route, which the engine can
            // keep receiving on: it retains a quarantined group's inbound
            // input as deferred peels and replays them on recovery.
            return stored_fallback();
        }
        let routing = match self.nostr_routing_for_group(group_id) {
            Ok(routing) => routing,
            Err(error)
                if matches!(
                    error.as_engine_error(),
                    Some(cgka_traits::error::EngineError::GroupNotHydrated(_))
                ) =>
            {
                return stored_fallback();
            }
            Err(error) => return Err(error),
        };
        let current = routing.subscription(group_id)?;
        if storage
            .app_storage()
            .retain_local_group_deletion_nostr_routes(
                &hex::encode(group_id.as_slice()),
                &[StoredNostrRoute {
                    nostr_group_id_hex: routing.nostr_group_id_hex,
                    relays: routing.relays,
                    last_epoch: self
                        .runtime
                        .group_record(group_id)
                        .map(|group| group.epoch.0)
                        .unwrap_or_default(),
                    // Still current. A hidden group has no projection to see
                    // its next switch, so the route that switch leaves keeps
                    // no floor and is backfilled in full, until the first
                    // account load after the group is restored stamps it.
                    replaced_at: None,
                }],
            )
            .is_err()
        {
            tracing::warn!(
                target: "marmot_app::client::projection",
                method = "local_deleted_group_subscriptions",
                "could not retain the current route for a locally deleted group",
            );
        }
        self.local_deleted_group_subscriptions_from(&storage, group_id, current)
    }

    /// The current route first, then each retained prior route still indexed
    /// for the group, then any legacy route ids paired with the current relays.
    fn local_deleted_group_subscriptions_from(
        &self,
        storage: &storage_sqlite::SqliteAccountStorage,
        group_id: &GroupId,
        current: TransportGroupSubscription,
    ) -> Result<Vec<TransportGroupSubscription>, AppError> {
        let indexed_routes = storage
            .list_transport_group_routes()?
            .into_iter()
            .filter(|route| route.group_id == *group_id)
            .collect::<Vec<_>>();
        let mut subscriptions = vec![current];
        for route in storage
            .app_storage()
            .local_group_deletion_prior_nostr_routes(&hex::encode(group_id.as_slice()))?
        {
            match prior_nostr_route(route).subscription(group_id) {
                Ok(subscription)
                    if !same_transport_route(&subscription, &subscriptions[0])
                        && indexed_routes.iter().any(|route| {
                            route.transport_group_id == subscription.transport_group_id
                        }) =>
                {
                    subscriptions.push(subscription);
                }
                Ok(_) => {}
                Err(_) => tracing::warn!(
                    target: "marmot_app::client::projection",
                    method = "local_deleted_group_subscriptions",
                    error_kind = "invalid_prior_nostr_route",
                    "skipping invalid prior Nostr route",
                ),
            }
        }

        // Legacy deletion markers have no exact prior-route payload. Keep the
        // old route-id coverage in that case by pairing only still-unrepresented
        // ids with the authenticated current component's relay set.
        for route in indexed_routes {
            if !subscriptions
                .iter()
                .any(|subscription| subscription.transport_group_id == route.transport_group_id)
            {
                subscriptions.push(TransportGroupSubscription {
                    group_id: group_id.clone(),
                    transport_group_id: route.transport_group_id,
                    endpoints: subscriptions[0].endpoints.clone(),
                    retained_since: None,
                });
            }
        }
        Ok(subscriptions)
    }

    /// Keep every still-valid transport route active while the app projection
    /// is intentionally deleted. This is the path by which a fresh chat message
    /// can cross the deletion frontier and restore the conversation.
    pub(crate) fn ensure_local_deleted_group_route(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        let subscriptions = self.local_deleted_group_subscriptions(group_id)?;
        Ok(self.routing.replace_group_routes(group_id, subscriptions))
    }

    /// Move exact route history and the invitation standing out of the
    /// deletion marker and into the recreated app group before the marker is
    /// cleared transactionally.
    pub(crate) fn adopt_local_deleted_group_prior_routes(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let storage = self.account_storage()?;
        let admission = storage.invitation_admission(group_id)?;
        let invitation = storage
            .app_storage()
            .local_group_deletion_invitation(&group_id_hex)?;
        let routes = storage
            .app_storage()
            .local_group_deletion_prior_nostr_routes(&group_id_hex)?
            .into_iter()
            .map(prior_nostr_route)
            .collect::<Vec<_>>();
        let Some(group) = self.state.groups.get_mut(group_id) else {
            return Ok(false);
        };
        group.adopt_prior_nostr_routes(routes);
        // A row rebuilt from an ordinary message starts accepted with no
        // inviter. Give it back the standing the deleted row had, so an
        // unanswered invitation stays one here and in what a sibling Add
        // forwards (mdk#3555). A row that carries a Welcome came from a new
        // invitation crossing the frontier, which decides for itself. If the
        // frontier's Welcome does not match the current MLS admission (for
        // example a replacement Welcome whose join checkpoint failed before
        // deletion), never inherit the old inviter/Welcome; keep an
        // unprojected Welcome admission pending.
        if let Some(invitation) = invitation
            && group.via_welcome_message_id_hex.is_none()
        {
            match admission.as_ref() {
                Some(admission)
                    if !super::invitation_decisions::standing_matches_admission(
                        invitation.via_welcome_message_id_hex.as_deref(),
                        admission,
                    ) =>
                {
                    group.pending_confirmation = !admission.created_locally;
                    group.welcomer_account_id_hex = None;
                    group.via_welcome_message_id_hex = None;
                }
                _ => {
                    group.pending_confirmation = invitation.pending_confirmation;
                    group.welcomer_account_id_hex = invitation.welcomer_account_id_hex;
                    group.via_welcome_message_id_hex = invitation.via_welcome_message_id_hex;
                }
            }
        }
        self.mark_group_projection_dirty_hex(group_id_hex);
        Ok(true)
    }

    /// Restore routes which have no chat projection. A locally deleted chat
    /// keeps its stored routes even when its MLS state is quarantined.
    pub(super) fn restore_hidden_group_routes(
        &self,
        routing: &AppTransportRouting,
    ) -> Result<(), AppError> {
        for group_id in self.engine_storage.list_groups()? {
            if self.state.groups.get(&group_id).is_some() {
                continue;
            }
            if self.has_local_group_deletion_frontier(&group_id)? {
                routing.replace_group_routes(
                    &group_id,
                    self.local_deleted_group_subscriptions(&group_id)?,
                );
            } else if !super::group_is_quarantined(&self.runtime, &group_id)
                && self.is_device_group(&group_id)?
            {
                routing
                    .replace_group_routes(&group_id, self.device_group_subscriptions(&group_id)?);
            }
        }
        Ok(())
    }

    /// Repair an engine/projection tear left by a previously confirmed group
    /// mutation whose trailing app-state write failed, and hydrate the durable
    /// roster-count projection introduced for chat-list classification.
    /// Quarantined groups are absent from `live_group_ids` and retain their
    /// dedicated recovery path. So is a copy this device was removed from: its
    /// add-missing leg no longer re-adds one, and its roster repair no longer
    /// reaches one — a departed copy's projection is whatever the removal left,
    /// until a re-add puts the group back in the listing.
    pub(crate) fn reconcile_live_engine_groups(&mut self) -> Result<bool, AppError> {
        let projected = self
            .state
            .groups
            .iter()
            .map(|group| group.group_id_hex.clone())
            .collect::<std::collections::HashSet<_>>();
        let live_group_ids = self.runtime.live_group_ids()?;
        let quarantined: std::collections::HashSet<_> = self
            .runtime
            .quarantined_groups()
            .into_iter()
            .map(|(id, _)| hex::encode(id.as_slice()))
            .collect();
        let mut cleared = Vec::new();
        for group in &mut self.state.groups {
            if quarantined.contains(&group.group_id_hex)
                && group.presentation_member_ids_hex.is_some()
            {
                group.presentation_member_ids_hex = None;
                cleared.push(group.group_id_hex.clone());
            }
        }
        let mut changed = !cleared.is_empty();
        for id in cleared {
            self.mark_group_projection_dirty_hex(id);
        }
        let mut scrubbed_groups = std::collections::HashSet::new();
        for group_id in live_group_ids {
            scrubbed_groups.insert(group_id.clone());
            self.cleanup_stale_push_tokens_best_effort(&group_id);
            self.scrub_settled_deleted_app_events_best_effort(&group_id);
            // Reopen repairs a lost removal-withdrawal announcement from the
            // canonical local leaf, including after the migration backfill ran.
            changed |= self.reconcile_canonical_self_membership(&group_id)?;
            let group_id_hex = hex::encode(group_id.as_slice());
            if !projected.contains(group_id_hex.as_str()) {
                // A restart settles a join an interrupted run never saw.
                if self.is_device_group(&group_id)? && self.settle_held_device_group(&group_id)? {
                    self.ensure_device_group_route(&group_id)?;
                    continue;
                }
                if self
                    .app_storage()?
                    .local_group_deletion_frontier(&group_id_hex)?
                    .is_some()
                {
                    self.ensure_local_deleted_group_route(&group_id)?;
                    continue;
                }
                self.add_group(&group_id)?;
                changed = true;
                continue;
            }
            let Ok(group) = self.runtime.group_record(&group_id) else {
                continue;
            };
            // Rebuild all engine-owned fields (admin policy, profile, image,
            // retention, routing, roster counts) from MLS rather than only
            // member counts so a failed save or concurrent open cannot persist
            // stale admin lists or metadata on reopen (mdk#4993).
            let Ok(projection) = self.event_group_projection(&group_id, Some(&group)) else {
                continue;
            };
            let Some(projected_group) = self.state.groups.get_mut(&group_id) else {
                continue;
            };
            let previous = projected_group.clone();
            projected_group.refresh_from_group(&projection);
            if *projected_group != previous {
                self.mark_group_projection_dirty_hex(group_id_hex);
                changed = true;
            }
        }
        // Also reconcile settled delete scrubs for standalone terminal groups
        // (removed, disbanded, or reinitialized copies absent from
        // `live_group_ids`), so upgrades and restarts after a failed best-effort
        // scrub do not leave deleted plaintext or media secrets behind.
        for group_id in self.engine_storage.list_groups()? {
            if scrubbed_groups.insert(group_id.clone()) {
                self.scrub_settled_deleted_app_events_best_effort(&group_id);
            }
        }
        Ok(changed)
    }

    /// Finish the projection repairs that require fully hydrated group state.
    /// Deferred runtime opens call this after their background hydration
    /// pipeline; eager clients call it before returning from open.
    pub(crate) fn reconcile_hydrated_account_state(&mut self) -> Result<(), AppError> {
        if self.runtime.has_pending_deferred_reinit_welcomes()
            && self.runtime.reevaluate_pending_reinit_welcomes().is_err()
        {
            tracing::debug!(
                target: "marmot_app::groups",
                method = "reconcile_hydrated_account_state",
                error_kind = "reevaluate_pending_reinit_welcomes_failed",
                "deferred ReInit Welcome retry during account reconciliation failed cleanly; retained for retry"
            );
        }
        self.reconcile_device_groups()?;
        self.sync_device_tag_group()?;
        if let Err(error) = self.reconcile_installed_sibling_recovery_episodes() {
            tracing::warn!(
                target: "marmot_app::groups",
                method = "reconcile_hydrated_account_state",
                error_kind = error.privacy_safe_kind(),
                "could not reconcile installed sibling recovery episodes during open reconciliation"
            );
        }
        if let Err(error) = self.retire_expired_sibling_recovery_offers() {
            tracing::warn!(
                target: "marmot_app::groups",
                method = "reconcile_hydrated_account_state",
                error_kind = error.privacy_safe_kind(),
                "could not retire expired sibling recovery offers during open reconciliation"
            );
        }
        let _ = self.sync_sibling_recovery_nip59_deferrals();
        if self.reconcile_live_engine_groups()? {
            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        }
        let stitched = self.stitch_reinit_continuity_after_commit();
        self.pending_applied_sync_summary
            .projection_updates
            .extend(stitched);
        // Route seeding at open reads persisted group state, which carries no
        // departure marker; the engine record does. This is the first point on
        // either open path where that record is readable, and on an eager open
        // it still precedes the first subscription, so a group this device has
        // left is never re-subscribed. Only the routing table changes unless a
        // prior route retired, which is the one case that persists.
        //
        // A quarantined group is the deliberate exception: `ensure_group_live`
        // makes its record unreadable, so its route survives this seam and is
        // reconciled on the next hydration that admits the group.
        if self.refresh_group_routes()?.state_pruned {
            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        }
        // A marker/queue transaction can outlive its in-memory announcement.
        // Repair from durable terminal records even after the one-time backfill.
        let groups = self
            .state
            .groups
            .iter()
            .filter_map(|group| hex::decode(&group.group_id_hex).ok().map(GroupId::new))
            .collect::<Vec<_>>();
        for group_id in groups {
            let Ok(record) = self.runtime.group_record(&group_id) else {
                continue;
            };
            if record.removed && record.disbanded.is_none() && record.reinitialized.is_none() {
                let event = cgka_traits::engine::GroupEvent::LocalGroupCopyTerminated {
                    group_id,
                    voluntary: false,
                };
                let mut summary = crate::SyncSummary::default();
                if self
                    .observe_event_projection_effects(&event, &mut summary)
                    .is_err()
                {
                    // The durable terminal record repairs this again on reopen;
                    // retain the event for the session worker's bounded retry too.
                    self.retain_applied_effects(&marmot_session::AccountDeviceEffects {
                        events: vec![event],
                        ..Default::default()
                    });
                    tracing::warn!(target: "marmot_app::groups",
                        method = "reconcile_hydrated_account_state",
                        error_code = "terminal_projection_reconciliation_failed",
                        "retained terminal projection for retry");
                }
                self.pending_projection_updates
                    .extend(summary.projection_updates);
            } else if let Some(tombstone) = record.reinitialized.as_ref() {
                if self
                    .state
                    .groups
                    .get(&group_id)
                    .is_some_and(|group| !group.reinitialized)
                    && let Err(error) = self.retire_reinitialized_group_push_and_state(&group_id)
                {
                    tracing::warn!(
                        target: "marmot_app::groups",
                        method = "reconcile_hydrated_account_state",
                        error_kind = error.privacy_safe_kind(),
                        "reinitialized group push retirement remained pending",
                    );
                }
                if tombstone.dismissed {
                    match self
                        .app
                        .account_storage(&self.state.label)
                        .and_then(|storage| {
                            Ok(storage
                                .app_storage()
                                .mark_group_reinit_dismissed(&hex::encode(group_id.as_slice()))?)
                        }) {
                        Ok(true) => self.app.invalidate_chat_list_projection(&self.state.label),
                        Ok(false) => {}
                        Err(error) => tracing::warn!(
                            target: "marmot_app::groups",
                            method = "reconcile_hydrated_account_state",
                            error_kind = error.privacy_safe_kind(),
                            "reinitialized group dismissal reconciliation remained pending",
                        ),
                    }
                }
            }
        }
        self.reconcile_disband_drafts();
        self.reconcile_stitched_reinit_system_rows();
        // A crash between the engine refusing a queued send and the host
        // seeing the refusal leaves its row to retract here.
        let refused = self.app_storage()?.groups_with_refused_live_local_sends()?;
        for group_id_hex in refused {
            let update = self
                .app
                .retract_refused_local_sends(&self.state.label, &group_id_hex)?;
            self.pending_projection_updates.extend(update);
        }
        // Live group state is readable from here on either open path, and the
        // durable stall evidence was restored before this seam.
        self.seed_epoch_stall_from_deferred_rows();
        self.backfill_self_membership_once()?;
        self.backfill_direct_conversation_members_once()
    }

    /// Persist terminal `reinitialized = 1`, purge local push queues/gossip/tokens
    /// for `group_id`, and mirror `reinitialized = true` into memory without
    /// publishing a removal rumor on a retired `ReInit` predecessor.
    pub(crate) fn retire_reinitialized_group_push_and_state(
        &mut self,
        group_id: &GroupId,
    ) -> Result<(), AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        self.app_storage()?
            .mark_group_reinitialized_and_retire_push(&group_id_hex)?;
        self.forget_push_gossip_memory_for_group(group_id);
        self.link_chat_add_failed_until
            .retain(|(group, _), _| group != group_id);
        self.push_snapshot_due_at_ms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(group, _), _| group != &group_id_hex);
        self.pending_member_add_push_shares.remove(group_id);
        self.pending_own_add_push_snapshots.remove(group_id);
        self.pending_push_leaf_reconciliations.remove(group_id);
        self.pending_push_v2_leaf_reconciliations.remove(group_id);
        if let Some(group) = self.state.groups.get_mut(group_id)
            && !group.reinitialized
        {
            group.reinitialized = true;
            self.mark_group_projection_dirty_hex(group_id_hex);
        }
        Ok(())
    }

    /// Return the cryptographically verified `G_old -> G_new` lineage edge and
    /// whether this copy's `GroupReInitLineage` proves an authenticated `ReInit`
    /// or linked-sibling `kind 461` Welcome (as opposed to local Phase-2
    /// creation or a later ordinary `Delivery` re-invite into Epoch >= 2).
    pub(crate) fn verified_reinit_origin(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<VerifiedReInitOrigin>, AppError> {
        if self.is_device_group(group_id)? {
            return Ok(None);
        }
        let Ok(group) = self.runtime.group_record(group_id) else {
            return Ok(None);
        };
        let Some(origin) = group.reinit_origin else {
            return Ok(None);
        };
        let Some(edge) = self.runtime.reinit_successor(&origin.old_group_id)? else {
            return Ok(None);
        };
        if edge.successor_group_id != *group_id
            || edge.old_group_epoch != origin.old_group_epoch
            || self.is_device_group(&edge.predecessor_group_id)?
        {
            return Ok(None);
        }
        Ok(Some(VerifiedReInitOrigin {
            edge,
            welcome_verified: origin.reinit_welcome_verified,
            joined_via_welcome: origin.welcome_digest.is_some(),
        }))
    }

    pub(crate) fn reinit_origin_for_event(
        &self,
        event: &cgka_traits::engine::GroupEvent,
    ) -> Result<Option<VerifiedReInitOrigin>, AppError> {
        match event {
            cgka_traits::engine::GroupEvent::GroupJoined { group_id, .. }
            | cgka_traits::engine::GroupEvent::GroupCreated { group_id } => {
                self.verified_reinit_origin(group_id)
            }
            _ => Ok(None),
        }
    }

    fn can_auto_accept_reinit_welcome(
        &self,
        group_id: &GroupId,
        edge: &cgka_traits::GroupReInitLineageEdge,
        welcome_verified: bool,
        pre_join_group: Option<&AppGroupRecord>,
        welcome_id_hex: Option<&str>,
    ) -> Result<bool, AppError> {
        if !welcome_verified {
            return Ok(false);
        }
        if self.has_local_group_deletion_frontier(&edge.predecessor_group_id)?
            || !self.invitation_allows_sibling_add(&edge.predecessor_group_id)?
        {
            return Ok(false);
        }
        let pred_hex = hex::encode(edge.predecessor_group_id.as_slice());
        let pred_accepted = if let Some(pred) = self.state.groups.get_hex(&pred_hex) {
            !pred.pending_confirmation
        } else {
            self.app_storage()?
                .account_groups(Some(&pred_hex))?
                .pop()
                .is_some_and(|pred| !pred.pending_confirmation)
        };
        if !pred_accepted {
            return Ok(false);
        }
        if self.has_local_group_deletion_frontier(group_id)?
            || !self.invitation_allows_sibling_add(group_id)?
        {
            return Ok(false);
        }
        let group_id_hex = hex::encode(group_id.as_slice());
        let stored_succ = if pre_join_group.is_none() {
            self.app_storage()?
                .account_groups(Some(&group_id_hex))?
                .pop()
        } else {
            None
        };
        let prior_state = if let Some(prior) = pre_join_group {
            Some((
                prior.self_membership.departed(),
                prior.pending_confirmation,
                prior.via_welcome_message_id_hex.as_deref(),
            ))
        } else {
            stored_succ.as_ref().map(|prior| {
                (
                    prior.self_membership.departed(),
                    prior.pending_confirmation,
                    prior.via_welcome_message_id_hex.as_deref(),
                )
            })
        };
        if let Some((departed, pending_confirmation, prev_welcome)) = prior_state {
            if departed {
                return Ok(false);
            }
            if !pending_confirmation {
                let same_welcome = matches!(
                    (prev_welcome, welcome_id_hex),
                    (Some(prev), Some(incoming)) if prev == incoming
                );
                if !same_welcome {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn reinit_confirmation_for_added_group(
        &self,
        group_id: &GroupId,
        pre_join_group: Option<&AppGroupRecord>,
    ) -> Result<
        (
            Option<cgka_traits::GroupReInitLineageEdge>,
            GroupConfirmationProjection,
        ),
        AppError,
    > {
        let Some(origin) = self.verified_reinit_origin(group_id)? else {
            return Ok((None, GroupConfirmationProjection::Accepted));
        };
        let admission = self.account_storage()?.invitation_admission(group_id)?;
        let created_locally = admission.as_ref().is_some_and(|adm| adm.created_locally);
        let via_welcome = admission
            .and_then(|adm| adm.via_welcome)
            .map(|id| hex::encode(id.as_slice()));
        let joined_via_welcome =
            !created_locally && (via_welcome.is_some() || origin.joined_via_welcome);
        if !joined_via_welcome {
            return Ok((Some(origin.edge), GroupConfirmationProjection::Accepted));
        }
        if self.can_auto_accept_reinit_welcome(
            group_id,
            &origin.edge,
            origin.welcome_verified,
            pre_join_group,
            via_welcome.as_deref(),
        )? {
            Ok((
                Some(origin.edge),
                match via_welcome {
                    Some(via_welcome_message_id_hex) => {
                        GroupConfirmationProjection::ReInitAutoAccepted {
                            via_welcome_message_id_hex,
                            welcomer_account_id_hex: None,
                        }
                    }
                    None => GroupConfirmationProjection::Accepted,
                },
            ))
        } else {
            let pred_to_retire = origin.welcome_verified.then_some(origin.edge);
            Ok((
                pred_to_retire,
                match via_welcome {
                    Some(via_welcome_message_id_hex) => GroupConfirmationProjection::Welcome {
                        explicitly_confirmed: false,
                        via_welcome_message_id_hex,
                        welcomer_account_id_hex: None,
                    },
                    None => GroupConfirmationProjection::PendingWithoutWelcome,
                },
            ))
        }
    }

    pub(crate) fn apply_reinit_auto_accept_if_eligible(
        &mut self,
        event: &cgka_traits::engine::GroupEvent,
        pre_join_group: Option<&AppGroupRecord>,
        reinit_origin: Option<&VerifiedReInitOrigin>,
    ) -> Result<(), AppError> {
        let Some(origin) = reinit_origin else {
            return Ok(());
        };
        let cgka_traits::engine::GroupEvent::GroupJoined {
            group_id,
            via_welcome,
            welcomer,
            explicitly_confirmed: false,
            forwarded,
            ..
        } = event
        else {
            return Ok(());
        };
        let via_welcome_hex = hex::encode(via_welcome.as_slice());
        if !self.can_auto_accept_reinit_welcome(
            group_id,
            &origin.edge,
            origin.welcome_verified,
            pre_join_group,
            Some(&via_welcome_hex),
        )? {
            return Ok(());
        }
        if let Some(group) = self.state.groups.get_mut(group_id) {
            let previous = group.pending_confirmation;
            group.apply_confirmation_state(GroupConfirmationProjection::ReInitAutoAccepted {
                via_welcome_message_id_hex: via_welcome_hex,
                welcomer_account_id_hex: forwarded
                    .inviter
                    .map(hex::encode)
                    .or_else(|| welcomer.as_ref().map(|id| hex::encode(id.as_slice()))),
            });
            if previous {
                self.mark_group_projection_dirty(group_id);
            }
        }
        Ok(())
    }

    /// Finish the app-local half of durable disband acceptance after a crash
    /// or a transient projection write failure. The engine request/tombstone is
    /// the source of truth, so composer drafts must not reappear on reopen.
    pub(crate) fn reconcile_disband_drafts(&self) {
        for projected_group in &self.state.groups {
            let Ok(group_id_bytes) = hex::decode(&projected_group.group_id_hex) else {
                continue;
            };
            let group_id = GroupId::new(group_id_bytes);
            let request_exists = self
                .runtime
                .disband_request(&group_id)
                .ok()
                .flatten()
                .is_some();
            let is_disbanded = self
                .runtime
                .group_record(&group_id)
                .ok()
                .is_some_and(|group| group.disbanded.is_some());
            if (request_exists || is_disbanded)
                && let Err(error) = self
                    .app
                    .delete_message_draft(&self.state.label, &projected_group.group_id_hex)
            {
                tracing::warn!(
                    target: "marmot_app::client",
                    method = "reconcile_disband_drafts",
                    error_kind = error.privacy_safe_kind(),
                    "composer draft cleanup remains pending"
                );
            }
        }
    }

    /// Tell every reader that caches a chat's `ReInit` chain that some
    /// chain changed without throwing away the account's warmed chat-list
    /// projection: both stitch (`stitch_reinit_continuity_and_sync`) and
    /// history-import linking (`import_account_app_events`) already suppress
    /// superseded predecessors and refresh stitched heads in place (mdk#4517).
    pub(crate) fn note_reinit_lineage_changed(&mut self) {
        self.reinit_lineage_revision = self.reinit_lineage_revision.wrapping_add(1);
        self.app
            .inner
            .reinit_lineage_generation
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        self.app
            .inner
            .presentation_signals
            .wake_account(&self.state.label);
    }

    /// Ensure the deterministic kind-1210 `group_reinitialized` system divider
    /// exists for one already-stitched continuity edge. Idempotent: checks the
    /// timeline first so existing stitched edges perform zero writes.
    fn ensure_stitched_reinit_system_row(
        &self,
        edge: &super::PendingStitchedReInitDivider,
    ) -> Result<Option<AppProjectionUpdate>, AppError> {
        let Ok(pred_bytes) = hex::decode(&edge.predecessor_group_id_hex) else {
            return Ok(None);
        };
        let Ok(succ_bytes) = hex::decode(&edge.successor_group_id_hex) else {
            return Ok(None);
        };
        let pred_id = GroupId::new(pred_bytes);
        let succ_id = GroupId::new(succ_bytes);
        let Some(tombstone) = self
            .stored_group(&pred_id)?
            .and_then(|group| group.reinitialized)
        else {
            return Ok(None);
        };
        let recorded_at = if tombstone.settled_at > 0 {
            tombstone.settled_at
        } else if let Some(stitched_at) = edge.stitched_at.filter(|&ts| ts > 0) {
            u64::try_from(stitched_at).unwrap_or_else(|_| self.wall_now_seconds())
        } else {
            self.wall_now_seconds()
        };
        let change = cgka_traits::engine::GroupStateChange::GroupReinitialized {
            new_group_id: succ_id,
            new_ciphersuite: edge.new_ciphersuite,
        };
        // Note: `pred_id`, `edge.old_group_epoch`, `tombstone.primary_creator`,
        // and `change` match the exact preimage used by `group_system_event_material`
        // for `GroupReinitialized`, so a divider written by an older build
        // deduplicates cleanly on `message_id_hex`.
        let projection = match build_group_system_projection(
            &pred_id,
            edge.old_group_epoch,
            Some(&tombstone.primary_creator),
            &change,
            recorded_at,
            tombstone
                .origin_commit_id
                .as_ref()
                .map(|id| hex::encode(id.as_slice())),
        ) {
            Ok(projection) => projection,
            Err(_error) => {
                tracing::warn!(
                    target: "marmot_app::groups",
                    method = "ensure_stitched_reinit_system_row",
                    error_code = "invalid_reinit_system_projection",
                    "skipping malformed stitched group_reinitialized divider",
                );
                return Ok(None);
            }
        };
        let app_storage = self.app.account_storage(&self.state.label)?.app_storage();
        if app_storage
            .timeline_message(&edge.predecessor_group_id_hex, &projection.message_id_hex)?
            .is_some()
        {
            return Ok(None);
        }
        let update =
            self.app
                .record_account_app_event_at(&self.state.label, &projection, recorded_at)?;
        Ok(Some(update))
    }

    /// Reconcile any stitched continuity edge whose `group_reinitialized`
    /// divider was lost to a crash or storage failure between the continuity
    /// commit and divider write.
    fn reconcile_stitched_reinit_system_rows(&mut self) {
        let edges = match self
            .app
            .account_storage(&self.state.label)
            .and_then(|storage| Ok(storage.app_storage().list_reinit_continuity_edges()?))
        {
            Ok(edges) => edges,
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::groups",
                    method = "reconcile_stitched_reinit_system_rows",
                    error_kind = error.privacy_safe_kind(),
                    "failed to list stitched reinit continuity edges",
                );
                return;
            }
        };
        for edge in edges {
            let divider = super::PendingStitchedReInitDivider {
                predecessor_group_id_hex: edge.predecessor_group_id_hex,
                successor_group_id_hex: edge.successor_group_id_hex,
                old_group_epoch: edge.old_group_epoch,
                new_ciphersuite: edge.new_ciphersuite,
                stitched_at: None,
            };
            match self.ensure_stitched_reinit_system_row(&divider) {
                Ok(Some(update)) => self.pending_projection_updates.push(update),
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(
                        target: "marmot_app::groups",
                        method = "reconcile_stitched_reinit_system_rows",
                        error_kind = error.privacy_safe_kind(),
                        "stitched group_reinitialized divider reconciliation remained pending",
                    );
                    if !self.pending_stitch_reinit_system_rows.iter().any(|queued| {
                        queued.predecessor_group_id_hex == divider.predecessor_group_id_hex
                    }) {
                        self.pending_stitch_reinit_system_rows.push(divider);
                    }
                }
            }
        }
    }

    pub(crate) fn stitch_reinit_continuity_and_sync(
        &mut self,
    ) -> Result<Vec<AppProjectionUpdate>, AppError> {
        let storage = self.account_storage()?;
        let stitched_at = i64::try_from(self.wall_now_seconds()).unwrap_or(i64::MAX);
        let policy = self.app.timeline_read_policy(&self.state.label);
        let local_account_id_hex = hex::encode(self.adapter.account_id().as_slice());
        let mention_classifier =
            crate::MarmotApp::chat_list_mention_classifier(&local_account_id_hex);
        let stitched = policy.commit_timeline_change(|| {
            let result = storage.stitch_all_pending_reinit_continuity(
                stitched_at,
                &local_account_id_hex,
                &mention_classifier,
            );
            if !matches!(&result, Ok(stitched) if stitched.is_empty()) {
                policy
                    .revision
                    .send_modify(|revision| revision.lineage = revision.lineage.wrapping_add(1));
            }
            result
        })?;
        let app_storage = storage.app_storage();
        if !stitched.is_empty() {
            self.note_reinit_lineage_changed();
            let preds_in_batch: HashSet<&str> = stitched
                .iter()
                .map(|edge| edge.predecessor_group_id_hex.as_str())
                .collect();
            for edge in &stitched {
                let pred_hex = &edge.predecessor_group_id_hex;
                let succ_hex = &edge.successor_group_id_hex;
                if !self
                    .pending_stitch_reinit_system_rows
                    .iter()
                    .any(|queued| queued.predecessor_group_id_hex == *pred_hex)
                {
                    self.pending_stitch_reinit_system_rows.push(
                        super::PendingStitchedReInitDivider {
                            predecessor_group_id_hex: pred_hex.clone(),
                            successor_group_id_hex: succ_hex.clone(),
                            old_group_epoch: edge.old_group_epoch,
                            new_ciphersuite: edge.new_ciphersuite,
                            stitched_at: Some(stitched_at),
                        },
                    );
                }
                if !self.pending_stitch_retire_hops.contains(pred_hex) {
                    self.pending_stitch_retire_hops.push(pred_hex.clone());
                }
                self.pending_stitch_projection_updates
                    .push(AppProjectionUpdate {
                        group_id_hex: pred_hex.clone(),
                        timeline_messages: Vec::new(),
                        timeline_changes: Vec::new(),
                        chat_list_row: None,
                        chat_list_trigger: ChatListUpdateTrigger::Removed,
                    });
                if !preds_in_batch.contains(succ_hex.as_str())
                    && !self.pending_stitch_head_syncs.contains(succ_hex)
                {
                    self.pending_stitch_head_syncs.push(succ_hex.clone());
                }
            }
        }
        if self.pending_stitch_reinit_system_rows.is_empty()
            && self.pending_stitch_retire_hops.is_empty()
            && self.pending_stitch_head_syncs.is_empty()
            && self.pending_stitch_projection_updates.is_empty()
        {
            return Ok(Vec::new());
        }

        let finish_post_stitch = (|| -> Result<Vec<AppProjectionUpdate>, AppError> {
            while let Some(edge) = self.pending_stitch_reinit_system_rows.first().cloned() {
                if let Some(update) = self.ensure_stitched_reinit_system_row(&edge)? {
                    self.pending_stitch_projection_updates.push(update);
                }
                self.pending_stitch_reinit_system_rows.remove(0);
            }

            while let Some(hop_hex) = self.pending_stitch_retire_hops.first() {
                let hop_bytes = hex::decode(hop_hex)?;
                self.retire_reinitialized_group_push_and_state(&GroupId::new(hop_bytes))?;
                self.pending_stitch_retire_hops.remove(0);
            }

            let mut synced_heads = HashSet::new();
            while let Some(queued_head) = self.pending_stitch_head_syncs.first() {
                let head_hex = app_storage.resolve_reinit_lineage_head_hex_rw(queued_head)?;
                if *queued_head != head_hex {
                    let intermediate_bytes = hex::decode(queued_head)?;
                    self.retire_reinitialized_group_push_and_state(&GroupId::new(
                        intermediate_bytes,
                    ))?;
                }
                if synced_heads.insert(head_hex.clone()) {
                    // Carry-over can archive or unarchive the head (a winning versioned
                    // predecessor item), so mirror the stored value in either direction;
                    // a stale mirror would overwrite the winner on the next save.
                    if let Some(stored_head) = app_storage.account_groups(Some(&head_hex))?.pop()
                        && let Some(head_group) = self.state.groups.get_hex_mut(&head_hex)
                        && stored_head.archived != head_group.archived
                    {
                        head_group.archived = stored_head.archived;
                        if let Ok(head_bytes) = hex::decode(&head_hex) {
                            self.mark_group_projection_dirty(&GroupId::new(head_bytes));
                        }
                    }
                    self.push_registration_share_queued |=
                        self.app.queue_current_push_registration_share_for_group(
                            &self.state.label,
                            &head_hex,
                        )?;
                    let chat_list_row =
                        self.app.sync_chat_list_row(&self.state.label, &head_hex)?;
                    self.pending_stitch_projection_updates
                        .push(AppProjectionUpdate {
                            group_id_hex: head_hex,
                            timeline_messages: Vec::new(),
                            timeline_changes: Vec::new(),
                            chat_list_row,
                            chat_list_trigger: ChatListUpdateTrigger::SnapshotRefresh,
                        });
                }
                self.pending_stitch_head_syncs.remove(0);
            }

            Ok(std::mem::take(&mut self.pending_stitch_projection_updates))
        })();
        if finish_post_stitch.is_err() {
            // A stitch edge already committed in SQLite, but post-stitch head
            // sync did not finish (an unmaterialized head may remain missing
            // from `chat_list_rows`). Invalidate the warmed projection so the
            // next read reconciles instead of hiding the head.
            self.app.invalidate_chat_list_projection(&self.state.label);
        }
        finish_post_stitch
    }

    /// Build the full [`EventGroupProjection`] for one group: one batched
    /// engine read answers every component (instead of a state load each), plus
    /// the admin-policy lookup. Per-component fallbacks match the individual
    /// `*_for_group` helpers. Errs when the batched component read itself
    /// fails, or when the routing component is missing or unparseable — the
    /// projection is unusable without a route.
    pub(crate) fn event_group_projection<'a>(
        &self,
        group_id: &GroupId,
        group_metadata: Option<&'a cgka_traits::group::Group>,
    ) -> Result<EventGroupProjection<'a>, AppError> {
        if group_metadata
            .is_some_and(|group| group.disbanded.is_some() || group.reinitialized.is_some())
        {
            // Terminal settlement deletes live MLS state before emitting its
            // effects. Preserve the last display components and project the
            // authoritative tombstone instead of querying deleted MLS state.
            let mut previous = match self.state_group_record(group_id) {
                Some(previous) => previous,
                None => self
                    .app
                    .exact_group(&self.state.label, &hex::encode(group_id.as_slice()))?
                    .ok_or_else(|| AppError::UnknownGroup(hex::encode(group_id.as_slice())))?,
            };
            return Ok(EventGroupProjection {
                group_metadata,
                nostr_routing: previous.nostr_routing,
                profile: previous.profile,
                admin_policy: previous.admin_policy,
                admin_policy_incomplete: false,
                message_retention: previous.message_retention,
                opaque_components: previous
                    .unknown_components
                    .into_iter()
                    .filter(|component| is_carried_opaque_component(component.component_id))
                    .collect(),
                avatar_url: previous.avatar_url,
                encrypted_media: previous.encrypted_media,
                image: AppGroupImageInput {
                    image_hash_hex: std::mem::take(&mut previous.image.image_hash_hex),
                    image_key_hex: std::mem::take(&mut previous.image.image_key_hex),
                    image_nonce_hex: std::mem::take(&mut previous.image.image_nonce_hex),
                    image_upload_key_hex: std::mem::take(&mut previous.image.image_upload_key_hex),
                    media_type: previous.image.media_type.take(),
                },
                observed_at_secs: self.wall_now_seconds(),
            });
        }
        let protocol_profile = protocol_profile_of(group_metadata);
        let media_component_id = Self::encrypted_media_component_id(protocol_profile);
        let component_ids = [
            NOSTR_ROUTING_COMPONENT_ID,
            GROUP_PROFILE_COMPONENT_ID,
            GROUP_MESSAGE_RETENTION_COMPONENT_ID,
            GROUP_AVATAR_URL_COMPONENT_ID,
            media_component_id,
            GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
        ]
        .into_iter()
        .chain(CARRIED_OPAQUE_COMPONENTS.iter().map(|(id, _)| *id))
        .collect::<Vec<_>>();
        let components = self.runtime.app_components(group_id, &component_ids)?;

        // Keyed by id, not positional consumption order, so reordering the
        // struct literal below cannot mis-assign a component.
        let mut by_id: std::collections::HashMap<u16, Vec<u8>> = component_ids
            .iter()
            .copied()
            .zip(components)
            .filter_map(|(id, bytes)| bytes.map(|bytes| (id, bytes)))
            .collect();
        let mut take = |id: u16| by_id.remove(&id);
        let opaque_components = CARRIED_OPAQUE_COMPONENTS
            .iter()
            .filter_map(|(id, name)| {
                take(*id).map(|data| AppGroupOpaqueComponent {
                    component_id: *id,
                    component: (*name).to_owned(),
                    data_hex: hex::encode(data),
                })
            })
            .collect();
        let (admin_policy, admin_policy_incomplete) = match self.runtime.admin_pubkeys(group_id) {
            Ok(admins) => (AppGroupAdminPolicyComponent::new(admins), false),
            Err(_) => (AppGroupAdminPolicyComponent::new(Vec::new()), true),
        };
        Ok(EventGroupProjection {
            nostr_routing: parse_routing_component(take(NOSTR_ROUTING_COMPONENT_ID))?,
            group_metadata,
            profile: parse_profile_component(take(GROUP_PROFILE_COMPONENT_ID)),
            admin_policy,
            admin_policy_incomplete,
            message_retention: parse_retention_component(take(
                GROUP_MESSAGE_RETENTION_COMPONENT_ID,
            )),
            opaque_components,
            avatar_url: parse_avatar_component(take(GROUP_AVATAR_URL_COMPONENT_ID)),
            encrypted_media: parse_media_component(
                media_component_id,
                protocol_profile,
                take(media_component_id),
            ),
            image: parse_image_component(take(GROUP_BLOSSOM_IMAGE_COMPONENT_ID)),
            observed_at_secs: self.wall_now_seconds(),
        })
    }

    #[cfg(test)]
    pub(crate) fn admin_policy_for_group(
        &self,
        group_id: &GroupId,
    ) -> AppGroupAdminPolicyComponent {
        self.runtime
            .admin_pubkeys(group_id)
            .map(AppGroupAdminPolicyComponent::new)
            .unwrap_or_else(|_| AppGroupAdminPolicyComponent::new(Vec::new()))
    }

    #[cfg(test)]
    pub(crate) fn finalize_published_app_message_source_retention(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<Vec<crate::AppProjectionUpdate>, AppError> {
        self.finalize_published_app_message_source_retention_with_status(effects)
            .map(|(updates, _)| updates)
    }

    fn defer_published_groups(&mut self, effects: &marmot_session::AccountDeviceEffects) {
        for published in &effects.published_app_messages {
            self.pending_convergence_groups
                .insert(published.group_id.clone());
        }
    }

    /// The status proves all source rows finalized; acknowledgement may still
    /// be retried independently through the durable accepted fanout.
    pub(super) fn finalize_published_app_message_source_retention_with_status(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<(Vec<crate::AppProjectionUpdate>, bool), AppError> {
        if effects.published_app_messages.is_empty() {
            return Ok((Vec::new(), true));
        }
        let mut updates = Vec::new();
        for published in &effects.published_app_messages {
            self.group_facts.unsettle_media(&published.group_id);
            let group_id_hex = hex::encode(published.group_id.as_slice());
            let source_message_id_hex = hex::encode(published.message_id.as_slice());
            let finalized = self.account_storage().and_then(|storage| {
                storage.with_transaction(|storage| {
                    let finalized = self.app.finalize_account_app_event_source_retention(
                        &self.state.label,
                        &group_id_hex,
                        &published.app_event_id,
                        Some(source_message_id_hex.as_str()),
                        published.source_epoch.0,
                        published.retention,
                        published.authority,
                    )?;
                    // Revive after the source write, so the revival reprojects the
                    // finalized row and its update supersedes the finalize update.
                    let revived = self.revive_published_local_send(published, &group_id_hex)?;
                    // Check after revival so a delete whose first publish failed
                    // (`local_publish_failed`) is recognized as active and scrubbed
                    // once this outer transaction commits.
                    let is_delete_control = storage
                        .app_storage()
                        .is_delete_or_remove_app_event(&group_id_hex, &published.app_event_id)?;
                    Ok::<_, AppError>((finalized.into_iter().chain(revived), is_delete_control))
                })
            });
            match finalized {
                Ok((row_updates, is_delete_control)) => {
                    updates.extend(row_updates);
                    if is_delete_control
                        && let Err(error) = self.scrub_deleted_app_events_by_control(
                            &published.group_id,
                            &published.app_event_id,
                        )
                    {
                        // Keep the accepted fanout durable until logical
                        // erasure commits; replaying it never republishes
                        // network bytes.
                        self.defer_published_groups(effects);
                        tracing::warn!(
                            target: "marmot_app::client::projection",
                            method = "finalize_published_app_message_source_retention",
                            error_kind = error.privacy_safe_kind(),
                            "published delete scrub deferred",
                        );
                        return Ok((updates, false));
                    }
                }
                Err(error) => {
                    // Keep the accepted fanouts durable until projection can
                    // be repaired. Replaying them does not publish again.
                    self.defer_published_groups(effects);
                    tracing::warn!(
                        target: "marmot_app::client::projection",
                        method = "finalize_published_app_message_source_retention",
                        error_kind = error.privacy_safe_kind(),
                        "published application-message projection deferred",
                    );
                    return Ok((updates, false));
                }
            }
        }
        let fail_acknowledgement = cfg!(feature = "test-policy-overrides")
            && std::mem::take(&mut self.fail_next_published_app_message_acknowledgement);
        let acknowledgement = if fail_acknowledgement {
            Err(AppError::BlockingTask(
                "injected published application-message acknowledgement failure".to_owned(),
            ))
        } else {
            self.runtime
                .acknowledge_published_app_messages(&effects.published_app_messages)
                .map_err(AppError::from)
        };
        if let Err(error) = acknowledgement {
            // Projection is already durable, and the accepted fanout remains
            // durable when acknowledgement fails. Schedule its group so a
            // cleanup-only replay runs without waiting for unrelated traffic;
            // resume recognizes this terminal fanout and never republishes its
            // network bytes.
            self.defer_published_groups(effects);
            tracing::warn!(
                target: "marmot_app::client::projection",
                method = "finalize_published_app_message_source_retention",
                error_kind = error.privacy_safe_kind(),
                "published application-message cleanup deferred",
            );
        }
        Ok((updates, true))
    }

    /// Clear a `local_publish_failed` tombstone on an own send that a relay
    /// has since accepted.
    ///
    /// The send path can retract a row whose intent survives it: an error after
    /// the fanout was accepted, or a durably queued intent that a later drain
    /// publishes. Without this, the group receives the message while the
    /// sender's row stays `failed` forever, and typed rows such as polls lose
    /// their projection. A relay acceptance is evidence the upsert never has,
    /// like the fresh send intent in [`Self::record_send_intent_projection`].
    ///
    /// A terminal group keeps its sweep's verdict: the terminal-group sweep
    /// writes the same reason, and nothing about a late acceptance reopens a
    /// disbanded or removed copy. Convergence withdrawals carry other reasons
    /// and the storage predicate never clears them.
    ///
    /// The group is read only when a tombstone is there to clear, and a read
    /// error propagates: a seeded, quarantined or busy copy decides nothing,
    /// and the caller's projection-error path keeps the accepted fanout for a
    /// replay that revives the row without publishing again. Acknowledging it
    /// instead would delete the only evidence the revival needs.
    fn revive_published_local_send(
        &self,
        published: &marmot_session::PublishedApplicationMessage,
        group_id_hex: &str,
    ) -> Result<Option<crate::AppProjectionUpdate>, AppError> {
        if !self
            .app_storage()?
            .local_publish_failure_is_clearable(group_id_hex, &published.app_event_id)?
        {
            return Ok(None);
        }
        if self
            .runtime
            .group_record(&published.group_id)?
            .is_terminal()
        {
            return Ok(None);
        }
        self.app.clear_timeline_local_publish_failure(
            &self.state.label,
            group_id_hex,
            &published.app_event_id,
        )
    }

    pub(crate) fn prune_plaintext_retention_for_group(
        &self,
        group_id: &GroupId,
    ) -> Result<(), AppError> {
        self.secure_delete_expired_plaintext_for_group(group_id)
            .map(|_| ())
    }

    pub fn secure_delete_expired_plaintext_for_group(
        &self,
        group_id: &GroupId,
    ) -> Result<SecureDeleteExpiredResult, AppError> {
        self.secure_delete_expired_plaintext_for_group_at(group_id, self.wall_now_seconds())
    }

    pub(crate) fn secure_delete_expired_plaintext_for_group_at(
        &self,
        group_id: &GroupId,
        now_seconds: u64,
    ) -> Result<SecureDeleteExpiredResult, AppError> {
        self.app.secure_prune_expired_account_app_events(
            &self.state.label,
            &hex::encode(group_id.as_slice()),
            now_seconds,
        )
    }

    pub(crate) fn secure_delete_read_expired_plaintext_for_group_at(
        &self,
        group_id: &GroupId,
        now_seconds: u64,
    ) -> Result<SecureDeleteExpiredResult, AppError> {
        self.app.secure_prune_read_expired_account_app_events(
            &self.state.label,
            &hex::encode(group_id.as_slice()),
            now_seconds,
        )
    }

    fn deleted_event_scrub_horizons(
        &self,
        group_id: &GroupId,
    ) -> Option<(Option<u64>, Option<u64>)> {
        // Storage resolves and scrubs the entire ReInit lineage chain, applying
        // these cutoffs to the lineage head while predecessor hops always
        // receive terminal cutoffs. Resolve the lineage head first so a
        // terminal predecessor never passes unlimited cutoffs to an active
        // successor.
        let requested_hex = hex::encode(group_id.as_slice());
        let storage = self.account_storage().ok()?;
        let head_hex = storage
            .app_storage()
            .resolve_reinit_lineage_head_hex_rw(&requested_hex)
            .ok()?;
        let head_id = if head_hex == requested_hex {
            group_id.clone()
        } else {
            GroupId::new(hex::decode(&head_hex).ok()?)
        };
        if super::group_is_quarantined(&self.runtime, &head_id) {
            return None;
        }
        let record = match self.runtime.group_record(&head_id) {
            Ok(record) => record,
            Err(_) => self.engine_storage.get_group(&head_id).ok()?,
        };
        if record.is_terminal() {
            return Some((Some(u64::MAX), Some(u64::MAX)));
        }
        // MDK uses the protocol-pinned convergence and past-epoch depths
        // (`CanonicalizationPolicy::default()`), avoiding OpenMLS tree
        // hydration on hot commit/sync paths (matching
        // `oldest_live_prior_route_epoch`).
        let policy = marmot_session::CanonicalizationPolicy::default();
        let max_rewind = policy.convergence.max_rewind_commits;
        let media_depth = max_rewind.max(policy.app_message_past_epoch_limit);
        Some((
            record.epoch.0.checked_sub(max_rewind),
            record.epoch.0.checked_sub(media_depth),
        ))
    }

    pub(crate) fn scrub_settled_deleted_app_events_best_effort(&self, group_id: &GroupId) {
        if self.has_unprojected_retained_events_for_group(group_id) {
            return;
        }
        let Some((settled_before, retire_media_before)) =
            self.deleted_event_scrub_horizons(group_id)
        else {
            return;
        };
        let group_id_hex = hex::encode(group_id.as_slice());
        if let Err(error) = self.app.scrub_settled_deleted_account_app_events(
            &self.state.label,
            &group_id_hex,
            settled_before,
            retire_media_before,
        ) {
            tracing::warn!(
                target: "marmot_app::client::projection",
                method = "scrub_settled_deleted_app_events_best_effort",
                error_kind = error.privacy_safe_kind(),
                "settled deleted app-event scrub deferred",
            );
        }
    }

    pub(crate) fn scrub_deleted_app_events_by_control(
        &self,
        group_id: &GroupId,
        control_message_id_hex: &str,
    ) -> Result<storage_sqlite::ScrubDeletedAppEventsResult, AppError> {
        let retire_media_before = self
            .deleted_event_scrub_horizons(group_id)
            .and_then(|(_, retire)| retire);
        let group_id_hex = hex::encode(group_id.as_slice());
        self.app.scrub_deleted_account_app_events_by_control(
            &self.state.label,
            &group_id_hex,
            control_message_id_hex,
            retire_media_before,
        )
    }

    pub(crate) fn encrypted_media_component_id(profile: ProtocolProfile) -> u16 {
        match profile {
            ProtocolProfile::Legacy => GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
            ProtocolProfile::Current => GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
        }
    }

    pub(crate) fn encrypted_media_for_group(
        &self,
        group_id: &GroupId,
    ) -> AppGroupEncryptedMediaComponent {
        let profile = protocol_profile_of(self.runtime.group_record(group_id).ok().as_ref());
        let component_id = Self::encrypted_media_component_id(profile);
        parse_media_component(
            component_id,
            profile,
            self.runtime
                .app_component(group_id, component_id)
                .ok()
                .flatten(),
        )
    }

    /// Authoritative encrypted-media component lookup for the epoch-secret warm
    /// path. Unlike [`Self::encrypted_media_for_group`], lookup failures are NOT
    /// collapsed into "disabled": a transient storage read failure must keep the
    /// warm pass retryable instead of being latched as an authoritative
    /// negative for the group's whole epoch.
    pub(crate) fn try_encrypted_media_for_group(
        &self,
        group_id: &GroupId,
    ) -> Result<AppGroupEncryptedMediaComponent, AppError> {
        let profile = self.runtime.group_record(group_id)?.protocol_profile;
        let component_id = Self::encrypted_media_component_id(profile);
        match self.runtime.app_component(group_id, component_id)? {
            Some(bytes) => Ok(AppGroupEncryptedMediaComponent::from_bytes(
                component_id,
                &bytes,
            )),
            None => Ok(AppGroupEncryptedMediaComponent::disabled_for_profile(
                profile.into(),
            )),
        }
    }

    pub(crate) fn image_for_group(&self, group_id: &GroupId) -> AppGroupImageInput {
        parse_image_component(
            self.runtime
                .app_component(group_id, GROUP_BLOSSOM_IMAGE_COMPONENT_ID)
                .ok()
                .flatten(),
        )
    }

    /// Persist and queue kind-1210 system rows for our own authenticated commits.
    /// Call once publication has committed, before later local refreshes can
    /// fail. The canonical activity remains valid even if that refresh fails.
    pub(crate) fn queue_own_group_system_projection_updates(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) {
        // Gate on having published a commit: own send paths always carry a
        // report. Reportless convergence effects are synthesized by the inbound
        // projection path; skipping here avoids dispatching their updates twice.
        if effects.reports.is_empty() {
            return;
        }
        let events: Vec<_> = effects
            .events
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    cgka_traits::engine::GroupEvent::GroupStateChanged { .. }
                        | cgka_traits::engine::GroupEvent::GroupStateInvalidated { .. }
                        | cgka_traits::engine::GroupEvent::GroupStateRevalidated { .. }
                )
            })
            .cloned()
            .collect();
        if events.is_empty() {
            return;
        }
        let recorded_at = self.wall_now_seconds();
        let mut updates = Vec::new();
        let mut cursor = 0;
        if self.has_pending_effect_projections()
            || self
                .try_project_group_system_rows(&events, recorded_at, &mut updates, &mut cursor)
                .is_err()
        {
            self.retain_system_row_projection(&events, recorded_at, cursor);
        }
        self.pending_projection_updates.extend(updates);
    }

    pub(crate) fn take_pending_projection_updates(&mut self) -> Vec<crate::AppProjectionUpdate> {
        std::mem::take(&mut self.pending_projection_updates)
    }

    /// Synthesize a durable kind-1210 group system row for each
    /// `GroupStateChanged` event and persist it to the timeline. Used by both
    /// the inbound delivery path (peer commits) and our own send path (local
    /// commits). Failures are logged, not propagated: a missing system row must
    /// never fail message delivery.
    ///
    /// A change whose `origin_commit_id` the same batch withdraws is skipped.
    /// Every seam runs this once at its tail, *after* its projection loop has
    /// already dispatched each `GroupStateInvalidated` through
    /// [`MarmotApp::projection_update_for_invalidation_event`] — so by the time
    /// the upsert below runs, the batch's withdrawals are all applied and it
    /// would be the last writer. Without this filter the tail synthesizes a row
    /// for a change that canonically never happened: when no row existed yet,
    /// the withdrawal swept nothing and the upsert INSERTs a *live* row.
    ///
    /// When the row does already exist, storage is the second line of defence —
    /// its upsert preserves the withdrawal rather than clearing it — so that
    /// shape is pinned at both layers by design, not by this filter alone.
    ///
    /// One batch carries both because the engine buffers convergence passes:
    /// `events_buf` has a single take site and
    /// `advance_convergence_inputs_with_execution` runs up to
    /// `MAX_CONVERGENCE_REPROCESSING_PASSES` passes without one, so an earlier
    /// pass's accepted commit can be superseded by a later pass's reorg before
    /// anything drains. Within a *single* pass the two are disjoint by
    /// construction — the change's origin is the accepted commit and the
    /// superseded emitter skips accepted commits — so the single-pass shape is
    /// not what this guards.
    ///
    /// Ordering matters here in exactly one place. Whether a batch carries the
    /// withdrawal before or after the `GroupStateChanged` it names is
    /// irrelevant — neither ordering makes the change canonical, so membership
    /// decides that pairing. But a withdrawal and a REVALIDATION of the *same*
    /// commit are opposite verdicts on one question, and a multi-pass batch can
    /// carry several: pass A re-adopts a parked commit (its `GroupStateChanged`
    /// plus `GroupStateRevalidated`), pass B parks it again
    /// (`GroupStateInvalidated`). Only the last one is the batch's answer.
    ///
    /// So the verdict is resolved per commit, in event order, and the row is
    /// withheld iff that commit's final verdict is a withdrawal. Membership
    /// alone would get this wrong in both directions: treating any revalidation
    /// as exonerating synthesizes a live row for a commit the batch ends by
    /// withdrawing (with no pre-existing row there is nothing for the dispatch
    /// loop to tombstone, so the tail's INSERT is the last writer and the row
    /// survives — issue #1593's exact shape), and treating any withdrawal as
    /// damning withholds the row a re-adoption is entitled to, leaving nothing
    /// for the revalidation to revive.
    ///
    /// This also keeps the tail consistent with the dispatch loop that ran just
    /// before it, which applies the same events *in order* against storage. The
    /// two must agree on which verdict is final or they fight over the row.
    #[cfg(test)]
    pub(crate) fn project_group_system_rows(
        &self,
        events: &[cgka_traits::engine::GroupEvent],
        recorded_at: u64,
    ) -> Vec<crate::AppProjectionUpdate> {
        let mut updates = Vec::new();
        if self
            .project_group_system_rows_into(events, recorded_at, &mut updates, false, &mut 0)
            .is_err()
        {
            tracing::warn!(target: "marmot_app::groups",
                method = "project_group_system_rows",
                error_code = "projection_apply_failed", "failed to project group system row");
        }
        updates
    }

    /// Project an entire committed batch, retaining storage failures for retry.
    pub(crate) fn try_project_group_system_rows(
        &self,
        events: &[cgka_traits::engine::GroupEvent],
        recorded_at: u64,
        updates: &mut Vec<crate::AppProjectionUpdate>,
        cursor: &mut usize,
    ) -> Result<(), AppError> {
        self.project_group_system_rows_into(events, recorded_at, updates, true, cursor)
    }

    fn project_group_system_rows_into(
        &self,
        events: &[cgka_traits::engine::GroupEvent],
        recorded_at: u64,
        updates: &mut Vec<crate::AppProjectionUpdate>,
        retry_projection_writes: bool,
        cursor: &mut usize,
    ) -> Result<(), AppError> {
        // Last verdict wins, per commit, including verdicts before the retry cursor.
        let mut superseded_commits = HashSet::new();
        for event in events {
            match event {
                cgka_traits::engine::GroupEvent::GroupStateInvalidated {
                    invalidated_commit_id,
                    ..
                } => {
                    superseded_commits.insert(invalidated_commit_id.as_slice());
                }
                cgka_traits::engine::GroupEvent::GroupStateRevalidated {
                    revalidated_commit_id,
                    ..
                } => {
                    superseded_commits.remove(revalidated_commit_id.as_slice());
                }
                _ => {}
            }
        }
        for (index, event) in events.iter().enumerate().skip(*cursor) {
            if let cgka_traits::engine::GroupEvent::GroupStateChanged {
                group_id,
                epoch,
                actor,
                change,
                origin_commit_id,
            } = event
            {
                // Defer the `group_reinitialized` system row until `G_old -> G_new`
                // actually stitches so a chat waiting for Phase 2 (or dismissed
                // after a failed upgrade) never claims it "was upgraded" while
                // still showing the upgrading/waiting banner.
                if matches!(
                    change,
                    cgka_traits::engine::GroupStateChange::GroupReinitialized { .. }
                ) {
                    *cursor = index + 1;
                    continue;
                }
                // An unattributed change carries no commit link, so nothing in
                // this batch can name it and it is never withheld here.
                if origin_commit_id
                    .as_ref()
                    .is_some_and(|id| superseded_commits.contains(id.as_slice()))
                {
                    *cursor = index + 1;
                    continue;
                }
                let projection = match build_group_system_projection(
                    group_id,
                    epoch.0,
                    actor.as_ref(),
                    change,
                    recorded_at,
                    origin_commit_id
                        .as_ref()
                        .map(|id| hex::encode(id.as_slice())),
                ) {
                    Ok(projection) => projection,
                    Err(_err) => {
                        tracing::warn!(
                            target: "marmot_app::groups",
                            method = "project_group_system_rows",
                            error_code = "projection_build_failed",
                            "failed to build group system row",
                        );
                        *cursor = index + 1;
                        continue;
                    }
                };
                // Identical changes by sibling devices deliberately share a row id.
                // Adopt a freshly selected origin and undo only a provisional fork
                // withdrawal in the same transaction. A retained loser must never
                // repoint that row when its projection is replayed later.
                let result = self.account_storage().and_then(|storage| {
                    storage.with_transaction(|storage| {
                        let canonical = if let Some(origin) = origin_commit_id {
                            match storage.get_message(origin) {
                                Ok(record) => {
                                    if record.group_id != *group_id
                                        || !matches!(
                                            record.state,
                                            cgka_traits::MessageState::Processed
                                                | cgka_traits::MessageState::Sent
                                        )
                                    {
                                        return Ok(None);
                                    }
                                    true
                                }
                                // Older/pruned history can still be displayed, but
                                // has no durable proof authorizing a revival.
                                Err(cgka_traits::StorageError::NotFound) => false,
                                Err(error) => return Err(error.into()),
                            }
                        } else {
                            false
                        };
                        let recorded = self.app.record_account_app_event_at(
                            &self.state.label,
                            &projection,
                            recorded_at,
                        )?;
                        let revived = if canonical {
                            self.app.revalidate_timeline_origin_commit(
                                &self.state.label,
                                projection
                                    .origin_commit_id
                                    .as_deref()
                                    .expect("canonical origin"),
                            )?
                        } else {
                            None
                        };
                        Ok(Some(revived.unwrap_or(recorded)))
                    })
                });
                match result {
                    Ok(Some(update)) => updates.push(update),
                    Ok(None) => {}
                    Err(error) if retry_projection_writes => return Err(error),
                    Err(_) => tracing::warn!(target: "marmot_app::groups",
                        method = "project_group_system_rows_into",
                        error_code = "projection_apply_failed", "failed to project group system row"),
                }
            }
            *cursor = index + 1;
        }
        Ok(())
    }

    pub(crate) fn nostr_routing_for_group(
        &self,
        group_id: &GroupId,
    ) -> Result<AppGroupNostrRoutingComponent, AppError> {
        parse_routing_component(
            self.runtime
                .app_component(group_id, NOSTR_ROUTING_COMPONENT_ID)?,
        )
    }
}

/// A group with no readable record keeps the legacy-profile fallbacks the
/// individual component helpers have always used.
pub(crate) fn protocol_profile_of(
    group_metadata: Option<&cgka_traits::group::Group>,
) -> ProtocolProfile {
    group_metadata
        .map(|group| group.protocol_profile)
        .unwrap_or(ProtocolProfile::Legacy)
}

fn prior_nostr_route(route: StoredNostrRoute) -> AppPriorNostrRoute {
    AppPriorNostrRoute {
        nostr_group_id_hex: route.nostr_group_id_hex,
        relays: route.relays,
        last_epoch: route.last_epoch,
        replaced_at: route.replaced_at,
    }
}

/// The same route id over the same relay set, the identity the transport
/// adapter keys a group REQ by.
fn same_transport_route(
    left: &TransportGroupSubscription,
    right: &TransportGroupSubscription,
) -> bool {
    let relays = |route: &TransportGroupSubscription| {
        let mut endpoints = route.endpoints.clone();
        endpoints.sort();
        endpoints.dedup();
        endpoints
    };
    left.transport_group_id == right.transport_group_id && relays(left) == relays(right)
}

fn parse_routing_component(
    bytes: Option<Vec<u8>>,
) -> Result<AppGroupNostrRoutingComponent, AppError> {
    let bytes = bytes.ok_or_else(|| {
        AppError::InvalidNostrRouting("group is missing marmot.transport.nostr.routing.v1".into())
    })?;
    AppGroupNostrRoutingComponent::from_bytes(&bytes)
}

fn parse_profile_component(bytes: Option<Vec<u8>>) -> AppGroupProfileComponent {
    bytes
        .map(|bytes| AppGroupProfileComponent::from_bytes(&bytes))
        .unwrap_or_else(AppGroupProfileComponent::absent)
}

fn parse_retention_component(bytes: Option<Vec<u8>>) -> AppGroupMessageRetentionComponent {
    bytes
        .map(|bytes| AppGroupMessageRetentionComponent::from_bytes(&bytes))
        .unwrap_or_else(AppGroupMessageRetentionComponent::disabled)
}

fn parse_avatar_component(bytes: Option<Vec<u8>>) -> AppGroupAvatarUrlComponent {
    bytes
        .map(|bytes| AppGroupAvatarUrlComponent::from_bytes(&bytes))
        .unwrap_or_else(AppGroupAvatarUrlComponent::absent)
}

fn parse_media_component(
    component_id: u16,
    protocol_profile: ProtocolProfile,
    bytes: Option<Vec<u8>>,
) -> AppGroupEncryptedMediaComponent {
    bytes
        .map(|bytes| AppGroupEncryptedMediaComponent::from_bytes(component_id, &bytes))
        .unwrap_or_else(|| {
            AppGroupEncryptedMediaComponent::disabled_for_profile(protocol_profile.into())
        })
}

fn parse_image_component(bytes: Option<Vec<u8>>) -> AppGroupImageInput {
    bytes
        .and_then(|bytes| AppGroupImageInput::from_component_bytes(&bytes))
        .unwrap_or_default()
}

/// Build the durable kind-1210 group system row projection for one
/// authenticated [`GroupStateChange`]. The row is synthesized locally
/// (Approach A) — no kind-1210 message is sent on the wire. The message id is
/// deterministic over (actor, epoch, system_type, content) so re-processing the
/// same change upserts instead of duplicating. The row carries a null
/// `source_message_id_hex` (one commit can synthesize several rows, which would
/// collide on the partial unique source index); instead `origin_commit_id`
/// links the row back to the commit that produced it, so losing-branch fork
/// recovery can invalidate every row derived from a rolled-back commit (1:N).
pub(crate) fn build_group_system_projection(
    group_id: &cgka_traits::types::GroupId,
    epoch: u64,
    actor: Option<&cgka_traits::types::MemberId>,
    change: &cgka_traits::engine::GroupStateChange,
    recorded_at: u64,
    origin_commit_id: Option<String>,
) -> Result<AppMessageProjection, cgka_traits::app_event::MarmotAppEventError> {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_GROUP_SYSTEM, group_system_event_material};

    let material = group_system_event_material(group_id, epoch, actor, change)?;

    Ok(AppMessageProjection {
        authority: None,
        message_id_hex: material.message_id_hex,
        // Synthesized rows carry no source: several rows can come from one
        // commit, which would collide on the partial unique source index, and
        // commit ids are never targeted by source-based invalidation anyway.
        source_message_id_hex: None,
        direction: "system".to_owned(),
        group_id_hex: material.group_id_hex,
        sender: material.sender,
        plaintext: material.content,
        kind: MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
        tags: material.tags,
        source_epoch: Some(epoch),
        retention: None,
        recorded_at: Some(recorded_at),
        moderation_grant: false,
        // Non-unique link to the origin commit so a losing-branch rollback can
        // invalidate every row this commit synthesized (1:N).
        origin_commit_id,
    })
}

fn read_marker_error_code(error: &AppError) -> impl std::fmt::Display {
    // An engine failure gets one code whichever lower-stack layer carried it
    // (mdk#2602). Read markers keep broad categories even where diagnostics
    // distinguish individual backend errors.
    let kind = if error.as_oversized_event().is_some() {
        "event_too_large"
    } else if let Some(engine) = error.as_engine_error() {
        match engine {
            cgka_traits::EngineError::Storage(_) => "storage",
            cgka_traits::EngineError::UnknownGroup(_) => "unknown_group",
            _ => "session",
        }
    } else {
        match error {
            AppError::Account(_) => "account",
            AppError::AccountHome(_) => "account_home",
            AppError::Storage(_) => "storage",
            AppError::Sqlite(_) => "sqlite",
            AppError::FullHistoryRepairIncomplete { .. } => "history_repair_incomplete",
            _ => error.privacy_safe_kind(),
        }
    };
    std::fmt::from_fn(move |f| write!(f, "read_marker_failed:{kind}"))
}

impl super::AppClient {
    pub(crate) fn backfill_content_reports(&mut self) -> Result<(), crate::AppError> {
        let started = std::time::Instant::now();
        let storage = match self.account_storage() {
            Ok(storage) => storage,
            Err(error) => {
                self.record_v5_content_report_backfill(Err(&error), started.elapsed());
                return Err(error);
            }
        };
        // The backfill only ever finishes: once its cursor reaches the frozen
        // prefix, stop asking, and take no writer (mdk#2923 §4). The first
        // finished check is still audited.
        let serial = storage.app_storage().connection_serial();
        if self.content_report_backfill_done == Some(serial) {
            return Ok(());
        }
        if matches!(
            storage.app_storage().content_reports_backfill_complete(),
            Ok(true)
        ) {
            self.content_report_backfill_done = Some(serial);
            self.record_v5_content_report_backfill(Ok(&Vec::new()), started.elapsed());
            return Ok(());
        }
        // A failed chat-list conversion must roll back the backfill cursor and
        // all projections. Queue the complete batch only after it commits.
        let updates = cgka_traits::StorageProvider::with_transaction(&storage, |storage| {
            storage
                .app_storage()
                .backfill_content_reports(100)?
                .into_iter()
                .map(|update| self.app.app_projection_update(&self.state.label, update))
                .collect::<Result<Vec<_>, crate::AppError>>()
        });
        self.record_v5_content_report_backfill(updates.as_ref(), started.elapsed());
        let updates = updates?;
        self.pending_projection_updates.extend(updates);
        Ok(())
    }
}

#[cfg(test)]
mod read_marker_error_code_tests {
    use super::read_marker_error_code;
    use crate::error_kind_table::lower_stack_rows;

    #[test]
    fn read_marker_codes_follow_the_error_not_its_wrapping() {
        let mismatches: Vec<String> = lower_stack_rows()
            .into_iter()
            .filter_map(|row| {
                let actual = read_marker_error_code(&row.error).to_string();
                let expected = row.expected.read_marker_code;
                (actual != expected).then(|| format!("{}: {actual}, expected {expected}", row.name))
            })
            .collect();
        assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    }
}

#[cfg(test)]
mod deleted_event_scrub_tests {
    use super::super::fixture;
    use storage_sqlite::{SqliteAppStorage, StoredAppEvent};

    fn media_tags(blob: &str) -> Vec<Vec<String>> {
        vec![vec![
            "imeta".to_owned(),
            format!(
                "v {}",
                cgka_traits::app_components::ENCRYPTED_MEDIA_FORMAT_V2
            ),
            format!("url https://blossom.example/{blob}"),
        ]]
    }

    struct DeletedMessage<'a> {
        group_hex: &'a str,
        sender: &'a str,
        direction: &'static str,
        epoch: u64,
        recorded_at: u64,
    }

    impl<'a> DeletedMessage<'a> {
        fn received(group_hex: &'a str, sender: &'a str, epoch: u64) -> Self {
            Self {
                group_hex,
                sender,
                direction: "received",
                epoch,
                recorded_at: 1_000,
            }
        }

        fn record(
            self,
            storage: &SqliteAppStorage,
            id: &str,
            body: &str,
            tags: Vec<Vec<String>>,
            (delete_id, delete_source, deleted_at): (&str, Option<String>, u64),
        ) {
            let mut event = StoredAppEvent {
                group_id_hex: self.group_hex.to_owned(),
                message_id_hex: id.to_owned(),
                source_message_id_hex: Some(format!("src-{id}")),
                source_epoch: Some(self.epoch),
                direction: self.direction.to_owned(),
                sender: self.sender.to_owned(),
                plaintext: body.to_owned(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                tags,
                recorded_at: self.recorded_at,
                received_at: self.recorded_at,
                origin_commit_id: None,
                moderation_grant: false,
            };
            storage.record_app_event(&event).unwrap();
            event.kind = cgka_traits::MARMOT_APP_EVENT_KIND_DELETE;
            event.tags = vec![vec!["e".to_owned(), event.message_id_hex]];
            event.message_id_hex = delete_id.to_owned();
            event.source_epoch = delete_source.as_ref().map(|_| self.epoch);
            event.source_message_id_hex = delete_source;
            event.plaintext.clear();
            event.recorded_at = deleted_at;
            event.received_at = deleted_at;
            storage.record_app_event(&event).unwrap();
        }
    }

    /// Regression for #4433: invoking settled scrub with a terminal ReInit
    /// predecessor group ID must still resolve the active successor head before
    /// computing scrub horizons, so predecessor deletions scrub while active
    /// successor deletions within the rollback horizon and active-epoch media
    /// secrets remain untouched.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn predecessor_scrub_resolves_active_reinit_head_horizons() {
        use cgka_traits::group::GroupReInitLineageEdge;
        use cgka_traits::storage::GroupStorage;
        use cgka_traits::transport::Timestamp;
        use cgka_traits::types::EpochId;

        let dir = tempfile::tempdir().unwrap();
        let (app, _, _) = fixture::app(&dir, "wss://scrub-reinit.example");
        let mut client = app.client("alice").await.unwrap();
        let pred_id = fixture::group(&mut client, "pred").await;
        let succ_id = fixture::group(&mut client, "succ").await;
        let pred_hex = hex::encode(pred_id.as_slice());
        let succ_hex = hex::encode(succ_id.as_slice());

        // Mark predecessor terminal while successor stays active, and stitch pred -> succ.
        let mut pred_record = client.runtime.group_record(&pred_id).unwrap();
        pred_record.removed = true;
        let storage = app.account_storage("alice").unwrap();
        storage.put_group(&pred_record).unwrap();
        assert!(
            client.runtime.group_record(&pred_id).unwrap().is_terminal(),
            "predecessor must be terminal for this regression"
        );
        assert!(
            !client.runtime.group_record(&succ_id).unwrap().is_terminal(),
            "successor must remain active"
        );
        storage
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: pred_id.clone(),
                successor_group_id: succ_id.clone(),
                old_group_epoch: EpochId(pred_record.epoch.0),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(150),
            })
            .unwrap();
        storage
            .stitch_all_pending_reinit_continuity(160, "", &|_, _| false)
            .unwrap();

        let peer = "bb".repeat(32);
        let app_storage = storage.app_storage();

        // Predecessor has a deleted message (must scrub because predecessor hop is terminal).
        DeletedMessage::received(&pred_hex, &peer, 1).record(
            &app_storage,
            "m-pred",
            "terminal predecessor secret",
            Vec::new(),
            ("d-pred", Some("src-d-pred".to_owned()), 1_000),
        );

        // Active successor has an unsettled deletion within rollback horizon and
        // an unreferenced `retention_managed = 1` active-epoch media secret
        // (created by attaching a media message then scrubbing it with `None`
        // media retirement cutoff, as happens on an immediate local delete).
        let succ_epoch = client.runtime.group_record(&succ_id).unwrap().epoch.0;
        let media_component_id = super::GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID;
        app_storage
            .remember_encrypted_media_epoch_secret(
                &succ_hex,
                media_component_id,
                succ_epoch,
                &[0x42; 32],
            )
            .unwrap();
        DeletedMessage::received(&succ_hex, &peer, succ_epoch).record(
            &app_storage,
            "m-succ-media",
            "locally deleted attachment",
            media_tags("succ-media"),
            ("d-succ-media", Some("src-d-succ-media".to_owned()), 1_000),
        );
        let local_scrub = app_storage
            .scrub_deleted_app_events_by_control(&succ_hex, "d-succ-media", None)
            .unwrap();
        assert_eq!(local_scrub.scrubbed_events, 1);
        assert_eq!(local_scrub.pruned_media_epoch_secrets, 0);

        DeletedMessage::received(&succ_hex, &peer, succ_epoch).record(
            &app_storage,
            "m-succ",
            "active successor unsettled secret",
            Vec::new(),
            ("d-succ", Some("src-d-succ".to_owned()), 1_000),
        );

        // Trigger scrub using the terminal predecessor's ID.
        let resolved_head = app_storage
            .resolve_reinit_lineage_head_hex_rw(&pred_hex)
            .unwrap();
        assert_eq!(resolved_head, succ_hex, "pred must be stitched to succ");
        client.scrub_settled_deleted_app_events_best_effort(&pred_id);

        // Withdrawing d-pred cannot restore m-pred because the terminal
        // predecessor hop was scrubbed.
        assert!(
            app_storage
                .invalidate_app_event_by_source("src-d-pred", "reorg")
                .unwrap()
                .is_some()
        );
        let pred_row = app_storage
            .timeline_message(&succ_hex, "m-pred")
            .unwrap()
            .expect("pred tombstone visible on lineage");
        assert!(
            pred_row.deleted,
            "pred_row must stay deleted (got plaintext={:?}, group={})",
            pred_row.plaintext, pred_row.group_id_hex
        );
        assert_eq!(pred_row.plaintext, "");

        // Withdrawing d-succ MUST restore m-succ because the active successor's
        // deletion was still within the convergence rollback horizon (SC-083).
        assert!(
            app_storage
                .invalidate_app_event_by_source("src-d-succ", "reorg")
                .unwrap()
                .is_some()
        );
        let succ_row = app_storage
            .timeline_message(&succ_hex, "m-succ")
            .unwrap()
            .expect("succ message visible");
        assert!(!succ_row.deleted);
        assert_eq!(succ_row.plaintext, "active successor unsettled secret");

        // Active successor's unreferenced active-epoch media secret must survive.
        assert!(
            app_storage
                .encrypted_media_epoch_secret(&succ_hex, media_component_id, succ_epoch)
                .unwrap()
                .is_some(),
            "active successor epoch secret must not be retired by a predecessor scrub"
        );
    }

    /// Regression for #4433: startup reconciliation must also scrub standalone
    /// terminal groups (removed/disbanded copies absent from `live_group_ids`)
    /// so upgrades and restarts after a failed best-effort scrub clear deleted
    /// plaintext and unreferenced media secrets.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reconcile_live_engine_groups_scrubs_standalone_terminal_groups() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _, _) = fixture::app(&dir, "wss://scrub-terminal.example");
        let mut client = app.client("alice").await.unwrap();
        let group_id = fixture::group(&mut client, "standalone terminal").await;
        let group_hex = hex::encode(group_id.as_slice());
        let epoch = client.runtime.group_record(&group_id).unwrap().epoch.0;
        let peer = "cc".repeat(32);

        // Seed an unscrubbed deleted media message backed by a cached epoch
        // secret (marking it `retention_managed = 1`), then mark the group
        // terminal and reopen a fresh client (so the terminal group is absent
        // from `live_group_ids`).
        let storage = app.account_storage("alice").unwrap();
        let app_storage = storage.app_storage();
        let media_component_id = super::GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID;
        app_storage
            .remember_encrypted_media_epoch_secret(
                &group_hex,
                media_component_id,
                epoch,
                &[0x55; 32],
            )
            .unwrap();
        DeletedMessage::received(&group_hex, &peer, epoch).record(
            &app_storage,
            "m-term",
            "terminal secret that must scrub on reopen",
            media_tags("term"),
            ("d-term", Some("src-d-term".to_owned()), 1_001),
        );
        let mut record = client.runtime.group_record(&group_id).unwrap();
        record.removed = true;
        storage.put_group(&record).unwrap();
        drop(client);

        let mut reopened = app.client("alice").await.unwrap();
        assert!(
            !reopened
                .runtime
                .live_group_ids()
                .unwrap()
                .contains(&group_id),
            "standalone terminal group must be absent from live_group_ids on reopen"
        );
        reopened.reconcile_live_engine_groups().unwrap();

        // Withdrawing d-term cannot restore m-term because startup scrubbed it.
        assert!(
            app_storage
                .invalidate_app_event_by_source("src-d-term", "reorg")
                .unwrap()
                .is_some()
        );
        let row = app_storage
            .timeline_message(&group_hex, "m-term")
            .unwrap()
            .expect("tombstone present");
        assert!(row.deleted);
        assert_eq!(row.plaintext, "");
        assert_eq!(
            raw_app_event_scrub_columns(&app, &group_hex, "m-term"),
            (String::new(), "[]".to_owned(), 1),
            "raw app_events columns must be scrubbed on reopen"
        );
        assert!(
            app_storage
                .encrypted_media_epoch_secret(&group_hex, media_component_id, epoch)
                .unwrap()
                .is_none(),
            "terminal group unreferenced media epoch secret must retire on reopen"
        );
    }

    fn raw_app_event_scrub_columns(
        app: &crate::MarmotApp,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> (String, String, i64) {
        let conn = fixture::session_connection(app, false);
        conn.query_row(
            "SELECT plaintext, tags_json, content_scrubbed
             FROM app_events
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            rusqlite::params![group_id_hex, message_id_hex],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
    }

    /// Regression for #4433: a queued local delete published later via
    /// `retry_group_convergence` (outside the direct send path and without a
    /// scheduled publication-progress observer) must immediately scrub raw
    /// `app_events` plaintext and tags once finalized.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retry_group_convergence_scrubs_queued_local_delete() {
        let dir = tempfile::tempdir().unwrap();
        let (app, relay, _) = fixture::app(&dir, "wss://scrub-retry.example");
        let mut client = app.client("alice").await.unwrap();
        let group_id = fixture::group(&mut client, "retry delete").await;
        let group_hex = hex::encode(group_id.as_slice());

        let msg_id = client
            .send(&group_id, b"queued delete secret body")
            .await
            .unwrap()
            .message_ids
            .into_iter()
            .next()
            .expect("sent message");

        // Relay drops the ack (possibly exposed) when user deletes -> delete
        // stays queued (`CompletionUnknown`) and raw target plaintext is not
        // scrubbed on the direct send path.
        relay.fail_publishes_as_possibly_exposed();
        let delete_summary = client.delete_message(&group_id, &msg_id).await.unwrap();
        assert_eq!(
            delete_summary.accept_disposition,
            cgka_traits::SendAcceptDisposition::CompletionUnknown,
        );
        assert_eq!(
            raw_app_event_scrub_columns(&app, &group_hex, &msg_id),
            ("queued delete secret body".to_owned(), "[]".to_owned(), 0),
        );

        // Relay recovers -> wake the retained outbound fanout and let explicit
        // `retry_group_convergence` publish and finalize the queued delete,
        // scrubbing raw `app_events` immediately.
        relay.allow_publishes();
        assert_eq!(client.note_connectivity_restored().unwrap(), 1);
        client.retry_group_convergence(&group_id).await.unwrap();
        assert!(
            client
                .runtime
                .session()
                .outbound_fanouts()
                .unwrap()
                .is_empty(),
            "retry_group_convergence must publish and retire the queued delete fanout"
        );
        assert_eq!(
            raw_app_event_scrub_columns(&app, &group_hex, &msg_id),
            (String::new(), "[]".to_owned(), 1),
        );
    }

    /// Regression for #4433: a local delete that first fails with
    /// `local_publish_failed` (`invalidated = 1`) and is later accepted and
    /// revived during finalization must scrub raw `app_events` plaintext and
    /// tags immediately after the outer transaction commits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn finalize_published_delete_scrubs_revived_local_delete() {
        use cgka_traits::app_event::AppMessageRetentionDecision;

        let dir = tempfile::tempdir().unwrap();
        let (app, _, account) = fixture::app(&dir, "wss://scrub-finalize.example");
        let mut client = app.client("alice").await.unwrap();
        let group_id = fixture::group(&mut client, "revived delete").await;
        let group_hex = hex::encode(group_id.as_slice());
        let epoch = client.runtime.group_record(&group_id).unwrap().epoch.0;
        let storage = app.account_storage("alice").unwrap();
        let app_storage = storage.app_storage();

        DeletedMessage {
            group_hex: &group_hex,
            sender: &account.account_id_hex,
            direction: "sent",
            epoch,
            recorded_at: 1_000,
        }
        .record(
            &app_storage,
            "m-revived",
            "revived delete secret body",
            vec![vec![
                "imeta".to_owned(),
                "url https://blossom.example/secret-blob".to_owned(),
            ]],
            ("d-revived", None, 1_005),
        );
        assert!(
            app_storage
                .invalidate_app_event_by_message_id(&group_hex, "d-revived", "local_publish_failed")
                .unwrap()
                .is_some()
        );

        let mut effects = marmot_session::AccountDeviceEffects::default();
        effects
            .published_app_messages
            .push(marmot_session::PublishedApplicationMessage {
                publication_observation: None,
                group_id: group_id.clone(),
                message_id: cgka_traits::MessageId::new(vec![0x22; 32]),
                app_event_id: "d-revived".to_owned(),
                source_epoch: cgka_traits::EpochId(epoch),
                retention: AppMessageRetentionDecision::new(1_005, 0),
                authority: None,
            });

        let (_updates, finalized) = client
            .finalize_published_app_message_source_retention_with_status(&effects)
            .unwrap();
        assert!(finalized);

        assert_eq!(
            raw_app_event_scrub_columns(&app, &group_hex, "m-revived"),
            (String::new(), "[]".to_owned(), 1),
            "revived delete must scrub raw app_events immediately"
        );
        let source_hex = hex::encode([0x22; 32]);
        assert!(
            app_storage
                .invalidate_app_event_by_source(&source_hex, "reorg")
                .unwrap()
                .is_some()
        );
        let row = app_storage
            .timeline_message(&group_hex, "m-revived")
            .unwrap()
            .expect("scrubbed tombstone present");
        assert!(row.deleted);
        assert_eq!(row.plaintext, "");
        assert!(row.tags.is_empty());
    }

    /// Regression for #4433 (SC-083): a winning rival disband emits
    /// `[GroupStateChanged(GroupDisbanded), AppMessageInvalidated(delete)]` in
    /// one convergence batch after the engine record is already terminal.
    /// Settled scrubbing must wait until the batch's withdrawals have applied
    /// so the target of a withdrawn losing-branch delete is restored rather
    /// than permanently erased, while non-withdrawn deletes still scrub.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn batch_disband_with_queued_delete_withdrawal_preserves_restored_message() {
        use cgka_traits::engine::{AppMessageInvalidationReason, GroupEvent, GroupStateChange};

        let dir = tempfile::tempdir().unwrap();
        let (app, _, account) = fixture::app(&dir, "wss://scrub-disband-batch.example");
        let mut client = app.client("alice").await.unwrap();
        let group_id = fixture::group(&mut client, "rival disband").await;
        let group_hex = hex::encode(group_id.as_slice());
        let epoch = client.runtime.group_record(&group_id).unwrap().epoch.0;
        let peer = "bb".repeat(32);

        // Advance engine storage to terminal disbanded state (as convergence
        // does before returning the event batch to the app).
        let storage = app.account_storage("alice").unwrap();
        let mut record = client.runtime.group_record(&group_id).unwrap();
        record.disbanded = Some(cgka_traits::group::DisbandTombstone {
            epoch: cgka_traits::EpochId(epoch),
            actor: cgka_traits::MemberId::new(hex::decode(&account.account_id_hex).unwrap()),
            origin_commit_id: None,
            commit_digest: [0x33; 32],
            local_was_committer_leaf: false,
            former_members: Vec::new(),
            announced: true,
        });
        storage.put_group(&record).unwrap();
        drop(client);

        let mut reopened = app.client("alice").await.unwrap();
        let app_storage = storage.app_storage();
        let del_wire_id = cgka_traits::MessageId::new(vec![0x44; 32]);
        let del_source_hex = hex::encode(del_wire_id.as_slice());
        let restored_tags = vec![vec![
            "imeta".to_owned(),
            "url https://blossom.example/must-survive".to_owned(),
        ]];
        for (id, body, tags, del_id, del_src) in [
            (
                "m-restored",
                "plaintext whose delete loses the fork",
                restored_tags.clone(),
                "d-withdrawn",
                del_source_hex.clone(),
            ),
            (
                "m-kept-deleted",
                "plaintext whose delete survives disband",
                Vec::new(),
                "d-kept",
                "src-d-kept".to_owned(),
            ),
        ] {
            DeletedMessage::received(&group_hex, &peer, epoch).record(
                &app_storage,
                id,
                body,
                tags,
                (del_id, Some(del_src), 1_001),
            );
        }

        let effects = marmot_session::AccountDeviceEffects {
            events: vec![
                GroupEvent::GroupStateChanged {
                    group_id: group_id.clone(),
                    epoch: cgka_traits::EpochId(epoch),
                    actor: None,
                    change: GroupStateChange::GroupDisbanded,
                    origin_commit_id: None,
                },
                GroupEvent::AppMessageInvalidated {
                    group_id: group_id.clone(),
                    message_id: del_wire_id,
                    epoch: cgka_traits::EpochId(epoch),
                    reason: AppMessageInvalidationReason::LosingBranch,
                    decrypted_payload_ref: None,
                },
            ],
            ..Default::default()
        };
        reopened.retain_effect_projection(&effects, "", 1_010, false);
        reopened
            .retry_applied_effect_projections_buffered()
            .await
            .unwrap();

        let restored = app_storage
            .timeline_message(&group_hex, "m-restored")
            .unwrap()
            .expect("restored message present");
        assert!(!restored.deleted, "withdrawn delete must restore message");
        assert_eq!(restored.plaintext, "plaintext whose delete loses the fork");
        assert_eq!(restored.tags, restored_tags);
        assert_eq!(
            raw_app_event_scrub_columns(&app, &group_hex, "m-restored"),
            (
                "plaintext whose delete loses the fork".to_owned(),
                serde_json::to_string(&restored_tags).unwrap(),
                0,
            ),
        );

        // Non-withdrawn deleted message in the disbanded group must still scrub.
        assert_eq!(
            raw_app_event_scrub_columns(&app, &group_hex, "m-kept-deleted"),
            (String::new(), "[]".to_owned(), 1),
        );
    }

    /// Regression for #4433 (SC-083): a long rival branch (> `max_rewind_commits`)
    /// advances the engine epoch past a losing-branch delete before the app
    /// projects `[EpochChanged, AppMessageInvalidated(delete)]` — either in one
    /// batch or split across two retained batches. Scrubbing must wait until
    /// all queued batches for the group finish projecting so the target is
    /// restored, while non-withdrawn settled deletes still scrub afterwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn batch_long_rival_epoch_jump_with_queued_delete_withdrawal_preserves_restored_message()
    {
        use cgka_traits::engine::{AppMessageInvalidationReason, GroupEvent};

        for split_batches in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (app, _, _) = fixture::app(&dir, "wss://scrub-reorg-batch.example");
            let mut client = app.client("alice").await.unwrap();
            let group_id = fixture::group(&mut client, "long rival reorg").await;
            let group_hex = hex::encode(group_id.as_slice());
            let base_epoch = client.runtime.group_record(&group_id).unwrap().epoch.0;
            let jumped_epoch = base_epoch + 7;
            let peer = "cc".repeat(32);

            let storage = app.account_storage("alice").unwrap();
            let mut record = client.runtime.group_record(&group_id).unwrap();
            record.epoch = cgka_traits::EpochId(jumped_epoch);
            storage.put_group(&record).unwrap();
            drop(client);

            let mut reopened = app.client("alice").await.unwrap();
            let app_storage = storage.app_storage();
            let del_wire_id = cgka_traits::MessageId::new(vec![0x55; 32]);
            let del_source_hex = hex::encode(del_wire_id.as_slice());
            let restored_tags = vec![vec![
                "imeta".to_owned(),
                "url https://blossom.example/reorg-survive".to_owned(),
            ]];

            for (id, body, tags, del_id, del_src) in [
                (
                    "m-reorg-restored",
                    "plaintext restored after 7-commit rival",
                    restored_tags.clone(),
                    "d-reorg-withdrawn",
                    del_source_hex.clone(),
                ),
                (
                    "m-reorg-settled",
                    "plaintext with non-withdrawn settled delete",
                    Vec::new(),
                    "d-reorg-settled",
                    "src-d-reorg-settled".to_owned(),
                ),
            ] {
                DeletedMessage::received(&group_hex, &peer, base_epoch + 1).record(
                    &app_storage,
                    id,
                    body,
                    tags,
                    (del_id, Some(del_src), 1_001),
                );
            }

            let epoch_evt = GroupEvent::EpochChanged {
                group_id: group_id.clone(),
                from: cgka_traits::EpochId(base_epoch + 1),
                to: cgka_traits::EpochId(jumped_epoch),
            };
            let inv_evt = GroupEvent::AppMessageInvalidated {
                group_id: group_id.clone(),
                message_id: del_wire_id,
                epoch: cgka_traits::EpochId(base_epoch + 1),
                reason: AppMessageInvalidationReason::LosingBranch,
                decrypted_payload_ref: None,
            };

            if split_batches {
                let batch_0 = marmot_session::AccountDeviceEffects {
                    events: vec![epoch_evt],
                    ..Default::default()
                };
                let batch_1 = marmot_session::AccountDeviceEffects {
                    events: vec![inv_evt],
                    ..Default::default()
                };
                reopened.retain_effect_projection(&batch_0, "", 1_010, false);
                reopened.retain_effect_projection(&batch_1, "", 1_011, false);
            } else {
                let batch = marmot_session::AccountDeviceEffects {
                    events: vec![epoch_evt, inv_evt],
                    ..Default::default()
                };
                reopened.retain_effect_projection(&batch, "", 1_010, false);
            }

            reopened
                .retry_applied_effect_projections_buffered()
                .await
                .unwrap();

            let restored = app_storage
                .timeline_message(&group_hex, "m-reorg-restored")
                .unwrap()
                .expect("restored message present");
            assert!(
                !restored.deleted,
                "split_batches={split_batches}: withdrawn delete must restore target"
            );
            assert_eq!(
                restored.plaintext,
                "plaintext restored after 7-commit rival"
            );
            assert_eq!(restored.tags, restored_tags);
            assert_eq!(
                raw_app_event_scrub_columns(&app, &group_hex, "m-reorg-restored"),
                (
                    "plaintext restored after 7-commit rival".to_owned(),
                    serde_json::to_string(&restored_tags).unwrap(),
                    0,
                ),
            );
            assert_eq!(
                raw_app_event_scrub_columns(&app, &group_hex, "m-reorg-settled"),
                (String::new(), "[]".to_owned(), 1),
                "split_batches={split_batches}: non-withdrawn settled delete must scrub after batch"
            );
        }
    }

    /// Regression for #4433: if local-delete scrubbing fails transiently when
    /// a queued delete finishes publishing, finalization must keep the
    /// accepted outbound fanout unacknowledged until logical erasure commits,
    /// and reopening a quiet group without epoch advancement must also recover
    /// any published own delete while preserving active-epoch media secrets and
    /// remote unsettled deletes (SC-083).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_local_delete_scrub_preserves_fanout_and_recovers_on_retry_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let (app, relay, account) = fixture::app(&dir, "wss://scrub-retry-fault.example");
        let mut client = app.client("alice").await.unwrap();
        let group_id = fixture::group(&mut client, "scrub retry fault").await;
        let group_hex = hex::encode(group_id.as_slice());

        // Path A: queued local delete hits a transient SQLite failure during
        // scrubbing -> accepted fanout stays durable (unacknowledged) until a
        // subsequent retry commits erasure (with no epoch advancement).
        let msg_id = client
            .send(&group_id, b"local delete surviving transient scrub error")
            .await
            .unwrap()
            .message_ids
            .into_iter()
            .next()
            .expect("sent message");
        relay.fail_publishes_as_possibly_exposed();
        let delete_summary = client.delete_message(&group_id, &msg_id).await.unwrap();
        assert_eq!(
            delete_summary.accept_disposition,
            cgka_traits::SendAcceptDisposition::CompletionUnknown,
        );

        let fault_conn = fixture::session_connection(&app, true);
        fault_conn
            .execute_batch(
                "CREATE TRIGGER fail_local_scrub
                 BEFORE UPDATE ON app_events
                 WHEN NEW.content_scrubbed = 1
                 BEGIN
                     SELECT RAISE(ABORT, 'injected transient scrub failure');
                 END;",
            )
            .unwrap();

        relay.allow_publishes();
        assert_eq!(client.note_connectivity_restored().unwrap(), 1);
        client.retry_group_convergence(&group_id).await.unwrap();
        assert!(
            !client
                .runtime
                .session()
                .outbound_fanouts()
                .unwrap()
                .is_empty(),
            "accepted delete fanout must stay unacknowledged when scrub fails"
        );
        assert_eq!(
            raw_app_event_scrub_columns(&app, &group_hex, &msg_id),
            (
                "local delete surviving transient scrub error".to_owned(),
                "[]".to_owned(),
                0,
            ),
        );

        fault_conn
            .execute_batch("DROP TRIGGER fail_local_scrub;")
            .unwrap();
        drop(fault_conn);

        client.retry_group_convergence(&group_id).await.unwrap();
        assert!(
            client
                .runtime
                .session()
                .outbound_fanouts()
                .unwrap()
                .is_empty(),
            "accepted delete fanout must retire once scrub commits"
        );
        assert_eq!(
            raw_app_event_scrub_columns(&app, &group_hex, &msg_id),
            (String::new(), "[]".to_owned(), 1),
        );

        // Path B: reopening a quiet group (no epoch advance, no remaining
        // fanout) must still scrub an unscrubbed published own delete via
        // `reconcile_live_engine_groups`, while keeping active-epoch media
        // secrets and remote unsettled deletes intact.
        let epoch = client.runtime.group_record(&group_id).unwrap().epoch.0;
        let storage = app.account_storage("alice").unwrap();
        let app_storage = storage.app_storage();
        let media_component_id = super::GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID;
        app_storage
            .remember_encrypted_media_epoch_secret(
                &group_hex,
                media_component_id,
                epoch,
                &[0x77; 32],
            )
            .unwrap();
        DeletedMessage {
            group_hex: &group_hex,
            sender: &account.account_id_hex,
            direction: "sent",
            epoch,
            recorded_at: 2_000,
        }
        .record(
            &app_storage,
            "m-reopen-local",
            "local delete missed before crash",
            media_tags("reopen-local"),
            (
                "d-reopen-local",
                Some("src-d-reopen-local".to_owned()),
                2_001,
            ),
        );
        let peer = "dd".repeat(32);
        DeletedMessage {
            recorded_at: 2_002,
            ..DeletedMessage::received(&group_hex, &peer, epoch)
        }
        .record(
            &app_storage,
            "m-reopen-peer",
            "peer delete inside rollback horizon",
            Vec::new(),
            ("d-reopen-peer", Some("src-d-reopen-peer".to_owned()), 2_003),
        );
        drop(client);

        let mut reopened = app.client("alice").await.unwrap();
        reopened.reconcile_live_engine_groups().unwrap();

        assert_eq!(
            raw_app_event_scrub_columns(&app, &group_hex, "m-reopen-local"),
            (String::new(), "[]".to_owned(), 1),
            "published own delete must scrub on reopen without epoch advancement"
        );
        assert_eq!(
            raw_app_event_scrub_columns(&app, &group_hex, "m-reopen-peer"),
            (
                "peer delete inside rollback horizon".to_owned(),
                "[]".to_owned(),
                0,
            ),
            "remote delete inside rollback horizon must remain unscrubbed (SC-083)"
        );
        assert!(
            app_storage
                .encrypted_media_epoch_secret(&group_hex, media_component_id, epoch)
                .unwrap()
                .is_some(),
            "active-epoch media secret must remain available until epoch leaves active window"
        );
    }
}

#[cfg(test)]
mod reconcile_live_engine_groups_tests {
    use super::super::fixture;
    use crate::AccountHome;
    use crate::tests::remember_test_member_inbox;

    /// Regression for #4993: reopening after a stale stored group record (e.g.
    /// from a failed trailing projection save or concurrent open) must refresh
    /// engine-owned fields — including the admin list — from MLS even when
    /// member count also changed, while preserving local flags like `archived`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reconcile_live_engine_groups_repairs_stale_admin_list_after_member_change() {
        let dir = tempfile::tempdir().unwrap();
        let url = "wss://reconcile-admin-member.example";
        let (app, _relay, _alice_account) = fixture::app(&dir, url);
        let home = AccountHome::open(dir.path());
        let bob = home.create_account("bob").unwrap();
        let carol = home.create_account("carol").unwrap();
        for peer in [&bob, &carol] {
            app.client(&peer.label)
                .await
                .unwrap()
                .publish_key_package()
                .await
                .unwrap();
            remember_test_member_inbox(&app, &peer.account_id_hex, url);
        }

        let mut alice = app.client("alice").await.unwrap();
        let group_id = alice
            .create_group("Admin Repair", &[bob.account_id_hex.as_str()])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let group_hex = hex::encode(group_id.as_slice());

        // Capture the earlier record (only Alice is admin, 2 members) with a
        // local-only `archived = true` flag that reopen must preserve.
        app.set_group_archived("alice", &group_hex, true).unwrap();
        let mut stale_state = alice.state.clone();
        stale_state
            .groups
            .get_mut(&group_id)
            .expect("projected group")
            .archived = true;

        // Promote Bob to admin and add Carol so both admin_keys_hex and
        // member_count advance in MLS.
        alice
            .promote_admin(&group_id, &bob.account_id_hex)
            .await
            .unwrap();
        alice
            .invite_members(&group_id, &[carol.account_id_hex.as_str()])
            .await
            .unwrap();
        drop(alice);

        // Restore the earlier stored record in storage to reproduce #4993.
        app.save_state(&stale_state).unwrap();
        assert!(
            !app.group("alice", &group_hex)
                .unwrap()
                .unwrap()
                .admin_policy
                .admins
                .contains(&bob.account_id_hex),
            "precondition: stored record holds the old admin list"
        );

        let mut reopened = app.client("alice").await.unwrap();
        let persisted = app.group("alice", &group_hex).unwrap().unwrap();
        assert!(
            persisted.admin_policy.admins.contains(&bob.account_id_hex),
            "reopen must refresh admin_policy.admins from MLS after a member change"
        );
        assert_eq!(persisted.member_count, Some(3));
        assert!(
            persisted.archived,
            "reopen must preserve local-only archived flag"
        );
        assert!(
            !reopened.reconcile_live_engine_groups().unwrap(),
            "a second reconciliation with no MLS drift must not mark the group dirty"
        );
    }

    /// Regression for #4993: reopening must also repair a stale admin list and
    /// profile metadata when member count did not change.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reconcile_live_engine_groups_repairs_stale_admin_list_with_unchanged_member_count() {
        let dir = tempfile::tempdir().unwrap();
        let url = "wss://reconcile-admin-same-count.example";
        let (app, _relay, _alice_account) = fixture::app(&dir, url);
        let home = AccountHome::open(dir.path());
        let bob = home.create_account("bob").unwrap();
        app.client(&bob.label)
            .await
            .unwrap()
            .publish_key_package()
            .await
            .unwrap();
        remember_test_member_inbox(&app, &bob.account_id_hex, url);

        let mut alice = app.client("alice").await.unwrap();
        let group_id = alice
            .create_group("Initial Name", &[bob.account_id_hex.as_str()])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let group_hex = hex::encode(group_id.as_slice());
        let stale_state = alice.state.clone();

        // Promote Bob and rename the group without changing member_count.
        alice
            .promote_admin(&group_id, &bob.account_id_hex)
            .await
            .unwrap();
        alice
            .update_group_profile(&group_id, Some("Updated Name"), Some("New description"))
            .await
            .unwrap();
        drop(alice);

        app.save_state(&stale_state).unwrap();
        let stale = app.group("alice", &group_hex).unwrap().unwrap();
        assert!(!stale.admin_policy.admins.contains(&bob.account_id_hex));
        assert_eq!(stale.profile.name, "Initial Name");

        let mut reopened = app.client("alice").await.unwrap();
        let persisted = app.group("alice", &group_hex).unwrap().unwrap();
        assert!(
            persisted.admin_policy.admins.contains(&bob.account_id_hex),
            "reopen must refresh admin_policy.admins from MLS even when member_count is unchanged"
        );
        assert_eq!(persisted.profile.name, "Updated Name");
        assert_eq!(persisted.profile.description, "New description");
        assert_eq!(persisted.member_count, Some(2));
        assert!(
            !reopened.reconcile_live_engine_groups().unwrap(),
            "a second reconciliation with no MLS drift must not mark the group dirty"
        );
    }

    /// Regression for #5329: projecting multiple groups for the first time
    /// (both during `reconcile_live_engine_groups` and `add_group`) must probe
    /// post-join work with group-scoped `WHERE group_id = ?1` lookups instead
    /// of scanning `cgka_group_maintenance` / `cgka_maintenance_obligations`
    /// account-wide, and must short-circuit with zero queries once
    /// `post_join_wake_owed` is already armed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wake_post_join_if_newly_projected_uses_group_scoped_lookups_and_short_circuits() {
        use cgka_traits::maintenance::GroupMaintenanceState;
        use cgka_traits::storage::MaintenanceStorage;
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::sync::Mutex;

        static TRACE_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        static TRACE_SQL: Mutex<Vec<String>> = Mutex::new(Vec::new());

        fn record_projection_sql(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(stmt, _) = event {
                TRACE_SQL
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(stmt.sql().to_ascii_lowercase());
            }
        }

        struct ProjectionTraceGuard {
            _serial: tokio::sync::MutexGuard<'static, ()>,
            storages: Vec<storage_sqlite::SqliteAccountStorage>,
        }

        impl ProjectionTraceGuard {
            async fn start(
                client: &super::AppClient,
                app_storage: &storage_sqlite::SqliteAccountStorage,
            ) -> Self {
                let serial = TRACE_SERIAL.lock().await;
                TRACE_SQL
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clear();
                let mut storages = vec![client.engine_storage.clone()];
                if !client.engine_storage.shares_connection_with(app_storage) {
                    storages.push(app_storage.clone());
                }
                for storage in &storages {
                    storage
                        .trace_queries_for_test(
                            TraceEventCodes::SQLITE_TRACE_STMT,
                            Some(record_projection_sql),
                        )
                        .unwrap();
                }
                Self {
                    _serial: serial,
                    storages,
                }
            }

            fn take(&self) -> Vec<String> {
                std::mem::take(
                    &mut *TRACE_SQL
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()),
                )
            }
        }

        impl Drop for ProjectionTraceGuard {
            fn drop(&mut self) {
                for storage in &self.storages {
                    let _ = storage.trace_queries_for_test(TraceEventCodes::empty(), None);
                }
            }
        }

        fn is_maintenance_post_join_select(sql: &str) -> bool {
            sql.trim_start().starts_with("select")
                && (sql.contains("from cgka_group_maintenance")
                    || sql.contains("from cgka_maintenance_obligations"))
        }

        fn is_group_scoped_post_join_lookup(sql: &str) -> bool {
            sql.contains("from cgka_group_maintenance where group_id = ?1")
                && sql.contains("from cgka_maintenance_obligations where group_id = ?1")
        }

        let dir = tempfile::tempdir().unwrap();
        let url = "wss://reconcile-post-join-wake.example";
        let (app, _relay, _alice_account) = fixture::app(&dir, url);
        let mut alice = app.client("alice").await.unwrap();

        let g1 = fixture::group(&mut alice, "Group 1").await;
        let g2 = fixture::group(&mut alice, "Group 2").await;
        let g3 = fixture::group(&mut alice, "Group 3").await;
        let g4 = fixture::group(&mut alice, "Group 4").await;
        let g5 = fixture::group(&mut alice, "Group 5").await;

        let storage = app.account_storage("alice").unwrap();
        let trace = ProjectionTraceGuard::start(&alice, &storage).await;

        // First-project 3 groups with no owed post-join work via
        // `reconcile_live_engine_groups`: each must run a single group-scoped
        // lookup with zero unscoped table scans.
        let unprojected_hex: std::collections::HashSet<String> = [&g1, &g2, &g3]
            .into_iter()
            .map(|id| hex::encode(id.as_slice()))
            .collect();
        alice
            .state
            .groups
            .retain(|group| !unprojected_hex.contains(&group.group_id_hex));
        alice.post_join_wake_owed = false;
        let _ = trace.take();

        assert!(alice.reconcile_live_engine_groups().unwrap());
        let reconcile_sql = trace.take();
        let reconcile_maintenance_selects: Vec<&String> = reconcile_sql
            .iter()
            .filter(|sql| is_maintenance_post_join_select(sql))
            .collect();
        assert_eq!(
            reconcile_maintenance_selects
                .iter()
                .filter(|sql| is_group_scoped_post_join_lookup(sql))
                .count(),
            3,
            "each of the 3 newly projected groups must run one group-scoped lookup: {reconcile_maintenance_selects:?}"
        );
        assert_eq!(
            reconcile_maintenance_selects
                .iter()
                .filter(|sql| !is_group_scoped_post_join_lookup(sql))
                .count(),
            0,
            "multi-group first projection must perform zero unscoped post-join scans: {reconcile_maintenance_selects:?}"
        );
        assert!(
            !alice.post_join_wake_owed,
            "groups with no owed post-join work must not arm post_join_wake_owed"
        );

        // Plant an owed post-join fetch on `g4`, drop `g4` and `g5` from the
        // projection, and first-project `g4` then `g5`.
        let mut g4_state =
            storage
                .group_maintenance(&g4)
                .unwrap()
                .unwrap_or(GroupMaintenanceState {
                    group_id: g4.clone(),
                    enrolled_at: Some(cgka_traits::Timestamp(1_000)),
                    periodic_enrolled: false,
                    last_own_leaf_rotation_at: None,
                    next_periodic_rotation_at: None,
                    leaf_refresh_due_at: None,
                    post_join_history: None,
                    reinit_request: None,
                    reinit_candidates: Vec::new(),
                    reinit_auto_upgrade: None,
                });
        g4_state.post_join_history = Some(cgka_traits::PostJoinHistoryFetch::new(
            cgka_traits::MessageId::new(vec![0x74; 32]),
        ));
        storage.put_group_maintenance(&g4_state).unwrap();

        let g4_hex = hex::encode(g4.as_slice());
        let g5_hex = hex::encode(g5.as_slice());
        alice
            .state
            .groups
            .retain(|group| group.group_id_hex != g4_hex && group.group_id_hex != g5_hex);
        alice.post_join_wake_owed = false;
        let _ = trace.take();

        alice.add_group(&g4).unwrap();
        let owed_sql = trace.take();
        let owed_maintenance_selects: Vec<&String> = owed_sql
            .iter()
            .filter(|sql| is_maintenance_post_join_select(sql))
            .collect();
        assert_eq!(
            owed_maintenance_selects
                .iter()
                .filter(|sql| is_group_scoped_post_join_lookup(sql))
                .count(),
            1,
            "first-projecting an owed group must run one group-scoped lookup: {owed_maintenance_selects:?}"
        );
        assert_eq!(
            owed_maintenance_selects
                .iter()
                .filter(|sql| !is_group_scoped_post_join_lookup(sql))
                .count(),
            0,
            "first-projecting an owed group must perform zero unscoped post-join scans: {owed_maintenance_selects:?}"
        );
        assert!(
            alice.post_join_wake_owed,
            "first-projecting a group with owed post-join work must arm post_join_wake_owed"
        );

        // Once `post_join_wake_owed` is already armed, subsequent first
        // projections must short-circuit with zero maintenance table lookups.
        alice.add_group(&g5).unwrap();
        let short_circuit_sql = trace.take();
        let short_circuit_maintenance_selects: Vec<&String> = short_circuit_sql
            .iter()
            .filter(|sql| is_maintenance_post_join_select(sql))
            .collect();
        assert!(
            short_circuit_maintenance_selects.is_empty(),
            "already-armed post_join_wake_owed must short-circuit with zero maintenance queries: {short_circuit_maintenance_selects:?}"
        );
        assert!(alice.post_join_wake_owed);
    }
}
