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
    AppTransportRouting, ChatListUpdateTrigger, SecureDeleteExpiredResult, unix_now_seconds,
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
    observed_commit_version: Option<i64>,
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
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let outermost = !storage.is_current_thread_transaction_owner();
        let snapshot = outermost.then(|| AppStorageTxSnapshot::capture(self));
        let result = storage.with_transaction(|| f(self));
        match result {
            Ok(value) => {
                if outermost && std::mem::take(&mut self.pending_reinit_stitch_after_commit) {
                    let stitched = self.stitch_reinit_continuity_after_commit();
                    self.pending_projection_updates.extend(stitched);
                }
                Ok(value)
            }
            Err(error) => {
                if let Some(snapshot) = snapshot {
                    snapshot.restore(self);
                }
                Err(error)
            }
        }
    }

    pub(crate) fn with_app_storage_tx_ref<T>(
        &self,
        f: impl FnOnce(&Self) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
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
            group_id_hex: group_id_hex.clone(),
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
                    &group_id_hex,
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
            .app
            .account_storage(&self.state.label)?
            .app_storage()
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
        let Some(group_id) = event_group_id(event) else {
            return Ok(None);
        };
        // A device group is never projected, whatever its events say. Its
        // join settles whether it is one.
        if self.state_group_record(group_id).is_none()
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
        if batch_start_frontier.is_none() && self.state_group_record(group_id).is_some() {
            return Ok(None);
        }
        if batch_start_frontier.is_none() && !self.has_local_group_deletion_frontier(group_id)? {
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
        if self.state_group_record(group_id).is_some() {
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
        let storage = self.app.account_storage(&self.state.label)?;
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
            if self.state_group_record(group_id).is_none() {
                storage
                    .app_storage()
                    .clear_local_group_deletion_frontier(&hex::encode(group_id.as_slice()))?;
            }
        }
        Ok(())
    }

    pub(crate) fn refresh_group(&mut self, group_id: &GroupId) {
        if self.state_group_record(group_id).is_none() {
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
        if previous != self.state_group_record(group_id) {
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
        let storage = self.app.account_storage(&self.state.label)?;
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
            let current = AppPriorNostrRoute {
                nostr_group_id_hex: current.nostr_group_id_hex,
                relays: current.relays,
                last_epoch: current.last_epoch,
                replaced_at: None,
            }
            .subscription(group_id)?;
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
        let mut subscriptions = vec![current.clone()];
        for route in storage
            .app_storage()
            .local_group_deletion_prior_nostr_routes(&hex::encode(group_id.as_slice()))?
        {
            let route = AppPriorNostrRoute {
                nostr_group_id_hex: route.nostr_group_id_hex,
                relays: route.relays,
                last_epoch: route.last_epoch,
                replaced_at: route.replaced_at,
            };
            match route.subscription(group_id) {
                Ok(subscription)
                    if !same_transport_route(&subscription, &current)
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
                    endpoints: current.endpoints.clone(),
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
        let storage = self.app.account_storage(&self.state.label)?;
        let admission = storage.invitation_admission(group_id)?;
        let invitation = storage
            .app_storage()
            .local_group_deletion_invitation(&group_id_hex)?;
        let routes = storage
            .app_storage()
            .local_group_deletion_prior_nostr_routes(&group_id_hex)?
            .into_iter()
            .map(|route| AppPriorNostrRoute {
                nostr_group_id_hex: route.nostr_group_id_hex,
                relays: route.relays,
                last_epoch: route.last_epoch,
                replaced_at: route.replaced_at,
            })
            .collect::<Vec<_>>();
        let Some(group) = self.state.groups.get_hex_mut(&group_id_hex) else {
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
                    .app
                    .account_storage(&self.state.label)?
                    .app_storage()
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
            let Some(projected_group) = self.state.groups.get_hex_mut(&group_id_hex) else {
                continue;
            };
            let mut dirty = false;
            if let Ok(group) = self.runtime.group_record(&group_id) {
                let live_count =
                    u64::try_from(crate::groups::member_account_count(&group.members)).ok();
                if projected_group.member_count != live_count {
                    projected_group.member_count = live_count;
                    dirty = true;
                }
                let previous_direct_members = projected_group.direct_member_ids_hex.clone();
                let previous_presentation_members =
                    projected_group.presentation_member_ids_hex.clone();
                projected_group.set_direct_member_ids_from_roster(&group.members);
                dirty |= projected_group.direct_member_ids_hex != previous_direct_members
                    || projected_group.presentation_member_ids_hex != previous_presentation_members;
            }
            if dirty {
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
            .map(|group| group.group_id_hex.clone())
            .collect::<Vec<_>>();
        for group_id_hex in groups {
            let Ok(bytes) = hex::decode(&group_id_hex) else {
                continue;
            };
            let group_id = GroupId::new(bytes);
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
                    .state_group_record(&group_id)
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
                                .mark_group_reinit_dismissed(&group_id_hex)?)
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
        let refused = self
            .app
            .account_storage(&self.state.label)?
            .app_storage()
            .groups_with_refused_live_local_sends()?;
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
        self.app
            .account_storage(&self.state.label)?
            .app_storage()
            .mark_group_reinitialized_and_retire_push(&group_id_hex)?;
        self.push_repairs.forget_group(group_id);
        self.link_chat_add_failed_until
            .retain(|(group, _), _| group != group_id);
        self.push_join_window_jitter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(group, _), _| group != group_id);
        self.push_snapshot_due_at_ms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(group, _), _| group != &group_id_hex);
        self.accepted_push_announces.remove(group_id);
        self.pending_member_add_push_shares.remove(group_id);
        self.pending_own_add_push_snapshots.remove(group_id);
        self.pending_push_leaf_reconciliations.remove(group_id);
        self.pending_push_v2_leaf_reconciliations.remove(group_id);
        if let Some(group) = self.state.groups.get_hex_mut(&group_id_hex)
            && !group.reinitialized
        {
            group.reinitialized = true;
            self.mark_group_projection_dirty(group_id);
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
            self.app
                .account_storage(&self.state.label)?
                .app_storage()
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
            self.app
                .account_storage(&self.state.label)?
                .app_storage()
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
        let admission = self
            .app
            .account_storage(&self.state.label)?
            .invitation_admission(group_id)?;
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
        let group_id_hex = hex::encode(group_id.as_slice());
        if let Some(group) = self.state.groups.get_hex_mut(&group_id_hex) {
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
    /// chain changed.
    pub(crate) fn note_reinit_lineage_changed(&mut self) {
        self.reinit_lineage_revision = self.reinit_lineage_revision.wrapping_add(1);
        self.app
            .inner
            .reinit_lineage_generation
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        self.app.invalidate_chat_list_projection(&self.state.label);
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
            u64::try_from(stitched_at).unwrap_or_else(|_| unix_now_seconds())
        } else {
            unix_now_seconds()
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
        let storage = self.app.account_storage(&self.state.label)?;
        let stitched_at = i64::try_from(unix_now_seconds()).unwrap_or(i64::MAX);
        let policy = self.app.timeline_read_policy(&self.state.label);
        let stitched = policy.commit_timeline_change(|| {
            let result = storage.stitch_all_pending_reinit_continuity(stitched_at);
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

        while let Some(edge) = self.pending_stitch_reinit_system_rows.first().cloned() {
            if let Some(update) = self.ensure_stitched_reinit_system_row(&edge)? {
                self.pending_stitch_projection_updates.push(update);
            }
            self.pending_stitch_reinit_system_rows.remove(0);
        }

        while let Some(hop_hex) = self.pending_stitch_retire_hops.first().cloned() {
            let hop_bytes = hex::decode(&hop_hex)?;
            self.retire_reinitialized_group_push_and_state(&GroupId::new(hop_bytes))?;
            self.pending_stitch_retire_hops.remove(0);
        }

        let mut synced_heads = HashSet::new();
        while let Some(queued_head) = self.pending_stitch_head_syncs.first().cloned() {
            let head_hex = app_storage.resolve_reinit_lineage_head_hex_rw(&queued_head)?;
            if queued_head != head_hex {
                let intermediate_bytes = hex::decode(&queued_head)?;
                self.retire_reinitialized_group_push_and_state(&GroupId::new(intermediate_bytes))?;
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
                let chat_list_row = self
                    .app
                    .refresh_chat_list_row(&self.state.label, &head_hex)?;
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
                observed_at_secs: unix_now_seconds(),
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
            observed_at_secs: unix_now_seconds(),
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
            let group_id_hex = hex::encode(published.group_id.as_slice());
            let source_message_id_hex = hex::encode(published.message_id.as_slice());
            let finalized = self
                .app
                .account_storage(&self.state.label)
                .and_then(|storage| {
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
                        let is_delete_control =
                            storage.app_storage().is_delete_or_remove_app_event(
                                &group_id_hex,
                                &published.app_event_id,
                            )?;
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
                        for published in &effects.published_app_messages {
                            self.pending_convergence_groups
                                .insert(published.group_id.clone());
                        }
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
                    for published in &effects.published_app_messages {
                        self.pending_convergence_groups
                            .insert(published.group_id.clone());
                    }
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
            for published in &effects.published_app_messages {
                self.pending_convergence_groups
                    .insert(published.group_id.clone());
            }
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
            .app
            .account_storage(&self.state.label)?
            .app_storage()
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
        self.secure_delete_expired_plaintext_for_group_at(group_id, unix_now_seconds())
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
        let storage = self.app.account_storage(&self.state.label).ok()?;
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
        let recorded_at = unix_now_seconds();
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
        // Last verdict wins, per commit. `true` = withdrawn, `false` = revalidated.
        let mut final_verdict: std::collections::HashMap<&[u8], bool> =
            std::collections::HashMap::new();
        for event in events {
            match event {
                cgka_traits::engine::GroupEvent::GroupStateInvalidated {
                    invalidated_commit_id,
                    ..
                } => {
                    final_verdict.insert(invalidated_commit_id.as_slice(), true);
                }
                cgka_traits::engine::GroupEvent::GroupStateRevalidated {
                    revalidated_commit_id,
                    ..
                } => {
                    final_verdict.insert(revalidated_commit_id.as_slice(), false);
                }
                _ => {}
            }
        }
        let superseded_commits: std::collections::HashSet<&[u8]> = final_verdict
            .into_iter()
            .filter_map(|(commit_id, withdrawn)| withdrawn.then_some(commit_id))
            .collect();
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
                let result = self
                    .app
                    .account_storage(&self.state.label)
                    .and_then(|storage| {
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

fn read_marker_error_code(error: &AppError) -> &'static str {
    if error.as_oversized_event().is_some() {
        return "read_marker_failed:event_too_large";
    }
    // An engine failure gets one code whichever lower-stack layer carried it
    // (mdk#2602).
    if let Some(engine) = error.as_engine_error() {
        return match engine {
            cgka_traits::EngineError::Storage(_) => "read_marker_failed:storage",
            cgka_traits::EngineError::UnknownGroup(_) => "read_marker_failed:unknown_group",
            _ => "read_marker_failed:session",
        };
    }
    match error {
        AppError::InvalidAppComponent(_) => "read_marker_failed:invalid_app_component",
        AppError::ProductAnalytics(_) => "read_marker_failed:usage_diagnostics",
        AppError::Nip46(_) => "read_marker_failed:nip46",
        AppError::Account(_) => "read_marker_failed:account",
        AppError::AccountHome(_) => "read_marker_failed:account_home",
        AppError::Session(_) | AppError::IncompatibleKeyPackage(_) => "read_marker_failed:session",
        AppError::Storage(_) => "read_marker_failed:storage",
        AppError::Transport(_) => "read_marker_failed:transport",
        AppError::Io(_) => "read_marker_failed:io",
        AppError::Json(_) => "read_marker_failed:json",
        AppError::Sqlite(_) => "read_marker_failed:sqlite",
        AppError::Hex(_) => "read_marker_failed:hex",
        AppError::MissingKeyPackage { .. } => "read_marker_failed:missing_key_package",
        AppError::MissingMemberInboxRoute(_) => "read_marker_failed:missing_member_inbox_route",
        AppError::DirectoryLookupIncomplete(_) => "read_marker_failed:directory_lookup_incomplete",
        AppError::GroupCreateIncludesCreator => "read_marker_failed:group_create_includes_creator",
        AppError::GroupCreateAdminNotMember => "read_marker_failed:group_create_admin_not_member",
        AppError::GroupInviteIncludesInviter => "read_marker_failed:group_invite_includes_inviter",
        AppError::DeviceGroupRefused(_) => "read_marker_failed:device_group_refused",
        AppError::ExperimentalDeviceGroupsRequired => {
            "read_marker_failed:experimental_device_groups_required"
        }
        AppError::UnknownGroup(_) => "read_marker_failed:unknown_group",
        AppError::GroupInviteNotPending => "read_marker_failed:group_invite_not_pending",
        AppError::PeerPqKeyUnconfirmed => "read_marker_failed:peer_pq_key_unconfirmed",
        AppError::CreatedGroupProjectionUnavailable(_) => {
            "read_marker_failed:created_group_projection_unavailable"
        }
        AppError::CreatedGroupMemberReportUnavailable(_) => {
            "read_marker_failed:created_group_member_report_unavailable"
        }
        AppError::InvalidGroupMembershipPage(_) => {
            "read_marker_failed:invalid_group_membership_page"
        }
        AppError::ChatPresentationNotReady => "read_marker_failed:chat_presentation_not_ready",
        AppError::InvalidChatListQuery(_) => "read_marker_failed:invalid_chat_list_query",
        AppError::DirectConversationIndexNotReady => {
            "read_marker_failed:direct_conversation_index_not_ready"
        }
        AppError::InvalidCachedIdentityPage(_) => "read_marker_failed:invalid_cached_identity_page",
        AppError::InvalidPublicEventReferences(_) => {
            "read_marker_failed:invalid_public_event_references"
        }
        AppError::InvalidChatPin(_) => "read_marker_failed:invalid_chat_pin",
        AppError::GroupDisbanding(_) => "read_marker_failed:group_disbanding",
        AppError::GroupRemoved(_) => "read_marker_failed:group_removed",
        AppError::GroupCatchingUp(_) => "read_marker_failed:group_catching_up",
        AppError::GroupCommitUndelivered(_) => "read_marker_failed:group_commit_undelivered",
        AppError::GroupCommitPending(_) => "read_marker_failed:group_commit_pending",
        AppError::MessageDraftRevisionConflict => {
            "read_marker_failed:message_draft_revision_conflict"
        }
        AppError::InvalidMessageDraft(_) => "read_marker_failed:invalid_message_draft",
        AppError::Publish(_) => "read_marker_failed:publish",
        AppError::EventTooLarge { .. } => "read_marker_failed:event_too_large",
        AppError::NoUsableRelay => "read_marker_failed:no_usable_relay",
        AppError::MissingDefaultRelays => "read_marker_failed:missing_default_relays",
        AppError::MissingRelayLists(_) => "read_marker_failed:missing_relay_lists",
        AppError::FollowListUnavailable => "read_marker_failed:follow_list_unavailable",
        AppError::FollowListTooLarge => "read_marker_failed:follow_list_too_large",
        AppError::RelayDirectory(_) => "read_marker_failed:relay_directory",
        AppError::AccountCatchUp(_) => "read_marker_failed:account_catch_up",
        AppError::InvalidPublicKey => "read_marker_failed:invalid_public_key",
        AppError::UnexpectedPrivateKey => "read_marker_failed:unexpected_private_key",
        AppError::IdentityKeyMismatch => "read_marker_failed:identity_key_mismatch",
        AppError::ExternalSignerUnavailable(_) => "read_marker_failed:external_signer_unavailable",
        AppError::ExternalSignerUnanswered(_) => "read_marker_failed:external_signer_unanswered",
        AppError::ExternalSignerMismatch => "read_marker_failed:external_signer_mismatch",
        AppError::ExternalSignerRejected => "read_marker_failed:external_signer_rejected",
        AppError::InvalidKeyPackageEvent(_) => "read_marker_failed:invalid_key_package_event",
        AppError::MissingDirectoryEntry(_) => "read_marker_failed:missing_directory_entry",
        AppError::InvalidDirectorySearch(_) => "read_marker_failed:invalid_directory_search",
        AppError::InvalidGroupProfile(_) => "read_marker_failed:invalid_group_profile",
        AppError::InvalidNostrRouting(_) => "read_marker_failed:invalid_nostr_routing",
        AppError::InvalidGroupAvatarUrl(_) => "read_marker_failed:invalid_group_avatar_url",
        AppError::InvalidEncryptedMedia(_) => "read_marker_failed:invalid_encrypted_media",
        AppError::MediaReferenceStaleEpoch { .. } => {
            "read_marker_failed:media_reference_stale_epoch"
        }
        AppError::MediaReferenceEpochUnsettled { .. } => {
            "read_marker_failed:media_reference_epoch_unsettled"
        }
        AppError::MediaAttachmentRejected(_) => "read_marker_failed:media_attachment_rejected",
        AppError::MediaUnfetchable(_) => "read_marker_failed:media_unfetchable",
        AppError::MediaDownloadFailed(_) => "read_marker_failed:media_download_failed",
        AppError::HeldForBlockedAccount => "read_marker_failed:held_for_blocked_account",
        AppError::BlobStore(_) => "read_marker_failed:blob_store",
        AppError::RatchetTreeBlobUploadFailed => {
            "read_marker_failed:ratchet_tree_blob_upload_failed"
        }
        AppError::MediaUploadTimedOut => "read_marker_failed:media_upload_timed_out",
        AppError::UnsafeMediaFetch(_) => "read_marker_failed:unsafe_media_fetch",
        AppError::InvalidSticker(_) => "read_marker_failed:invalid_sticker",
        AppError::StickerNotFound => "read_marker_failed:sticker_not_found",
        AppError::StickerRelay(_) => "read_marker_failed:sticker_relay",
        AppError::StickerImport(_) => "read_marker_failed:sticker_import",
        AppError::StickerExternalSignerImportUnsupported => {
            "read_marker_failed:sticker_external_signer_import_unsupported"
        }
        AppError::InvalidEmojiSet(_) => "read_marker_failed:invalid_emoji_set",
        AppError::EmojiSetNotFound => "read_marker_failed:emoji_set_not_found",
        AppError::EmojiSetNetwork(_) => "read_marker_failed:emoji_set_network",
        AppError::EmojiImageTooLarge(_) => "read_marker_failed:emoji_image_too_large",
        AppError::EmojiImageUnsupported(_) => "read_marker_failed:emoji_image_unsupported",
        AppError::EmojiSetLimit(_) => "read_marker_failed:emoji_set_limit",
        AppError::EmojiSetChanged { .. } => "read_marker_failed:emoji_set_changed",
        AppError::EmojiSetInstallCancelled => "read_marker_failed:emoji_set_install_cancelled",
        AppError::InvalidAppMessagePayload(_) => "read_marker_failed:invalid_app_message_payload",
        AppError::InvalidPushToken(_) => "read_marker_failed:invalid_push_token",
        AppError::InvalidPushServer(_) => "read_marker_failed:invalid_push_server",
        AppError::InvalidPushGossip(_) => "read_marker_failed:invalid_push_gossip",
        AppError::InvalidRelayTelemetrySettings(_) => {
            "read_marker_failed:invalid_relay_telemetry_settings"
        }
        AppError::InvalidAuditLogFile(_) => "read_marker_failed:invalid_audit_log_file",
        AppError::AuditLogUpload(_) => "read_marker_failed:audit_log_upload",
        AppError::NotificationsDisabled => "read_marker_failed:notifications_disabled",
        AppError::SqlcipherKeyDerivation(_) => "read_marker_failed:sqlcipher_key_derivation",
        AppError::BlockingTask(_) => "read_marker_failed:blocking_task",
        AppError::FullHistoryRepairIncomplete { .. } => {
            "read_marker_failed:history_repair_incomplete"
        }
        AppError::RuntimeBusy => "read_marker_failed:runtime_busy",
        AppError::AccountSessionBusy => "read_marker_failed:account_session_busy",
        AppError::AccountWorkerBusy => "read_marker_failed:account_worker_busy",
        AppError::AccountWorkerResponseTimedOut => {
            "read_marker_failed:account_worker_response_timed_out"
        }
        AppError::AccountSetupRecoveryRequired => {
            "read_marker_failed:account_setup_recovery_required"
        }
        AppError::OnboardingActionUnavailable => "read_marker_failed:onboarding_action_unavailable",
        AppError::OnboardingRequired => "read_marker_failed:onboarding_required",
        AppError::AccountSetupRetryRequired => "read_marker_failed:account_setup_retry_required",
        AppError::AccountSetupResetNotApplicable => {
            "read_marker_failed:account_setup_reset_not_applicable"
        }
        AppError::AccountSetupKeyPackageRecoveryAvailable => {
            "read_marker_failed:account_setup_key_package_recovery_available"
        }
        AppError::AttachmentModeRequired => "read_marker_failed:attachment_mode_required",
        AppError::AttachmentAccountSignedOut => "read_marker_failed:attachment_account_signed_out",
        AppError::RuntimeStopping => "read_marker_failed:runtime_stopping",
        AppError::RelayCheckRunning => "read_marker_failed:relay_check_running",
        AppError::ReactionNotFound => "read_marker_failed:reaction_not_found",
        AppError::TransportClosed => "read_marker_failed:transport_closed",
        AppError::UserBlocked => "read_marker_failed:user_blocked",
        AppError::BlockListUnavailable => "read_marker_failed:block_list_unavailable",
        AppError::BlockPublicationUncertain => "read_marker_failed:block_publication_uncertain",
        AppError::ModerationReportingNotConfigured => {
            "read_marker_failed:moderation_reporting_not_configured"
        }
        AppError::InvalidModerationReportConfig(_) => {
            "read_marker_failed:invalid_moderation_report_config"
        }
        AppError::InvalidReportedPublicKey => "read_marker_failed:invalid_reported_public_key",
        AppError::CannotReportSelf => "read_marker_failed:cannot_report_self",
        AppError::ModerationReportRateLimited => {
            "read_marker_failed:moderation_report_rate_limited"
        }
        AppError::InvalidEditTarget => "read_marker_failed:invalid_edit_target",
    }
}

impl super::AppClient {
    pub(crate) fn backfill_content_reports(&mut self) -> Result<(), crate::AppError> {
        let started = std::time::Instant::now();
        let storage = match self.app.account_storage(&self.state.label) {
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
                let actual = read_marker_error_code(&row.error);
                let expected = row.expected.read_marker_code;
                (actual != expected).then(|| format!("{}: {actual}, expected {expected}", row.name))
            })
            .collect();
        assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    }
}

#[cfg(test)]
mod deleted_event_scrub_tests {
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
        use std::sync::Arc;
        use storage_sqlite::StoredAppEvent;

        let dir = tempfile::tempdir().unwrap();
        marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://scrub-reinit.example")
            .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()));
        let mut client = app.client("alice").await.unwrap();
        let pred_id = client
            .create_group("pred", &[])
            .await
            .unwrap()
            .operation
            .expect("pred group");
        let succ_id = client
            .create_group("succ", &[])
            .await
            .unwrap()
            .operation
            .expect("succ group");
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
        storage.stitch_all_pending_reinit_continuity(160).unwrap();

        let peer = "bb".repeat(32);
        let app_storage = storage.app_storage();
        let record_msg = |group_hex: &str, id: &str, kind: u64, epoch: u64, pt: &str, tags| {
            app_storage
                .record_app_event(&StoredAppEvent {
                    group_id_hex: group_hex.to_owned(),
                    message_id_hex: id.to_owned(),
                    source_message_id_hex: Some(format!("src-{id}")),
                    source_epoch: Some(epoch),
                    direction: "received".to_owned(),
                    sender: peer.clone(),
                    plaintext: pt.to_owned(),
                    kind,
                    tags,
                    recorded_at: 1_000,
                    received_at: 1_000,
                    origin_commit_id: None,
                    moderation_grant: false,
                })
                .unwrap();
        };

        // Predecessor has a deleted message (must scrub because predecessor hop is terminal).
        record_msg(
            &pred_hex,
            "m-pred",
            cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
            1,
            "terminal predecessor secret",
            Vec::new(),
        );
        record_msg(
            &pred_hex,
            "d-pred",
            cgka_traits::MARMOT_APP_EVENT_KIND_DELETE,
            1,
            "",
            vec![vec!["e".to_owned(), "m-pred".to_owned()]],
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
        record_msg(
            &succ_hex,
            "m-succ-media",
            cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
            succ_epoch,
            "locally deleted attachment",
            vec![vec![
                "imeta".to_owned(),
                format!(
                    "v {}",
                    cgka_traits::app_components::ENCRYPTED_MEDIA_FORMAT_V2
                ),
                "url https://blossom.example/succ-media".to_owned(),
            ]],
        );
        record_msg(
            &succ_hex,
            "d-succ-media",
            cgka_traits::MARMOT_APP_EVENT_KIND_DELETE,
            succ_epoch,
            "",
            vec![vec!["e".to_owned(), "m-succ-media".to_owned()]],
        );
        let local_scrub = app_storage
            .scrub_deleted_app_events_by_control(&succ_hex, "d-succ-media", None)
            .unwrap();
        assert_eq!(local_scrub.scrubbed_events, 1);
        assert_eq!(local_scrub.pruned_media_epoch_secrets, 0);

        record_msg(
            &succ_hex,
            "m-succ",
            cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
            succ_epoch,
            "active successor unsettled secret",
            Vec::new(),
        );
        record_msg(
            &succ_hex,
            "d-succ",
            cgka_traits::MARMOT_APP_EVENT_KIND_DELETE,
            succ_epoch,
            "",
            vec![vec!["e".to_owned(), "m-succ".to_owned()]],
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
        use std::sync::Arc;
        use storage_sqlite::StoredAppEvent;

        let dir = tempfile::tempdir().unwrap();
        marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://scrub-terminal.example")
            .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()));
        let mut client = app.client("alice").await.unwrap();
        let group_id = client
            .create_group("standalone terminal", &[])
            .await
            .unwrap()
            .operation
            .expect("group");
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
        app_storage
            .record_app_event(&StoredAppEvent {
                group_id_hex: group_hex.clone(),
                message_id_hex: "m-term".to_owned(),
                source_message_id_hex: Some("src-m-term".to_owned()),
                source_epoch: Some(epoch),
                direction: "received".to_owned(),
                sender: peer.clone(),
                plaintext: "terminal secret that must scrub on reopen".to_owned(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                tags: vec![vec![
                    "imeta".to_owned(),
                    format!(
                        "v {}",
                        cgka_traits::app_components::ENCRYPTED_MEDIA_FORMAT_V2
                    ),
                    "url https://blossom.example/term".to_owned(),
                ]],
                recorded_at: 1_000,
                received_at: 1_000,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        app_storage
            .record_app_event(&StoredAppEvent {
                group_id_hex: group_hex.clone(),
                message_id_hex: "d-term".to_owned(),
                source_message_id_hex: Some("src-d-term".to_owned()),
                source_epoch: Some(epoch),
                direction: "received".to_owned(),
                sender: peer,
                plaintext: String::new(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_DELETE,
                tags: vec![vec!["e".to_owned(), "m-term".to_owned()]],
                recorded_at: 1_001,
                received_at: 1_001,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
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
            raw_app_event_scrub_columns(&app, "alice", &group_hex, "m-term"),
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
        label: &str,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> (String, String, i64) {
        let path = app.account_storage_path(label);
        let keys = app.account_home().load_signing_keys(label).unwrap();
        let key = app
            .sqlcipher_key(label, &keys, &path, crate::SqlcipherDatabaseKind::Session)
            .unwrap();
        let conn = rusqlite::Connection::open(&path).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &conn,
            &key,
            storage_sqlite::SqlCipherHardening::cipher_only(),
        )
        .unwrap();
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
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://scrub-retry.example")
            .with_test_relay_client(relay.clone());
        let mut client = app.client("alice").await.unwrap();
        let group_id = client
            .create_group("retry delete", &[])
            .await
            .unwrap()
            .operation
            .expect("group");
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
            raw_app_event_scrub_columns(&app, "alice", &group_hex, &msg_id),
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
            raw_app_event_scrub_columns(&app, "alice", &group_hex, &msg_id),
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
        use std::sync::Arc;
        use storage_sqlite::StoredAppEvent;

        let dir = tempfile::tempdir().unwrap();
        let account = marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://scrub-finalize.example")
            .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()));
        let mut client = app.client("alice").await.unwrap();
        let group_id = client
            .create_group("revived delete", &[])
            .await
            .unwrap()
            .operation
            .expect("group");
        let group_hex = hex::encode(group_id.as_slice());
        let epoch = client.runtime.group_record(&group_id).unwrap().epoch.0;
        let storage = app.account_storage("alice").unwrap();
        let app_storage = storage.app_storage();

        app_storage
            .record_app_event(&StoredAppEvent {
                group_id_hex: group_hex.clone(),
                message_id_hex: "m-revived".to_owned(),
                source_message_id_hex: Some("src-m-revived".to_owned()),
                source_epoch: Some(epoch),
                direction: "sent".to_owned(),
                sender: account.account_id_hex.clone(),
                plaintext: "revived delete secret body".to_owned(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                tags: vec![vec![
                    "imeta".to_owned(),
                    "url https://blossom.example/secret-blob".to_owned(),
                ]],
                recorded_at: 1_000,
                received_at: 1_000,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        app_storage
            .record_app_event(&StoredAppEvent {
                group_id_hex: group_hex.clone(),
                message_id_hex: "d-revived".to_owned(),
                source_message_id_hex: None,
                source_epoch: None,
                direction: "sent".to_owned(),
                sender: account.account_id_hex.clone(),
                plaintext: String::new(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_DELETE,
                tags: vec![vec!["e".to_owned(), "m-revived".to_owned()]],
                recorded_at: 1_005,
                received_at: 1_005,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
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
            raw_app_event_scrub_columns(&app, "alice", &group_hex, "m-revived"),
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
        use std::sync::Arc;
        use storage_sqlite::StoredAppEvent;

        let dir = tempfile::tempdir().unwrap();
        let account = marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://scrub-disband-batch.example")
            .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()));
        let mut client = app.client("alice").await.unwrap();
        let group_id = client
            .create_group("rival disband", &[])
            .await
            .unwrap()
            .operation
            .expect("group");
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
            app_storage
                .record_app_event(&StoredAppEvent {
                    group_id_hex: group_hex.clone(),
                    message_id_hex: id.to_owned(),
                    source_message_id_hex: Some(format!("src-{id}")),
                    source_epoch: Some(epoch),
                    direction: "received".to_owned(),
                    sender: peer.clone(),
                    plaintext: body.to_owned(),
                    kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                    tags,
                    recorded_at: 1_000,
                    received_at: 1_000,
                    origin_commit_id: None,
                    moderation_grant: false,
                })
                .unwrap();
            app_storage
                .record_app_event(&StoredAppEvent {
                    group_id_hex: group_hex.clone(),
                    message_id_hex: del_id.to_owned(),
                    source_message_id_hex: Some(del_src),
                    source_epoch: Some(epoch),
                    direction: "received".to_owned(),
                    sender: peer.clone(),
                    plaintext: String::new(),
                    kind: cgka_traits::MARMOT_APP_EVENT_KIND_DELETE,
                    tags: vec![vec!["e".to_owned(), id.to_owned()]],
                    recorded_at: 1_001,
                    received_at: 1_001,
                    origin_commit_id: None,
                    moderation_grant: false,
                })
                .unwrap();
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
            raw_app_event_scrub_columns(&app, "alice", &group_hex, "m-restored"),
            (
                "plaintext whose delete loses the fork".to_owned(),
                serde_json::to_string(&restored_tags).unwrap(),
                0,
            ),
        );

        // Non-withdrawn deleted message in the disbanded group must still scrub.
        assert_eq!(
            raw_app_event_scrub_columns(&app, "alice", &group_hex, "m-kept-deleted"),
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
        use std::sync::Arc;
        use storage_sqlite::StoredAppEvent;

        for split_batches in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            marmot_account::AccountHome::open(dir.path())
                .create_account("alice")
                .unwrap();
            let app = crate::MarmotApp::with_relay(dir.path(), "wss://scrub-reorg-batch.example")
                .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()));
            let mut client = app.client("alice").await.unwrap();
            let group_id = client
                .create_group("long rival reorg", &[])
                .await
                .unwrap()
                .operation
                .expect("group");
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
                app_storage
                    .record_app_event(&StoredAppEvent {
                        group_id_hex: group_hex.clone(),
                        message_id_hex: id.to_owned(),
                        source_message_id_hex: Some(format!("src-{id}")),
                        source_epoch: Some(base_epoch + 1),
                        direction: "received".to_owned(),
                        sender: peer.clone(),
                        plaintext: body.to_owned(),
                        kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                        tags,
                        recorded_at: 1_000,
                        received_at: 1_000,
                        origin_commit_id: None,
                        moderation_grant: false,
                    })
                    .unwrap();
                app_storage
                    .record_app_event(&StoredAppEvent {
                        group_id_hex: group_hex.clone(),
                        message_id_hex: del_id.to_owned(),
                        source_message_id_hex: Some(del_src),
                        source_epoch: Some(base_epoch + 1),
                        direction: "received".to_owned(),
                        sender: peer.clone(),
                        plaintext: String::new(),
                        kind: cgka_traits::MARMOT_APP_EVENT_KIND_DELETE,
                        tags: vec![vec!["e".to_owned(), id.to_owned()]],
                        recorded_at: 1_001,
                        received_at: 1_001,
                        origin_commit_id: None,
                        moderation_grant: false,
                    })
                    .unwrap();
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
                raw_app_event_scrub_columns(&app, "alice", &group_hex, "m-reorg-restored"),
                (
                    "plaintext restored after 7-commit rival".to_owned(),
                    serde_json::to_string(&restored_tags).unwrap(),
                    0,
                ),
            );
            assert_eq!(
                raw_app_event_scrub_columns(&app, "alice", &group_hex, "m-reorg-settled"),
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
        use std::sync::Arc;
        use storage_sqlite::StoredAppEvent;

        let dir = tempfile::tempdir().unwrap();
        let account = marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://scrub-retry-fault.example")
            .with_test_relay_client(relay.clone());
        let mut client = app.client("alice").await.unwrap();
        let group_id = client
            .create_group("scrub retry fault", &[])
            .await
            .unwrap()
            .operation
            .expect("group");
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

        let path = app.account_storage_path("alice");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let key = app
            .sqlcipher_key("alice", &keys, &path, crate::SqlcipherDatabaseKind::Session)
            .unwrap();
        storage_sqlite::expect_uncounted_writes_for_test(&path);
        let fault_conn = rusqlite::Connection::open(&path).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &fault_conn,
            &key,
            storage_sqlite::SqlCipherHardening::cipher_only(),
        )
        .unwrap();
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
            raw_app_event_scrub_columns(&app, "alice", &group_hex, &msg_id),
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
            raw_app_event_scrub_columns(&app, "alice", &group_hex, &msg_id),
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
        app_storage
            .record_app_event(&StoredAppEvent {
                group_id_hex: group_hex.clone(),
                message_id_hex: "m-reopen-local".to_owned(),
                source_message_id_hex: Some("src-m-reopen-local".to_owned()),
                source_epoch: Some(epoch),
                direction: "sent".to_owned(),
                sender: account.account_id_hex.clone(),
                plaintext: "local delete missed before crash".to_owned(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                tags: vec![vec![
                    "imeta".to_owned(),
                    format!(
                        "v {}",
                        cgka_traits::app_components::ENCRYPTED_MEDIA_FORMAT_V2
                    ),
                    "url https://blossom.example/reopen-local".to_owned(),
                ]],
                recorded_at: 2_000,
                received_at: 2_000,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        app_storage
            .record_app_event(&StoredAppEvent {
                group_id_hex: group_hex.clone(),
                message_id_hex: "d-reopen-local".to_owned(),
                source_message_id_hex: Some("src-d-reopen-local".to_owned()),
                source_epoch: Some(epoch),
                direction: "sent".to_owned(),
                sender: account.account_id_hex.clone(),
                plaintext: String::new(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_DELETE,
                tags: vec![vec!["e".to_owned(), "m-reopen-local".to_owned()]],
                recorded_at: 2_001,
                received_at: 2_001,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        let peer = "dd".repeat(32);
        app_storage
            .record_app_event(&StoredAppEvent {
                group_id_hex: group_hex.clone(),
                message_id_hex: "m-reopen-peer".to_owned(),
                source_message_id_hex: Some("src-m-reopen-peer".to_owned()),
                source_epoch: Some(epoch),
                direction: "received".to_owned(),
                sender: peer.clone(),
                plaintext: "peer delete inside rollback horizon".to_owned(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                recorded_at: 2_002,
                received_at: 2_002,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        app_storage
            .record_app_event(&StoredAppEvent {
                group_id_hex: group_hex.clone(),
                message_id_hex: "d-reopen-peer".to_owned(),
                source_message_id_hex: Some("src-d-reopen-peer".to_owned()),
                source_epoch: Some(epoch),
                direction: "received".to_owned(),
                sender: peer,
                plaintext: String::new(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_DELETE,
                tags: vec![vec!["e".to_owned(), "m-reopen-peer".to_owned()]],
                recorded_at: 2_003,
                received_at: 2_003,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        drop(client);

        let mut reopened = app.client("alice").await.unwrap();
        reopened.reconcile_live_engine_groups().unwrap();

        assert_eq!(
            raw_app_event_scrub_columns(&app, "alice", &group_hex, "m-reopen-local"),
            (String::new(), "[]".to_owned(), 1),
            "published own delete must scrub on reopen without epoch advancement"
        );
        assert_eq!(
            raw_app_event_scrub_columns(&app, "alice", &group_hex, "m-reopen-peer"),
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
