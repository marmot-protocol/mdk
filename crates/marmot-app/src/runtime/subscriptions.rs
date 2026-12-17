//! Runtime subscription handles, the materialized-timeline window, and the
//! [`MarmotAppRuntime`] builders that spawn their fan-out tasks.

use std::collections::{HashMap, HashSet};
use std::future::pending;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use cgka_traits::app_event::{
    GROUP_SYSTEM_TYPE_ADMIN_ADDED, GROUP_SYSTEM_TYPE_ADMIN_REMOVED, GROUP_SYSTEM_TYPE_MEMBER_ADDED,
    GROUP_SYSTEM_TYPE_MEMBER_LEFT, GROUP_SYSTEM_TYPE_MEMBER_REMOVED, GROUP_SYSTEM_TYPE_TAG,
};
use cgka_traits::{GroupId, storage::StorageError};
use serde::{Deserialize, Serialize};
use storage_sqlite::AppEventReplayCursor;
use tokio::sync::{RwLock, broadcast, mpsc, watch};
use tokio::task::{JoinHandle, spawn_blocking};

use super::event_routing::{
    chat_list_event_route, chat_list_trigger_from_event, projection_update_from_event,
    projection_update_matches_query, runtime_group_event_route, runtime_message_update_from_event,
    timeline_query_can_apply_projection_delta,
};
use super::{
    MESSAGE_SUBSCRIPTION_SEEN_ID_LIMIT, MarmotAppEvent, MarmotAppRuntime,
    MessageSubscriptionSeenIds, NotificationInput, RuntimeMessageReceived, RuntimeMessageUpdate,
    RuntimeProjectionUpdate, blocking_app_task, runtime_shutdown_requested,
    wait_for_runtime_shutdown,
};
use crate::ids::normalize_group_id_hex_app;
use crate::notifications;
use crate::{
    APP_RUNTIME_SUBSCRIPTION_BUFFER, AppError, AppGroupRecord, AppMessageQuery, AppMessageRecord,
    AppProjectionUpdate, ChatListRow, MAX_TIMELINE_LIMIT, MarmotApp, NotificationUpdate,
    ReceivedMessage, TimelineMessageChange, TimelineMessageQuery, TimelineMessageRecord,
    TimelinePage, TimelinePagination, TimelineUpdateTrigger,
};

pub struct RuntimeMessagesSubscription {
    pub(crate) policy_storage: storage_sqlite::SqliteAccountStorage,
    pub snapshot: Vec<AppMessageRecord>,
    pub(crate) updates: mpsc::Receiver<RuntimeMessageUpdate>,
    pub(crate) stopping: watch::Receiver<bool>,
}

impl RuntimeMessagesSubscription {
    pub async fn recv(&mut self) -> Option<RuntimeMessageUpdate> {
        loop {
            let update = tokio::select! {
                update = self.updates.recv() => update?,
                _ = wait_for_runtime_shutdown(&mut self.stopping) => return None,
            };
            // Recheck queued payloads: the producer may have enqueued this
            // before a block committed. Storage errors terminate the stream so
            // callers can resubscribe; they must not silently lose one update.
            let message = update.message();
            let sender = message.sender.clone();
            let group = hex::encode(message.group_id.as_slice());
            let storage = self.policy_storage.clone();
            match blocking_app_task(move || {
                Ok(storage
                    .app_storage()
                    .is_app_author_visible(&sender, &group)?)
            })
            .await
            {
                Ok(true) => return Some(update),
                Ok(false) => continue,
                Err(_) => {
                    tracing::warn!(target: "marmot_app::runtime", method = "message_subscription_recv", "message policy read failed; closing subscription");
                    return None;
                }
            }
        }
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "boxing either variant would change the channel's public type for every consumer"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeTimelineMessageUpdate {
    Page { page: TimelinePage },
    Projection(RuntimeProjectionUpdate),
}

pub(super) struct TimelineProjectionPolicy {
    records: Vec<TimelineMessageRecord>,
    remapped_head: Option<String>,
    chat_list_row: Option<ChatListRow>,
}

impl TimelineProjectionPolicy {
    fn hides_loaded(&self, update: &AppProjectionUpdate, page: &TimelinePage) -> bool {
        let visible: HashSet<_> = self.records.iter().map(timeline_row_key).collect();
        if let Some(head) = &self.remapped_head {
            let affected: HashSet<_> = projection_message_ids(update).collect();
            return page.messages.iter().any(|row| {
                row.group_id_hex == *head
                    && affected.contains(row.message_id_hex.as_str())
                    && !visible.contains(&timeline_row_key(row))
            });
        }
        let loaded: HashSet<_> = page.messages.iter().map(timeline_row_key).collect();
        projection_row_keys(update).any(|key| loaded.contains(&key) && !visible.contains(&key))
    }

    fn apply(self, update: &mut AppProjectionUpdate, pruned: bool) {
        if let Some(head) = self.remapped_head {
            // Queued hop indices are no longer meaningful. Replay the current
            // copies of every affected message, including surviving removes.
            let ids: HashSet<_> = self
                .records
                .iter()
                .map(|row| row.message_id_hex.as_str())
                .collect();
            let mut triggers = HashMap::new();
            update.timeline_changes = std::mem::take(&mut update.timeline_changes)
                .into_iter()
                .filter_map(|change| match change {
                    TimelineMessageChange::Upsert { message, trigger } => {
                        triggers.insert(message.message_id_hex, trigger);
                        None
                    }
                    TimelineMessageChange::Remove {
                        ref message_id_hex, ..
                    } => (!ids.contains(message_id_hex.as_str())).then_some(change),
                })
                .collect();
            update
                .timeline_changes
                .extend(self.records.iter().map(|row| {
                    TimelineMessageChange::Upsert {
                        trigger: triggers
                            .get(&row.message_id_hex)
                            .cloned()
                            .unwrap_or(TimelineUpdateTrigger::MessageEditedOrReprojected),
                        message: Box::new(row.clone()),
                    }
                }));
            update.group_id_hex = head;
            update.timeline_messages = self.records;
            update.chat_list_row = self.chat_list_row;
            return;
        }
        let records: HashMap<_, _> = self
            .records
            .iter()
            .map(|record| (timeline_row_key(record), record))
            .collect();
        update.timeline_messages.retain_mut(|message| {
            let Some(&current) = records.get(&timeline_row_key(message)) else {
                return false;
            };
            *message = current.clone();
            true
        });
        update.timeline_changes.retain_mut(|change| {
            if let TimelineMessageChange::Upsert { message, .. } = change {
                if let Some(&current) = records.get(&timeline_row_key(message)) {
                    **message = current.clone();
                } else if pruned {
                    // The repair page already accounts for missing rows. A
                    // raw removal by message ID would also remove other hops.
                    return false;
                } else {
                    *change = TimelineMessageChange::Remove {
                        message_id_hex: message.message_id_hex.clone(),
                        reason: storage_sqlite::TimelineRemoveReason::NoLongerMatchesQuery,
                    };
                }
            }
            true
        });
        update.chat_list_row = self.chat_list_row;
    }
}

/// Rehydrate a queued delta by id, retaining incremental window updates even
/// when another conversation has a blocked participant.
fn read_timeline_projection_policy(
    storage: &storage_sqlite::SqliteAppStorage,
    update: &AppProjectionUpdate,
    revision: crate::TimelineReadRevision,
) -> Result<Option<Box<TimelineProjectionPolicy>>, AppError> {
    let remapped = (revision.lineage != 0)
        .then(|| storage.reinit_lineage_chain_hex(&update.group_id_hex))
        .transpose()?;
    if remapped.is_none() && revision.prune == 0 && !storage.has_blocked_users()? {
        return Ok(None);
    }
    let keys: TimelineRowKeys = if let Some(chain) = &remapped {
        let head = chain.last().expect("nonempty lineage");
        let len = u32::try_from(chain.len()).unwrap_or(u32::MAX);
        let ids: HashSet<_> = projection_message_ids(update).collect();
        ids.into_iter()
            .flat_map(|id| (0..len).map(move |hop| (head.clone(), hop, id.to_owned())))
            .collect()
    } else {
        projection_row_keys(update)
            .collect::<HashSet<_>>()
            .into_iter()
            .map(|(group, hop, id)| (group.to_owned(), hop, id.to_owned()))
            .collect()
    };
    let records = storage.message_timeline_for_rows(TimelineMessageQuery::default(), &keys)?;
    let remapped_head = remapped.and_then(|mut chain| chain.pop());
    let chat_list_row =
        storage.chat_list_row(remapped_head.as_deref().unwrap_or(&update.group_id_hex))?;
    Ok(Some(Box::new(TimelineProjectionPolicy {
        records,
        chat_list_row,
        remapped_head,
    })))
}

type TimelineRowKeys = Vec<(String, u32, String)>;

fn timeline_row_key(row: &TimelineMessageRecord) -> (&str, u32, &str) {
    (
        &row.group_id_hex,
        row.lineage_hop_index,
        &row.message_id_hex,
    )
}

fn projection_row_keys(update: &AppProjectionUpdate) -> impl Iterator<Item = (&str, u32, &str)> {
    update.timeline_messages.iter().map(timeline_row_key).chain(
        update
            .timeline_changes
            .iter()
            .filter_map(|change| match change {
                TimelineMessageChange::Upsert { message, .. } => Some(timeline_row_key(message)),
                TimelineMessageChange::Remove { .. } => None,
            }),
    )
}

fn projection_message_ids(update: &AppProjectionUpdate) -> impl Iterator<Item = &str> {
    projection_row_keys(update).map(|(_, _, id)| id).chain(
        update
            .timeline_changes
            .iter()
            .filter_map(|change| match change {
                TimelineMessageChange::Remove { message_id_hex, .. } => {
                    Some(message_id_hex.as_str())
                }
                _ => None,
            }),
    )
}

/// Maximum number of messages a timeline subscription keeps materialized at
/// once. Pagination grows the window up to this cap; once exceeded, the edge
/// opposite the one being extended is trimmed (loading older trims the newest,
/// loading newer trims the oldest). This centralizes the per-conversation
/// window the clients previously capped by hand.
///
/// Bounded by the store's single-query cap so the whole window can always be
/// re-materialized in one cursor query (e.g. on a broadcast-lag refresh)
/// without silently dropping rows off the scrolled-back edge.
pub(crate) const TIMELINE_WINDOW_LIMIT: usize = MAX_TIMELINE_LIMIT;

/// Re-materializes the timeline for a fixed account/group from the store.
/// Captures the owning [`MarmotApp`] and account label so the subscription can
/// run cursor queries off the caller thread without threading them through
/// every call site (and so tests can substitute an in-memory store).
pub(crate) type TimelineQueryFn =
    dyn Fn(TimelineMessageQuery) -> Result<TimelinePage, AppError> + Send + Sync;

/// Which side of the window a [`merge_timeline_window`] call extends. The cap
/// is enforced from the opposite edge.
#[derive(Clone, Copy)]
pub(crate) enum TimelineWindowEdge {
    Older,
    Newer,
}

#[derive(Clone, Copy)]
pub(crate) enum TimelineOrder {
    GroupCanonical,
    WallClock,
    SearchWallClock,
}

impl TimelineOrder {
    fn from_query(query: &TimelineMessageQuery) -> Self {
        if query.group_id_hex.is_some() && !query.search_wall_clock {
            Self::GroupCanonical
        } else if query.search_wall_clock && query.group_id_hex.is_none() {
            Self::SearchWallClock
        } else {
            Self::WallClock
        }
    }
}

/// Internal signal from a timeline subscription's background task to
/// [`RuntimeTimelineMessagesSubscription::recv`]. `Projection` carries a
/// delta-applicable update; `Refresh` asks the subscription to re-materialize
/// its current window from the store — used on broadcast lag and for queries
/// whose deltas cannot be applied incrementally (e.g. search-scoped windows).
pub(crate) enum TimelineSubscriptionSignal {
    // Boxed so the buffered channel does not reserve the full projection size
    // for every (mostly `Refresh`) slot. This enum is internal, so boxing
    // carries none of the public-type cost noted on `RuntimeTimelineMessageUpdate`.
    Projection(Box<RuntimeProjectionUpdate>),
    Refresh,
    PolicyRefresh,
    PruneRepair,
    LineageRefresh,
}

/// The mutable, materialized window plus everything needed to extend it. Lives
/// behind a `std::sync::Mutex` inside [`TimelineWindowHandle`] so the live
/// receiver and pagination mutate it through brief, non-overlapping critical
/// sections instead of serializing on one long-held lock. The mutex is never
/// held across an `.await`.
pub(crate) struct TimelineWindow {
    pub(crate) query: Arc<TimelineQueryFn>,
    pub(crate) base_query: TimelineMessageQuery,
    pub(crate) page: TimelinePage,
    pub(crate) window_limit: usize,
    /// Bumped on every window mutation (pagination, live apply, refresh install).
    /// A refresh captures this before its store read and re-checks it before
    /// installing, so a pagination that completes during the read is never rolled
    /// back by a stale refresh.
    pub(crate) generation: u64,
    pub(crate) revision: crate::TimelineReadRevision,
    pub(crate) pruned_upper_bound: Option<PrunedTimelineBoundary>,
}

impl TimelineWindow {
    /// True when the window includes the live head, i.e. no messages exist
    /// after the newest loaded one. Derived from the page so it can never drift
    /// from `has_more_after`.
    fn anchored_to_head(&self) -> bool {
        !self.page.has_more_after
    }

    fn bump_generation(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    fn replace_page(
        &mut self,
        page: TimelinePage,
        generation: u64,
        revision: crate::TimelineReadRevision,
    ) -> bool {
        if self.generation != generation {
            return false;
        }
        self.page = page;
        if self.revision.lineage != revision.lineage || self.anchored_to_head() {
            self.pruned_upper_bound = None;
        }
        self.revision = revision;
        self.bump_generation();
        true
    }

    fn revalidate_rows(
        &mut self,
        mut rows: Vec<TimelineMessageRecord>,
        revision: crate::TimelineReadRevision,
    ) {
        let order = TimelineOrder::from_query(&self.base_query);
        sort_timeline_records(&mut rows, order);
        if !self.anchored_to_head()
            && self.pruned_upper_bound.is_none()
            && let Some(upper) = self.page.messages.last()
            && rows.last().is_none_or(|last| {
                timeline_record_order_key(last, order) < timeline_record_order_key(upper, order)
            })
        {
            self.pruned_upper_bound = Some(PrunedTimelineBoundary {
                order_key: own_timeline_order_key(upper, order),
                wall_at: upper.timeline_at,
                group_id_hex: upper.group_id_hex.clone(),
                lineage_hop_index: upper.lineage_hop_index,
            });
        }
        self.page.messages = rows;
        self.revision = revision;
        self.bump_generation();
    }

    fn loaded_row_keys(&self) -> TimelineRowKeys {
        self.page
            .messages
            .iter()
            .map(|row| {
                (
                    row.group_id_hex.clone(),
                    row.lineage_hop_index,
                    row.message_id_hex.clone(),
                )
            })
            .collect()
    }

    fn head_refresh_query(&self) -> TimelineMessageQuery {
        let mut query = self.base_query.clone();
        query.pagination = TimelinePagination {
            limit: Some(self.page.messages.len().max(1)),
            ..TimelinePagination::default()
        };
        query
    }

    /// Cursor query that re-materializes the current window from the store.
    /// Anchored windows refresh the head; detached (scrolled-back) windows
    /// refresh the loaded range ending at the current newest message so the
    /// scroll position survives a broadcast lag instead of snapping to the head.
    /// Because the window is capped at the store's single-query limit, one query
    /// always reconstitutes it.
    pub(crate) fn refresh_query(&self) -> TimelineMessageQuery {
        let mut query = self.head_refresh_query();
        let limit = self.page.messages.len().max(1);
        query.pagination = match self.page.messages.last() {
            // Detached: re-fetch the loaded range ending exactly at the newest
            // message using an *inclusive* upper-bound cursor. Group queries
            // apply the descending `LIMIT` against the row-resolved canonical
            // key; wall-clock queries use timestamp, message id, and group id.
            // Either order excludes newer rows in SQL so they cannot starve the
            // window — no post-fetch trimming required.
            Some(newest) if !self.anchored_to_head() => TimelinePagination {
                before: Some(newest.timeline_at),
                before_message_id: Some(newest.message_id_hex.clone()),
                before_inclusive: true,
                limit: Some(limit),
                ..TimelinePagination::default()
            },
            // Anchored or empty: refresh the head.
            _ => query.pagination,
        };
        if !self.anchored_to_head() {
            query.cursor_group_id = self
                .page
                .messages
                .last()
                .map(|row| row.group_id_hex.clone());
        }
        query
    }
}

fn query_timeline_page_with_cursor_refresh(
    query_fn: Arc<TimelineQueryFn>,
    query: TimelineMessageQuery,
    head_query: TimelineMessageQuery,
) -> Result<(TimelinePage, bool), AppError> {
    match query_fn(query) {
        Ok(page) => Ok((page, false)),
        Err(AppError::Storage(StorageError::TimelineCursorExpired)) => {
            query_fn(head_query).map(|page| (page, true))
        }
        Err(error) => Err(error),
    }
}

/// A cloneable handle to a subscription's materialized window. Cloning shares
/// the same underlying window, so a client driving [`recv`] on a background task
/// can paginate through a separately-held clone of this handle without
/// contending on the live-update receiver lock. Pagination can wait for a
/// refresh retry if an earlier pagination invalidated the refresh.
#[derive(Clone)]
pub struct TimelineWindowHandle {
    pub(crate) inner: Arc<StdMutex<TimelineWindow>>,
    pub(super) source: Arc<TimelineWindowSource>,
}

pub(super) struct TimelineWindowSource {
    pub(super) storages: Arc<StdMutex<crate::AccountStorages>>,
    pub(super) label: String,
    pub(super) storage: storage_sqlite::SqliteAccountStorage,
    pub(super) policy: Arc<crate::TimelineReadPolicy>,
    pub(super) hydrate_preview: Arc<dyn Fn(&mut ChatListRow) + Send + Sync>,
    pub(super) turn: RwLock<()>,
}

impl TimelineWindowSource {
    fn lock_current(&self) -> Result<std::sync::MutexGuard<'_, crate::AccountStorages>, AppError> {
        MarmotApp::lock_current_account_storage(&self.storages, &self.label, &self.storage)
            .ok_or_else(|| {
                StorageError::Closed("timeline store evicted; reopen the subscription".into())
                    .into()
            })
    }
}

impl TimelineWindowHandle {
    fn lock(&self) -> std::sync::MutexGuard<'_, TimelineWindow> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The current materialized window: sorted ascending, deduplicated, capped,
    /// with correct `has_more_before` / `has_more_after` flags. Render it
    /// directly — no client-side merging or windowing is required.
    pub fn snapshot(&self) -> TimelinePage {
        self.lock().page.clone()
    }

    /// Extend the window toward older history by up to `count` messages and
    /// return the updated window. A no-op (returns the current window) when no
    /// older messages exist. The store read runs off the caller thread.
    pub async fn paginate_backwards(&self, count: usize) -> Result<TimelinePage, AppError> {
        self.paginate(count, TimelineWindowEdge::Older).await
    }

    /// Extend the window toward the live head by up to `count` messages and
    /// return the updated window. A no-op (returns the current window) when the
    /// window already includes the head. Reaching the head re-anchors the
    /// window (`has_more_after` becomes false).
    pub async fn paginate_forwards(&self, count: usize) -> Result<TimelinePage, AppError> {
        self.paginate(count, TimelineWindowEdge::Newer).await
    }

    async fn paginate(
        &self,
        count: usize,
        edge: TimelineWindowEdge,
    ) -> Result<TimelinePage, AppError> {
        let _turn = self.source.turn.read().await;
        loop {
            let (query_fn, query, head_query, generation, revision, rebuild, revalidate) = {
                let _pruning = self.source.policy.pin_for_publication().await;
                let _current = self.source.lock_current()?;
                let window = self.lock();
                let revision = self.source.policy.revision();
                let lineage_changed = window.revision.lineage != revision.lineage;
                let rebuild = window.revision != revision
                    || (window.page.messages.is_empty()
                        && (window.page.has_more_before || window.page.has_more_after));
                let query = if lineage_changed {
                    window.head_refresh_query()
                } else if rebuild {
                    window.refresh_query()
                } else if let Some(query) = Self::pagination_query(&window, count, edge) {
                    query
                } else {
                    return Ok(window.page.clone());
                };
                let revalidate = (rebuild && !lineage_changed && !window.page.messages.is_empty())
                    .then(|| {
                        (
                            self.source.storage.clone(),
                            window.base_query.clone(),
                            window.loaded_row_keys(),
                        )
                    });
                (
                    window.query.clone(),
                    query,
                    window.head_refresh_query(),
                    window.generation,
                    revision,
                    rebuild,
                    revalidate,
                )
            };
            let read = blocking_app_task(move || {
                if let Some((storage, base, keys)) = revalidate {
                    return Ok(TimelinePaginationRead::Revalidated(
                        storage
                            .app_storage()
                            .message_timeline_for_rows(base, &keys)?,
                    ));
                }
                let (page, refreshed) =
                    query_timeline_page_with_cursor_refresh(query_fn, query, head_query)?;
                Ok(if rebuild || refreshed {
                    TimelinePaginationRead::Refreshed(page)
                } else {
                    TimelinePaginationRead::Extended(page)
                })
            })
            .await?;
            let _pruning = self.source.policy.pin_for_publication().await;
            if self.source.policy.revision() != revision {
                continue;
            }
            let _current = self.source.lock_current()?;
            let mut window = self.lock();
            match read {
                TimelinePaginationRead::Revalidated(rows) => {
                    if window.generation == generation {
                        window.revalidate_rows(rows, revision);
                    }
                    continue;
                }
                TimelinePaginationRead::Refreshed(page) => {
                    window.replace_page(page, generation, revision);
                    if rebuild {
                        continue;
                    }
                }
                TimelinePaginationRead::Extended(page) => {
                    let limit = window.window_limit;
                    let order = TimelineOrder::from_query(&window.base_query);
                    let previous_upper = if matches!(edge, TimelineWindowEdge::Older)
                        && window.pruned_upper_bound.is_some()
                    {
                        window
                            .page
                            .messages
                            .last()
                            .map(|row| own_timeline_order_key(row, order))
                    } else {
                        None
                    };
                    merge_timeline_window_with_order(&mut window.page, page, edge, limit, order);
                    let kept_upper = previous_upper.as_ref().is_some_and(|previous| {
                        window.page.messages.last().is_some_and(|row| {
                            timeline_record_order_key(row, order)
                                == borrow_timeline_order_key(previous)
                        })
                    });
                    if !kept_upper {
                        window.pruned_upper_bound = None;
                    }
                    window.bump_generation();
                }
            }
            return Ok(window.page.clone());
        }
    }

    fn pagination_query(
        window: &TimelineWindow,
        count: usize,
        edge: TimelineWindowEdge,
    ) -> Option<TimelineMessageQuery> {
        if count == 0 {
            return None;
        }
        let boundary = match edge {
            TimelineWindowEdge::Older if window.page.has_more_before => {
                window.page.messages.first()
            }
            TimelineWindowEdge::Newer if window.page.has_more_after => window.page.messages.last(),
            _ => None,
        }?;
        let mut query = window.base_query.clone();
        query.pagination = match edge {
            TimelineWindowEdge::Older => TimelinePagination {
                before: Some(boundary.timeline_at),
                before_message_id: Some(boundary.message_id_hex.clone()),
                limit: Some(count),
                ..TimelinePagination::default()
            },
            TimelineWindowEdge::Newer => TimelinePagination {
                after: Some(boundary.timeline_at),
                after_message_id: Some(boundary.message_id_hex.clone()),
                limit: Some(count),
                ..TimelinePagination::default()
            },
        };
        query.cursor_group_id = Some(boundary.group_id_hex.clone());
        Some(query)
    }

    /// Read the store handle, the refresh cursor, and the window generation the
    /// refresh is based on (so a stale install can be detected).
    pub(crate) fn refresh_request(
        &self,
    ) -> (
        Arc<TimelineQueryFn>,
        TimelineMessageQuery,
        TimelineMessageQuery,
        u64,
        usize,
        Option<PrunedTimelineBoundary>,
    ) {
        let window = self.lock();
        (
            window.query.clone(),
            window.refresh_query(),
            window.head_refresh_query(),
            window.generation,
            window.page.messages.len(),
            window.pruned_upper_bound.clone(),
        )
    }

    /// A concurrent pagination can change the window during a refresh read.
    /// Reject the stale page rather than roll back the newer window.
    pub(crate) fn install_refresh(
        &self,
        page: TimelinePage,
        generation: u64,
        revision: crate::TimelineReadRevision,
    ) -> Option<TimelinePage> {
        let mut window = self.lock();
        window
            .replace_page(page, generation, revision)
            .then(|| window.page.clone())
    }
}

enum TimelinePaginationRead {
    Revalidated(Vec<TimelineMessageRecord>),
    Refreshed(TimelinePage),
    Extended(TimelinePage),
}

pub(super) struct TimelineProjectionRead {
    original: Box<RuntimeProjectionUpdate>,
    policy: Option<Box<TimelineProjectionPolicy>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TimelineRefreshKind {
    Live,
    Policy,
    Prune,
    Lineage,
}

impl TimelineRefreshKind {
    fn signal(self) -> TimelineSubscriptionSignal {
        match self {
            Self::Live => TimelineSubscriptionSignal::Refresh,
            Self::Policy => TimelineSubscriptionSignal::PolicyRefresh,
            Self::Prune => TimelineSubscriptionSignal::PruneRepair,
            Self::Lineage => TimelineSubscriptionSignal::LineageRefresh,
        }
    }
}

pub(super) enum TimelineRead {
    Projection(JoinHandle<Result<TimelineProjectionRead, AppError>>),
    Refresh(
        JoinHandle<Result<TimelineRefreshRead, AppError>>,
        u64,
        TimelineRefreshKind,
    ),
    Ready(TimelineReadResult),
}

pub(super) enum TimelineRefreshRead {
    Page(TimelinePage),
    Lineage(TimelinePage, Option<String>),
    Rows(Vec<TimelineMessageRecord>),
}

pub(super) enum TimelineReadResult {
    Projection(TimelineProjectionRead),
    Refresh(TimelineRefreshRead, u64, TimelineRefreshKind),
    Failed,
}

impl TimelineRead {
    async fn complete(&mut self) {
        *self = Self::Ready(match self {
            Self::Projection(task) => match task.await {
                Ok(Ok(projection)) => TimelineReadResult::Projection(projection),
                _ => TimelineReadResult::Failed,
            },
            Self::Refresh(task, generation, kind) => match task.await {
                Ok(Ok(result)) => TimelineReadResult::Refresh(result, *generation, *kind),
                _ => TimelineReadResult::Failed,
            },
            Self::Ready(_) => return,
        });
    }
}

/// A live subscription over one conversation's materialized timeline.
///
/// Holds the loaded window (via a shared [`TimelineWindowHandle`]) and a live
/// update stream. The window can be extended in either direction; live updates
/// and broadcast-lag refreshes mutate the same window through [`recv`](Self::recv).
/// The store remains the durable source of truth; this is the view.
pub struct RuntimeTimelineMessagesSubscription {
    pub(crate) policy_window_size: usize,
    pub(crate) window: TimelineWindowHandle,
    pub(crate) updates: mpsc::Receiver<TimelineSubscriptionSignal>,
    pub(crate) stopping: watch::Receiver<bool>,
    pub(crate) block_changes: watch::Receiver<HashMap<Vec<u8>, u64>>,
    pub(super) policy_store_epoch: Vec<u8>,
    pub(crate) read_policy_revision: u64,
    pub(super) read_revision: crate::TimelineReadRevision,
    pub(super) pending_read: Option<TimelineRead>,
    pub(super) priority_refresh: Option<TimelineRefreshKind>,
    pub(super) revision_changes: watch::Receiver<crate::TimelineReadRevision>,
    pub(super) published_revision: crate::TimelineReadRevision,
    pub(super) deferred_signal: Option<TimelineSubscriptionSignal>,
    pub(super) closed: bool,
}

impl RuntimeTimelineMessagesSubscription {
    /// The current materialized window. See [`TimelineWindowHandle::snapshot`].
    pub fn take_snapshot(&self) -> TimelinePage {
        self.window.snapshot()
    }

    /// A clone of this subscription's window handle. A client that drives
    /// [`recv`](Self::recv) on a background task paginates through this handle
    /// concurrently. A refresh retry takes precedence over new pagination.
    pub fn window_handle(&self) -> TimelineWindowHandle {
        self.window.clone()
    }

    /// Extend the window toward older history. See
    /// [`TimelineWindowHandle::paginate_backwards`].
    pub async fn paginate_backwards(&self, count: usize) -> Result<TimelinePage, AppError> {
        self.window.paginate_backwards(count).await
    }

    /// Extend the window toward the live head. See
    /// [`TimelineWindowHandle::paginate_forwards`].
    pub async fn paginate_forwards(&self, count: usize) -> Result<TimelinePage, AppError> {
        self.window.paginate_forwards(count).await
    }

    fn block_revision(&self) -> u64 {
        self.block_changes
            .borrow()
            .get(self.policy_store_epoch.as_slice())
            .copied()
            .unwrap_or_default()
    }

    /// Await the next live update, applying it to the window before returning.
    /// A refresh invalidated by pagination retries before further pagination.
    /// Timing out does not discard an update whose storage read is in flight.
    /// A failed storage read closes the subscription. Open a new one for a fresh snapshot.
    pub async fn recv(&mut self) -> Option<RuntimeTimelineMessageUpdate> {
        if self.closed {
            return None;
        }
        let mut turn = None;
        loop {
            if self.priority_refresh.is_some() && turn.is_none() {
                // Keep the turn on the receive future, not on the retained
                // read. Timing out must let pagination proceed.
                turn = Some(tokio::select! {
                    biased;
                    _ = wait_for_runtime_shutdown(&mut self.stopping) => return None,
                    turn = self.window.source.turn.write() => turn,
                });
            }
            let signal = if let Some(read) = &mut self.pending_read {
                let (_commit, _pruning) = tokio::select! {
                    biased;
                    _ = wait_for_runtime_shutdown(&mut self.stopping) => {
                        self.pending_read = None;
                        return None;
                    }
                    guard = async {
                        read.complete().await;
                        let policy = &self.window.source.policy;
                        let commit = policy.block_commit.lock().await;
                        let pruning = policy.pin_for_publication().await;
                        (commit, pruning)
                    } => guard,
                };
                let Some(TimelineRead::Ready(result)) = self.pending_read.take() else {
                    unreachable!("a completed timeline read must hold its result");
                };
                let Ok(_current) = self.window.source.lock_current() else {
                    self.updates.close();
                    self.closed = true;
                    return None;
                };
                // The writer holds the same lock from before the commit until
                // the new revision is visible, so we cannot apply in that gap.
                let policy_changed = self.block_revision() != self.read_policy_revision;
                let revision = self.window.source.policy.revision();
                let lineage_changed = revision.lineage != self.published_revision.lineage;
                let revised_during_read = revision != self.read_revision;
                match result {
                    TimelineReadResult::Projection(TimelineProjectionRead { original, .. })
                        if lineage_changed =>
                    {
                        self.deferred_signal =
                            Some(TimelineSubscriptionSignal::Projection(original));
                        TimelineSubscriptionSignal::LineageRefresh
                    }
                    // Recheck the same delta if the policy changed after it
                    // was read. A bounded page refresh could drop loaded rows.
                    TimelineReadResult::Projection(TimelineProjectionRead { original, .. })
                        if self.published_revision.prune != revision.prune =>
                    {
                        self.deferred_signal =
                            Some(TimelineSubscriptionSignal::Projection(original));
                        TimelineSubscriptionSignal::PruneRepair
                    }
                    TimelineReadResult::Projection(TimelineProjectionRead { original, .. })
                        if policy_changed || revised_during_read =>
                    {
                        TimelineSubscriptionSignal::Projection(original)
                    }
                    TimelineReadResult::Projection(TimelineProjectionRead {
                        mut original,
                        policy,
                    }) => {
                        let mut window = self.window.lock();
                        let current_group = policy
                            .as_ref()
                            .and_then(|policy| policy.remapped_head.as_deref())
                            .unwrap_or(&original.update.group_id_hex);
                        if window
                            .base_query
                            .group_id_hex
                            .as_ref()
                            .is_some_and(|group| group != current_group)
                        {
                            // A lineage refresh will restore the rows under the new head.
                            continue;
                        }
                        if policy.as_ref().is_some_and(|policy| {
                            (revision.prune != 0 || policy.remapped_head.is_some())
                                && policy.hides_loaded(&original.update, &window.page)
                        }) {
                            self.deferred_signal =
                                Some(TimelineSubscriptionSignal::Projection(original));
                            TimelineSubscriptionSignal::PruneRepair
                        } else {
                            if let Some(policy) = policy {
                                policy.apply(&mut original.update, revision.prune != 0);
                            }
                            self.policy_window_size =
                                self.policy_window_size.max(window.page.messages.len());
                            let limit = window.window_limit;
                            let order = TimelineOrder::from_query(&window.base_query);
                            let TimelineWindow {
                                page,
                                pruned_upper_bound,
                                ..
                            } = &mut *window;
                            if let Some(upper) = pruned_upper_bound.as_ref() {
                                apply_projection_to_window_bounded(
                                    page,
                                    &original.update,
                                    limit,
                                    order,
                                    Some(&upper.order_key),
                                );
                            } else {
                                apply_projection_to_window(page, &original.update, limit, order);
                            }
                            window.bump_generation();
                            return Some(RuntimeTimelineMessageUpdate::Projection(*original));
                        }
                    }
                    TimelineReadResult::Refresh(_, _, kind)
                        if lineage_changed && kind != TimelineRefreshKind::Lineage =>
                    {
                        if self.priority_refresh.is_some() {
                            self.priority_refresh = Some(TimelineRefreshKind::Lineage);
                        }
                        TimelineSubscriptionSignal::LineageRefresh
                    }
                    TimelineReadResult::Refresh(_, _, kind)
                        if self.published_revision.prune != revision.prune
                            && !matches!(
                                kind,
                                TimelineRefreshKind::Prune | TimelineRefreshKind::Lineage
                            ) =>
                    {
                        self.deferred_signal = Some(kind.signal());
                        TimelineSubscriptionSignal::PruneRepair
                    }
                    TimelineReadResult::Refresh(_, _, kind)
                        if policy_changed || revised_during_read =>
                    {
                        let retry = match kind {
                            TimelineRefreshKind::Live => TimelineRefreshKind::Policy,
                            other => other,
                        };
                        if self.priority_refresh.is_some() {
                            self.priority_refresh = Some(retry);
                        }
                        retry.signal()
                    }
                    TimelineReadResult::Refresh(read, generation, kind) => {
                        let page = match read {
                            TimelineRefreshRead::Page(page) => {
                                self.window.install_refresh(page, generation, revision)
                            }
                            TimelineRefreshRead::Lineage(page, head) => {
                                let mut window = self.window.lock();
                                (window.generation == generation).then(|| {
                                    window.base_query.group_id_hex = head;
                                    window.replace_page(page, generation, revision);
                                    window.page.clone()
                                })
                            }
                            TimelineRefreshRead::Rows(rows) => {
                                let mut window = self.window.lock();
                                (window.generation == generation).then(|| {
                                    self.policy_window_size =
                                        self.policy_window_size.max(window.page.messages.len());
                                    window.revalidate_rows(rows, revision);
                                    window.page.clone()
                                })
                            }
                        };
                        if let Some(page) = page {
                            self.priority_refresh = None;
                            self.published_revision = revision;
                            return Some(RuntimeTimelineMessageUpdate::Page { page });
                        }
                        self.priority_refresh = Some(kind);
                        continue;
                    }
                    TimelineReadResult::Failed => {
                        tracing::warn!(target: "marmot_app::runtime", method = "timeline_subscription_recv", "timeline storage read failed; closing subscription");
                        self.updates.close();
                        self.closed = true;
                        return None;
                    }
                }
            } else if let Some(kind) = self.priority_refresh {
                kind.signal()
            } else if self.published_revision.lineage
                != self.window.source.policy.revision().lineage
            {
                TimelineSubscriptionSignal::LineageRefresh
            } else if self.published_revision.prune != self.window.source.policy.revision().prune {
                TimelineSubscriptionSignal::PruneRepair
            } else if let Some(signal) = self.deferred_signal.take() {
                signal
            } else {
                tokio::select! {
                    biased;
                    _ = wait_for_runtime_shutdown(&mut self.stopping) => return None,
                    changed = self.revision_changes.changed() => {
                        changed.ok()?;
                        continue;
                    }
                    signal = self.updates.recv() => signal?,
                }
            };
            self.read_policy_revision = self.block_revision();
            self.read_revision = self.window.source.policy.revision();
            // Keep the task on the subscription so canceling recv() cannot
            // drop a signal that was already removed from the queue.
            self.pending_read = Some(match signal {
                TimelineSubscriptionSignal::Projection(update) => {
                    // A block may have committed since the projection was queued.
                    let storage = self.window.source.storage.clone();
                    // Queued deltas can predate a prune even if the read does not.
                    let revision = self.read_revision;
                    let hydrate = self.window.source.hydrate_preview.clone();
                    TimelineRead::Projection(spawn_blocking(move || {
                        let storage = storage.app_storage();
                        let mut policy =
                            read_timeline_projection_policy(&storage, &update.update, revision)?;
                        if let Some(row) = policy
                            .as_mut()
                            .and_then(|policy| policy.chat_list_row.as_mut())
                        {
                            hydrate(row);
                        }
                        Ok(TimelineProjectionRead {
                            original: update,
                            policy,
                        })
                    }))
                }
                TimelineSubscriptionSignal::PruneRepair => {
                    let window = self.window.lock();
                    let generation = window.generation;
                    let query = window.base_query.clone();
                    let keys = window.loaded_row_keys();
                    let storage = self.window.source.storage.clone();
                    let task = spawn_blocking(move || {
                        Ok(TimelineRefreshRead::Rows(
                            storage
                                .app_storage()
                                .message_timeline_for_rows(query, &keys)?,
                        ))
                    });
                    TimelineRead::Refresh(task, generation, TimelineRefreshKind::Prune)
                }
                TimelineSubscriptionSignal::Refresh
                | TimelineSubscriptionSignal::PolicyRefresh
                | TimelineSubscriptionSignal::LineageRefresh => {
                    let (query_fn, mut query, mut head_query, generation, previous_size, bound) =
                        self.window.refresh_request();
                    self.policy_window_size = self.policy_window_size.max(previous_size);
                    let kind = match signal {
                        TimelineSubscriptionSignal::PolicyRefresh => TimelineRefreshKind::Policy,
                        TimelineSubscriptionSignal::LineageRefresh => TimelineRefreshKind::Lineage,
                        _ => TimelineRefreshKind::Live,
                    };
                    if kind != TimelineRefreshKind::Live {
                        // Hidden rows must not permanently shrink a loaded page.
                        query.pagination.limit = Some(self.policy_window_size);
                        head_query.pagination.limit = Some(self.policy_window_size);
                    }
                    let storage = self.window.source.storage.clone();
                    let task = spawn_blocking(move || {
                        if kind == TimelineRefreshKind::Lineage {
                            let head = head_query
                                .group_id_hex
                                .as_deref()
                                .map(|group| {
                                    storage.app_storage().resolve_reinit_lineage_head_hex(group)
                                })
                                .transpose()?;
                            head_query.group_id_hex.clone_from(&head);
                            return Ok(TimelineRefreshRead::Lineage(query_fn(head_query)?, head));
                        }
                        let page = if let Some(bound) = bound {
                            let (class, primary, phase, at, seq, id, _) =
                                borrow_timeline_order_key(&bound.order_key);
                            storage.app_storage().message_timeline_through(
                                query,
                                &bound.group_id_hex,
                                bound.lineage_hop_index,
                                bound.wall_at,
                                (class, primary, phase, at, seq, id),
                            )?
                        } else {
                            query_timeline_page_with_cursor_refresh(query_fn, query, head_query)?.0
                        };
                        Ok(TimelineRefreshRead::Page(page))
                    });
                    TimelineRead::Refresh(task, generation, kind)
                }
            });
        }
    }
}

fn timeline_record_order_key(
    message: &TimelineMessageRecord,
    order: TimelineOrder,
) -> (u8, u64, u8, u64, u64, &str, &str) {
    if matches!(order, TimelineOrder::GroupCanonical) {
        let (class, primary, phase, at, seq, id) = message.canonical_order_key();
        (class, primary, phase, at, seq, id, "")
    } else {
        (
            0,
            message.timeline_at,
            0,
            0,
            0,
            &message.message_id_hex,
            if matches!(order, TimelineOrder::SearchWallClock) {
                &message.group_id_hex
            } else {
                ""
            },
        )
    }
}

pub(crate) type OwnedTimelineOrderKey = (u8, u64, u8, u64, u64, String, String);

#[derive(Clone)]
pub(crate) struct PrunedTimelineBoundary {
    order_key: OwnedTimelineOrderKey,
    wall_at: u64,
    group_id_hex: String,
    lineage_hop_index: u32,
}

fn own_timeline_order_key(
    row: &TimelineMessageRecord,
    order: TimelineOrder,
) -> OwnedTimelineOrderKey {
    let (class, primary, phase, at, seq, id, group) = timeline_record_order_key(row, order);
    (
        class,
        primary,
        phase,
        at,
        seq,
        id.to_owned(),
        group.to_owned(),
    )
}

fn borrow_timeline_order_key(key: &OwnedTimelineOrderKey) -> (u8, u64, u8, u64, u64, &str, &str) {
    (
        key.0,
        key.1,
        key.2,
        key.3,
        key.4,
        key.5.as_str(),
        key.6.as_str(),
    )
}

/// Sort a timeline by the same group-canonical or global wall-clock order used
/// by its storage query.
fn sort_timeline_records(messages: &mut [TimelineMessageRecord], order: TimelineOrder) {
    messages.sort_by(|left, right| {
        timeline_record_order_key(left, order).cmp(&timeline_record_order_key(right, order))
    });
}

/// Merge a freshly-queried page into `window` on the given edge, then enforce
/// the cap from the opposite edge. The single piece of windowing logic shared
/// by both pagination directions.
pub(crate) fn merge_timeline_window_with_order(
    window: &mut TimelinePage,
    incoming: TimelinePage,
    edge: TimelineWindowEdge,
    limit: usize,
    order: TimelineOrder,
) {
    let mut messages = std::mem::take(&mut window.messages);
    for message in incoming.messages {
        upsert_window_message(&mut messages, message);
    }
    sort_timeline_records(&mut messages, order);
    match edge {
        TimelineWindowEdge::Older => {
            // The older side now reflects whatever the store reported. The
            // newer side is unchanged unless the cap forces dropping the newest
            // rows, in which case a gap to the head opens.
            window.has_more_before = incoming.has_more_before;
            if messages.len() > limit {
                messages.truncate(limit);
                window.has_more_after = true;
            }
        }
        TimelineWindowEdge::Newer => {
            window.has_more_after = incoming.has_more_after;
            if messages.len() > limit {
                let overflow = messages.len() - limit;
                messages.drain(0..overflow);
                window.has_more_before = true;
            }
        }
    }
    window.messages = messages;
}

/// Apply a live projection delta to the window, honoring head-anchoring and the
/// cap. Edits/removes to already-loaded messages always apply; brand-new
/// messages append only when the window is anchored to the head (or fall at or
/// below the newest message of a detached window). A new head message arriving
/// while the window is scrolled back is dropped so the window stays put — the
/// client re-anchors via [`RuntimeTimelineMessagesSubscription::paginate_forwards`].
pub(crate) fn apply_projection_to_window(
    window: &mut TimelinePage,
    update: &AppProjectionUpdate,
    limit: usize,
    order: TimelineOrder,
) {
    apply_projection_to_window_bounded(window, update, limit, order, None);
}

fn apply_projection_to_window_bounded(
    window: &mut TimelinePage,
    update: &AppProjectionUpdate,
    limit: usize,
    order: TimelineOrder,
    upper: Option<&OwnedTimelineOrderKey>,
) {
    let anchored = !window.has_more_after;
    // A detached window must suppress anything sorting strictly after its
    // query-order upper bound. Own only the ids so delta application can
    // mutate the window without cloning the newest record's payload.
    let current_upper = if !anchored && upper.is_none() {
        window
            .messages
            .last()
            .map(|row| own_timeline_order_key(row, order))
    } else {
        None
    };
    let newest_order = upper.or(current_upper.as_ref());
    if update.timeline_changes.is_empty() {
        for message in &update.timeline_messages {
            insert_live_message(
                &mut window.messages,
                message.clone(),
                anchored,
                newest_order,
                order,
            );
        }
    } else {
        for change in &update.timeline_changes {
            match change {
                TimelineMessageChange::Upsert { message, .. } => {
                    insert_live_message(
                        &mut window.messages,
                        (**message).clone(),
                        anchored,
                        newest_order,
                        order,
                    );
                }
                TimelineMessageChange::Remove { message_id_hex, .. } => {
                    window.messages.retain(|message| {
                        message.group_id_hex != update.group_id_hex
                            || &message.message_id_hex != message_id_hex
                    });
                }
            }
        }
    }
    sort_timeline_records(&mut window.messages, order);
    // Live growth only ever adds at or below the head, so trim the oldest rows
    // on overflow; the head boundary (`has_more_after`) is preserved.
    if window.messages.len() > limit {
        let overflow = window.messages.len() - limit;
        window.messages.drain(0..overflow);
        window.has_more_before = true;
    }
}

/// Apply one live upsert. Existing messages are replaced in place (edits,
/// reactions, delivery-state changes). A brand-new message is appended only when
/// the window is anchored to the head, or when it sorts at or below the detached
/// window's newest message in that query's canonical or wall-clock order.
/// `newest_order` is `None` only for an empty window, where a detached window has
/// nothing in range and therefore suppresses (an anchored empty window still
/// appends, as the head).
fn insert_live_message(
    messages: &mut Vec<TimelineMessageRecord>,
    message: TimelineMessageRecord,
    anchored: bool,
    newest_order: Option<&OwnedTimelineOrderKey>,
    order: TimelineOrder,
) {
    if let Some(existing) = messages
        .iter_mut()
        .find(|existing| timeline_row_key(existing) == timeline_row_key(&message))
    {
        *existing = message;
        return;
    }
    let within_window = newest_order.is_some_and(|newest| {
        timeline_record_order_key(&message, order) <= borrow_timeline_order_key(newest)
    });
    if anchored || within_window {
        messages.push(message);
    }
}

/// Insert or replace a message by id, preserving any others. Used when merging
/// store pages, where dedup matters but ordering is fixed up afterwards.
fn upsert_window_message(
    messages: &mut Vec<TimelineMessageRecord>,
    message: TimelineMessageRecord,
) {
    if let Some(existing) = messages
        .iter_mut()
        .find(|existing| timeline_row_key(existing) == timeline_row_key(&message))
    {
        *existing = message;
    } else {
        messages.push(message);
    }
}
pub struct RuntimeChatsSubscription {
    pub snapshot: Vec<AppGroupRecord>,
    updates: mpsc::Receiver<AppGroupRecord>,
    stopping: watch::Receiver<bool>,
}

impl RuntimeChatsSubscription {
    pub async fn recv(&mut self) -> Option<AppGroupRecord> {
        tokio::select! {
            update = self.updates.recv() => update,
            _ = wait_for_runtime_shutdown(&mut self.stopping) => None,
        }
    }
}

pub struct RuntimeChatListSubscription {
    pub snapshot: Vec<ChatListRow>,
    updates: mpsc::Receiver<RuntimeChatListUpdate>,
    stopping: watch::Receiver<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeChatListUpdate {
    Row {
        trigger: ChatListUpdateTrigger,
        row: Box<ChatListRow>,
    },
    RemoveRow {
        trigger: ChatListUpdateTrigger,
        group_id_hex: String,
    },
    /// Full replacement for this subscription's visible chat list.
    ///
    /// Consumers must atomically replace their locally held rows with `rows`;
    /// any previously held row absent from this value has left the subscribed
    /// list and must be removed.
    Snapshot {
        trigger: ChatListUpdateTrigger,
        rows: Vec<ChatListRow>,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChatListUpdateTrigger {
    NewGroup,
    NewLastMessage,
    LastMessageDeleted,
    ArchiveChanged,
    PendingConfirmationChanged,
    MembershipChanged,
    UnreadChanged,
    ManualUnreadChanged,
    MuteChanged,
    ConversationKindChanged,
    LatestMessageDeliveryChanged,
    PinOrderChanged,
    #[default]
    SnapshotRefresh,
    Removed,
    /// Effective selected-message content changed without new activity.
    LastMessageContentChanged,
}

impl ChatListUpdateTrigger {
    pub(crate) fn from_timeline_changes(
        changes: &[TimelineMessageChange],
        projects_group_system_activity: bool,
    ) -> Self {
        if changes.iter().any(|change| {
            matches!(
                change,
                TimelineMessageChange::Upsert {
                    trigger: TimelineUpdateTrigger::DeliveryOrSendStateChanged,
                    ..
                }
            )
        }) {
            return Self::LatestMessageDeliveryChanged;
        }
        if changes.iter().any(|change| {
            matches!(
                change,
                TimelineMessageChange::Upsert {
                    trigger: TimelineUpdateTrigger::MessageDeleted,
                    ..
                }
            )
        }) {
            return Self::LastMessageDeleted;
        }
        if changes
            .iter()
            .any(|change| change_advances_chat_list(change, projects_group_system_activity))
        {
            return Self::NewLastMessage;
        }
        Self::SnapshotRefresh
    }
}

fn change_advances_chat_list(
    change: &TimelineMessageChange,
    projects_group_system_activity: bool,
) -> bool {
    match change {
        TimelineMessageChange::Upsert {
            trigger: TimelineUpdateTrigger::NewMessage,
            ..
        } => true,
        TimelineMessageChange::Upsert {
            trigger: TimelineUpdateTrigger::GroupSystem,
            message,
        } => {
            projects_group_system_activity
                && message.tags.iter().any(|tag| {
                    tag.first()
                        .is_some_and(|name| name == GROUP_SYSTEM_TYPE_TAG)
                        && tag.get(1).is_some_and(|system_type| {
                            matches!(
                                system_type.as_str(),
                                GROUP_SYSTEM_TYPE_MEMBER_ADDED
                                    | GROUP_SYSTEM_TYPE_MEMBER_REMOVED
                                    | GROUP_SYSTEM_TYPE_MEMBER_LEFT
                                    | GROUP_SYSTEM_TYPE_ADMIN_ADDED
                                    | GROUP_SYSTEM_TYPE_ADMIN_REMOVED
                            )
                        })
                })
        }
        _ => false,
    }
}

impl RuntimeChatListSubscription {
    /// Used only when the caller will replace its entire list from current storage.
    /// Drain the queue as it stood at entry, so continuous producers cannot starve the read.
    pub(super) fn discard_pending_invalidations(&mut self) {
        for _ in 0..self.updates.len() {
            if self.updates.try_recv().is_err() {
                break;
            }
        }
    }

    pub async fn recv(&mut self) -> Option<RuntimeChatListUpdate> {
        tokio::select! {
            update = self.updates.recv() => update,
            _ = wait_for_runtime_shutdown(&mut self.stopping) => None,
        }
    }
}

pub struct RuntimeGroupStateSubscription {
    pub snapshot: AppGroupRecord,
    updates: mpsc::Receiver<AppGroupRecord>,
    stopping: watch::Receiver<bool>,
}

impl RuntimeGroupStateSubscription {
    pub async fn recv(&mut self) -> Option<AppGroupRecord> {
        tokio::select! {
            update = self.updates.recv() => update,
            _ = wait_for_runtime_shutdown(&mut self.stopping) => None,
        }
    }
}

pub struct RuntimeNotificationsSubscription {
    updates: mpsc::Receiver<crate::NotificationSubscriptionEvent>,
    stopping: watch::Receiver<bool>,
}

impl RuntimeNotificationsSubscription {
    /// Await the next resolved local-notification candidate, skipping
    /// catch-up drain markers for callers that only consume notifications.
    pub async fn recv(&mut self) -> Option<NotificationUpdate> {
        loop {
            match self.recv_event().await? {
                crate::NotificationSubscriptionEvent::Notification(update) => return Some(*update),
                crate::NotificationSubscriptionEvent::DrainedThrough { .. } => continue,
            }
        }
    }

    /// Await the next notification stream event. Open the subscription with
    /// [`MarmotAppRuntime::subscribe_notification_events`] and read it
    /// exclusively with this method to receive catch-up drain markers.
    pub async fn recv_event(&mut self) -> Option<crate::NotificationSubscriptionEvent> {
        tokio::select! {
            update = self.updates.recv() => update,
            _ = wait_for_runtime_shutdown(&mut self.stopping) => None,
        }
    }
}

pub struct RuntimeEventsSubscription {
    pub(crate) events: broadcast::Receiver<MarmotAppEvent>,
    pub(crate) stopping: watch::Receiver<bool>,
}

impl RuntimeEventsSubscription {
    pub async fn recv(&mut self) -> Option<MarmotAppEvent> {
        loop {
            tokio::select! {
                event = self.events.recv() => {
                    match event {
                        Ok(event) => return Some(event),
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
                _ = wait_for_runtime_shutdown(&mut self.stopping) => return None,
            }
        }
    }
}

impl MarmotAppRuntime {
    pub async fn subscribe_messages(
        &self,
        account_ref: &str,
        query: AppMessageQuery,
    ) -> Result<RuntimeMessagesSubscription, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let account_id_hex = account.account_id_hex.clone();
        let mut group_id_hex = query.group_id_hex.clone();
        let kinds = query.kinds.clone();
        let account_label = account.label.clone();
        let app = self.accounts.app.clone();
        let mut events = self.events.subscribe();
        let open_permit = self
            .shared
            .lifecycle()
            .begin_account_open(&account_id_hex)?;
        if self.accounts.account_is_tearing_down(&account_id_hex) {
            return Err(AppError::AccountHome(
                marmot_account::AccountHomeError::UnknownAccount(account_label),
            ));
        }
        let mut stopping = self.shared.lifecycle().subscribe_shutdown();
        // Lag recovery must NOT inherit the caller's initial-replay `limit`.
        // That limit caps the *initial* snapshot to the latest N rows; reusing
        // it here would reload only the latest N stored rows on lag, so a slow
        // subscriber with e.g. `limit: Some(1)` could still permanently lose
        // any messages between the last delivered id and that latest row. The
        // live path delivers every post-subscription message, so recovery must
        // reload the full group history (keeping the group filter) and rely on
        // `seen_message_ids` to dedupe what was already delivered. See #180.
        let mut recovery_query = messages_recovery_query(&query);
        let mut snapshot_query = query;
        // Opening the store may derive its key and migrate it: never on an
        // async worker (mdk#3805). Hold the open permit inside the blocking
        // task until both handle publication and initial snapshot finish so
        // concurrent removal drains this open before evicting caches.
        let app_for_init = app.clone();
        let account_label_for_init = account_label.clone();
        let mut last_lineage_gen = app
            .inner
            .reinit_lineage_generation
            .load(std::sync::atomic::Ordering::Acquire);
        let (subscription_policy_storage, snapshot, resolved_group_hex) =
            blocking_app_task(move || {
                let _permit = open_permit;
                let storage = app_for_init.account_storage(&account_label_for_init)?;
                let resolved_hex = if let Some(hex) = &snapshot_query.group_id_hex {
                    let head = app_for_init
                        .resolve_reinit_lineage_head_hex(&account_label_for_init, hex)?;
                    snapshot_query.group_id_hex = Some(head.clone());
                    Some(head)
                } else {
                    None
                };
                let snapshot =
                    app_for_init.messages_with_query(&account_label_for_init, snapshot_query)?;
                Ok((storage, snapshot, resolved_hex))
            })
            .await?;
        if let Some(resolved_hex) = resolved_group_hex {
            group_id_hex = Some(resolved_hex.clone());
            recovery_query.group_id_hex = Some(resolved_hex);
        }
        let mut seen_message_ids = MessageSubscriptionSeenIds::from_ids(
            snapshot
                .iter()
                .map(|message| message.message_id_hex.clone()),
            MESSAGE_SUBSCRIPTION_SEEN_ID_LIMIT,
        );
        // Pre-subscription watermark for lag recovery. `seen_message_ids` is a
        // BOUNDED LRU seeded only from the (possibly `limit`-capped) snapshot,
        // so it cannot, on its own, distinguish "older pre-subscription history
        // the caller never asked for" from "a genuinely new post-subscription
        // message". Without a watermark, the first broadcast lag re-reads the
        // full group history (recovery drops `limit`, see #180) and re-emits
        // every older row that isn't in the limited seen-set — so a mobile
        // caller using `limit: Some(25)` to avoid full-history replay gets the
        // entire back-history dumped as "live" updates on first lag.
        //
        // The store returns rows ascending by `(recorded_at, message_id_hex)`,
        // and a limited snapshot is the latest N of that order, so the snapshot's
        // last row is the newest message that existed at subscription time. Any
        // recovery row at or below this key is pre-existing history and must be
        // suppressed; only strictly-newer rows are genuinely missed live
        // messages worth re-emitting (still deduped via `seen_message_ids`).
        // `None` (empty snapshot) means no pre-existing history, so recovery
        // emits everything as before.
        let recovery_watermark: Option<AppEventReplayCursor> =
            snapshot.last().map(|message| AppEventReplayCursor {
                recorded_at: message.recorded_at,
                message_id_hex: message.message_id_hex.clone(),
                insert_order: message.insert_order,
            });
        let (updates_tx, updates_rx) = mpsc::channel(APP_RUNTIME_SUBSCRIPTION_BUFFER);
        tokio::spawn(async move {
            loop {
                let event = tokio::select! {
                    biased;
                    _ = wait_for_runtime_shutdown(&mut stopping) => return,
                    _ = updates_tx.closed() => return,
                    event = events.recv() => event,
                };
                let event = match event {
                    Ok(event) => event,
                    // On lag the receiver permanently lost any messages that
                    // overflowed the broadcast ring buffer. Re-read the message
                    // snapshot and re-emit anything we have not delivered yet,
                    // matching `subscribe_timeline_messages` / `subscribe_chat_list`,
                    // so a slow consumer cannot silently drop messages.
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let app_for_lookup = app.clone();
                        let account_label_for_lookup = account_label.clone();
                        let account_id_for_lookup = account_id_hex.clone();
                        let mut query_for_lookup = recovery_query.clone();
                        let current_gen = app
                            .inner
                            .reinit_lineage_generation
                            .load(std::sync::atomic::Ordering::Acquire);
                        let refresh_group_hex = group_id_hex.clone();
                        let (resolved_head, updates) = match blocking_app_task(move || {
                            let resolved = if let Some(wanted) = &refresh_group_hex {
                                let head = app_for_lookup.resolve_reinit_lineage_head_hex(
                                    &account_label_for_lookup,
                                    wanted,
                                )?;
                                query_for_lookup.group_id_hex = Some(head.clone());
                                Some(head)
                            } else {
                                None
                            };
                            let updates = messages_recovery_updates(
                                &app_for_lookup,
                                &account_id_for_lookup,
                                &account_label_for_lookup,
                                query_for_lookup,
                            )?;
                            Ok((resolved, updates))
                        })
                        .await
                        {
                            Ok(result) => result,
                            Err(_) => continue,
                        };
                        last_lineage_gen = current_gen;
                        if let Some(head) = resolved_head {
                            group_id_hex = Some(head.clone());
                            recovery_query.group_id_hex = Some(head);
                        }
                        for (row_cursor, update) in updates {
                            let message = update.message();
                            // Suppress pre-existing history at or below the
                            // subscription watermark. Recovery reloads the full
                            // group history (no `limit`), so without this a
                            // limited subscriber would receive every older row
                            // as a bogus "live" update on the first lag. Only
                            // messages strictly newer than the watermark are
                            // genuinely-missed live messages. The watermark and
                            // `row_cursor` are the SAME `AppEventReplayCursor` the
                            // recovery query ordered by, so the cut is exact.
                            if recovery_row_is_pre_subscription(
                                recovery_watermark.as_ref(),
                                &row_cursor,
                            ) {
                                continue;
                            }
                            let message_id = message.message_id_hex.clone();
                            if !seen_message_ids.should_emit(message_id) {
                                continue;
                            }
                            if updates_tx.send(update).await.is_err() {
                                return;
                            }
                        }
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                };
                if let MarmotAppEvent::ProjectionUpdated(proj) = &event
                    && proj.account_id_hex == account_id_hex
                    && proj.update.chat_list_trigger == ChatListUpdateTrigger::Removed
                    && let Some(ref mut wanted_hex) = group_id_hex
                    && proj.update.group_id_hex == *wanted_hex
                {
                    let current_gen = app
                        .inner
                        .reinit_lineage_generation
                        .load(std::sync::atomic::Ordering::Acquire);
                    let app_for_lookup = app.clone();
                    let label_for_lookup = account_label.clone();
                    let wanted_for_lookup = wanted_hex.clone();
                    if let Ok(resolved) = blocking_app_task(move || {
                        app_for_lookup
                            .resolve_reinit_lineage_head_hex(&label_for_lookup, &wanted_for_lookup)
                    })
                    .await
                    {
                        last_lineage_gen = current_gen;
                        if resolved != *wanted_hex {
                            *wanted_hex = resolved.clone();
                            recovery_query.group_id_hex = Some(resolved);
                        }
                    }
                    continue;
                }
                let Some(update) = runtime_message_update_from_event(event) else {
                    continue;
                };
                if update.account_id_hex() != account_id_hex {
                    continue;
                }
                let message = update.message();
                // The consumer owns the current-policy check, including buffered
                // payloads. Do not discard updates here on storage errors.
                if let Some(ref mut wanted_hex) = group_id_hex {
                    let msg_hex = hex::encode(message.group_id.as_slice());
                    if msg_hex != *wanted_hex {
                        let current_gen = app
                            .inner
                            .reinit_lineage_generation
                            .load(std::sync::atomic::Ordering::Acquire);
                        if current_gen != last_lineage_gen {
                            let app_for_lookup = app.clone();
                            let label_for_lookup = account_label.clone();
                            let wanted_for_lookup = wanted_hex.clone();
                            if let Ok(resolved) = blocking_app_task(move || {
                                app_for_lookup.resolve_reinit_lineage_head_hex(
                                    &label_for_lookup,
                                    &wanted_for_lookup,
                                )
                            })
                            .await
                            {
                                last_lineage_gen = current_gen;
                                if resolved != *wanted_hex {
                                    *wanted_hex = resolved.clone();
                                    recovery_query.group_id_hex = Some(resolved);
                                }
                            }
                        }
                        if msg_hex != *wanted_hex {
                            continue;
                        }
                    }
                }
                // The live broadcast path applies the caller's kind filter
                // itself; the lag-recovery path applies it through the
                // recovery query's SQL. Both must agree, or a kind-filtered
                // subscriber would receive every live kind.
                if !message_kind_filter_allows(kinds.as_deref(), message.kind) {
                    continue;
                }
                let message_id = message.message_id_hex.clone();
                if !seen_message_ids.should_emit(message_id) {
                    continue;
                }
                if updates_tx.send(update).await.is_err() {
                    return;
                }
            }
        });
        Ok(RuntimeMessagesSubscription {
            policy_storage: subscription_policy_storage,
            snapshot,
            updates: updates_rx,
            stopping: self.shared.lifecycle().subscribe_shutdown(),
        })
    }

    pub async fn subscribe_timeline_messages(
        &self,
        account_ref: &str,
        query: TimelineMessageQuery,
    ) -> Result<RuntimeTimelineMessagesSubscription, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let account_id_hex = account.account_id_hex.clone();
        let account_label = account.label.clone();
        let mut group_id_hex = query.group_id_hex.clone();
        let app = self.accounts.app.clone();
        let policy = app.timeline_read_policy(&account_label);
        let policy_for_init = policy.clone();
        let mut events = self.events.subscribe();
        let mut block_changes = app.inner.block_list_updates.subscribe();
        let subscription_block_changes = block_changes.clone();
        let open_permit = self
            .shared
            .lifecycle()
            .begin_account_open(&account_id_hex)?;
        if self.accounts.account_is_tearing_down(&account_id_hex) {
            return Err(AppError::AccountHome(
                marmot_account::AccountHomeError::UnknownAccount(account_label),
            ));
        }
        let mut stopping = self.shared.lifecycle().subscribe_shutdown();
        let mut snapshot_query = query.clone();
        let app_for_init = app.clone();
        let account_label_for_init = account_label.clone();
        let mut last_lineage_gen = app
            .inner
            .reinit_lineage_generation
            .load(std::sync::atomic::Ordering::Acquire);
        let (
            policy_storage,
            policy_store_epoch,
            mut policy_revision,
            snapshot_revision,
            snapshot,
            resolved_group_hex,
        ) = blocking_app_task(move || {
            let _permit = open_permit;
            let _pruning = policy_for_init.pin_before_pruning();
            let snapshot_revision = policy_for_init.revision();
            let storage = app_for_init.account_storage(&account_label_for_init)?;
            let resolved_hex = if let Some(hex) = &snapshot_query.group_id_hex {
                let head =
                    app_for_init.resolve_reinit_lineage_head_hex(&account_label_for_init, hex)?;
                snapshot_query.group_id_hex = Some(head.clone());
                Some(head)
            } else {
                None
            };
            let revision = storage.app_storage().block_list_revision()?;
            let store_epoch = storage
                .app_storage()
                .chat_presentation_version()?
                .store_epoch;
            let _span = tracing::debug_span!(
                target: "marmot_app::runtime",
                "timeline_subscription_snapshot",
                method = "subscribe_timeline_messages"
            )
            .entered();
            let snapshot = app_for_init
                .timeline_messages_with_query(&account_label_for_init, snapshot_query)?;
            Ok((
                storage,
                store_epoch,
                revision,
                snapshot_revision,
                snapshot,
                resolved_hex,
            ))
        })
        .await?;
        // Preserve durable filters and ordering; each window read sets its own cursor.
        let mut base_query = query.clone();
        if let Some(resolved_hex) = resolved_group_hex {
            group_id_hex = Some(resolved_hex.clone());
            base_query.group_id_hex = Some(resolved_hex);
        }
        base_query.pagination = TimelinePagination::default();
        base_query.cursor_group_id = None;
        // Deltas are applicable iff the base query is an unfiltered, unpaginated
        // tail. Search-scoped windows cannot be reconstructed from a projection
        // delta, so they trigger a window refresh instead.
        let deltas_applicable = timeline_query_can_apply_projection_delta(&base_query);
        // The snapshot initialized this store. A detached read must not reopen
        // the label after account removal has evicted the original handle.
        let timeline_storage = policy_storage.clone();
        let query_fn: Arc<TimelineQueryFn> =
            Arc::new(move |query| Ok(timeline_storage.app_storage().message_timeline(query)?));
        let policy_window_size = snapshot
            .messages
            .len()
            .max(query.pagination.limit.unwrap_or(50))
            .min(TIMELINE_WINDOW_LIMIT);
        let revision_changes = policy.subscribe();
        let preview_app = app.clone();
        let window = TimelineWindowHandle {
            inner: Arc::new(StdMutex::new(TimelineWindow {
                query: query_fn,
                base_query,
                page: snapshot,
                window_limit: TIMELINE_WINDOW_LIMIT,
                generation: 0,
                revision: snapshot_revision,
                pruned_upper_bound: None,
            })),
            source: Arc::new(TimelineWindowSource {
                storages: app.inner.account_storages.clone(),
                label: account_label,
                storage: policy_storage.clone(),
                policy,
                hydrate_preview: Arc::new(move |row| preview_app.hydrate_chat_list_row(Some(row))),
                turn: RwLock::new(()),
            }),
        };
        let (updates_tx, updates_rx) = mpsc::channel(APP_RUNTIME_SUBSCRIPTION_BUFFER);
        tokio::spawn(async move {
            enum TimelineWake {
                Event(Box<Result<MarmotAppEvent, broadcast::error::RecvError>>),
                BlockListChanged(Result<(), watch::error::RecvError>),
            }
            loop {
                let wake = tokio::select! {
                    biased;
                    _ = wait_for_runtime_shutdown(&mut stopping) => return,
                    _ = updates_tx.closed() => return,
                    wake = async {
                        tokio::select! {
                            event = events.recv() => TimelineWake::Event(Box::new(event)),
                            changed = block_changes.changed() => TimelineWake::BlockListChanged(changed),
                        }
                    } => wake,
                };
                let event = match wake {
                    TimelineWake::Event(event) => match *event {
                        Ok(event) => Some(event),
                        Err(broadcast::error::RecvError::Lagged(_)) => None,
                        Err(broadcast::error::RecvError::Closed) => return,
                    },
                    TimelineWake::BlockListChanged(changed) => {
                        if changed.is_err() {
                            return;
                        }
                        let storage = policy_storage.clone();
                        let Ok(revision) = blocking_app_task(move || {
                            Ok(storage.app_storage().block_list_revision()?)
                        })
                        .await
                        else {
                            return;
                        };
                        if revision != policy_revision {
                            policy_revision = revision;
                            if updates_tx
                                .send(TimelineSubscriptionSignal::PolicyRefresh)
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        continue;
                    }
                };
                let Some(event) = event else {
                    let mut refresh = TimelineSubscriptionSignal::Refresh;
                    if let Some(ref mut wanted) = group_id_hex {
                        let current_gen = app
                            .inner
                            .reinit_lineage_generation
                            .load(std::sync::atomic::Ordering::Acquire);
                        let storage = policy_storage.clone();
                        let wanted_for_lookup = wanted.clone();
                        if let Ok(new_head) = blocking_app_task(move || {
                            Ok(storage
                                .app_storage()
                                .resolve_reinit_lineage_head_hex(&wanted_for_lookup)?)
                        })
                        .await
                        {
                            last_lineage_gen = current_gen;
                            if new_head != *wanted {
                                *wanted = new_head;
                                refresh = TimelineSubscriptionSignal::LineageRefresh;
                            }
                        }
                    }
                    // We may have missed projections; ask the subscription to
                    // re-materialize its current window (head or scrolled-back).
                    if updates_tx.send(refresh).await.is_err() {
                        return;
                    }
                    continue;
                };
                let Some(update) = projection_update_from_event(&event) else {
                    continue;
                };
                if update.account_id_hex == account_id_hex
                    && let Some(ref mut wanted) = group_id_hex
                {
                    let current_gen = app
                        .inner
                        .reinit_lineage_generation
                        .load(std::sync::atomic::Ordering::Acquire);
                    let removed_wanted = update.update.chat_list_trigger
                        == ChatListUpdateTrigger::Removed
                        && update.update.group_id_hex == *wanted;
                    if removed_wanted || current_gen != last_lineage_gen {
                        let storage = policy_storage.clone();
                        let wanted_for_lookup = wanted.clone();
                        if let Ok(new_head) = blocking_app_task(move || {
                            Ok(storage
                                .app_storage()
                                .resolve_reinit_lineage_head_hex(&wanted_for_lookup)?)
                        })
                        .await
                        {
                            last_lineage_gen = current_gen;
                            if new_head != *wanted {
                                *wanted = new_head;
                                // Only the fenced refresh may change the window's route.
                                if updates_tx
                                    .send(TimelineSubscriptionSignal::LineageRefresh)
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                        }
                    }
                }
                if update.account_id_hex == account_id_hex
                    && group_id_hex
                        .as_deref()
                        .is_none_or(|wanted| update.update.group_id_hex == wanted)
                    && update.update.chat_list_trigger == ChatListUpdateTrigger::SnapshotRefresh
                    && update.update.timeline_messages.is_empty()
                    && update.update.timeline_changes.is_empty()
                {
                    if updates_tx
                        .send(TimelineSubscriptionSignal::Refresh)
                        .await
                        .is_err()
                    {
                        return;
                    }
                    continue;
                }
                if !projection_update_matches_query(
                    update,
                    &account_id_hex,
                    group_id_hex.as_deref(),
                ) {
                    continue;
                }
                let signal = if deltas_applicable {
                    TimelineSubscriptionSignal::Projection(Box::new(update.clone()))
                } else {
                    TimelineSubscriptionSignal::Refresh
                };
                if updates_tx.send(signal).await.is_err() {
                    return;
                }
            }
        });
        Ok(RuntimeTimelineMessagesSubscription {
            policy_window_size,
            window,
            updates: updates_rx,
            stopping: self.shared.lifecycle().subscribe_shutdown(),
            block_changes: subscription_block_changes,
            policy_store_epoch,
            read_policy_revision: 0,
            read_revision: snapshot_revision,
            pending_read: None,
            priority_refresh: None,
            revision_changes,
            published_revision: snapshot_revision,
            deferred_signal: None,
            closed: false,
        })
    }

    pub async fn subscribe_chats(
        &self,
        account_ref: &str,
        include_archived: bool,
    ) -> Result<RuntimeChatsSubscription, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let account_id_hex = account.account_id_hex.clone();
        let account_label = account.label.clone();
        let app = self.accounts.app.clone();
        let mut events = self.events.subscribe();
        let mut block_changes = app.inner.block_list_updates.subscribe();
        let mut stopping = self.shared.lifecycle().subscribe_shutdown();
        let app_for_snapshot = app.clone();
        let account_label_for_snapshot = account_label.clone();
        let snapshot = blocking_app_task(move || {
            app_for_snapshot.listed_groups(&account_label_for_snapshot, include_archived)
        })
        .await?;
        let mut group_records = snapshot
            .iter()
            .map(|group| (group.group_id_hex.clone(), group.clone()))
            .collect::<HashMap<_, _>>();
        let (updates_tx, updates_rx) = mpsc::channel(APP_RUNTIME_SUBSCRIPTION_BUFFER);
        tokio::spawn(async move {
            loop {
                let event = tokio::select! {
                    biased;
                    _ = wait_for_runtime_shutdown(&mut stopping) => return,
                    _ = updates_tx.closed() => return,
                    event = async { tokio::select! {
                        event = events.recv() => event,
                        changed = block_changes.changed() => {
                            if changed.is_err() {
                                Err(broadcast::error::RecvError::Closed)
                            } else {
                                Err(broadcast::error::RecvError::Lagged(0))
                            }
                        }
                    }} => match event {
                        Ok(event) => event,
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let app_for_lookup = app.clone();
                            let account_label_for_lookup = account_label.clone();
                            let prior_groups = group_records.values().cloned().collect::<Vec<_>>();
                            let recovered = match blocking_app_task(move || {
                                let groups = app_for_lookup.listed_groups(&account_label_for_lookup, include_archived)?;
                                let visible_group_ids = groups
                                    .iter()
                                    .map(|group| group.group_id_hex.clone())
                                    .collect::<HashSet<_>>();
                                let mut removed_records = Vec::new();
                                for mut prior_group in prior_groups {
                                    if visible_group_ids.contains(&prior_group.group_id_hex) {
                                        continue;
                                    }
                                    let current = app_for_lookup.group(
                                        &account_label_for_lookup,
                                        &prior_group.group_id_hex,
                                    )?;
                                    if let Some(current) = &current
                                        && current.group_id_hex != prior_group.group_id_hex
                                    {
                                        // Matching live eviction: emit retired predecessor record
                                        // even if the successor head is hidden (e.g., archived
                                        // while `include_archived = false`).
                                        prior_group.reinitialized = true;
                                        prior_group.archived = true;
                                        removed_records.push(prior_group);
                                        continue;
                                    }
                                    removed_records.push(removed_chat_record(prior_group, current));
                                }
                                Ok((groups, removed_records))
                            })
                            .await
                            {
                                Ok(recovered) => recovered,
                                Err(_) => continue,
                            };
                            if !reconcile_chats_snapshot(
                                &updates_tx,
                                &mut group_records,
                                recovered.0,
                                recovered.1,
                            )
                            .await
                            {
                                return;
                            }
                            continue;
                        }
                        Err(broadcast::error::RecvError::Closed) => return,
                    },
                };
                let group_id_hex = match &event {
                    MarmotAppEvent::ProjectionUpdated(update)
                        if update.account_id_hex == account_id_hex
                            && update.update.chat_list_trigger
                                == ChatListUpdateTrigger::Removed =>
                    {
                        update.update.group_id_hex.clone()
                    }
                    _ => {
                        let Some((event_account_id_hex, group_id)) =
                            runtime_group_event_route(&event)
                        else {
                            continue;
                        };
                        if event_account_id_hex != account_id_hex {
                            continue;
                        }
                        hex::encode(group_id.as_slice())
                    }
                };
                let app_for_lookup = app.clone();
                let account_label_for_lookup = account_label.clone();
                let group_id_hex_for_lookup = group_id_hex.clone();
                if runtime_shutdown_requested(&stopping) {
                    return;
                }
                let (group, chain) = match blocking_app_task(move || {
                    let group = app_for_lookup
                        .group(&account_label_for_lookup, &group_id_hex_for_lookup)?;
                    let chain = app_for_lookup
                        .account_storage(&account_label_for_lookup)?
                        .app_storage()
                        .reinit_lineage_chain_hex(&group_id_hex_for_lookup)?;
                    if let Some(group) = &group
                        && group.pending_confirmation
                        && let Some(inviter) = &group.welcomer_account_id_hex
                        && app_for_lookup
                            .account_storage(&account_label_for_lookup)?
                            .app_storage()
                            .is_user_blocked(inviter)?
                    {
                        return Ok((None, chain));
                    }
                    Ok((group, chain))
                })
                .await
                {
                    Ok((Some(group), chain)) => (group, chain),
                    Ok((None, _)) => {
                        if let Some(prior_group) = group_records.remove(&group_id_hex) {
                            let tombstone = removed_chat_record(prior_group, None);
                            if updates_tx.send(tombstone).await.is_err() {
                                return;
                            }
                        }
                        continue;
                    }
                    Err(_) => {
                        continue;
                    }
                };
                for hop_hex in chain {
                    if hop_hex == group.group_id_hex {
                        continue;
                    }
                    if let Some(mut prior) = group_records.remove(&hop_hex) {
                        prior.reinitialized = true;
                        prior.archived = true;
                        if updates_tx.send(prior).await.is_err() {
                            return;
                        }
                    }
                }
                if group.group_id_hex != group_id_hex {
                    group_records.remove(&group_id_hex);
                }
                if !include_archived && group.archived {
                    group_records.remove(&group_id_hex);
                    group_records.remove(&group.group_id_hex);
                    if updates_tx.send(group).await.is_err() {
                        return;
                    }
                    continue;
                }
                if group_records.get(&group.group_id_hex) == Some(&group) {
                    continue;
                }
                group_records.insert(group.group_id_hex.clone(), group.clone());
                if updates_tx.send(group).await.is_err() {
                    return;
                }
            }
        });
        Ok(RuntimeChatsSubscription {
            snapshot,
            updates: updates_rx,
            stopping: self.shared.lifecycle().subscribe_shutdown(),
        })
    }

    pub async fn subscribe_chat_list(
        &self,
        account_ref: &str,
        include_archived: bool,
    ) -> Result<RuntimeChatListSubscription, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let account_id_hex = account.account_id_hex.clone();
        let account_label = account.label.clone();
        let app = self.accounts.app.clone();
        let mut events = self.events.subscribe();
        let mut block_changes = app.inner.block_list_updates.subscribe();
        let mut stopping = self.shared.lifecycle().subscribe_shutdown();
        let app_for_snapshot = app.clone();
        let account_label_for_snapshot = account_label.clone();
        let snapshot = blocking_app_task(move || {
            let _span = tracing::debug_span!(
                target: "marmot_app::runtime",
                "chat_list_subscription_snapshot",
                method = "subscribe_chat_list"
            )
            .entered();
            app_for_snapshot.chat_list(&account_label_for_snapshot, include_archived)
        })
        .await?;
        let mut row_fingerprints = snapshot
            .iter()
            .map(|row| (row.group_id_hex.clone(), chat_list_row_fingerprint(row)))
            .collect::<HashMap<_, _>>();
        let mut mute_expiries = chat_list_mute_expiries(&snapshot);
        let (updates_tx, updates_rx) = mpsc::channel(APP_RUNTIME_SUBSCRIPTION_BUFFER);
        tokio::spawn(async move {
            loop {
                let next_mute_expiry = mute_expiries.values().copied().min();
                let expiry_wait = async {
                    let Some(until_ms) = next_mute_expiry else {
                        pending::<()>().await;
                        return;
                    };
                    let delay_ms = until_ms.saturating_sub(app.chat_list_now_ms());
                    tokio::time::sleep(Duration::from_millis(
                        u64::try_from(delay_ms).unwrap_or_default(),
                    ))
                    .await;
                };
                let event = tokio::select! {
                    biased;
                    _ = wait_for_runtime_shutdown(&mut stopping) => return,
                    _ = updates_tx.closed() => return,
                    event = async {
                        tokio::select! {
                            event = events.recv() => Some(event),
                            changed = block_changes.changed() => {
                                if changed.is_err() {
                                    Some(Err(broadcast::error::RecvError::Closed))
                                } else {
                                    Some(Err(broadcast::error::RecvError::Lagged(0)))
                                }
                            }
                            _ = expiry_wait => None,
                        }
                    } => event,
                };
                let Some(event) = event else {
                    let now_ms = app.chat_list_now_ms();
                    let expired = mute_expiries
                        .iter()
                        .filter(|(_, until_ms)| **until_ms <= now_ms)
                        .map(|(group_id_hex, _)| group_id_hex.clone())
                        .collect::<Vec<_>>();
                    for group_id_hex in expired {
                        mute_expiries.remove(&group_id_hex);
                        let app_for_lookup = app.clone();
                        let account_label_for_lookup = account_label.clone();
                        let group_id_hex_for_lookup = group_id_hex.clone();
                        let row = match blocking_app_task(move || {
                            app_for_lookup.refresh_chat_list_row(
                                &account_label_for_lookup,
                                &group_id_hex_for_lookup,
                            )
                        })
                        .await
                        {
                            Ok(row) => row,
                            Err(_) => {
                                // A transient storage failure must not leave a
                                // subscriber permanently showing an expired
                                // mute. Retry shortly without spinning on an
                                // already-past deadline.
                                mute_expiries.insert(group_id_hex, now_ms.saturating_add(1_000));
                                continue;
                            }
                        };
                        let Some(row) = row else {
                            continue;
                        };
                        remember_chat_list_mute_expiry(&mut mute_expiries, &row);
                        if !include_archived && row.archived {
                            mute_expiries.remove(&row.group_id_hex);
                            continue;
                        }
                        if !send_chat_list_row_update(
                            &updates_tx,
                            &mut row_fingerprints,
                            ChatListUpdateTrigger::MuteChanged,
                            row,
                        )
                        .await
                        {
                            return;
                        }
                    }
                    continue;
                };
                let event = match event {
                    Ok(event) => event,
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let app_for_lookup = app.clone();
                        let account_label_for_lookup = account_label.clone();
                        let rows = match blocking_app_task(move || {
                            app_for_lookup.chat_list(&account_label_for_lookup, include_archived)
                        })
                        .await
                        {
                            Ok(rows) => rows,
                            Err(_) => continue,
                        };
                        mute_expiries = chat_list_mute_expiries(&rows);
                        if !reconcile_chat_list_snapshot(
                            &updates_tx,
                            &mut row_fingerprints,
                            ChatListUpdateTrigger::SnapshotRefresh,
                            rows,
                        )
                        .await
                        {
                            return;
                        }
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                };
                if let Some(update) = projection_update_from_event(&event)
                    && update.account_id_hex == account_id_hex
                {
                    if matches!(
                        update.update.chat_list_trigger,
                        ChatListUpdateTrigger::PinOrderChanged
                            | ChatListUpdateTrigger::ArchiveChanged
                    ) {
                        let app_for_lookup = app.clone();
                        let account_label_for_lookup = account_label.clone();
                        let rows = match blocking_app_task(move || {
                            app_for_lookup.chat_list(&account_label_for_lookup, include_archived)
                        })
                        .await
                        {
                            Ok(rows) => rows,
                            Err(_) => continue,
                        };
                        mute_expiries = chat_list_mute_expiries(&rows);
                        if !send_atomic_chat_list_snapshot(
                            &updates_tx,
                            &mut row_fingerprints,
                            update.update.chat_list_trigger,
                            rows,
                        )
                        .await
                        {
                            return;
                        }
                        continue;
                    }
                    let Some(row) = update.update.chat_list_row.clone() else {
                        mute_expiries.remove(&update.update.group_id_hex);
                        if !send_chat_list_remove_update(
                            &updates_tx,
                            &mut row_fingerprints,
                            update.update.chat_list_trigger,
                            &update.update.group_id_hex,
                        )
                        .await
                        {
                            return;
                        }
                        continue;
                    };
                    remember_chat_list_mute_expiry(&mut mute_expiries, &row);
                    if !include_archived && row.archived {
                        mute_expiries.remove(&row.group_id_hex);
                        if !send_chat_list_remove_update(
                            &updates_tx,
                            &mut row_fingerprints,
                            update.update.chat_list_trigger,
                            &row.group_id_hex,
                        )
                        .await
                        {
                            return;
                        }
                        continue;
                    }
                    if !send_chat_list_row_update(
                        &updates_tx,
                        &mut row_fingerprints,
                        update.update.chat_list_trigger,
                        row,
                    )
                    .await
                    {
                        return;
                    }
                    continue;
                }
                let Some((event_account_id_hex, group_id)) = chat_list_event_route(&event) else {
                    continue;
                };
                if event_account_id_hex != account_id_hex {
                    continue;
                }
                let group_id_hex = hex::encode(group_id.as_slice());
                let app_for_lookup = app.clone();
                let account_label_for_lookup = account_label.clone();
                let group_id_hex_for_lookup = group_id_hex.clone();
                if runtime_shutdown_requested(&stopping) {
                    return;
                }
                let row = match blocking_app_task(move || {
                    app_for_lookup
                        .refresh_chat_list_row(&account_label_for_lookup, &group_id_hex_for_lookup)
                })
                .await
                {
                    Ok(row) => row,
                    Err(_) => continue,
                };
                let Some(row) = row else {
                    mute_expiries.remove(&group_id_hex);
                    if !send_chat_list_remove_update(
                        &updates_tx,
                        &mut row_fingerprints,
                        ChatListUpdateTrigger::SnapshotRefresh,
                        &group_id_hex,
                    )
                    .await
                    {
                        return;
                    }
                    continue;
                };
                remember_chat_list_mute_expiry(&mut mute_expiries, &row);
                if !include_archived && row.archived {
                    mute_expiries.remove(&row.group_id_hex);
                    if !send_chat_list_remove_update(
                        &updates_tx,
                        &mut row_fingerprints,
                        ChatListUpdateTrigger::Removed,
                        &row.group_id_hex,
                    )
                    .await
                    {
                        return;
                    }
                    continue;
                }
                if !send_chat_list_row_update(
                    &updates_tx,
                    &mut row_fingerprints,
                    chat_list_trigger_from_event(&event),
                    row,
                )
                .await
                {
                    return;
                }
            }
        });
        Ok(RuntimeChatListSubscription {
            snapshot,
            updates: updates_rx,
            stopping: self.shared.lifecycle().subscribe_shutdown(),
        })
    }

    pub async fn subscribe_group_state(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<RuntimeGroupStateSubscription, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let account_id_hex = account.account_id_hex.clone();
        let account_label = account.label.clone();
        let app = self.accounts.app.clone();
        let group_id_hex = normalize_group_id_hex_app(group_id_hex)?;
        let _ = hex::decode(&group_id_hex)?;
        let mut events = self.events.subscribe();
        let mut stopping = self.shared.lifecycle().subscribe_shutdown();
        // Read before the snapshot so a stitch racing the snapshot still advances
        // the generation this loop compares against.
        let mut last_lineage_gen = app
            .inner
            .reinit_lineage_generation
            .load(std::sync::atomic::Ordering::Acquire);
        let app_for_snapshot = app.clone();
        let account_label_for_snapshot = account_label.clone();
        let group_id_hex_for_snapshot = group_id_hex.clone();
        let snapshot = blocking_app_task(move || {
            app_for_snapshot
                .group(&account_label_for_snapshot, &group_id_hex_for_snapshot)?
                .ok_or_else(|| AppError::UnknownGroup(group_id_hex_for_snapshot))
        })
        .await?;
        let mut group_id_hex = snapshot.group_id_hex.clone();
        let mut group_id = GroupId::new(hex::decode(&group_id_hex)?);
        let mut last_group = snapshot.clone();
        let (updates_tx, updates_rx) = mpsc::channel(APP_RUNTIME_SUBSCRIPTION_BUFFER);
        tokio::spawn(async move {
            loop {
                let event = tokio::select! {
                    biased;
                    _ = wait_for_runtime_shutdown(&mut stopping) => return,
                    _ = updates_tx.closed() => return,
                    event = events.recv() => match event {
                        Ok(event) => event,
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let app_for_lookup = app.clone();
                            let account_label_for_lookup = account_label.clone();
                            let group_id_hex_for_lookup = group_id_hex.clone();
                            let group = match blocking_app_task(move || {
                                app_for_lookup
                                    .group(&account_label_for_lookup, &group_id_hex_for_lookup)
                            })
                            .await
                            {
                                Ok(Some(group)) => group,
                                Ok(None) => {
                                    if !emit_missing_group_state(
                                        &updates_tx,
                                        &mut last_group,
                                    )
                                    .await
                                    {
                                        return;
                                    }
                                    continue;
                                }
                                Err(_) => continue,
                            };
                            if group.group_id_hex != group_id_hex
                                && let Ok(bytes) = hex::decode(&group.group_id_hex)
                            {
                                group_id_hex = group.group_id_hex.clone();
                                group_id = GroupId::new(bytes);
                            }
                            if group == last_group {
                                continue;
                            }
                            last_group = group.clone();
                            if updates_tx.send(group).await.is_err() {
                                return;
                            }
                            continue;
                        }
                        Err(broadcast::error::RecvError::Closed) => return,
                    },
                };
                let event_matches = |group_id: &GroupId, group_id_hex: &str| {
                    runtime_group_event_route(&event)
                        .is_some_and(|(acc, ev_gid)| acc == account_id_hex && ev_gid == group_id)
                        || projection_update_from_event(&event).is_some_and(|u| {
                            u.account_id_hex == account_id_hex
                                && u.update.group_id_hex == group_id_hex
                        })
                };
                let mut matches = event_matches(&group_id, &group_id_hex);
                if !matches {
                    // A missed or failed head lookup must not strand this stream on a
                    // superseded predecessor: re-resolve once per lineage generation.
                    let current_gen = app
                        .inner
                        .reinit_lineage_generation
                        .load(std::sync::atomic::Ordering::Acquire);
                    if current_gen != last_lineage_gen {
                        let app_for_lookup = app.clone();
                        let label_for_lookup = account_label.clone();
                        let wanted_for_lookup = group_id_hex.clone();
                        if let Ok(head) = blocking_app_task(move || {
                            app_for_lookup.resolve_reinit_lineage_head_hex(
                                &label_for_lookup,
                                &wanted_for_lookup,
                            )
                        })
                        .await
                        {
                            last_lineage_gen = current_gen;
                            if head != group_id_hex
                                && let Ok(bytes) = hex::decode(&head)
                            {
                                group_id = GroupId::new(bytes);
                                group_id_hex = head;
                                matches = event_matches(&group_id, &group_id_hex);
                            }
                        }
                    }
                }
                if !matches {
                    continue;
                }
                let lookup_gen = app
                    .inner
                    .reinit_lineage_generation
                    .load(std::sync::atomic::Ordering::Acquire);
                let app_for_lookup = app.clone();
                let account_label_for_lookup = account_label.clone();
                let group_id_hex_for_lookup = group_id_hex.clone();
                if runtime_shutdown_requested(&stopping) {
                    return;
                }
                let group = match blocking_app_task(move || {
                    app_for_lookup.group(&account_label_for_lookup, &group_id_hex_for_lookup)
                })
                .await
                {
                    Ok(Some(group)) => group,
                    Ok(None) => {
                        if !emit_missing_group_state(&updates_tx, &mut last_group).await {
                            return;
                        }
                        continue;
                    }
                    Err(_) => continue,
                };
                // `group()` resolved the current head as of `lookup_gen`.
                last_lineage_gen = lookup_gen;
                if group.group_id_hex != group_id_hex
                    && let Ok(bytes) = hex::decode(&group.group_id_hex)
                {
                    group_id_hex = group.group_id_hex.clone();
                    group_id = GroupId::new(bytes);
                }
                if group == last_group {
                    continue;
                }
                last_group = group.clone();
                if updates_tx.send(group).await.is_err() {
                    return;
                }
            }
        });
        Ok(RuntimeGroupStateSubscription {
            snapshot,
            updates: updates_rx,
            stopping: self.shared.lifecycle().subscribe_shutdown(),
        })
    }

    /// Subscribe to notification candidates.
    pub fn subscribe_notifications(&self) -> Result<RuntimeNotificationsSubscription, AppError> {
        self.subscribe_notifications_inner(false)
    }

    /// Subscribe to notification candidates and catch-up drain markers in order.
    pub fn subscribe_notification_events(
        &self,
    ) -> Result<RuntimeNotificationsSubscription, AppError> {
        self.subscribe_notifications_inner(true)
    }

    fn subscribe_notifications_inner(
        &self,
        include_drain_markers: bool,
    ) -> Result<RuntimeNotificationsSubscription, AppError> {
        self.shared.lifecycle().ensure_running()?;
        // Capture both before subscribing so lag recovery never drops rows
        // observed in this second and never suppresses a catch-up that finishes
        // after subscription creation.
        let recovery_watermark = notifications::unix_now_seconds();
        let catch_up_sequence = self.accounts.catch_up_sequence_tracker();
        let (mut events, initial_catch_up_id, initial_started_seq) = if include_drain_markers {
            let (events, completed, started) = self
                .accounts
                .subscribe_notifications_with_catch_up_baseline();
            (
                NotificationInputReceiver::Ordered(events),
                completed,
                started,
            )
        } else {
            (
                NotificationInputReceiver::Candidates(self.events.subscribe()),
                0,
                0,
            )
        };
        let app = self.accounts.app.clone();
        let mut profiles = app.inner.presentation_signals.profile_updates.subscribe();
        let mut account_resets = app.inner.presentation_signals.account_resets.subscribe();
        let mut catalog = app.inner.presentation_signals.subscribe_catalog();
        let mut stopping = self.shared.lifecycle().subscribe_shutdown();
        let (updates_tx, updates_rx) = mpsc::channel(APP_RUNTIME_SUBSCRIPTION_BUFFER);
        tokio::spawn(async move {
            let mut resolver = notifications::NotificationResolver::default();
            let mut seen_delivery_keys =
                MessageSubscriptionSeenIds::with_limit(MESSAGE_SUBSCRIPTION_SEEN_ID_LIMIT);
            let mut last_emitted_catch_up_id = initial_catch_up_id;
            // Passes already in flight when this receiver attached may have
            // published candidates before attachment, and after a broadcast lag
            // dropped events may include candidates that storage recovery cannot
            // rebuild (`GroupJoined`, rows past the per-account recovery cap).
            // No pass completed at or below `uncertain_through` — or started at
            // or below `uncertain_started_through` — may emit `DrainedThrough`.
            let mut uncertain_through = 0u64;
            let mut uncertain_started_through = initial_started_seq;
            // Set when lag recovery failed; the next marker retries it.
            let mut recovery_pending = false;
            loop {
                let event = tokio::select! {
                    biased;
                    _ = wait_for_runtime_shutdown(&mut stopping) => return,
                    _ = updates_tx.closed() => return,
                    event = events.recv() => event,
                };
                match event {
                    Ok(NotificationInput::CatchUpCompleted(catch_up_id)) => {
                        if recovery_pending {
                            // Keep the original lag and projection watermarks. A
                            // later pass can certify its own inputs once recovery
                            // succeeds and those watermarks precede its start.
                            match recover_and_emit_notifications(
                                &app,
                                recovery_watermark,
                                &mut seen_delivery_keys,
                                &updates_tx,
                                &mut stopping,
                            )
                            .await
                            {
                                Ok(true) => recovery_pending = false,
                                Ok(false) => continue,
                                Err(()) => return,
                            }
                        }
                        let started_before_lag = uncertain_started_through > 0
                            && catch_up_sequence
                                .start_seq_for(catch_up_id)
                                .is_none_or(|start_seq| start_seq <= uncertain_started_through);
                        if catch_up_id <= last_emitted_catch_up_id
                            || catch_up_id <= uncertain_through
                            || started_before_lag
                        {
                            continue;
                        }
                        last_emitted_catch_up_id = catch_up_id;
                        if send_notification_subscription_event(
                            &updates_tx,
                            &mut stopping,
                            crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id },
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }
                    }
                    Ok(NotificationInput::Event(event)) => {
                        // Coalesce invalidations before resolving this event. A lagged
                        // signal receiver also has pending entries and clears the cache.
                        if !account_resets.is_empty() || matches!(catalog.has_changed(), Ok(true)) {
                            resolver = notifications::NotificationResolver::default();
                            account_resets =
                                app.inner.presentation_signals.account_resets.subscribe();
                            catalog.borrow_and_update();
                        }
                        if !profiles.is_empty() {
                            resolver.invalidate_users();
                            profiles = app.inner.presentation_signals.profile_updates.subscribe();
                        }
                        if let Some((_, group_id)) = runtime_group_event_route(&event) {
                            resolver.invalidate_group(group_id);
                        }
                        if !notifications::notification_event_notifies(&event) {
                            continue;
                        }
                        let app_for_lookup = app.clone();
                        #[cfg(test)]
                        app.inner
                            .notification_dispatches
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let (returned_resolver, result) = match blocking_app_task(move || {
                            let result = notifications::notification_update_from_event_cached(
                                &app_for_lookup,
                                &mut resolver,
                                &event,
                            );
                            Ok((resolver, result))
                        })
                        .await
                        {
                            Ok(result) => result,
                            Err(err) => (notifications::NotificationResolver::default(), Err(err)),
                        };
                        resolver = returned_resolver;
                        match result {
                            Ok(Some(update)) => {
                                if !seen_delivery_keys.should_emit(update.delivery_key.clone()) {
                                    continue;
                                }
                                if send_notification_subscription_event(
                                    &updates_tx,
                                    &mut stopping,
                                    crate::NotificationSubscriptionEvent::Notification(Box::new(
                                        update,
                                    )),
                                )
                                .await
                                .is_err()
                                {
                                    return;
                                }
                            }
                            Ok(None) | Err(AppError::NotificationsDisabled) => {}
                            Err(_) => {
                                tracing::warn!(
                                    target: "marmot_app::notifications",
                                    method = "subscribe_notifications",
                                    error_code = "notification_projection_skipped",
                                    "notification projection skipped",
                                );
                                if include_drain_markers {
                                    let (completed, started) = catch_up_sequence.lag_watermarks();
                                    uncertain_through = uncertain_through.max(completed);
                                    uncertain_started_through =
                                        uncertain_started_through.max(started);
                                    recovery_pending = true;
                                }
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        // Snapshot both completed and in-flight catch-up
                        // watermarks BEFORE reading recovery rows from SQLite:
                        // any pass already completed or already started before
                        // this lag may have lost a candidate (`GroupJoined` or
                        // rows past the 64-row cap) that storage recovery
                        // cannot rebuild, so its marker must be withheld.
                        if include_drain_markers {
                            let (completed_before_lag, started_before_lag) =
                                catch_up_sequence.lag_watermarks();
                            uncertain_through = uncertain_through.max(completed_before_lag);
                            uncertain_started_through =
                                uncertain_started_through.max(started_before_lag);
                        }
                        // Lost events may have invalidated any cached value.
                        resolver = notifications::NotificationResolver::default();
                        match recover_and_emit_notifications(
                            &app,
                            recovery_watermark,
                            &mut seen_delivery_keys,
                            &updates_tx,
                            &mut stopping,
                        )
                        .await
                        {
                            Ok(recovered) => recovery_pending = !recovered,
                            Err(()) => return,
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
        });
        Ok(RuntimeNotificationsSubscription {
            updates: updates_rx,
            stopping: self.shared.lifecycle().subscribe_shutdown(),
        })
    }
}

enum NotificationInputReceiver {
    Candidates(broadcast::Receiver<MarmotAppEvent>),
    Ordered(broadcast::Receiver<NotificationInput>),
}

impl NotificationInputReceiver {
    async fn recv(&mut self) -> Result<NotificationInput, broadcast::error::RecvError> {
        match self {
            Self::Candidates(events) => events
                .recv()
                .await
                .map(|event| NotificationInput::Event(Box::new(event))),
            Self::Ordered(events) => events.recv().await,
        }
    }
}

/// Re-derive candidates from storage after broadcast lag and emit the new
/// ones. `Ok(false)` means the storage read or a candidate projection failed
/// (retry later); `Err` means the subscriber is gone or the runtime is
/// shutting down.
async fn recover_and_emit_notifications(
    app: &MarmotApp,
    recovery_watermark: u64,
    seen_delivery_keys: &mut MessageSubscriptionSeenIds,
    updates_tx: &mpsc::Sender<crate::NotificationSubscriptionEvent>,
    stopping: &mut watch::Receiver<bool>,
) -> Result<bool, ()> {
    let app_for_lookup = app.clone();
    let Ok(recovered) = blocking_app_task(move || {
        notifications::recover_notification_updates_with_status(
            &app_for_lookup,
            Some(recovery_watermark),
        )
    })
    .await
    else {
        return Ok(false);
    };
    for update in recovered.updates {
        if !seen_delivery_keys.should_emit(update.delivery_key.clone()) {
            continue;
        }
        send_notification_subscription_event(
            updates_tx,
            stopping,
            crate::NotificationSubscriptionEvent::Notification(Box::new(update)),
        )
        .await?;
    }
    Ok(recovered.complete)
}

async fn send_notification_subscription_event(
    updates_tx: &mpsc::Sender<crate::NotificationSubscriptionEvent>,
    stopping: &mut watch::Receiver<bool>,
    event: crate::NotificationSubscriptionEvent,
) -> Result<(), ()> {
    tokio::select! {
        biased;
        _ = wait_for_runtime_shutdown(stopping) => Err(()),
        result = updates_tx.send(event) => result.map_err(|_| ()),
    }
}

/// True when a subscription's kind filter admits `kind`. `None` and an empty
/// list both mean unrestricted: the UniFFI surface normalizes an empty list to
/// `None`, but every `subscribe_messages` caller gets identical behavior
/// either way.
pub(crate) fn message_kind_filter_allows(kinds: Option<&[u64]>, kind: u64) -> bool {
    kinds.is_none_or(|kinds| kinds.is_empty() || kinds.contains(&kind))
}

/// Build the lag-recovery query for `subscribe_messages` from the caller's
/// initial-replay `query`. Recovery keeps the group filter but drops `limit`:
/// the caller's `limit` is an *initial replay* cap on the latest N rows, while
/// recovery must reload the full group history so the existing
/// `seen_message_ids` set can re-emit every message missed during broadcast
/// lag — not just the latest N. Reusing the limit here would reintroduce #180
/// for any limited subscriber. See `subscribe_messages`.
pub(crate) fn messages_recovery_query(query: &AppMessageQuery) -> AppMessageQuery {
    AppMessageQuery {
        group_id_hex: query.group_id_hex.clone(),
        kinds: query.kinds.clone(),
        limit: None,
    }
}

/// True when a lag-recovery row is at or below the subscription's pre-existing
/// watermark — i.e. it existed at subscription time and must NOT be re-emitted
/// as a live update.
///
/// `watermark` is the [`AppEventReplayCursor`] of the newest message that
/// existed when the subscription was created (the last row of the ascending
/// snapshot; `None` for an empty snapshot). Because lag recovery drops the
/// caller's initial-replay `limit` and reloads the full group history (see
/// #180), a limited subscriber would otherwise receive every older row as a
/// bogus live update on the first lag. Both the watermark and the compared row
/// are the SAME `AppEventReplayCursor` the store orders by (#630, #736 boundary
/// contract 2), so the suppression boundary can never disagree with the recovery
/// query order — even for an unscoped (all-groups) subscription, where the
/// `insert_order` tiebreak distinguishes two groups' rows that share
/// `(recorded_at, message_id_hex)`. A row at or below the watermark is
/// pre-existing history (suppress); strictly-greater rows are genuinely-new
/// (emit). An empty watermark means there was no pre-existing history, so
/// nothing is suppressed.
pub(crate) fn recovery_row_is_pre_subscription(
    watermark: Option<&AppEventReplayCursor>,
    row: &AppEventReplayCursor,
) -> bool {
    match watermark {
        Some(watermark) => row <= watermark,
        None => false,
    }
}

/// Re-read the message projection on broadcast lag and rebuild the runtime
/// message updates a subscriber would have received. The caller filters these
/// through its `seen_message_ids` set so only genuinely-missed messages are
/// re-emitted.
fn messages_recovery_updates(
    app: &MarmotApp,
    account_id_hex: &str,
    account_label: &str,
    query: AppMessageQuery,
) -> Result<Vec<(AppEventReplayCursor, RuntimeMessageUpdate)>, AppError> {
    let records = app.messages_with_query(account_label, query)?;
    let senders = records
        .iter()
        .map(|record| record.sender.clone())
        .collect::<Vec<_>>();
    let display_names = app
        .directory()
        .display_names_for_account_ids(&senders)
        .unwrap_or_default();
    let updates = records
        .into_iter()
        .filter_map(|record| {
            // Capture the replay cursor (incl. the LOCAL `insert_order`) before
            // the record is consumed into a `RuntimeMessageUpdate`, so the
            // watermark suppression compares the exact order the recovery query
            // produced (#630). `insert_order` is deliberately not carried on the
            // FFI-facing `ReceivedMessage`.
            let cursor = AppEventReplayCursor {
                recorded_at: record.recorded_at,
                message_id_hex: record.message_id_hex.clone(),
                insert_order: record.insert_order,
            };
            received_message_update_from_record(
                account_id_hex,
                account_label,
                record,
                &display_names,
            )
            .map(|update| (cursor, update))
        })
        .collect();
    Ok(updates)
}

/// Rebuild a `RuntimeMessageUpdate` from a stored projection row. Returns
/// `None` when the row carries an undecodable group id (it cannot be routed).
pub(crate) fn received_message_update_from_record(
    account_id_hex: &str,
    account_label: &str,
    record: AppMessageRecord,
    display_names: &HashMap<String, String>,
) -> Option<RuntimeMessageUpdate> {
    let group_id = GroupId::new(hex::decode(&record.group_id_hex).ok()?);
    let sender_display_name = display_names.get(&record.sender).cloned();
    let message = ReceivedMessage {
        authority: record.authority,
        message_id_hex: record.message_id_hex,
        // The projection does not retain the transport (outer-event) id; the
        // canonical app-message id above is what subscribers dedupe on.
        source_message_id_hex: String::new(),
        sender: record.sender,
        sender_display_name,
        group_id,
        source_epoch: record.source_epoch.unwrap_or(0),
        retention: record.retention,
        plaintext: record.plaintext,
        kind: record.kind,
        tags: record.tags,
        recorded_at: record.recorded_at,
        received_at: record.received_at,
    };
    Some(RuntimeMessageUpdate::Message(RuntimeMessageReceived {
        account_id_hex: account_id_hex.to_owned(),
        account_label: account_label.to_owned(),
        message,
    }))
}

fn removed_chat_record(
    mut prior_group: AppGroupRecord,
    current: Option<AppGroupRecord>,
) -> AppGroupRecord {
    current.unwrap_or_else(|| {
        prior_group.archived = true;
        prior_group
    })
}

async fn emit_missing_group_state(
    updates_tx: &mpsc::Sender<AppGroupRecord>,
    last_group: &mut AppGroupRecord,
) -> bool {
    if last_group.archived {
        return true;
    }
    last_group.archived = true;
    updates_tx.send(last_group.clone()).await.is_ok()
}

async fn reconcile_chats_snapshot(
    updates_tx: &mpsc::Sender<AppGroupRecord>,
    group_records: &mut HashMap<String, AppGroupRecord>,
    groups: Vec<AppGroupRecord>,
    removed_records: Vec<AppGroupRecord>,
) -> bool {
    let visible_group_ids = groups
        .iter()
        .map(|group| group.group_id_hex.clone())
        .collect::<HashSet<_>>();
    group_records.retain(|group_id_hex, _| visible_group_ids.contains(group_id_hex));
    for record in removed_records {
        group_records.remove(&record.group_id_hex);
        if updates_tx.send(record).await.is_err() {
            return false;
        }
    }
    for group in groups {
        let unchanged = group_records.get(&group.group_id_hex) == Some(&group);
        group_records.insert(group.group_id_hex.clone(), group.clone());
        if unchanged {
            continue;
        }
        if updates_tx.send(group).await.is_err() {
            return false;
        }
    }
    true
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChatListRowFingerprint(ChatListRow);

/// Builds the structural subscription key without serializing the row.
///
/// Keep this normalization aligned with fields intentionally excluded from
/// the previous serialized key so internal maintenance cannot wake subscribers.
pub(crate) fn chat_list_row_fingerprint(row: &ChatListRow) -> ChatListRowFingerprint {
    let mut stable = row.clone();
    stable.updated_at = 0;
    if let Some(last_message) = stable.last_message.as_mut() {
        last_message.media_json = None;
    }
    ChatListRowFingerprint(stable)
}

pub(crate) fn chat_list_mute_expiries(rows: &[ChatListRow]) -> HashMap<String, i64> {
    let mut expiries = HashMap::new();
    for row in rows {
        remember_chat_list_mute_expiry(&mut expiries, row);
    }
    expiries
}

pub(crate) fn remember_chat_list_mute_expiry(
    expiries: &mut HashMap<String, i64>,
    row: &ChatListRow,
) {
    match (row.muted, row.muted_until_ms) {
        (true, Some(until_ms)) => {
            expiries.insert(row.group_id_hex.clone(), until_ms);
        }
        _ => {
            expiries.remove(&row.group_id_hex);
        }
    }
}

async fn send_chat_list_row_update(
    updates_tx: &mpsc::Sender<RuntimeChatListUpdate>,
    row_fingerprints: &mut HashMap<String, ChatListRowFingerprint>,
    trigger: ChatListUpdateTrigger,
    row: ChatListRow,
) -> bool {
    let fingerprint = chat_list_row_fingerprint(&row);
    if row_fingerprints.get(&row.group_id_hex) == Some(&fingerprint) {
        return true;
    }
    row_fingerprints.insert(row.group_id_hex.clone(), fingerprint);
    updates_tx
        .send(RuntimeChatListUpdate::Row {
            trigger,
            row: Box::new(row),
        })
        .await
        .is_ok()
}

pub(crate) async fn send_chat_list_remove_update(
    updates_tx: &mpsc::Sender<RuntimeChatListUpdate>,
    row_fingerprints: &mut HashMap<String, ChatListRowFingerprint>,
    trigger: ChatListUpdateTrigger,
    group_id_hex: &str,
) -> bool {
    if row_fingerprints.remove(group_id_hex).is_none() {
        return true;
    }
    updates_tx
        .send(RuntimeChatListUpdate::RemoveRow {
            trigger,
            group_id_hex: group_id_hex.to_owned(),
        })
        .await
        .is_ok()
}

pub(crate) async fn reconcile_chat_list_snapshot(
    updates_tx: &mpsc::Sender<RuntimeChatListUpdate>,
    row_fingerprints: &mut HashMap<String, ChatListRowFingerprint>,
    trigger: ChatListUpdateTrigger,
    rows: Vec<ChatListRow>,
) -> bool {
    let visible_group_ids = rows
        .iter()
        .map(|row| row.group_id_hex.clone())
        .collect::<HashSet<_>>();
    let removed_group_ids = row_fingerprints
        .keys()
        .filter(|group_id_hex| !visible_group_ids.contains(*group_id_hex))
        .cloned()
        .collect::<Vec<_>>();
    for group_id_hex in removed_group_ids {
        if !send_chat_list_remove_update(updates_tx, row_fingerprints, trigger, &group_id_hex).await
        {
            return false;
        }
    }
    for row in rows {
        if !send_chat_list_row_update(updates_tx, row_fingerprints, trigger, row).await {
            return false;
        }
    }
    true
}

pub(crate) async fn send_atomic_chat_list_snapshot(
    updates_tx: &mpsc::Sender<RuntimeChatListUpdate>,
    row_fingerprints: &mut HashMap<String, ChatListRowFingerprint>,
    trigger: ChatListUpdateTrigger,
    rows: Vec<ChatListRow>,
) -> bool {
    row_fingerprints.clear();
    row_fingerprints.extend(
        rows.iter()
            .map(|row| (row.group_id_hex.clone(), chat_list_row_fingerprint(row))),
    );
    updates_tx
        .send(RuntimeChatListUpdate::Snapshot { trigger, rows })
        .await
        .is_ok()
}

#[cfg(test)]
mod presented_invalidation_tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn replacement_read_discards_queued_invalidations_but_keeps_future_updates() {
        let (tx, rx) = mpsc::channel(8);
        let (_stopping, stopping) = watch::channel(false);
        let mut sub = RuntimeChatListSubscription {
            snapshot: vec![],
            updates: rx,
            stopping,
        };
        for id in ["01", "02", "03"] {
            tx.send(RuntimeChatListUpdate::RemoveRow {
                trigger: ChatListUpdateTrigger::SnapshotRefresh,
                group_id_hex: id.into(),
            })
            .await
            .unwrap();
        }
        sub.discard_pending_invalidations();
        assert!(sub.updates.is_empty());
        tx.send(RuntimeChatListUpdate::RemoveRow {
            trigger: ChatListUpdateTrigger::SnapshotRefresh,
            group_id_hex: "04".into(),
        })
        .await
        .unwrap();
        assert!(
            matches!(sub.recv().await, Some(RuntimeChatListUpdate::RemoveRow { group_id_hex, .. }) if group_id_hex == "04")
        );
    }
}
