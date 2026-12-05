mod agent_session;
pub(crate) use agent_session::{agent_session_rank, refresh_agent_session_tx};
mod attention;
mod pages;
mod query;
pub(crate) mod search_text;
mod selection;
mod small_state;
mod window;
use crate::app::account_projection::chat_mute_is_effective;
use crate::base::connection::{CachedSql, canonical_group_id_hex};
use crate::cross::views::{
    disband_requests_by_group_hex_tx, disbanding_group_ids_hex_tx,
    disbanding_group_ids_hex_with_requests_tx, pending_leave_requests_by_group_hex_tx,
};
use crate::{
    SelfMembership, SqliteAppStorage, SqliteResultExt, StoredAccountState, bool_i64, i64_to_u64,
    optional_u64_to_i64, u64_to_i64, unix_now_ms, unix_now_seconds,
};
pub use attention::AccountAttentionTotal;
use cgka_traits::MARMOT_APP_EVENT_KIND_POLL;
use cgka_traits::NIP22_COMMENT_KIND;
use cgka_traits::app_components::{GROUP_AVATAR_URL_COMPONENT_ID, decode_group_avatar_url_v1};
use cgka_traits::app_event::{
    GROUP_SYSTEM_TYPE_ADMIN_ADDED, GROUP_SYSTEM_TYPE_ADMIN_REMOVED, GROUP_SYSTEM_TYPE_MEMBER_ADDED,
    GROUP_SYSTEM_TYPE_MEMBER_LEFT, GROUP_SYSTEM_TYPE_MEMBER_REMOVED, GROUP_SYSTEM_TYPE_TAG,
    MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
};
use cgka_traits::storage::{LeaveRequest, StorageError, StorageResult};
pub use pages::{ChatListPage, ChatListPageDirection, ChatListPageError, ChatListView};
pub use query::{
    ChatListCondition, ChatListFilter, ChatListFilterNode, ChatListQueryError, ChatListViewQuery,
    MAX_CHAT_LIST_FILTER_DEPTH, MAX_CHAT_LIST_FILTER_GROUP_IDS, MAX_CHAT_LIST_FILTER_NODES,
    MAX_CHAT_LIST_FILTER_TEXT_BYTES,
};
use rusqlite::{Connection, OptionalExtension, Params, params};
pub use search_text::normalize_search_text;
pub use selection::ChatListSelectionError;
use serde::{Deserialize, Serialize};
pub use small_state::{
    MAX_SMALL_STATE_NUMBER, MuteSetting, ReadPosition, SmallStateBroadcast, SmallStateItem,
    SmallStateItemName, SmallStateRule, SmallStateSchedule, SmallStateSync, SmallStateValue,
    SmallStateVersion,
};
use std::collections::{HashMap, HashSet};
pub use window::{ChatListWindowQuery, ChatListWindowRead};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatListQuery {
    pub include_archived: bool,
}

/// Authoritative device-local order of every currently pinned chat.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatPinState {
    /// Group ids in normalized zero-based display order.
    pub ordered_group_ids: Vec<String>,
}

/// Typed validation and persistence failures for local chat pin mutations.
#[derive(Debug, thiserror::Error)]
pub enum ChatPinError {
    #[error(transparent)]
    Storage(#[from] cgka_traits::storage::StorageError),
    #[error("unknown local group")]
    UnknownGroup(String),
    #[error("archived chats cannot be pinned")]
    ArchivedChat,
    #[error("invalid pinned chat order: {0}")]
    InvalidOrder(String),
}

/// Predicate deciding whether a timeline message (by plaintext + tag set)
/// mentions the local account. Injected by the caller so the storage layer
/// stays free of nostr/NIP parsing.
pub type MentionClassifier<'a> = dyn Fn(&str, &[Vec<String>]) -> bool + 'a;

/// Cheap per-account unread aggregate computed directly from the materialized
/// `chat_list_rows` projection — no timeline/session load required. Archived
/// conversations are excluded so the total matches what the unarchived chat
/// list would show.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountUnreadTotal {
    /// Unread messages in eligible active, accepted, unarchived conversations.
    pub unread_count: u64,
    /// Number of eligible conversations that require badge attention:
    /// unread messages, a manual-unread reminder, or a pending invitation.
    pub unread_conversations: u64,
    /// Active unarchived pending invitations (one each) and accepted manual
    /// reminders with no unread messages. Invite message counts stay suppressed.
    /// `unread_count + attention_only_conversations` is the application badge.
    pub attention_only_conversations: u64,
}

impl AccountUnreadTotal {
    /// Whether the account has any badge-worthy conversation, including a
    /// pending invitation or manual-only reminder with no unread messages.
    pub fn has_unread(&self) -> bool {
        self.unread_conversations > 0
    }
}

/// `image_key_hex`/`image_upload_key_hex` are key material. They are
/// intentionally serialized into the SQLCipher-protected projection, but the
/// hand-written `Debug` impl below redacts them so a `{:?}` never prints key
/// material into logs.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatListAvatar {
    pub image_hash_hex: String,
    pub image_key_hex: String,
    pub image_nonce_hex: String,
    pub image_upload_key_hex: String,
    pub media_type: Option<String>,
}

impl std::fmt::Debug for ChatListAvatar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatListAvatar")
            .field("image_hash_hex", &self.image_hash_hex)
            .field("image_key_hex", &"<redacted>")
            .field("image_nonce_hex", &self.image_nonce_hex)
            .field("image_upload_key_hex", &"<redacted>")
            .field("media_type", &self.media_type)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChatConversationKind {
    #[default]
    Unknown,
    Direct,
    Group,
}

/// Authoritative reuse decision for one existing direct conversation.
///
/// MDK owns this policy so hosts do not re-derive directness, membership, or
/// lifecycle eligibility from a full chat list. `reusable` is true only when
/// the selected group can be opened instead of creating another direct group
/// with the same peer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExistingDirectConversation {
    pub group_id_hex: String,
    pub reusable: bool,
    pub lifecycle_state: cgka_traits::GroupLifecycleState,
    pub self_membership: SelfMembership,
    pub pending_confirmation: bool,
    pub leave_request_pending: bool,
    pub disbanding: bool,
    pub archived: bool,
    pub activity_sort_at: u64,
}

/// Select the reusable direct conversation with `peer_account_id_hex`, if any.
///
/// A row is a **direct** conversation when its group name is empty and the
/// projected roster has exactly two member accounts (`ChatConversationKind::Direct`).
/// It is **reusable** with that peer when all of the following hold:
///
/// - `self_membership` is [`SelfMembership::Member`]
/// - lifecycle is not terminal (`Disbanded`)
/// - the group is not `disbanding`
/// - no leave request is outstanding
/// - the current roster is exactly `{local, peer}`
///
/// Pending confirmation does not block reuse: the invite is the same
/// conversation. Archived rows remain reusable so hosts do not create a
/// duplicate. Named groups, 3+ member groups, `Unknown` kind, `Left`,
/// `Removed`, and a different peer are not matches.
///
/// When several reusable matches exist, selection follows durable chat-list
/// activity order: highest `activity_sort_at`, then lowest `group_id_hex`.
/// That is the same durable clock as the chat-list projection, not the
/// local pin order used by [`SqliteAppStorage::chat_list_rows`]. A pin
/// must not change which historical duplicate is reused.
pub fn select_reusable_direct_conversation(
    candidates: &[ChatListRow],
    local_account_id_hex: &str,
    peer_account_id_hex: &str,
    memberships: &HashMap<String, Vec<String>>,
) -> Option<ExistingDirectConversation> {
    let local = local_account_id_hex.trim().to_ascii_lowercase();
    let peer = peer_account_id_hex.trim().to_ascii_lowercase();
    if local.is_empty() || peer.is_empty() || local == peer {
        return None;
    }

    let mut selected: Option<&ChatListRow> = None;
    for row in candidates {
        if !direct_row_is_reusable(row) {
            continue;
        }
        let Some(members) = memberships.get(&row.group_id_hex) else {
            continue;
        };
        if !roster_is_direct_with_peer(members, &local, &peer) {
            continue;
        }
        selected = Some(match selected {
            Some(current) if !direct_activity_orders_before(row, current) => current,
            _ => row,
        });
    }

    selected.map(existing_direct_conversation_from_row)
}

fn direct_row_is_reusable(row: &ChatListRow) -> bool {
    row.conversation_kind == ChatConversationKind::Direct
        && row.self_membership == SelfMembership::Member
        && row.lifecycle_state != cgka_traits::GroupLifecycleState::Disbanded
        && !row.disbanding
        && row.leave_requested_at_ms.is_none()
}

fn indexable_group_id_hex(group_id_hex: &str) -> bool {
    hex::decode(group_id_hex)
        .ok()
        .is_some_and(|bytes| !bytes.is_empty())
}

fn roster_is_direct_with_peer(members: &[String], local: &str, peer: &str) -> bool {
    let ids = members
        .iter()
        .map(|member| member.trim().to_ascii_lowercase())
        .filter(|member| !member.is_empty())
        .collect::<HashSet<_>>();
    ids.len() == 2 && ids.contains(local) && ids.contains(peer)
}

fn direct_activity_orders_before(left: &ChatListRow, right: &ChatListRow) -> bool {
    left.activity_sort_at > right.activity_sort_at
        || (left.activity_sort_at == right.activity_sort_at
            && left.group_id_hex < right.group_id_hex)
}

fn existing_direct_conversation_from_row(row: &ChatListRow) -> ExistingDirectConversation {
    ExistingDirectConversation {
        group_id_hex: row.group_id_hex.clone(),
        reusable: true,
        lifecycle_state: row.lifecycle_state,
        self_membership: row.self_membership,
        pending_confirmation: row.pending_confirmation,
        leave_request_pending: row.leave_requested_at_ms.is_some(),
        disbanding: row.disbanding,
        archived: row.archived,
        activity_sort_at: row.activity_sort_at,
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChatListAttachmentKind {
    Photo,
    Video,
    Audio,
    File,
    Mixed,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChatListMessageDeliveryState {
    #[default]
    NotApplicable,
    Pending,
    Delivered,
    Failed,
}

impl ChatListMessageDeliveryState {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotApplicable => "not_applicable",
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::Failed => "failed",
        }
    }

    fn from_storage(value: &str) -> Self {
        match value {
            "pending" => Self::Pending,
            "delivered" => Self::Delivered,
            "failed" => Self::Failed,
            _ => Self::NotApplicable,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatListMessagePreview {
    #[serde(default)]
    pub group_system: Option<crate::GroupSystemEventProjection>,
    pub message_id_hex: String,
    pub sender: String,
    pub sender_display_name: Option<String>,
    pub plaintext: String,
    pub kind: u64,
    #[serde(default)]
    pub tags: Vec<Vec<String>>,
    pub timeline_at: u64,
    /// This message's pinned source-epoch retention. `None` is unknown (safe
    /// retain); `Some(0)` means retention was explicitly disabled.
    #[serde(default)]
    pub retention_seconds: Option<u64>,
    /// Exact pinned expiration in Unix seconds. Hosts may hide the preview at
    /// this deadline. `None` means no finite expiry, including overflow; never
    /// derive a deadline from the current group policy or `timeline_at`.
    #[serde(default)]
    pub retention_expires_at: Option<u64>,
    pub deleted: bool,
    #[serde(default)]
    pub deletion_source: crate::DeletionSource,
    pub attachment_kind: Option<ChatListAttachmentKind>,
    pub attachment_count: u32,
    pub delivery_state: ChatListMessageDeliveryState,
    /// Internal durable projection input. The app layer validates these tags
    /// with the authoritative encrypted-media parser and populates the bounded
    /// attachment fields above. Never serialized or exposed through bindings.
    #[serde(skip)]
    pub media_json: Option<String>,
}

/// The title of a group's latest agent session (mdk#3892): display-only, kept
/// out of group state, taken from the usable `session` agent item whose shown
/// version is newest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentSessionTitle {
    pub title: String,
    /// The session item's timeline time, in Unix seconds.
    pub started_at: u64,
    /// The agent that sent the session item, as lowercase hex.
    pub agent_pubkey_hex: String,
}

/// What one [`SqliteAppStorage::backfill_chat_list_agent_sessions`] step did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentSessionBackfillStep {
    /// The groups whose stored session title changed, in group order. Their
    /// rows have no other change for open views to hear of.
    pub changed_groups: Vec<String>,
    /// Rows remain; call again after yielding.
    pub more: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatListRow {
    pub group_id_hex: String,
    /// Whether this row belongs to the device-local manually ordered section.
    pub pinned: bool,
    /// Normalized zero-based position in the pinned section. The stored
    /// ordinal is internal and may contain gaps after an archive-triggered
    /// deletion.
    pub pinned_position: Option<u32>,
    pub archived: bool,
    pub pending_confirmation: bool,
    /// Durable lifecycle classification. Ephemeral merge/publish states are
    /// exposed by the live MLS-state API; the chat-list projection guarantees
    /// terminal Disbanded survives restarts and local history deletion.
    #[serde(default)]
    pub lifecycle_state: cgka_traits::GroupLifecycleState,
    /// Ordinary outbound group work is gated while a local disband request or
    /// authenticated inbound disband candidate awaits convergence.
    #[serde(default)]
    pub disbanding: bool,
    /// Local request outcome, when this account initiated disbanding. An
    /// inbound candidate can set `disbanding` without creating this request.
    #[serde(default)]
    pub disband_request: Option<cgka_traits::DisbandRequest>,
    pub title: String,
    pub group_name: String,
    pub avatar_url: Option<String>,
    pub avatar: Option<ChatListAvatar>,
    /// The title of the group's newest session item that is not deleted or
    /// invalidated, latest edit version, across every agent sender. `None`
    /// when there is none or its title is blank. It never affects activity
    /// order, unread state or the last-message preview.
    #[serde(default)]
    pub agent_session: Option<AgentSessionTitle>,
    pub last_message: Option<ChatListMessagePreview>,
    pub unread_count: u64,
    pub has_unread: bool,
    pub manually_marked_unread: bool,
    pub unread_mention_count: u64,
    pub has_unread_mention: bool,
    pub first_unread_message_id_hex: Option<String>,
    pub last_read_message_id_hex: Option<String>,
    pub last_read_timeline_at: Option<u64>,
    /// Immutable local observation time for the conversation's creation.
    pub conversation_created_at: u64,
    /// Durable user-visible activity anchor: the latest message, read
    /// position or retained floor of pruned messages, or
    /// `conversation_created_at` while the chat has none of them.
    /// Projection maintenance never advances this value.
    pub activity_sort_at: u64,
    /// Wall-clock time of the last projection write for this row. Every
    /// rebuild re-stamps it, even when the derived content is unchanged,
    /// because `chat_list_projection_complete_tx` fences it against the
    /// source tables' timestamps to decide whether the row is fresh. Keeping
    /// an old stamp on a no-op rebuild would make such a row look stale
    /// forever. Compare durable content, not this stamp.
    pub updated_at: u64,
    /// The local account's membership in this group (active member, left, or
    /// removed). Denormalized from `account_groups.self_membership`.
    pub self_membership: SelfMembership,
    /// Current locally projected classification. `Unknown` is retained for
    /// legacy groups until their live roster has been hydrated and persisted.
    pub conversation_kind: ChatConversationKind,
    /// Effective MDK timed/indefinite mute state at the time this row was read.
    pub muted: bool,
    /// Absolute Unix epoch milliseconds for a finite mute. `None` is either
    /// unmuted (`muted == false`) or indefinite (`muted == true`).
    pub muted_until_ms: Option<i64>,
    /// When the local account asked to leave this group, if a durable leave
    /// request is still outstanding.
    ///
    /// This is *not* a `chat_list_rows` column. It is derived at read time from
    /// the engine-owned `cgka_leave_requests` table, which is the only source of
    /// truth for unresolved intent.
    ///
    /// Orthogonal to [`Self::self_membership`], and the two combine freely.
    /// `self_membership` records the locally *classified departure*: the leave
    /// path writes `Left` as soon as the SelfRemove proposal publishes, without
    /// waiting for another member to commit it. This field tracks whether the
    /// request itself has *resolved*. So `Left` + `Some(..)` means the leave
    /// published and is awaiting a committer, `Member` + `Some(..)` means the
    /// publish failed (or the process died before the membership write), and
    /// `None` means no leave is outstanding.
    #[serde(default)]
    pub leave_requested_at_ms: Option<u64>,
    /// The outstanding leave is blocked: the selected branch makes this
    /// account the group's last active admin, so nothing it sends can finish
    /// the leave. Hosts show it with a Cancel action. Derived at read time
    /// from the same `cgka_leave_requests` row as `leave_requested_at_ms`, and
    /// only ever true while that is `Some`.
    #[serde(default)]
    pub leave_blocked: bool,
}

impl ChatListRow {
    /// Stamp the read-time leave fields from this group's durable request.
    pub(crate) fn stamp_leave_request(&mut self, request: Option<&LeaveRequest>) {
        self.leave_requested_at_ms = request.map(|request| request.requested_at_ms);
        self.leave_blocked = request.is_some_and(|request| request.blocked.is_some());
    }
}

/// One-group facts the marmot-app retention sweep prunes on (mdk#2425). The
/// unread leg is computed in storage so the sweep and the unread projection
/// share one read-cursor definition; a wall-clock page scan cannot rank a
/// later-epoch row against the marker correctly.
///
/// Every leg reads the pinned `app_events.retention_expires_at` that the
/// prune deletes on, not `timeline_at` against the group's current policy:
/// a row keeps the expiry of its source epoch's policy, so the two can
/// disagree after a policy change. Rows with NULL expiry never prune and
/// never count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RetentionExpiryScan {
    /// A row's expiry sits inside the clock-skew window
    /// `(skew_now_seconds, now_seconds]`: due by the raw clock, not provably
    /// due under the skew tolerance.
    pub skew_boundary_rows: bool,
    /// A received row due at `now_seconds` is still unread under the
    /// projection's read-cursor comparison.
    pub expired_unread: bool,
    /// A row is due at `skew_now_seconds`: provably expired.
    pub expired_rows: bool,
}

#[derive(Clone, Debug)]
struct AccountGroupRow {
    group_id_hex: String,
    archived: bool,
    pending_confirmation: bool,
    profile_name: String,
    avatar_url: Option<String>,
    avatar: Option<ChatListAvatar>,
    conversation_created_at: u64,
    self_membership: SelfMembership,
}

#[derive(Clone, Debug)]
struct ConversationReadState {
    last_read_message_id_hex: Option<String>,
    last_read_timeline_at: Option<u64>,
    last_read_order_class: Option<u8>,
    last_read_order_primary: Option<u64>,
    last_read_order_phase: Option<u8>,
    last_read_order_at: Option<u64>,
    initialized_at: u64,
    manually_marked_unread: bool,
}

impl ConversationReadState {
    fn canonical_order_key(&self) -> Option<(u8, u64, u8, u64, &str)> {
        Some((
            self.last_read_order_class?,
            self.last_read_order_primary?,
            self.last_read_order_phase?,
            self.last_read_order_at?,
            self.last_read_message_id_hex.as_deref()?,
        ))
    }

    /// True while the state holds a cursor row to compare against. A state
    /// holding only the first-open `initialized_at` stamp has no marker yet.
    fn has_read_marker(&self) -> bool {
        self.canonical_order_key().is_some() || self.last_read_timeline_at.is_some()
    }
}

#[derive(Clone, Debug)]
struct TimelineReadMarker {
    message_id_hex: String,
    source_message_id_hex: Option<String>,
    source_epoch: Option<u64>,
    invalidation_status: Option<String>,
    kind: u64,
    timeline_at: u64,
}

impl TimelineReadMarker {
    /// The read state's five-part key. It leaves out the agent item `seq` the
    /// timeline orders by: agent items are never chat-list activity.
    fn canonical_order_key(&self) -> (u8, u64, u8, u64, &str) {
        let (class, primary, phase, at, _seq, id) =
            crate::app::timeline::canonical_timeline_order_key(
                self.source_message_id_hex.as_deref(),
                self.source_epoch,
                self.invalidation_status.as_deref(),
                self.kind,
                self.timeline_at,
                0,
                &self.message_id_hex,
            );
        (class, primary, phase, at, id)
    }
}

impl SqliteAppStorage {
    pub fn chat_list_rows(&self, query: ChatListQuery) -> StorageResult<Vec<ChatListRow>> {
        self.connection
            .with_deferred_read_only(|conn| chat_list_rows_tx(conn, query))
    }

    // Start with indexed mention candidates, not the full unread projection.
    const FOLDER_UNREAD_MENTIONS_SQL: &str = "SELECT unread.group_id_hex, timeline.tags_json
         FROM chat_list_unread_messages AS unread
             INDEXED BY idx_chat_list_unread_mentions
         CROSS JOIN message_timeline AS timeline
         WHERE unread.mentions_local = 1
           AND timeline.group_id_hex = unread.group_id_hex
           AND timeline.message_id_hex = unread.message_id_hex";

    /// Chats with an unread message whose original tags match the supplied predicate.
    /// The unread membership projection already accounts for read order, imports,
    /// deleted messages, blocked senders, and the receiving account.
    pub fn folder_unread_mentions(
        &self,
        has_typed_mention: impl Fn(&[Vec<String>]) -> bool,
    ) -> StorageResult<Vec<String>> {
        self.connection.with_read_only(|conn| {
            let mut stmt = conn
                .prepare_cached(Self::FOLDER_UNREAD_MENTIONS_SQL)
                .storage()?;
            let mut rows = stmt.query([]).storage()?;
            let mut groups = HashSet::new();
            while let Some(row) = rows.next().storage()? {
                let group: String = row.get(0).storage()?;
                if groups.contains(&group) {
                    continue;
                }
                let tags = crate::tags_from_json(row.get(1).storage()?).unwrap_or_default();
                if has_typed_mention(&tags) {
                    groups.insert(group);
                }
            }
            Ok(groups.into_iter().collect())
        })
    }

    /// Chats with queued submissions or messages still awaiting delivery.
    /// An older pending send can be absent from the latest-message preview.
    pub fn folder_pending_sends(&self) -> StorageResult<Vec<String>> {
        self.connection.with_read_only(|conn| {
            // Folded edits have no timeline row of their own. Their retained
            // submission and source event track ownership and publication.
            let mut stmt = conn
                .prepare_cached(
                    "SELECT group_id_hex FROM local_message_submissions WHERE state = 0
                 UNION
                 SELECT event.group_id_hex
                 FROM app_events AS event INDEXED BY idx_app_events_pending_sent
                 CROSS JOIN account_groups AS chat
                 LEFT JOIN message_timeline AS timeline
                   ON timeline.group_id_hex = event.group_id_hex
                  AND timeline.message_id_hex = event.message_id_hex
                 LEFT JOIN local_message_submissions AS submission
                   ON submission.group_id_hex = event.group_id_hex
                  AND submission.message_id_hex = event.message_id_hex
                 WHERE event.direction = 'sent'
                   AND event.source_message_id_hex IS NULL AND event.invalidated = 0
                   AND chat.group_id_hex = event.group_id_hex
                   AND (submission.state IS NULL OR submission.state IN (0, 1))
                   AND ((timeline.message_id_hex IS NULL AND submission.state = 1)
                        OR (timeline.invalidation_status IS NULL AND timeline.deleted = 0
                            AND timeline.recipient_confirmed = 0))",
                )
                .storage()?;
            stmt.query_map([], |row| row.get(0))
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()
        })
    }

    pub fn chat_list_row(&self, group_id_hex: &str) -> StorageResult<Option<ChatListRow>> {
        self.connection
            .with_deferred_read_only(|conn| chat_list_row_tx(conn, group_id_hex))
    }

    /// One-group scan of the facts the marmot-app retention sweep prunes on
    /// (mdk#2425). `now_seconds` is the time the prune runs at;
    /// `skew_now_seconds` is the same time shifted back by the clock-skew
    /// tolerance. See [`RetentionExpiryScan`] for the returned legs.
    pub fn retention_expiry_scan(
        &self,
        local_account_id_hex: &str,
        group_id_hex: &str,
        now_seconds: u64,
        skew_now_seconds: u64,
    ) -> StorageResult<RetentionExpiryScan> {
        let conn = self.lock()?;
        retention_expiry_scan_tx(
            &conn,
            local_account_id_hex,
            group_id_hex,
            now_seconds,
            skew_now_seconds,
        )
    }

    /// Distinct groups in `app_events` holding at least one row whose pinned
    /// source-epoch retention expiry has reached `now_seconds`, sorted by
    /// group id. Scans the partial index
    /// `idx_app_events_group_retention_expiry` (only rows with
    /// `retention_expires_at IS NOT NULL`, keyed by `(group_id_hex,
    /// retention_expires_at)`) so groups whose current policy is `0` or that
    /// are absent from `chat_list_rows` are still discovered.
    pub fn groups_with_expiring_app_events(&self, now_seconds: u64) -> StorageResult<Vec<String>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT DISTINCT group_id_hex
                 FROM app_events
                 WHERE retention_expires_at IS NOT NULL
                   AND retention_expires_at <= ?1
                 ORDER BY group_id_hex ASC",
            )
            .storage()?;
        stmt.query_map([u64_to_i64(now_seconds)?], |row| row.get(0))
            .storage()?
            .collect::<Result<Vec<String>, _>>()
            .storage()
    }

    /// Direct-conversation candidates for a peer-keyed reuse lookup.
    ///
    /// Returns only rows whose durable projection is currently classified as
    /// [`ChatConversationKind::Direct`] (empty group name and two member accounts)
    /// and whose persisted member index contains `peer_account_id_hex`.
    /// Named chats, 3+ member chats, and Direct chats with a different peer
    /// are excluded in SQL so lookup work does not grow with those rows.
    /// Membership, leave, and disband stamps are applied the same way as
    /// [`Self::chat_list_rows`].
    ///
    /// Candidate order is durable activity (`activity_sort_at DESC`, then
    /// `group_id_hex`), not the pin-first order used by the visible chat
    /// list. Reuse must follow conversation activity, not local pin state.
    ///
    /// The query is driven by `idx_direct_conversation_members_member`, then
    /// joins the matching chat-list rows. It does not scan every chat to
    /// find the peer.
    pub fn direct_conversation_candidate_rows(
        &self,
        peer_account_id_hex: &str,
    ) -> StorageResult<Vec<ChatListRow>> {
        self.connection.with_deferred_read_only(|conn| {
            direct_conversation_candidate_rows_tx(conn, peer_account_id_hex)
        })
    }

    /// Direct groups that still have no peer-index rows.
    ///
    /// Used only by the once-per-open upgrade backfill. Steady-state lookup
    /// does not call this. Malformed or empty group-id hex is omitted so a
    /// corrupt row cannot keep the completion marker unset.
    pub fn unindexed_direct_conversation_group_ids(&self) -> StorageResult<Vec<String>> {
        let conn = self.lock()?;
        let mut statement = conn
            .prepare_cached(
                "SELECT ag.group_id_hex
                 FROM account_groups AS ag
                 JOIN chat_list_rows AS row ON row.group_id_hex = ag.group_id_hex
                 WHERE TRIM(row.group_name) = ''
                   AND ag.member_count = 2
                   AND NOT EXISTS (
                        SELECT 1 FROM direct_conversation_members AS dcm
                        WHERE dcm.group_id_hex = ag.group_id_hex
                   )
                 ORDER BY ag.group_id_hex",
            )
            .storage()?;
        let group_ids = statement
            .query_map([], |row| row.get(0))
            .storage()?
            .collect::<Result<Vec<String>, _>>()
            .storage()?;
        Ok(group_ids
            .into_iter()
            .filter(|group_id_hex| indexable_group_id_hex(group_id_hex))
            .collect())
    }

    /// Pin or unpin one unarchived local chat and return the complete
    /// authoritative pin order after the transaction.
    ///
    /// A newly pinned chat is inserted at the top. Repeating the current state
    /// is idempotent and does not move an existing pin.
    pub fn set_chat_pinned(
        &self,
        group_id_hex: &str,
        pinned: bool,
    ) -> Result<ChatPinState, ChatPinError> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let group_id_hex = group_id_hex.as_ref();
        self.connection.with_transaction(|| {
            let mut conn = self.lock()?;
            let archived = conn
                .query_row_cached(
                    "SELECT archived FROM account_groups WHERE group_id_hex = ?1",
                    params![group_id_hex],
                    |row| row.get::<_, i64>(0),
                )
                .optional()
                .storage()?
                .ok_or_else(|| ChatPinError::UnknownGroup(group_id_hex.to_owned()))?
                != 0;
            if pinned && archived {
                return Err(ChatPinError::ArchivedChat);
            }

            let mut ordered_group_ids = pinned_chat_order_tx(&conn)?;
            let existing = ordered_group_ids
                .iter()
                .position(|candidate| candidate == group_id_hex);
            match (pinned, existing) {
                (true, None) => {
                    ordered_group_ids.insert(0, group_id_hex.to_owned());
                    rewrite_pinned_chat_order_tx(&mut conn, &ordered_group_ids)?;
                }
                (false, Some(position)) => {
                    ordered_group_ids.remove(position);
                    rewrite_pinned_chat_order_tx(&mut conn, &ordered_group_ids)?;
                }
                _ => {}
            }
            Ok(ChatPinState { ordered_group_ids })
        })
    }

    /// Replace the manual order of the complete current pinned set.
    ///
    /// `ordered_group_ids` must contain every currently pinned group exactly
    /// once. This strict compare-and-set contract deliberately rejects stale
    /// client orders with [`ChatPinError::InvalidOrder`] instead of silently
    /// merging them. A client receiving that error should refresh its chat-list
    /// snapshot and retry from the authoritative pinned set.
    pub fn set_pinned_chat_order(
        &self,
        ordered_group_ids: &[String],
    ) -> Result<ChatPinState, ChatPinError> {
        let ordered_group_ids = ordered_group_ids
            .iter()
            .map(|id| canonical_group_id_hex(id).into_owned())
            .collect::<Vec<_>>();
        self.connection.with_transaction(|| {
            let mut conn = self.lock()?;
            for group_id_hex in &ordered_group_ids {
                let exists = conn
                    .query_row_cached(
                        "SELECT EXISTS(
                            SELECT 1 FROM account_groups WHERE group_id_hex = ?1
                         )",
                        params![group_id_hex],
                        |row| row.get::<_, bool>(0),
                    )
                    .storage()?;
                if !exists {
                    return Err(ChatPinError::UnknownGroup(group_id_hex.clone()));
                }
            }
            if ordered_group_ids.iter().collect::<HashSet<_>>().len() != ordered_group_ids.len() {
                return Err(ChatPinError::InvalidOrder(
                    "group ids must not contain duplicates".to_owned(),
                ));
            }

            let current = pinned_chat_order_tx(&conn)?;
            let current_set = current.iter().collect::<HashSet<_>>();
            let requested_set = ordered_group_ids.iter().collect::<HashSet<_>>();
            if current_set != requested_set {
                return Err(ChatPinError::InvalidOrder(
                    "order must contain every currently pinned chat exactly once".to_owned(),
                ));
            }
            if current != ordered_group_ids {
                rewrite_pinned_chat_order_tx(&mut conn, &ordered_group_ids)?;
            }
            Ok(ChatPinState { ordered_group_ids })
        })
    }

    /// Badge aggregate combining `ChatListView::Unread` with active pending invitations.
    /// Archived chats and departed or departing groups contribute nothing.
    /// Each invite and each accepted manual-only reminder contributes one attention
    /// item without adding message counts.
    /// This legacy getter assumes base rows are ready; `account_attention_total`
    /// reports missing base rows explicitly. Neither getter materializes timelines.
    pub fn account_unread_total(&self) -> StorageResult<AccountUnreadTotal> {
        // Preserve this narrow method's legacy readiness behavior. The new
        // screen summary rejects incomplete base rows explicitly.
        let (_, total) = self.account_attention_totals_with_readiness()?;
        Ok(AccountUnreadTotal {
            unread_count: total.unread_count,
            unread_conversations: total.unread_conversations,
            attention_only_conversations: total.attention_only_conversations,
        })
    }

    pub fn ensure_chat_list_rows(
        &self,
        local_account_id_hex: &str,
        mention_classifier: &MentionClassifier<'_>,
    ) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if !chat_list_projection_complete_tx(&conn)? {
                rebuild_all_chat_list_rows_tx(&conn, local_account_id_hex, mention_classifier)?;
            }
            Ok(())
        })
    }

    /// One bounded step of filling the agent session rank and title on rows
    /// projected before they existed, so an upgrade shows titles without
    /// rebuilding the timeline. The account's presentation worker calls this
    /// until it reports no more work; no read path waits for it. Each step is
    /// its own transaction over at most a fixed number of timeline rows and
    /// resumes from a stored cursor, so the writer lock is held briefly and a
    /// restart continues where it stopped. Readiness is tracked apart from the
    /// projection version, so a database whose projection is older than the
    /// version before [`AGENT_SESSION_PROJECTION_VERSION`] is filled too and
    /// still gets its full rebuild later. A projection exactly one version
    /// behind moves to the current one, since this was its only gap. Once
    /// done, checks readiness on the read-only connection.
    pub fn backfill_chat_list_agent_sessions(&self) -> StorageResult<AgentSessionBackfillStep> {
        if self.connection.with_read_only(agent_sessions_ready_tx)? {
            return Ok(AgentSessionBackfillStep::default());
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if agent_sessions_ready_tx(&conn)? {
                return Ok(AgentSessionBackfillStep::default());
            }
            let (group, message) = conn
                .query_row_cached(
                    "SELECT agent_sessions_backfill_group, agent_sessions_backfill_message
                     FROM chat_list_projection_meta WHERE id = 1",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            row.get::<_, Option<String>>(1)?,
                        ))
                    },
                )
                .optional()
                .storage()?
                .unwrap_or_default();
            let (next, changed_groups) = agent_session::backfill_agent_session_ranks_tx(
                &conn,
                (
                    group.as_deref().unwrap_or_default(),
                    message.as_deref().unwrap_or_default(),
                ),
            )?;
            conn.execute_cached(
                "UPDATE chat_list_projection_meta
                 SET agent_sessions_backfill_group = ?1, agent_sessions_backfill_message = ?2,
                     agent_sessions_ready = ?3
                 WHERE id = 1",
                params![
                    next.as_ref().map(|(group, _)| group.as_str()),
                    next.as_ref().map(|(_, message)| message.as_str()),
                    next.is_none(),
                ],
            )
            .storage()?;
            if next.is_none()
                && chat_list_projection_version_tx(&conn)? == AGENT_SESSION_PROJECTION_VERSION - 1
            {
                set_chat_list_projection_version_tx(&conn, AGENT_SESSION_PROJECTION_VERSION)?;
            }
            Ok(AgentSessionBackfillStep {
                changed_groups,
                more: next.is_some(),
            })
        })
    }

    /// Put the agent session columns back as migration 0241 leaves an upgraded
    /// database: no ranks, no titles, the backfill not started, and the
    /// projection at `projection_version`. Clears the unread recount marks,
    /// which the reset's own timeline update would add. Test support only.
    #[cfg(any(test, feature = "test-support"))]
    pub fn restart_agent_session_backfill_for_test(
        &self,
        projection_version: i64,
    ) -> StorageResult<()> {
        self.lock()?
            .execute_batch(&format!(
                "UPDATE message_timeline SET agent_session_version_at = NULL
                    WHERE agent_session_version_at IS NOT NULL;
                 UPDATE chat_list_rows SET agent_session_title = NULL, agent_session_at = NULL,
                    agent_session_agent_hex = NULL, agent_session_message_id_hex = NULL;
                 UPDATE chat_list_projection_meta SET mention_counts_version = {projection_version},
                    agent_sessions_ready = 0, agent_sessions_backfill_group = NULL,
                    agent_sessions_backfill_message = NULL;
                 DELETE FROM chat_list_unread_dirty_messages;"
            ))
            .storage()
    }

    pub fn refresh_chat_list_rows(
        &self,
        local_account_id_hex: &str,
        mention_classifier: &MentionClassifier<'_>,
    ) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            rebuild_all_chat_list_rows_tx(&conn, local_account_id_hex, mention_classifier)
        })
    }

    pub fn refresh_chat_list_row(
        &self,
        local_account_id_hex: &str,
        group_id_hex: &str,
        mention_classifier: &MentionClassifier<'_>,
    ) -> StorageResult<Option<ChatListRow>> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            refresh_chat_list_row_tx(
                &conn,
                local_account_id_hex,
                group_id_hex,
                mention_classifier,
            )
        })
    }

    /// Refresh one chat-list row after a timeline projection changed only the
    /// supplied message ids. Unread membership is reconciled incrementally;
    /// older databases and incomplete projections fall back to a full rebuild.
    pub fn refresh_chat_list_row_for_messages(
        &self,
        local_account_id_hex: &str,
        group_id_hex: &str,
        message_ids_hex: &[String],
        mention_classifier: &MentionClassifier<'_>,
    ) -> StorageResult<Option<ChatListRow>> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            refresh_chat_list_row_for_messages_tx(
                &conn,
                local_account_id_hex,
                group_id_hex,
                message_ids_hex,
                mention_classifier,
            )
        })
    }

    /// Refresh and classify a selected body change in one transaction. Comparing the
    /// stored preview avoids treating older edits or invalidations as content-only updates.
    /// The third value is whether the agent session title is all that changed on
    /// the row: its last message, activity and unread state are as they were.
    pub fn refresh_chat_list_row_for_messages_with_content_change(
        &self,
        local_account_id_hex: &str,
        group_id_hex: &str,
        message_ids_hex: &[String],
        mention_classifier: &MentionClassifier<'_>,
    ) -> StorageResult<(Option<ChatListRow>, bool, bool)> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let group_id_hex = group_id_hex.as_ref();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let before: Option<(String, String, i64, i64)> = conn.query_row_cached(
                "SELECT last_message_id_hex,last_message_preview,last_message_timeline_at,activity_sort_at
                 FROM chat_list_rows WHERE group_id_hex=?1 AND last_message_kind IN (?2,?3)
                 AND last_message_deleted=0 AND last_message_id_hex IS NOT NULL",
                params![
                    group_id_hex,
                    u64_to_i64(MARMOT_APP_EVENT_KIND_CHAT)?,
                    u64_to_i64(NIP22_COMMENT_KIND)?,
                ],
                |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)),
            ).optional().storage()?;
            let shown_before = agent_session::row_activity_and_session_tx(&conn, group_id_hex)?;
            let row = refresh_chat_list_row_for_messages_tx(
                &conn, local_account_id_hex, group_id_hex, message_ids_hex, mention_classifier,
            )?;
            let shown_after = agent_session::row_activity_and_session_tx(&conn, group_id_hex)?;
            let only_agent_session_changed = matches!(
                (shown_before, shown_after),
                (Some((activity_before, session_before)), Some((activity_after, session_after)))
                    if activity_before == activity_after && session_before != session_after
            );
            let changed = before.is_some_and(|(id, body, at, activity)| {
                row.as_ref().is_some_and(|r| Some(r.activity_sort_at) == u64::try_from(activity).ok() &&
                    r.last_message.as_ref().is_some_and(|m| is_chat_text(m.kind) && !m.deleted &&
                        m.message_id_hex == id && Some(m.timeline_at) == u64::try_from(at).ok() && m.plaintext != body))
            });
            Ok((row, changed, only_agent_session_changed))
        })
    }

    /// Persist an exact account-projection delta and materialize one chat-list
    /// row in the same SQLCipher transaction, returning the committed row.
    ///
    /// Group creation uses this boundary so the host-visible row is durable
    /// when the response is handed off, without a second projection commit or
    /// a follow-up storage read merely to assemble that response.
    #[allow(clippy::too_many_arguments)]
    pub fn save_account_projection_delta_and_refresh_chat_list_row(
        &self,
        state: &StoredAccountState,
        max_seen_events: usize,
        max_future_skew_secs: u64,
        frontiers_to_clear: &[(String, u64)],
        application_event_ids_to_ack: &[cgka_traits::MessageId],
        local_account_id_hex: &str,
        group_id_hex: &str,
        mention_classifier: &MentionClassifier<'_>,
    ) -> StorageResult<Option<ChatListRow>> {
        self.connection.with_transaction(|| {
            // `with_transaction` is intentionally nestable on the owning
            // thread, so the projection helper participates in this outer
            // transaction and cannot commit before the chat-list row exists.
            self.save_account_projection_delta_clearing_local_group_deletion_frontiers_and_acking_application_events(
                state,
                max_seen_events,
                max_future_skew_secs,
                frontiers_to_clear,
                application_event_ids_to_ack,
            )?;
            let conn = self.lock()?;
            refresh_chat_list_row_tx(
                &conn,
                local_account_id_hex,
                group_id_hex,
                mention_classifier,
            )
        })
    }

    pub fn initialize_chat_read_state(
        &self,
        local_account_id_hex: &str,
        group_id_hex: &str,
        mention_classifier: &MentionClassifier<'_>,
    ) -> StorageResult<Option<ChatListRow>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let group_id_hex = group_id_hex.as_ref();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let Some(group) = account_group_tx(&conn, group_id_hex)? else {
                return Ok(None);
            };
            if read_state_tx(&conn, group_id_hex)?.is_none() {
                insert_initial_read_state_tx(&conn, group_id_hex, false)?;
            }
            rebuild_chat_list_row_for_group_tx(
                &conn,
                local_account_id_hex,
                group,
                mention_classifier,
            )?;
            chat_list_row_tx(&conn, group_id_hex)
        })
    }

    /// Set or clear the durable manual-unread reminder without moving the
    /// monotonic message read marker.
    pub fn set_chat_manually_unread(
        &self,
        local_account_id_hex: &str,
        group_id_hex: &str,
        manually_unread: bool,
        mention_classifier: &MentionClassifier<'_>,
    ) -> StorageResult<Option<ChatListRow>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let group_id_hex = group_id_hex.as_ref();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let Some(group) = account_group_tx(&conn, group_id_hex)? else {
                return Ok(None);
            };
            let now = unix_now_seconds();
            if read_state_tx(&conn, group_id_hex)?.is_none() {
                // Before a read-state row exists, retained history is implicitly
                // read. Preserve that baseline when creating the manual flag so
                // "mark unread" does not suddenly count the whole backlog.
                insert_initial_read_state_tx(&conn, group_id_hex, manually_unread)?;
            } else {
                conn.execute_cached(
                    "UPDATE conversation_read_state
                     SET manually_marked_unread = ?2, updated_at = ?3
                     WHERE group_id_hex = ?1",
                    params![group_id_hex, bool_i64(manually_unread), u64_to_i64(now)?],
                )
                .storage()?;
            }
            rebuild_chat_list_row_for_group_tx(
                &conn,
                local_account_id_hex,
                group,
                mention_classifier,
            )?;
            chat_list_row_tx(&conn, group_id_hex)
        })
    }

    pub fn mark_timeline_message_read(
        &self,
        local_account_id_hex: &str,
        group_id_hex: &str,
        message_id_hex: &str,
        mention_classifier: &MentionClassifier<'_>,
    ) -> StorageResult<Option<ChatListRow>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let group_id_hex = group_id_hex.as_ref();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if let Some(target) =
                timeline_message_for_read_marker_tx(&conn, group_id_hex, message_id_hex)?
            {
                let target_order = target.canonical_order_key();
                let should_advance = match read_state_tx(&conn, group_id_hex)? {
                    None => true,
                    Some(state) => match state.canonical_order_key() {
                        Some(current_order) => target_order > current_order,
                        None => state
                            .last_read_timeline_at
                            .zip(state.last_read_message_id_hex.as_deref())
                            .is_none_or(|(at, id)| {
                                timeline_tuple_after(
                                    target.timeline_at,
                                    &target.message_id_hex,
                                    at,
                                    id,
                                )
                            }),
                    },
                };

                if should_advance {
                    let (order_class, order_primary, order_phase, order_at, _id) = target_order;
                    conn.execute_cached(
                        "INSERT INTO conversation_read_state (
                            group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                            last_read_order_class, last_read_order_primary,
                            last_read_order_phase, last_read_order_at,
                            initialized_at, updated_at, manually_marked_unread
                         )
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, 0)
                         ON CONFLICT(group_id_hex) DO UPDATE SET
                            last_read_message_id_hex = excluded.last_read_message_id_hex,
                            last_read_timeline_at = excluded.last_read_timeline_at,
                            last_read_order_class = excluded.last_read_order_class,
                            last_read_order_primary = excluded.last_read_order_primary,
                            last_read_order_phase = excluded.last_read_order_phase,
                            last_read_order_at = excluded.last_read_order_at,
                            updated_at = excluded.updated_at,
                            manually_marked_unread = 0",
                        params![
                            group_id_hex,
                            &target.message_id_hex,
                            u64_to_i64(target.timeline_at)?,
                            i64::from(order_class),
                            u64_to_i64(order_primary)?,
                            i64::from(order_phase),
                            u64_to_i64(order_at)?,
                            u64_to_i64(unix_now_seconds())?
                        ],
                    )
                    .storage()?;
                }
            }
            // Explicitly marking a message read clears a manual-only reminder
            // even when the target does not advance the already-newer marker.
            conn.execute_cached(
                "UPDATE conversation_read_state
                 SET manually_marked_unread = 0, updated_at = ?2
                 WHERE group_id_hex = ?1 AND manually_marked_unread != 0",
                params![group_id_hex, u64_to_i64(unix_now_seconds())?],
            )
            .storage()?;
            refresh_chat_list_row_tx(
                &conn,
                local_account_id_hex,
                group_id_hex,
                mention_classifier,
            )
        })
    }
}

fn pinned_chat_order_tx(tx: &Connection) -> Result<Vec<String>, ChatPinError> {
    let mut statement = tx
        .prepare_cached(
            "SELECT group_id_hex
             FROM chat_pin_positions
             ORDER BY ordinal ASC, group_id_hex ASC",
        )
        .storage()?;
    statement
        .query_map([], |row| row.get(0))
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()
        .map_err(Into::into)
}

fn rewrite_pinned_chat_order_tx(
    conn: &mut Connection,
    ordered_group_ids: &[String],
) -> Result<(), ChatPinError> {
    // A savepoint also protects callers that catch this command's error inside an outer
    // transaction and then commit: the guard, source pins and derived keys roll back together.
    let tx = conn.savepoint().storage()?;
    tx.execute_cached(
        "UPDATE chat_list_navigation_meta SET pin_rewrite_in_progress = 1 WHERE id = 1",
        [],
    )
    .storage()?;
    // Reset only previously pinned rows, never the complete chat list. The final order is
    // already normalized by this command, so each insert can stamp its rank with one keyed
    // update, including the ordinal occupied by any pin whose projected row is absent.
    tx.execute_cached(
        "UPDATE chat_list_rows INDEXED BY idx_chat_list_pin_ordinal
        SET list_pin_ordinal = -1, list_pin_position = NULL WHERE list_pin_ordinal >= 0",
        [],
    )
    .storage()?;
    tx.execute_cached("DELETE FROM chat_pin_positions", [])
        .storage()?;
    for (ordinal, group_id_hex) in ordered_group_ids.iter().enumerate() {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let ordinal = i64::try_from(ordinal)
            .map_err(|_| ChatPinError::InvalidOrder("too many pinned chats".to_owned()))?;
        tx.execute_cached(
            "INSERT INTO chat_pin_positions (group_id_hex, ordinal) VALUES (?1, ?2)",
            params![group_id_hex.as_ref(), ordinal],
        )
        .storage()?;
        tx.execute_cached(
            "UPDATE chat_list_rows SET list_pin_ordinal = ?2, list_pin_position = ?2 WHERE group_id_hex = ?1",
            params![group_id_hex.as_ref(), ordinal],
        ).storage()?;
    }
    tx.execute_cached(
        "UPDATE chat_list_navigation_meta SET pin_rewrite_in_progress = 0 WHERE id = 1",
        [],
    )
    .storage()?;
    tx.commit().storage()?;
    Ok(())
}

pub(crate) fn rebuild_all_chat_list_rows_tx(
    tx: &Connection,
    local_account_id_hex: &str,
    mention_classifier: &MentionClassifier<'_>,
) -> StorageResult<()> {
    let groups = account_groups_tx(tx)?;
    for group in groups {
        rebuild_chat_list_row_for_group_tx(tx, local_account_id_hex, group, mention_classifier)?;
    }
    // Upsert in place so durable activity anchors survive a projection rebuild
    // after their preview rows have been securely pruned. Remove only true
    // orphans; normal account-group deletion already cascades this table.
    tx.execute_cached(
        "DELETE FROM chat_list_rows
         WHERE NOT EXISTS (
             SELECT 1 FROM account_groups AS ag
             WHERE ag.group_id_hex = chat_list_rows.group_id_hex
         )",
        [],
    )
    .storage()?;
    // A full rebuild reconciles every derived field covered by the current
    // projection contract, including mentions and kind-1210 activity.
    set_chat_list_projection_version_tx(tx, CHAT_LIST_PROJECTION_VERSION)?;
    Ok(())
}

fn refresh_chat_list_row_tx(
    tx: &Connection,
    local_account_id_hex: &str,
    group_id_hex: &str,
    mention_classifier: &MentionClassifier<'_>,
) -> StorageResult<Option<ChatListRow>> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let group_id_hex = group_id_hex.as_ref();
    let Some(group) = account_group_tx(tx, group_id_hex)? else {
        tx.execute_cached(
            "DELETE FROM chat_list_rows WHERE group_id_hex = ?1",
            params![group_id_hex],
        )
        .storage()?;
        return Ok(None);
    };
    rebuild_chat_list_row_for_group_tx(tx, local_account_id_hex, group, mention_classifier)?;
    chat_list_row_tx(tx, group_id_hex)
}

fn refresh_chat_list_row_for_messages_tx(
    tx: &Connection,
    local_account_id_hex: &str,
    group_id_hex: &str,
    message_ids_hex: &[String],
    mention_classifier: &MentionClassifier<'_>,
) -> StorageResult<Option<ChatListRow>> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let group_id_hex = group_id_hex.as_ref();
    let Some(group) = account_group_tx(tx, group_id_hex)? else {
        tx.execute_cached(
            "DELETE FROM chat_list_rows WHERE group_id_hex = ?1",
            params![group_id_hex],
        )
        .storage()?;
        return Ok(None);
    };
    if message_ids_hex.is_empty()
        || !dirty_unread_messages_are_covered_tx(tx, group_id_hex, message_ids_hex)?
        || !projection_has_rows_tx(
            tx,
            "SELECT EXISTS(
                SELECT 1 FROM chat_list_unread_ready_groups WHERE group_id_hex = ?1
             )",
            params![group_id_hex],
        )?
        || !projection_has_rows_tx(
            tx,
            "SELECT EXISTS(SELECT 1 FROM chat_list_rows WHERE group_id_hex = ?1)",
            params![group_id_hex],
        )?
    {
        rebuild_chat_list_row_for_group_tx(tx, local_account_id_hex, group, mention_classifier)?;
    } else {
        let read_state = read_state_tx(tx, group_id_hex)?;
        let unread = reconcile_unread_messages_tx(
            tx,
            local_account_id_hex,
            &group.group_id_hex,
            message_ids_hex,
            read_state.as_ref(),
            mention_classifier,
        )?;
        write_chat_list_row_for_group_tx(tx, &group, unread, read_state.as_ref())?;
        agent_session::refresh_agent_session_tx(tx, &group.group_id_hex)?;
    }
    chat_list_row_tx(tx, group_id_hex)
}

fn dirty_unread_messages_are_covered_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_ids_hex: &[String],
) -> StorageResult<bool> {
    let supplied_message_ids = message_ids_hex
        .iter()
        .map(String::as_str)
        .collect::<HashSet<_>>();
    let mut statement = tx
        .prepare_cached(
            "SELECT message_id_hex FROM chat_list_unread_dirty_messages
             WHERE group_id_hex = ?1",
        )
        .storage()?;
    let dirty_message_ids = statement
        .query_map(params![group_id_hex], |row| row.get::<_, String>(0))
        .storage()?;
    for dirty_message_id in dirty_message_ids {
        let dirty_message_id = dirty_message_id.storage()?;
        if !supplied_message_ids.contains(dirty_message_id.as_str()) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Current chat-list projection reconciliation version.
///
/// Version 1 covered unread-mention counts (#750). Version 2 additionally
/// projects kind-1210 group-system rows into preview, activity, and unread state
/// (#822). Version 3 materializes per-message unread membership so incremental
/// refreshes do not rescan the unread window. Version 5 counts NIP-22 thread
/// messages as chat activity. Version 6 adds the latest agent session title. The persisted column keeps its legacy `mention_counts_version` name
/// for schema compatibility, but now gates the complete derived-row contract.
const CHAT_LIST_PROJECTION_VERSION: i64 = 6;

/// The projection version that added the agent session title and nothing
/// else; see [`SqliteAppStorage::backfill_chat_list_agent_sessions`].
const AGENT_SESSION_PROJECTION_VERSION: i64 = 6;

const CHAT_LIST_GROUP_ACTIVITY_TYPES: [&str; 5] = [
    GROUP_SYSTEM_TYPE_MEMBER_ADDED,
    GROUP_SYSTEM_TYPE_MEMBER_REMOVED,
    GROUP_SYSTEM_TYPE_MEMBER_LEFT,
    GROUP_SYSTEM_TYPE_ADMIN_ADDED,
    GROUP_SYSTEM_TYPE_ADMIN_REMOVED,
];

/// SQL predicate for activity that should behave like a chat message in the
/// chat list. Kind-1210 also carries metadata changes; #822 intentionally
/// promotes only membership/admin rows, leaving unrelated system events alone.
/// A kind-1111 row is a thread message exactly when the projection gave it a
/// parent; other kind-1111 events stay custom events.
pub(crate) fn chat_list_activity_filter_sql(column_prefix: &str) -> String {
    let group_activity_tags = CHAT_LIST_GROUP_ACTIVITY_TYPES
        .iter()
        .map(|system_type| format!(r#"'[["{GROUP_SYSTEM_TYPE_TAG}","{system_type}"]]'"#))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "({column_prefix}kind IN ({MARMOT_APP_EVENT_KIND_CHAT}, {MARMOT_APP_EVENT_KIND_POLL}) OR \
         ({column_prefix}kind = {NIP22_COMMENT_KIND} AND \
          {column_prefix}reply_to_message_id_hex IS NOT NULL) OR \
         ({column_prefix}kind = {MARMOT_APP_EVENT_KIND_GROUP_SYSTEM} AND \
          {column_prefix}tags_json IN ({group_activity_tags}) AND \
          EXISTS (SELECT 1 FROM account_groups AS activity_group \
                  WHERE activity_group.group_id_hex = {column_prefix}group_id_hex \
                    AND (trim(activity_group.profile_name) != '' OR \
                         (activity_group.member_count IS NOT NULL AND \
                          activity_group.member_count != 2)))))"
    )
}

fn accepted_activity_order_sql(group_id_expression: &str) -> String {
    let accepted_activity_filter = chat_list_activity_filter_sql("accepted.");
    // Walk newest insertions first; the first eligible row is the high water.
    // CROSS JOIN keeps the ordered source index outside the timeline lookup.
    // A row imported from a sibling's history is older history, not new
    // activity, so it never displaces a pending send (mdk#2628 4.2a).
    format!(
        "SELECT accepted_source.insert_order
         FROM app_events AS accepted_source INDEXED BY idx_app_events_accepted_insert_order
         CROSS JOIN message_timeline AS accepted
         WHERE accepted_source.group_id_hex = {group_id_expression}
           AND (accepted_source.direction != 'sent' OR accepted_source.source_message_id_hex IS NOT NULL)
           AND accepted.group_id_hex = accepted_source.group_id_hex
           AND accepted.message_id_hex = accepted_source.message_id_hex
           AND {accepted_activity_filter}
           AND accepted.invalidation_status IS NULL
           AND NOT (
               accepted.direction = 'sent'
               AND accepted.source_message_id_hex IS NULL
           )
           AND NOT EXISTS (
               SELECT 1 FROM app_event_imports AS imported
               WHERE imported.group_id_hex = accepted_source.group_id_hex
                 AND imported.message_id_hex = accepted_source.message_id_hex
           )
         ORDER BY accepted_source.insert_order DESC
         LIMIT 1"
    )
}

fn accepted_activity_insert_order_high_water_sql(group_id_expression: &str) -> String {
    let latest = accepted_activity_order_sql(group_id_expression);
    format!(
        "MAX(
            COALESCE((
                SELECT boundary.accepted_activity_insert_order
                FROM chat_list_rows AS boundary
                WHERE boundary.group_id_hex = {group_id_expression}
            ), 0),
            COALESCE(({latest}), 0)
         )"
    )
}

/// Select at most one pending and one accepted/failed preview candidate.
/// Try the first ordered pending row before sorting the insertion-order range.
/// If that row is stale, the range fallback preserves ordering even when receipt
/// timestamps run backwards. Callers use
/// NOT INDEXED on the outer table to force these rowid seeks instead of a
/// preview-order index scan through rejected pending rows.
pub(crate) fn chat_list_preview_eligibility_sql(
    column_prefix: &str,
    group_id_expression: &str,
) -> String {
    let accepted_high_water = accepted_activity_insert_order_high_water_sql(group_id_expression);
    let activity_filter = chat_list_activity_filter_sql("candidate.");
    let preview_order = chat_list_preview_order_desc("candidate.");
    let preview_class = preview_rank_sql("candidate.");
    format!(
        "{column_prefix}rowid IN (
            SELECT COALESCE((
                SELECT newest.rowid
                FROM (
                    SELECT candidate.rowid, candidate.message_id_hex
                    FROM message_timeline AS candidate INDEXED BY idx_message_timeline_chat_preview
                    WHERE candidate.group_id_hex = {group_id_expression}
                      AND ({preview_class}) = 2
                      AND {activity_filter}
                    ORDER BY candidate.timeline_order_class DESC,
                             candidate.timeline_order_primary DESC,
                             candidate.timeline_order_phase DESC,
                             candidate.timeline_order_at DESC,
                             candidate.message_id_hex DESC
                    LIMIT 1
                ) AS newest
                CROSS JOIN app_events AS source
                WHERE source.group_id_hex = {group_id_expression}
                  AND source.message_id_hex = newest.message_id_hex
                  AND source.insert_order >= {accepted_high_water}
            ), (
                SELECT candidate.rowid
                FROM app_events AS source INDEXED BY idx_app_events_group_insert_order
                CROSS JOIN message_timeline AS candidate
                WHERE source.group_id_hex = {group_id_expression}
                  AND source.insert_order >= {accepted_high_water}
                  AND candidate.group_id_hex = source.group_id_hex
                  AND candidate.message_id_hex = source.message_id_hex
                  AND candidate.direction = 'sent'
                  AND candidate.source_message_id_hex IS NULL
                  AND candidate.invalidation_status IS NULL
                  AND candidate.recipient_confirmed = 0
                  AND {activity_filter}
                ORDER BY {preview_order}
                LIMIT 1
            ))
            UNION ALL
            SELECT rowid FROM (
                SELECT candidate.rowid
                FROM message_timeline AS candidate INDEXED BY idx_message_timeline_chat_preview
                WHERE candidate.group_id_hex = {group_id_expression}
                  AND ({preview_class}) < 2
                  AND {activity_filter}
                  AND (candidate.invalidation_status IS NULL OR (
                      candidate.direction = 'sent'
                      AND candidate.invalidation_status = 'local_publish_failed'
                  ))
                ORDER BY {preview_order}
                LIMIT 1
            )
         )"
    )
}

/// One authoritative latest-preview order for rebuild, completeness, and
/// secure-prune repair. A pending local send stays at the preview head only
/// until accepted activity is first persisted later on this device. The stable
/// `app_events.insert_order` boundary is intentional: relay replay can rewrite
/// `received_at` on an older row and must not make old history look new. The
/// canonical timeline deliberately keeps every unresolved local row at its
/// head, but reusing that unconditional class here lets one orphaned send pin a
/// chat-list preview forever. Failed local sends remain visible in the timeline
/// without outranking accepted history.
pub(crate) fn chat_list_preview_order_desc(column_prefix: &str) -> String {
    let rank = preview_rank_sql(column_prefix);
    format!(
        "{rank} DESC,
         {column_prefix}timeline_order_class DESC,
         {column_prefix}timeline_order_primary DESC,
         {column_prefix}timeline_order_phase DESC,
         {column_prefix}timeline_order_at DESC,
         {column_prefix}message_id_hex DESC"
    )
}

/// Keep this row-local rank aligned with migration 0173's preview index.
/// A recipient-confirmed send (mdk#1291) keeps the rank it had as a failed
/// send: it is delivered, but it still has no accepted-history position, and
/// a send that failed before its commit has no source epoch, so its canonical
/// order would place it above newer accepted history.
fn preview_rank_sql(column_prefix: &str) -> String {
    format!(
        "CASE
            WHEN {column_prefix}direction = 'sent'
             AND ({column_prefix}invalidation_status = 'local_publish_failed'
                  OR {column_prefix}recipient_confirmed = 1) THEN 0
            WHEN {column_prefix}direction = 'sent'
             AND {column_prefix}source_message_id_hex IS NULL
             AND {column_prefix}invalidation_status IS NULL THEN 2
            ELSE 1
         END"
    )
}

/// A `message_timeline` row's delivery state, spelled as
/// [`ChatListMessageDeliveryState::as_str`]. A recipient-confirmed send
/// (mdk#1291) is delivered although no relay acceptance names it.
pub(crate) fn chat_list_delivery_state_sql(column_prefix: &str) -> String {
    format!(
        "CASE
            WHEN {column_prefix}direction != 'sent' THEN 'not_applicable'
            WHEN {column_prefix}recipient_confirmed = 1 THEN 'delivered'
            WHEN {column_prefix}invalidation_status = 'local_publish_failed' THEN 'failed'
            WHEN {column_prefix}source_message_id_hex IS NULL THEN 'pending'
            ELSE 'delivered'
         END"
    )
}

struct LatestChatListMessage {
    preview: ChatListMessagePreview,
    canonical_order_prefix: (u8, u64, u8, u64),
}

fn chat_list_projection_version_tx(tx: &Connection) -> StorageResult<i64> {
    Ok(tx
        .query_row_cached(
            "SELECT mention_counts_version FROM chat_list_projection_meta WHERE id = 1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .storage()?
        .unwrap_or(0))
}

/// Whether every row's agent session title has been computed after the title columns were added.
fn agent_sessions_ready_tx(tx: &Connection) -> StorageResult<bool> {
    Ok(tx
        .query_row_cached(
            "SELECT agent_sessions_ready FROM chat_list_projection_meta WHERE id = 1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .storage()?
        .is_some_and(|ready| ready != 0))
}

fn set_chat_list_projection_version_tx(tx: &Connection, version: i64) -> StorageResult<()> {
    tx.execute_cached(
        "UPDATE chat_list_projection_meta SET mention_counts_version = ?1 WHERE id = 1",
        params![version],
    )
    .storage()?;
    Ok(())
}

/// Deliberately does not consider pending-leave state.
/// `ChatListRow::leave_requested_at_ms` is derived at read time rather than
/// materialized, so there is no stored value that can drift out of date — and
/// comparing a read-time-only field here would mark every row stale forever.
fn chat_list_projection_complete_tx(tx: &Connection) -> StorageResult<bool> {
    if chat_list_projection_version_tx(tx)? < CHAT_LIST_PROJECTION_VERSION {
        return Ok(false);
    }
    let activity_filter = chat_list_activity_filter_sql("mt.");
    let preview_order = chat_list_preview_order_desc("mt.");
    let preview_eligibility = chat_list_preview_eligibility_sql("mt.", "ag.group_id_hex");
    let accepted_high_water = accepted_activity_insert_order_high_water_sql("ag.group_id_hex");
    if projection_has_rows_tx(
        tx,
        "SELECT EXISTS(
                SELECT 1
                FROM account_groups AS ag
                LEFT JOIN chat_list_rows AS row
                    ON row.group_id_hex = ag.group_id_hex
                WHERE row.group_id_hex IS NULL
             )",
        [],
    )? {
        return Ok(false);
    }
    if projection_has_rows_tx(
        tx,
        "SELECT EXISTS(SELECT 1 FROM chat_list_unread_dirty_messages)",
        [],
    )? {
        return Ok(false);
    }
    if projection_has_rows_tx(
        tx,
        "SELECT EXISTS(
            SELECT 1 FROM account_groups AS ag
            LEFT JOIN chat_list_unread_ready_groups AS ready
                ON ready.group_id_hex = ag.group_id_hex
            WHERE ready.group_id_hex IS NULL
         )",
        [],
    )? {
        return Ok(false);
    }
    if projection_has_rows_tx(
        tx,
        "SELECT EXISTS(
                SELECT 1
                FROM chat_list_rows AS row
                LEFT JOIN account_groups AS ag
                    ON ag.group_id_hex = row.group_id_hex
                WHERE ag.group_id_hex IS NULL
             )",
        [],
    )? {
        return Ok(false);
    }
    if projection_has_rows_tx(
        tx,
        "SELECT EXISTS(
                SELECT 1
                FROM account_groups AS ag
                LEFT JOIN account_group_app_components AS avatar_url
                    ON avatar_url.group_id_hex = ag.group_id_hex
                   AND avatar_url.component_id = ?1
                JOIN chat_list_rows AS row
                    ON row.group_id_hex = ag.group_id_hex
                WHERE row.archived IS NOT ag.archived
                   OR row.pending_confirmation IS NOT ag.pending_confirmation
                   OR row.title IS NOT CASE
                        WHEN trim(ag.profile_name) = '' THEN ag.group_id_hex
                        ELSE ag.profile_name
                      END
                   OR row.group_name IS NOT ag.profile_name
                   OR row.avatar_image_hash_hex IS NOT ag.image_hash_hex
                   OR row.avatar_image_key_hex IS NOT ag.image_key_hex
                   OR row.avatar_image_nonce_hex IS NOT ag.image_nonce_hex
                   OR row.avatar_image_upload_key_hex IS NOT ag.image_upload_key_hex
                   OR row.avatar_media_type IS NOT ag.image_media_type
                   OR (row.avatar_url IS NOT NULL AND avatar_url.component_data_hex IS NULL)
                   -- Normalize like `SelfMembership::from_storage` (unknown ->
                   -- 'member'), matching what a rebuild stores, so a value from a
                   -- newer schema does not look perpetually stale.
                   OR row.self_membership IS NOT CASE ag.self_membership
                        WHEN 'left' THEN 'left'
                        WHEN 'removed' THEN 'removed'
                        WHEN 'device_removed' THEN 'device_removed'
                        ELSE 'member'
                      END
                   OR row.conversation_created_at IS NOT ag.conversation_created_at
                   OR row.updated_at < COALESCE(avatar_url.updated_at, 0)
                   OR row.updated_at < ag.updated_at
             )",
        params![GROUP_AVATAR_URL_COMPONENT_ID],
    )? {
        return Ok(false);
    }
    // Migration 0141 added `last_message_tags_json` as nullable. Existing
    // rows with a last message have NULL tags until rebuilt, so detect them
    // here and force a rebuild.
    if projection_has_rows_tx(
        tx,
        "SELECT EXISTS(
                SELECT 1
                FROM chat_list_rows AS row
                WHERE row.last_message_id_hex IS NOT NULL
                   AND row.last_message_tags_json IS NULL
             )",
        [],
    )? {
        return Ok(false);
    }
    if projection_has_rows_tx(
        tx,
        "SELECT EXISTS(
                SELECT 1
                FROM conversation_read_state AS read_state
                JOIN chat_list_rows AS row
                    ON row.group_id_hex = read_state.group_id_hex
                WHERE row.last_read_message_id_hex IS NOT read_state.last_read_message_id_hex
                   OR row.last_read_timeline_at IS NOT read_state.last_read_timeline_at
                   OR row.manually_marked_unread IS NOT read_state.manually_marked_unread
                   OR row.updated_at < read_state.updated_at
             )",
        [],
    )? {
        return Ok(false);
    }
    let delivery_state = chat_list_delivery_state_sql("mt.");
    if projection_has_rows_tx(
        tx,
        &format!(
            "SELECT EXISTS(
                SELECT 1
                FROM account_groups AS ag
                JOIN chat_list_rows AS row
                    ON row.group_id_hex = ag.group_id_hex
                WHERE row.updated_at < COALESCE((
                        SELECT MAX(mt.received_at)
                        FROM message_timeline AS mt
                        WHERE mt.group_id_hex = ag.group_id_hex
                     ), 0)
                   OR (
                        row.last_message_id_hex,
                        row.last_message_sender,
                        row.last_message_preview,
                        row.last_message_kind,
                        row.last_message_timeline_at,
                        row.last_message_media_json,
                        row.last_message_tags_json
                     ) IS NOT (
                        -- Tags are compared as the writers store them: `[]`
                        -- for a deleted or unreadable row, otherwise the
                        -- timeline's own serialization.
                        SELECT mt.message_id_hex, mt.sender, mt.plaintext,
                               mt.kind, mt.timeline_at, mt.media_json,
                               CASE
                                   WHEN mt.deleted != 0 OR json_valid(mt.tags_json) = 0
                                       THEN '[]'
                                   ELSE mt.tags_json
                               END
                        FROM message_timeline AS mt NOT INDEXED
                        WHERE mt.group_id_hex = ag.group_id_hex
                          AND {activity_filter}
                          AND {preview_eligibility}
                          AND (
                              mt.invalidation_status IS NULL
                              OR (
                                  mt.direction = 'sent'
                                  AND mt.invalidation_status = 'local_publish_failed'
                              )
                          )
                        ORDER BY {preview_order}
                        LIMIT 1
                     )
                   OR row.last_message_deleted IS NOT COALESCE((
                        SELECT mt.deleted
                        FROM message_timeline AS mt
                        WHERE mt.group_id_hex = ag.group_id_hex
                          AND mt.message_id_hex = row.last_message_id_hex
                     ), 0)
                   OR row.last_message_deletion_source IS NOT COALESCE((
                        SELECT mt.deletion_source FROM message_timeline AS mt
                        WHERE mt.group_id_hex = ag.group_id_hex AND mt.message_id_hex = row.last_message_id_hex
                     ), 'unknown')
                   OR row.last_message_delivery_state IS NOT COALESCE((
                        SELECT {delivery_state}
                        FROM message_timeline AS mt
                        WHERE mt.group_id_hex = ag.group_id_hex
                          AND mt.message_id_hex = row.last_message_id_hex
                     ), 'not_applicable')
                   OR row.activity_sort_at IS NOT COALESCE(NULLIF(MAX(
                        row.retained_activity_sort_at,
                        COALESCE(row.last_message_timeline_at, 0),
                        COALESCE((
                            SELECT read_state.last_read_timeline_at
                            FROM conversation_read_state AS read_state
                            WHERE read_state.group_id_hex = ag.group_id_hex
                        ), 0)
                     ), 0), ag.conversation_created_at)
                   OR row.accepted_activity_insert_order < {accepted_high_water}
             )"
        ),
        [],
    )? {
        return Ok(false);
    }
    Ok(true)
}

fn projection_has_rows_tx<P: Params>(tx: &Connection, sql: &str, params: P) -> StorageResult<bool> {
    let exists: i64 = tx
        .query_row_cached(sql, params, |row| row.get(0))
        .storage()?;
    Ok(exists != 0)
}

/// Deliberately writes no pending-leave state. `ChatListRow::leave_requested_at_ms`
/// is derived from `cgka_leave_requests` when the row is *read*, so there is no
/// column here to keep in sync and no rebuild to trigger when the engine clears a
/// leave request behind the projection's back.
fn rebuild_chat_list_row_for_group_tx(
    tx: &Connection,
    local_account_id_hex: &str,
    group: AccountGroupRow,
    mention_classifier: &MentionClassifier<'_>,
) -> StorageResult<()> {
    let read_state = read_state_tx(tx, &group.group_id_hex)?;
    let unread = rebuild_unread_membership_tx(
        tx,
        local_account_id_hex,
        &group.group_id_hex,
        read_state.as_ref(),
        mention_classifier,
    )?;
    write_chat_list_row_for_group_tx(tx, &group, unread, read_state.as_ref())?;
    agent_session::refresh_agent_session_tx(tx, &group.group_id_hex)?;
    tx.execute_cached(
        "DELETE FROM chat_list_unread_dirty_messages WHERE group_id_hex = ?1",
        params![group.group_id_hex],
    )
    .storage()?;
    tx.execute_cached(
        "INSERT INTO chat_list_unread_ready_groups (group_id_hex) VALUES (?1)
         ON CONFLICT(group_id_hex) DO NOTHING",
        params![group.group_id_hex],
    )
    .storage()?;
    Ok(())
}

fn write_chat_list_row_for_group_tx(
    tx: &Connection,
    group: &AccountGroupRow,
    unread: UnreadSummary,
    read_state: Option<&ConversationReadState>,
) -> StorageResult<()> {
    // Account projection can lag the timeline, so a newly inserted group
    // alone does not prove that there is no activity. Check under the same
    // transaction before skipping the preview queries for an unopened chat.
    let (latest, accepted_activity_insert_order) = if read_state.is_none()
        && !projection_has_rows_tx(
            tx,
            "SELECT EXISTS(SELECT 1 FROM message_timeline WHERE group_id_hex = ?1)",
            params![group.group_id_hex],
        )? {
        (None, 0)
    } else {
        (
            latest_chat_list_activity_tx(tx, &group.group_id_hex)?,
            latest_accepted_activity_insert_order_tx(tx, &group.group_id_hex)?.unwrap_or(0),
        )
    };
    let latest_message = latest.as_ref().map(|latest| &latest.preview);
    let latest_tags_json = latest_message
        .map(|message| serde_json::to_string(&message.tags))
        .transpose()
        .map_err(|err| StorageError::Serialization(err.to_string()))?;
    // The chat's latest activity, 0 when it has none. Creation orders only a
    // chat with no activity: a device that stores a chat after it began (a
    // sibling's copy, a restore) anchors creation after the history it then
    // imports (mdk#3580).
    let activity = latest_message
        .map(|message| message.timeline_at)
        .into_iter()
        .chain(
            read_state
                .as_ref()
                .and_then(|state| state.last_read_timeline_at),
        )
        .fold(0, u64::max);
    let now = unix_now_seconds();
    tx.execute_cached(
        "INSERT INTO chat_list_rows (
            group_id_hex, archived, pending_confirmation, title, group_name,
            avatar_url,
            avatar_image_hash_hex, avatar_image_key_hex, avatar_image_nonce_hex,
            avatar_image_upload_key_hex, avatar_media_type,
            last_message_id_hex, last_message_sender, last_message_preview,
            last_message_kind, last_message_tags_json, last_message_timeline_at,
            last_message_deleted, last_message_media_json, last_message_delivery_state,
            unread_count, manually_marked_unread, unread_mention_count,
            first_unread_message_id_hex,
            last_read_message_id_hex, last_read_timeline_at,
            conversation_created_at, activity_sort_at, retained_activity_sort_at,
            accepted_activity_insert_order, updated_at, self_membership, last_message_deletion_source
         )
         VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
            ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20,
            ?21, ?22, ?23, ?24, ?25, ?26, ?27, COALESCE(NULLIF(?28, 0), ?27), 0, ?29, ?30, ?31, ?32
         )
         ON CONFLICT(group_id_hex) DO UPDATE SET
            archived = excluded.archived,
            pending_confirmation = excluded.pending_confirmation,
            title = excluded.title,
            group_name = excluded.group_name,
            avatar_url = excluded.avatar_url,
            avatar_image_hash_hex = excluded.avatar_image_hash_hex,
            avatar_image_key_hex = excluded.avatar_image_key_hex,
            avatar_image_nonce_hex = excluded.avatar_image_nonce_hex,
            avatar_image_upload_key_hex = excluded.avatar_image_upload_key_hex,
            avatar_media_type = excluded.avatar_media_type,
            last_message_id_hex = excluded.last_message_id_hex,
            last_message_sender = excluded.last_message_sender,
            last_message_preview = excluded.last_message_preview,
            last_message_kind = excluded.last_message_kind,
            last_message_tags_json = excluded.last_message_tags_json,
            last_message_timeline_at = excluded.last_message_timeline_at,
            last_message_deleted = excluded.last_message_deleted,
            last_message_media_json = excluded.last_message_media_json,
            last_message_delivery_state = excluded.last_message_delivery_state,
            unread_count = excluded.unread_count,
            manually_marked_unread = excluded.manually_marked_unread,
            unread_mention_count = excluded.unread_mention_count,
            first_unread_message_id_hex = excluded.first_unread_message_id_hex,
            last_read_message_id_hex = excluded.last_read_message_id_hex,
            last_read_timeline_at = excluded.last_read_timeline_at,
            conversation_created_at = excluded.conversation_created_at,
            activity_sort_at = COALESCE(
                NULLIF(MAX(?28, chat_list_rows.retained_activity_sort_at), 0),
                excluded.conversation_created_at
            ),
            retained_activity_sort_at = chat_list_rows.retained_activity_sort_at,
            accepted_activity_insert_order = MAX(
                chat_list_rows.accepted_activity_insert_order,
                excluded.accepted_activity_insert_order
            ),
            updated_at = excluded.updated_at,
            self_membership = excluded.self_membership,
            last_message_deletion_source = excluded.last_message_deletion_source",
        params![
            &group.group_id_hex,
            bool_i64(group.archived),
            bool_i64(group.pending_confirmation),
            chat_title(group),
            &group.profile_name,
            group.avatar_url.as_deref(),
            group
                .avatar
                .as_ref()
                .map(|avatar| avatar.image_hash_hex.as_str())
                .unwrap_or(""),
            group
                .avatar
                .as_ref()
                .map(|avatar| avatar.image_key_hex.as_str())
                .unwrap_or(""),
            group
                .avatar
                .as_ref()
                .map(|avatar| avatar.image_nonce_hex.as_str())
                .unwrap_or(""),
            group
                .avatar
                .as_ref()
                .map(|avatar| avatar.image_upload_key_hex.as_str())
                .unwrap_or(""),
            group
                .avatar
                .as_ref()
                .and_then(|avatar| avatar.media_type.as_deref()),
            latest_message.map(|message| message.message_id_hex.as_str()),
            latest_message.map(|message| message.sender.as_str()),
            latest_message.map(|message| message.plaintext.as_str()),
            optional_u64_to_i64(latest_message.map(|message| message.kind))?,
            latest_tags_json.as_deref(),
            optional_u64_to_i64(latest_message.map(|message| message.timeline_at))?,
            latest_message
                .map(|message| bool_i64(message.deleted))
                .unwrap_or(0),
            latest_message.and_then(|message| message.media_json.as_deref()),
            latest_message
                .map(|message| message.delivery_state.as_str())
                .unwrap_or_else(|| ChatListMessageDeliveryState::NotApplicable.as_str()),
            u64_to_i64(unread.count)?,
            bool_i64(
                read_state
                    .as_ref()
                    .is_some_and(|state| state.manually_marked_unread)
            ),
            u64_to_i64(unread.mention_count)?,
            unread.first_message_id.as_deref(),
            read_state
                .as_ref()
                .and_then(|state| state.last_read_message_id_hex.as_deref()),
            optional_u64_to_i64(
                read_state
                    .as_ref()
                    .and_then(|state| state.last_read_timeline_at)
            )?,
            u64_to_i64(group.conversation_created_at)?,
            u64_to_i64(activity)?,
            accepted_activity_insert_order,
            u64_to_i64(now)?,
            group.self_membership.as_str(),
            latest_message.map(|m| m.deletion_source).unwrap_or_default().as_str(),
        ],
    )
    .storage()?;
    Ok(())
}

/// Chat messages and thread messages: the preview kinds whose text carries
/// mentions and can be edited. The activity filter has already kept only
/// kind-1111 rows that are thread messages.
fn is_chat_text(kind: u64) -> bool {
    kind == MARMOT_APP_EVENT_KIND_CHAT || kind == NIP22_COMMENT_KIND
}

#[derive(Clone, Debug)]
struct UnreadSummary {
    count: u64,
    mention_count: u64,
    first_message_id: Option<String>,
}

struct UnreadMembership {
    mentions_local: bool,
    order_class: i64,
    order_primary: i64,
    order_phase: i64,
    order_at: i64,
}

fn reconcile_unread_messages_tx(
    tx: &Connection,
    local_account_id_hex: &str,
    group_id_hex: &str,
    message_ids_hex: &[String],
    read_state: Option<&ConversationReadState>,
    mention_classifier: &MentionClassifier<'_>,
) -> StorageResult<UnreadSummary> {
    let (stored_count, stored_mention_count): (i64, i64) = tx
        .query_row_cached(
            "SELECT unread_count, unread_mention_count
             FROM chat_list_rows WHERE group_id_hex = ?1",
            params![group_id_hex],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .storage()?;
    let mut count_delta = 0i64;
    let mut mention_delta = 0i64;
    let mut seen = HashSet::with_capacity(message_ids_hex.len());
    for message_id_hex in message_ids_hex {
        if !seen.insert(message_id_hex) {
            continue;
        }
        let old_mentions = tx
            .query_row_cached(
                "SELECT mentions_local FROM chat_list_unread_messages
                 WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                params![group_id_hex, message_id_hex],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .storage()?;
        let current = unread_membership_for_message_tx(
            tx,
            local_account_id_hex,
            group_id_hex,
            message_id_hex,
            read_state,
            mention_classifier,
        )?;
        match (old_mentions, current) {
            (None, None) => {}
            (Some(old), None) => {
                tx.execute_cached(
                    "DELETE FROM chat_list_unread_messages
                     WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                    params![group_id_hex, message_id_hex],
                )
                .storage()?;
                count_delta -= 1;
                mention_delta -= old;
            }
            (old, Some(current)) => {
                tx.execute_cached(
                    "INSERT INTO chat_list_unread_messages (
                        group_id_hex, message_id_hex, mentions_local,
                        timeline_order_class, timeline_order_primary,
                        timeline_order_phase, timeline_order_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(group_id_hex, message_id_hex) DO UPDATE SET
                        mentions_local = excluded.mentions_local,
                        timeline_order_class = excluded.timeline_order_class,
                        timeline_order_primary = excluded.timeline_order_primary,
                        timeline_order_phase = excluded.timeline_order_phase,
                        timeline_order_at = excluded.timeline_order_at",
                    params![
                        group_id_hex,
                        message_id_hex,
                        bool_i64(current.mentions_local),
                        current.order_class,
                        current.order_primary,
                        current.order_phase,
                        current.order_at,
                    ],
                )
                .storage()?;
                if let Some(old) = old {
                    mention_delta += bool_i64(current.mentions_local) - old;
                } else {
                    count_delta += 1;
                    mention_delta += bool_i64(current.mentions_local);
                }
            }
        }
        tx.execute_cached(
            "DELETE FROM chat_list_unread_dirty_messages
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group_id_hex, message_id_hex],
        )
        .storage()?;
    }
    let first_message_id = tx
        .query_row_cached(
            "SELECT message_id_hex
             FROM chat_list_unread_messages
             WHERE group_id_hex = ?1
             ORDER BY timeline_order_class, timeline_order_primary,
                      timeline_order_phase, timeline_order_at, message_id_hex
             LIMIT 1",
            params![group_id_hex],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .storage()?;
    Ok(UnreadSummary {
        count: i64_to_u64(stored_count + count_delta)?,
        mention_count: i64_to_u64(stored_mention_count + mention_delta)?,
        first_message_id,
    })
}

// Edits affect presentation, while mention eligibility stays on the original message.
const ORIGINAL_PLAINTEXT_SQL: &str = "COALESCE((SELECT original.plaintext FROM app_events AS original WHERE original.group_id_hex=message_timeline.group_id_hex AND original.message_id_hex=message_timeline.message_id_hex), plaintext)";
/// A row imported from a sibling's history never counts as unread (mdk#2628
/// 4.2a). The read marker stays this device's own read, so an import never
/// moves it.
const NOT_IMPORTED_SQL: &str = "NOT EXISTS (SELECT 1 FROM app_event_imports AS imported WHERE imported.group_id_hex=message_timeline.group_id_hex AND imported.message_id_hex=message_timeline.message_id_hex)";

/// An agent's own words in a thread under one of its agent items never count as
/// unread (marmot-agents D-122). `marmot_agent_thread_words` is the Rust rule
/// that also keeps them silent, so the two cannot drift.
const NOT_AGENT_THREAD_WORDS_SQL: &str = "NOT marmot_agent_thread_words(kind, tags_json, sender)";

/// WHERE clause + parameters selecting rows that sort after a conversation's
/// read cursor: the single definition of "unread" shared by the projection
/// and the retention sweep (mdk#2425). Placeholders are numbered from
/// `first_param`. Canonical order-key markers compare the five-column
/// accepted-history key; legacy markers without one fall back to the
/// `(timeline_at, message_id_hex)` pair; a marker-less state counts rows
/// newer than its first-open initialization stamp.
fn unread_cursor_clause(
    read_state: &ConversationReadState,
    first_param: usize,
) -> StorageResult<(String, Vec<rusqlite::types::Value>)> {
    if let Some((class, primary, phase, at, id)) = read_state.canonical_order_key() {
        Ok((
            format!(
                "(timeline_order_class, timeline_order_primary,
                  timeline_order_phase, timeline_order_at, message_id_hex)
                    > (?{}, ?{}, ?{}, ?{}, ?{})",
                first_param,
                first_param + 1,
                first_param + 2,
                first_param + 3,
                first_param + 4
            ),
            vec![
                rusqlite::types::Value::Integer(i64::from(class)),
                rusqlite::types::Value::Integer(u64_to_i64(primary)?),
                rusqlite::types::Value::Integer(i64::from(phase)),
                rusqlite::types::Value::Integer(u64_to_i64(at)?),
                rusqlite::types::Value::Text(id.to_owned()),
            ],
        ))
    } else if let Some(last_read_at) = read_state.last_read_timeline_at {
        let marker_id = read_state.last_read_message_id_hex.as_deref().unwrap_or("");
        Ok((
            format!(
                "(timeline_at > ?{0} OR (timeline_at = ?{0} AND message_id_hex > ?{1}))",
                first_param,
                first_param + 1
            ),
            vec![
                rusqlite::types::Value::Integer(u64_to_i64(last_read_at)?),
                rusqlite::types::Value::Text(marker_id.to_owned()),
            ],
        ))
    } else {
        Ok((
            format!("timeline_at > ?{first_param}"),
            vec![rusqlite::types::Value::Integer(u64_to_i64(
                read_state.initialized_at,
            )?)],
        ))
    }
}

fn unread_membership_for_message_tx(
    tx: &Connection,
    local_account_id_hex: &str,
    group_id_hex: &str,
    message_id_hex: &str,
    read_state: Option<&ConversationReadState>,
    mention_classifier: &MentionClassifier<'_>,
) -> StorageResult<Option<UnreadMembership>> {
    let Some(read_state) = read_state else {
        return Ok(None);
    };
    let (where_sql, marker_params) = unread_cursor_clause(read_state, 4)?;
    let activity_filter = chat_list_activity_filter_sql("");
    let sql = format!(
        "SELECT {ORIGINAL_PLAINTEXT_SQL}, tags_json, kind, timeline_order_class,
                timeline_order_primary, timeline_order_phase, timeline_order_at
         FROM message_timeline
         WHERE group_id_hex = ?1 AND sender NOT IN (SELECT public_key FROM user_blocks) AND sender != ?2 AND message_id_hex = ?3
           AND {activity_filter} AND deleted = 0
           AND invalidation_status IS NULL AND {NOT_IMPORTED_SQL}
           AND {NOT_AGENT_THREAD_WORDS_SQL} AND {where_sql}"
    );
    let mut query_params = vec![
        rusqlite::types::Value::Text(group_id_hex.to_owned()),
        rusqlite::types::Value::Text(local_account_id_hex.to_owned()),
        rusqlite::types::Value::Text(message_id_hex.to_owned()),
    ];
    query_params.extend(marker_params);
    tx.query_row_cached(&sql, rusqlite::params_from_iter(query_params), |row| {
        let plaintext: String = row.get(0)?;
        let tags_json: String = row.get(1)?;
        let kind = row.get::<_, i64>(2)? as u64;
        let tags = crate::tags_from_json(tags_json).unwrap_or_default();
        Ok(UnreadMembership {
            mentions_local: is_chat_text(kind) && mention_classifier(&plaintext, &tags),
            order_class: row.get(3)?,
            order_primary: row.get(4)?,
            order_phase: row.get(5)?,
            order_at: row.get(6)?,
        })
    })
    .optional()
    .storage()
}

fn rebuild_unread_membership_tx(
    tx: &Connection,
    local_account_id_hex: &str,
    group_id_hex: &str,
    read_state: Option<&ConversationReadState>,
    mention_classifier: &MentionClassifier<'_>,
) -> StorageResult<UnreadSummary> {
    tx.execute_cached(
        "DELETE FROM chat_list_unread_messages WHERE group_id_hex = ?1",
        params![group_id_hex],
    )
    .storage()?;
    let Some(read_state) = read_state else {
        return Ok(UnreadSummary {
            count: 0,
            mention_count: 0,
            first_message_id: None,
        });
    };
    let (where_sql, marker_params) = unread_cursor_clause(read_state, 3)?;
    // Derive count + first-unread id + mention_count from one ordered scan over
    // the unread window. Persisted canonical anchors use the same accepted-history
    // key as timeline pagination even after retention prunes the marker row.
    // Legacy states without a canonical anchor retain their wall-clock unread
    // predicate, then use the canonical tuple to order that unread set just as
    // incremental reconciliation does.
    let order_sql = "timeline_order_class ASC,
              timeline_order_primary ASC,
              timeline_order_phase ASC,
              timeline_order_at ASC,
              message_id_hex ASC";
    let activity_filter = chat_list_activity_filter_sql("");
    let scan_sql = format!(
        "SELECT message_id_hex, {ORIGINAL_PLAINTEXT_SQL}, tags_json, kind,
                timeline_order_class, timeline_order_primary,
                timeline_order_phase, timeline_order_at
         FROM message_timeline
         WHERE group_id_hex = ?1
           AND {activity_filter}
           AND deleted = 0
           AND invalidation_status IS NULL
           AND sender NOT IN (SELECT public_key FROM user_blocks) AND sender != ?2
           AND {NOT_IMPORTED_SQL}
           AND {NOT_AGENT_THREAD_WORDS_SQL}
           AND {where_sql}
         ORDER BY {order_sql}"
    );
    let mut query_params = vec![
        rusqlite::types::Value::Text(group_id_hex.to_owned()),
        rusqlite::types::Value::Text(local_account_id_hex.to_owned()),
    ];
    query_params.extend(marker_params);
    let mut scan_stmt = tx.prepare_cached(&scan_sql).storage()?;
    let mut scan_rows = scan_stmt
        .query(rusqlite::params_from_iter(query_params))
        .storage()?;
    let mut count: u64 = 0;
    let mut mention_count: u64 = 0;
    let mut first_message_id: Option<String> = None;
    while let Some(row) = scan_rows.next().storage()? {
        let message_id_hex: String = row.get(0).storage()?;
        let plaintext: String = row.get(1).storage()?;
        let tags_json: String = row.get(2).storage()?;
        let kind = i64_to_u64(row.get(3).storage()?)?;
        let timeline_order_class: i64 = row.get(4).storage()?;
        let timeline_order_primary: i64 = row.get(5).storage()?;
        let timeline_order_phase: i64 = row.get(6).storage()?;
        let timeline_order_at: i64 = row.get(7).storage()?;
        if first_message_id.is_none() {
            first_message_id = Some(message_id_hex.clone());
        }
        count += 1;
        let tags = crate::tags_from_json(tags_json).unwrap_or_default();
        let mentions_local = is_chat_text(kind) && mention_classifier(&plaintext, &tags);
        if mentions_local {
            mention_count += 1;
        }
        tx.execute_cached(
            "INSERT INTO chat_list_unread_messages (
                group_id_hex, message_id_hex, mentions_local,
                timeline_order_class, timeline_order_primary,
                timeline_order_phase, timeline_order_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                group_id_hex,
                &message_id_hex,
                bool_i64(mentions_local),
                timeline_order_class,
                timeline_order_primary,
                timeline_order_phase,
                timeline_order_at,
            ],
        )
        .storage()?;
    }
    Ok(UnreadSummary {
        count,
        mention_count,
        first_message_id,
    })
}

fn timeline_exists_tx(
    tx: &Connection,
    sql: &str,
    params: &[rusqlite::types::Value],
) -> StorageResult<bool> {
    tx.query_row_cached(sql, rusqlite::params_from_iter(params.iter()), |row| {
        row.get::<_, i64>(0)
    })
    .storage()
    .map(|value| value != 0)
}

/// Read-side facts for the marmot-app retention sweep (mdk#2425). The unread
/// leg reuses [`unread_cursor_clause`] under the projection's exact row
/// universe, so the sweep cannot classify a row as read that the projection
/// counts as unread.
fn retention_expiry_scan_tx(
    tx: &Connection,
    local_account_id_hex: &str,
    group_id_hex: &str,
    now_seconds: u64,
    skew_now_seconds: u64,
) -> StorageResult<RetentionExpiryScan> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let group_id_hex = group_id_hex.as_ref();
    let group = rusqlite::types::Value::Text(group_id_hex.to_owned());
    let now = rusqlite::types::Value::Integer(u64_to_i64(now_seconds)?);
    let skew_now = rusqlite::types::Value::Integer(u64_to_i64(skew_now_seconds)?);

    // Comparisons against a NULL expiry are never true, so rows without a
    // finite retention decision drop out of every leg, as they do in the prune.
    let skew_boundary_rows = timeline_exists_tx(
        tx,
        "SELECT EXISTS(SELECT 1 FROM app_events
                  WHERE group_id_hex = ?1
                    AND retention_expires_at > ?2 AND retention_expires_at <= ?3)",
        &[group.clone(), skew_now.clone(), now.clone()],
    )?;
    let expired_rows = timeline_exists_tx(
        tx,
        "SELECT EXISTS(SELECT 1 FROM app_events
                  WHERE group_id_hex = ?1 AND retention_expires_at <= ?2)",
        &[group.clone(), skew_now],
    )?;

    let expired_unread = match read_state_tx(tx, group_id_hex)? {
        Some(read_state) if read_state.has_read_marker() => {
            let (cursor_sql, cursor_params) = unread_cursor_clause(&read_state, 4)?;
            let activity_filter = chat_list_activity_filter_sql("");
            let sql = format!(
                "SELECT EXISTS(SELECT 1 FROM message_timeline
                  WHERE group_id_hex = ?1
                    AND {activity_filter}
                    AND deleted = 0
                    AND invalidation_status IS NULL
                    AND sender NOT IN (SELECT public_key FROM user_blocks)
                    AND sender != ?2
                    AND {NOT_IMPORTED_SQL}
                    AND {NOT_AGENT_THREAD_WORDS_SQL}
                    AND message_id_hex IN (
                        SELECT message_id_hex FROM app_events
                        WHERE group_id_hex = ?1 AND retention_expires_at <= ?3)
                    AND {cursor_sql})"
            );
            let mut params = vec![
                group,
                rusqlite::types::Value::Text(local_account_id_hex.to_owned()),
                now,
            ];
            params.extend(cursor_params);
            timeline_exists_tx(tx, &sql, &params)?
        }
        // No read cursor yet: stay conservative, as the replaced page scan
        // did, and treat every expired received row as unread rather than
        // guessing what the account has seen. An imported row is never
        // unread, nor is an agent's own words in its subagent thread, so
        // both expire on time.
        _ => timeline_exists_tx(
            tx,
            &format!(
                "SELECT EXISTS(SELECT 1 FROM app_events
                      WHERE group_id_hex = ?1
                        AND direction = 'received'
                        AND retention_expires_at <= ?2
                        AND {NOT_AGENT_THREAD_WORDS_SQL}
                        AND NOT EXISTS (SELECT 1 FROM app_event_imports AS imported
                            WHERE imported.group_id_hex = app_events.group_id_hex
                              AND imported.message_id_hex = app_events.message_id_hex))"
            ),
            &[group, now],
        )?,
    };

    Ok(RetentionExpiryScan {
        skew_boundary_rows,
        expired_unread,
        expired_rows,
    })
}

pub(crate) fn refresh_chat_list_unread_after_secure_prune_tx(
    tx: &Connection,
    local_account_id_hex: &str,
    group_id_hex: &str,
    mention_classifier: &MentionClassifier<'_>,
) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let group_id_hex = group_id_hex.as_ref();
    let read_state = read_state_tx(tx, group_id_hex)?;
    let unread = rebuild_unread_membership_tx(
        tx,
        local_account_id_hex,
        group_id_hex,
        read_state.as_ref(),
        mention_classifier,
    )?;
    tx.execute_cached(
        "UPDATE chat_list_rows
         SET unread_count = ?2,
             unread_mention_count = ?3,
             first_unread_message_id_hex = ?4
         WHERE group_id_hex = ?1",
        params![
            group_id_hex,
            u64_to_i64(unread.count)?,
            u64_to_i64(unread.mention_count)?,
            unread.first_message_id
        ],
    )
    .storage()?;
    tx.execute_cached(
        "DELETE FROM chat_list_unread_dirty_messages WHERE group_id_hex = ?1",
        params![group_id_hex],
    )
    .storage()?;
    tx.execute_cached(
        "INSERT INTO chat_list_unread_ready_groups (group_id_hex)
         SELECT ?1 WHERE EXISTS (
            SELECT 1 FROM account_groups WHERE group_id_hex = ?1
         )
         ON CONFLICT(group_id_hex) DO NOTHING",
        params![group_id_hex],
    )
    .storage()?;
    Ok(())
}

fn account_groups_tx(tx: &Connection) -> StorageResult<Vec<AccountGroupRow>> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT ag.group_id_hex, ag.archived, ag.pending_confirmation, ag.profile_name,
                    image_hash_hex, image_key_hex, image_nonce_hex,
                    image_upload_key_hex, image_media_type, avatar_url.component_data_hex,
                    ag.conversation_created_at, ag.self_membership
             FROM account_groups AS ag
             LEFT JOIN account_group_app_components AS avatar_url
                ON avatar_url.group_id_hex = ag.group_id_hex
               AND avatar_url.component_id = ?1",
        )
        .storage()?;
    stmt.query_map(
        params![GROUP_AVATAR_URL_COMPONENT_ID],
        account_group_from_row,
    )
    .storage()?
    .collect::<Result<Vec<_>, _>>()
    .storage()
}

fn account_group_tx(tx: &Connection, group_id_hex: &str) -> StorageResult<Option<AccountGroupRow>> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    tx.query_row_cached(
        "SELECT ag.group_id_hex, ag.archived, ag.pending_confirmation, ag.profile_name,
                image_hash_hex, image_key_hex, image_nonce_hex,
                image_upload_key_hex, image_media_type, avatar_url.component_data_hex,
                ag.conversation_created_at, ag.self_membership
         FROM account_groups AS ag
         LEFT JOIN account_group_app_components AS avatar_url
            ON avatar_url.group_id_hex = ag.group_id_hex
           AND avatar_url.component_id = ?2
         WHERE ag.group_id_hex = ?1",
        params![group_id_hex.as_ref(), GROUP_AVATAR_URL_COMPONENT_ID],
        account_group_from_row,
    )
    .optional()
    .storage()
}

fn account_group_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AccountGroupRow> {
    let image_hash_hex: String = row.get(4)?;
    let image_key_hex: String = row.get(5)?;
    let image_nonce_hex: String = row.get(6)?;
    let image_upload_key_hex: String = row.get(7)?;
    let media_type: Option<String> = row.get(8)?;
    let avatar_url_component_hex: Option<String> = row.get(9)?;
    let conversation_created_at = row.get::<_, i64>(10)?.try_into().unwrap_or_default();
    let self_membership: String = row.get(11)?;
    let has_avatar = !image_hash_hex.is_empty()
        || !image_key_hex.is_empty()
        || !image_nonce_hex.is_empty()
        || !image_upload_key_hex.is_empty()
        || media_type.is_some();
    Ok(AccountGroupRow {
        group_id_hex: row.get(0)?,
        archived: row.get::<_, i64>(1)? != 0,
        pending_confirmation: row.get::<_, i64>(2)? != 0,
        profile_name: row.get(3)?,
        avatar_url: decoded_avatar_url(avatar_url_component_hex.as_deref()),
        avatar: has_avatar.then_some(ChatListAvatar {
            image_hash_hex,
            image_key_hex,
            image_nonce_hex,
            image_upload_key_hex,
            media_type,
        }),
        conversation_created_at,
        self_membership: SelfMembership::from_storage(&self_membership),
    })
}

fn latest_chat_list_activity_tx(
    tx: &Connection,
    group_id_hex: &str,
) -> StorageResult<Option<LatestChatListMessage>> {
    let activity_filter = chat_list_activity_filter_sql("preview.");
    let preview_order = chat_list_preview_order_desc("preview.");
    let preview_eligibility = chat_list_preview_eligibility_sql("preview.", "?1");
    let sql = format!(
        "SELECT preview.message_id_hex, preview.sender, preview.plaintext,
                preview.kind, preview.tags_json, preview.timeline_at, preview.deleted,
                preview.media_json, preview.direction,
                preview.source_message_id_hex, preview.invalidation_status,
                preview.timeline_order_class, preview.timeline_order_primary,
                preview.timeline_order_phase, preview.timeline_order_at, preview.deletion_source,
                source.retention_seconds, source.retention_expires_at,
                preview.recipient_confirmed
         FROM message_timeline AS preview NOT INDEXED
         LEFT JOIN app_events AS source
           ON source.group_id_hex = preview.group_id_hex
          AND source.message_id_hex = preview.message_id_hex
         WHERE preview.group_id_hex = ?1 AND {activity_filter}
           AND {preview_eligibility}
           AND (
               preview.invalidation_status IS NULL
               OR (
                   preview.direction = 'sent'
                   AND preview.invalidation_status = 'local_publish_failed'
               )
           )
         ORDER BY {preview_order}
         LIMIT 1"
    );
    tx.query_row_cached(&sql, params![group_id_hex], |row| {
        Ok(LatestChatListMessage {
            preview: chat_list_message_from_row(row)?,
            canonical_order_prefix: (
                row.get::<_, i64>(11)?.try_into().unwrap_or_default(),
                row.get::<_, i64>(12)?.try_into().unwrap_or_default(),
                row.get::<_, i64>(13)?.try_into().unwrap_or_default(),
                row.get::<_, i64>(14)?.try_into().unwrap_or_default(),
            ),
        })
    })
    .optional()
    .storage()
}

fn latest_accepted_activity_insert_order_tx(
    tx: &Connection,
    group_id_hex: &str,
) -> StorageResult<Option<i64>> {
    tx.query_row_cached(
        &accepted_activity_order_sql("?1"),
        params![group_id_hex],
        |row| row.get(0),
    )
    .optional()
    .storage()
}

fn timeline_message_for_read_marker_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
) -> StorageResult<Option<TimelineReadMarker>> {
    let activity_filter = chat_list_activity_filter_sql("");
    tx.query_row_cached(
        &format!(
            "SELECT message_id_hex, source_message_id_hex, source_epoch,
                invalidation_status, kind, timeline_at
         FROM message_timeline
         WHERE group_id_hex = ?1
           AND message_id_hex = ?2
           AND {activity_filter}"
        ),
        params![group_id_hex, message_id_hex],
        |row| {
            Ok(TimelineReadMarker {
                message_id_hex: row.get(0)?,
                source_message_id_hex: row.get(1)?,
                source_epoch: row
                    .get::<_, Option<i64>>(2)?
                    .and_then(|value| value.try_into().ok()),
                invalidation_status: row.get(3)?,
                kind: row.get::<_, i64>(4)?.try_into().unwrap_or_default(),
                timeline_at: row.get::<_, i64>(5)?.try_into().unwrap_or_default(),
            })
        },
    )
    .optional()
    .storage()
}

fn chat_list_message_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ChatListMessagePreview> {
    let deleted = row.get::<_, i64>(6)? != 0;
    // Decode like unread membership: one unreadable timeline tag list must
    // not abort a chat-list rebuild, so it previews with no tags.
    let tags = if deleted {
        Vec::new()
    } else {
        row.get::<_, Option<String>>(4)?
            .and_then(|json| crate::tags_from_json(json).ok())
            .unwrap_or_default()
    };
    let direction = row.get::<_, String>(8)?;
    let source_message_id_hex = row.get::<_, Option<String>>(9)?;
    let invalidation_status = row.get::<_, Option<String>>(10)?;
    let recipient_confirmed = row.get::<_, bool>("recipient_confirmed")?;
    let delivery_state = if direction != "sent" {
        ChatListMessageDeliveryState::NotApplicable
    } else if recipient_confirmed {
        ChatListMessageDeliveryState::Delivered
    } else if invalidation_status.as_deref() == Some("local_publish_failed") {
        ChatListMessageDeliveryState::Failed
    } else if source_message_id_hex.is_some() {
        ChatListMessageDeliveryState::Delivered
    } else {
        ChatListMessageDeliveryState::Pending
    };
    Ok(ChatListMessagePreview {
        group_system: None,
        message_id_hex: row.get(0)?,
        sender: row.get(1)?,
        sender_display_name: None,
        plaintext: row.get(2)?,
        kind: row.get::<_, i64>(3)?.try_into().unwrap_or_default(),
        tags,
        timeline_at: row.get::<_, i64>(5)?.try_into().unwrap_or_default(),
        retention_seconds: row
            .get::<_, Option<i64>>("retention_seconds")?
            .and_then(|value| value.try_into().ok()),
        retention_expires_at: row
            .get::<_, Option<i64>>("retention_expires_at")?
            .and_then(|value| value.try_into().ok()),
        deleted,
        deletion_source: crate::DeletionSource::from_storage(&row.get::<_, String>(15)?),
        attachment_kind: None,
        attachment_count: 0,
        delivery_state,
        media_json: row.get(7)?,
    })
}

fn insert_initial_read_state_tx(
    tx: &Connection,
    group_id_hex: &str,
    manually_marked_unread: bool,
) -> StorageResult<()> {
    let latest = latest_chat_list_activity_tx(tx, group_id_hex)?;
    let (message_id, timeline_at, order_class, order_primary, order_phase, order_at) = match latest
    {
        Some(latest) => (
            Some(latest.preview.message_id_hex),
            Some(latest.preview.timeline_at),
            Some(latest.canonical_order_prefix.0),
            Some(latest.canonical_order_prefix.1),
            Some(latest.canonical_order_prefix.2),
            Some(latest.canonical_order_prefix.3),
        ),
        None => (None, None, None, None, None, None),
    };
    // Match first-open semantics: with no retained chat or group-system
    // activity there is no read anchor yet, so a subsequently recorded row
    // counts even when its sender timestamp predates this local interaction.
    let initialized_at = timeline_at.unwrap_or(0);
    tx.execute_cached(
        "INSERT INTO conversation_read_state (
            group_id_hex, last_read_message_id_hex, last_read_timeline_at,
            last_read_order_class, last_read_order_primary,
            last_read_order_phase, last_read_order_at,
            initialized_at, updated_at, manually_marked_unread
         )
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            group_id_hex,
            message_id,
            optional_u64_to_i64(timeline_at)?,
            order_class.map(i64::from),
            optional_u64_to_i64(order_primary)?,
            order_phase.map(i64::from),
            optional_u64_to_i64(order_at)?,
            u64_to_i64(initialized_at)?,
            u64_to_i64(unix_now_seconds())?,
            bool_i64(manually_marked_unread),
        ],
    )
    .storage()?;
    Ok(())
}

fn read_state_tx(
    tx: &Connection,
    group_id_hex: &str,
) -> StorageResult<Option<ConversationReadState>> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    tx.query_row_cached(
        "SELECT last_read_message_id_hex, last_read_timeline_at,
                last_read_order_class, last_read_order_primary,
                last_read_order_phase, last_read_order_at,
                initialized_at, manually_marked_unread
         FROM conversation_read_state
         WHERE group_id_hex = ?1",
        params![group_id_hex.as_ref()],
        |row| {
            Ok(ConversationReadState {
                last_read_message_id_hex: row.get(0)?,
                last_read_timeline_at: row
                    .get::<_, Option<i64>>(1)?
                    .and_then(|value| value.try_into().ok()),
                last_read_order_class: row
                    .get::<_, Option<i64>>(2)?
                    .and_then(|value| value.try_into().ok()),
                last_read_order_primary: row
                    .get::<_, Option<i64>>(3)?
                    .and_then(|value| value.try_into().ok()),
                last_read_order_phase: row
                    .get::<_, Option<i64>>(4)?
                    .and_then(|value| value.try_into().ok()),
                last_read_order_at: row
                    .get::<_, Option<i64>>(5)?
                    .and_then(|value| value.try_into().ok()),
                initialized_at: row.get::<_, i64>(6)?.try_into().unwrap_or_default(),
                manually_marked_unread: row.get::<_, i64>(7)? != 0,
            })
        },
    )
    .optional()
    .storage()
}

pub(crate) fn chat_list_rows_tx(
    tx: &Connection,
    query: ChatListQuery,
) -> StorageResult<Vec<ChatListRow>> {
    // Rank the pin table once, including pins whose projection is absent.
    // Keyed reads retain their single ordinal-count lookup.
    let archived_filter = if query.include_archived {
        ""
    } else {
        "WHERE row.archived = 0"
    };
    let sql = format!(
        "{CHAT_LIST_ROW_SELECT_LIST} pin.position AS pinned_position
         {CHAT_LIST_ROW_JOINS}
         LEFT JOIN (
             SELECT group_id_hex, ordinal,
                    ROW_NUMBER() OVER (ORDER BY ordinal) - 1 AS position
             FROM chat_pin_positions
         ) AS pin ON pin.group_id_hex = row.group_id_hex
         {archived_filter}
         ORDER BY pin.ordinal IS NULL, pin.ordinal ASC,
                  row.activity_sort_at DESC, row.group_id_hex"
    );
    let now_ms = unix_now_ms();
    let mut stmt = tx.prepare_cached(&sql).storage()?;
    let mut rows = stmt
        .query_map([], |row| chat_list_row_from_row(row, now_ms))
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    // Derived at read time, inside the same transaction as the projection read,
    // so the pending-leave stamp is always consistent with the row it rides on.
    let pending = pending_leave_requests_by_group_hex_tx(tx)?;
    if !pending.is_empty() {
        for row in &mut rows {
            row.stamp_leave_request(pending.get(&row.group_id_hex));
        }
    }
    let disbanding = disbanding_group_ids_hex_tx(tx)?;
    let disband_requests = disband_requests_by_group_hex_tx(tx)?;
    for row in &mut rows {
        row.disbanding = disbanding.contains(&row.group_id_hex);
        row.disband_request = disband_requests.get(&row.group_id_hex).cloned();
    }
    Ok(rows)
}

fn direct_conversation_candidate_sql() -> String {
    // Drive from the peer index, then join the matching chat-list row.
    // Durable activity order, not pin-first chat-list order.
    format!(
        "{CHAT_LIST_ROW_SELECT_LIST} {CHAT_PIN_POSITION_SQL} AS pinned_position
         FROM direct_conversation_members AS dcm
         JOIN chat_list_rows AS row ON row.group_id_hex = dcm.group_id_hex
         LEFT JOIN app_events AS preview_source
            ON preview_source.group_id_hex = row.group_id_hex
           AND preview_source.message_id_hex = row.last_message_id_hex
         LEFT JOIN account_groups AS ag ON ag.group_id_hex = row.group_id_hex
         LEFT JOIN chat_notification_settings AS mute
            ON mute.group_id_hex = row.group_id_hex
         LEFT JOIN chat_pin_positions AS pin
            ON pin.group_id_hex = row.group_id_hex
         WHERE dcm.member_id_hex = ?1
           AND row.group_id_hex NOT IN (SELECT group_id_hex FROM blocked_pending_invites)
           AND TRIM(row.group_name) = ''
           AND ag.member_count = 2
         ORDER BY row.activity_sort_at DESC, row.group_id_hex"
    )
}

fn direct_conversation_candidate_rows_tx(
    tx: &Connection,
    peer_account_id_hex: &str,
) -> StorageResult<Vec<ChatListRow>> {
    let peer_account_id_hex = peer_account_id_hex.trim().to_ascii_lowercase();
    if peer_account_id_hex.is_empty() {
        return Ok(Vec::new());
    }
    let sql = direct_conversation_candidate_sql();
    let now_ms = unix_now_ms();
    let mut stmt = tx.prepare_cached(&sql).storage()?;
    let mut rows = stmt
        .query_map(params![peer_account_id_hex], |row| {
            chat_list_row_from_row(row, now_ms)
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    let pending = pending_leave_requests_by_group_hex_tx(tx)?;
    if !pending.is_empty() {
        for row in &mut rows {
            row.stamp_leave_request(pending.get(&row.group_id_hex));
        }
    }
    let disbanding = disbanding_group_ids_hex_tx(tx)?;
    let disband_requests = disband_requests_by_group_hex_tx(tx)?;
    for row in &mut rows {
        row.disbanding = disbanding.contains(&row.group_id_hex);
        row.disband_request = disband_requests.get(&row.group_id_hex).cloned();
    }
    Ok(rows)
}

pub(crate) fn chat_list_row_tx(
    tx: &Connection,
    group_id_hex: &str,
) -> StorageResult<Option<ChatListRow>> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let now_ms = unix_now_ms();
    let sql = format!(
        "{CHAT_LIST_ROW_SELECT_LIST} {CHAT_PIN_POSITION_SQL} AS pinned_position
         {CHAT_LIST_ROW_JOINS} {CHAT_PIN_JOIN}
         WHERE row.group_id_hex = ?1"
    );
    tx.query_row_cached(&sql, params![group_id_hex.as_ref()], |row| {
        chat_list_row_from_row(row, now_ms)
    })
    .optional()
    .storage()?
    .map(|mut row| {
        // Same read-time derivation as `chat_list_rows_tx`; see there.
        row.stamp_leave_request(pending_leave_requests_by_group_hex_tx(tx)?.get(&row.group_id_hex));
        let disband_requests = disband_requests_by_group_hex_tx(tx)?;
        row.disbanding = disbanding_group_ids_hex_with_requests_tx(tx, &disband_requests)?
            .contains(&row.group_id_hex);
        row.disband_request = disband_requests.get(&row.group_id_hex).cloned();
        Ok(row)
    })
    .transpose()
}

// Keep positional decoding shared, with explicit source-field selection for bounded pages.
macro_rules! chat_list_columns {
    ($archived:literal, $pending:literal, $membership:literal) => {
        concat!(
            "SELECT row.group_id_hex, ",
            $archived,
            ", ",
            $pending,
            ",
            row.title, row.group_name, row.avatar_url,
            row.avatar_image_hash_hex, row.avatar_image_key_hex,
            row.avatar_image_nonce_hex, row.avatar_image_upload_key_hex,
            row.avatar_media_type, CASE WHEN row.last_message_sender IN (SELECT public_key FROM user_blocks) THEN NULL ELSE row.last_message_id_hex END,
            row.last_message_sender, row.last_message_preview,
            row.last_message_kind, row.last_message_tags_json, row.last_message_timeline_at,
            row.last_message_deleted, row.last_message_media_json,
            row.last_message_delivery_state, row.unread_count,
            row.manually_marked_unread, row.unread_mention_count,
            row.first_unread_message_id_hex, row.last_read_message_id_hex,
            row.last_read_timeline_at, row.conversation_created_at,
            row.activity_sort_at, row.updated_at, ",
            $membership,
            ",
            ag.member_count,
            mute.group_id_hex IS NOT NULL,
            mute.muted_until_ms,
            ", crate::cross::views::disband_tombstone_exists_sql!(), ",
            pin.group_id_hex IS NOT NULL,
            CASE WHEN row.last_message_kind = 1210 THEN EXISTS (SELECT 1 FROM app_events AS system_source
              WHERE system_source.group_id_hex = row.group_id_hex
                AND system_source.message_id_hex = row.last_message_id_hex
                AND ", crate::app::group_system::authenticated_system_source_sql!("system_source"), "
                AND system_source.plaintext = row.last_message_preview
                AND system_source.recorded_at = row.last_message_timeline_at
            ) ELSE 0 END AS authenticated_group_system,
            row.last_message_deletion_source AS deletion_source,
            CASE WHEN row.agent_session_title IS NULL
                   OR row.agent_session_agent_hex IN (SELECT public_key FROM user_blocks) THEN NULL
                 ELSE row.agent_session_title END AS agent_session_title,
            row.agent_session_at, row.agent_session_agent_hex,
            preview_source.retention_seconds, preview_source.retention_expires_at,"
        )
    };
}
const CHAT_LIST_ROW_SELECT_LIST: &str = chat_list_columns!(
    "row.archived",
    "row.pending_confirmation",
    "row.self_membership"
);
// M1's new page contract observes committed account-source lifecycle fields immediately.
// Legacy rows retain their existing projector publication timing. Copying source fields into
// those rows from these new triggers would also change existing readers/subscriptions without
// their refresh notifications. M2 owns runtime command/invalidation integration; migrating
// legacy publication is a separate compatibility change, not a side effect of storage paging.
const CHAT_LIST_PAGE_SELECT_LIST: &str = chat_list_columns!(
    "COALESCE(ag.archived, row.archived)",
    "COALESCE(ag.pending_confirmation, row.pending_confirmation)",
    "COALESCE(ag.self_membership, row.self_membership)"
);

const CHAT_PIN_POSITION_SQL: &str = "CASE WHEN pin.ordinal IS NULL THEN NULL ELSE (
                SELECT COUNT(*)
                FROM chat_pin_positions AS earlier_pin
                WHERE earlier_pin.ordinal < pin.ordinal
            ) END";

const CHAT_LIST_ROW_JOINS: &str = "FROM visible_chat_list_rows AS row
     LEFT JOIN app_events AS preview_source
        ON preview_source.group_id_hex = row.group_id_hex
       AND preview_source.message_id_hex = row.last_message_id_hex
     LEFT JOIN account_groups AS ag ON ag.group_id_hex = row.group_id_hex
     LEFT JOIN chat_notification_settings AS mute
        ON mute.group_id_hex = row.group_id_hex";

const CHAT_PIN_JOIN: &str = "LEFT JOIN chat_pin_positions AS pin
        ON pin.group_id_hex = row.group_id_hex";

fn chat_list_row_from_row(row: &rusqlite::Row<'_>, now_ms: i64) -> rusqlite::Result<ChatListRow> {
    let group_name: String = row.get(4)?;
    let avatar_url: Option<String> = row.get(5)?;
    let image_hash_hex: String = row.get(6)?;
    let image_key_hex: String = row.get(7)?;
    let image_nonce_hex: String = row.get(8)?;
    let image_upload_key_hex: String = row.get(9)?;
    let media_type: Option<String> = row.get(10)?;
    let has_avatar = !image_hash_hex.is_empty()
        || !image_key_hex.is_empty()
        || !image_nonce_hex.is_empty()
        || !image_upload_key_hex.is_empty()
        || media_type.is_some();
    let last_message_id_hex: Option<String> = row.get(11)?;
    let group_system = crate::app::group_system::projected_group_system(
        row.get::<_, Option<i64>>(14)?
            .unwrap_or_default()
            .try_into()
            .unwrap_or_default(),
        &row.get::<_, Option<String>>(13)?.unwrap_or_default(),
        row.get("authenticated_group_system")?,
        row.get::<_, bool>(17)?,
    );
    let deletion_source =
        crate::DeletionSource::from_storage(row.get_ref("deletion_source")?.as_str()?);
    let retention_seconds = row
        .get::<_, Option<i64>>("retention_seconds")?
        .and_then(|value| value.try_into().ok());
    let retention_expires_at = row
        .get::<_, Option<i64>>("retention_expires_at")?
        .and_then(|value| value.try_into().ok());
    let deleted = row.get::<_, i64>(17).unwrap_or_default() != 0;
    let last_message = last_message_id_hex.map(|message_id_hex| ChatListMessagePreview {
        retention_seconds,
        retention_expires_at,
        group_system,
        message_id_hex,
        sender: row.get(12).unwrap_or_default(),
        sender_display_name: None,
        plaintext: row.get(13).unwrap_or_default(),
        kind: row
            .get::<_, Option<i64>>(14)
            .unwrap_or_default()
            .and_then(|value| value.try_into().ok())
            .unwrap_or_default(),
        tags: if deleted {
            Vec::new()
        } else {
            row.get::<_, Option<String>>("last_message_tags_json")
                .unwrap_or_default()
                .and_then(|json| serde_json::from_str(&json).ok())
                .unwrap_or_default()
        },
        timeline_at: row
            .get::<_, Option<i64>>(16)
            .unwrap_or_default()
            .and_then(|value| value.try_into().ok())
            .unwrap_or_default(),
        deleted,
        deletion_source,
        attachment_kind: None,
        attachment_count: 0,
        delivery_state: ChatListMessageDeliveryState::from_storage(
            &row.get::<_, String>(19).unwrap_or_default(),
        ),
        media_json: row.get(18).unwrap_or_default(),
    });
    let raw_unread_count = row.get::<_, i64>(20)?;
    let unread_count = raw_unread_count
        .try_into()
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(20, raw_unread_count))?;
    let manually_marked_unread = row.get::<_, i64>(21)? != 0;
    let raw_unread_mention_count = row.get::<_, i64>(22)?;
    let unread_mention_count = raw_unread_mention_count
        .try_into()
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(22, raw_unread_mention_count))?;
    let member_count = row
        .get::<_, Option<i64>>(30)?
        .and_then(|value| u64::try_from(value).ok());
    let mute_row_exists = row.get::<_, i64>(31)? != 0;
    let stored_muted_until_ms = row.get::<_, Option<i64>>(32)?;
    let lifecycle_state = if row.get::<_, i64>(33)? != 0 {
        cgka_traits::GroupLifecycleState::Disbanded
    } else {
        cgka_traits::GroupLifecycleState::Stable
    };
    let muted = chat_mute_is_effective(mute_row_exists, stored_muted_until_ms, now_ms);
    let pinned = row.get::<_, i64>(34)? != 0;
    let pinned_position = row
        .get::<_, Option<i64>>("pinned_position")?
        .and_then(|value| u32::try_from(value).ok());
    Ok(ChatListRow {
        group_id_hex: row.get(0)?,
        pinned,
        pinned_position,
        archived: row.get::<_, i64>(1)? != 0,
        pending_confirmation: row.get::<_, i64>(2)? != 0,
        lifecycle_state,
        disbanding: false,
        disband_request: None,
        title: row.get(3)?,
        group_name: group_name.clone(),
        avatar_url,
        avatar: has_avatar.then_some(ChatListAvatar {
            image_hash_hex,
            image_key_hex,
            image_nonce_hex,
            image_upload_key_hex,
            media_type,
        }),
        agent_session: agent_session_from_row(row)?,
        last_message,
        unread_count,
        has_unread: unread_count > 0 || manually_marked_unread,
        manually_marked_unread,
        unread_mention_count,
        has_unread_mention: unread_mention_count > 0,
        first_unread_message_id_hex: row.get(23)?,
        last_read_message_id_hex: row.get(24)?,
        last_read_timeline_at: row
            .get::<_, Option<i64>>(25)?
            .and_then(|value| value.try_into().ok()),
        conversation_created_at: row.get::<_, i64>(26)?.try_into().unwrap_or_default(),
        activity_sort_at: row.get::<_, i64>(27)?.try_into().unwrap_or_default(),
        updated_at: row.get::<_, i64>(28)?.try_into().unwrap_or_default(),
        self_membership: SelfMembership::from_storage(&row.get::<_, String>(29)?),
        conversation_kind: conversation_kind(&group_name, member_count),
        muted,
        muted_until_ms: muted.then_some(stored_muted_until_ms).flatten(),
        // Not a `chat_list_rows` column; the callers above stamp it from
        // `cgka_leave_requests` after the row is decoded.
        leave_requested_at_ms: None,
        leave_blocked: false,
    })
}

fn agent_session_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Option<AgentSessionTitle>> {
    let title: Option<String> = row.get("agent_session_title")?;
    let at: Option<i64> = row.get("agent_session_at")?;
    let agent: Option<String> = row.get("agent_session_agent_hex")?;
    Ok(match (title, at, agent) {
        (Some(title), Some(at), Some(agent_pubkey_hex)) => Some(AgentSessionTitle {
            title,
            started_at: at.try_into().unwrap_or_default(),
            agent_pubkey_hex,
        }),
        _ => None,
    })
}

/// Classify a conversation from the same inputs used by chat-list projection.
/// `member_count` counts member accounts, so a chat stays Direct however many
/// devices either person has in it.
pub fn conversation_kind(group_name: &str, member_count: Option<u64>) -> ChatConversationKind {
    if !group_name.trim().is_empty() {
        return ChatConversationKind::Group;
    }
    match member_count {
        Some(2) => ChatConversationKind::Direct,
        Some(_) => ChatConversationKind::Group,
        None => ChatConversationKind::Unknown,
    }
}

fn chat_title(group: &AccountGroupRow) -> &str {
    if group.profile_name.trim().is_empty() {
        &group.group_id_hex
    } else {
        &group.profile_name
    }
}

pub(crate) fn decoded_avatar_url(component_data_hex: Option<&str>) -> Option<String> {
    let bytes = hex::decode(component_data_hex?).ok()?;
    let avatar = decode_group_avatar_url_v1(&bytes).ok()?;
    (!avatar.url.is_empty()).then_some(avatar.url)
}

fn timeline_tuple_after(left_at: u64, left_id: &str, right_at: u64, right_id: &str) -> bool {
    left_at > right_at || (left_at == right_at && left_id > right_id)
}

#[cfg(test)]
mod tests;
