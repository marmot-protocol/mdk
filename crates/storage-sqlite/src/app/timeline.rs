pub mod reports;
use cgka_traits::app_event::{
    MARMOT_APP_EVENT_KIND_REMOVE, MARMOT_APP_EVENT_KIND_REPORT, MARMOT_APP_EVENT_KIND_REVIEW,
};
mod capture;
pub use capture::ConversationAccountSnapshot;
#[cfg(test)]
mod agent_item_tests;
mod chat_history;
mod edits;
mod opening;
mod presentation;
mod removal_validation;
#[cfg(test)]
mod removal_validation_tests;
pub(crate) mod scrub;
mod threads;
pub use chat_history::{
    AppEventImport, BackupHistorySource, HistoryExportEvent, HistoryExportRow,
    HistoryImportProvenance, HistoryImportSource, ImportedAppEvent, ImportedFileKey,
    LatestHistoryImport,
};
pub use edits::{TimelineEditHistoryPage, TimelineEditSummary, TimelineEditVersion};
pub use opening::{
    ConversationAnchor, ConversationOpenAnchorOutcome, ConversationOpenError,
    ConversationOpenQuery, ConversationOpenReadState, ConversationOpenSnapshot,
    ConversationOpenTarget, ConversationWindowQuery,
};
pub use presentation::ConversationPresentationPage;
pub use scrub::ScrubDeletedAppEventsResult;

use crate::app::group_system::AUTHENTICATED_TIMELINE_SYSTEM_SQL;

use crate::base::connection::{CachedSql, canonical_group_id_hex};
use chat_history::{
    TIMELINE_IMPORT_LABEL_SQL, TIMELINE_IMPORT_PROVENANCE_SQL, history_import_provenance_from_row,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::{
    SQLITE_BIND_PARAMETER_CHUNK, SqliteAppStorage, SqliteResultExt,
    app::encrypted_media_secrets::{
        encrypted_media_component_ids, encrypted_media_secret_reference_epochs_for_message_tx,
        replace_encrypted_media_secret_references_for_parts_tx,
        replace_encrypted_media_secret_references_tx,
        retire_unreferenced_encrypted_media_secret_epochs_tx,
    },
    i64_to_u64, in_placeholders, optional_u64_to_i64, tags_from_json, u64_to_i64, unix_now_seconds,
};
use cgka_traits::app_event::{
    AppMessageRetentionDecision, EVENT_REF_TAG, MARMOT_APP_EVENT_KIND_AGENT_ITEM,
    MARMOT_APP_EVENT_KIND_AGENT_REQUEST, MARMOT_APP_EVENT_KIND_AGENT_STREAM_START,
    MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_DELETE, MARMOT_APP_EVENT_KIND_EDIT,
    MARMOT_APP_EVENT_KIND_GROUP_SYSTEM, MARMOT_APP_EVENT_KIND_REACTION, QUOTE_REF_TAG,
};
use cgka_traits::message::MessageState;
use cgka_traits::polls::POLL_REVISION_TAG;
use cgka_traits::storage::{StorageError, StorageResult};
use cgka_traits::threads::{NIP22_COMMENT_KIND, is_nip22_comment};
use cgka_traits::{
    MARMOT_APP_EVENT_KIND_POLL, MARMOT_APP_EVENT_KIND_POLL_RESPONSE, MarmotAppEvent,
    PollDefinition, PollOptionResult, PollProjection, PollVote, PollVotePage, parse_poll,
    parse_poll_response, validate_poll_response,
};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Canonical per-group display order for the materialized timeline. Authenticated
/// source epochs establish the durable boundaries: a kind-1210 row establishing
/// epoch N sorts before application rows authenticated in N, and every row in N
/// sorts before the state row for N+1. The local observation timestamp remains a
/// display/retention value, not the group-history authority.
///
/// The leading class keeps pre-source-epoch legacy and failed-local rows ahead of
/// canonical history, while unresolved optimistic local rows (no source id, no
/// epoch, and no invalidation) remain at the head.
/// Within one second, an agent item's `seq` (from its first event) orders a
/// turn's rows ahead of the event id; every other row has 0. The chat list and
/// read state keep the five-part key: agent items are never chat-list activity.
/// Global, cross-group queries retain wall-clock order because epochs are local
/// to a group and therefore cannot be compared across groups.
pub(crate) const TIMELINE_GROUP_ORDER_BY_ASC: &str = "ORDER BY
     timeline.timeline_order_class ASC,
     timeline.timeline_order_primary ASC,
     timeline.timeline_order_phase ASC,
     timeline.timeline_order_at ASC,
     timeline.timeline_order_seq ASC,
     timeline.message_id_hex ASC";
pub(crate) const TIMELINE_GROUP_ORDER_BY_DESC: &str = "ORDER BY
     timeline.timeline_order_class DESC,
     timeline.timeline_order_primary DESC,
     timeline.timeline_order_phase DESC,
     timeline.timeline_order_at DESC,
     timeline.timeline_order_seq DESC,
     timeline.message_id_hex DESC";
pub(crate) const TIMELINE_WALL_ORDER_BY_ASC: &str =
    "ORDER BY timeline.timeline_at ASC, timeline.message_id_hex ASC";
pub(crate) const TIMELINE_WALL_ORDER_BY_DESC: &str =
    "ORDER BY timeline.timeline_at DESC, timeline.message_id_hex DESC";

const DEFAULT_TIMELINE_LIMIT: usize = 50;
/// Largest number of rows a single timeline cursor query returns. A window
/// larger than this cannot be rebuilt in one cursor query.
pub const MAX_TIMELINE_LIMIT: usize = 200;

/// The invalidation reason a locally-sent row carries when its publish reached
/// no one. Storage owns the literal because it is both a stored column value
/// and a projection predicate (a retracted own send stays visible as `failed`
/// rather than vanishing), and because it is the one reason
/// [`SqliteAppStorage::clear_local_publish_failure`] may clear.
pub const LOCAL_PUBLISH_FAILED_REASON: &str = "local_publish_failed";

/// The invalidation reason a kind-1210 system row carries when branch selection
/// withdrew the commit that synthesized it. Storage owns the literal because it
/// is the one reason [`SqliteAppStorage::clear_branch_selection_withdrawal_by_origin_commit`]
/// may clear.
///
/// **Frozen.** This exact string is already persisted in shipped account
/// databases, so it is stored data, not a view of the engine enum. The app
/// happens to produce it today by formatting
/// `cgka_traits::engine::GroupStateInvalidationReason::SupersededByBranchSelection`
/// with `Debug`, and `timeline::tests` pins the two together — but that pin is
/// a *tripwire*, not a coupling to follow. Renaming the traits variant must be
/// answered with a data migration that rewrites `app_events.invalidation_reason`
/// (and re-points every reader), never by editing this constant: an edit here
/// silently orphans every row an earlier release already wrote.
///
/// Note also that the FFI surface encodes the same variant differently — the
/// uniffi/C boundary emits the snake_case tag `superseded_by_branch_selection`
/// via `group_state_invalidation_reason_tag`. The two encodings are deliberate
/// and independent: one is a durable column value, the other is a wire tag. Do
/// not "unify" them without migrating the stored column.
pub const BRANCH_SELECTION_WITHDRAWAL_REASON: &str = "SupersededByBranchSelection";

/// Commits whose stored engine disposition disagrees with the branch-selection
/// tombstones on the rows they synthesized. See
/// [`SqliteAppStorage::diverged_branch_selection_withdrawals`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BranchSelectionWithdrawalDivergence {
    /// Hex commit ids parked `ConvergenceDeferred` that still have live rows.
    pub to_withdraw: Vec<String>,
    /// Hex commit ids back on the selected branch whose rows are still
    /// tombstoned under [`BRANCH_SELECTION_WITHDRAWAL_REASON`].
    pub to_revive: Vec<String>,
}

impl BranchSelectionWithdrawalDivergence {
    /// Whether the account's tombstones already agree with engine state, in
    /// which case reconciliation has no work and performs no writes.
    pub fn is_empty(&self) -> bool {
        self.to_withdraw.is_empty() && self.to_revive.is_empty()
    }
}

/// The one row shape [`SqliteAppStorage::clear_local_publish_failure`] may
/// revive, bound to `?1` group id, `?2` message id, `?3` reason. Its early-exit
/// probe and its UPDATE interpolate this same fragment: the probe decides
/// whether a revival happens, so a conjunct present in one and not the other
/// would either skip a legitimate revival or report one that never landed.
const CLEARABLE_LOCAL_PUBLISH_FAILURE_PREDICATE: &str = "group_id_hex = ?1
       AND message_id_hex = ?2
       AND direction = 'sent'
       AND invalidated = 1
       AND invalidation_reason = ?3";
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAppEvent {
    pub group_id_hex: String,
    pub message_id_hex: String,
    pub source_message_id_hex: Option<String>,
    pub source_epoch: Option<u64>,
    pub direction: String,
    pub sender: String,
    pub plaintext: String,
    pub kind: u64,
    pub tags: Vec<Vec<String>>,
    pub recorded_at: u64,
    pub received_at: u64,
    /// Transport id of the commit that produced this row, when it is a
    /// locally-synthesized group system row (kind 1210). Non-unique: one commit
    /// can produce many rows. Enables `invalidate_app_events_by_origin_commit`
    /// when that commit loses a fork. `None` for all other event kinds.
    pub origin_commit_id: Option<String>,
    /// Legacy persisted admin verdict. New runtime writes derive this from
    /// authenticated source-state evidence for admin deletions and dismissal labels
    /// decisions. A resolved verdict is stable across later admin changes;
    /// convergence invalidation can still withdraw the action's effects.
    pub moderation_grant: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TimelinePagination {
    pub before: Option<u64>,
    pub before_message_id: Option<String>,
    /// When true (only meaningful with a `before` cursor), the cursor is an
    /// inclusive upper bound: rows equal to `(before, before_message_id)` are
    /// returned, not just rows strictly older. Used to re-materialize a
    /// scrolled-back window ending exactly at its newest row without the
    /// descending `LIMIT` spending its budget on newer same-second rows.
    pub before_inclusive: bool,
    pub after: Option<u64>,
    pub after_message_id: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TimelineMessageQuery {
    pub group_id_hex: Option<String>,
    pub search: Option<String>,
    pub sender: Option<String>,
    /// Inclusive lower bound on `timeline_at`.
    pub since: Option<u64>,
    /// Exclusive upper bound on `timeline_at`.
    pub until: Option<u64>,
    pub attachment_type: TimelineAttachmentType,
    /// Use wall-clock order instead of the group's canonical epoch order.
    pub search_wall_clock: bool,
    /// Group component of an account-wide wall-clock search cursor.
    pub cursor_group_id: Option<String>,
    pub pagination: TimelinePagination,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum TimelineAttachmentType {
    #[default]
    Any = 0,
    Image = 1,
    Video = 2,
    Audio = 3,
    File = 4,
    Attachment = 5,
}

/// Origin of the accepted deletion selected by MDK. Meaningful only when `deleted`.
/// Unknown includes legacy tombstones whose accepted evidence is unavailable.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeletionSource {
    #[default]
    Unknown,
    Author,
    Admin,
}

impl DeletionSource {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Author => "author",
            Self::Admin => "admin",
        }
    }
    pub(crate) fn from_storage(value: &str) -> Self {
        match value {
            "author" => Self::Author,
            "admin" => Self::Admin,
            _ => Self::Unknown,
        }
    }
    // Acceptance is already established by the caller. Cross-author legacy kind-5
    // grants stay honored, but their legacy verdict does not identify a modern
    // kind-4891 admin operation or an author retraction. Preserve Unknown.
    fn from_accepted(kind: u64, deletion_sender: &str, target_sender: &str) -> Self {
        match kind {
            MARMOT_APP_EVENT_KIND_DELETE if deletion_sender == target_sender => Self::Author,
            MARMOT_APP_EVENT_KIND_REMOVE => Self::Admin,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimelineMessageRecord {
    /// Opaque device-local submission identity. Never reconstructed from tags.
    #[serde(default)]
    pub client_token: Option<String>,
    #[serde(default)]
    pub has_reports: bool,
    #[serde(default)]
    pub group_system: Option<crate::GroupSystemEventProjection>,
    /// Parsed NIP-88 poll plus its deterministic latest-response projection.
    /// `None` for non-polls and malformed or unsupported poll events.
    #[serde(default)]
    pub poll: Option<PollProjection>,
    pub message_id_hex: String,
    pub source_message_id_hex: Option<String>,
    pub source_epoch: Option<u64>,
    /// Retention decision pinned from the message's authenticated source epoch.
    /// `None` means no recoverable decision; `Some(0)` means retention was
    /// explicitly disabled for this message.
    pub retention_seconds: Option<u64>,
    /// Exact pinned expiration timestamp. A positive retention duration can
    /// still have no finite expiry when timestamp addition overflowed.
    pub retention_expires_at: Option<u64>,
    pub direction: String,
    pub group_id_hex: String,
    pub sender: String,
    pub plaintext: String,
    pub kind: u64,
    pub tags: Vec<Vec<String>>,
    /// Authenticated inner app-event time for app messages; local observation
    /// time for synthesized rows that have no inner timestamp.
    pub timeline_at: u64,
    /// Local wall-clock time when this device observed or created the row.
    pub received_at: u64,
    /// What a client without a thread view quotes: the inline-reply target of
    /// a chat, poll or sticker, the parent of a thread message, or an agent
    /// item's `started_by`, else its thread parent.
    pub reply_to_message_id_hex: Option<String>,
    pub reply_preview: Option<TimelineReplyPreview>,
    /// Where this row sits in a NIP-22 thread; `None` outside threads.
    #[serde(default)]
    pub thread: Option<TimelineThreadRef>,
    pub media: Option<Value>,
    pub reactions: TimelineReactionSummary,
    #[serde(default)]
    pub edit: Option<TimelineEditSummary>,
    pub deleted: bool,
    #[serde(default)]
    pub deletion_source: DeletionSource,
    pub deleted_by_message_id_hex: Option<String>,
    /// Set when convergence invalidated this message (e.g. it landed on a losing
    /// branch). The message is kept in the timeline as a "did not reach the group"
    /// tombstone instead of silently disappearing. Carries the engine invalidation
    /// reason (e.g. `LosingBranch`, `BeyondAnchor`). `None` for delivered messages.
    pub invalidation_status: Option<String>,
    /// True for a failed locally-sent row with no relay acceptance on record
    /// that a peer has reacted to: the reaction proves the peer received it
    /// (mdk#1291). It stays true if retention later prunes that reaction. Such
    /// a row is delivered, so `invalidation_status` is `None`, while
    /// `source_message_id_hex` stays `None` because the peer's reaction does
    /// not say which published event carried the message.
    #[serde(default)]
    pub recipient_confirmed: bool,
    /// The device this row came from in a chat history it sent (mdk#2628
    /// 4.2d). This legacy sibling-only field is `None` for live or backup
    /// rows; `app_event_import_provenance` identifies the complete source.
    #[serde(default)]
    pub imported_from: Option<HistoryImportSource>,
    /// Complete import source, carried by incremental updates and batched
    /// timeline/conversation reads. Backup identity proves neither a device
    /// writer nor historical authorship. Live rows have none.
    #[serde(default)]
    pub history_import_provenance: Option<HistoryImportProvenance>,
    /// The latest version of an agent item (kind 1201), read from the row's
    /// tags. `None` for every other kind, and for an item MDK cannot read,
    /// such as the old shape an outdated connector sends (D-051).
    #[serde(default)]
    pub agent_item: Option<cgka_traits::AgentItem>,
    /// True for an agent item whose first event this device does not hold,
    /// such as one that began before this member joined: the row is the
    /// first edit of it this device received, at that edit's place, showing
    /// the latest version
    /// (marmot-agents D-124). An app can say the item started earlier. False
    /// once the first event arrives, and for every other row.
    #[serde(default)]
    pub agent_item_first_event_missing: bool,
    /// An agent item's `seq` from its first event, which orders a turn's rows
    /// within one second; 0 for every other row.
    #[serde(default)]
    pub timeline_order_seq: u64,
    /// Zero-based hop index within an authenticated `ReInit` lineage chain
    /// (`0` for single-hop groups or the oldest hop). Preserved when
    /// `group_id_hex` is stamped to the lineage head so `canonical_order_key`
    /// retains hop-aware ordering across MLS epoch resets.
    #[serde(default)]
    pub lineage_hop_index: u32,
}

impl std::fmt::Debug for TimelineMessageRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TimelineMessageRecord")
            .field("has_client_token", &self.client_token.is_some())
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl TimelineMessageRecord {
    /// Stable per-group order derived only from accepted history plus the
    /// authenticated inner event time. Local receive time never participates.
    pub fn canonical_order_key(&self) -> (u8, u64, u8, u64, u64, &str) {
        let (base_class, primary, phase, at, seq, id) = canonical_timeline_order_key(
            self.source_message_id_hex.as_deref(),
            self.source_epoch,
            self.invalidation_status.as_deref(),
            self.kind,
            self.timeline_at,
            self.timeline_order_seq,
            &self.message_id_hex,
        );
        let hop_offset = crate::app::reinit_lineage::hop_class_offset(
            usize::try_from(self.lineage_hop_index).unwrap_or(usize::MAX),
        );
        (
            hop_offset.saturating_add(base_class),
            primary,
            phase,
            at,
            seq,
            id,
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimelineReplyPreview {
    pub message_id_hex: String,
    /// The previewed message's own reply target, as on its timeline row.
    #[serde(default)]
    pub reply_to_message_id_hex: Option<String>,
    pub sender: String,
    pub plaintext: String,
    pub kind: u64,
    /// Absent in previews serialized before tags were carried.
    #[serde(default)]
    pub tags: Vec<Vec<String>>,
    /// Source epoch of the previewed (reply target) message, carried so callers
    /// can resolve its `imeta` media into downloadable attachment references.
    /// `None` for local sends not yet committed to an epoch.
    pub source_epoch: Option<u64>,
    #[serde(default)]
    pub retention_seconds: Option<u64>,
    #[serde(default)]
    pub retention_expires_at: Option<u64>,
    pub media: Option<Value>,
    pub deleted: bool,
    #[serde(default)]
    pub deletion_source: DeletionSource,
    /// Set when convergence invalidated the previewed message. Content remains
    /// available so the application can choose whether to show or hide it.
    pub invalidation_status: Option<String>,
    /// Where the previewed message sits in a NIP-22 thread.
    #[serde(default)]
    pub thread: Option<TimelineThreadRef>,
}

/// A row's place in a NIP-22 thread. A thread message (kind 1111) always has
/// one; a chat, sticker, poll or agent item (kind 1201) has one when it joins
/// a thread with an `E` tag. Both ids are message ids in the same group.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimelineThreadRef {
    /// The message the thread hangs from. A thread message names it with `E`;
    /// for one without `E` (White Noise Linux before this contract) it is
    /// found by walking parents up to the first message outside the thread,
    /// or to the last one stored locally.
    pub root_message_id_hex: String,
    /// The message this one answers: a thread message's first `e`, a joining
    /// chat or poll's reply target, or a joining agent item's `e`, else the
    /// root.
    pub parent_message_id_hex: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimelineReactionSummary {
    pub by_emoji: BTreeMap<String, Vec<String>>,
    pub user_reactions: Vec<TimelineUserReaction>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimelineUserReaction {
    pub reaction_message_id_hex: String,
    pub target_message_id_hex: String,
    pub sender: String,
    pub emoji: String,
    pub reacted_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimelinePage {
    pub messages: Vec<TimelineMessageRecord>,
    pub has_more_before: bool,
    pub has_more_after: bool,
}

/// A single materialized-timeline row resolved by id, carrying only the fields a
/// reaction-notification preview needs. Read from `message_timeline` (the
/// user-visible truth) rather than raw `app_events`, so deleted/invalidated
/// targets are reflected and their original plaintext is never leaked into a
/// preview by callers that honor `deleted`/`invalidated`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineMessageTarget {
    pub sender: String,
    pub plaintext: String,
    pub kind: u64,
    pub deleted: bool,
    /// True when `invalidation_status IS NOT NULL`, i.e. convergence invalidated
    /// the message (losing branch / beyond anchor) and it is kept as a tombstone.
    pub invalidated: bool,
    /// A NIP-22 thread message: a kind-1111 row the projection gave a parent.
    pub thread_message: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimelineProjectionUpdate {
    pub group_id_hex: String,
    pub messages: Vec<TimelineMessageRecord>,
    pub changes: Vec<TimelineMessageChange>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurePruneAppEventsResult {
    pub pruned_messages: usize,
    /// Number of versioned encrypted-media epoch secrets whose final retained
    /// source-message reference was removed in this transaction.
    pub pruned_media_epoch_secrets: usize,
    /// Sorted set of encrypted-media blob ids referenced by pruned messages.
    /// Callers should treat this as an unordered purge set.
    pub media_ciphertext_sha256: Vec<String>,
    /// True when logical deletion committed but WAL truncation remains
    /// durably pending. A later prune call retries the checkpoint even when
    /// it finds no additional rows to delete.
    #[serde(default)]
    pub erasure_pending: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum TimelineMessageChange {
    Upsert {
        trigger: TimelineUpdateTrigger,
        message: Box<TimelineMessageRecord>,
    },
    Remove {
        message_id_hex: String,
        reason: TimelineRemoveReason,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum TimelineUpdateTrigger {
    NewMessage,
    MessageEditedOrReprojected,
    ReactionAdded,
    ReactionRemoved,
    MessageDeleted,
    ReplyPreviewChanged,
    /// An agent item's row was added (kind 1201). Its later versions arrive as
    /// [`Self::MessageEditedOrReprojected`].
    AgentItem,
    GroupSystem,
    /// A row carrying an app-defined custom kind (one MDK assigns no typed
    /// semantics to) was added or updated.
    CustomEvent,
    DeliveryOrSendStateChanged,
    ReceiptChanged,
    SnapshotRefresh,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum TimelineRemoveReason {
    Invalidated,
    /// The user removed an own send that reached no one: discarded it, or
    /// deleted it while it was failed.
    Cleared,
    Pruned,
    NoLongerMatchesQuery,
}

#[derive(Clone, Debug)]
struct RawAppEvent {
    group_id_hex: String,
    message_id_hex: String,
    source_message_id_hex: Option<String>,
    source_epoch: Option<u64>,
    direction: String,
    sender: String,
    plaintext: String,
    kind: u64,
    tags: Vec<Vec<String>>,
    recorded_at: u64,
    received_at: u64,
    invalidated: bool,
    invalidation_reason: Option<String>,
    moderation_grant: bool,
    /// This device's arrival order (`app_events.insert_order`).
    insert_order: i64,
}

#[derive(Clone, Debug)]
struct PollResponseCandidate {
    group_id_hex: String,
    message_id_hex: String,
    sender: String,
    tags: Vec<Vec<String>>,
    recorded_at: u64,
    plaintext: String,
}

#[derive(Clone, Debug)]
struct PrunedAppEvent {
    message_id_hex: String,
    kind: u64,
    source_epoch: Option<u64>,
    tags: Vec<Vec<String>>,
    /// The stored tags no longer decode, so `tags` holds only what
    /// [`recovered_app_event_tags_tx`] found of them.
    tags_damaged: bool,
}

#[derive(Clone, Debug)]
struct TimelineRow {
    message_id_hex: String,
    source_message_id_hex: Option<String>,
    source_epoch: Option<u64>,
    direction: String,
    group_id_hex: String,
    sender: String,
    plaintext: String,
    kind: u64,
    tags: Vec<Vec<String>>,
    timeline_at: u64,
    received_at: u64,
    reply_to_message_id_hex: Option<String>,
    media: Option<Value>,
    reactions: TimelineReactionSummary,
    edit: Option<TimelineEditSummary>,
    deleted: bool,
    deletion_source: DeletionSource,
    deleted_by_message_id_hex: Option<String>,
    invalidation_status: Option<String>,
    recipient_confirmed: bool,
    /// A deletion cleared another account's reaction from the row. The
    /// reaction still proves that account received the row.
    deleted_peer_reaction: bool,
    /// An agent item's `seq`, from its first event, which orders a turn's
    /// rows within one second; 0 for every other row.
    order_seq: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CursorDirection {
    #[default]
    None,
    Before,
    After,
}

type OwnedTimelineOrderKey = (u8, u64, u8, u64, u64, String);

#[derive(Clone, Debug, Default)]
struct ValidatedPagination {
    direction: CursorDirection,
    cursor_at: Option<u64>,
    cursor_message_id_hex: Option<String>,
    cursor_origin_group_id_hex: Option<String>,
    cursor_order: Option<OwnedTimelineOrderKey>,
    /// Inclusive upper bound for a `Before` cursor (see
    /// [`TimelinePagination::before_inclusive`]); ignored for other directions.
    inclusive: bool,
    limit: usize,
}

struct TimelineUpperBound<'a> {
    group_id_hex: &'a str,
    lineage_hop_index: u32,
    wall_at: u64,
    canonical_order: (u8, u64, u8, u64, u64, &'a str),
}

impl SqliteAppStorage {
    pub fn record_app_event(
        &self,
        event: &StoredAppEvent,
    ) -> StorageResult<TimelineProjectionUpdate> {
        // An existing row's moderation_grant is frozen on conflict (see the
        // upsert below): a re-received or relay-echoed delete must not have
        // its honored verdict recomputed against later admin state.
        self.record_app_event_inner(event, None, None)
    }

    /// Record an app event together with the normalized retention decision
    /// resolved from its authenticated MLS source epoch.
    pub fn record_app_event_with_retention(
        &self,
        event: &StoredAppEvent,
        retention: Option<AppMessageRetentionDecision>,
    ) -> StorageResult<TimelineProjectionUpdate> {
        self.record_app_event_inner(event, retention, None)
    }

    /// Finalize an optimistic local row from the exact MLS state that encrypted
    /// the message. The first decision wins: retries, relay echoes, and
    /// duplicate publication cannot reinterpret the source epoch or deadline.
    pub fn finalize_app_event_source_retention(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
        source_message_id_hex: Option<&str>,
        source_epoch: u64,
        retention: AppMessageRetentionDecision,
    ) -> StorageResult<Option<TimelineProjectionUpdate>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let group_id_hex = group_id_hex.as_ref();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let existing_source: Option<Option<String>> = conn
                .query_row_cached(
                    "SELECT source_message_id_hex
                     FROM app_events
                     WHERE group_id_hex = ?1
                       AND message_id_hex = ?2
                       AND retention_seconds IS NULL
                       AND (source_epoch IS NULL OR source_epoch = ?3)",
                    params![group_id_hex, message_id_hex, u64_to_i64(source_epoch)?],
                    |row| row.get(0),
                )
                .optional()
                .storage()?;
            let Some(existing_source) = existing_source else {
                return Ok(None);
            };
            // A row whose source id is about to go NULL -> Some is a send moving
            // from `pending` to `delivered`. That is a delivery-state change, not
            // new content, and subscribers need to tell the two apart to update a
            // badge without re-reading the row.
            let publishes_held_send = existing_source.is_none() && source_message_id_hex.is_some();
            let updated = conn
                .execute_cached(
                    "UPDATE app_events
                     SET source_message_id_hex = COALESCE(source_message_id_hex, ?3),
                         source_epoch = COALESCE(source_epoch, ?4),
                         retention_seconds = ?5,
                         retention_expires_at = ?6
                     WHERE group_id_hex = ?1
                       AND message_id_hex = ?2
                       AND retention_seconds IS NULL
                       AND (source_epoch IS NULL OR source_epoch = ?4)",
                    params![
                        group_id_hex,
                        message_id_hex,
                        source_message_id_hex,
                        u64_to_i64(source_epoch)?,
                        u64_to_i64(retention.retention_seconds)?,
                        retention.expires_at.map(u64_to_i64).transpose()?,
                    ],
                )
                .storage()?;
            if updated == 0 {
                return Ok(None);
            }
            let (kind, tags) = app_event_projection_parts_tx(&conn, group_id_hex, message_id_hex)?
                .ok_or_else(|| {
                    StorageError::Backend("finalized app event row missing after update".to_owned())
                })?;
            replace_encrypted_media_secret_references_for_parts_tx(
                &conn,
                group_id_hex,
                message_id_hex,
                kind,
                Some(source_epoch),
                &tags,
            )?;
            let affected_message_ids = affected_timeline_message_ids_for_parts_tx(
                &conn,
                group_id_hex,
                message_id_hex,
                kind,
                &tags,
            )?;
            for message_id in &affected_message_ids {
                upsert_message_timeline_projection_for_message_tx(&conn, group_id_hex, message_id)?;
            }
            let head_hex =
                crate::app::reinit_lineage::resolve_reinit_head_hex_tx(&conn, group_id_hex)?;
            let messages =
                timeline_records_by_ids_tx(&conn, group_id_hex, affected_message_ids.clone())?;
            let mut changes = timeline_changes_for_event(
                &conn,
                message_id_hex,
                kind,
                &tags,
                None,
                &affected_message_ids,
                &messages,
            )?;
            if publishes_held_send {
                // Only the published row's own delivery state changed. Rows it
                // merely affects (a reply preview, say) keep the trigger their
                // own content warrants.
                for change in &mut changes {
                    if let TimelineMessageChange::Upsert { trigger, message } = change
                        && message.message_id_hex == message_id_hex
                    {
                        *trigger = TimelineUpdateTrigger::DeliveryOrSendStateChanged;
                    }
                }
            }
            Ok(Some(TimelineProjectionUpdate {
                group_id_hex: head_hex,
                messages,
                changes,
            }))
        })
    }

    fn record_app_event_inner(
        &self,
        event: &StoredAppEvent,
        retention: Option<AppMessageRetentionDecision>,
        authority: Option<Option<cgka_traits::app_event::AppMessageAuthority>>,
    ) -> StorageResult<TimelineProjectionUpdate> {
        let canonical_event;
        let event = match canonical_group_id_hex(&event.group_id_hex) {
            std::borrow::Cow::Borrowed(_) => event,
            std::borrow::Cow::Owned(group_id_hex) => {
                canonical_event = StoredAppEvent {
                    group_id_hex,
                    ..event.clone()
                };
                &canonical_event
            }
        };
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            // Only erased targets with retained moderation evidence have a
            // replay fence here; ordinary dedup and expiry belong to ingress.
            let expired_target = match event.kind {
                MARMOT_APP_EVENT_KIND_CHAT => Some(event.message_id_hex.as_str()),
                MARMOT_APP_EVENT_KIND_EDIT => tag_value(&event.tags, "e"),
                _ => None,
            };
            let is_expired = match expired_target {
                Some(target) => reports::target_expired(&conn, &event.group_id_hex, target)?,
                None => false,
            };
            if is_expired {
                let head_hex = crate::app::reinit_lineage::resolve_reinit_head_hex_tx(
                    &conn,
                    &event.group_id_hex,
                )?;
                return Ok(TimelineProjectionUpdate {
                    group_id_hex: head_hex,
                    messages: Vec::new(),
                    changes: Vec::new(),
                });
            }
            let new_affected_message_ids = affected_timeline_message_ids_tx(&conn, event)?;
            // Upserting an existing app_event may change its kind/tags, so the
            // incremental path must reproject both the old projection dependents
            // and the new ones. Otherwise retargeting a reaction/delete/edit
            // would leave the old target materialized with stale modifier state.
            // Every kind — typed or app-defined custom — has a complete affected
            // set, so projection is always incremental; no full-group rebuild.
            let existing_event = app_event_projection_parts_tx(
                &conn,
                &event.group_id_hex,
                &event.message_id_hex,
            )?;
            let existing_affected_message_ids = if let Some((existing_kind, existing_tags)) =
                &existing_event
            {
                affected_timeline_message_ids_for_parts_tx(
                    &conn,
                    &event.group_id_hex,
                    &event.message_id_hex,
                    *existing_kind,
                    existing_tags,
                )?
            } else {
                BTreeSet::new()
            };
            let mut affected_message_ids = new_affected_message_ids.clone();
            affected_message_ids.extend(existing_affected_message_ids.iter().cloned());
            let confirmed_before =
                recipient_confirmed_ids_tx(&conn, &event.group_id_hex, &affected_message_ids)?;
            let materialized_before =
                materialized_timeline_ids_tx(&conn, &event.group_id_hex, &affected_message_ids)?;
            let late_edit_for_scrubbed_target = event.kind == MARMOT_APP_EVENT_KIND_EDIT
                && scrub::edit_target_is_scrubbed_tx(&conn, &event.group_id_hex, &event.tags)?;
            let stored_plaintext = if late_edit_for_scrubbed_target {
                ""
            } else {
                event.plaintext.as_str()
            };
            let stored_tags_json = if late_edit_for_scrubbed_target {
                "[]".to_owned()
            } else {
                tags_json(&event.tags)?
            };
            conn.execute_cached(
                "INSERT INTO app_events (
                    group_id_hex, message_id_hex, source_message_id_hex, source_epoch, direction, sender,
                    plaintext, kind, tags_json, recorded_at, received_at, origin_commit_id,
                    moderation_grant, retention_seconds, retention_expires_at, content_scrubbed
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                 ON CONFLICT(group_id_hex, message_id_hex) DO UPDATE SET
                    source_message_id_hex = COALESCE(app_events.source_message_id_hex, excluded.source_message_id_hex),
                    source_epoch = COALESCE(app_events.source_epoch, excluded.source_epoch),
                    direction = excluded.direction,
                    sender = excluded.sender,
                    plaintext = CASE
                        WHEN excluded.content_scrubbed != 0 THEN ''
                        WHEN app_events.content_scrubbed != 0 OR EXISTS (
                            SELECT 1 FROM content_pruned_controls p
                            WHERE p.group_id_hex = app_events.group_id_hex
                              AND p.message_id_hex = app_events.message_id_hex
                        ) THEN app_events.plaintext
                        ELSE excluded.plaintext
                    END,
                    kind = excluded.kind,
                    tags_json = CASE
                        WHEN excluded.content_scrubbed != 0 THEN '[]'
                        WHEN app_events.content_scrubbed != 0 OR EXISTS (
                            SELECT 1 FROM content_pruned_controls p
                            WHERE p.group_id_hex = app_events.group_id_hex
                              AND p.message_id_hex = app_events.message_id_hex
                        ) THEN app_events.tags_json
                        ELSE excluded.tags_json
                    END,
                    content_scrubbed = MAX(app_events.content_scrubbed, excluded.content_scrubbed),
                    recorded_at = excluded.recorded_at,
                    received_at = excluded.received_at,
                    origin_commit_id = COALESCE(excluded.origin_commit_id, app_events.origin_commit_id),
                    moderation_grant = app_events.moderation_grant,
                    retention_seconds = COALESCE(app_events.retention_seconds, excluded.retention_seconds),
                    retention_expires_at = CASE
                        WHEN app_events.retention_seconds IS NULL THEN excluded.retention_expires_at
                        ELSE app_events.retention_expires_at
                    END,
                    -- A withdrawal is terminal here, and re-recording is not
                    -- evidence that a withdrawn row reached the group: the same
                    -- message arrives again from relay redelivery, backfill
                    -- replay, or rejoin reprocessing, and a synthesized system
                    -- row is re-derived under its deterministic id by any later
                    -- batch. This statement cannot tell those apart from a
                    -- retry, so it never revives.
                    -- There is exactly one legitimate revival — a fresh local
                    -- send intent reusing the id of a send that failed in the
                    -- same second — and it carries evidence this statement does
                    -- not have. It goes through `clear_local_publish_failure`,
                    -- which the send path calls immediately after re-recording,
                    -- so this statement's preserved tombstone is what survives
                    -- if the revival never commits.
                    invalidated = app_events.invalidated,
                    invalidation_reason = app_events.invalidation_reason",
                params![
                    &event.group_id_hex,
                    &event.message_id_hex,
                    &event.source_message_id_hex,
                    optional_u64_to_i64(event.source_epoch)?,
                    &event.direction,
                    &event.sender,
                    stored_plaintext,
                    u64_to_i64(event.kind)?,
                    stored_tags_json,
                    u64_to_i64(event.recorded_at)?,
                    u64_to_i64(event.received_at)?,
                    &event.origin_commit_id,
                    event.moderation_grant && (authority.is_none() || event.kind != MARMOT_APP_EVENT_KIND_DELETE),
                    retention
                        .map(|decision| u64_to_i64(decision.retention_seconds))
                        .transpose()?,
                    retention
                        .and_then(|decision| decision.expires_at)
                        .map(u64_to_i64)
                        .transpose()?,
                    i64::from(late_edit_for_scrubbed_target),
                ],
            )
            .storage()?;
            if let Some(authority) = authority {
                if let Some(authority) = authority {
                    conn.execute_cached(
                        "UPDATE app_events SET
                            authority_state = 2,
                            authority_context = ?3,
                            moderation_grant = CASE
                                WHEN kind = 5 AND authority_state = 0 THEN moderation_grant
                                WHEN kind IN (1985, 4891) THEN ?4
                                ELSE 0
                            END
                         WHERE group_id_hex = ?1 AND message_id_hex = ?2 AND authority_state != 2",
                        params![
                            event.group_id_hex, event.message_id_hex,
                            authority.source_context.as_slice(), authority.moderation_grant,
                        ],
                    ).storage()?;
                } else if existing_event.is_none() {
                    conn.execute_cached(
                        "UPDATE app_events SET authority_state = 1, moderation_grant = 0
                         WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                        params![event.group_id_hex, event.message_id_hex],
                    ).storage()?;
                }
            }
            if event.kind == MARMOT_APP_EVENT_KIND_REMOVE
                || existing_event.as_ref().is_some_and(|(kind,_)| *kind == MARMOT_APP_EVENT_KIND_REMOVE)
            {
                removal_validation::record(&conn, event)?;
            }
            reports::rescrub_control(&conn, &event.group_id_hex, &event.message_id_hex)?;
            let content_scrubbed: bool = conn
                .query_row_cached(
                    "SELECT content_scrubbed != 0
                     FROM app_events
                     WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                    params![&event.group_id_hex, &event.message_id_hex],
                    |row| row.get(0),
                )
                .storage()?;
            replace_encrypted_media_secret_references_tx(&conn, event)?;
            if !content_scrubbed {
                upsert_message_modifier_edges_tx(&conn, event)?;
            }
            for message_id in &affected_message_ids {
                upsert_message_timeline_projection_for_message_tx(
                    &conn,
                    &event.group_id_hex,
                    message_id,
                )?;
            }
            let head_hex = crate::app::reinit_lineage::resolve_reinit_head_hex_tx(
                &conn,
                &event.group_id_hex,
            )?;
            let messages = timeline_records_by_ids_tx(
                &conn,
                &event.group_id_hex,
                affected_message_ids.clone(),
            )?;
            let mut changes = timeline_changes_for_event(
                &conn,
                &event.message_id_hex,
                event.kind,
                &event.tags,
                existing_event.as_ref(),
                &new_affected_message_ids,
                &messages,
            )?;
            mark_recipient_confirmation_changes(
                &mut changes,
                &confirmed_before,
                |row| row.message_id_hex == event.message_id_hex
                    || tag_values(&event.tags, EVENT_REF_TAG).any(|target| target == row.message_id_hex),
            );
            // A row can leave the timeline here: deleting a failed send drops it.
            changes.extend(
                materialized_before
                    .into_iter()
                    .filter(|id| !messages.iter().any(|message| &message.message_id_hex == id))
                    .map(|message_id_hex| TimelineMessageChange::Remove {
                        message_id_hex,
                        reason: TimelineRemoveReason::Cleared,
                    }),
            );
            Ok(TimelineProjectionUpdate {
                group_id_hex: head_hex,
                messages,
                changes,
            })
        })
    }

    pub fn invalidate_app_event_by_source(
        &self,
        source_message_id_hex: &str,
        reason: &str,
    ) -> StorageResult<Option<TimelineProjectionUpdate>> {
        self.invalidate_app_event(
            "SELECT group_id_hex, message_id_hex, kind, tags_json
             FROM app_events
             WHERE source_message_id_hex = ?1",
            "UPDATE app_events
             SET invalidated = 1, invalidation_reason = ?2
             WHERE source_message_id_hex = ?1",
            &[&source_message_id_hex],
            reason,
        )
    }

    /// Invalidate the app event addressed by `(group_id_hex, message_id_hex)`.
    ///
    /// The lookup MUST be group-scoped: inner app-event ids are NIP-01 hashes
    /// over (pubkey, created_at, kind, tags, content) with no group binding, so
    /// the same account sending identical content to two groups in the same
    /// second produces the same `message_id_hex` in both (the table's
    /// `UNIQUE(group_id_hex, message_id_hex)` constraint anticipates this). A
    /// `message_id_hex`-only predicate would invalidate — and then fail to
    /// rebuild — the unrelated group's copy. The composite predicate is also
    /// served by the uniqueness index, so the call is no longer a full scan.
    pub fn invalidate_app_event_by_message_id(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
        reason: &str,
    ) -> StorageResult<Option<TimelineProjectionUpdate>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let group_id_hex = group_id_hex.as_ref();
        self.invalidate_app_event(
            "SELECT group_id_hex, message_id_hex, kind, tags_json
             FROM app_events
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            "UPDATE app_events
             SET invalidated = 1, invalidation_reason = ?3
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            &[&group_id_hex, &message_id_hex],
            reason,
        )
    }

    /// Whether [`Self::clear_local_publish_failure`] would revive this row: a
    /// primary-key probe on the same predicate, for callers that must check a
    /// precondition of their own before clearing.
    pub fn local_publish_failure_is_clearable(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> StorageResult<bool> {
        let conn = self.lock()?;
        local_publish_failure_is_clearable_tx(&conn, group_id_hex, message_id_hex)
    }

    /// Clear the `local_publish_failed` retraction on one locally-sent row.
    ///
    /// This is the **only** revival path for an invalidated app event, and it
    /// exists because `local_publish_failed` is the one reason a later, wholly
    /// legitimate event can contradict. Inner app-event ids are NIP-01 hashes
    /// over (pubkey, created_at, kind, tags, content) with second-granular
    /// `created_at`, so a user who resends identical text in the same second as
    /// a failed send mints the *same* id and re-enters the row that send just
    /// retracted. `record_app_event`'s upsert deliberately will not revive it,
    /// so the send path calls this *after* re-recording: the fresh send intent
    /// is the evidence, only the local send path can produce one, and running
    /// last keeps the tombstone standing until the revival itself commits (see
    /// `AppClient::record_send_intent_projection`). Publish finalization is the
    /// other caller: a relay accepting the row's own fanout contradicts a
    /// retraction the send path wrote before that fanout ran.
    ///
    /// The predicate is deliberately narrow, and every conjunct earns its place:
    ///
    /// - `direction = 'sent'` — only a local send can be retried at all.
    /// - `invalidation_reason = 'local_publish_failed'` — convergence
    ///   withdrawals (`LosingBranch`, `SupersededByBranchSelection`, ...) stay
    ///   terminal.
    /// - `invalidated = 1` — a live row is left untouched rather than rewritten.
    ///
    /// Because the send path re-records first, every ordinary send arrives here
    /// on a row that exists and is live. A primary-key probe on the same
    /// predicate ([`CLEARABLE_LOCAL_PUBLISH_FAILURE_PREDICATE`]) short-circuits
    /// that case before the projection walk below.
    ///
    /// The reason literal is shared, by design, with the terminal-group sweep
    /// ([`Self::invalidate_pending_sent_app_events_for_group`]), so reason alone
    /// would not be a safe predicate anywhere the send intent or a publish
    /// acceptance is absent. That is exactly why this is a primitive those
    /// callers invoke explicitly and not a carve-out in the upsert: replay seams
    /// re-record swept rows without either, and an upsert-level carve-out would
    /// revive them. Publish finalization also skips terminal groups, so a late
    /// acceptance never overturns the sweep.
    ///
    /// Returns `None` when no row matched, so a caller can tell a real revival
    /// from a no-op without a second read.
    pub fn clear_local_publish_failure(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> StorageResult<Option<TimelineProjectionUpdate>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let group_id_hex = group_id_hex.as_ref();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if !local_publish_failure_is_clearable_tx(&conn, group_id_hex, message_id_hex)? {
                return Ok(None);
            }
            let Some((kind, tags)) =
                app_event_projection_parts_tx(&conn, group_id_hex, message_id_hex)?
            else {
                return Ok(None);
            };
            let affected_message_ids = affected_timeline_message_ids_for_parts_tx(
                &conn,
                group_id_hex,
                message_id_hex,
                kind,
                &tags,
            )?;
            let before =
                timeline_records_by_ids_tx(&conn, group_id_hex, affected_message_ids.clone())?;
            let cleared = conn
                .execute_cached(
                    &format!(
                        "UPDATE app_events
                         SET invalidated = 0, invalidation_reason = NULL
                         WHERE {CLEARABLE_LOCAL_PUBLISH_FAILURE_PREDICATE}"
                    ),
                    params![group_id_hex, message_id_hex, LOCAL_PUBLISH_FAILED_REASON],
                )
                .storage()?;
            // Unreachable while the probe above shares this predicate, and kept
            // so a drift reports no revival rather than a phantom one.
            if cleared == 0 {
                return Ok(None);
            }
            rebuild_message_timeline_for_group_tx(&conn, group_id_hex)?;
            let head_hex =
                crate::app::reinit_lineage::resolve_reinit_head_hex_tx(&conn, group_id_hex)?;
            let messages =
                timeline_records_by_ids_tx(&conn, group_id_hex, affected_message_ids.clone())?;
            let event = InvalidationEvents {
                primary: InvalidationEvent {
                    message_id_hex,
                    kind,
                    tags: &tags,
                },
                others: Vec::new(),
            };
            let mut changes =
                timeline_changes_for_invalidation(&conn, |_| Some(&event), &before, &messages)?;
            // Only the revived row's own delivery state changed. Rows it merely
            // affects (a reply preview, say) keep the trigger their own content
            // warrants — the same split `finalize_app_event_source_retention`
            // makes when a held send publishes.
            for change in &mut changes {
                if let TimelineMessageChange::Upsert { trigger, message } = change
                    && message.message_id_hex == message_id_hex
                {
                    *trigger = TimelineUpdateTrigger::DeliveryOrSendStateChanged;
                }
            }
            Ok(Some(TimelineProjectionUpdate {
                group_id_hex: head_hex,
                messages,
                changes,
            }))
        })
    }

    /// Invalidate every app event whose `origin_commit_id` matches the given
    /// commit. This is the **1:N** invalidation path used when fork recovery
    /// rolls a commit back: a single commit can have synthesized several
    /// kind-1210 group system rows, all of which must be invalidated together so
    /// a losing branch's rows do not persist as stale timeline history. Returns
    /// `None` when no rows reference the commit (e.g. the commit produced no
    /// system rows). Rows are kept (marked `invalidated`), matching the
    /// keep-invalidated-records storage invariant; `project_group_events`
    /// renders them as tombstones, and the emitted `TimelineMessageChange`s let
    /// live subscribers update.
    pub fn invalidate_app_events_by_origin_commit(
        &self,
        origin_commit_id: &str,
        reason: &str,
    ) -> StorageResult<Option<TimelineProjectionUpdate>> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            // Fetch all rows the commit synthesized. They all share one group (a
            // commit belongs to a single group), so one rebuild + change set covers
            // them. `origin_commit_id` is non-unique by design (multi-row-per-commit).
            // Already-invalidated rows are excluded so a replayed or duplicate
            // withdrawal event is a no-op: it neither rewrites the recorded
            // invalidation reason nor produces a redundant projection update.
            let rows: Vec<_> = {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT group_id_hex, message_id_hex, kind, tags_json
                         FROM app_events
                         WHERE origin_commit_id = ?1 AND invalidated = 0",
                    )
                    .storage()?;
                stmt.query_map(params![origin_commit_id], |row| {
                    let kind: u64 = row.get::<_, i64>(2)?.try_into().unwrap_or_default();
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        kind,
                        decode_app_event_tags(row, 3)?,
                    ))
                })
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?
            };
            let Some(group_id_hex) = rows.first().map(|(group_id_hex, ..)| group_id_hex.clone())
            else {
                return Ok(None);
            };
            let tags_damaged = rows.iter().any(|(.., tags)| tags.is_none());
            let rows = rows
                .into_iter()
                .map(|(row_group_id_hex, message_id_hex, kind, tags)| {
                    let tags = decoded_or_recovered_tags_tx(
                        &conn,
                        &row_group_id_hex,
                        &message_id_hex,
                        tags,
                    )?;
                    Ok((row_group_id_hex, message_id_hex, kind, tags))
                })
                .collect::<StorageResult<Vec<_>>>()?;
            // Collect the set of timeline message ids affected across all matched
            // rows so we can diff before/after for the change set.
            let mut invalidation_events = BTreeMap::new();
            for (row_group_id_hex, message_id_hex, kind, tags) in &rows {
                let ids = affected_timeline_message_ids_for_parts_tx(
                    &conn,
                    row_group_id_hex,
                    message_id_hex,
                    *kind,
                    tags,
                )?;
                add_invalidation_event(
                    &mut invalidation_events,
                    ids,
                    InvalidationEvent {
                        message_id_hex,
                        kind: *kind,
                        tags,
                    },
                );
            }
            let mut affected_message_ids =
                invalidation_events.keys().cloned().collect::<BTreeSet<_>>();
            if tags_damaged {
                affected_message_ids.extend(group_timeline_message_ids_tx(&conn, &group_id_hex)?);
            }
            let before =
                timeline_records_by_ids_tx(&conn, &group_id_hex, affected_message_ids.clone())?;
            conn.execute_cached(
                "UPDATE app_events
                 SET invalidated = 1, invalidation_reason = ?2
                 WHERE origin_commit_id = ?1 AND invalidated = 0",
                params![origin_commit_id, reason],
            )
            .storage()?;
            rebuild_message_timeline_for_group_tx(&conn, &group_id_hex)?;
            let head_hex =
                crate::app::reinit_lineage::resolve_reinit_head_hex_tx(&conn, &group_id_hex)?;
            let mut messages =
                timeline_records_by_ids_tx(&conn, &group_id_hex, affected_message_ids.clone())?;
            let changes = timeline_changes_for_invalidation(
                &conn,
                |row| invalidation_events.get(&row.message_id_hex),
                &before,
                &messages,
            )?;
            if tags_damaged {
                retain_changed_messages(&mut messages, &changes);
            }
            Ok(Some(TimelineProjectionUpdate {
                group_id_hex: head_hex,
                messages,
                changes,
            }))
        })
    }

    /// Exact inverse of [`Self::invalidate_app_events_by_origin_commit`] for
    /// the one withdrawal reason convergence can reverse.
    ///
    /// A branch-selection withdrawal is provisional: the engine parks the
    /// losing commit reconsiderable, and a later convergence pass holding
    /// deeper evidence can re-adopt it. When that happens the engine emits
    /// `GroupEvent::GroupStateRevalidated` naming the commit, and the rows it
    /// synthesized describe canonical history again.
    ///
    /// The re-adoption is evidence [`Self::record_app_event`] does not have —
    /// re-recording a row is not proof the withdrawal was reversed, which is
    /// why that upsert never revives — so this is a primitive the revalidation
    /// dispatch calls explicitly, exactly as the send path calls
    /// [`Self::clear_local_publish_failure`].
    ///
    /// The predicate is reason-scoped by design. `SupersededByBranchSelection`
    /// is the only reason whose underlying decision a later pass can reverse;
    /// every other withdrawal (`LosingBranch`, `BeyondAnchor`, the terminal
    /// sweep's `local_publish_failed`) stays terminal, and a commit-scoped
    /// predicate alone would reach rows those reasons own.
    ///
    /// Returns `None` when no row matched, so a caller can tell a real revival
    /// from a no-op without a second read.
    ///
    /// Scoping on `origin_commit_id` inherits that column's re-record rule.
    /// [`Self::record_app_event`] repoints the column to the newest non-NULL
    /// attribution (`origin_commit_id = COALESCE(excluded.origin_commit_id,
    /// app_events.origin_commit_id)`), which cuts both ways:
    ///
    /// - **Missed revival.** A row a *different* commit later re-recorded
    ///   answers to that commit, so revalidating the original misses it and it
    ///   stays tombstoned — exactly as `invalidate_app_events_by_origin_commit`
    ///   would already have missed it.
    /// - **Revival by the "wrong" commit.** Symmetrically, revalidating the
    ///   commit the row was re-pointed to clears a tombstone some *other*
    ///   commit's withdrawal wrote.
    ///
    /// The second direction is benign, and the reason is row identity. A
    /// synthesized system row is keyed by `group_system_event_material(group_id,
    /// epoch, actor, change)` — content, not commit. Two commits can only
    /// collide on that id by being the same actor making the same change at the
    /// same epoch, i.e. by producing an *identical* row. So whichever of them is
    /// canonical, the surviving row says the same thing, and reviving it under
    /// the canonical commit is the correct verdict rather than a leak of some
    /// unrelated change. (The common case is not even two commits: it is one
    /// logical commit seen under both its wrap-time transport id and its content
    /// dedup id.)
    pub fn clear_branch_selection_withdrawal_by_origin_commit(
        &self,
        origin_commit_id: &str,
    ) -> StorageResult<Option<TimelineProjectionUpdate>> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let rows: Vec<_> = {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT group_id_hex, message_id_hex, kind, tags_json
                         FROM app_events
                         WHERE origin_commit_id = ?1
                           AND invalidated = 1
                           AND invalidation_reason = ?2",
                    )
                    .storage()?;
                stmt.query_map(
                    params![origin_commit_id, BRANCH_SELECTION_WITHDRAWAL_REASON],
                    |row| {
                        let kind: u64 = row.get::<_, i64>(2)?.try_into().unwrap_or_default();
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            kind,
                            decode_app_event_tags(row, 3)?,
                        ))
                    },
                )
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?
            };
            let Some(group_id_hex) = rows.first().map(|(group_id_hex, ..)| group_id_hex.clone())
            else {
                return Ok(None);
            };
            let tags_damaged = rows.iter().any(|(.., tags)| tags.is_none());
            let rows = rows
                .into_iter()
                .map(|(row_group_id_hex, message_id_hex, kind, tags)| {
                    let tags = decoded_or_recovered_tags_tx(
                        &conn,
                        &row_group_id_hex,
                        &message_id_hex,
                        tags,
                    )?;
                    Ok((row_group_id_hex, message_id_hex, kind, tags))
                })
                .collect::<StorageResult<Vec<_>>>()?;
            let mut invalidation_events = BTreeMap::new();
            for (row_group_id_hex, message_id_hex, kind, tags) in &rows {
                let ids = affected_timeline_message_ids_for_parts_tx(
                    &conn,
                    row_group_id_hex,
                    message_id_hex,
                    *kind,
                    tags,
                )?;
                add_invalidation_event(
                    &mut invalidation_events,
                    ids,
                    InvalidationEvent {
                        message_id_hex,
                        kind: *kind,
                        tags,
                    },
                );
            }
            let mut affected_message_ids =
                invalidation_events.keys().cloned().collect::<BTreeSet<_>>();
            if tags_damaged {
                affected_message_ids.extend(group_timeline_message_ids_tx(&conn, &group_id_hex)?);
            }
            let before =
                timeline_records_by_ids_tx(&conn, &group_id_hex, affected_message_ids.clone())?;
            conn.execute_cached(
                "UPDATE app_events
                 SET invalidated = 0, invalidation_reason = NULL
                 WHERE origin_commit_id = ?1
                   AND invalidated = 1
                   AND invalidation_reason = ?2",
                params![origin_commit_id, BRANCH_SELECTION_WITHDRAWAL_REASON],
            )
            .storage()?;
            rebuild_message_timeline_for_group_tx(&conn, &group_id_hex)?;
            let head_hex =
                crate::app::reinit_lineage::resolve_reinit_head_hex_tx(&conn, &group_id_hex)?;
            let mut messages =
                timeline_records_by_ids_tx(&conn, &group_id_hex, affected_message_ids.clone())?;
            let changes = timeline_changes_for_invalidation(
                &conn,
                |row| invalidation_events.get(&row.message_id_hex),
                &before,
                &messages,
            )?;
            if tags_damaged {
                retain_changed_messages(&mut messages, &changes);
            }
            Ok(Some(TimelineProjectionUpdate {
                group_id_hex: head_hex,
                messages,
                changes,
            }))
        })
    }

    /// Commits whose stored engine disposition disagrees with the
    /// branch-selection tombstones their synthesized rows currently carry.
    ///
    /// The engine announces a branch-selection withdrawal exactly once, on the
    /// transition into `ConvergenceDeferred`, and takes it back exactly once, on
    /// re-adoption. Those announcements travel in `events_buf`, which is
    /// in-memory: a process death between the convergence apply transaction and
    /// the app projection loses them, and because the engine will not repeat an
    /// announcement it already made, nothing re-derives them. Before
    /// announce-once, every later pass re-announced and the app's
    /// already-invalidated filter turned the repeat into a no-op — accidental
    /// self-healing that the once-only rule removed.
    ///
    /// This query is the deliberate replacement, and it is a total function
    /// rather than a queue because the two sides live in the *same* account
    /// database. A commit's branch-selection tombstone state is not independent
    /// information the app has to be told and must not lose: it is derivable at
    /// any moment from `cgka_messages.state`.
    ///
    /// - `ConvergenceDeferred` is precisely "a pass parked this commit off the
    ///   selected branch", so every live row it synthesized owes a
    ///   [`BRANCH_SELECTION_WITHDRAWAL_REASON`] tombstone.
    /// - `Processed` is precisely "this commit is on the selected branch", so no
    ///   row it synthesized may carry one.
    ///
    /// Every other stored state is left entirely alone. `EpochInvalidated` in
    /// particular is the terminal retirement a parked commit ages into, and its
    /// rows stay withdrawn under whatever reason retired them.
    ///
    /// Scoping to commits needs no message-kind decode: `origin_commit_id` is
    /// only ever stamped with a commit id, so the join itself excludes proposals
    /// and application messages.
    ///
    /// Returns hex commit ids, deterministically ordered, for the caller to feed
    /// back through [`Self::invalidate_app_events_by_origin_commit`] and
    /// [`Self::clear_branch_selection_withdrawal_by_origin_commit`]. Both are
    /// already no-ops when the row set is in the state they would write, so a
    /// reconciliation pass over a converged account performs no writes at all.
    pub fn diverged_branch_selection_withdrawals(
        &self,
    ) -> StorageResult<BranchSelectionWithdrawalDivergence> {
        let conn = self.lock()?;
        // `state` is the integer encoding from `codec::message_state_to_i64`:
        // 2 = Processed, 7 = ConvergenceDeferred. Bind them as parameters so the
        // magic numbers stay at one call site with the mapping named beside it.
        let processed = crate::base::codec::message_state_to_i64(MessageState::Processed);
        let deferred = crate::base::codec::message_state_to_i64(MessageState::ConvergenceDeferred);
        let collect =
            |sql: &str, binds: Vec<rusqlite::types::Value>| -> StorageResult<Vec<String>> {
                let mut stmt = conn.prepare_cached(sql).storage()?;
                let rows = stmt
                    .query_map(params_from_iter(binds), |row| row.get(0))
                    .storage()?
                    .collect::<Result<Vec<String>, _>>()
                    .storage()?;
                Ok(rows)
            };
        // Start with origin-linked rows; ordinary chat history has no origin.
        // Decode the text id to use the existing binary id index. Keep the
        // original comparison so noncanonical hex still does not match.
        let to_withdraw = collect(
            crate::cross::views::BRANCH_WITHDRAWAL_ORIGINS_SQL,
            vec![deferred.into()],
        )?;
        let to_revive = collect(
            crate::cross::views::BRANCH_REVIVAL_ORIGINS_SQL,
            vec![
                processed.into(),
                BRANCH_SELECTION_WITHDRAWAL_REASON.to_owned().into(),
            ],
        )?;
        Ok(BranchSelectionWithdrawalDivergence {
            to_withdraw,
            to_revive,
        })
    }

    /// Invalidate every accepted-but-unpublished sent app event in a group.
    ///
    /// This is the terminal-disposition sweep. A send the engine accepted but
    /// retained has no `source_message_id_hex` yet, so it derives as `pending`
    /// — truthfully, because a retained intent still delivers once convergence
    /// resolves. When the group instead reaches a terminal state (disband, or
    /// the local copy being removed) the whole outbound queue is purged and
    /// those rows would otherwise claim `pending` forever.
    ///
    /// No other invalidation primitive can reach them:
    /// `invalidate_app_event_by_source` matches on `source_message_id_hex`,
    /// which is NULL here, and `invalidate_app_events_by_origin_commit` matches
    /// on `origin_commit_id`, which sent app events never carry. Hence a
    /// dedicated **1:N** group-scoped predicate.
    ///
    /// Already-invalidated rows are excluded so a repeated sweep (the sync
    /// ingest loop retries its batch on error) neither rewrites a recorded
    /// reason nor emits a redundant projection update. Rows are kept and marked,
    /// matching the keep-invalidated-records storage invariant.
    pub fn invalidate_pending_sent_app_events_for_group(
        &self,
        group_id_hex: &str,
        reason: &str,
    ) -> StorageResult<Option<TimelineProjectionUpdate>> {
        self.invalidate_group_app_events(
            group_id_hex,
            "direction = 'sent' AND source_message_id_hex IS NULL",
            reason,
        )
    }

    /// Retract, in one timeline rebuild, the rows of the group's local sends
    /// refused for a new member (state 4) that are still live.
    pub fn invalidate_refused_local_sends_for_group(
        &self,
        group_id_hex: &str,
        reason: &str,
    ) -> StorageResult<Option<TimelineProjectionUpdate>> {
        self.invalidate_group_app_events(
            group_id_hex,
            "message_id_hex IN (SELECT message_id_hex FROM local_message_submissions
                WHERE group_id_hex = ?1 AND state = 4)",
            reason,
        )
    }

    /// Invalidate the group's live rows that `predicate` selects, a condition
    /// over `app_events` that may bind the group as `?1`.
    fn invalidate_group_app_events(
        &self,
        group_id_hex: &str,
        predicate: &str,
        reason: &str,
    ) -> StorageResult<Option<TimelineProjectionUpdate>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let group_id_hex = group_id_hex.as_ref();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let rows: Vec<_> = {
                let mut stmt = conn
                    .prepare_cached(&format!(
                        "SELECT message_id_hex, kind, tags_json
                         FROM app_events
                         WHERE group_id_hex = ?1 AND invalidated = 0 AND {predicate}"
                    ))
                    .storage()?;
                stmt.query_map(params![group_id_hex], |row| {
                    let kind: u64 = row.get::<_, i64>(1)?.try_into().unwrap_or_default();
                    Ok((
                        row.get::<_, String>(0)?,
                        kind,
                        decode_app_event_tags(row, 2)?,
                    ))
                })
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?
            };
            if rows.is_empty() {
                return Ok(None);
            }
            let tags_damaged = rows.iter().any(|(.., tags)| tags.is_none());
            let rows = rows
                .into_iter()
                .map(|(message_id_hex, kind, tags)| {
                    let tags =
                        decoded_or_recovered_tags_tx(&conn, group_id_hex, &message_id_hex, tags)?;
                    Ok((message_id_hex, kind, tags))
                })
                .collect::<StorageResult<Vec<_>>>()?;
            let mut invalidation_events = BTreeMap::new();
            for (message_id_hex, kind, tags) in &rows {
                let ids = affected_timeline_message_ids_for_parts_tx(
                    &conn,
                    group_id_hex,
                    message_id_hex,
                    *kind,
                    tags,
                )?;
                add_invalidation_event(
                    &mut invalidation_events,
                    ids,
                    InvalidationEvent {
                        message_id_hex,
                        kind: *kind,
                        tags,
                    },
                );
            }
            let mut affected_message_ids =
                invalidation_events.keys().cloned().collect::<BTreeSet<_>>();
            if tags_damaged {
                affected_message_ids.extend(group_timeline_message_ids_tx(&conn, group_id_hex)?);
            }
            let before =
                timeline_records_by_ids_tx(&conn, group_id_hex, affected_message_ids.clone())?;
            conn.execute_cached(
                &format!(
                    "UPDATE app_events
                     SET invalidated = 1, invalidation_reason = ?2
                     WHERE group_id_hex = ?1 AND invalidated = 0 AND {predicate}"
                ),
                params![group_id_hex, reason],
            )
            .storage()?;
            rebuild_message_timeline_for_group_tx(&conn, group_id_hex)?;
            let head_hex =
                crate::app::reinit_lineage::resolve_reinit_head_hex_tx(&conn, group_id_hex)?;
            let mut messages =
                timeline_records_by_ids_tx(&conn, group_id_hex, affected_message_ids.clone())?;
            let changes = timeline_changes_for_invalidation(
                &conn,
                |row| invalidation_events.get(&row.message_id_hex),
                &before,
                &messages,
            )?;
            if tags_damaged {
                retain_changed_messages(&mut messages, &changes);
            }
            Ok(Some(TimelineProjectionUpdate {
                group_id_hex: head_hex,
                messages,
                changes,
            }))
        })
    }

    /// Invalidate the single app-event row addressed by `lookup_params`.
    ///
    /// Both the SELECT and the UPDATE bind `lookup_params` positionally
    /// (`?1`, `?2`, ...); `reason` is bound as the trailing parameter, so the
    /// UPDATE's `invalidation_reason = ?N` placeholder must use the index one
    /// past the lookup params. Callers must pass a predicate that resolves to
    /// at most one row: a non-null `source_message_id_hex` is unique (partial
    /// index in 0004_app_timeline.rs), and `(group_id_hex, message_id_hex)` is
    /// unique by table constraint. `message_id_hex` alone is NOT unique — the
    /// same inner NIP-01 event id can appear in multiple groups — so the
    /// message-id path is group-scoped to avoid invalidating a different
    /// group's delivered copy and to let the lookup use the uniqueness index
    /// instead of a full table scan.
    fn invalidate_app_event(
        &self,
        select_sql: &str,
        update_sql: &str,
        lookup_params: &[&dyn rusqlite::ToSql],
        reason: &str,
    ) -> StorageResult<Option<TimelineProjectionUpdate>> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let row = conn
                .query_row_cached(select_sql, lookup_params, |row| {
                    let kind: u64 = row.get::<_, i64>(2)?.try_into().unwrap_or_default();
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        kind,
                        decode_app_event_tags(row, 3)?,
                    ))
                })
                .optional()
                .storage()?;
            let Some((group_id_hex, message_id_hex, kind, tags)) = row else {
                return Ok(None);
            };
            let tags_damaged = tags.is_none();
            let tags = decoded_or_recovered_tags_tx(&conn, &group_id_hex, &message_id_hex, tags)?;
            let mut affected_message_ids = affected_timeline_message_ids_for_parts_tx(
                &conn,
                &group_id_hex,
                &message_id_hex,
                kind,
                &tags,
            )?;
            if tags_damaged {
                affected_message_ids.extend(group_timeline_message_ids_tx(&conn, &group_id_hex)?);
            }
            let before =
                timeline_records_by_ids_tx(&conn, &group_id_hex, affected_message_ids.clone())?;
            // The UPDATE shares the lookup predicate and appends `reason` last.
            let mut update_params: Vec<&dyn rusqlite::ToSql> = lookup_params.to_vec();
            update_params.push(&reason);
            conn.execute_cached(update_sql, update_params.as_slice())
                .storage()?;
            rebuild_message_timeline_for_group_tx(&conn, &group_id_hex)?;
            let head_hex =
                crate::app::reinit_lineage::resolve_reinit_head_hex_tx(&conn, &group_id_hex)?;
            let mut messages =
                timeline_records_by_ids_tx(&conn, &group_id_hex, affected_message_ids.clone())?;
            let event = InvalidationEvents {
                primary: InvalidationEvent {
                    message_id_hex: &message_id_hex,
                    kind,
                    tags: &tags,
                },
                others: Vec::new(),
            };
            let changes =
                timeline_changes_for_invalidation(&conn, |_| Some(&event), &before, &messages)?;
            if tags_damaged {
                retain_changed_messages(&mut messages, &changes);
            }
            Ok(Some(TimelineProjectionUpdate {
                group_id_hex: head_hex,
                messages,
                changes,
            }))
        })
    }

    pub fn rebuild_message_timeline_for_group(&self, group_id_hex: &str) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            rebuild_message_timeline_for_group_tx(&conn, group_id_hex)
        })
    }

    pub fn message_timeline(&self, query: TimelineMessageQuery) -> StorageResult<TimelinePage> {
        self.message_timeline_ordered(query, true, true, None)
    }

    /// Re-read exact displayed rows using the timeline's membership filters.
    /// Keys are `(head group id, lineage hop index, message id)`. Pagination is ignored.
    pub fn message_timeline_for_rows(
        &self,
        query: TimelineMessageQuery,
        keys: &[(String, u32, String)],
    ) -> StorageResult<Vec<TimelineMessageRecord>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        self.connection.with_deferred_read_only(|conn| {
            let group_chain = timeline_query_group_chain(conn, &query)?;
            let mut chains = HashMap::new();
            if group_chain.is_none() {
                for (head, _, _) in keys {
                    if let std::collections::hash_map::Entry::Vacant(entry) =
                        chains.entry(head.as_str())
                    {
                        entry.insert(crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(
                            conn, head,
                        )?);
                    }
                }
            }
            let mut origins = Vec::with_capacity(keys.len());
            let mut stamps = HashMap::new();
            for (head, hop, id) in keys {
                let chain = group_chain
                    .as_deref()
                    .or_else(|| chains.get(head.as_str()).map(Vec::as_slice));
                let hop_index = usize::try_from(*hop).unwrap_or(usize::MAX);
                if let Some(chain) = chain
                    && chain
                        .iter()
                        .position(|group| group == head)
                        .is_some_and(|observed_head| hop_index <= observed_head)
                    && let (Some(origin), Some(current_head)) = (chain.get(hop_index), chain.last())
                {
                    origins.push((origin.as_str(), id.as_str()));
                    stamps.insert(origin.as_str(), (current_head.as_str(), *hop));
                }
            }
            if origins.is_empty() {
                return Ok(Vec::new());
            }
            let origins_json = serde_json::to_string(&origins)
                .map_err(|err| StorageError::Serialization(err.to_string()))?;
            let pagination = ValidatedPagination {
                limit: origins.len(),
                ..Default::default()
            };
            let mut messages = select_timeline_rows_tx(
                conn,
                &query,
                &pagination,
                group_chain.is_some() && !query.search_wall_clock,
                true,
                group_chain.as_deref(),
                Some(origins_json),
            )?;
            messages.reverse();
            hydrate_timeline_presentation(conn, &mut messages)?;
            for message in &mut messages {
                let (head, hop) = stamps[message.group_id_hex.as_str()];
                message.lineage_hop_index = hop;
                if message.group_id_hex != head {
                    message.group_id_hex = head.to_owned();
                }
            }
            Ok(messages)
        })
    }

    /// Read a page ending at an inclusive order key, even if that row is gone.
    /// Only the pagination limit from `query` is used.
    pub fn message_timeline_through(
        &self,
        query: TimelineMessageQuery,
        group_id_hex: &str,
        lineage_hop_index: u32,
        wall_at: u64,
        canonical_order: (u8, u64, u8, u64, u64, &str),
    ) -> StorageResult<TimelinePage> {
        self.message_timeline_ordered(
            query,
            true,
            true,
            Some(TimelineUpperBound {
                group_id_hex,
                lineage_hop_index,
                wall_at,
                canonical_order,
            }),
        )
    }

    /// Query by the legacy wall-clock tuple regardless of group source epochs.
    /// Retention uses this because expiry cutoffs are timestamps, not display
    /// cursors; ordinary group timelines should use [`Self::message_timeline`].
    pub fn message_timeline_by_wall_clock(
        &self,
        query: TimelineMessageQuery,
    ) -> StorageResult<TimelinePage> {
        self.message_timeline_ordered(query, false, false, None)
    }

    fn message_timeline_ordered(
        &self,
        query: TimelineMessageQuery,
        canonical_group_order: bool,
        hide_blocked: bool,
        upper: Option<TimelineUpperBound<'_>>,
    ) -> StorageResult<TimelinePage> {
        let canonical_group_order =
            canonical_group_order && query.group_id_hex.is_some() && !query.search_wall_clock;
        let mut pagination = if let Some(bound) = &upper {
            let (class, primary, phase, at, seq, id) = bound.canonical_order;
            ValidatedPagination {
                direction: CursorDirection::Before,
                cursor_at: (!canonical_group_order).then_some(bound.wall_at),
                cursor_message_id_hex: (!canonical_group_order).then(|| id.to_owned()),
                cursor_order: canonical_group_order
                    .then(|| (class, primary, phase, at, seq, id.to_owned())),
                inclusive: true,
                limit: timeline_page_limit(&query.pagination),
                ..Default::default()
            }
        } else {
            validate_pagination(&query.pagination)?
        };
        self.connection.with_deferred_read_only(|conn| {
            let group_chain = timeline_query_group_chain(conn, &query)?;
            if let Some(bound) = upper {
                if query.search_wall_clock && group_chain.is_none() {
                    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(
                        conn,
                        bound.group_id_hex,
                    )?;
                    let hop = usize::try_from(bound.lineage_hop_index).unwrap_or(usize::MAX);
                    pagination.cursor_origin_group_id_hex = Some(
                        chain
                            .into_iter()
                            .nth(hop)
                            .ok_or(StorageError::TimelineCursorExpired)?,
                    );
                }
            } else if canonical_group_order
                && let (Some(group_id_hex), Some(cursor_message_id_hex)) = (
                    query.group_id_hex.as_deref(),
                    pagination.cursor_message_id_hex.as_deref(),
                )
            {
                pagination.cursor_order = Some(timeline_order_cursor_tx(
                    conn,
                    group_id_hex,
                    group_chain.as_deref(),
                    cursor_message_id_hex,
                )?);
            }
            let rows = select_timeline_rows_tx(
                conn,
                &query,
                &pagination,
                canonical_group_order,
                hide_blocked,
                group_chain.as_deref(),
                None,
            )?;
            let has_extra = rows.len() > pagination.limit;
            let mut messages = rows.into_iter().take(pagination.limit).collect::<Vec<_>>();
            let (has_more_before, has_more_after) = match pagination.direction {
                CursorDirection::None => {
                    messages.reverse();
                    (has_extra, false)
                }
                CursorDirection::Before => {
                    messages.reverse();
                    (has_extra, true)
                }
                CursorDirection::After => (true, has_extra),
            };
            {
                let _span = tracing::debug_span!(
                    target: "storage_sqlite::app::timeline",
                    "reply_preview_hydration",
                    method = "message_timeline"
                )
                .entered();
                hydrate_timeline_presentation(conn, &mut messages)?;
            }
            if let Some(chain) = group_chain.as_ref() {
                stamp_lineage_head(&mut messages, chain);
            } else if crate::app::reinit_lineage::has_any_continuity_tx(conn)? {
                let mut chains = HashMap::<String, Vec<String>>::new();
                for message in &mut messages {
                    let origin = message.group_id_hex.clone();
                    let chain = if let Some(chain) = chains.get(&origin) {
                        chain
                    } else {
                        let resolved =
                            crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, &origin)?;
                        chains.entry(origin).or_insert(resolved)
                    };
                    stamp_lineage_head(std::slice::from_mut(message), chain);
                }
            }
            Ok(TimelinePage {
                messages,
                has_more_before,
                has_more_after,
            })
        })
    }

    /// Resolve one complete materialized-timeline row by group + message id.
    /// This reads the user-visible projection (including current edit,
    /// reaction, delete, and invalidation state), not the raw app-event row.
    pub fn timeline_message(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> StorageResult<Option<TimelineMessageRecord>> {
        self.connection.with_deferred_read_only(|conn| {
            let requested = canonical_group_id_hex(group_id_hex);
            let chain =
                crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, requested.as_ref())?;
            let mut message = visible_timeline_record(conn, group_id_hex, message_id_hex)?;
            if let Some(message) = message.as_mut() {
                hydrate_timeline_presentation(conn, std::slice::from_mut(message))?;
                stamp_lineage_head(std::slice::from_mut(message), &chain);
            }
            Ok(message)
        })
    }

    /// Return the actual originating hop `group_id_hex` for `message_id_hex`
    /// across `group_id_hex`'s authenticated `ReInit` lineage chain.
    ///
    /// Media encryption epoch secrets remain keyed by origin `(origin_group_id_hex,
    /// component_id, source_epoch)`, so downloads of pre-ReInit media resolve the
    /// origin hop before reading the secret.
    pub fn message_origin_group_id_hex(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> StorageResult<Option<String>> {
        let requested = canonical_group_id_hex(group_id_hex);
        self.connection.with_deferred_read_only(|conn| {
            let chain =
                crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, requested.as_ref())?;
            Ok(
                crate::app::reinit_lineage::read_marker_origin_hop_tx(
                    conn,
                    &chain,
                    message_id_hex,
                )?
                .and_then(|idx| chain.get(idx).cloned()),
            )
        })
    }

    /// The kind and author of a thread root this device no longer stores, as
    /// the nearest row from `from_message_id_hex` up through its parents
    /// names them with `E`/`K`/`P`. Deleted rows count: deletion hides their
    /// content, not their thread tags.
    pub fn thread_root_hint(
        &self,
        group_id_hex: &str,
        from_message_id_hex: &str,
        root_message_id_hex: &str,
    ) -> StorageResult<Option<(u64, String)>> {
        self.connection.with_deferred_read_only(|conn| {
            threads::named_root_hint(conn, group_id_hex, from_message_id_hex, root_message_id_hex)
        })
    }

    /// One page of each voter's effective selection for one visible poll,
    /// resolved by the same rules as the row's tally: the latest valid
    /// response per voter, so all pages together hold `participants` entries
    /// whose selections sum to each option's `votes`. Personal blocks do not
    /// remove voters, matching the tally; hosts mark blocked voters with their
    /// own block list. A poll the timeline hides (missing, deleted,
    /// invalidated, or by a blocked author) has no votes. Votes are ordered by
    /// `(voted_at, voter)`; `after` is an exclusive cursor of that key and
    /// `limit` is 1..=100, because retained votes from former members are not
    /// bounded by the current group size.
    pub fn poll_votes(
        &self,
        group_id_hex: &str,
        poll_event_id: &str,
        after: Option<(u64, String)>,
        limit: usize,
    ) -> StorageResult<PollVotePage> {
        if !(1..=100).contains(&limit) {
            return Err(StorageError::Serialization(
                "poll votes limit must be 1..=100".into(),
            ));
        }
        self.connection.with_deferred_read_only(|conn| {
            let Some(message) = visible_timeline_record(conn, group_id_hex, poll_event_id)? else {
                return Ok(PollVotePage::default());
            };
            poll_votes_page(conn, &message, after, limit)
        })
    }

    /// Timestamp of this voter's current selection, excluding withdrawals.
    pub fn poll_vote_time(
        &self,
        group_id_hex: &str,
        poll_event_id: &str,
        voter: &str,
    ) -> StorageResult<Option<u64>> {
        self.connection.with_deferred_read_only(|conn| {
            let Some(message) = visible_timeline_record(conn, group_id_hex, poll_event_id)? else {
                return Ok(None);
            };
            Ok(
                effective_poll_votes(conn, std::slice::from_ref(&message), Some(voter))?
                    .into_iter()
                    .next()
                    .and_then(|(_, _, votes)| votes.first().map(|vote| vote.voted_at)),
            )
        })
    }

    /// Highest retained revision from this voter in the given second. Include
    /// pending and invalidated sends so a retry cannot reuse an event id.
    pub fn poll_response_revision_at(
        &self,
        group_id_hex: &str,
        poll_event_id: &str,
        voter: &str,
        created_at: u64,
    ) -> StorageResult<Option<i64>> {
        let requested = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        let chain =
            crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(&conn, requested.as_ref())?;
        let group_clause =
            crate::app::reinit_lineage::group_in_clause("edges.group_id_hex", chain.len());
        let mut query_params = Vec::with_capacity(chain.len() + 4);
        query_params.push(rusqlite::types::Value::Text(POLL_REVISION_TAG.to_owned()));
        for g in chain {
            query_params.push(rusqlite::types::Value::Text(g));
        }
        query_params.push(rusqlite::types::Value::Text(poll_event_id.to_owned()));
        query_params.push(rusqlite::types::Value::Text(voter.to_owned()));
        query_params.push(rusqlite::types::Value::Integer(u64_to_i64(created_at)?));
        conn.prepare_cached(&format!(
            "SELECT MAX({POLL_REVISION_SQL})
             FROM message_modifier_edges AS edges
             JOIN app_events ON app_events.group_id_hex = edges.group_id_hex
                            AND app_events.message_id_hex = edges.modifier_message_id_hex
             WHERE {group_clause} AND edges.target_message_id_hex = ?
               AND edges.kind = {MARMOT_APP_EVENT_KIND_POLL_RESPONSE}
               AND app_events.sender = ? AND app_events.recorded_at = ?"
        ))
        .storage()?
        .query_row(params_from_iter(query_params), |row| row.get(0))
        .storage()
    }

    /// Resolve a single materialized-timeline row by `(group_id_hex,
    /// message_id_hex)` without scanning the timeline. Returns the small
    /// [`TimelineMessageTarget`] view (sender, plaintext, kind, deleted,
    /// invalidated) or `None` when the id is absent in that group (or its
    /// authenticated `ReInit` lineage chain). Used by the reaction-notification
    /// path to resolve the reacted-to message from user-visible truth.
    pub fn timeline_message_target(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> StorageResult<Option<TimelineMessageTarget>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_read_only(|conn| {
            let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(
                conn,
                group_id_hex.as_ref(),
            )?;
            let group_clause =
                crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
            let mut query_params: Vec<rusqlite::types::Value> = chain
                .iter()
                .cloned()
                .map(rusqlite::types::Value::Text)
                .collect();
            query_params.push(rusqlite::types::Value::Text(message_id_hex.to_owned()));
            let hop_order = crate::app::reinit_lineage::hop_order_desc_clause(
                &chain,
                "group_id_hex",
                &mut query_params,
            );
            conn.prepare_cached(&format!(
                "SELECT sender, plaintext, kind, deleted, invalidation_status,
                        reply_to_message_id_hex IS NOT NULL
                 FROM visible_message_timeline
                 WHERE {group_clause} AND message_id_hex = ?
                 {hop_order}
                 LIMIT 1"
            ))
            .storage()?
            .query_row(params_from_iter(query_params), |row| {
                let kind = row.get::<_, i64>(2)?.try_into().unwrap_or_default();
                Ok(TimelineMessageTarget {
                    sender: row.get(0)?,
                    plaintext: row.get(1)?,
                    kind,
                    deleted: row.get::<_, i64>(3)? != 0,
                    invalidated: row.get::<_, Option<String>>(4)?.is_some(),
                    thread_message: kind == NIP22_COMMENT_KIND && row.get::<_, bool>(5)?,
                })
            })
            .optional()
            .storage()
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DamagedTagRecovery {
    TreatAsEmpty,
    RecoverFromExistingProjection,
}

pub(crate) fn rebuild_message_timeline_for_group_tx(
    tx: &Connection,
    group_id_hex: &str,
) -> StorageResult<()> {
    rebuild_message_timeline_for_group_with_recovery_tx(
        tx,
        group_id_hex,
        DamagedTagRecovery::TreatAsEmpty,
    )
}

pub(crate) fn rebuild_message_timeline_preserving_recovered_tags_tx(
    tx: &Connection,
    group_id_hex: &str,
) -> StorageResult<()> {
    rebuild_message_timeline_for_group_with_recovery_tx(
        tx,
        group_id_hex,
        DamagedTagRecovery::RecoverFromExistingProjection,
    )
}

fn rebuild_message_timeline_for_group_with_recovery_tx(
    tx: &Connection,
    group_id_hex: &str,
    recovery: DamagedTagRecovery,
) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let group_id_hex = group_id_hex.as_ref();
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex)?;
    let head_hex = chain.last().map(String::as_str).unwrap_or(group_id_hex);
    let events = app_events_for_rebuild_chain_tx(tx, &chain, recovery)?;
    let chat_ids: Vec<_> = events
        .iter()
        .filter(|event| event.kind == MARMOT_APP_EVENT_KIND_CHAT)
        .map(|event| (event.group_id_hex.clone(), event.message_id_hex.clone()))
        .collect();
    let removal_targets = removal_validation::targets(tx, head_hex, None)?;
    let expired_agent_items = expired_agent_items_chain_tx(tx, &chain)?;
    let chain_set: HashSet<&str> = chain.iter().map(String::as_str).collect();
    let mut rows = project_group_events_in_chain(
        events,
        &removal_targets,
        &expired_agent_items,
        (chain.len() > 1).then_some(&chain_set),
    );
    let kept_receipts = kept_recipient_receipts_chain_tx(tx, &chain)?;
    let scrubbed_ids = scrubbed_app_event_ids_chain_tx(tx, &chain)?;
    for row in &mut rows {
        let receipt_kept = kept_receipts.contains(&row.message_id_hex);
        settle_recipient_confirmed_send(row, receipt_kept);
        if !row.deleted && scrubbed_ids.contains(&row.message_id_hex) {
            row.deleted = true;
            row.plaintext.clear();
            row.edit = None;
            row.media = None;
            row.reactions = TimelineReactionSummary::default();
        }
    }
    rows.retain(|row| !is_deleted_failed_send(row));
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    tx.prepare_cached(&format!(
        "DELETE FROM message_timeline WHERE {group_clause}"
    ))
    .storage()?
    .execute(params_from_iter(chain.iter().map(String::as_str)))
    .storage()?;
    let read_marker: Option<String> = tx
        .query_row_cached(
            "SELECT last_read_message_id_hex FROM conversation_read_state WHERE group_id_hex = ?1",
            [head_hex],
            |row| row.get(0),
        )
        .optional()
        .storage()?
        .flatten();
    for row in rows {
        write_message_timeline_row_tx(tx, &row)?;
        if read_marker.as_deref() == Some(row.message_id_hex.as_str()) {
            synchronize_read_marker_tx(tx, &row)?;
        }
    }
    for (origin_group, message_id) in chat_ids {
        reports::refresh(tx, &origin_group, &message_id)?;
    }
    for hop in &chain {
        crate::app::attachment_history::refresh_reaction_attachment_sources_tx(tx, hop, None)?;
        crate::app::attachment_acquisition::reconcile_attachment_acquisition_tx(tx, hop, None)?;
    }
    Ok(())
}

pub(super) fn stamp_lineage_head(messages: &mut [TimelineMessageRecord], chain: &[String]) {
    if chain.len() <= 1 {
        return;
    }
    let Some(head_hex) = chain.last() else {
        return;
    };
    for message in messages {
        let hop_index = chain
            .iter()
            .position(|hop| hop == &message.group_id_hex)
            .unwrap_or(0);
        message.lineage_hop_index = u32::try_from(hop_index).unwrap_or(u32::MAX);
        message.group_id_hex = head_hex.clone();
    }
}

fn raw_app_event_chain_tx(
    tx: &Connection,
    chain: &[String],
    message_id_hex: &str,
) -> StorageResult<Option<RawAppEvent>> {
    if chain.is_empty() {
        return Ok(None);
    }
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut values: Vec<rusqlite::types::Value> = chain
        .iter()
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    values.push(rusqlite::types::Value::Text(message_id_hex.to_owned()));
    let hop_order =
        crate::app::reinit_lineage::hop_order_desc_clause(chain, "group_id_hex", &mut values);
    tx.prepare_cached(&format!(
        "SELECT group_id_hex, message_id_hex, source_message_id_hex, source_epoch, direction, sender,
                plaintext, kind, tags_json, recorded_at, received_at,
                invalidated, invalidation_reason, moderation_grant, insert_order
         FROM app_events
         WHERE {group_clause} AND message_id_hex = ?
         {hop_order}
         LIMIT 1"
    ))
    .storage()?
    .query_row(params_from_iter(values.iter()), raw_event_from_row)
    .optional()
    .storage()
}

fn app_events_targeting_message_chain_tx(
    tx: &Connection,
    chain: &[String],
    kind: u64,
    target_message_id_hex: &str,
) -> StorageResult<Vec<RawAppEvent>> {
    if chain.is_empty() {
        return Ok(Vec::new());
    }
    let group_clause =
        crate::app::reinit_lineage::group_in_clause("edges.group_id_hex", chain.len());
    let mut values: Vec<rusqlite::types::Value> = chain
        .iter()
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    values.push(rusqlite::types::Value::Text(
        target_message_id_hex.to_owned(),
    ));
    let mut stmt = tx
        .prepare_cached(&format!(
            "SELECT app_events.group_id_hex, app_events.message_id_hex, app_events.source_message_id_hex,
                    app_events.source_epoch, app_events.direction, app_events.sender,
                    app_events.plaintext, app_events.kind, app_events.tags_json,
                    app_events.recorded_at, app_events.received_at,
                    app_events.invalidated, app_events.invalidation_reason,
                    app_events.moderation_grant, app_events.insert_order
             FROM message_modifier_edges AS edges
             CROSS JOIN app_events
               ON app_events.group_id_hex = edges.group_id_hex
              AND app_events.message_id_hex = edges.modifier_message_id_hex
             WHERE {group_clause}
               AND edges.kind = {}
               AND edges.target_message_id_hex = ?
               AND app_events.invalidated = 0
             ORDER BY app_events.recorded_at, app_events.message_id_hex, app_events.insert_order",
            u64_to_i64(kind)?
        ))
        .storage()?;
    stmt.query_map(params_from_iter(values.iter()), raw_event_from_row)
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()
}

fn deleted_reaction_ids_for_target_chain_tx(
    tx: &Connection,
    chain: &[String],
    reactions: &[RawAppEvent],
) -> StorageResult<HashSet<String>> {
    if reactions.is_empty() || chain.is_empty() {
        return Ok(HashSet::new());
    }
    let mut delete_pairs = Vec::<(String, String)>::new();
    let delete_kind = u64_to_i64(MARMOT_APP_EVENT_KIND_DELETE)?;
    let group_clause =
        crate::app::reinit_lineage::group_in_clause("edges.group_id_hex", chain.len());
    let chunk_limit = SQLITE_BIND_PARAMETER_CHUNK
        .saturating_sub(chain.len())
        .max(1);
    for chunk in reactions.chunks(chunk_limit) {
        let placeholders = in_placeholders(chunk.len());
        let sql = format!(
            "SELECT edges.target_message_id_hex, app_events.sender
             FROM message_modifier_edges AS edges
             JOIN app_events
               ON app_events.group_id_hex = edges.group_id_hex
              AND app_events.message_id_hex = edges.modifier_message_id_hex
             WHERE {group_clause}
               AND edges.kind = {delete_kind}
               AND app_events.invalidated = 0
               AND edges.target_message_id_hex IN ({placeholders})"
        );
        let mut values = Vec::<rusqlite::types::Value>::with_capacity(chain.len() + chunk.len());
        values.extend(chain.iter().cloned().map(rusqlite::types::Value::Text));
        values.extend(
            chunk
                .iter()
                .map(|reaction| rusqlite::types::Value::Text(reaction.message_id_hex.clone())),
        );
        let mut stmt = tx.prepare_cached(&sql).storage()?;
        let chunk_pairs = stmt
            .query_map(params_from_iter(values.iter()), |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        delete_pairs.extend(chunk_pairs);
    }
    let reaction_senders: HashMap<&str, &str> = reactions
        .iter()
        .map(|reaction| (reaction.message_id_hex.as_str(), reaction.sender.as_str()))
        .collect();
    let mut deleted = HashSet::new();
    for (target, delete_sender) in &delete_pairs {
        if reaction_senders
            .get(target.as_str())
            .is_some_and(|reaction_sender| *reaction_sender == delete_sender.as_str())
        {
            deleted.insert(target.clone());
        }
    }
    Ok(deleted)
}

struct AppEventProjectionParts {
    kind: u64,
    tags: Vec<Vec<String>>,
}

fn app_event_projection_parts_chain_tx(
    tx: &Connection,
    chain: &[String],
    message_id_hex: &str,
) -> StorageResult<Option<AppEventProjectionParts>> {
    if chain.is_empty() {
        return Ok(None);
    }
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut values: Vec<rusqlite::types::Value> = chain
        .iter()
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    values.push(rusqlite::types::Value::Text(message_id_hex.to_owned()));
    let hop_order =
        crate::app::reinit_lineage::hop_order_desc_clause(chain, "group_id_hex", &mut values);
    let row = tx
        .prepare_cached(&format!(
            "SELECT group_id_hex, kind, tags_json
             FROM app_events
             WHERE {group_clause} AND message_id_hex = ?
             {hop_order}
             LIMIT 1"
        ))
        .storage()?
        .query_row(params_from_iter(values.iter()), |row| {
            let origin_group = row.get::<_, String>(0)?;
            let kind = row.get::<_, i64>(1)?.try_into().unwrap_or_default();
            Ok((origin_group, kind, decode_app_event_tags(row, 2)?))
        })
        .optional()
        .storage()?;
    let Some((origin_group, kind, tags)) = row else {
        return Ok(None);
    };
    let tags = decoded_or_recovered_tags_tx(tx, &origin_group, message_id_hex, tags)?;
    Ok(Some(AppEventProjectionParts { kind, tags }))
}

fn expired_agent_items_chain_tx(
    tx: &Connection,
    chain: &[String],
) -> StorageResult<HashSet<String>> {
    if chain.is_empty() {
        return Ok(HashSet::new());
    }
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut stmt = tx
        .prepare_cached(&format!(
            "SELECT message_id_hex FROM agent_item_expired_targets WHERE {group_clause}"
        ))
        .storage()?;
    stmt.query_map(params_from_iter(chain.iter().map(String::as_str)), |row| {
        row.get(0)
    })
    .storage()?
    .collect::<Result<_, _>>()
    .storage()
}

fn agent_item_expired_chain_tx(
    tx: &Connection,
    chain: &[String],
    message_id_hex: &str,
) -> StorageResult<bool> {
    if chain.is_empty() {
        return Ok(false);
    }
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut values: Vec<rusqlite::types::Value> = chain
        .iter()
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    values.push(rusqlite::types::Value::Text(message_id_hex.to_owned()));
    tx.prepare_cached(&format!(
        "SELECT EXISTS (SELECT 1 FROM agent_item_expired_targets
                        WHERE {group_clause} AND message_id_hex = ?)"
    ))
    .storage()?
    .query_row(params_from_iter(values.iter()), |row| row.get(0))
    .storage()
}

fn kept_recipient_receipts_chain_tx(
    tx: &Connection,
    chain: &[String],
) -> StorageResult<HashSet<String>> {
    if chain.is_empty() {
        return Ok(HashSet::new());
    }
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut stmt = tx
        .prepare_cached(&format!(
            "SELECT message_id_hex FROM kept_recipient_receipts WHERE {group_clause}"
        ))
        .storage()?;
    stmt.query_map(params_from_iter(chain.iter().map(String::as_str)), |row| {
        row.get::<_, String>(0)
    })
    .storage()?
    .collect::<Result<HashSet<_>, _>>()
    .storage()
}

fn recipient_receipt_kept_chain_tx(
    tx: &Connection,
    chain: &[String],
    message_id_hex: &str,
) -> StorageResult<bool> {
    if chain.is_empty() {
        return Ok(false);
    }
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut values: Vec<rusqlite::types::Value> = chain
        .iter()
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    values.push(rusqlite::types::Value::Text(message_id_hex.to_owned()));
    tx.prepare_cached(&format!(
        "SELECT EXISTS(
             SELECT 1 FROM kept_recipient_receipts
             WHERE {group_clause} AND message_id_hex = ?
         )"
    ))
    .storage()?
    .query_row(params_from_iter(values.iter()), |row| row.get(0))
    .storage()
}

/// Prune body. The caller must have set `PRAGMA secure_delete = ON` on the
/// connection *before* opening this transaction: SQLite does not guarantee
/// zero-on-free for pages freed in the same transaction that toggles the
/// pragma, so an in-transaction toggle would silently degrade the prune's
/// guarantee on connections configured with `secure_delete: false`.
pub(crate) fn secure_prune_app_events_before_tx(
    tx: &Connection,
    group_id_hex: &str,
    cutoff_recorded_at: u64,
    local_account_id_hex: &str,
    mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
) -> StorageResult<SecurePruneAppEventsResult> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let group_id_hex = group_id_hex.as_ref();
    debug_assert_eq!(
        tx.query_row_cached("PRAGMA secure_delete", [], |row| row.get::<_, i64>(0))
            .unwrap_or(0),
        1,
        "secure_delete must be ON before the prune transaction is opened"
    );
    let pruned_events = app_events_before_cutoff_tx(tx, group_id_hex, cutoff_recorded_at)?;
    secure_prune_selected_app_events_tx(
        tx,
        group_id_hex,
        pruned_events,
        local_account_id_hex,
        mention_classifier,
    )
}

/// Securely prune only rows whose source-epoch retention decision has reached
/// its exact expiry. Rows with no decision (legacy/unrecoverable), disabled
/// retention, or a non-finite overflow result have NULL expiry and survive.
pub(crate) fn secure_prune_expired_app_events_tx(
    tx: &Connection,
    group_id_hex: &str,
    now: u64,
    local_account_id_hex: &str,
    mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
) -> StorageResult<SecurePruneAppEventsResult> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let group_id_hex = group_id_hex.as_ref();
    debug_assert_eq!(
        tx.query_row_cached("PRAGMA secure_delete", [], |row| row.get::<_, i64>(0))
            .unwrap_or(0),
        1,
        "secure_delete must be ON before the prune transaction is opened"
    );
    let pruned_events = expired_app_events_tx(tx, group_id_hex, now)?;
    secure_prune_selected_app_events_tx(
        tx,
        group_id_hex,
        pruned_events,
        local_account_id_hex,
        mention_classifier,
    )
}

/// Like [`secure_prune_expired_app_events_tx`], but excludes rows still
/// protected as unread (and `kind IN (7, 1009, 1018)` modifiers targeting an
/// expired unread row) so unread messages never block pruning of eligible
/// already-read expired rows in the same group (mdk#4433).
pub(crate) fn secure_prune_read_expired_app_events_tx(
    tx: &Connection,
    group_id_hex: &str,
    now: u64,
    local_account_id_hex: &str,
    mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
) -> StorageResult<SecurePruneAppEventsResult> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let group_id_hex = group_id_hex.as_ref();
    debug_assert_eq!(
        tx.query_row_cached("PRAGMA secure_delete", [], |row| row.get::<_, i64>(0))
            .unwrap_or(0),
        1,
        "secure_delete must be ON before the prune transaction is opened"
    );
    let pruned_events = read_expired_app_events_tx(tx, group_id_hex, now, local_account_id_hex)?;
    secure_prune_selected_app_events_tx(
        tx,
        group_id_hex,
        pruned_events,
        local_account_id_hex,
        mention_classifier,
    )
}

/// Prune body for [`crate::SqliteAppStorage::discard_failed_send`]: drop one
/// own send that reached no one, as retention drops an expired message, and
/// report the rows that changed. `Ok(None)` when the row is not such a send
/// (delivered, still pending, a peer confirmed it, or gone), and nothing is
/// touched. The caller sets `secure_delete` as for the retention prunes.
pub(crate) fn discard_failed_send_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
    local_account_id_hex: &str,
    mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
) -> StorageResult<Option<(SecurePruneAppEventsResult, TimelineProjectionUpdate)>> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let group_id_hex = group_id_hex.as_ref();
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex)?;
    // The timeline row carries the verdict a host shows: a peer's reaction
    // clears `local_publish_failed` there while `app_events` keeps it.
    let group_clause =
        crate::app::reinit_lineage::group_in_clause("timeline.group_id_hex", chain.len());
    let mut values: Vec<rusqlite::types::Value> = chain
        .iter()
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    values.push(rusqlite::types::Value::Text(message_id_hex.to_owned()));
    values.push(rusqlite::types::Value::Text(
        LOCAL_PUBLISH_FAILED_REASON.to_owned(),
    ));
    let hop_order = crate::app::reinit_lineage::hop_order_desc_clause(
        &chain,
        "timeline.group_id_hex",
        &mut values,
    );
    let found = tx
        .prepare_cached(&format!(
            "SELECT source.message_id_hex, source.kind, source.source_epoch, source.tags_json, source.group_id_hex
             FROM message_timeline AS timeline
             JOIN app_events AS source
               ON source.group_id_hex = timeline.group_id_hex
              AND source.message_id_hex = timeline.message_id_hex
             WHERE {group_clause}
               AND timeline.message_id_hex = ?
               AND timeline.direction = 'sent'
               AND timeline.source_message_id_hex IS NULL
               AND timeline.invalidation_status = ?
             {hop_order}
             LIMIT 1"
        ))
        .storage()?
        .query_row(params_from_iter(values.iter()), |row| {
            Ok((row.get::<_, String>(4)?, pruned_app_event_from_row(row)?))
        })
        .optional()
        .storage()?;
    let Some((origin_group_id_hex, mut event)) = found else {
        return Ok(None);
    };
    if event.tags_damaged {
        event.tags = recovered_app_event_tags_tx(tx, &origin_group_id_hex, &event.message_id_hex)?;
        event.tags_damaged = false;
    }
    // Unlike a retention prune, discard reports a live update, so loaded
    // replies quoting the send learn their preview changed.
    let mut affected_message_ids = affected_timeline_message_ids_for_parts_tx(
        tx,
        &origin_group_id_hex,
        &event.message_id_hex,
        event.kind,
        &event.tags,
    )?;
    affected_message_ids.insert(event.message_id_hex.clone());
    let before =
        timeline_records_by_ids_tx(tx, &origin_group_id_hex, affected_message_ids.clone())?;
    let outcome = secure_prune_selected_app_events_tx(
        tx,
        &origin_group_id_hex,
        vec![event.clone()],
        local_account_id_hex,
        mention_classifier,
    )?;
    let messages = timeline_records_by_ids_tx(tx, &origin_group_id_hex, affected_message_ids)?;
    let cause = InvalidationEvents {
        primary: InvalidationEvent {
            message_id_hex: &event.message_id_hex,
            kind: event.kind,
            tags: &event.tags,
        },
        others: Vec::new(),
    };
    let mut changes = timeline_changes_for_invalidation(tx, |_| Some(&cause), &before, &messages)?;
    for change in &mut changes {
        if let TimelineMessageChange::Remove { reason, .. } = change {
            *reason = TimelineRemoveReason::Cleared;
        }
    }
    let head_hex =
        crate::app::reinit_lineage::resolve_reinit_head_hex_tx(tx, &origin_group_id_hex)?;
    Ok(Some((
        outcome,
        TimelineProjectionUpdate {
            group_id_hex: head_hex,
            messages,
            changes,
        },
    )))
}

fn secure_prune_selected_app_events_tx(
    tx: &Connection,
    group_id_hex: &str,
    mut pruned_events: Vec<PrunedAppEvent>,
    local_account_id_hex: &str,
    mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
) -> StorageResult<SecurePruneAppEventsResult> {
    if pruned_events.is_empty() {
        return Ok(SecurePruneAppEventsResult::default());
    }
    // Before anything below deletes the edges and timeline rows they come from.
    for event in pruned_events.iter_mut().filter(|event| event.tags_damaged) {
        event.tags = recovered_app_event_tags_tx(tx, group_id_hex, &event.message_id_hex)?;
    }

    let mut pruned_message_ids = BTreeSet::new();
    let mut affected_message_ids = BTreeSet::new();
    let mut retained_edit_targets = BTreeSet::new();
    let mut media_ciphertext_sha256 = BTreeSet::new();
    let mut retiring_media_epochs = BTreeSet::new();
    for event in &pruned_events {
        pruned_message_ids.insert(event.message_id_hex.clone());
        if event.kind == MARMOT_APP_EVENT_KIND_EDIT {
            retained_edit_targets
                .extend(tag_values(&event.tags, EVENT_REF_TAG).map(ToOwned::to_owned));
        }
        collect_media_ciphertext_hashes(&event.tags, &mut media_ciphertext_sha256);
        // Recorded ownership survives damaged tags, including a comment's k tag.
        if event.tags_damaged || event.kind == NIP22_COMMENT_KIND {
            retiring_media_epochs.extend(encrypted_media_secret_reference_epochs_for_message_tx(
                tx,
                group_id_hex,
                &event.message_id_hex,
            )?);
        } else if matches!(
            event.kind,
            MARMOT_APP_EVENT_KIND_CHAT | MARMOT_APP_EVENT_KIND_REACTION
        ) && !encrypted_media_component_ids(&event.tags).is_empty()
            && let Some(source_epoch) = event.source_epoch
        {
            retiring_media_epochs.insert(u64_to_i64(source_epoch)?);
        }
        affected_message_ids.extend(affected_timeline_message_ids_for_pruned_event_tx(
            tx,
            group_id_hex,
            &event.message_id_hex,
            event.kind,
            &event.tags,
        )?);
    }

    // The agent-item rows this sweep may remove: its items and its edits'
    // targets, before anything below deletes them.
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex)?;
    let head_hex = chain.last().map(String::as_str).unwrap_or(group_id_hex);
    let item_rows = agent_item_rows_chain_tx(
        tx,
        &chain,
        pruned_message_ids
            .iter()
            .chain(&retained_edit_targets)
            .cloned()
            .collect::<BTreeSet<_>>(),
    )?;
    let roots = pruned_message_ids.clone();
    let mut pruned_by_group = BTreeMap::<String, BTreeSet<String>>::new();
    for root in &roots {
        // Include invalidated and cross-hop successor edits too so pruning a
        // root never leaves failed, rejected, or later-hop edit plaintexts
        // behind in `app_events`.
        for (edit_group_hex, dependent_id) in
            edit_events_targeting_message_in_chain_tx(tx, &chain, root)?
        {
            if edit_group_hex == group_id_hex {
                pruned_message_ids.insert(dependent_id);
            } else {
                pruned_by_group
                    .entry(edit_group_hex)
                    .or_default()
                    .insert(dependent_id);
            }
        }
    }
    // Retain deletion evidence so delayed targets and edits remain hidden.
    // Reports and dismissal explanations expire independently of their targets.
    let pruned_controls =
        reports::retain_pruned_controls(tx, group_id_hex, &mut pruned_message_ids)?;
    if !pruned_message_ids.is_empty() {
        pruned_by_group.insert(group_id_hex.to_owned(), pruned_message_ids.clone());
    }
    let all_pruned_message_ids: BTreeSet<String> = pruned_by_group
        .values()
        .flat_map(|ids| ids.iter().cloned())
        .collect();
    for event in &pruned_events {
        if event.kind == MARMOT_APP_EVENT_KIND_CHAT {
            reports::retain_expired_target(tx, group_id_hex, &event.message_id_hex)?;
        }
    }
    keep_receipts_of_pruned_reactions_tx(
        tx,
        group_id_hex,
        &pruned_events,
        &all_pruned_message_ids,
    )?;
    retain_pruned_chat_activity_tx(tx, group_id_hex, &pruned_message_ids)?;
    for (hop_hex, hop_ids) in &pruned_by_group {
        scrub_app_event_rows_by_ids_tx(tx, hop_hex, hop_ids)?;
        // `message_timeline.plaintext` is indexed for search; overwriting it
        // under `secure_delete` before DELETE also rewrites the old index key.
        scrub_timeline_projection_rows_by_ids_tx(tx, hop_hex, hop_ids)?;
    }
    retained_edit_targets.retain(|id| !all_pruned_message_ids.contains(id));
    scrub_retained_edit_bodies_tx(tx, &chain, head_hex, &retained_edit_targets)?;

    // Deleting the owning app_events rows cascades to message_modifier_edges
    // and encrypted-media secret references via their ON DELETE CASCADE
    // foreign keys.
    let mut pruned = 0usize;
    for (hop_hex, hop_ids) in &pruned_by_group {
        pruned = pruned.saturating_add(delete_app_event_rows_by_ids_tx(tx, hop_hex, hop_ids)?);
        delete_timeline_projection_rows_by_ids_tx(tx, hop_hex, hop_ids)?;
        // Reactions have no timeline row themselves. Losing a target must still
        // revoke their slots, even when retention omits that target from reprojection.
        for message_id in hop_ids {
            crate::app::attachment_history::refresh_reaction_attachment_sources_tx(
                tx,
                hop_hex,
                Some(message_id),
            )?;
        }
    }
    let pruned_media_epoch_secrets = retire_unreferenced_encrypted_media_secret_epochs_tx(
        tx,
        group_id_hex,
        &retiring_media_epochs,
    )?;

    affected_message_ids.retain(|message_id| !all_pruned_message_ids.contains(message_id));
    for message_id in affected_message_ids {
        upsert_message_timeline_projection_for_message_tx(tx, group_id_hex, &message_id)?;
    }
    // An item whose row is now gone stays gone, whatever edit of it comes later.
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let sql = format!(
        "INSERT OR IGNORE INTO agent_item_expired_targets (group_id_hex, message_id_hex)
         SELECT ?, ?
         WHERE NOT EXISTS (
             SELECT 1 FROM message_timeline WHERE {group_clause} AND message_id_hex = ?
         )"
    );
    for message_id in &item_rows {
        let mut values = Vec::<rusqlite::types::Value>::with_capacity(chain.len() + 3);
        values.push(rusqlite::types::Value::Text(group_id_hex.to_owned()));
        values.push(rusqlite::types::Value::Text(message_id.clone()));
        values.extend(chain.iter().cloned().map(rusqlite::types::Value::Text));
        values.push(rusqlite::types::Value::Text(message_id.clone()));
        tx.prepare_cached(&sql)
            .storage()?
            .execute(params_from_iter(values.iter()))
            .storage()?;
    }
    refresh_chat_list_last_message_after_secure_prune_tx(tx, group_id_hex)?;
    crate::app::chat_list::refresh_chat_list_unread_after_secure_prune_tx(
        tx,
        local_account_id_hex,
        group_id_hex,
        mention_classifier,
    )?;

    Ok(SecurePruneAppEventsResult {
        pruned_messages: pruned.saturating_add(pruned_controls),
        pruned_media_epoch_secrets,
        media_ciphertext_sha256: media_ciphertext_sha256.into_iter().collect(),
        erasure_pending: false,
    })
}

fn retain_pruned_chat_activity_tx(
    tx: &Connection,
    group_id_hex: &str,
    pruned_message_ids: &BTreeSet<String>,
) -> StorageResult<()> {
    let activity_filter = crate::app::chat_list::chat_list_activity_filter_sql("timeline.");
    // Every id in this set was selected from `app_events` earlier in the
    // caller's same IMMEDIATE transaction, and retention runs before the
    // source rows are scrubbed or deleted. Source-row existence is therefore
    // an invariant here, so an inner join is intentional rather than an
    // orphan-tolerant read.
    let sql = format!(
        "SELECT timeline.timeline_at,
                CASE
                    WHEN timeline.invalidation_status IS NULL
                     AND NOT (
                         timeline.direction = 'sent'
                         AND timeline.source_message_id_hex IS NULL
                     ) THEN source.insert_order
                    ELSE NULL
                END
         FROM message_timeline AS timeline
         JOIN app_events AS source
           ON source.group_id_hex = timeline.group_id_hex
          AND source.message_id_hex = timeline.message_id_hex
         WHERE timeline.group_id_hex = ?1
           AND timeline.message_id_hex = ?2
           AND {activity_filter}
           AND (
               timeline.invalidation_status IS NULL
               OR (
                   timeline.direction = 'sent'
                   AND timeline.invalidation_status = 'local_publish_failed'
               )
           )"
    );
    let mut statement = tx.prepare_cached(&sql).storage()?;
    let mut latest_pruned_activity = None;
    let mut accepted_activity_insert_order = None;
    for message_id_hex in pruned_message_ids {
        let retained = statement
            .query_row(params![group_id_hex, message_id_hex], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?))
            })
            .optional()
            .storage()?;
        if let Some((timeline_at, accepted_insert_order)) = retained {
            latest_pruned_activity = latest_pruned_activity.max(Some(timeline_at));
            accepted_activity_insert_order =
                accepted_activity_insert_order.max(accepted_insert_order);
        }
    }
    if latest_pruned_activity.is_some() || accepted_activity_insert_order.is_some() {
        let head_hex = crate::app::reinit_lineage::resolve_reinit_head_hex_tx(tx, group_id_hex)?;
        let retained = latest_pruned_activity.unwrap_or(0);
        let accepted = accepted_activity_insert_order.unwrap_or(0);
        tx.execute_cached(
            "INSERT INTO chat_activity_anchors (
                 group_id_hex, retained_activity_sort_at, accepted_activity_insert_order
             )
             SELECT ?1, ?2, ?3 WHERE EXISTS (
                 SELECT 1 FROM account_groups WHERE group_id_hex = ?1
             )
             ON CONFLICT(group_id_hex) DO UPDATE SET
                 retained_activity_sort_at = MAX(
                     chat_activity_anchors.retained_activity_sort_at,
                     excluded.retained_activity_sort_at
                 ),
                 accepted_activity_insert_order = MAX(
                     chat_activity_anchors.accepted_activity_insert_order,
                     excluded.accepted_activity_insert_order
                 )",
            params![&head_hex, retained, accepted],
        )
        .storage()?;
        tx.execute_cached(
            "UPDATE chat_list_rows SET activity_sort_at = MAX(activity_sort_at, ?2)
             WHERE group_id_hex = ?1",
            params![&head_hex, retained],
        )
        .storage()?;
    }
    Ok(())
}

fn refresh_chat_list_last_message_after_secure_prune_tx(
    tx: &Connection,
    group_id_hex: &str,
) -> StorageResult<()> {
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex)?;
    let head_hex = chain.last().map(String::as_str).unwrap_or(group_id_hex);
    let latest = crate::app::chat_list::latest_chat_list_activity_in_chain_tx(tx, &chain)?
        .map(|activity| activity.preview);
    let updated_at = u64_to_i64(unix_now_seconds())?;
    let retained_anchor = crate::app::chat_list::chain_retained_activity_sort_at_tx(tx, &chain)?;
    if let Some(preview) = latest {
        let tags_json = if preview.deleted {
            "[]".to_owned()
        } else {
            serde_json::to_string(&preview.tags)
                .map_err(|err| StorageError::Serialization(err.to_string()))?
        };
        tx.execute_cached(
            "UPDATE chat_list_rows
             SET last_message_id_hex = ?1,
                 last_message_sender = ?2,
                 last_message_preview = ?3,
                 last_message_kind = ?4,
                 last_message_tags_json = ?5,
                 last_message_timeline_at = ?6,
                 last_message_deleted = ?7,
                 last_message_media_json = ?8,
                 last_message_delivery_state = ?9,
                 last_message_deletion_source = ?10,
                 activity_sort_at = COALESCE(NULLIF(MAX(
                     ?13,
                     ?6,
                     COALESCE((
                         SELECT last_read_timeline_at
                         FROM conversation_read_state
                         WHERE group_id_hex = ?12
                     ), 0)
                 ), 0), conversation_created_at),
                 updated_at = ?11
             WHERE group_id_hex = ?12",
            params![
                preview.message_id_hex,
                preview.sender,
                preview.plaintext,
                u64_to_i64(preview.kind)?,
                tags_json,
                u64_to_i64(preview.timeline_at)?,
                i64::from(preview.deleted),
                preview.media_json,
                preview.delivery_state.as_str(),
                preview.deletion_source.as_str(),
                updated_at,
                head_hex,
                retained_anchor,
            ],
        )
        .storage()?;
    } else {
        tx.execute_cached(
            "UPDATE chat_list_rows
             SET last_message_id_hex = NULL,
                 last_message_sender = NULL,
                 last_message_preview = NULL,
                 last_message_kind = NULL,
                 last_message_tags_json = NULL,
                 last_message_timeline_at = NULL,
                 last_message_deleted = 0,
                 last_message_media_json = NULL,
                 last_message_delivery_state = 'not_applicable',
                 last_message_deletion_source = 'unknown',
                 activity_sort_at = COALESCE(NULLIF(MAX(
                     ?3,
                     COALESCE((
                         SELECT last_read_timeline_at
                         FROM conversation_read_state
                         WHERE group_id_hex = ?2
                     ), 0)
                 ), 0), conversation_created_at),
                 updated_at = ?1
             WHERE group_id_hex = ?2",
            params![updated_at, head_hex, retained_anchor],
        )
        .storage()?;
    }
    Ok(())
}

/// One row's kind and tags. A row whose tags no longer decode gets what
/// [`recovered_app_event_tags_tx`] finds of them, so its targets and media
/// still drive what depends on them.
fn app_event_projection_parts_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
) -> StorageResult<Option<(u64, Vec<Vec<String>>)>> {
    let row: Option<(u64, Option<Vec<Vec<String>>>)> = tx
        .query_row_cached(
            "SELECT kind, tags_json
             FROM app_events
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group_id_hex, message_id_hex],
            |row| {
                let kind = row.get::<_, i64>(0)?.try_into().unwrap_or_default();
                Ok((kind, decode_app_event_tags(row, 1)?))
            },
        )
        .optional()
        .storage()?;
    let Some((kind, tags)) = row else {
        return Ok(None);
    };
    let tags = decoded_or_recovered_tags_tx(tx, group_id_hex, message_id_hex, tags)?;
    Ok(Some((kind, tags)))
}

pub(crate) fn upsert_message_timeline_projection_for_message_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let group_id_hex = group_id_hex.as_ref();
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex)?;
    let Some(row) = project_single_message_timeline_tx(tx, &chain, message_id_hex)? else {
        let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
        let mut values: Vec<rusqlite::types::Value> = chain
            .iter()
            .cloned()
            .map(rusqlite::types::Value::Text)
            .collect();
        values.push(rusqlite::types::Value::Text(message_id_hex.to_owned()));
        tx.prepare_cached(&format!(
            "DELETE FROM message_timeline WHERE {group_clause} AND message_id_hex = ?"
        ))
        .storage()?
        .execute(params_from_iter(values.iter()))
        .storage()?;
        for hop in &chain {
            reports::refresh(tx, hop, message_id_hex)?;
            crate::app::attachment_history::refresh_reaction_attachment_sources_tx(
                tx,
                hop,
                Some(message_id_hex),
            )?;
            crate::app::attachment_acquisition::reconcile_attachment_acquisition_tx(
                tx,
                hop,
                Some(message_id_hex),
            )?;
        }
        return Ok(());
    };

    let was_live: bool = tx.query_row_cached(
        "SELECT EXISTS(SELECT 1 FROM message_timeline WHERE group_id_hex=?1 AND message_id_hex=?2 AND deleted=0 AND invalidation_status IS NULL)",
        params![&row.group_id_hex, message_id_hex], |r| r.get(0),
    ).storage()?;
    upsert_message_timeline_row_tx(tx, &row)?;
    reports::refresh(tx, &row.group_id_hex, message_id_hex)?;
    // Reaction additions change the tally, not the target's source liveness.
    // Refresh dependent artwork only when that liveness actually changes.
    if was_live != (!row.deleted && row.invalidation_status.is_none()) {
        crate::app::attachment_history::refresh_reaction_attachment_sources_tx(
            tx,
            &row.group_id_hex,
            Some(message_id_hex),
        )?;
    }
    Ok(())
}

fn local_publish_failure_is_clearable_tx(
    conn: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
) -> StorageResult<bool> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    Ok(conn
        .query_row_cached(
            &format!(
                "SELECT 1 FROM app_events
                 WHERE {CLEARABLE_LOCAL_PUBLISH_FAILURE_PREDICATE}"
            ),
            params![
                group_id_hex.as_ref(),
                message_id_hex,
                LOCAL_PUBLISH_FAILED_REASON
            ],
            |_| Ok(()),
        )
        .optional()
        .storage()?
        .is_some())
}

fn raw_app_event_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
) -> StorageResult<Option<RawAppEvent>> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    tx
        .query_row_cached(
            "SELECT group_id_hex, message_id_hex, source_message_id_hex, source_epoch, direction, sender,
                    plaintext, kind, tags_json, recorded_at, received_at,
                    invalidated, invalidation_reason, moderation_grant, insert_order
             FROM app_events
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group_id_hex.as_ref(), message_id_hex],
            raw_event_from_row,
        )
        .optional()
        .storage()
}

fn agent_item_rows_chain_tx(
    tx: &Connection,
    chain: &[String],
    candidates: impl IntoIterator<Item = String>,
) -> StorageResult<BTreeSet<String>> {
    if chain.is_empty() {
        return Ok(BTreeSet::new());
    }
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut stmt = tx
        .prepare_cached(&format!(
            "SELECT EXISTS (SELECT 1 FROM message_timeline
                            WHERE {group_clause} AND message_id_hex = ?
                              AND kind = {MARMOT_APP_EVENT_KIND_AGENT_ITEM})"
        ))
        .storage()?;
    let mut rows = BTreeSet::new();
    for id in candidates {
        let mut values: Vec<rusqlite::types::Value> = chain
            .iter()
            .cloned()
            .map(rusqlite::types::Value::Text)
            .collect();
        values.push(rusqlite::types::Value::Text(id.clone()));
        let is_item: bool = stmt
            .query_row(params_from_iter(values.iter()), |row| row.get(0))
            .storage()?;
        if is_item {
            rows.insert(id);
        }
    }
    Ok(rows)
}

fn project_single_message_timeline_tx(
    tx: &Connection,
    chain: &[String],
    message_id_hex: &str,
) -> StorageResult<Option<TimelineRow>> {
    let chain_set: HashSet<&str> = chain.iter().map(String::as_str).collect();
    let chain_set_opt = (chain.len() > 1).then_some(&chain_set);
    let Some(event) = raw_app_event_chain_tx(tx, chain, message_id_hex)? else {
        if agent_item_expired_chain_tx(tx, chain, message_id_hex)? {
            return Ok(None);
        }
        let held = app_events_targeting_message_chain_tx(
            tx,
            chain,
            MARMOT_APP_EVENT_KIND_EDIT,
            message_id_hex,
        )?;
        let deleted = deleted_reaction_ids_for_target_chain_tx(tx, chain, &held)?;
        let Some(mut row) = edits::held_agent_item_row(message_id_hex, held.iter(), &deleted)
        else {
            return Ok(None);
        };
        let versions = edits::resolve_in_chain(&row, held.iter(), &deleted, chain_set_opt);
        edits::apply(&mut row, &versions);
        apply_reactions_and_removals_in_chain_tx(tx, chain, &mut row)?;
        return Ok(Some(row));
    };

    let mut row = match event.kind {
        MARMOT_APP_EVENT_KIND_CHAT | MARMOT_APP_EVENT_KIND_POLL => timeline_row_from_chat(&event),
        MARMOT_APP_EVENT_KIND_AGENT_ITEM | MARMOT_APP_EVENT_KIND_GROUP_SYSTEM => {
            timeline_row_from_app_event(&event)
        }
        // Modifier kinds never get a row of their own: reactions aggregate onto
        // their target and deletes tombstone it. The retired agent stream
        // start has no row either, nor an answer or a control sent to an
        // agent (D-027). Every other kind — including app-defined custom
        // kinds — projects a generic row.
        MARMOT_APP_EVENT_KIND_AGENT_STREAM_START
        | MARMOT_APP_EVENT_KIND_AGENT_REQUEST
        | MARMOT_APP_EVENT_KIND_REACTION
        | MARMOT_APP_EVENT_KIND_POLL_RESPONSE
        | MARMOT_APP_EVENT_KIND_DELETE
        | MARMOT_APP_EVENT_KIND_EDIT
        | MARMOT_APP_EVENT_KIND_REPORT
        | MARMOT_APP_EVENT_KIND_REVIEW
        | MARMOT_APP_EVENT_KIND_REMOVE => return Ok(None),
        _ => timeline_row_from_custom_event(&event),
    };

    if event.invalidated {
        row.invalidation_status = Some(invalidation_status(&event));
    }
    apply_targeted_modifiers_in_chain_tx(tx, chain, &mut row)?;
    let receipt_kept = recipient_receipt_kept_chain_tx(tx, chain, message_id_hex)?;
    settle_recipient_confirmed_send(&mut row, receipt_kept);
    if is_deleted_failed_send(&row) {
        return Ok(None);
    }
    Ok(Some(row))
}

/// An own send that reached no one and that the user then deleted. It has no
/// timeline row: nobody else holds the message, so a "deleted" placeholder
/// would stand for nothing, and its failed state would offer to retry a
/// message the user removed. The source row stays, like every invalidated
/// record. A send a peer reacted to ([`settle_recipient_confirmed_send`]) is
/// delivered and keeps its placeholder.
fn is_deleted_failed_send(row: &TimelineRow) -> bool {
    row.deleted
        && row.direction == "sent"
        && row.source_message_id_hex.is_none()
        && row.invalidation_status.as_deref() == Some(LOCAL_PUBLISH_FAILED_REASON)
}

/// Mirror a REACTION/DELETE/EDIT event's `EVENT_REF_TAG` ("e") targets into the
/// indexed `message_modifier_edges` table so modifier lookups can run as an
/// indexed equality join instead of a JSON `LIKE` substring scan. Non-modifier
/// events have no edges. `record_app_event` upserts the owning `app_events` row,
/// so existing edges for this modifier are deleted first and re-inserted from
/// the event's current tags, keeping edges consistent with any tag change.
fn upsert_message_modifier_edges_tx(tx: &Connection, event: &StoredAppEvent) -> StorageResult<()> {
    tx.execute_cached(
        "DELETE FROM message_modifier_edges
         WHERE group_id_hex = ?1 AND modifier_message_id_hex = ?2",
        params![&event.group_id_hex, &event.message_id_hex],
    )
    .storage()?;
    if !matches!(
        event.kind,
        MARMOT_APP_EVENT_KIND_REACTION
            | MARMOT_APP_EVENT_KIND_DELETE
            | MARMOT_APP_EVENT_KIND_EDIT
            | MARMOT_APP_EVENT_KIND_REPORT
            | MARMOT_APP_EVENT_KIND_REVIEW
            | MARMOT_APP_EVENT_KIND_REMOVE
            | MARMOT_APP_EVENT_KIND_POLL_RESPONSE
    ) {
        return Ok(());
    }
    let kind = u64_to_i64(event.kind)?;
    let recorded_at = u64_to_i64(event.recorded_at)?;
    for target in tag_values(&event.tags, EVENT_REF_TAG) {
        tx.execute_cached(
            "INSERT OR IGNORE INTO message_modifier_edges (
                group_id_hex, modifier_message_id_hex, target_message_id_hex,
                kind, sender, recorded_at
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &event.group_id_hex,
                &event.message_id_hex,
                target,
                kind,
                &event.sender,
                recorded_at,
            ],
        )
        .storage()?;
    }
    Ok(())
}

fn apply_targeted_modifiers_in_chain_tx(
    tx: &Connection,
    chain: &[String],
    row: &mut TimelineRow,
) -> StorageResult<()> {
    let edits = edits::accepted_versions_tx(tx, row)?;
    edits::apply(row, &edits);
    apply_reactions_and_removals_in_chain_tx(tx, chain, row)
}

/// Every modifier but edits, for a row whose edits are already applied.
fn apply_reactions_and_removals_in_chain_tx(
    tx: &Connection,
    chain: &[String],
    row: &mut TimelineRow,
) -> StorageResult<()> {
    let reactions = app_events_targeting_message_chain_tx(
        tx,
        chain,
        MARMOT_APP_EVENT_KIND_REACTION,
        &row.message_id_hex,
    )?;
    let deleted_reaction_ids = deleted_reaction_ids_for_target_chain_tx(tx, chain, &reactions)?;
    for reaction in reactions {
        if deleted_reaction_ids.contains(&reaction.message_id_hex)
            || tag_value(&reaction.tags, EVENT_REF_TAG) != Some(row.message_id_hex.as_str())
        {
            continue;
        }
        row.reactions.user_reactions.push(TimelineUserReaction {
            reaction_message_id_hex: reaction.message_id_hex.clone(),
            target_message_id_hex: row.message_id_hex.clone(),
            sender: reaction.sender.clone(),
            emoji: reaction.plaintext.clone(),
            reacted_at: reaction.recorded_at,
        });
    }
    row.reactions.user_reactions.sort_by(|a, b| {
        a.reacted_at
            .cmp(&b.reacted_at)
            .then_with(|| a.reaction_message_id_hex.cmp(&b.reaction_message_id_hex))
    });
    let mut by_emoji = BTreeMap::<String, BTreeSet<String>>::new();
    for reaction in &row.reactions.user_reactions {
        by_emoji
            .entry(reaction.emoji.clone())
            .or_default()
            .insert(reaction.sender.clone());
    }
    row.reactions.by_emoji = by_emoji
        .into_iter()
        .map(|(emoji, senders)| (emoji, senders.into_iter().collect()))
        .collect();

    apply_message_removals_in_chain_tx(tx, chain, row)
}

fn apply_message_removals_in_chain_tx(
    tx: &Connection,
    chain: &[String],
    row: &mut TimelineRow,
) -> StorageResult<()> {
    let target = if row.kind == MARMOT_APP_EVENT_KIND_EDIT {
        tag_value(&row.tags, "e").unwrap_or(&row.message_id_hex)
    } else {
        &row.message_id_hex
    };
    let mut deletes =
        app_events_targeting_message_chain_tx(tx, chain, MARMOT_APP_EVENT_KIND_DELETE, target)?;
    if matches!(
        row.kind,
        MARMOT_APP_EVENT_KIND_CHAT | MARMOT_APP_EVENT_KIND_EDIT
    ) {
        // This check needs only the kind. Keep rebuilds tolerant of corrupt
        // source tag JSON, like raw_event_from_row; do not decode target tags.
        let chat_kind = u64_to_i64(MARMOT_APP_EVENT_KIND_CHAT)?;
        let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
        let mut values: Vec<rusqlite::types::Value> = chain
            .iter()
            .cloned()
            .map(rusqlite::types::Value::Text)
            .collect();
        values.push(rusqlite::types::Value::Text(target.to_owned()));
        values.push(rusqlite::types::Value::Integer(chat_kind));
        let root_is_chat: bool = tx
            .prepare_cached(&format!(
                "SELECT EXISTS(SELECT 1 FROM app_events WHERE {group_clause} AND message_id_hex=? AND kind=?)"
            ))
            .storage()?
            .query_row(params_from_iter(values.iter()), |r| r.get(0))
            .storage()?;
        if root_is_chat {
            let head_hex = chain
                .last()
                .map(String::as_str)
                .unwrap_or(&row.group_id_hex);
            deletes.extend(
                removal_validation::targeting(tx, head_hex, target)?
                    .into_iter()
                    .filter(|decision| decision.moderation_grant),
            );
        }
    }
    deletes.sort_by(|a, b| {
        (a.recorded_at, &a.message_id_hex).cmp(&(b.recorded_at, &b.message_id_hex))
    });
    for delete in deletes {
        // Kind 5 is author-only for new events. An already-persisted legacy
        // verdict may retain its tombstone, but source admin status cannot
        // grant a new kind-5 cross-author deletion.
        if delete.kind == MARMOT_APP_EVENT_KIND_DELETE
            && row.sender != delete.sender
            && !delete.moderation_grant
        {
            continue;
        }
        row.deleted = true;
        row.deletion_source =
            DeletionSource::from_accepted(delete.kind, &delete.sender, &row.sender);
        row.deleted_by_message_id_hex = Some(delete.message_id_hex.clone());
        row.plaintext.clear();
        row.edit = None;
        row.media = None;
        row.deleted_peer_reaction |= peer_reacted(row);
        row.reactions = TimelineReactionSummary::default();
    }
    if !row.deleted && row.plaintext.is_empty() && !chain.is_empty() {
        let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
        let mut values: Vec<rusqlite::types::Value> = chain
            .iter()
            .cloned()
            .map(rusqlite::types::Value::Text)
            .collect();
        values.push(rusqlite::types::Value::Text(row.message_id_hex.clone()));
        let scrubbed: bool = tx
            .prepare_cached(&format!(
                "SELECT EXISTS(
                    SELECT 1 FROM app_events
                    WHERE {group_clause}
                      AND message_id_hex = ?
                      AND content_scrubbed != 0
                 )"
            ))
            .storage()?
            .query_row(params_from_iter(values.iter()), |r| r.get(0))
            .storage()?;
        if scrubbed {
            row.deleted = true;
            row.plaintext.clear();
            row.edit = None;
            row.media = None;
            row.reactions = TimelineReactionSummary::default();
        }
    }
    Ok(())
}

fn edit_events_targeting_message_in_chain_tx(
    tx: &Connection,
    chain: &[String],
    target_message_id_hex: &str,
) -> StorageResult<Vec<(String, String)>> {
    if chain.is_empty() {
        return Ok(Vec::new());
    }
    let group_clause =
        crate::app::reinit_lineage::group_in_clause("edges.group_id_hex", chain.len());
    let mut values: Vec<rusqlite::types::Value> = chain
        .iter()
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    values.push(rusqlite::types::Value::Text(
        target_message_id_hex.to_owned(),
    ));
    let mut stmt = tx
        .prepare_cached(&format!(
            "SELECT edges.group_id_hex, edges.modifier_message_id_hex
             FROM message_modifier_edges AS edges
             WHERE {group_clause}
               AND edges.kind = {}
               AND edges.target_message_id_hex = ?",
            u64_to_i64(MARMOT_APP_EVENT_KIND_EDIT)?
        ))
        .storage()?;
    stmt.query_map(params_from_iter(values.iter()), |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })
    .storage()?
    .collect::<Result<Vec<_>, _>>()
    .storage()
}

fn upsert_message_timeline_row_tx(tx: &Connection, row: &TimelineRow) -> StorageResult<()> {
    write_message_timeline_row_tx(tx, row)?;
    synchronize_read_marker_tx(tx, row)
}

fn write_message_timeline_row_tx(tx: &Connection, row: &TimelineRow) -> StorageResult<()> {
    tx.execute_cached(
        "INSERT INTO message_timeline (
            group_id_hex, message_id_hex, source_message_id_hex, source_epoch, direction, sender,
            plaintext, kind, tags_json, timeline_at, received_at,
            reply_to_message_id_hex, media_json, reactions_json,
            deleted, deleted_by_message_id_hex, invalidation_status, edit_json, deletion_source,
            recipient_confirmed, timeline_order_seq
         )
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)
         ON CONFLICT(group_id_hex, message_id_hex) DO UPDATE SET
            source_message_id_hex = excluded.source_message_id_hex,
            source_epoch = excluded.source_epoch,
            direction = excluded.direction,
            sender = excluded.sender,
            plaintext = excluded.plaintext,
            kind = excluded.kind,
            tags_json = excluded.tags_json,
            timeline_at = excluded.timeline_at,
            received_at = excluded.received_at,
            reply_to_message_id_hex = excluded.reply_to_message_id_hex,
            media_json = excluded.media_json,
            reactions_json = excluded.reactions_json,
            deleted = excluded.deleted,
            deleted_by_message_id_hex = excluded.deleted_by_message_id_hex,
            invalidation_status = excluded.invalidation_status,
            edit_json = excluded.edit_json,
            deletion_source = excluded.deletion_source,
            recipient_confirmed = excluded.recipient_confirmed,
            timeline_order_seq = excluded.timeline_order_seq",
        params![
            &row.group_id_hex,
            &row.message_id_hex,
            &row.source_message_id_hex,
            optional_u64_to_i64(row.source_epoch)?,
            &row.direction,
            &row.sender,
            &row.plaintext,
            u64_to_i64(row.kind)?,
            tags_json(&row.tags)?,
            u64_to_i64(row.timeline_at)?,
            u64_to_i64(row.received_at)?,
            &row.reply_to_message_id_hex,
            optional_value_json(&row.media)?,
            reaction_summary_json(&row.reactions)?,
            if row.deleted { 1_i64 } else { 0_i64 },
            &row.deleted_by_message_id_hex,
            &row.invalidation_status,
            row.edit.as_ref().map(serde_json::to_string).transpose().map_err(|e| StorageError::Serialization(e.to_string()))?,
            row.deletion_source.as_str(),
            row.recipient_confirmed,
            u64_to_i64(row.order_seq)?,
        ],
    )
    .storage()?;
    Ok(())
}

fn synchronize_read_marker_tx(tx: &Connection, row: &TimelineRow) -> StorageResult<()> {
    // A read marker can point at an optimistic local row whose canonical key
    // changes when the send is reconciled to authenticated MLS history. Keep
    // the durable anchor synchronized with that row while it exists; if
    // retention later removes the row, the last synchronized key remains.
    // On a stitched `ReInit` lineage chain, read state lives on the head
    // conversation and encodes hop offset (`hop_idx * 4 + base_class`).
    let (order_class, order_primary, order_phase, order_at, _seq, _id) =
        canonical_timeline_order_key(
            row.source_message_id_hex.as_deref(),
            row.source_epoch,
            row.invalidation_status.as_deref(),
            row.kind,
            row.timeline_at,
            row.order_seq,
            &row.message_id_hex,
        );
    let mut target_group_storage: Option<String> = None;
    let mut effective_order_class = order_class;
    if crate::app::reinit_lineage::has_any_continuity_tx(tx)? {
        let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, &row.group_id_hex)?;
        if chain.len() > 1 {
            let row_group_hex = crate::base::connection::canonical_group_id_hex(&row.group_id_hex);
            let hop_idx = chain
                .iter()
                .position(|hop| hop == row_group_hex.as_ref())
                .unwrap_or(0);
            effective_order_class =
                crate::app::reinit_lineage::hop_class_offset(hop_idx).saturating_add(order_class);
            target_group_storage = chain.into_iter().last();
        }
    }
    let target_group_hex = target_group_storage
        .as_deref()
        .unwrap_or(row.group_id_hex.as_str());
    tx.execute_cached(
        "UPDATE conversation_read_state
         SET last_read_timeline_at = ?3,
             last_read_order_class = ?4,
             last_read_order_primary = ?5,
             last_read_order_phase = ?6,
             last_read_order_at = ?7,
             updated_at = ?8
         WHERE group_id_hex = ?1 AND last_read_message_id_hex = ?2",
        params![
            target_group_hex,
            &row.message_id_hex,
            u64_to_i64(row.timeline_at)?,
            i64::from(effective_order_class),
            u64_to_i64(order_primary)?,
            i64::from(order_phase),
            u64_to_i64(order_at)?,
            u64_to_i64(unix_now_seconds())?
        ],
    )
    .storage()?;
    Ok(())
}

fn app_events_for_rebuild_chain_tx(
    tx: &Connection,
    chain: &[String],
    recovery: DamagedTagRecovery,
) -> StorageResult<Vec<RawAppEvent>> {
    // Invalidated events are intentionally NOT filtered out here: convergence-
    // invalidated message-creating events are projected as tombstones (issue #111).
    // `project_group_events_in_chain` skips applying invalidated modifier events
    // (reactions, deletes) so a losing-branch event never mutates canonical content.
    if chain.is_empty() {
        return Ok(Vec::new());
    }
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let raw_rows = {
        let mut stmt = tx
            .prepare_cached(&format!(
                "SELECT group_id_hex, message_id_hex, source_message_id_hex, source_epoch, direction, sender,
                        plaintext, kind, tags_json, recorded_at, received_at,
                        invalidated, invalidation_reason, moderation_grant, insert_order
                 FROM app_events
                 WHERE {group_clause}
                 ORDER BY recorded_at, message_id_hex, insert_order"
            ))
            .storage()?;
        stmt.query_map(
            params_from_iter(chain.iter().map(String::as_str)),
            raw_event_with_optional_tags_from_row,
        )
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?
    };
    let mut events = Vec::with_capacity(raw_rows.len());
    for (mut event, tags) in raw_rows {
        event.tags = match (tags, recovery) {
            (Some(tags), _) => tags,
            (None, DamagedTagRecovery::TreatAsEmpty) => Vec::new(),
            (None, DamagedTagRecovery::RecoverFromExistingProjection) => {
                // Recover what modifier edges and any still-present timeline row
                // preserve before `rebuild_message_timeline_for_group_with_recovery_tx`
                // deletes `message_timeline`.
                recover_tags_from_existing_projection_tx(tx, &event)?
            }
        };
        events.push(event);
    }
    Ok(events)
}

fn app_events_before_cutoff_tx(
    tx: &Connection,
    group_id_hex: &str,
    cutoff_recorded_at: u64,
) -> StorageResult<Vec<PrunedAppEvent>> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT message_id_hex, kind, source_epoch, tags_json
             FROM app_events
             WHERE group_id_hex = ?1
               AND recorded_at < ?2
             ORDER BY recorded_at, message_id_hex, insert_order",
        )
        .storage()?;
    stmt.query_map(
        params![group_id_hex, u64_to_i64(cutoff_recorded_at)?],
        pruned_app_event_from_row,
    )
    .storage()?
    .collect::<Result<Vec<_>, _>>()
    .storage()
}

fn expired_app_events_tx(
    tx: &Connection,
    group_id_hex: &str,
    now: u64,
) -> StorageResult<Vec<PrunedAppEvent>> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT message_id_hex, kind, source_epoch, tags_json
             FROM app_events
             WHERE group_id_hex = ?1
               AND retention_expires_at IS NOT NULL
               AND retention_expires_at <= ?2
             ORDER BY retention_expires_at, message_id_hex, insert_order",
        )
        .storage()?;
    stmt.query_map(
        params![group_id_hex, u64_to_i64(now)?],
        pruned_app_event_from_row,
    )
    .storage()?
    .collect::<Result<Vec<_>, _>>()
    .storage()
}

fn read_expired_app_events_tx(
    tx: &Connection,
    group_id_hex: &str,
    now: u64,
    local_account_id_hex: &str,
) -> StorageResult<Vec<PrunedAppEvent>> {
    let Some((unread_sql, unread_params)) =
        crate::app::chat_list::unread_protected_app_event_predicate_tx(
            tx,
            local_account_id_hex,
            group_id_hex,
            now,
            3,
        )?
    else {
        return expired_app_events_tx(tx, group_id_hex, now);
    };
    let sql = format!(
        "SELECT e.message_id_hex, e.kind, e.source_epoch, e.tags_json
         FROM app_events AS e
         WHERE e.group_id_hex = ?1
           AND e.retention_expires_at IS NOT NULL
           AND e.retention_expires_at <= ?2
           AND NOT ({unread_sql})
         ORDER BY e.retention_expires_at, e.message_id_hex, e.insert_order"
    );
    let mut values = Vec::with_capacity(2 + unread_params.len());
    values.push(rusqlite::types::Value::Text(group_id_hex.to_owned()));
    values.push(rusqlite::types::Value::Integer(u64_to_i64(now)?));
    values.extend(unread_params);
    let mut stmt = tx.prepare_cached(&sql).storage()?;
    stmt.query_map(params_from_iter(values.iter()), pruned_app_event_from_row)
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()
}

/// The targets `message_modifier_edges` holds for one modifier: its `e` tags as
/// they were when it was recorded.
fn modifier_edge_targets_tx(
    tx: &Connection,
    group_id_hex: &str,
    modifier_message_id_hex: &str,
) -> StorageResult<BTreeSet<String>> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT target_message_id_hex FROM message_modifier_edges
             WHERE group_id_hex = ?1 AND modifier_message_id_hex = ?2",
        )
        .storage()?;
    stmt.query_map(params![group_id_hex, modifier_message_id_hex], |row| {
        row.get(0)
    })
    .storage()?
    .collect::<Result<_, _>>()
    .storage()
}

fn parse_materialized_media_imeta(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<Option<Vec<Vec<String>>>> {
    #[derive(Deserialize)]
    struct MaterializedMedia {
        imeta: Vec<Vec<String>>,
    }
    Ok(match row.get_ref(index)? {
        ValueRef::Text(json) | ValueRef::Blob(json) => {
            serde_json::from_slice::<MaterializedMedia>(json)
                .ok()
                .map(|media| media.imeta)
        }
        ValueRef::Null | ValueRef::Integer(_) | ValueRef::Real(_) => None,
    })
}

/// Recover as much of a damaged row's tags as still survives in
/// `message_timeline` and `message_modifier_edges` before a continuity rebuild
/// replaces `message_timeline`. Starting from materialized `tags_json` keeps
/// poll definitions, mention tags, thread roots, and chat replies intact; when
/// `tags_json` is empty or damaged, `media_json`, `reply_to_message_id_hex`,
/// and `modifier_edge_targets_tx` fill in any missing metadata.
fn recover_tags_from_existing_projection_tx(
    tx: &Connection,
    event: &RawAppEvent,
) -> StorageResult<Vec<Vec<String>>> {
    let projected = tx
        .query_row_cached(
            "SELECT tags_json, media_json, reply_to_message_id_hex, plaintext
             FROM message_timeline
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![&event.group_id_hex, &event.message_id_hex],
            |row| {
                Ok((
                    decode_app_event_tags(row, 0)?,
                    parse_materialized_media_imeta(row, 1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        )
        .optional()
        .storage()?;
    let (projected_tags, projected_media, projected_reply_to, projected_plaintext) = match projected
    {
        Some((tags, media, reply_to, plaintext)) => (tags, media, reply_to, Some(plaintext)),
        None => (None, None, None, None),
    };
    let mut recovered = projected_tags
        .filter(|tags| !tags.is_empty())
        .unwrap_or_default();

    // A previously edited agent item stores the latest version's tags on its
    // materialized row. Lower any `v > 1` back to `1` when the source event's
    // plaintext still reflects the base event so higher-version edits still
    // outrank the base row during replay.
    if event.kind == MARMOT_APP_EVENT_KIND_AGENT_ITEM
        && projected_plaintext
            .as_deref()
            .is_some_and(|plaintext| plaintext != event.plaintext)
    {
        for tag in &mut recovered {
            if tag.first().map(String::as_str)
                == Some(cgka_traits::agent_events::AGENT_ITEM_VERSION_TAG)
                && tag
                    .get(1)
                    .and_then(|value| value.parse::<u64>().ok())
                    .is_some_and(|version| version > 1)
            {
                tag[1] = "1".to_owned();
            }
        }
    }

    let existing_e_targets: HashSet<String> = tag_values(&recovered, EVENT_REF_TAG)
        .map(ToOwned::to_owned)
        .collect();
    for target in modifier_edge_targets_tx(tx, &event.group_id_hex, &event.message_id_hex)? {
        if !existing_e_targets.contains(&target) {
            recovered.push(vec![EVENT_REF_TAG.to_owned(), target]);
        }
    }

    for imeta in projected_media.into_iter().flatten() {
        if !recovered.contains(&imeta) {
            recovered.push(imeta);
        }
    }

    if let Some(reply_to) = projected_reply_to {
        match event.kind {
            MARMOT_APP_EVENT_KIND_CHAT | MARMOT_APP_EVENT_KIND_POLL
                if tag_value(&recovered, QUOTE_REF_TAG).is_none()
                    && tag_value(&recovered, EVENT_REF_TAG).is_none() =>
            {
                recovered.push(vec![QUOTE_REF_TAG.to_owned(), reply_to]);
            }
            NIP22_COMMENT_KIND | MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                if tag_value(&recovered, EVENT_REF_TAG).is_none() =>
            {
                recovered.push(vec![EVENT_REF_TAG.to_owned(), reply_to]);
            }
            _ => {}
        }
    }

    Ok(recovered)
}

/// What survives elsewhere of a row's tags once they no longer decode: the `e`
/// tags its modifier edges recorded and the `imeta` tags its timeline row
/// materialized, both written while the tags still decoded. Either may be
/// missing (a row that is not a modifier has no edges; a deleted or reprojected
/// one has no media left), so this names at most what the tags named.
fn recovered_app_event_tags_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
) -> StorageResult<Vec<Vec<String>>> {
    let mut tags = modifier_edge_targets_tx(tx, group_id_hex, message_id_hex)?
        .into_iter()
        .map(|target| vec![EVENT_REF_TAG.to_owned(), target])
        .collect::<Vec<_>>();
    let media = tx
        .query_row_cached(
            "SELECT media_json FROM message_timeline
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group_id_hex, message_id_hex],
            |row| parse_materialized_media_imeta(row, 0),
        )
        .optional()
        .storage()?
        .flatten();
    tags.extend(media.unwrap_or_default());
    Ok(tags)
}

/// A row's decoded tags, or what [`recovered_app_event_tags_tx`] finds of them
/// when they no longer decode.
fn decoded_or_recovered_tags_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
    tags: Option<Vec<Vec<String>>>,
) -> StorageResult<Vec<Vec<String>>> {
    match tags {
        Some(tags) => Ok(tags),
        None => recovered_app_event_tags_tx(tx, group_id_hex, message_id_hex),
    }
}

/// Whether a stored `app_events.tags_json` no longer decodes.
fn app_event_tags_damaged_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
) -> StorageResult<bool> {
    let damaged = tx
        .query_row_cached(
            "SELECT tags_json FROM app_events WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group_id_hex, message_id_hex],
            |row| Ok(decode_app_event_tags(row, 0)?.is_none()),
        )
        .optional()
        .storage()?;
    Ok(damaged.unwrap_or(false))
}

fn pruned_app_event_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PrunedAppEvent> {
    let tags = decode_app_event_tags(row, 3)?;
    Ok(PrunedAppEvent {
        message_id_hex: row.get(0)?,
        kind: row.get::<_, i64>(1)?.try_into().unwrap_or_default(),
        source_epoch: row
            .get::<_, Option<i64>>(2)?
            .and_then(|value| value.try_into().ok()),
        tags_damaged: tags.is_none(),
        tags: tags.unwrap_or_default(),
    })
}

fn scrub_app_event_rows_by_ids_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_ids: &BTreeSet<String>,
) -> StorageResult<()> {
    let message_ids = message_ids.iter().collect::<Vec<_>>();
    for chunk in message_ids.chunks(SQLITE_BIND_PARAMETER_CHUNK) {
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(", ");
        let values = group_and_message_id_values(group_id_hex, chunk);
        tx.execute_cached(
            &format!(
                "UPDATE app_events
                 SET source_message_id_hex = NULL,
                     source_epoch = NULL,
                     direction = '',
                     sender = '',
                     plaintext = zeroblob(octet_length(plaintext)),
                     tags_json = zeroblob(octet_length(tags_json)),
                     invalidation_reason = NULL,
                     origin_commit_id = NULL,
                     retention_seconds = NULL,
                     retention_expires_at = NULL
                 WHERE group_id_hex = ?
                   AND message_id_hex IN ({placeholders})"
            ),
            params_from_iter(values.iter()),
        )
        .storage()?;
    }
    Ok(())
}

fn delete_app_event_rows_by_ids_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_ids: &BTreeSet<String>,
) -> StorageResult<usize> {
    let message_ids = message_ids.iter().collect::<Vec<_>>();
    let mut deleted = 0usize;
    for chunk in message_ids.chunks(SQLITE_BIND_PARAMETER_CHUNK) {
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(", ");
        let values = group_and_message_id_values(group_id_hex, chunk);
        deleted = deleted.saturating_add(
            tx.execute_cached(
                &format!(
                    "DELETE FROM app_events
                     WHERE group_id_hex = ?
                       AND message_id_hex IN ({placeholders})"
                ),
                params_from_iter(values.iter()),
            )
            .storage()?,
        );
    }
    Ok(deleted)
}

/// Edit bodies also live on retained target rows and in selected chat previews.
/// Scrub those copies before reprojection, including the timeline search index;
/// leave the target's raw event and other durable metadata intact.
fn scrub_retained_edit_bodies_tx(
    tx: &Connection,
    chain: &[String],
    head_hex: &str,
    message_ids: &BTreeSet<String>,
) -> StorageResult<()> {
    if chain.is_empty() || message_ids.is_empty() {
        return Ok(());
    }
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let chunk_limit = SQLITE_BIND_PARAMETER_CHUNK
        .saturating_sub(chain.len())
        .max(1);
    let message_ids = message_ids.iter().collect::<Vec<_>>();
    for chunk in message_ids.chunks(chunk_limit) {
        let placeholders = in_placeholders(chunk.len());
        let mut values = Vec::<rusqlite::types::Value>::with_capacity(chain.len() + chunk.len());
        values.extend(chain.iter().cloned().map(rusqlite::types::Value::Text));
        values.extend(
            chunk
                .iter()
                .map(|id| rusqlite::types::Value::Text((*id).clone())),
        );
        tx.execute_cached(
            &format!(
                "UPDATE message_timeline
                 SET plaintext = zeroblob(octet_length(plaintext)), edit_json = NULL
                 WHERE {group_clause} AND message_id_hex IN ({placeholders})
                   AND edit_json IS NOT NULL"
            ),
            params_from_iter(values.iter()),
        )
        .storage()?;
        let chat_list_values = group_and_message_id_values(head_hex, chunk);
        tx.execute_cached(
            &format!(
                "UPDATE chat_list_rows
                 SET last_message_preview = zeroblob(octet_length(last_message_preview))
                 WHERE group_id_hex = ? AND last_message_id_hex IN ({placeholders})"
            ),
            params_from_iter(chat_list_values.iter()),
        )
        .storage()?;
    }
    Ok(())
}

fn scrub_timeline_projection_rows_by_ids_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_ids: &BTreeSet<String>,
) -> StorageResult<()> {
    if message_ids.is_empty() {
        return Ok(());
    }
    let message_ids = message_ids.iter().collect::<Vec<_>>();
    for chunk in message_ids.chunks(SQLITE_BIND_PARAMETER_CHUNK) {
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(", ");
        let values = group_and_message_id_values(group_id_hex, chunk);
        tx.execute_cached(
            &format!(
                "UPDATE message_timeline
                 SET source_message_id_hex = NULL,
                     source_epoch = NULL,
                     direction = '',
                     sender = '',
                     plaintext = zeroblob(octet_length(plaintext)),
                     tags_json = zeroblob(octet_length(tags_json)),
                     reply_to_message_id_hex = NULL,
                     media_json = CASE
                         WHEN media_json IS NULL THEN NULL
                         ELSE zeroblob(octet_length(media_json))
                     END,
                     reactions_json = zeroblob(octet_length(reactions_json)),
                     edit_json = NULL,
                     deleted_by_message_id_hex = NULL,
                     deletion_source = 'unknown',
                     invalidation_status = NULL,
                     recipient_confirmed = 0
                 WHERE group_id_hex = ?
                   AND message_id_hex IN ({placeholders})"
            ),
            params_from_iter(values.iter()),
        )
        .storage()?;
    }
    Ok(())
}

fn group_and_message_id_values(
    group_id_hex: &str,
    message_ids: &[&String],
) -> Vec<rusqlite::types::Value> {
    let mut values = Vec::<rusqlite::types::Value>::with_capacity(message_ids.len() + 1);
    values.push(rusqlite::types::Value::Text(group_id_hex.to_owned()));
    values.extend(
        message_ids
            .iter()
            .map(|message_id| rusqlite::types::Value::Text((*message_id).clone())),
    );
    values
}

fn collect_media_ciphertext_hashes(tags: &[Vec<String>], out: &mut BTreeSet<String>) {
    let mut malformed_media_hashes = 0usize;
    for tag in tags
        .iter()
        .filter(|tag| tag.first().is_some_and(|name| name == "imeta"))
    {
        for field in tag.iter().skip(1) {
            let Some(hash) = field.strip_prefix("ciphertext_sha256 ") else {
                continue;
            };
            let hash = hash.trim().to_ascii_lowercase();
            if hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                out.insert(hash);
            } else {
                malformed_media_hashes += 1;
            }
        }
    }
    if malformed_media_hashes > 0 {
        tracing::debug!(
            target: "storage_sqlite::app::timeline",
            method = "collect_media_hashes",
            malformed_media_hashes,
            "ignored malformed media hashes during secure prune"
        );
    }
}

fn delete_timeline_projection_rows_by_ids_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_ids: &BTreeSet<String>,
) -> StorageResult<()> {
    if message_ids.is_empty() {
        return Ok(());
    }
    let message_ids = message_ids.iter().collect::<Vec<_>>();
    for chunk in message_ids.chunks(SQLITE_BIND_PARAMETER_CHUNK) {
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(", ");
        let values = group_and_message_id_values(group_id_hex, chunk);
        tx.execute_cached(
            &format!(
                "DELETE FROM message_timeline
                 WHERE group_id_hex = ?
                   AND message_id_hex IN ({placeholders})"
            ),
            params_from_iter(values.iter()),
        )
        .storage()?;
    }
    Ok(())
}

fn affected_timeline_message_ids_tx(
    tx: &Connection,
    event: &StoredAppEvent,
) -> StorageResult<BTreeSet<String>> {
    affected_timeline_message_ids_for_parts_tx(
        tx,
        &event.group_id_hex,
        &event.message_id_hex,
        event.kind,
        &event.tags,
    )
}

fn affected_timeline_message_ids_for_parts_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
    kind: u64,
    tags: &[Vec<String>],
) -> StorageResult<BTreeSet<String>> {
    affected_timeline_message_ids_for_parts_with_options_tx(
        tx,
        group_id_hex,
        message_id_hex,
        kind,
        tags,
        true,
    )
}

fn affected_timeline_message_ids_for_pruned_event_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
    kind: u64,
    tags: &[Vec<String>],
) -> StorageResult<BTreeSet<String>> {
    // Pruning does not emit live timeline changes, and reply previews are
    // hydrated from message_timeline at read time. Re-project direct survivors
    // whose stored projection depended on the pruned row (reaction/delete/edit
    // targets), but do not scan retained replies just because their preview
    // target was pruned.
    affected_timeline_message_ids_for_parts_with_options_tx(
        tx,
        group_id_hex,
        message_id_hex,
        kind,
        tags,
        false,
    )
}

fn affected_timeline_message_ids_for_parts_with_options_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
    kind: u64,
    tags: &[Vec<String>],
    include_reply_preview_dependents: bool,
) -> StorageResult<BTreeSet<String>> {
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex)?;
    let head_hex = chain.last().map(String::as_str).unwrap_or(group_id_hex);
    let mut ids = BTreeSet::new();
    let mut reply_preview_targets = BTreeSet::new();
    // An event that is no agent item, arriving with the id of an item shown
    // from its edits, shows those edits named no item: the row goes, and so
    // do replies' quotes of it.
    if kind != MARMOT_APP_EVENT_KIND_AGENT_ITEM {
        let stand_in = agent_item_rows_chain_tx(tx, &chain, [message_id_hex.to_owned()])?;
        reply_preview_targets.extend(stand_in.iter().cloned());
        ids.extend(stand_in);
    }
    match kind {
        MARMOT_APP_EVENT_KIND_CHAT
        | MARMOT_APP_EVENT_KIND_AGENT_ITEM
        | MARMOT_APP_EVENT_KIND_GROUP_SYSTEM => {
            ids.insert(message_id_hex.to_owned());
            reply_preview_targets.insert(message_id_hex.to_owned());
            if matches!(
                kind,
                MARMOT_APP_EVENT_KIND_CHAT | MARMOT_APP_EVENT_KIND_AGENT_ITEM
            ) {
                for edit in app_events_targeting_message_chain_tx(
                    tx,
                    &chain,
                    MARMOT_APP_EVENT_KIND_EDIT,
                    message_id_hex,
                )? {
                    ids.insert(edit.message_id_hex);
                }
            }
        }
        MARMOT_APP_EVENT_KIND_EDIT => {
            ids.extend(tag_values(tags, EVENT_REF_TAG).map(ToOwned::to_owned));
            reply_preview_targets.extend(tag_values(tags, EVENT_REF_TAG).map(ToOwned::to_owned));
        }
        MARMOT_APP_EVENT_KIND_REACTION => {
            // There is no timeline row, but the event owns an artwork source
            // whose delivery, withdrawal or retargeting must still reproject.
            ids.insert(message_id_hex.to_owned());
            ids.extend(tag_value(tags, EVENT_REF_TAG).map(ToOwned::to_owned));
        }
        MARMOT_APP_EVENT_KIND_POLL_RESPONSE => {
            ids.extend(tag_values(tags, EVENT_REF_TAG).map(ToOwned::to_owned));
        }
        // The retired agent stream start and an answer or a control project
        // no row.
        MARMOT_APP_EVENT_KIND_AGENT_STREAM_START | MARMOT_APP_EVENT_KIND_AGENT_REQUEST => {}
        MARMOT_APP_EVENT_KIND_REPORT => {
            ids.extend(tag_values(tags, EVENT_REF_TAG).map(ToOwned::to_owned));
        }
        MARMOT_APP_EVENT_KIND_REVIEW => {
            for report in tag_values(tags, EVENT_REF_TAG) {
                if let Some(parts) = app_event_projection_parts_chain_tx(tx, &chain, report)?
                    && parts.kind == MARMOT_APP_EVENT_KIND_REPORT
                {
                    ids.extend(tag_values(&parts.tags, EVENT_REF_TAG).map(ToOwned::to_owned));
                }
            }
        }
        MARMOT_APP_EVENT_KIND_DELETE | MARMOT_APP_EVENT_KIND_REMOVE => {
            let mut targets = tag_values(tags, EVENT_REF_TAG)
                .map(ToOwned::to_owned)
                .collect::<BTreeSet<_>>();
            if kind == MARMOT_APP_EVENT_KIND_REMOVE {
                targets.extend(
                    removal_validation::targets(tx, head_hex, Some(message_id_hex))?
                        .remove(message_id_hex)
                        .unwrap_or_default(),
                );
            }
            for target in &targets {
                ids.insert(target.to_owned());
                for edit in app_events_targeting_message_chain_tx(
                    tx,
                    &chain,
                    MARMOT_APP_EVENT_KIND_EDIT,
                    target,
                )? {
                    ids.insert(edit.message_id_hex);
                }
                reply_preview_targets.insert(target.to_owned());
                if let Some((kind, modifier_targets)) =
                    modifier_target_message_ids_tx(tx, head_hex, target)?
                {
                    if kind == MARMOT_APP_EVENT_KIND_EDIT {
                        reply_preview_targets.extend(modifier_targets.iter().cloned());
                    }
                    ids.extend(modifier_targets);
                }
            }
        }
        // App-defined custom kinds project a standalone self row, and rows
        // that replied to them re-render their hydrated preview, same as a
        // chat-kind event.
        _ => {
            ids.insert(message_id_hex.to_owned());
            reply_preview_targets.insert(message_id_hex.to_owned());
        }
    }
    if include_reply_preview_dependents {
        // A reaction, its retraction, or either one's invalidation can settle
        // or unsettle a failed own send no relay accepted (mdk#1291). That changes
        // the `invalidation_status` replies quoting the send carry in their
        // preview, so any such send this event reprojects pulls its replies.
        for message_id_hex in &ids {
            if failed_unaccepted_send_chain_tx(tx, &chain, message_id_hex)? {
                reply_preview_targets.insert(message_id_hex.clone());
            }
        }
        let reply_targets = reply_preview_targets.into_iter().collect::<Vec<_>>();
        ids.extend(reply_message_ids_for_targets_tx(
            tx,
            head_hex,
            &reply_targets,
        )?);
    }
    Ok(ids)
}

fn timeline_changes_for_event(
    tx: &Connection,
    event_message_id_hex: &str,
    kind: u64,
    tags: &[Vec<String>],
    previous_event: Option<&(u64, Vec<Vec<String>>)>,
    new_affected_message_ids: &BTreeSet<String>,
    messages: &[TimelineMessageRecord],
) -> StorageResult<Vec<TimelineMessageChange>> {
    messages
        .iter()
        .cloned()
        .map(|message| {
            Ok(TimelineMessageChange::Upsert {
                trigger: timeline_trigger_for_recorded_event_row(
                    tx,
                    event_message_id_hex,
                    kind,
                    tags,
                    previous_event,
                    new_affected_message_ids,
                    &message,
                )?,
                message: Box::new(message),
            })
        })
        .collect()
}

fn timeline_trigger_for_recorded_event_row(
    tx: &Connection,
    event_message_id_hex: &str,
    kind: u64,
    tags: &[Vec<String>],
    previous_event: Option<&(u64, Vec<Vec<String>>)>,
    new_affected_message_ids: &BTreeSet<String>,
    row: &TimelineMessageRecord,
) -> StorageResult<TimelineUpdateTrigger> {
    if matches!(
        kind,
        MARMOT_APP_EVENT_KIND_REPORT | MARMOT_APP_EVENT_KIND_REVIEW
    ) {
        return Ok(TimelineUpdateTrigger::MessageEditedOrReprojected);
    }
    if !new_affected_message_ids.contains(&row.message_id_hex)
        && let Some((previous_kind, previous_tags)) = previous_event
    {
        return timeline_trigger_for_invalidation_row(
            tx,
            event_message_id_hex,
            *previous_kind,
            previous_tags,
            row,
        );
    }
    Ok(timeline_trigger_for_event_row(
        event_message_id_hex,
        kind,
        tags,
        row,
    ))
}

#[derive(Clone, Copy)]
struct InvalidationEvent<'a> {
    message_id_hex: &'a str,
    kind: u64,
    tags: &'a [Vec<String>],
}

impl InvalidationEvent<'_> {
    fn names_row(&self, row_id: &str) -> bool {
        self.message_id_hex == row_id
            || tag_values(self.tags, EVENT_REF_TAG).any(|target| target == row_id)
    }
}

struct InvalidationEvents<'a> {
    primary: InvalidationEvent<'a>,
    others: Vec<InvalidationEvent<'a>>,
}

impl InvalidationEvents<'_> {
    fn names_row(&self, row_id: &str) -> bool {
        self.primary.names_row(row_id) || self.others.iter().any(|event| event.names_row(row_id))
    }

    fn trigger(
        &self,
        tx: &Connection,
        row: &TimelineMessageRecord,
    ) -> StorageResult<TimelineUpdateTrigger> {
        let trigger_for = |event: &InvalidationEvent<'_>| {
            timeline_trigger_for_invalidation_row(
                tx,
                event.message_id_hex,
                event.kind,
                event.tags,
                row,
            )
        };
        let trigger = trigger_for(&self.primary)?;
        for event in &self.others {
            if trigger_for(event)? != trigger {
                return Ok(TimelineUpdateTrigger::MessageEditedOrReprojected);
            }
        }
        Ok(trigger)
    }
}

fn add_invalidation_event<'a>(
    events: &mut BTreeMap<String, InvalidationEvents<'a>>,
    ids: BTreeSet<String>,
    event: InvalidationEvent<'a>,
) {
    // One row may change in several ways. Keep every cause so a narrow trigger
    // cannot hide another change to its content, reactions, or quoted preview.
    for id in ids {
        match events.entry(id) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(InvalidationEvents {
                    primary: event,
                    others: Vec::new(),
                });
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                entry.get_mut().others.push(event);
            }
        }
    }
}

fn timeline_changes_for_invalidation<'a>(
    tx: &Connection,
    event_for_row: impl Fn(&TimelineMessageRecord) -> Option<&'a InvalidationEvents<'a>>,
    before: &[TimelineMessageRecord],
    messages: &[TimelineMessageRecord],
) -> StorageResult<Vec<TimelineMessageChange>> {
    let before_by_id = before
        .iter()
        .map(|message| (message.message_id_hex.as_str(), message))
        .collect::<HashMap<_, _>>();
    let after_by_id = messages
        .iter()
        .map(|message| (message.message_id_hex.as_str(), message))
        .collect::<HashMap<_, _>>();
    let mut changes = messages
        .iter()
        .filter(|message| before_by_id.get(message.message_id_hex.as_str()) != Some(message))
        .cloned()
        .map(|message| {
            Ok(TimelineMessageChange::Upsert {
                trigger: event_for_row(&message).map_or(
                    Ok(TimelineUpdateTrigger::MessageEditedOrReprojected),
                    |events| events.trigger(tx, &message),
                )?,
                message: Box::new(message),
            })
        })
        .collect::<StorageResult<Vec<_>>>()?;
    let confirmed_before = before
        .iter()
        .filter(|message| message.recipient_confirmed)
        .map(|message| message.message_id_hex.clone())
        .collect();
    mark_recipient_confirmation_changes(&mut changes, &confirmed_before, |row| {
        event_for_row(row).is_some_and(|events| events.names_row(&row.message_id_hex))
    });
    changes.extend(
        before
            .iter()
            .filter(|message| !after_by_id.contains_key(message.message_id_hex.as_str()))
            .map(|message_id_hex| TimelineMessageChange::Remove {
                message_id_hex: message_id_hex.message_id_hex.clone(),
                reason: TimelineRemoveReason::Invalidated,
            }),
    );
    Ok(changes)
}

/// Every row of a group's materialized timeline. A withdrawal diffs them all
/// when a withdrawn row's tags no longer decode: what survives of them cannot
/// name every row it changed, and the withdrawal rebuilds the whole group
/// anyway.
fn group_timeline_message_ids_tx(
    tx: &Connection,
    group_id_hex: &str,
) -> StorageResult<BTreeSet<String>> {
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex)?;
    if chain.len() <= 1 {
        let mut stmt = tx
            .prepare_cached("SELECT message_id_hex FROM message_timeline WHERE group_id_hex = ?1")
            .storage()?;
        return stmt
            .query_map(params![group_id_hex], |row| row.get(0))
            .storage()?
            .collect::<Result<_, _>>()
            .storage();
    }
    let placeholders = in_placeholders(chain.len());
    let mut stmt = tx
        .prepare_cached(&format!(
            "SELECT message_id_hex FROM message_timeline WHERE group_id_hex IN ({placeholders})"
        ))
        .storage()?;
    stmt.query_map(params_from_iter(chain.iter().map(String::as_str)), |row| {
        row.get(0)
    })
    .storage()?
    .collect::<Result<_, _>>()
    .storage()
}

/// After a whole-group diff, keep only the rows that changed.
fn retain_changed_messages(
    messages: &mut Vec<TimelineMessageRecord>,
    changes: &[TimelineMessageChange],
) {
    let changed = changes
        .iter()
        .filter_map(|change| match change {
            TimelineMessageChange::Upsert { message, .. } => Some(message.message_id_hex.as_str()),
            TimelineMessageChange::Remove { .. } => None,
        })
        .collect::<HashSet<_>>();
    messages.retain(|message| changed.contains(message.message_id_hex.as_str()));
}

fn timeline_trigger_for_invalidation_row(
    tx: &Connection,
    event_message_id_hex: &str,
    kind: u64,
    tags: &[Vec<String>],
    row: &TimelineMessageRecord,
) -> StorageResult<TimelineUpdateTrigger> {
    let event_targets = tag_values(tags, EVENT_REF_TAG).collect::<Vec<_>>();
    if row.message_id_hex != event_message_id_hex
        && row
            .reply_to_message_id_hex
            .as_deref()
            .is_some_and(|reply_target| {
                reply_target == event_message_id_hex
                    || event_targets.iter().any(|target| target == &reply_target)
            })
        && (cgka_traits::is_chat_message(kind, tags)
            || matches!(
                kind,
                MARMOT_APP_EVENT_KIND_AGENT_ITEM
                    | MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                    | MARMOT_APP_EVENT_KIND_DELETE
                    | MARMOT_APP_EVENT_KIND_REMOVE
                    | MARMOT_APP_EVENT_KIND_EDIT
            ))
    {
        return Ok(TimelineUpdateTrigger::ReplyPreviewChanged);
    }
    if kind != MARMOT_APP_EVENT_KIND_DELETE {
        return Ok(match kind {
            MARMOT_APP_EVENT_KIND_REACTION => TimelineUpdateTrigger::ReactionRemoved,
            _ => TimelineUpdateTrigger::MessageEditedOrReprojected,
        });
    }
    if event_targets
        .iter()
        .any(|target| *target == row.message_id_hex)
    {
        return Ok(TimelineUpdateTrigger::MessageEditedOrReprojected);
    }

    // A delete can suppress an edit or poll response, not only a
    // reaction. Follow the same modifier edges as reprojection.
    let mut restored = None;
    for target in event_targets {
        let Some((modifier_kind, targets)) =
            modifier_target_message_ids_tx(tx, &row.group_id_hex, target)?
        else {
            continue;
        };
        let trigger = if targets.contains(&row.message_id_hex) {
            match modifier_kind {
                MARMOT_APP_EVENT_KIND_REACTION => TimelineUpdateTrigger::ReactionAdded,
                _ => TimelineUpdateTrigger::MessageEditedOrReprojected,
            }
        } else if modifier_kind == MARMOT_APP_EVENT_KIND_EDIT
            && row
                .reply_to_message_id_hex
                .as_ref()
                .is_some_and(|id| targets.contains(id))
        {
            TimelineUpdateTrigger::ReplyPreviewChanged
        } else {
            continue;
        };
        if restored
            .as_ref()
            .is_some_and(|previous| previous != &trigger)
        {
            return Ok(TimelineUpdateTrigger::MessageEditedOrReprojected);
        }
        restored = Some(trigger);
    }
    Ok(restored.unwrap_or(TimelineUpdateTrigger::MessageEditedOrReprojected))
}

fn timeline_trigger_for_event_row(
    event_message_id_hex: &str,
    kind: u64,
    tags: &[Vec<String>],
    row: &TimelineMessageRecord,
) -> TimelineUpdateTrigger {
    let event_targets = tag_values(tags, EVENT_REF_TAG).collect::<Vec<_>>();
    // A reply to this event itself, of whatever kind (such as one with the id
    // of an agent item shown from its edits), or to a message it changes.
    if row.message_id_hex != event_message_id_hex
        && row
            .reply_to_message_id_hex
            .as_deref()
            .is_some_and(|reply_target| {
                reply_target == event_message_id_hex
                    || (event_targets.iter().any(|target| target == &reply_target)
                        && (cgka_traits::is_chat_message(kind, tags)
                            || matches!(
                                kind,
                                MARMOT_APP_EVENT_KIND_AGENT_ITEM
                                    | MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                                    | MARMOT_APP_EVENT_KIND_DELETE
                                    | MARMOT_APP_EVENT_KIND_REMOVE
                                    | MARMOT_APP_EVENT_KIND_EDIT
                            )))
            })
    {
        return TimelineUpdateTrigger::ReplyPreviewChanged;
    }
    match kind {
        MARMOT_APP_EVENT_KIND_REMOVE if row.deleted => TimelineUpdateTrigger::MessageDeleted,
        MARMOT_APP_EVENT_KIND_CHAT => TimelineUpdateTrigger::NewMessage,
        MARMOT_APP_EVENT_KIND_AGENT_ITEM => TimelineUpdateTrigger::AgentItem,
        MARMOT_APP_EVENT_KIND_GROUP_SYSTEM => TimelineUpdateTrigger::GroupSystem,
        MARMOT_APP_EVENT_KIND_POLL => TimelineUpdateTrigger::NewMessage,
        MARMOT_APP_EVENT_KIND_POLL_RESPONSE => TimelineUpdateTrigger::MessageEditedOrReprojected,
        MARMOT_APP_EVENT_KIND_REACTION => TimelineUpdateTrigger::ReactionAdded,
        MARMOT_APP_EVENT_KIND_EDIT => TimelineUpdateTrigger::MessageEditedOrReprojected,
        MARMOT_APP_EVENT_KIND_DELETE => {
            if event_targets
                .iter()
                .any(|target| *target == row.message_id_hex)
            {
                TimelineUpdateTrigger::MessageDeleted
            } else {
                TimelineUpdateTrigger::ReactionRemoved
            }
        }
        // A thread message is new chat; any other custom-kind row itself
        // signals CustomEvent, and any other row reached here is a dependent
        // reprojection (e.g. a reply preview re-hydration).
        _ if row.message_id_hex == event_message_id_hex
            && cgka_traits::thread_message_parent(kind, tags).is_some() =>
        {
            TimelineUpdateTrigger::NewMessage
        }
        _ if row.message_id_hex == event_message_id_hex => TimelineUpdateTrigger::CustomEvent,
        _ => TimelineUpdateTrigger::MessageEditedOrReprojected,
    }
}

fn reply_message_ids_for_targets_tx(
    tx: &Connection,
    group_id_hex: &str,
    target_message_ids: &[String],
) -> StorageResult<BTreeSet<String>> {
    if target_message_ids.is_empty() {
        return Ok(BTreeSet::new());
    }
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex)?;
    let group_predicate = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let chunk_limit = SQLITE_BIND_PARAMETER_CHUNK
        .saturating_sub(chain.len())
        .max(1);
    let mut message_ids = BTreeSet::new();
    for chunk in target_message_ids.chunks(chunk_limit) {
        let placeholders = in_placeholders(chunk.len());
        let sql = format!(
            "SELECT message_id_hex
             FROM message_timeline
             WHERE {group_predicate}
               AND reply_to_message_id_hex IN ({placeholders})"
        );
        let mut values = Vec::<rusqlite::types::Value>::with_capacity(chain.len() + chunk.len());
        values.extend(chain.iter().cloned().map(rusqlite::types::Value::Text));
        values.extend(chunk.iter().cloned().map(rusqlite::types::Value::Text));
        let mut stmt = tx.prepare_cached(&sql).storage()?;
        let chunk_ids = stmt
            .query_map(params_from_iter(values.iter()), |row| row.get(0))
            .storage()?
            .collect::<Result<Vec<String>, _>>()
            .storage()?;
        message_ids.extend(chunk_ids);
    }
    Ok(message_ids)
}

/// The kind of a reaction, edit or poll response and the message it targets.
/// Once its tags no longer decode, its edges still name the targets the row
/// projection applies it to.
fn modifier_target_message_ids_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
) -> StorageResult<Option<(u64, BTreeSet<String>)>> {
    struct RawModifierEventParts {
        origin_group_id_hex: String,
        kind: u64,
        tags: Option<Vec<Vec<String>>>,
    }
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex)?;
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut values: Vec<rusqlite::types::Value> = chain
        .iter()
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    values.push(rusqlite::types::Value::Text(message_id_hex.to_owned()));
    let hop_order =
        crate::app::reinit_lineage::hop_order_desc_clause(&chain, "group_id_hex", &mut values);
    let row = tx
        .prepare_cached(&format!(
            "SELECT group_id_hex, kind, tags_json
             FROM app_events
             WHERE {group_clause} AND message_id_hex = ?
             {hop_order}
             LIMIT 1"
        ))
        .storage()?
        .query_row(params_from_iter(values.iter()), |row| {
            let kind = row.get::<_, i64>(1)?.try_into().unwrap_or_default();
            Ok(RawModifierEventParts {
                origin_group_id_hex: row.get(0)?,
                kind,
                tags: decode_app_event_tags(row, 2)?,
            })
        })
        .optional()
        .storage()?;
    let Some(RawModifierEventParts {
        origin_group_id_hex,
        kind,
        tags,
    }) = row
    else {
        return Ok(None);
    };
    if !matches!(
        kind,
        MARMOT_APP_EVENT_KIND_REACTION
            | MARMOT_APP_EVENT_KIND_EDIT
            | MARMOT_APP_EVENT_KIND_POLL_RESPONSE
    ) {
        return Ok(None);
    }
    let targets = match tags {
        Some(tags) => tag_value(&tags, EVENT_REF_TAG)
            .map(ToOwned::to_owned)
            .into_iter()
            .collect(),
        None => modifier_edge_targets_tx(tx, &origin_group_id_hex, message_id_hex)?,
    };
    Ok((!targets.is_empty()).then_some((kind, targets)))
}

fn timeline_records_by_ids_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_ids: BTreeSet<String>,
) -> StorageResult<Vec<TimelineMessageRecord>> {
    if message_ids.is_empty() {
        return Ok(Vec::new());
    }
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex)?;
    let group_predicate =
        crate::app::reinit_lineage::group_in_clause("timeline.group_id_hex", chain.len());
    let chunk_limit = SQLITE_BIND_PARAMETER_CHUNK
        .saturating_sub(chain.len())
        .max(1);
    let message_ids = message_ids.into_iter().collect::<Vec<_>>();
    let mut messages = Vec::new();
    for chunk in message_ids.chunks(chunk_limit) {
        let placeholders = in_placeholders(chunk.len());
        let sql = format!(
            "SELECT timeline.message_id_hex, timeline.source_message_id_hex, timeline.source_epoch,
                    source.retention_seconds, source.retention_expires_at,
                    timeline.direction, timeline.group_id_hex, timeline.sender,
                    timeline.plaintext, timeline.kind, timeline.tags_json, timeline.timeline_at,
                    timeline.received_at, timeline.reply_to_message_id_hex, timeline.media_json,
                    timeline.reactions_json, timeline.deleted,
                    timeline.deleted_by_message_id_hex, timeline.invalidation_status, timeline.edit_json, timeline.deletion_source, timeline.recipient_confirmed, timeline.timeline_order_seq,
                    {AUTHENTICATED_TIMELINE_SYSTEM_SQL} AS authenticated_group_system,
                    (SELECT local.client_token FROM local_message_submissions local WHERE local.group_id_hex=timeline.group_id_hex AND local.message_id_hex=timeline.message_id_hex) AS client_token,
                    {TIMELINE_IMPORT_PROVENANCE_SQL},
                    {TIMELINE_IMPORT_LABEL_SQL} AS imported_source_label
             FROM message_timeline AS timeline
             LEFT JOIN app_events AS source
               ON source.group_id_hex = timeline.group_id_hex
              AND source.message_id_hex = timeline.message_id_hex
             LEFT JOIN app_event_imports AS imported
               ON imported.group_id_hex = timeline.group_id_hex
              AND imported.message_id_hex = timeline.message_id_hex
             WHERE {group_predicate}
               AND timeline.message_id_hex IN ({placeholders})"
        );
        let mut params = Vec::<rusqlite::types::Value>::with_capacity(chain.len() + chunk.len());
        params.extend(chain.iter().cloned().map(rusqlite::types::Value::Text));
        params.extend(chunk.iter().cloned().map(rusqlite::types::Value::Text));
        let mut stmt = tx.prepare_cached(&sql).storage()?;
        let chunk_messages = stmt
            .query_map(params_from_iter(params.iter()), timeline_record_from_row)
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        messages.extend(chunk_messages);
    }
    if chain.len() <= 1 {
        messages
            .sort_by(|left, right| left.canonical_order_key().cmp(&right.canonical_order_key()));
        hydrate_timeline_presentation(tx, &mut messages)?;
    } else {
        let hop_index_of = |g: &str| {
            u32::try_from(chain.iter().position(|c| c == g).unwrap_or(0)).unwrap_or(u32::MAX)
        };
        for message in &mut messages {
            message.lineage_hop_index = hop_index_of(&message.group_id_hex);
        }
        messages
            .sort_by(|left, right| left.canonical_order_key().cmp(&right.canonical_order_key()));
        hydrate_timeline_presentation(tx, &mut messages)?;
        stamp_lineage_head(&mut messages, &chain);
    }
    Ok(messages)
}

fn timeline_query_group_chain(
    conn: &Connection,
    query: &TimelineMessageQuery,
) -> StorageResult<Option<Vec<String>>> {
    query
        .group_id_hex
        .as_deref()
        .map(|group| crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, group))
        .transpose()
}

// Shared bounded row selection; callers own the transaction and hydrate only
// the final window's reply previews.
fn select_timeline_rows_tx(
    conn: &Connection,
    query: &TimelineMessageQuery,
    pagination: &ValidatedPagination,
    canonical_group_order: bool,
    hide_blocked: bool,
    group_chain: Option<&[String]>,
    origins_json: Option<String>,
) -> StorageResult<Vec<TimelineMessageRecord>> {
    // Account-wide search responses stamp `group_id_hex` to the lineage head
    // before leaving `timeline_page`, while SQL compares raw `timeline.group_id_hex`
    // in `(timeline_at, message_id_hex, group_id_hex) < / > (...)`. Resolve any
    // stitched cursor group back to the row's stored hop so pagination never
    // compares a stamped head ID against raw predecessor rows.
    let search_cursor_group = if query.search_wall_clock
        && query.group_id_hex.is_none()
        && pagination.cursor_origin_group_id_hex.is_none()
        && !matches!(pagination.direction, CursorDirection::None)
        && let (Some(cursor_gid), Some(cursor_mid)) = (
            query.cursor_group_id.as_deref(),
            pagination.cursor_message_id_hex.as_deref(),
        ) {
        let canonical = canonical_group_id_hex(cursor_gid);
        let chain =
            crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, canonical.as_ref())?;
        if chain.len() > 1 {
            let placeholders = in_placeholders(chain.len());
            let mut values: Vec<rusqlite::types::Value> = chain
                .iter()
                .cloned()
                .map(rusqlite::types::Value::Text)
                .collect();
            values.push(rusqlite::types::Value::Text(cursor_mid.to_owned()));
            let hop_order = crate::app::reinit_lineage::hop_order_desc_clause(
                &chain,
                "group_id_hex",
                &mut values,
            );
            conn.prepare_cached(&format!(
                "SELECT group_id_hex FROM message_timeline
                 WHERE group_id_hex IN ({placeholders}) AND message_id_hex = ?
                 {hop_order}
                 LIMIT 1"
            ))
            .storage()?
            .query_row(params_from_iter(values.iter()), |row| {
                row.get::<_, String>(0)
            })
            .optional()
            .storage()?
        } else {
            None
        }
    } else {
        None
    };
    let (sql, params) = timeline_query_sql(
        query,
        pagination,
        canonical_group_order,
        hide_blocked,
        group_chain,
        search_cursor_group.as_deref(),
        origins_json,
    )?;
    let _span = tracing::debug_span!(
        target: "storage_sqlite::app::timeline",
        "timeline_select",
        method = "message_timeline"
    )
    .entered();
    let mut stmt = conn.prepare_cached(&sql).storage()?;
    stmt.query_map(params_from_iter(params.iter()), timeline_record_from_row)
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()
}

fn timeline_order_cursor_tx(
    tx: &Connection,
    group_id_hex: &str,
    group_chain: Option<&[String]>,
    message_id_hex: &str,
) -> StorageResult<OwnedTimelineOrderKey> {
    let owned_chain;
    let chain: &[String] = if let Some(chain) = group_chain {
        chain
    } else {
        let canonical = canonical_group_id_hex(group_id_hex);
        owned_chain =
            crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, canonical.as_ref())?;
        &owned_chain
    };
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut values: Vec<rusqlite::types::Value> = chain
        .iter()
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    values.push(rusqlite::types::Value::Text(message_id_hex.to_owned()));
    let hop_order =
        crate::app::reinit_lineage::hop_order_desc_clause(chain, "group_id_hex", &mut values);
    let row = tx
        .prepare_cached(&format!(
            "SELECT group_id_hex, source_message_id_hex, source_epoch, invalidation_status,
                    kind, timeline_at, message_id_hex, timeline_order_seq
             FROM visible_message_timeline
             WHERE {group_clause} AND message_id_hex = ?
             {hop_order}
             LIMIT 1"
        ))
        .storage()?
        .query_row(params_from_iter(values.iter()), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })
        .optional()
        .storage()?;
    let Some((
        row_group_id_hex,
        source_message_id_hex,
        source_epoch,
        invalidation_status,
        kind,
        timeline_at,
        message_id_hex,
        order_seq,
    )) = row
    else {
        return Err(StorageError::TimelineCursorExpired);
    };
    let source_epoch = source_epoch.map(i64_to_u64).transpose()?;
    let kind = i64_to_u64(kind)?;
    let timeline_at = i64_to_u64(timeline_at)?;
    let order_seq = i64_to_u64(order_seq)?;
    let (class, primary, phase, at, seq, _) = canonical_timeline_order_key(
        source_message_id_hex.as_deref(),
        source_epoch,
        invalidation_status.as_deref(),
        kind,
        timeline_at,
        order_seq,
        &message_id_hex,
    );
    let hop_offset = if chain.len() <= 1 {
        0
    } else {
        let hop_idx = chain
            .iter()
            .position(|g| g == &row_group_id_hex)
            .unwrap_or(0);
        crate::app::reinit_lineage::hop_class_offset(hop_idx)
    };
    Ok((
        hop_offset.saturating_add(class),
        primary,
        phase,
        at,
        seq,
        message_id_hex,
    ))
}

fn timeline_page_limit(pagination: &TimelinePagination) -> usize {
    pagination
        .limit
        .unwrap_or(DEFAULT_TIMELINE_LIMIT)
        .min(MAX_TIMELINE_LIMIT)
}

fn validate_pagination(pagination: &TimelinePagination) -> StorageResult<ValidatedPagination> {
    if pagination.before.is_some() != pagination.before_message_id.is_some() {
        return Err(StorageError::Backend(
            "timeline pagination requires before and before_message_id together".to_owned(),
        ));
    }
    if pagination.after.is_some() != pagination.after_message_id.is_some() {
        return Err(StorageError::Backend(
            "timeline pagination requires after and after_message_id together".to_owned(),
        ));
    }
    if pagination.before.is_some() && pagination.after.is_some() {
        return Err(StorageError::Backend(
            "timeline pagination cannot use before and after cursors together".to_owned(),
        ));
    }
    let direction = if pagination.before.is_some() {
        CursorDirection::Before
    } else if pagination.after.is_some() {
        CursorDirection::After
    } else {
        CursorDirection::None
    };
    let (cursor_at, cursor_message_id_hex) = match direction {
        CursorDirection::Before => (pagination.before, pagination.before_message_id.clone()),
        CursorDirection::After => (pagination.after, pagination.after_message_id.clone()),
        CursorDirection::None => (None, None),
    };
    Ok(ValidatedPagination {
        direction,
        cursor_at,
        cursor_message_id_hex,
        cursor_origin_group_id_hex: None,
        cursor_order: None,
        inclusive: pagination.before_inclusive,
        limit: timeline_page_limit(pagination),
    })
}

fn canonical_cursor_params(
    (class, primary, phase, timeline_at, seq, message_id_hex): &OwnedTimelineOrderKey,
) -> StorageResult<Vec<rusqlite::types::Value>> {
    Ok(vec![
        rusqlite::types::Value::Integer(i64::from(*class)),
        rusqlite::types::Value::Integer(u64_to_i64(*primary)?),
        rusqlite::types::Value::Integer(i64::from(*phase)),
        rusqlite::types::Value::Integer(u64_to_i64(*timeline_at)?),
        rusqlite::types::Value::Integer(u64_to_i64(*seq)?),
        rusqlite::types::Value::Text(message_id_hex.clone()),
    ])
}

fn timeline_query_sql(
    query: &TimelineMessageQuery,
    pagination: &ValidatedPagination,
    canonical_group_order: bool,
    hide_blocked: bool,
    group_chain: Option<&[String]>,
    search_cursor_group: Option<&str>,
    origins_json: Option<String>,
) -> StorageResult<(String, Vec<rusqlite::types::Value>)> {
    let source = if hide_blocked {
        "visible_message_timeline"
    } else {
        "message_timeline"
    };
    let mut clauses = Vec::new();
    let mut params = Vec::new();
    let multi_hop_chain = group_chain.filter(|chain| chain.len() > 1);
    if let Some(group_id_hex) = &query.group_id_hex {
        if let Some(chain) = multi_hop_chain {
            let placeholders = in_placeholders(chain.len());
            clauses.push(format!("timeline.group_id_hex IN ({placeholders})"));
            params.extend(chain.iter().cloned().map(rusqlite::types::Value::Text));
        } else {
            clauses.push("timeline.group_id_hex = ?".to_owned());
            let single = group_chain
                .and_then(|chain| chain.first().cloned())
                .unwrap_or_else(|| canonical_group_id_hex(group_id_hex).into_owned());
            params.push(rusqlite::types::Value::Text(single));
        }
    }
    // The chat-list message-text leaf uses the same rule (trim, Unicode
    // lowercase, literal substring), so a chat it matches shows the match here.
    if let Some(search) = query
        .search
        .as_deref()
        .map(crate::base::text_search::normalize_search_text)
        .filter(|value| !value.is_empty())
    {
        clauses.push(format!(
            "{}(timeline.plaintext, ?)",
            crate::base::text_search::SQL_CONTAINS_FUNCTION
        ));
        params.push(rusqlite::types::Value::Text(search));
    }
    if let Some(sender) = &query.sender {
        clauses.push("timeline.sender = ?".to_owned());
        params.push(rusqlite::types::Value::Text(sender.clone()));
    }
    if let Some(since) = query.since {
        clauses.push("timeline.timeline_at >= ?".to_owned());
        params.push(rusqlite::types::Value::Integer(u64_to_i64(since)?));
    }
    if let Some(until) = query.until {
        clauses.push("timeline.timeline_at < ?".to_owned());
        params.push(rusqlite::types::Value::Integer(u64_to_i64(until)?));
    }
    if query.attachment_type != TimelineAttachmentType::Any {
        let mime_predicate = match query.attachment_type {
            TimelineAttachmentType::Image => {
                "AND EXISTS (SELECT 1 FROM json_each(attachment.value) AS field WHERE lower(field.value) LIKE 'm image/%')"
            }
            TimelineAttachmentType::Video => {
                "AND EXISTS (SELECT 1 FROM json_each(attachment.value) AS field WHERE lower(field.value) LIKE 'm video/%')"
            }
            TimelineAttachmentType::Audio => {
                "AND EXISTS (SELECT 1 FROM json_each(attachment.value) AS field WHERE lower(field.value) LIKE 'm audio/%')"
            }
            TimelineAttachmentType::File => {
                "AND NOT EXISTS (SELECT 1 FROM json_each(attachment.value) AS field WHERE lower(field.value) LIKE 'm image/%' OR lower(field.value) LIKE 'm video/%' OR lower(field.value) LIKE 'm audio/%')"
            }
            TimelineAttachmentType::Any | TimelineAttachmentType::Attachment => "",
        };
        clauses.push(format!(
            "EXISTS (SELECT 1 FROM json_each(
                 CASE WHEN json_valid(timeline.tags_json) THEN
                     CASE WHEN json_type(timeline.tags_json) = 'array'
                         THEN timeline.tags_json ELSE '[]' END
                     ELSE '[]' END) AS attachment
             WHERE CASE WHEN attachment.type = 'array' THEN
                 json_extract(attachment.value, '$[0]') = 'imeta' {mime_predicate}
                 ELSE 0 END)"
        ));
    }
    if let Some(origins_json) = origins_json {
        clauses.push(
            "(timeline.group_id_hex, timeline.message_id_hex) IN
             (SELECT value ->> 0, value ->> 1 FROM json_each(?))"
                .to_owned(),
        );
        params.push(rusqlite::types::Value::Text(origins_json));
    }
    let account_search_order = query.search_wall_clock && query.group_id_hex.is_none();
    if account_search_order && !matches!(pagination.direction, CursorDirection::None) {
        let cursor_group_id = pagination
            .cursor_origin_group_id_hex
            .as_deref()
            .or(search_cursor_group)
            .or(query.cursor_group_id.as_deref())
            .ok_or_else(|| {
                StorageError::Backend(
                    "timeline account-wide search cursor requires cursor_group_id".to_owned(),
                )
            })?;
        let comparison = match pagination.direction {
            CursorDirection::Before if pagination.inclusive => "<=",
            CursorDirection::Before => "<",
            CursorDirection::After => ">",
            CursorDirection::None => unreachable!(),
        };
        clauses.push(format!(
            "(timeline.timeline_at, timeline.message_id_hex, timeline.group_id_hex) {comparison} (?, ?, ?)"
        ));
        params.push(rusqlite::types::Value::Integer(u64_to_i64(
            pagination.cursor_at.unwrap_or_default(),
        )?));
        params.push(rusqlite::types::Value::Text(
            pagination.cursor_message_id_hex.clone().unwrap_or_default(),
        ));
        params.push(rusqlite::types::Value::Text(
            canonical_group_id_hex(cursor_group_id).into_owned(),
        ));
    } else {
        match (pagination.direction, pagination.cursor_order.as_ref()) {
            (CursorDirection::Before, Some(key)) => {
                let comparison = if pagination.inclusive { "<=" } else { "<" };
                let class_col = if let Some(chain) = multi_hop_chain {
                    crate::app::reinit_lineage::hop_order_class_expr(
                        chain,
                        "timeline",
                        "timeline_order_class",
                        &mut params,
                    )
                } else {
                    "timeline.timeline_order_class".to_owned()
                };
                clauses.push(format!(
                    "({class_col},
                  timeline.timeline_order_primary,
                  timeline.timeline_order_phase,
                  timeline.timeline_order_at,
                  timeline.timeline_order_seq,
                  timeline.message_id_hex) {comparison} (?, ?, ?, ?, ?, ?)"
                ));
                params.extend(canonical_cursor_params(key)?);
            }
            (CursorDirection::After, Some(key)) => {
                let class_col = if let Some(chain) = multi_hop_chain {
                    crate::app::reinit_lineage::hop_order_class_expr(
                        chain,
                        "timeline",
                        "timeline_order_class",
                        &mut params,
                    )
                } else {
                    "timeline.timeline_order_class".to_owned()
                };
                clauses.push(format!(
                    "({class_col},
                  timeline.timeline_order_primary,
                  timeline.timeline_order_phase,
                  timeline.timeline_order_at,
                  timeline.timeline_order_seq,
                  timeline.message_id_hex) > (?, ?, ?, ?, ?, ?)"
                ));
                params.extend(canonical_cursor_params(key)?);
            }
            (CursorDirection::Before, None) if !canonical_group_order => {
                // Wall-clock-only queries retain the timestamp cursor semantics.
                // Canonical group queries resolve a retained row above instead.
                let id_comparison = if pagination.inclusive { "<=" } else { "<" };
                clauses.push(format!(
                "(timeline.timeline_at < ? OR (timeline.timeline_at = ? AND timeline.message_id_hex {id_comparison} ?))"
            ));
                let cursor_at = u64_to_i64(pagination.cursor_at.unwrap_or_default())?;
                params.push(rusqlite::types::Value::Integer(cursor_at));
                params.push(rusqlite::types::Value::Integer(cursor_at));
                params.push(rusqlite::types::Value::Text(
                    pagination.cursor_message_id_hex.clone().unwrap_or_default(),
                ));
            }
            (CursorDirection::After, None) if !canonical_group_order => {
                clauses.push(
                "(timeline.timeline_at > ? OR (timeline.timeline_at = ? AND timeline.message_id_hex > ?))"
                    .to_owned(),
            );
                let cursor_at = u64_to_i64(pagination.cursor_at.unwrap_or_default())?;
                params.push(rusqlite::types::Value::Integer(cursor_at));
                params.push(rusqlite::types::Value::Integer(cursor_at));
                params.push(rusqlite::types::Value::Text(
                    pagination.cursor_message_id_hex.clone().unwrap_or_default(),
                ));
            }
            (CursorDirection::Before | CursorDirection::After, None) => {
                return Err(StorageError::TimelineCursorExpired);
            }
            (CursorDirection::None, _) => {}
        }
    }
    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    let order_sql = match (canonical_group_order, pagination.direction) {
        (false, CursorDirection::After) if account_search_order => {
            "ORDER BY timeline.timeline_at ASC, timeline.message_id_hex ASC, timeline.group_id_hex ASC"
                .to_owned()
        }
        (false, CursorDirection::None | CursorDirection::Before) if account_search_order => {
            "ORDER BY timeline.timeline_at DESC, timeline.message_id_hex DESC, timeline.group_id_hex DESC"
                .to_owned()
        }
        (true, CursorDirection::After) => {
            if let Some(chain) = multi_hop_chain {
                let class_expr = crate::app::reinit_lineage::hop_order_class_expr(
                    chain,
                    "timeline",
                    "timeline_order_class",
                    &mut params,
                );
                format!(
                    "ORDER BY ({class_expr}) ASC, timeline.timeline_order_primary ASC, timeline.timeline_order_phase ASC, timeline.timeline_order_at ASC, timeline.timeline_order_seq ASC, timeline.message_id_hex ASC"
                )
            } else {
                TIMELINE_GROUP_ORDER_BY_ASC.to_owned()
            }
        }
        (true, CursorDirection::None | CursorDirection::Before) => {
            if let Some(chain) = multi_hop_chain {
                let class_expr = crate::app::reinit_lineage::hop_order_class_expr(
                    chain,
                    "timeline",
                    "timeline_order_class",
                    &mut params,
                );
                format!(
                    "ORDER BY ({class_expr}) DESC, timeline.timeline_order_primary DESC, timeline.timeline_order_phase DESC, timeline.timeline_order_at DESC, timeline.timeline_order_seq DESC, timeline.message_id_hex DESC"
                )
            } else {
                TIMELINE_GROUP_ORDER_BY_DESC.to_owned()
            }
        }
        (false, CursorDirection::After) => TIMELINE_WALL_ORDER_BY_ASC.to_owned(),
        (false, CursorDirection::None | CursorDirection::Before) => {
            TIMELINE_WALL_ORDER_BY_DESC.to_owned()
        }
    };
    params.push(rusqlite::types::Value::Integer(
        i64::try_from(pagination.limit + 1).unwrap_or(i64::MAX),
    ));
    Ok((
        format!(
            "SELECT timeline.message_id_hex, timeline.source_message_id_hex, timeline.source_epoch,
                    source.retention_seconds, source.retention_expires_at,
                    timeline.direction, timeline.group_id_hex, timeline.sender,
                    timeline.plaintext, timeline.kind, timeline.tags_json, timeline.timeline_at,
                    timeline.received_at, timeline.reply_to_message_id_hex, timeline.media_json,
                    timeline.reactions_json, timeline.deleted,
                    timeline.deleted_by_message_id_hex, timeline.invalidation_status, timeline.edit_json, timeline.deletion_source, timeline.recipient_confirmed, timeline.timeline_order_seq,
                    {AUTHENTICATED_TIMELINE_SYSTEM_SQL} AS authenticated_group_system,
                    (SELECT local.client_token FROM local_message_submissions local WHERE local.group_id_hex=timeline.group_id_hex AND local.message_id_hex=timeline.message_id_hex) AS client_token,
                    {TIMELINE_IMPORT_PROVENANCE_SQL},
                    {TIMELINE_IMPORT_LABEL_SQL} AS imported_source_label
             FROM {source} AS timeline
             LEFT JOIN app_events AS source
               ON source.group_id_hex = timeline.group_id_hex
              AND source.message_id_hex = timeline.message_id_hex
             LEFT JOIN app_event_imports AS imported
               ON imported.group_id_hex = timeline.group_id_hex
              AND imported.message_id_hex = timeline.message_id_hex
             {where_sql}
             {order_sql}
             LIMIT ?"
        ),
        params,
    ))
}

pub(crate) fn canonical_timeline_order_key<'a>(
    source_message_id_hex: Option<&str>,
    source_epoch: Option<u64>,
    _invalidation_status: Option<&str>,
    kind: u64,
    timeline_at: u64,
    order_seq: u64,
    message_id_hex: &'a str,
) -> (u8, u64, u8, u64, u64, &'a str) {
    // All unresolved local projections, including failed sends, stay at the
    // optimistic head. Chat-list preview selection independently deprioritizes
    // permanent failures once accepted history exists.
    let (class, primary) = match source_epoch {
        Some(epoch) => (1, epoch),
        None if source_message_id_hex.is_none() => (2, timeline_at),
        None => (0, timeline_at),
    };
    let phase = if kind == MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
        && source_message_id_hex.is_none()
        && source_epoch.is_some()
    {
        0
    } else {
        1
    };
    let intra_epoch_at = if phase == 0 { 0 } else { timeline_at };
    (
        class,
        primary,
        phase,
        intra_epoch_at,
        order_seq,
        message_id_hex,
    )
}

fn project_group_events_in_chain(
    events: Vec<RawAppEvent>,
    removal_targets: &BTreeMap<String, BTreeSet<String>>,
    expired_agent_items: &HashSet<String>,
    allowed_groups: Option<&HashSet<&str>>,
) -> Vec<TimelineRow> {
    let mut timeline = BTreeMap::<String, TimelineRow>::new();
    let mut reactions = Vec::new();
    let mut deletes = Vec::new();

    for event in &events {
        match event.kind {
            MARMOT_APP_EVENT_KIND_CHAT | MARMOT_APP_EVENT_KIND_POLL => {
                let mut row = timeline_row_from_chat(event);
                if event.invalidated {
                    row.invalidation_status = Some(invalidation_status(event));
                }
                timeline.insert(event.message_id_hex.clone(), row);
            }
            MARMOT_APP_EVENT_KIND_AGENT_ITEM | MARMOT_APP_EVENT_KIND_GROUP_SYSTEM => {
                let mut row = timeline_row_from_app_event(event);
                if event.invalidated {
                    row.invalidation_status = Some(invalidation_status(event));
                }
                timeline.insert(event.message_id_hex.clone(), row);
            }
            // Invalidated modifier events landed on a losing branch and MUST NOT
            // mutate canonical content, so they are skipped entirely.
            MARMOT_APP_EVENT_KIND_REACTION if !event.invalidated => reactions.push(event.clone()),
            MARMOT_APP_EVENT_KIND_DELETE if !event.invalidated => deletes.push(event.clone()),
            MARMOT_APP_EVENT_KIND_REMOVE if !event.invalidated => deletes.push(event.clone()),
            // Modifier kinds, the retired agent stream start and an answer
            // or a control never get a row of their own. Every other kind —
            // including app-defined custom kinds — projects a generic row.
            MARMOT_APP_EVENT_KIND_AGENT_STREAM_START
            | MARMOT_APP_EVENT_KIND_AGENT_REQUEST
            | MARMOT_APP_EVENT_KIND_REACTION
            | MARMOT_APP_EVENT_KIND_POLL_RESPONSE
            | MARMOT_APP_EVENT_KIND_DELETE
            | MARMOT_APP_EVENT_KIND_EDIT
            | MARMOT_APP_EVENT_KIND_REPORT
            | MARMOT_APP_EVENT_KIND_REVIEW
            | MARMOT_APP_EVENT_KIND_REMOVE => {}
            _ => {
                let mut row = timeline_row_from_custom_event(event);
                if event.invalidated {
                    row.invalidation_status = Some(invalidation_status(event));
                }
                timeline.insert(event.message_id_hex.clone(), row);
            }
        }
    }

    edits::apply_group_in_chain(&mut timeline, &events, expired_agent_items, allowed_groups);

    let events_by_id = events
        .iter()
        .map(|event| (event.message_id_hex.clone(), event))
        .collect::<HashMap<_, _>>();
    let mut deleted_reaction_ids = HashSet::new();
    for delete in &deletes {
        if delete.kind != MARMOT_APP_EVENT_KIND_DELETE {
            continue;
        }
        for target in tag_values(&delete.tags, EVENT_REF_TAG) {
            if let Some(target_event) = events_by_id.get(target)
                && target_event.kind == MARMOT_APP_EVENT_KIND_REACTION
                && target_event.sender == delete.sender
            {
                deleted_reaction_ids.insert((*target).to_owned());
            }
        }
    }

    for reaction in reactions {
        if deleted_reaction_ids.contains(&reaction.message_id_hex) {
            continue;
        }
        let Some(target) = tag_value(&reaction.tags, EVENT_REF_TAG) else {
            continue;
        };
        let Some(row) = timeline.get_mut(target) else {
            continue;
        };
        let reaction_record = TimelineUserReaction {
            reaction_message_id_hex: reaction.message_id_hex.clone(),
            target_message_id_hex: target.to_owned(),
            sender: reaction.sender.clone(),
            emoji: reaction.plaintext.clone(),
            reacted_at: reaction.recorded_at,
        };
        row.reactions.user_reactions.push(reaction_record);
    }
    for row in timeline.values_mut() {
        row.reactions.user_reactions.sort_by(|a, b| {
            a.reacted_at
                .cmp(&b.reacted_at)
                .then_with(|| a.reaction_message_id_hex.cmp(&b.reaction_message_id_hex))
        });
        let mut by_emoji = BTreeMap::<String, BTreeSet<String>>::new();
        for reaction in &row.reactions.user_reactions {
            by_emoji
                .entry(reaction.emoji.clone())
                .or_default()
                .insert(reaction.sender.clone());
        }
        row.reactions.by_emoji = by_emoji
            .into_iter()
            .map(|(emoji, senders)| (emoji, senders.into_iter().collect()))
            .collect();
    }

    deletes.sort_by(|a, b| {
        (a.recorded_at, &a.message_id_hex).cmp(&(b.recorded_at, &b.message_id_hex))
    });
    for delete in deletes {
        let targets = if delete.kind == MARMOT_APP_EVENT_KIND_REMOVE {
            removal_targets
                .get(&delete.message_id_hex)
                .into_iter()
                .flatten()
                .map(String::as_str)
                .collect::<Vec<_>>()
        } else {
            tag_values(&delete.tags, EVENT_REF_TAG).collect()
        };
        for target in targets {
            let Some(row) = timeline.get_mut(target) else {
                continue;
            };
            if delete.kind == MARMOT_APP_EVENT_KIND_REMOVE {
                if row.kind != MARMOT_APP_EVENT_KIND_CHAT || !delete.moderation_grant {
                    continue;
                }
            } else if row.sender != delete.sender && !delete.moderation_grant {
                continue;
            }
            row.deleted = true;
            row.deletion_source =
                DeletionSource::from_accepted(delete.kind, &delete.sender, &row.sender);
            row.deleted_by_message_id_hex = Some(delete.message_id_hex.clone());
            row.plaintext.clear();
            row.edit = None;
            row.media = None;
            row.deleted_peer_reaction |= peer_reacted(row);
            row.reactions = TimelineReactionSummary::default();
        }
    }

    let mut rows = timeline.into_values().collect::<Vec<_>>();
    rows.sort_by(|a, b| {
        a.timeline_at
            .cmp(&b.timeline_at)
            .then_with(|| a.message_id_hex.cmp(&b.message_id_hex))
    });
    rows
}

fn scrubbed_app_event_ids_chain_tx(
    tx: &Connection,
    chain: &[String],
) -> StorageResult<HashSet<String>> {
    if chain.is_empty() {
        return Ok(HashSet::new());
    }
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut stmt = tx
        .prepare_cached(&format!(
            "SELECT message_id_hex
             FROM app_events
             WHERE {group_clause}
               AND content_scrubbed != 0"
        ))
        .storage()?;
    stmt.query_map(params_from_iter(chain.iter().map(String::as_str)), |row| {
        row.get::<_, String>(0)
    })
    .storage()?
    .collect::<Result<HashSet<_>, _>>()
    .storage()
}

/// Whether `message_id_hex` is an own send that failed and no relay accepted,
/// the only row a peer's reaction can settle (mdk#1291).
fn failed_unaccepted_send_chain_tx(
    tx: &Connection,
    chain: &[String],
    message_id_hex: &str,
) -> StorageResult<bool> {
    if chain.is_empty() {
        return Ok(false);
    }
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut values: Vec<rusqlite::types::Value> = chain
        .iter()
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    values.push(rusqlite::types::Value::Text(message_id_hex.to_owned()));
    values.push(rusqlite::types::Value::Text(
        LOCAL_PUBLISH_FAILED_REASON.to_owned(),
    ));
    tx.prepare_cached(&format!(
        "SELECT EXISTS(
             SELECT 1 FROM app_events
             WHERE {group_clause} AND message_id_hex = ?
               AND direction = 'sent' AND source_message_id_hex IS NULL
               AND invalidated = 1 AND invalidation_reason = ?
         )"
    ))
    .storage()?
    .query_row(params_from_iter(values.iter()), |row| row.get(0))
    .storage()
}

/// The rows among `message_ids` whose projection is recipient-confirmed, read
/// before a write so [`mark_recipient_confirmation_changes`] can tell which
/// rows the write confirmed or unconfirmed.
/// The ids among `message_ids` that have a timeline row.
fn materialized_timeline_ids_tx(
    conn: &Connection,
    group_id_hex: &str,
    message_ids: &BTreeSet<String>,
) -> StorageResult<BTreeSet<String>> {
    if message_ids.is_empty() {
        return Ok(BTreeSet::new());
    }
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, group_id_hex)?;
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT 1 FROM message_timeline WHERE {group_clause} AND message_id_hex = ?"
        ))
        .storage()?;
    let mut present = BTreeSet::new();
    for message_id_hex in message_ids {
        let mut values: Vec<rusqlite::types::Value> = chain
            .iter()
            .cloned()
            .map(rusqlite::types::Value::Text)
            .collect();
        values.push(rusqlite::types::Value::Text(message_id_hex.clone()));
        if stmt.exists(params_from_iter(values.iter())).storage()? {
            present.insert(message_id_hex.clone());
        }
    }
    Ok(present)
}

fn recipient_confirmed_ids_tx(
    conn: &Connection,
    group_id_hex: &str,
    message_ids: &BTreeSet<String>,
) -> StorageResult<BTreeSet<String>> {
    if message_ids.is_empty() {
        return Ok(BTreeSet::new());
    }
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, group_id_hex)?;
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT 1 FROM message_timeline
             WHERE {group_clause} AND message_id_hex = ? AND recipient_confirmed = 1"
        ))
        .storage()?;
    let mut confirmed = BTreeSet::new();
    for message_id_hex in message_ids {
        let mut values: Vec<rusqlite::types::Value> = chain
            .iter()
            .cloned()
            .map(rusqlite::types::Value::Text)
            .collect();
        values.push(rusqlite::types::Value::Text(message_id_hex.clone()));
        if stmt.exists(params_from_iter(values.iter())).storage()? {
            confirmed.insert(message_id_hex.clone());
        }
    }
    Ok(confirmed)
}

/// Report a row whose recipient confirmation changed as a delivery update.
///
/// A peer's reaction (or its retraction, invalidation or revalidation) is what
/// flips the flag, and its own trigger would describe only the reaction. A
/// host that redraws send state on
/// [`TimelineUpdateTrigger::DeliveryOrSendStateChanged`] must hear that the
/// row is now delivered, or no longer confirmed, and replies quoting it are
/// reported as [`TimelineUpdateTrigger::ReplyPreviewChanged`]. A reply directly
/// named by any event in the batch changed in its own right and keeps that
/// trigger rather than being reduced to a preview update.
fn mark_recipient_confirmation_changes(
    changes: &mut [TimelineMessageChange],
    confirmed_before: &BTreeSet<String>,
    names_row: impl Fn(&TimelineMessageRecord) -> bool,
) {
    let flipped = changes
        .iter()
        .filter_map(|change| match change {
            // A deleted send loses its confirmation with its content: its
            // upsert keeps `MessageDeleted`.
            TimelineMessageChange::Upsert { message, .. }
                if !message.deleted
                    && message.recipient_confirmed
                        != confirmed_before.contains(&message.message_id_hex) =>
            {
                Some(message.message_id_hex.clone())
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    for change in changes {
        let TimelineMessageChange::Upsert { trigger, message } = change else {
            continue;
        };
        if flipped.contains(&message.message_id_hex) {
            *trigger = TimelineUpdateTrigger::DeliveryOrSendStateChanged;
        } else if message
            .reply_to_message_id_hex
            .as_ref()
            .is_some_and(|target| flipped.contains(target))
            && !names_row(message)
        {
            // Its quote of the send changed delivery, not the reply itself.
            *trigger = TimelineUpdateTrigger::ReplyPreviewChanged;
        }
    }
}

/// Settle a locally-sent row that a peer has reacted to (mdk#1291).
///
/// A reaction from another account names this row's exact inner event id, and
/// only a member who decrypted the row could have learned that id, so it proves
/// that peer received the row. That is stronger than a relay acknowledgement,
/// and it is the only receipt evidence a row whose own publish was judged to
/// have reached no one can still gain. Such a row is delivered: clear a
/// `local_publish_failed` projection and mark the row confirmed. The stored
/// `app_events` row keeps its retraction, so a fresh resend, the terminal-group
/// sweep and every convergence reason behave exactly as before, and the
/// projection re-derives this whenever it is rebuilt.
///
/// Only a failed send with no relay acceptance settles: a pending send keeps
/// its pending state until its own publish settles, and a row a relay accepted
/// keeps whatever verdict it has. Runs after modifiers apply, so a reaction its
/// sender deleted and an invalidated reaction never count. A deletion clears
/// the row's reactions but keeps whether a peer's was among them: a reaction
/// proves receipt whenever it arrived, so a deleted send it names is delivered.
/// Convergence withdrawals (`LosingBranch` and the rest) stay as they are: a
/// peer reacting does not make non-canonical history canonical. A receipt
/// retention kept after pruning the reaction (`receipt_kept`) counts as the
/// reaction did.
fn settle_recipient_confirmed_send(row: &mut TimelineRow, receipt_kept: bool) {
    let failed_unaccepted_send = row.direction == "sent"
        && row.source_message_id_hex.is_none()
        && row.invalidation_status.as_deref() == Some(LOCAL_PUBLISH_FAILED_REASON);
    let confirmed = peer_reacted(row) || row.deleted_peer_reaction || receipt_kept;
    if failed_unaccepted_send && confirmed {
        row.invalidation_status = None;
        row.recipient_confirmed = true;
    }
}

/// Whether another account's reaction is on the row.
fn peer_reacted(row: &TimelineRow) -> bool {
    row.reactions
        .user_reactions
        .iter()
        .any(|reaction| reaction.sender != row.sender)
}

/// Keep the receipt of each retained send a pruned reaction confirmed.
///
/// A settled send is delivered for good: a peer received it. Retention can
/// prune the reaction that proved it while the send itself stays (a send from
/// before disappearing messages were turned on), so before the reaction goes,
/// record the receipt on the send. A pruned reaction can no longer be retracted
/// or invalidated, so nothing can contradict the kept receipt, and it is
/// deleted with the send.
fn keep_receipts_of_pruned_reactions_tx(
    tx: &Connection,
    group_id_hex: &str,
    pruned_events: &[PrunedAppEvent],
    pruned_message_ids: &BTreeSet<String>,
) -> StorageResult<()> {
    let mut chain_cache = None::<Vec<String>>;
    for event in pruned_events
        .iter()
        .filter(|event| event.kind == MARMOT_APP_EVENT_KIND_REACTION)
    {
        for target in tag_values(&event.tags, EVENT_REF_TAG) {
            if pruned_message_ids.contains(target) {
                continue;
            }
            let chain = if let Some(chain) = chain_cache.as_ref() {
                chain
            } else {
                let resolved =
                    crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex)?;
                chain_cache.insert(resolved)
            };
            // Only a reaction the projection counted as the peer's evidence
            // keeps a receipt: not the account's own, and not one retracted
            // or invalidated, which the projection already left out.
            let group_clause =
                crate::app::reinit_lineage::group_in_clause("t.group_id_hex", chain.len());
            let mut values: Vec<rusqlite::types::Value> = chain
                .iter()
                .cloned()
                .map(rusqlite::types::Value::Text)
                .collect();
            values.push(rusqlite::types::Value::Text(target.to_owned()));
            values.push(rusqlite::types::Value::Text(event.message_id_hex.clone()));
            tx.prepare_cached(&format!(
                "INSERT OR IGNORE INTO kept_recipient_receipts (group_id_hex, message_id_hex)
                 SELECT t.group_id_hex, t.message_id_hex FROM message_timeline AS t
                 WHERE {group_clause} AND t.message_id_hex = ?
                   AND t.recipient_confirmed = 1
                   AND json_valid(t.reactions_json)
                   AND EXISTS (
                       SELECT 1 FROM json_each(t.reactions_json, '$.user_reactions') AS r
                       WHERE json_extract(r.value, '$.reaction_message_id_hex') = ?
                         AND json_extract(r.value, '$.sender') != t.sender
                   )"
            ))
            .storage()?
            .execute(params_from_iter(values.iter()))
            .storage()?;
        }
    }
    Ok(())
}

fn is_editable_message(kind: u64, tags: &[Vec<String>]) -> bool {
    kind == MARMOT_APP_EVENT_KIND_CHAT
        || kind == MARMOT_APP_EVENT_KIND_AGENT_ITEM
        || is_nip22_comment(kind, tags)
}

fn timeline_row_from_chat(event: &RawAppEvent) -> TimelineRow {
    let media = if event.kind == MARMOT_APP_EVENT_KIND_CHAT {
        media_metadata(&event.tags)
    } else {
        None
    };
    TimelineRow {
        message_id_hex: event.message_id_hex.clone(),
        source_message_id_hex: event.source_message_id_hex.clone(),
        source_epoch: event.source_epoch,
        direction: event.direction.clone(),
        group_id_hex: event.group_id_hex.clone(),
        sender: event.sender.clone(),
        plaintext: event.plaintext.clone(),
        kind: event.kind,
        tags: event.tags.clone(),
        timeline_at: event.recorded_at,
        received_at: event.received_at,
        reply_to_message_id_hex: tag_value(&event.tags, QUOTE_REF_TAG)
            .or_else(|| tag_value(&event.tags, EVENT_REF_TAG))
            .map(ToOwned::to_owned),
        media,
        reactions: TimelineReactionSummary::default(),
        edit: None,
        deleted: false,
        deletion_source: Default::default(),
        deleted_by_message_id_hex: None,
        invalidation_status: None,
        recipient_confirmed: false,
        deleted_peer_reaction: false,
        order_seq: 0,
    }
}

fn timeline_row_from_app_event(event: &RawAppEvent) -> TimelineRow {
    TimelineRow {
        message_id_hex: event.message_id_hex.clone(),
        source_message_id_hex: event.source_message_id_hex.clone(),
        source_epoch: event.source_epoch,
        direction: event.direction.clone(),
        group_id_hex: event.group_id_hex.clone(),
        sender: event.sender.clone(),
        plaintext: event.plaintext.clone(),
        kind: event.kind,
        tags: event.tags.clone(),
        timeline_at: event.recorded_at,
        received_at: event.received_at,
        reply_to_message_id_hex: if event.kind == MARMOT_APP_EVENT_KIND_AGENT_ITEM {
            // A turn names the chat message that started it, and an item in
            // a thread its parent; an unreadable item names nothing.
            cgka_traits::agent_item_reply_target(&event.tags)
        } else {
            tag_value(&event.tags, EVENT_REF_TAG).map(ToOwned::to_owned)
        },
        media: None,
        reactions: TimelineReactionSummary::default(),
        edit: None,
        deleted: false,
        deletion_source: Default::default(),
        deleted_by_message_id_hex: None,
        invalidation_status: None,
        recipient_confirmed: false,
        deleted_peer_reaction: false,
        order_seq: cgka_traits::agent_events::agent_item_order_seq(event.kind, &event.tags),
    }
}

/// NIP-22 comments use `e` for their parent and `q` for body quotes.
/// Other custom kinds own their tags, so `e` is not MDK reply metadata.
/// Ordinary chat replies can still target a custom row — reply linkage is
/// derived from the replying event's own tags, not the target's.
fn timeline_row_from_custom_event(event: &RawAppEvent) -> TimelineRow {
    if is_nip22_comment(event.kind, &event.tags) {
        return TimelineRow {
            media: media_metadata(&event.tags),
            ..timeline_row_from_app_event(event)
        };
    }
    TimelineRow {
        reply_to_message_id_hex: None,
        ..timeline_row_from_app_event(event)
    }
}

/// The projected invalidation status for an invalidated event: the engine
/// invalidation reason (e.g. `LosingBranch`) when present, falling back to a
/// generic marker so the tombstone is always distinguishable from a delivered row.
fn invalidation_status(event: &RawAppEvent) -> String {
    event
        .invalidation_reason
        .clone()
        .filter(|reason| !reason.is_empty())
        .unwrap_or_else(|| "Invalidated".to_owned())
}

fn media_metadata(tags: &[Vec<String>]) -> Option<Value> {
    let imeta = tags
        .iter()
        .filter(|tag| tag.first().is_some_and(|name| name == "imeta"))
        .cloned()
        .collect::<Vec<_>>();
    (!imeta.is_empty()).then(|| json!({ "imeta": imeta }))
}

fn tag_value<'a>(tags: &'a [Vec<String>], name: &str) -> Option<&'a str> {
    tags.iter()
        .find(|tag| tag.first().is_some_and(|tag_name| tag_name == name))
        .and_then(|tag| tag.get(1))
        .map(String::as_str)
}

fn tag_values<'a>(tags: &'a [Vec<String>], name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    tags.iter()
        .filter(move |tag| tag.first().is_some_and(|tag_name| tag_name == name))
        .filter_map(|tag| tag.get(1).map(String::as_str))
}

fn raw_event_with_optional_tags_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<(RawAppEvent, Option<Vec<Vec<String>>>)> {
    let tags = decode_app_event_tags(row, 8)?;
    let event = RawAppEvent {
        group_id_hex: row.get(0)?,
        message_id_hex: row.get(1)?,
        source_message_id_hex: row.get(2)?,
        source_epoch: row
            .get::<_, Option<i64>>(3)?
            .and_then(|value| value.try_into().ok()),
        direction: row.get(4)?,
        sender: row.get(5)?,
        plaintext: row.get(6)?,
        kind: row.get::<_, i64>(7)?.try_into().unwrap_or_default(),
        tags: Vec::new(),
        recorded_at: row.get::<_, i64>(9)?.try_into().unwrap_or_default(),
        received_at: row.get::<_, i64>(10)?.try_into().unwrap_or_default(),
        invalidated: row.get::<_, i64>(11)? != 0,
        invalidation_reason: row.get(12)?,
        moderation_grant: row.get::<_, i64>(13)? != 0,
        insert_order: row.get(14)?,
    };
    Ok((event, tags))
}

fn raw_event_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawAppEvent> {
    let (mut event, tags) = raw_event_with_optional_tags_from_row(row)?;
    event.tags = tags.unwrap_or_default();
    Ok(event)
}

fn poll_response_candidate_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<PollResponseCandidate> {
    Ok(PollResponseCandidate {
        group_id_hex: row.get(0)?,
        message_id_hex: row.get(1)?,
        sender: row.get(2)?,
        tags: app_event_tags(row, 3)?,
        recorded_at: row.get::<_, i64>(4)?.try_into().unwrap_or_default(),
        plaintext: row.get(5)?,
    })
}

fn visible_timeline_record(
    conn: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
) -> StorageResult<Option<TimelineMessageRecord>> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let chain =
        crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, group_id_hex.as_ref())?;
    let group_clause =
        crate::app::reinit_lineage::group_in_clause("timeline.group_id_hex", chain.len());
    let mut values: Vec<rusqlite::types::Value> = chain
        .iter()
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    values.push(rusqlite::types::Value::Text(message_id_hex.to_owned()));
    let hop_order = crate::app::reinit_lineage::hop_order_desc_clause(
        &chain,
        "timeline.group_id_hex",
        &mut values,
    );
    conn.prepare_cached(&format!(
        "SELECT timeline.message_id_hex, timeline.source_message_id_hex, timeline.source_epoch,
                source.retention_seconds, source.retention_expires_at,
                timeline.direction, timeline.group_id_hex, timeline.sender,
                timeline.plaintext, timeline.kind, timeline.tags_json, timeline.timeline_at,
                timeline.received_at, timeline.reply_to_message_id_hex, timeline.media_json,
                timeline.reactions_json, timeline.deleted,
                timeline.deleted_by_message_id_hex, timeline.invalidation_status, timeline.edit_json, timeline.deletion_source, timeline.recipient_confirmed, timeline.timeline_order_seq,
            {AUTHENTICATED_TIMELINE_SYSTEM_SQL} AS authenticated_group_system,
            (SELECT local.client_token FROM local_message_submissions local WHERE local.group_id_hex=timeline.group_id_hex AND local.message_id_hex=timeline.message_id_hex) AS client_token,
                {TIMELINE_IMPORT_PROVENANCE_SQL},
                {TIMELINE_IMPORT_LABEL_SQL} AS imported_source_label
         FROM visible_message_timeline AS timeline
         LEFT JOIN app_events AS source
           ON source.group_id_hex = timeline.group_id_hex
          AND source.message_id_hex = timeline.message_id_hex
         LEFT JOIN app_event_imports AS imported
           ON imported.group_id_hex = timeline.group_id_hex
          AND imported.message_id_hex = timeline.message_id_hex
         WHERE {group_clause}
           AND timeline.message_id_hex = ?
         {hop_order}
         LIMIT 1"
    ))
    .storage()?
    .query_row(params_from_iter(values.iter()), timeline_record_from_row)
    .optional()
    .storage()
}

fn timeline_record_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TimelineMessageRecord> {
    let mut record = timeline_record_columns(row)?;
    record.agent_item = (record.kind == MARMOT_APP_EVENT_KIND_AGENT_ITEM && !record.deleted)
        .then(|| cgka_traits::AgentItem::from_tags(&record.tags).ok())
        .flatten();
    Ok(record)
}

fn timeline_record_columns(row: &rusqlite::Row<'_>) -> rusqlite::Result<TimelineMessageRecord> {
    let deleted = row.get::<_, bool>(16)?;
    Ok(TimelineMessageRecord {
        client_token: row.get("client_token")?,
        has_reports: false,
        group_system: crate::app::group_system::projected_group_system(
            row.get::<_, i64>(9)?.try_into().unwrap_or_default(),
            &row.get::<_, String>(8)?,
            row.get("authenticated_group_system")?,
            row.get::<_, bool>(16)?,
        ),
        poll: None,
        message_id_hex: row.get(0)?,
        source_message_id_hex: row.get(1)?,
        source_epoch: row
            .get::<_, Option<i64>>(2)?
            .and_then(|value| value.try_into().ok()),
        retention_seconds: row
            .get::<_, Option<i64>>(3)?
            .and_then(|value| value.try_into().ok()),
        retention_expires_at: row
            .get::<_, Option<i64>>(4)?
            .and_then(|value| value.try_into().ok()),
        direction: row.get(5)?,
        group_id_hex: row.get(6)?,
        sender: row.get(7)?,
        plaintext: row.get(8)?,
        kind: row.get::<_, i64>(9)?.try_into().unwrap_or_default(),
        // Mask at the read boundary, including pre-upgrade materialized rows.
        tags: if deleted {
            Vec::new()
        } else {
            tags_from_json(row.get::<_, String>(10)?).map_err(|err| {
                rusqlite::Error::FromSqlConversionFailure(
                    10,
                    rusqlite::types::Type::Text,
                    Box::new(err),
                )
            })?
        },
        timeline_at: row.get::<_, i64>(11)?.try_into().unwrap_or_default(),
        received_at: row.get::<_, i64>(12)?.try_into().unwrap_or_default(),
        reply_to_message_id_hex: row.get(13)?,
        reply_preview: None,
        thread: None,
        media: media_value_from_json(row.get::<_, Option<String>>(14)?),
        reactions: reaction_summary_from_json(row.get::<_, String>(15)?).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(
                15,
                rusqlite::types::Type::Text,
                Box::new(err),
            )
        })?,
        deleted,
        deleted_by_message_id_hex: row.get(17)?,
        deletion_source: DeletionSource::from_storage(&row.get::<_, String>("deletion_source")?),
        invalidation_status: row.get(18)?,
        recipient_confirmed: row.get("recipient_confirmed")?,
        timeline_order_seq: row
            .get::<_, i64>("timeline_order_seq")?
            .try_into()
            .unwrap_or_default(),
        lineage_hop_index: 0,
        agent_item: None,
        agent_item_first_event_missing: false,
        edit: row
            .get::<_, Option<String>>(19)?
            .map(|json| serde_json::from_str(&json))
            .transpose()
            .map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    19,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?,
        history_import_provenance: history_import_provenance_from_row(row)?,
        imported_from: row
            .get::<_, Option<Vec<u8>>>("imported_source_slot")?
            .map(|slot| -> rusqlite::Result<_> {
                Ok(HistoryImportSource::new(
                    &slot,
                    row.get("imported_source_label")?,
                ))
            })
            .transpose()?,
    })
}

/// Bound retained replacement history considered for one voter. This keeps a
/// member from making projection cost grow without limit while preserving
/// deterministic fallback through ordinary response deletion/retention.
const MAX_POLL_RESPONSES_PER_AUTHOR: usize = 64;

// Read the same second-tag revision as the wire parser. Bare responses and
// damaged tags rank as revision zero; the full parser still decides validity.
const POLL_REVISION_SQL: &str = "CASE WHEN json_valid(app_events.tags_json) THEN
    CASE WHEN app_events.tags_json ->> '$[1][0]' = ?1
          AND CAST(CAST(app_events.tags_json ->> '$[1][1]' AS INTEGER) AS TEXT)
              = app_events.tags_json ->> '$[1][1]'
    THEN MAX(0, CAST(app_events.tags_json ->> '$[1][1]' AS INTEGER)) ELSE 0 END
    ELSE 0 END";

/// Validate candidates before SQL selects a voter's effective response and
/// applies the cursor. Invalid newer responses fall back within the same
/// bounded history as tallies; a valid empty selection remains a withdrawal.
fn poll_votes_page(
    conn: &Connection,
    message: &TimelineMessageRecord,
    after: Option<(u64, String)>,
    limit: usize,
) -> StorageResult<PollVotePage> {
    if message.kind != MARMOT_APP_EVENT_KIND_POLL
        || message.deleted
        || message.invalidation_status.is_some()
    {
        return Ok(PollVotePage::default());
    }
    let event = MarmotAppEvent {
        id: message.message_id_hex.clone(),
        pubkey: message.sender.clone(),
        created_at: message.timeline_at,
        kind: message.kind,
        tags: message.tags.clone(),
        content: message.plaintext.clone(),
    };
    let Ok(definition) = parse_poll(&event) else {
        return Ok(PollVotePage::default());
    };
    let definition_json = serde_json::to_string(&definition)
        .map_err(|e| StorageError::Serialization(e.to_string()))?;
    // SQLite times are signed; an unsigned cursor beyond that range is past
    // every retained vote, just as the in-memory comparison was.
    if after.as_ref().is_some_and(|(at, _)| *at > i64::MAX as u64) {
        return Ok(PollVotePage::default());
    }
    let cursor_at = after.as_ref().map(|(at, _)| *at as i64);
    let cursor_voter = after.as_ref().map(|(_, voter)| voter.as_str());
    let chain =
        crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, &message.group_id_hex)?;
    let (group_clause, delete_clause) = if chain.len() <= 1 {
        (
            "edges.group_id_hex = ?".to_owned(),
            "delete_edges.group_id_hex = app_events.group_id_hex".to_owned(),
        )
    } else {
        let group_placeholders = in_placeholders(chain.len());
        (
            format!("edges.group_id_hex IN ({group_placeholders})"),
            format!("delete_edges.group_id_hex IN ({group_placeholders})"),
        )
    };
    let sql = format!(
        "WITH candidates AS MATERIALIZED (
            SELECT app_events.message_id_hex, app_events.sender, app_events.tags_json,
                   app_events.recorded_at, app_events.plaintext,
                   ROW_NUMBER() OVER (PARTITION BY app_events.sender
                       ORDER BY app_events.recorded_at DESC, {POLL_REVISION_SQL} DESC,
                                app_events.message_id_hex DESC) AS voter_rank
            FROM message_modifier_edges AS edges
            JOIN app_events ON app_events.group_id_hex = edges.group_id_hex
                AND app_events.message_id_hex = edges.modifier_message_id_hex
            WHERE {group_clause} AND edges.target_message_id_hex = ?
                AND edges.kind = {MARMOT_APP_EVENT_KIND_POLL_RESPONSE} AND app_events.invalidated = 0
                AND NOT EXISTS (
                    SELECT 1 FROM message_modifier_edges AS delete_edges
                    JOIN app_events AS delete_events ON delete_events.group_id_hex = delete_edges.group_id_hex
                        AND delete_events.message_id_hex = delete_edges.modifier_message_id_hex
                    WHERE {delete_clause}
                        AND delete_edges.kind = {MARMOT_APP_EVENT_KIND_DELETE}
                        AND delete_edges.target_message_id_hex = app_events.message_id_hex
                        AND delete_events.invalidated = 0
                        AND (delete_events.sender = app_events.sender OR delete_events.moderation_grant = 1)
                )
         ), validated AS MATERIALIZED (
            SELECT *, marmot_poll_selection(tags_json, recorded_at, plaintext, message_id_hex, sender, ?, ?, ?) AS selections
            FROM candidates WHERE voter_rank <= {MAX_POLL_RESPONSES_PER_AUTHOR}
         ), effective AS (
            SELECT *, MAX(0, recorded_at) AS voted_at,
                   ROW_NUMBER() OVER (PARTITION BY sender ORDER BY voter_rank) AS effective_rank
            FROM validated WHERE selections IS NOT NULL
         )
         SELECT sender, selections, voted_at FROM effective
         WHERE effective_rank = 1 AND json_array_length(selections) > 0
           AND (? IS NULL OR (voted_at, sender) > (?, ?))
         ORDER BY voted_at, sender LIMIT ?"
    );
    let cursor_at_val = cursor_at
        .map(rusqlite::types::Value::Integer)
        .unwrap_or(rusqlite::types::Value::Null);
    let cursor_voter_val = cursor_voter
        .map(|s| rusqlite::types::Value::Text(s.to_owned()))
        .unwrap_or(rusqlite::types::Value::Null);
    let mut values = Vec::new();
    values.push(rusqlite::types::Value::Text(POLL_REVISION_TAG.to_owned()));
    if chain.len() <= 1 {
        values.push(rusqlite::types::Value::Text(message.group_id_hex.clone()));
    } else {
        values.extend(chain.iter().cloned().map(rusqlite::types::Value::Text));
    }
    values.push(rusqlite::types::Value::Text(message.message_id_hex.clone()));
    if chain.len() > 1 {
        values.extend(chain.iter().cloned().map(rusqlite::types::Value::Text));
    }
    values.extend([
        rusqlite::types::Value::Text(definition_json),
        rusqlite::types::Value::Text(message.message_id_hex.clone()),
        rusqlite::types::Value::Integer(u64_to_i64(message.timeline_at)?),
        cursor_at_val.clone(),
        cursor_at_val,
        cursor_voter_val,
        rusqlite::types::Value::Integer((limit + 1) as i64),
    ]);
    let mut votes = conn
        .prepare_cached(&sql)
        .storage()?
        .query_map(params_from_iter(values.iter()), |row| {
            let selections: String = row.get(1)?;
            Ok(PollVote {
                voter: row.get(0)?,
                option_ids: serde_json::from_str(&selections).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?,
                voted_at: row.get::<_, i64>(2)?.try_into().unwrap_or_default(),
            })
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    let has_more_after = votes.len() > limit;
    votes.truncate(limit);
    Ok(PollVotePage {
        votes,
        has_more_after,
    })
}

/// Parse the visible polls in `messages` and resolve each voter's effective
/// response in descending `(recorded_at, revision, message_id_hex)` order.
/// Returns `(row index, definition, votes ordered by (voted_at, voter))`.
fn effective_poll_votes(
    conn: &Connection,
    messages: &[TimelineMessageRecord],
    voter: Option<&str>,
) -> StorageResult<Vec<(usize, PollDefinition, Vec<PollVote>)>> {
    let mut definitions = HashMap::new();
    let mut group_to_head = HashMap::<String, String>::new();
    let mut chain_polls = BTreeMap::<String, (Vec<String>, Vec<String>)>::new();
    for (index, message) in messages.iter().enumerate() {
        if message.kind != MARMOT_APP_EVENT_KIND_POLL
            || message.deleted
            || message.invalidation_status.is_some()
        {
            continue;
        }
        let event = MarmotAppEvent {
            id: message.message_id_hex.clone(),
            pubkey: message.sender.clone(),
            created_at: message.timeline_at,
            kind: message.kind,
            tags: message.tags.clone(),
            content: message.plaintext.clone(),
        };
        if let Ok(definition) = parse_poll(&event) {
            let head_hex = if let Some(head) = group_to_head.get(&message.group_id_hex) {
                head.clone()
            } else {
                let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(
                    conn,
                    &message.group_id_hex,
                )?;
                let head = chain
                    .last()
                    .cloned()
                    .unwrap_or_else(|| message.group_id_hex.clone());
                for hop in &chain {
                    group_to_head.insert(hop.clone(), head.clone());
                }
                chain_polls
                    .entry(head.clone())
                    .or_insert_with(|| (chain, Vec::new()));
                head
            };
            definitions.insert(
                (head_hex.clone(), message.message_id_hex.clone()),
                (index, definition, message.timeline_at),
            );
            if let Some((_, poll_ids)) = chain_polls.get_mut(&head_hex) {
                poll_ids.push(message.message_id_hex.clone());
            }
        }
    }
    if definitions.is_empty() {
        return Ok(Vec::new());
    }
    let mut responses = Vec::new();
    // Literal kinds keep one cached plan; see `app_events_targeting_message_tx`.
    let response_kind = u64_to_i64(MARMOT_APP_EVENT_KIND_POLL_RESPONSE)?;
    let delete_kind = u64_to_i64(MARMOT_APP_EVENT_KIND_DELETE)?;
    let voter_filter = if voter.is_some() {
        "AND app_events.sender = ?"
    } else {
        ""
    };
    for (_head_hex, (chain, mut poll_ids)) in chain_polls {
        poll_ids.sort();
        poll_ids.dedup();
        let (group_clause, delete_clause) = if chain.len() <= 1 {
            (
                "edges.group_id_hex = ?".to_owned(),
                "delete_edges.group_id_hex = app_events.group_id_hex".to_owned(),
            )
        } else {
            let group_placeholders = in_placeholders(chain.len());
            (
                format!("edges.group_id_hex IN ({group_placeholders})"),
                format!("delete_edges.group_id_hex IN ({group_placeholders})"),
            )
        };
        let extra_group_params = if chain.len() <= 1 { 1 } else { chain.len() * 2 };
        let chunk_limit = SQLITE_BIND_PARAMETER_CHUNK
            .saturating_sub(extra_group_params + 3)
            .max(1);
        for chunk in poll_ids.chunks(chunk_limit) {
            let placeholders = in_placeholders(chunk.len());
            let sql = format!(
                "SELECT group_id_hex, message_id_hex, sender, tags_json, recorded_at, plaintext
                 FROM (
                    SELECT app_events.*,
                           ROW_NUMBER() OVER (
                               PARTITION BY edges.target_message_id_hex, app_events.sender
                               ORDER BY app_events.recorded_at DESC, {POLL_REVISION_SQL} DESC,
                                        app_events.message_id_hex DESC
                           ) AS voter_rank
                    FROM message_modifier_edges AS edges
                    JOIN app_events
                      ON app_events.group_id_hex = edges.group_id_hex
                     AND app_events.message_id_hex = edges.modifier_message_id_hex
                    WHERE {group_clause}
                      AND edges.kind = {response_kind}
                      AND app_events.invalidated = 0
                      {voter_filter}
                      AND NOT EXISTS (
                          SELECT 1
                          FROM message_modifier_edges AS delete_edges
                          JOIN app_events AS delete_events
                            ON delete_events.group_id_hex = delete_edges.group_id_hex
                           AND delete_events.message_id_hex = delete_edges.modifier_message_id_hex
                          WHERE {delete_clause}
                            AND delete_edges.kind = {delete_kind}
                            AND delete_edges.target_message_id_hex = app_events.message_id_hex
                            AND delete_events.invalidated = 0
                            AND (
                                delete_events.sender = app_events.sender
                                OR delete_events.moderation_grant = 1
                            )
                      )
                      AND edges.target_message_id_hex IN ({placeholders})
                 )
                 WHERE voter_rank <= ?
                 ORDER BY voter_rank"
            );
            let mut values = Vec::<rusqlite::types::Value>::with_capacity(
                chunk.len() + extra_group_params + 2 + usize::from(voter.is_some()),
            );
            values.push(rusqlite::types::Value::Text(POLL_REVISION_TAG.to_owned()));
            values.extend(chain.iter().cloned().map(rusqlite::types::Value::Text));
            if let Some(voter) = voter {
                values.push(rusqlite::types::Value::Text(voter.to_owned()));
            }
            if chain.len() > 1 {
                values.extend(chain.iter().cloned().map(rusqlite::types::Value::Text));
            }
            values.extend(chunk.iter().cloned().map(rusqlite::types::Value::Text));
            values.push(rusqlite::types::Value::Integer(
                MAX_POLL_RESPONSES_PER_AUTHOR as i64,
            ));
            let mut stmt = conn.prepare_cached(&sql).storage()?;
            responses.extend(
                stmt.query_map(
                    params_from_iter(values.iter()),
                    poll_response_candidate_from_row,
                )
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?,
            );
        }
    }

    let mut effective = HashMap::new();
    for response in responses {
        let event = MarmotAppEvent {
            id: response.message_id_hex,
            pubkey: response.sender,
            created_at: response.recorded_at,
            kind: MARMOT_APP_EVENT_KIND_POLL_RESPONSE,
            tags: response.tags,
            content: response.plaintext,
        };
        let Ok((poll_id, selections)) = parse_poll_response(&event) else {
            continue;
        };
        let head_hex = group_to_head
            .get(&response.group_id_hex)
            .cloned()
            .unwrap_or(response.group_id_hex);
        let Some((_, poll, poll_created_at)) =
            definitions.get(&(head_hex.clone(), poll_id.clone()))
        else {
            continue;
        };
        if validate_poll_response(poll, *poll_created_at, response.recorded_at, &selections)
            .is_err()
        {
            continue;
        }
        effective
            .entry((head_hex, poll_id, event.pubkey))
            .or_insert((response.recorded_at, selections));
    }

    let mut effective_by_poll = HashMap::<(String, String), Vec<PollVote>>::new();
    for ((group, poll_id, voter), (voted_at, option_ids)) in effective {
        if option_ids.is_empty() {
            continue;
        }
        effective_by_poll
            .entry((group, poll_id))
            .or_default()
            .push(PollVote {
                voter,
                option_ids,
                voted_at,
            });
    }

    Ok(definitions
        .into_iter()
        .map(|(key, (index, definition, _))| {
            let mut votes = effective_by_poll.remove(&key).unwrap_or_default();
            votes.sort_by(|a, b| (a.voted_at, &a.voter).cmp(&(b.voted_at, &b.voter)));
            (index, definition, votes)
        })
        .collect())
}

fn hydrate_polls(conn: &Connection, messages: &mut [TimelineMessageRecord]) -> StorageResult<()> {
    let polls = effective_poll_votes(conn, messages, None)?;
    if polls.is_empty() {
        return Ok(());
    }
    let local_account_id_hex = conn
        .query_row_cached(
            "SELECT local_account_id_hex
             FROM account_state
             WHERE local_account_id_hex IS NOT NULL
             LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .storage()?;

    let now = unix_now_seconds();
    for (index, definition, votes) in polls {
        let mut counts = definition
            .options
            .iter()
            .map(|option| (option.id.clone(), 0_u64))
            .collect::<BTreeMap<_, _>>();
        let mut local_selection = Vec::new();
        let participants = votes.len() as u64;
        for vote in votes {
            for selection in &vote.option_ids {
                if let Some(count) = counts.get_mut(selection) {
                    *count = count.saturating_add(1);
                }
            }
            // The persisted account identity is authoritative across sibling
            // devices. `direction` is device-local delivery state and must not
            // become a second identity rule when the projection root is absent.
            let is_local = local_account_id_hex
                .as_deref()
                .is_some_and(|local| vote.voter.eq_ignore_ascii_case(local));
            if is_local {
                local_selection = vote.option_ids;
            }
        }
        let creator = messages[index].sender.clone();
        messages[index].poll = Some(PollProjection {
            question: definition.question,
            options: definition
                .options
                .into_iter()
                .map(|option| PollOptionResult {
                    votes: counts.get(&option.id).copied().unwrap_or_default(),
                    id: option.id,
                    label: option.label,
                })
                .collect(),
            poll_type: definition.poll_type,
            participants,
            local_selection,
            creator,
            ends_at: definition.ends_at,
            open: definition.ends_at.is_none_or(|deadline| now <= deadline),
        });
    }
    Ok(())
}

fn hydrate_timeline_presentation(
    conn: &Connection,
    messages: &mut [TimelineMessageRecord],
) -> StorageResult<()> {
    reports::hydrate(conn, messages)?;
    filter_blocked_reactions(conn, messages)?;
    hydrate_polls(conn, messages)?;
    for message in messages
        .iter_mut()
        .filter(|message| message.kind == MARMOT_APP_EVENT_KIND_AGENT_ITEM)
    {
        message.agent_item_first_event_missing = !conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM app_events
                 WHERE group_id_hex = ?1 AND message_id_hex = ?2)",
                params![message.group_id_hex, message.message_id_hex],
                |row| row.get::<_, bool>(0),
            )
            .storage()?;
        if message.agent_item_first_event_missing
            && let Some(source) =
                held_agent_item_source(conn, &message.group_id_hex, &message.message_id_hex)?
        {
            message.retention_seconds = source.retention_seconds;
            message.retention_expires_at = source.retention_expires_at;
            message.history_import_provenance = source.provenance;
            message.imported_from = source.imported_from;
        }
    }
    let mut legacy_roots = HashMap::new();
    for message in messages.iter_mut() {
        message.thread = threads::thread_ref(
            conn,
            &threads::ReadRow {
                group_id_hex: &message.group_id_hex,
                message_id_hex: &message.message_id_hex,
                kind: message.kind,
                tags: &message.tags,
                reply_to_message_id_hex: message.reply_to_message_id_hex.as_deref(),
                deleted: message.deleted,
            },
            &mut legacy_roots,
        )?;
    }
    let targets = messages
        .iter()
        .filter_map(|message| {
            message
                .reply_to_message_id_hex
                .as_ref()
                .map(|target| (message.group_id_hex.clone(), target.clone()))
        })
        .collect::<HashSet<_>>();
    if targets.is_empty() {
        return Ok(());
    }

    let previews = load_reply_previews(conn, targets, &mut legacy_roots)?;

    for message in messages {
        let Some(target) = message.reply_to_message_id_hex.as_ref() else {
            continue;
        };
        message.reply_preview = previews
            .get(&message.group_id_hex)
            .and_then(|group| group.get(target))
            .cloned();
    }
    Ok(())
}

struct HeldAgentItemSource {
    retention_seconds: Option<u64>,
    retention_expires_at: Option<u64>,
    provenance: Option<HistoryImportProvenance>,
    imported_from: Option<HistoryImportSource>,
}

/// A row built from an agent item's edits has the retention and import source
/// of the edit it was built from, chosen as the projection chose it: the first
/// event the row stands for has neither.
fn held_agent_item_source(
    conn: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
) -> StorageResult<Option<HeldAgentItemSource>> {
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, group_id_hex)?;
    let edits = app_events_targeting_message_chain_tx(
        conn,
        &chain,
        MARMOT_APP_EVENT_KIND_EDIT,
        message_id_hex,
    )?;
    let deleted = deleted_reaction_ids_for_target_chain_tx(conn, &chain, &edits)?;
    let Some(anchor) = edits::held_agent_item_anchor(message_id_hex, edits.iter(), &deleted) else {
        return Ok(None);
    };
    conn.query_row_cached(
        &format!(
            "SELECT source.retention_seconds, source.retention_expires_at,
                        {TIMELINE_IMPORT_PROVENANCE_SQL},
                        {TIMELINE_IMPORT_LABEL_SQL} AS imported_source_label
                 FROM app_events AS source
                 LEFT JOIN app_event_imports AS imported
                   ON imported.group_id_hex = source.group_id_hex
                  AND imported.message_id_hex = source.message_id_hex
                 WHERE source.group_id_hex = ?1 AND source.message_id_hex = ?2"
        ),
        params![&anchor.group_id_hex, anchor.message_id_hex],
        |row| {
            Ok(HeldAgentItemSource {
                retention_seconds: row
                    .get::<_, Option<i64>>(0)?
                    .and_then(|value| value.try_into().ok()),
                retention_expires_at: row
                    .get::<_, Option<i64>>(1)?
                    .and_then(|value| value.try_into().ok()),
                provenance: history_import_provenance_from_row(row)?,
                imported_from: row
                    .get::<_, Option<Vec<u8>>>("imported_source_slot")?
                    .map(|slot| -> rusqlite::Result<_> {
                        Ok(HistoryImportSource::new(
                            &slot,
                            row.get("imported_source_label")?,
                        ))
                    })
                    .transpose()?,
            })
        },
    )
    .optional()
    .storage()
}

fn filter_blocked_reactions(
    conn: &Connection,
    messages: &mut [TimelineMessageRecord],
) -> StorageResult<()> {
    if messages.iter().all(|message| {
        message.reactions.user_reactions.is_empty() && message.reactions.by_emoji.is_empty()
    }) {
        return Ok(());
    }
    let blocked = {
        let mut stmt = conn
            .prepare_cached("SELECT public_key FROM user_blocks")
            .storage()?;
        stmt.query_map([], |r| r.get::<_, String>(0))
            .storage()?
            .collect::<Result<HashSet<_>, _>>()
            .storage()?
    };
    if blocked.is_empty() {
        return Ok(());
    }
    for message in messages.iter_mut() {
        message
            .reactions
            .user_reactions
            .retain(|r| !blocked.contains(&r.sender));
        message.reactions.by_emoji.retain(|_, senders| {
            senders.retain(|s| !blocked.contains(s));
            !senders.is_empty()
        });
    }
    Ok(())
}

fn load_reply_previews(
    conn: &Connection,
    targets: HashSet<(String, String)>,
    legacy_roots: &mut threads::ThreadRootCache,
) -> StorageResult<HashMap<String, HashMap<String, TimelineReplyPreview>>> {
    let mut targets_by_group = BTreeMap::<String, Vec<String>>::new();
    for (group_id_hex, message_id_hex) in targets {
        targets_by_group
            .entry(group_id_hex)
            .or_default()
            .push(message_id_hex);
    }

    let mut previews = HashMap::<String, HashMap<String, TimelineReplyPreview>>::new();
    for (group_id_hex, mut message_ids) in targets_by_group {
        let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, &group_id_hex)?;
        let group_predicate =
            crate::app::reinit_lineage::group_in_clause("timeline.group_id_hex", chain.len());
        let chunk_limit = SQLITE_BIND_PARAMETER_CHUNK
            .saturating_sub(chain.len())
            .max(1);
        let group_previews = previews.entry(group_id_hex.clone()).or_default();
        message_ids.sort();
        message_ids.dedup();
        for chunk in message_ids.chunks(chunk_limit) {
            let placeholders = in_placeholders(chunk.len());
            let sql = format!(
                "SELECT timeline.message_id_hex, timeline.sender, timeline.plaintext, timeline.kind,
                        timeline.tags_json, timeline.media_json, timeline.deleted, timeline.source_epoch,
                        timeline.invalidation_status, timeline.deletion_source, timeline.reply_to_message_id_hex,
                        source.retention_seconds, source.retention_expires_at, source.message_id_hex IS NULL,
                        timeline.group_id_hex
                 FROM visible_message_timeline AS timeline
                 LEFT JOIN app_events AS source
                   ON source.group_id_hex = timeline.group_id_hex
                  AND source.message_id_hex = timeline.message_id_hex
                 WHERE {group_predicate} AND timeline.message_id_hex IN ({placeholders})"
            );
            let mut params =
                Vec::<rusqlite::types::Value>::with_capacity(chain.len() + chunk.len());
            params.extend(chain.iter().cloned().map(rusqlite::types::Value::Text));
            params.extend(chunk.iter().cloned().map(rusqlite::types::Value::Text));
            let mut stmt = conn.prepare_cached(&sql).storage()?;
            let rows = stmt
                .query_map(params_from_iter(params.iter()), |row| {
                    Ok((
                        reply_preview_from_row(row)?,
                        row.get::<_, bool>(13)?,
                        row.get::<_, String>(14)?,
                    ))
                })
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?;
            for (mut preview, source_missing, origin_group_id_hex) in rows {
                if source_missing
                    && preview.kind == MARMOT_APP_EVENT_KIND_AGENT_ITEM
                    && let Some(source) =
                        held_agent_item_source(conn, &origin_group_id_hex, &preview.message_id_hex)?
                {
                    preview.retention_seconds = source.retention_seconds;
                    preview.retention_expires_at = source.retention_expires_at;
                }
                preview.thread = threads::thread_ref(
                    conn,
                    &threads::ReadRow {
                        group_id_hex: &origin_group_id_hex,
                        message_id_hex: &preview.message_id_hex,
                        kind: preview.kind,
                        tags: &preview.tags,
                        reply_to_message_id_hex: preview.reply_to_message_id_hex.as_deref(),
                        deleted: preview.deleted,
                    },
                    legacy_roots,
                )?;
                group_previews.insert(preview.message_id_hex.clone(), preview);
            }
        }
    }
    Ok(previews)
}

fn reply_preview_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TimelineReplyPreview> {
    Ok(TimelineReplyPreview {
        message_id_hex: row.get(0)?,
        reply_to_message_id_hex: row.get(10)?,
        sender: row.get(1)?,
        plaintext: row.get(2)?,
        kind: row.get::<_, i64>(3)?.try_into().unwrap_or_default(),
        tags: if row.get::<_, i64>(6)? != 0 {
            Vec::new()
        } else {
            serde_json::from_str(&row.get::<_, String>(4)?).map_err(|err| {
                rusqlite::Error::FromSqlConversionFailure(
                    4,
                    rusqlite::types::Type::Text,
                    Box::new(err),
                )
            })?
        },
        media: media_value_from_json(row.get::<_, Option<String>>(5)?),
        deleted: row.get::<_, i64>(6)? != 0,
        source_epoch: row
            .get::<_, Option<i64>>(7)?
            .and_then(|value| value.try_into().ok()),
        retention_seconds: row
            .get::<_, Option<i64>>(11)?
            .and_then(|value| value.try_into().ok()),
        retention_expires_at: row
            .get::<_, Option<i64>>(12)?
            .and_then(|value| value.try_into().ok()),
        invalidation_status: row.get(8)?,
        deletion_source: DeletionSource::from_storage(&row.get::<_, String>(9)?),
        thread: None,
    })
}

fn tags_json(tags: &[Vec<String>]) -> StorageResult<String> {
    serde_json::to_string(tags).map_err(|err| StorageError::Serialization(err.to_string()))
}

/// Decode a stored `app_events.tags_json`, or `None` when it is not a tag
/// array. Every writer serializes a typed tag list, so `None` is on-disk damage.
fn decode_app_event_tags(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<Option<Vec<Vec<String>>>> {
    Ok(match row.get_ref(index)? {
        ValueRef::Text(json) | ValueRef::Blob(json) => serde_json::from_slice(json).ok(),
        ValueRef::Null | ValueRef::Integer(_) | ValueRef::Real(_) => None,
    })
}

/// Readers of `app_events.tags_json` treat a damaged one as no tags, as the
/// group rebuild always has (mdk#1043): the row keeps its kind and content but
/// names no target, media or poll, so whatever its tags would have driven skips
/// it rather than guess. Failing instead would let one damaged row block its
/// group's rebuild, withdrawals, terminal sweep, retention erasure, history
/// export and message reads.
pub(crate) fn app_event_tags(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<Vec<Vec<String>>> {
    Ok(decode_app_event_tags(row, index)?.unwrap_or_default())
}

fn optional_value_json(value: &Option<Value>) -> StorageResult<Option<String>> {
    value
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|err| StorageError::Serialization(err.to_string()))
}

/// Decode a stored media container leniently. The projection only ever writes
/// valid JSON here, so a column that no longer parses is corruption; instead of
/// failing the whole page or reply query, preserve the raw text as a JSON
/// string so the app-layer attachment projection reports one undecodable
/// attachment while the message text and every other row stay readable
/// (mdk#1787).
fn media_value_from_json(value: Option<String>) -> Option<Value> {
    value.map(|text| serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

fn reaction_summary_json(summary: &TimelineReactionSummary) -> StorageResult<String> {
    serde_json::to_string(summary).map_err(|err| StorageError::Serialization(err.to_string()))
}

fn reaction_summary_from_json(json: String) -> Result<TimelineReactionSummary, serde_json::Error> {
    serde_json::from_str(&json)
}

#[cfg(test)]
mod damaged_tag_tests;
#[cfg(test)]
mod tests;
