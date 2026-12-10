//! Timeline reaction, reply-preview, message-record, page, and
//! subscription-update FFI conversions.

use marmot_app::{
    AppGroupSystemEvent, AppProjectionUpdate, RuntimeProjectionUpdate,
    RuntimeTimelineMessageUpdate, TimelineMessageChange, TimelineMessageRecord, TimelinePage,
    TimelineReactionSummary, TimelineRemoveReason, TimelineReplyPreview, TimelineThreadRef,
    TimelineUpdateTrigger, TimelineUserReaction,
};

use super::chat_list::{ChatListRowFfi, ChatListUpdateTriggerFfi};
use super::common::{MessageTagFfi, markdown_content_tokens, message_tags_ffi};
use super::media::{MediaAttachmentOutcomeFfi, timeline_media_outcomes_ffi};
use crate::conversions::{HistoryImportSourceFfi, StickerRefFfi};
use crate::markdown::MarkdownDocumentFfi;

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PollTypeFfi {
    SingleChoice,
    MultipleChoice,
}

impl From<marmot_app::PollType> for PollTypeFfi {
    fn from(value: marmot_app::PollType) -> Self {
        match value {
            marmot_app::PollType::SingleChoice => Self::SingleChoice,
            marmot_app::PollType::MultipleChoice => Self::MultipleChoice,
        }
    }
}

impl From<PollTypeFfi> for marmot_app::PollType {
    fn from(value: PollTypeFfi) -> Self {
        match value {
            PollTypeFfi::SingleChoice => Self::SingleChoice,
            PollTypeFfi::MultipleChoice => Self::MultipleChoice,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct PollOptionResultFfi {
    pub id: String,
    pub label: String,
    pub votes: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct PollProjectionFfi {
    pub question: String,
    pub options: Vec<PollOptionResultFfi>,
    pub poll_type: PollTypeFfi,
    pub participants: u64,
    pub local_selection: Vec<String>,
    pub creator: String,
    pub ends_at: Option<u64>,
    pub open: bool,
}

/// One voter's effective (latest valid) poll selection; the list sums to the
/// row's `PollProjectionFfi` tally.
#[derive(Clone, Debug, uniffi::Record)]
pub struct PollVoteFfi {
    pub voter_account_id_hex: String,
    pub option_ids: Vec<String>,
    /// Authenticated time of the effective response.
    pub voted_at: u64,
}

impl From<marmot_app::PollVote> for PollVoteFfi {
    fn from(value: marmot_app::PollVote) -> Self {
        Self {
            voter_account_id_hex: value.voter,
            option_ids: value.option_ids,
            voted_at: value.voted_at,
        }
    }
}

/// One page of poll votes ordered by `(voted_at, voter_account_id_hex)`.
#[derive(Clone, Debug, uniffi::Record)]
pub struct PollVotePageFfi {
    pub votes: Vec<PollVoteFfi>,
    /// More votes follow; pass the last vote's `voted_at` and
    /// `voter_account_id_hex` as the next cursor.
    pub has_more_after: bool,
}

impl From<marmot_app::PollVotePage> for PollVotePageFfi {
    fn from(value: marmot_app::PollVotePage) -> Self {
        Self {
            votes: value.votes.into_iter().map(Into::into).collect(),
            has_more_after: value.has_more_after,
        }
    }
}

impl From<marmot_app::PollProjection> for PollProjectionFfi {
    fn from(value: marmot_app::PollProjection) -> Self {
        Self {
            question: value.question,
            options: value
                .options
                .into_iter()
                .map(|option| PollOptionResultFfi {
                    id: option.id,
                    label: option.label,
                    votes: option.votes,
                })
                .collect(),
            poll_type: value.poll_type.into(),
            participants: value.participants,
            local_selection: value.local_selection,
            creator: value.creator,
            ends_at: value.ends_at,
            open: value.open,
        }
    }
}

/// Accepted deletion origin; consult only when `deleted` is true.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, uniffi::Enum)]
pub enum DeletionSourceFfi {
    #[default]
    Unknown,
    Author,
    Admin,
}
impl From<marmot_app::DeletionSource> for DeletionSourceFfi {
    fn from(value: marmot_app::DeletionSource) -> Self {
        match value {
            marmot_app::DeletionSource::Unknown => Self::Unknown,
            marmot_app::DeletionSource::Author => Self::Author,
            marmot_app::DeletionSource::Admin => Self::Admin,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct TimelineReactionEmojiFfi {
    pub emoji: String,
    /// Number of distinct senders that reacted with this emoji
    /// (`== senders.len()`), surfaced so clients render the tally without
    /// counting. This is the authenticated reaction count only; clients overlay
    /// their own optimistic react/unreact and "did I react" state on top.
    pub count: u32,
    pub senders: Vec<String>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct TimelineUserReactionFfi {
    pub reaction_message_id_hex: String,
    pub target_message_id_hex: String,
    pub sender: String,
    pub emoji: String,
    pub reacted_at: u64,
}

impl From<TimelineUserReaction> for TimelineUserReactionFfi {
    fn from(value: TimelineUserReaction) -> Self {
        Self {
            reaction_message_id_hex: value.reaction_message_id_hex,
            target_message_id_hex: value.target_message_id_hex,
            sender: value.sender,
            emoji: value.emoji,
            reacted_at: value.reacted_at,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct TimelineReactionSummaryFfi {
    /// Reaction tallies pre-sorted by `count` descending, ties broken by `emoji`
    /// ascending, so clients render a stable tally without re-sorting.
    pub by_emoji: Vec<TimelineReactionEmojiFfi>,
    pub user_reactions: Vec<TimelineUserReactionFfi>,
}

impl From<TimelineReactionSummary> for TimelineReactionSummaryFfi {
    fn from(value: TimelineReactionSummary) -> Self {
        let mut by_emoji = value
            .by_emoji
            .into_iter()
            .map(|(emoji, senders)| TimelineReactionEmojiFfi {
                count: senders.len().try_into().unwrap_or(u32::MAX),
                emoji,
                senders,
            })
            .collect::<Vec<_>>();
        by_emoji.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.emoji.cmp(&b.emoji)));
        Self {
            by_emoji,
            user_reactions: value.user_reactions.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Debug, Default, uniffi::Record)]
pub struct TimelineMessageQueryFfi {
    pub group_id_hex: Option<String>,
    pub search: Option<String>,
    pub sender: Option<String>,
    pub since: Option<u64>,
    pub until: Option<u64>,
    /// 0 Any, 1 Image, 2 Video, 3 Audio, 4 File, 5 Attachment.
    #[uniffi(default = 0)]
    pub attachment_type: u32,
    #[uniffi(default = false)]
    pub search_wall_clock: bool,
    pub cursor_group_id: Option<String>,
    pub before: Option<u64>,
    pub before_message_id: Option<String>,
    pub after: Option<u64>,
    pub after_message_id: Option<String>,
    pub limit: Option<u32>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct TimelineReplyPreviewFfi {
    pub message_id_hex: String,
    /// The previewed message's own reply target, as on its timeline row.
    pub reply_to_message_id_hex: Option<String>,
    pub sender: String,
    pub plaintext: String,
    pub content_tokens: MarkdownDocumentFfi,
    pub kind: u64,
    pub sticker: Option<StickerRefFfi>,
    pub media_json: Option<String>,
    /// Ordered per-attachment outcomes for the previewed message, built from
    /// its `imeta` tags + its own `source_epoch` with the same parser and error
    /// mapping as `list_media` and `parse_media_imeta_tag`. An `Accepted`
    /// entry is downloadable; a `Rejected` entry keeps its position and carries
    /// a typed reason so the preview can show a placeholder. Empty when the
    /// previewed message has no media.
    pub media: Vec<MediaAttachmentOutcomeFfi>,
    pub deleted: bool,
    pub deletion_source: DeletionSourceFfi,
    /// Convergence invalidation reason for the previewed message. The content
    /// fields are intentionally preserved so the application controls display.
    pub invalidation_status: Option<String>,
    /// Where the previewed message sits in a NIP-22 thread.
    pub thread: Option<TimelineThreadRefFfi>,
    pub retention_seconds: Option<u64>,
    pub retention_expires_at: Option<u64>,
}

/// A row's place in a NIP-22 thread: set for every thread message (kind
/// 1111), and for a chat, sticker, poll or agent item (kind 1201) that joined
/// a thread. A client without a thread view ignores it and quotes
/// `reply_to_message_id_hex`.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct TimelineThreadRefFfi {
    /// The message the thread hangs from.
    pub root_message_id_hex: String,
    /// The message this one answers; the root for a top-level thread message.
    pub parent_message_id_hex: String,
}

impl From<TimelineThreadRef> for TimelineThreadRefFfi {
    fn from(value: TimelineThreadRef) -> Self {
        Self {
            root_message_id_hex: value.root_message_id_hex,
            parent_message_id_hex: value.parent_message_id_hex,
        }
    }
}

impl From<TimelineReplyPreview> for TimelineReplyPreviewFfi {
    fn from(value: TimelineReplyPreview) -> Self {
        let content_tokens = markdown_content_tokens(value.kind, &value.tags, &value.plaintext);
        let media = timeline_media_outcomes_ffi(&value.media, value.source_epoch);
        let sticker = super::sticker::presented_sticker_ref(value.kind, &value.tags, value.deleted);
        Self {
            message_id_hex: value.message_id_hex,
            reply_to_message_id_hex: value.reply_to_message_id_hex,
            sender: value.sender,
            plaintext: value.plaintext,
            content_tokens,
            kind: value.kind,
            sticker,
            media_json: value.media.map(|media| media.to_string()),
            media,
            deleted: value.deleted,
            deletion_source: value.deletion_source.into(),
            invalidation_status: value.invalidation_status,
            retention_seconds: value.retention_seconds,
            retention_expires_at: value.retention_expires_at,
            thread: value.thread.map(Into::into),
        }
    }
}

/// Claims in member-authored rows are not authenticated group-state changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum GroupSystemEventProvenanceFfi {
    AuthenticatedGroupState,
    MemberAuthored,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupSystemEventFfi {
    pub provenance: GroupSystemEventProvenanceFfi,
    /// MDK-prepared labels on chat previews; clients own localized wording.
    pub actor_display_name: Option<String>,
    pub subject_display_name: Option<String>,
    pub system_type: String,
    /// Human-readable fallback from the row content. Prefer rendering from
    /// `system_type` plus the structured fields so clients can localize and
    /// render the local account as "you".
    pub text: String,
    pub actor_account_id_hex: Option<String>,
    pub subject_account_id_hex: Option<String>,
    pub name: Option<String>,
    pub old_name: Option<String>,
    /// Previous disappearing-message retention in seconds; `0` means off.
    pub old_retention_seconds: Option<u64>,
    /// New disappearing-message retention in seconds; `0` means off.
    pub new_retention_seconds: Option<u64>,
}

impl From<marmot_app::GroupSystemEventProvenance> for GroupSystemEventProvenanceFfi {
    fn from(value: marmot_app::GroupSystemEventProvenance) -> Self {
        match value {
            marmot_app::GroupSystemEventProvenance::AuthenticatedGroupState => {
                Self::AuthenticatedGroupState
            }
            marmot_app::GroupSystemEventProvenance::MemberAuthored => Self::MemberAuthored,
        }
    }
}
impl From<AppGroupSystemEvent> for GroupSystemEventFfi {
    fn from(mut value: AppGroupSystemEvent) -> Self {
        if value.provenance == marmot_app::GroupSystemEventProvenance::MemberAuthored {
            value.actor_account_id_hex = None;
            value.subject_account_id_hex = None;
            value.actor_display_name = None;
            value.subject_display_name = None;
        }
        Self {
            provenance: value.provenance.into(),
            actor_display_name: value.actor_display_name,
            subject_display_name: value.subject_display_name,
            system_type: value.system_type,
            text: value.text,
            actor_account_id_hex: value.actor_account_id_hex,
            subject_account_id_hex: value.subject_account_id_hex,
            name: value.name,
            old_name: value.old_name,
            old_retention_seconds: value.old_retention_seconds,
            new_retention_seconds: value.new_retention_seconds,
        }
    }
}

/// An agent item's state (kind 1201).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AgentItemStateFfi {
    Running,
    Waiting,
    Done,
    Failed,
    Declined,
    Cancelled,
}

impl From<cgka_traits::AgentItemState> for AgentItemStateFfi {
    fn from(value: cgka_traits::AgentItemState) -> Self {
        use cgka_traits::AgentItemState;
        match value {
            AgentItemState::Running => Self::Running,
            AgentItemState::Waiting => Self::Waiting,
            AgentItemState::Done => Self::Done,
            AgentItemState::Failed => Self::Failed,
            AgentItemState::Declined => Self::Declined,
            AgentItemState::Cancelled => Self::Cancelled,
        }
    }
}

/// The latest version of an agent item (kind 1201) on its timeline row: the
/// highest `v` MDK holds, from the item's first event or a later edit. The
/// row's `plaintext` is the item's plain rendering and its `tags` are that
/// version's tags, including the ones MDK passes on unread (`native`,
/// `left_out`, `cut`). Render the item from `item_type` and `fields_json`.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct AgentItemFfi {
    /// The item's version, from 1.
    pub version: u64,
    pub state: AgentItemStateFfi,
    /// A few words: "Allow this command?".
    pub title: String,
    /// The harness's name, such as `codex`.
    pub harness: String,
    /// The harness's own id for the item.
    pub item_id: String,
    /// This version's place among its session's events. The row is ordered by
    /// the first event's.
    pub seq: u64,
    /// `turn`, `message`, `reasoning`, `tool`, `approval`, `question`, `plan`,
    /// `task`, `notice`, `error` or `session`.
    pub item_type: String,
    /// The item type and its own fields, as JSON: `{"type": ..., "body": ...}`.
    pub fields_json: String,
    pub session: Option<String>,
    pub turn: Option<String>,
    /// On a turn: the chat message that started it.
    pub started_by_message_id_hex: Option<String>,
    /// The answers and controls (kind 1202) whose effect this version shows.
    /// A pressed answer stays pending until an item's version settles it.
    pub settles: Vec<String>,
    /// Whether this version alerts: an approval or a question while it is
    /// waiting, or a turn that ended failed.
    pub alerts: bool,
}

/// Names the type, state and version, and nothing the harness said.
impl std::fmt::Debug for AgentItemFfi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentItemFfi")
            .field("version", &self.version)
            .field("state", &self.state)
            .field("item_type", &self.item_type)
            .finish_non_exhaustive()
    }
}

impl From<cgka_traits::AgentItem> for AgentItemFfi {
    fn from(value: cgka_traits::AgentItem) -> Self {
        let alerts = value.alerts();
        Self {
            version: value.version,
            state: value.state.into(),
            title: value.title,
            harness: value.harness,
            item_id: value.item_id,
            seq: value.seq,
            item_type: value.item_type,
            fields_json: value.fields_json,
            session: value.session,
            turn: value.turn,
            started_by_message_id_hex: value.started_by_message_id_hex,
            settles: value.settles,
            alerts,
        }
    }
}

#[derive(Clone, uniffi::Record)]
pub struct TimelineMessageRecordFfi {
    /// Opaque local submission token; absent for remote or legacy messages.
    pub client_token: Option<String>,
    pub has_reports: bool,
    /// Structured kind-1068 poll projection; absent for non-polls or invalid polls.
    pub poll: Option<PollProjectionFfi>,
    pub message_id_hex: String,
    /// Delivery marker for own (`direction == "sent"`) messages. An own send
    /// commits and projects locally *before* it publishes, so a message that
    /// was committed but not yet delivered (e.g. sent offline / relay
    /// unreachable) carries `None` here — render it as pending/failed unless
    /// `recipient_confirmed` is set. On
    /// delivery/convergence the same row is upserted with `Some(..)` (the
    /// published source event id), so flip the UI to delivered once this
    /// becomes non-null. To re-drive delivery of a stuck pending message
    /// without minting a duplicate, call `retry_group_convergence` rather than
    /// re-sending the text. For received messages this is the originating event
    /// id and is always `Some(..)`.
    pub source_message_id_hex: Option<String>,
    /// Authenticated MLS source epoch used to resolve this message's pinned
    /// retention and encrypted-media decisions.
    pub source_epoch: Option<u64>,
    /// `None` means no recoverable source-epoch decision (legacy/safe retain).
    /// `Some(0)` means retention was explicitly disabled for this message.
    pub retention_seconds: Option<u64>,
    /// Exact pinned expiration timestamp. A positive retention duration can
    /// still have no finite expiry when timestamp addition overflowed.
    pub retention_expires_at: Option<u64>,
    pub direction: String,
    pub group_id_hex: String,
    pub sender: String,
    pub plaintext: String,
    pub content_tokens: MarkdownDocumentFfi,
    pub kind: u64,
    pub tags: Vec<MessageTagFfi>,
    pub sticker: Option<StickerRefFfi>,
    /// Authenticated inner app-event time, or observation time for synthesized
    /// rows without an inner timestamp.
    pub timeline_at: u64,
    /// Local wall-clock time when this device observed or created the row.
    pub received_at: u64,
    /// What a client without a thread view quotes: the inline-reply target,
    /// a thread message's parent, or an agent item's `started_by`, else its
    /// thread parent.
    pub reply_to_message_id_hex: Option<String>,
    pub reply_preview: Option<TimelineReplyPreviewFfi>,
    /// Where this row sits in a NIP-22 thread; `None` outside threads.
    pub thread: Option<TimelineThreadRefFfi>,
    pub media_json: Option<String>,
    /// Ordered per-attachment outcomes for this message, built from its `imeta`
    /// tags + its own `source_epoch` with the same parser and error mapping as
    /// `list_media` and `parse_media_imeta_tag` (a `list_media` record and an
    /// `Accepted` outcome here share their `attachment_index` and resolve
    /// identically). Empty when the message has no media. A malformed or
    /// unsupported `imeta` attachment is a `Rejected` outcome at its position
    /// with a typed `rejection.kind` (mdk#1787): render a placeholder for it;
    /// the message text and its valid sibling attachments are unaffected.
    pub media: Vec<MediaAttachmentOutcomeFfi>,
    /// Parsed view of kind-1210 group system rows. `None` for chat, reactions,
    /// and malformed/free-text kind-1210 assertions.
    pub group_system: Option<GroupSystemEventFfi>,
    /// The latest version of an agent item (kind 1201). `None` for every other
    /// kind; a kind-1201 row with `None` here is an item MDK cannot read, such
    /// as the old shape an outdated connector sends: render it as an
    /// unreadable agent item.
    pub agent_item: Option<AgentItemFfi>,
    /// True for an agent item whose first event this device does not hold,
    /// such as one that began before this member joined: the row is the
    /// first edit of it this device received, at that edit's place, showing
    /// the latest version. Say
    /// the item started earlier. False once the first event arrives.
    pub agent_item_first_event_missing: bool,
    pub reactions: TimelineReactionSummaryFfi,
    pub edit: Option<TimelineEditSummaryFfi>,
    pub deleted: bool,
    pub deletion_source: DeletionSourceFfi,
    pub deleted_by_message_id_hex: Option<String>,
    /// Set when convergence invalidated this message (it landed on a losing
    /// branch). The message is kept as a "did not reach the group" tombstone
    /// instead of disappearing; the value is the engine invalidation reason
    /// (e.g. `LosingBranch`). `None` for delivered messages.
    pub invalidation_status: Option<String>,
    /// True when a peer reacted to this own send after it failed with no relay
    /// acceptance on record: the reaction proves that peer received it
    /// (mdk#1291). It stays true if retention later prunes that reaction.
    /// Render it as delivered. `source_message_id_hex` stays `None` for such a
    /// row, because the reaction does not say which published event carried
    /// the message, and `invalidation_status` is `None`. A change arrives with
    /// the `DeliveryOrSendStateChanged` trigger. Always `false` for received
    /// and system rows.
    pub recipient_confirmed: bool,
    /// The device this row came from in a chat history it sent; `None` for
    /// a row that arrived live. Draw "Imported from <device>" where rows
    /// change from imported to live.
    pub imported_from: Option<HistoryImportSourceFfi>,
    /// Complete typed source; None for live rows. The legacy imported_from
    /// field remains sibling-only, so None there alone does not mean live.
    pub history_import_provenance: Option<super::HistoryImportProvenanceFfi>,
}

impl std::fmt::Debug for TimelineMessageRecordFfi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TimelineMessageRecordFfi")
            .field("has_client_token", &self.client_token.is_some())
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl From<TimelineMessageRecord> for TimelineMessageRecordFfi {
    fn from(value: TimelineMessageRecord) -> Self {
        let content_tokens = markdown_content_tokens(value.kind, &value.tags, &value.plaintext);
        let group_system = value.group_system;
        let media = timeline_media_outcomes_ffi(&value.media, value.source_epoch);
        let sticker = super::sticker::presented_sticker_ref(value.kind, &value.tags, value.deleted);
        Self {
            client_token: value.client_token,
            has_reports: value.has_reports,
            poll: value.poll.map(Into::into),
            message_id_hex: value.message_id_hex,
            source_message_id_hex: value.source_message_id_hex,
            source_epoch: value.source_epoch,
            retention_seconds: value.retention_seconds,
            retention_expires_at: value.retention_expires_at,
            direction: value.direction,
            group_id_hex: value.group_id_hex,
            sender: value.sender,
            plaintext: value.plaintext,
            content_tokens,
            kind: value.kind,
            tags: message_tags_ffi(value.tags),
            sticker,
            timeline_at: value.timeline_at,
            received_at: value.received_at,
            reply_to_message_id_hex: value.reply_to_message_id_hex,
            reply_preview: value.reply_preview.map(Into::into),
            thread: value.thread.map(Into::into),
            media_json: value.media.map(|media| media.to_string()),
            media,
            group_system: group_system.map(Into::into),
            agent_item: value.agent_item.map(Into::into),
            agent_item_first_event_missing: value.agent_item_first_event_missing,
            reactions: value.reactions.into(),
            edit: value.edit.map(Into::into),
            deleted: value.deleted,
            deletion_source: value.deletion_source.into(),
            deleted_by_message_id_hex: value.deleted_by_message_id_hex,
            invalidation_status: value.invalidation_status,
            recipient_confirmed: value.recipient_confirmed,
            imported_from: value.imported_from.map(Into::into),
            history_import_provenance: value.history_import_provenance.map(Into::into),
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct TimelinePageFfi {
    pub messages: Vec<TimelineMessageRecordFfi>,
    pub has_more_before: bool,
    pub has_more_after: bool,
}

impl From<TimelinePage> for TimelinePageFfi {
    fn from(value: TimelinePage) -> Self {
        Self {
            messages: value.messages.into_iter().map(Into::into).collect(),
            has_more_before: value.has_more_before,
            has_more_after: value.has_more_after,
        }
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "UniFFI enums cross the FFI by value; boxing changes the binding shape"
)]
#[derive(Clone, Debug, uniffi::Enum)]
pub enum TimelineMessageChangeFfi {
    Upsert {
        trigger: TimelineUpdateTriggerFfi,
        message: TimelineMessageRecordFfi,
    },
    Remove {
        message_id_hex: String,
        reason: TimelineRemoveReasonFfi,
    },
}

impl From<TimelineMessageChange> for TimelineMessageChangeFfi {
    fn from(value: TimelineMessageChange) -> Self {
        match value {
            TimelineMessageChange::Upsert { trigger, message } => Self::Upsert {
                trigger: trigger.into(),
                message: (*message).into(),
            },
            TimelineMessageChange::Remove {
                message_id_hex,
                reason,
            } => Self::Remove {
                message_id_hex,
                reason: reason.into(),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum TimelineUpdateTriggerFfi {
    NewMessage,
    MessageEditedOrReprojected,
    ReactionAdded,
    ReactionRemoved,
    MessageDeleted,
    ReplyPreviewChanged,
    /// An agent item's row was added; its later versions arrive as
    /// `MessageEditedOrReprojected`.
    AgentItem,
    GroupSystem,
    CustomEvent,
    DeliveryOrSendStateChanged,
    ReceiptChanged,
    SnapshotRefresh,
}

impl From<TimelineUpdateTrigger> for TimelineUpdateTriggerFfi {
    fn from(value: TimelineUpdateTrigger) -> Self {
        match value {
            TimelineUpdateTrigger::NewMessage => Self::NewMessage,
            TimelineUpdateTrigger::MessageEditedOrReprojected => Self::MessageEditedOrReprojected,
            TimelineUpdateTrigger::ReactionAdded => Self::ReactionAdded,
            TimelineUpdateTrigger::ReactionRemoved => Self::ReactionRemoved,
            TimelineUpdateTrigger::MessageDeleted => Self::MessageDeleted,
            TimelineUpdateTrigger::ReplyPreviewChanged => Self::ReplyPreviewChanged,
            TimelineUpdateTrigger::AgentItem => Self::AgentItem,
            TimelineUpdateTrigger::GroupSystem => Self::GroupSystem,
            TimelineUpdateTrigger::CustomEvent => Self::CustomEvent,
            TimelineUpdateTrigger::DeliveryOrSendStateChanged => Self::DeliveryOrSendStateChanged,
            TimelineUpdateTrigger::ReceiptChanged => Self::ReceiptChanged,
            TimelineUpdateTrigger::SnapshotRefresh => Self::SnapshotRefresh,
        }
    }
}

#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum TimelineRemoveReasonFfi {
    Invalidated,
    Cleared,
    Pruned,
    NoLongerMatchesQuery,
}

impl From<TimelineRemoveReason> for TimelineRemoveReasonFfi {
    fn from(value: TimelineRemoveReason) -> Self {
        match value {
            TimelineRemoveReason::Invalidated => Self::Invalidated,
            TimelineRemoveReason::Cleared => Self::Cleared,
            TimelineRemoveReason::Pruned => Self::Pruned,
            TimelineRemoveReason::NoLongerMatchesQuery => Self::NoLongerMatchesQuery,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct TimelineProjectionUpdateFfi {
    pub group_id_hex: String,
    pub messages: Vec<TimelineMessageRecordFfi>,
    pub changes: Vec<TimelineMessageChangeFfi>,
    pub chat_list_row: Option<ChatListRowFfi>,
    pub chat_list_trigger: ChatListUpdateTriggerFfi,
}

impl From<AppProjectionUpdate> for TimelineProjectionUpdateFfi {
    fn from(value: AppProjectionUpdate) -> Self {
        let mut source_changes = value.timeline_changes.into_iter();
        let mut changes = Vec::with_capacity(source_changes.len());
        let messages = value
            .timeline_messages
            .into_iter()
            .map(|record| {
                // Storage emits the same rows in both compatibility messages
                // and ordered upserts. Parse matching rows only once; preserve
                // independent conversion for removals or differing records.
                // Removals have no corresponding compatibility message.
                let change = loop {
                    match source_changes.next() {
                        Some(change @ TimelineMessageChange::Remove { .. }) => {
                            changes.push(change.into());
                        }
                        change => break change,
                    }
                };
                let matching = matches!(
                    &change,
                    Some(TimelineMessageChange::Upsert { message, .. }) if **message == record
                );
                let message = TimelineMessageRecordFfi::from(record);
                match change {
                    Some(TimelineMessageChange::Upsert { trigger, .. }) if matching => {
                        changes.push(TimelineMessageChangeFfi::Upsert {
                            trigger: trigger.into(),
                            message: message.clone(),
                        });
                    }
                    Some(change) => changes.push(change.into()),
                    None => {}
                }
                message
            })
            .collect();
        changes.extend(source_changes.map(Into::into));
        Self {
            group_id_hex: value.group_id_hex,
            messages,
            changes,
            chat_list_row: value.chat_list_row.map(Into::into),
            chat_list_trigger: value.chat_list_trigger.into(),
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct RuntimeProjectionUpdateFfi {
    pub account_id_hex: String,
    pub account_label: String,
    pub update: TimelineProjectionUpdateFfi,
}

impl From<RuntimeProjectionUpdate> for RuntimeProjectionUpdateFfi {
    fn from(value: RuntimeProjectionUpdate) -> Self {
        Self {
            account_id_hex: value.account_id_hex,
            account_label: value.account_label,
            update: value.update.into(),
        }
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "UniFFI enums cross the FFI by value; boxing changes the binding shape"
)]
#[derive(Clone, Debug, uniffi::Enum)]
pub enum TimelineSubscriptionUpdateFfi {
    Page { page: TimelinePageFfi },
    Projection { update: RuntimeProjectionUpdateFfi },
}

impl From<RuntimeTimelineMessageUpdate> for TimelineSubscriptionUpdateFfi {
    fn from(value: RuntimeTimelineMessageUpdate) -> Self {
        match value {
            RuntimeTimelineMessageUpdate::Page { page } => Self::Page { page: page.into() },
            RuntimeTimelineMessageUpdate::Projection(update) => Self::Projection {
                update: update.into(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn poll_type_choices_keep_their_meaning_in_both_directions() {
        use marmot_app::PollType;
        assert!(matches!(
            PollTypeFfi::from(PollType::SingleChoice),
            PollTypeFfi::SingleChoice
        ));
        assert!(matches!(
            PollTypeFfi::from(PollType::MultipleChoice),
            PollTypeFfi::MultipleChoice
        ));
        assert!(matches!(
            PollType::from(PollTypeFfi::SingleChoice),
            PollType::SingleChoice
        ));
        assert!(matches!(
            PollType::from(PollTypeFfi::MultipleChoice),
            PollType::MultipleChoice
        ));
    }

    #[test]
    fn current_timeline_labels_keep_their_host_meaning() {
        // Current writers select these labels in storage's timeline projection,
        // outgoing delivery updates, reports/import refresh and block filtering.
        // ReceiptChanged, Cleared and Pruned remain compatibility choices;
        // they have no current writer in the source reconciled for this owner.
        macro_rules! trigger {
            ($label:ident) => {
                assert!(
                    matches!(
                        TimelineUpdateTriggerFfi::from(TimelineUpdateTrigger::$label),
                        TimelineUpdateTriggerFfi::$label
                    ),
                    stringify!($label)
                );
            };
        }
        trigger!(NewMessage);
        trigger!(MessageEditedOrReprojected);
        trigger!(ReactionAdded);
        trigger!(ReactionRemoved);
        trigger!(MessageDeleted);
        trigger!(ReplyPreviewChanged);
        trigger!(AgentItem);
        trigger!(GroupSystem);
        trigger!(CustomEvent);
        trigger!(DeliveryOrSendStateChanged);
        trigger!(SnapshotRefresh);
        assert!(matches!(
            TimelineRemoveReasonFfi::from(TimelineRemoveReason::Invalidated),
            TimelineRemoveReasonFfi::Invalidated
        ));
        assert!(matches!(
            TimelineRemoveReasonFfi::from(TimelineRemoveReason::NoLongerMatchesQuery),
            TimelineRemoveReasonFfi::NoLongerMatchesQuery
        ));
    }

    #[test]
    fn timeline_subscription_tags_distinguish_snapshots_from_live_projections() {
        let mut record = record_with_media(Some(7), None, None);
        record.message_id_hex = "55".repeat(32);
        record.group_id_hex = "11".repeat(16);
        record.sender = "22".repeat(32);
        record.plaintext = "snapshot row".into();
        let snapshot = TimelineSubscriptionUpdateFfi::from(RuntimeTimelineMessageUpdate::Page {
            page: TimelinePage {
                messages: vec![record.clone()],
                has_more_before: true,
                has_more_after: false,
            },
        });
        let TimelineSubscriptionUpdateFfi::Page { page } = snapshot else {
            panic!("a refresh must remain a Page");
        };
        assert_eq!(page.messages.len(), 1);
        assert_eq!(page.messages[0].message_id_hex, "55".repeat(32));
        assert_eq!(page.messages[0].plaintext, "snapshot row");
        assert!(page.has_more_before && !page.has_more_after);

        record.message_id_hex = "66".repeat(32);
        record.plaintext = "live row".into();
        let live = TimelineSubscriptionUpdateFfi::from(RuntimeTimelineMessageUpdate::Projection(
            RuntimeProjectionUpdate {
                account_id_hex: "22".repeat(32),
                account_label: "primary".into(),
                update: AppProjectionUpdate {
                    group_id_hex: "11".repeat(16),
                    timeline_messages: vec![record.clone()],
                    timeline_changes: vec![TimelineMessageChange::Upsert {
                        trigger: TimelineUpdateTrigger::NewMessage,
                        message: Box::new(record),
                    }],
                    chat_list_row: None,
                    chat_list_trigger: marmot_app::ChatListUpdateTrigger::NewLastMessage,
                },
            },
        ));
        let TimelineSubscriptionUpdateFfi::Projection { update } = live else {
            panic!("a live delta must remain a Projection");
        };
        assert_eq!(update.account_id_hex, "22".repeat(32));
        assert_eq!(update.account_label, "primary");
        assert_eq!(update.update.group_id_hex, "11".repeat(16));
        assert_eq!(update.update.messages.len(), 1);
        assert_eq!(update.update.messages[0].message_id_hex, "66".repeat(32));
        assert_eq!(update.update.messages[0].plaintext, "live row");
        assert_eq!(update.update.changes.len(), 1);
        let TimelineMessageChangeFfi::Upsert {
            trigger: TimelineUpdateTriggerFfi::NewMessage,
            message,
        } = &update.update.changes[0]
        else {
            panic!("the live projection must preserve its typed upsert");
        };
        assert_eq!(message.message_id_hex, "66".repeat(32));
        assert_eq!(message.plaintext, "live row");
    }

    #[test]
    fn reaction_summary_ffi_carries_count_and_sorts_by_count_then_emoji() {
        let summary = TimelineReactionSummary {
            by_emoji: BTreeMap::from([
                ("👍".to_owned(), vec!["a".to_owned()]),
                (
                    "❤️".to_owned(),
                    vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
                ),
                ("😂".to_owned(), vec!["a".to_owned(), "b".to_owned()]),
                ("🎉".to_owned(), vec!["x".to_owned(), "y".to_owned()]),
            ]),
            user_reactions: Vec::new(),
        };

        let ffi: TimelineReactionSummaryFfi = summary.into();

        // count desc, then emoji asc for the two-way tie (🎉 U+1F389 < 😂 U+1F602).
        let order: Vec<(&str, u32)> = ffi
            .by_emoji
            .iter()
            .map(|entry| (entry.emoji.as_str(), entry.count))
            .collect();
        assert_eq!(order, vec![("❤️", 3), ("🎉", 2), ("😂", 2), ("👍", 1)]);
        // count mirrors the sender list exactly.
        assert!(
            ffi.by_emoji
                .iter()
                .all(|entry| entry.count as usize == entry.senders.len())
        );
    }

    #[test]
    fn projection_wire_is_unchanged() {
        let mut first = record_with_media(Some(7), None, None);
        first.plaintext = "hello **world**".into();
        let mut second = first.clone();
        second.plaintext = "edited *text*".into();
        let upsert = |message| TimelineMessageChange::Upsert {
            trigger: TimelineUpdateTrigger::MessageEditedOrReprojected,
            message: Box::new(message),
        };
        let remove = TimelineMessageChange::Remove {
            message_id_hex: "removed".into(),
            reason: TimelineRemoveReason::Pruned,
        };
        // Matching records, same-id edits, removals, unequal lengths, and
        // changes-only updates must keep the independently encoded wire bytes.
        for (records, changes) in [
            (vec![first.clone()], vec![upsert(first.clone())]),
            (vec![first.clone()], vec![upsert(second.clone())]),
            (
                vec![first.clone()],
                vec![remove.clone(), remove.clone(), upsert(first.clone())],
            ),
            (
                vec![first.clone(), second.clone()],
                vec![
                    upsert(first.clone()),
                    remove.clone(),
                    upsert(second.clone()),
                    remove.clone(),
                ],
            ),
            (vec![first.clone()], vec![remove.clone(), remove.clone()]),
            (
                vec![first.clone()],
                vec![remove.clone(), upsert(second.clone())],
            ),
            (
                vec![first.clone(), second.clone()],
                vec![upsert(first.clone())],
            ),
            (vec![first.clone()], Vec::new()),
            (Vec::new(), vec![upsert(second), remove]),
        ] {
            let source = AppProjectionUpdate {
                group_id_hex: "group".into(),
                timeline_messages: records,
                timeline_changes: changes,
                chat_list_row: None,
                chat_list_trigger: Default::default(),
            };
            let expected = TimelineProjectionUpdateFfi {
                group_id_hex: source.group_id_hex.clone(),
                messages: source
                    .timeline_messages
                    .iter()
                    .cloned()
                    .map(Into::into)
                    .collect(),
                changes: source
                    .timeline_changes
                    .iter()
                    .cloned()
                    .map(Into::into)
                    .collect(),
                chat_list_row: None,
                chat_list_trigger: source.chat_list_trigger.into(),
            };
            let mut expected_bytes = Vec::new();
            let mut actual_bytes = Vec::new();
            <TimelineProjectionUpdateFfi as uniffi::Lower<crate::UniFfiTag>>::write(
                expected,
                &mut expected_bytes,
            );
            <TimelineProjectionUpdateFfi as uniffi::Lower<crate::UniFfiTag>>::write(
                source.into(),
                &mut actual_bytes,
            );
            assert_eq!(actual_bytes, expected_bytes);
        }
    }

    fn imeta_tag(byte: u8, media_type: &str, file_name: &str) -> Vec<String> {
        vec![
            "imeta".to_owned(),
            "v encrypted-media-v1".to_owned(),
            format!(
                "locator blossom-v1 https://media.example/{}.bin",
                hex::encode([byte; 32])
            ),
            format!("ciphertext_sha256 {}", hex::encode([byte; 32])),
            format!(
                "plaintext_sha256 {}",
                hex::encode([byte.wrapping_add(1); 32])
            ),
            format!("nonce {}", hex::encode([byte; 12])),
            format!("m {media_type}"),
            format!("filename {file_name}"),
        ]
    }

    fn imeta_metadata(tags: &[Vec<String>]) -> serde_json::Value {
        serde_json::json!({ "imeta": tags })
    }

    fn accepted(
        outcome: &MediaAttachmentOutcomeFfi,
    ) -> (u32, &super::super::MediaAttachmentReferenceFfi) {
        match outcome {
            MediaAttachmentOutcomeFfi::Accepted {
                attachment_index,
                reference,
            } => (*attachment_index, reference),
            other => panic!("expected an accepted attachment, got {other:?}"),
        }
    }

    fn record_with_media(
        source_epoch: Option<u64>,
        media: Option<serde_json::Value>,
        reply_preview: Option<TimelineReplyPreview>,
    ) -> TimelineMessageRecord {
        TimelineMessageRecord {
            client_token: None,
            has_reports: false,
            group_system: None,
            poll: None,
            edit: None,
            message_id_hex: "msg".to_owned(),
            source_message_id_hex: None,
            source_epoch,
            retention_seconds: None,
            retention_expires_at: None,
            direction: "received".to_owned(),
            group_id_hex: "11".repeat(32),
            sender: "alice".to_owned(),
            plaintext: "see attached".to_owned(),
            kind: 9,
            tags: Vec::new(),
            timeline_at: 10,
            received_at: 11,
            reply_to_message_id_hex: reply_preview.as_ref().map(|p| p.message_id_hex.clone()),
            reply_preview,
            thread: None,
            media,
            reactions: TimelineReactionSummary::default(),
            deleted: false,
            deletion_source: Default::default(),
            deleted_by_message_id_hex: None,
            invalidation_status: None,
            recipient_confirmed: false,
            imported_from: None,
            history_import_provenance: None,
            agent_item: None,
            timeline_order_seq: 0,
            lineage_hop_index: 0,
            agent_item_first_event_missing: false,
        }
    }

    #[test]
    fn system_reactions_native_row_keeps_identity_and_summary() {
        let actor = cgka_traits::MemberId::new(vec![0x22; 32]);
        let material = cgka_traits::app_event::group_system_event_material(
            &cgka_traits::GroupId::new(vec![0x11; 16]),
            3,
            Some(&actor),
            &cgka_traits::engine::GroupStateChange::AdminAdded {
                member: actor.clone(),
            },
        )
        .unwrap();
        let mut row = record_with_media(Some(3), None, None);
        row.message_id_hex = material.message_id_hex.clone();
        row.direction = "system".into();
        row.sender = material.sender.clone();
        row.kind = 1210;
        row.plaintext = material.content;
        row.tags = material.tags;
        row.group_id_hex = material.group_id_hex;
        let mut system = marmot_app::group_system_event_from_message(1210, &row.plaintext).unwrap();
        // Storage/runtime tests establish this provenance; this test pins its
        // conversion alongside reactions without changing the binding layout.
        system.provenance = marmot_app::GroupSystemEventProvenance::AuthenticatedGroupState;
        row.group_system = Some(system);
        row.reactions
            .by_emoji
            .insert("👍".into(), vec!["66".repeat(32)]);
        row.reactions.user_reactions.push(TimelineUserReaction {
            reaction_message_id_hex: "44".repeat(32),
            target_message_id_hex: material.message_id_hex.clone(),
            sender: "66".repeat(32),
            emoji: "👍".into(),
            reacted_at: 20,
        });
        let native = TimelineMessageRecordFfi::from(row);
        assert_eq!(native.message_id_hex, material.message_id_hex);
        let activity = native.group_system.unwrap();
        assert_eq!(
            activity.provenance,
            GroupSystemEventProvenanceFfi::AuthenticatedGroupState
        );
        assert_eq!(
            activity.actor_account_id_hex.as_deref(),
            Some(material.sender.as_str())
        );
        assert_eq!(native.reactions.by_emoji.len(), 1);
        assert_eq!(native.reactions.by_emoji[0].count, 1);
        assert_eq!(native.reactions.by_emoji[0].emoji, "👍");
        assert_eq!(
            native.reactions.user_reactions[0].target_message_id_hex,
            material.message_id_hex
        );
    }

    #[test]
    fn poll_vote_page_ffi_names_the_voter_account() {
        let page = PollVotePageFfi::from(marmot_app::PollVotePage {
            votes: vec![marmot_app::PollVote {
                voter: "bob".into(),
                option_ids: vec!["1".into()],
                voted_at: 160,
            }],
            has_more_after: true,
        });
        assert!(page.has_more_after);
        let vote = &page.votes[0];
        assert_eq!(vote.voter_account_id_hex, "bob");
        assert_eq!(vote.option_ids, ["1"]);
        assert_eq!(vote.voted_at, 160);
    }

    #[test]
    fn timeline_message_record_ffi_resolves_media_with_source_epoch() {
        let media = imeta_metadata(&[imeta_tag(0x11, "image/png", "diagram.png")]);
        let record: TimelineMessageRecordFfi = record_with_media(Some(7), Some(media), None).into();

        assert_eq!(record.media.len(), 1);
        let (index, reference) = accepted(&record.media[0]);
        assert_eq!(index, 0);
        assert_eq!(reference.file_name, "diagram.png");
        assert_eq!(reference.source_epoch, 7);
        // Additive: the raw imeta JSON is still exposed during migration.
        assert!(record.media_json.is_some());
    }

    #[test]
    fn timeline_message_record_ffi_keeps_text_and_surfaces_malformed_imeta() {
        // Issue #1787: a rejected attachment must stay visible with a typed
        // reason at its position instead of leaving an empty media list that
        // looks like a text-only message.
        let malformed = vec!["imeta".to_owned(), "v encrypted-media-v1".to_owned()];
        let media = imeta_metadata(&[imeta_tag(0x11, "image/png", "ok.png"), malformed]);
        let record: TimelineMessageRecordFfi = record_with_media(Some(7), Some(media), None).into();

        assert_eq!(record.plaintext, "see attached");
        assert_eq!(record.media.len(), 2);
        let (index, reference) = accepted(&record.media[0]);
        assert_eq!((index, reference.file_name.as_str()), (0, "ok.png"));
        match &record.media[1] {
            MediaAttachmentOutcomeFfi::Rejected {
                attachment_index,
                rejection,
            } => {
                assert_eq!(*attachment_index, 1);
                assert_eq!(
                    rejection.kind,
                    super::super::MediaAttachmentRejectionKindFfi::MissingField
                );
                assert!(!rejection.detail.is_empty());
            }
            other => panic!("malformed attachment must be a Rejected outcome, got {other:?}"),
        }
    }

    #[test]
    fn timeline_message_record_ffi_reports_an_undecodable_media_container() {
        // Storage hands a media column that no longer parses through as a JSON
        // string so the page query survives; the projection must show one
        // rejected attachment rather than a text-only row.
        let corrupt = serde_json::Value::String("{not-json".to_owned());
        let record: TimelineMessageRecordFfi =
            record_with_media(Some(7), Some(corrupt), None).into();

        assert_eq!(record.plaintext, "see attached");
        assert_eq!(record.media.len(), 1);
        match &record.media[0] {
            MediaAttachmentOutcomeFfi::Rejected {
                attachment_index,
                rejection,
            } => {
                assert_eq!(*attachment_index, 0);
                assert_eq!(
                    rejection.kind,
                    super::super::MediaAttachmentRejectionKindFfi::InvalidStructure
                );
            }
            other => panic!("corrupt container must be a Rejected outcome, got {other:?}"),
        }
        assert_eq!(record.media_json.as_deref(), Some("\"{not-json\""));
    }

    #[test]
    fn timeline_message_record_ffi_with_no_media_yields_empty() {
        let record: TimelineMessageRecordFfi = record_with_media(Some(7), None, None).into();
        assert!(record.media.is_empty());
    }

    #[test]
    fn timeline_message_record_ffi_preserves_retention_states_without_recomputation() {
        let legacy: TimelineMessageRecordFfi = record_with_media(Some(7), None, None).into();
        assert_eq!(legacy.source_epoch, Some(7));
        assert_eq!(legacy.retention_seconds, None);
        assert_eq!(legacy.retention_expires_at, None);

        let mut disabled = record_with_media(Some(8), None, None);
        disabled.retention_seconds = Some(0);
        let disabled = TimelineMessageRecordFfi::from(disabled);
        assert_eq!(disabled.source_epoch, Some(8));
        assert_eq!(disabled.retention_seconds, Some(0));
        assert_eq!(disabled.retention_expires_at, None);

        let mut unbounded = record_with_media(Some(9), None, None);
        unbounded.retention_seconds = Some(300);
        let unbounded = TimelineMessageRecordFfi::from(unbounded);
        assert_eq!(unbounded.source_epoch, Some(9));
        assert_eq!(unbounded.retention_seconds, Some(300));
        assert_eq!(unbounded.retention_expires_at, None);
    }

    #[test]
    fn timeline_reply_preview_ffi_resolves_media_with_its_own_source_epoch() {
        let preview = TimelineReplyPreview {
            message_id_hex: "parent".to_owned(),
            reply_to_message_id_hex: None,
            sender: "bob".to_owned(),
            plaintext: "original".to_owned(),
            kind: 9,
            tags: Vec::new(),
            // The previewed (target) message lives in its own epoch, distinct
            // from the replying message's epoch.
            source_epoch: Some(3),
            retention_seconds: None,
            retention_expires_at: None,
            media: Some(imeta_metadata(&[imeta_tag(0x22, "video/mp4", "clip.mp4")])),
            deleted: false,
            deletion_source: Default::default(),
            invalidation_status: Some("LosingBranch".to_owned()),
            thread: None,
        };
        let record: TimelineMessageRecordFfi =
            record_with_media(Some(7), None, Some(preview)).into();

        let reply = record.reply_preview.expect("reply preview");
        assert_eq!(reply.media.len(), 1);
        let (index, reference) = accepted(&reply.media[0]);
        assert_eq!(index, 0);
        assert_eq!(reference.file_name, "clip.mp4");
        assert_eq!(reference.source_epoch, 3);
        assert_eq!(reply.invalidation_status.as_deref(), Some("LosingBranch"));
    }

    fn sticker_tag() -> Vec<Vec<String>> {
        vec![vec![
            "sticker".to_owned(),
            format!("30031:{}:cats", "ab".repeat(32)),
            "wave".to_owned(),
            "11".repeat(32),
        ]]
    }

    fn reply_preview(kind: u64, tags: Vec<Vec<String>>, deleted: bool) -> TimelineReplyPreview {
        TimelineReplyPreview {
            message_id_hex: "parent".to_owned(),
            reply_to_message_id_hex: None,
            sender: "bob".to_owned(),
            plaintext: String::new(),
            kind,
            tags,
            source_epoch: Some(3),
            retention_seconds: None,
            retention_expires_at: None,
            media: None,
            deleted,
            deletion_source: Default::default(),
            invalidation_status: None,
            thread: None,
        }
    }

    /// The record and its reply preview present a sticker only for a live
    /// kind-9 row that carries a sticker tag.
    #[test]
    fn timeline_sticker_ref_follows_kind_tags_and_deletion() {
        for (kind, tags, deleted, presented) in [
            (9, sticker_tag(), false, true),
            (7, sticker_tag(), false, false),
            (9, Vec::new(), false, false),
            (9, sticker_tag(), true, false),
        ] {
            let mut row = record_with_media(
                Some(3),
                None,
                Some(reply_preview(kind, tags.clone(), deleted)),
            );
            row.kind = kind;
            row.tags = tags;
            row.deleted = deleted;
            let ffi = TimelineMessageRecordFfi::from(row);
            let reply = ffi.reply_preview.expect("reply preview");
            for (label, sticker) in [("record", ffi.sticker), ("reply preview", reply.sticker)] {
                assert_eq!(
                    sticker.is_some(),
                    presented,
                    "{label}: kind={kind} deleted={deleted}"
                );
                if let Some(sticker) = sticker {
                    assert_eq!(sticker.shortcode, "wave");
                    assert_eq!(sticker.plaintext_sha256, "11".repeat(32));
                }
            }
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct TimelineEditSummaryFfi {
    pub edit_count: u64,
    pub latest_edit_message_id_hex: String,
    pub edited_at: u64,
}
impl From<marmot_app::TimelineEditSummary> for TimelineEditSummaryFfi {
    fn from(v: marmot_app::TimelineEditSummary) -> Self {
        Self {
            edit_count: v.edit_count,
            latest_edit_message_id_hex: v.latest_edit_message_id_hex,
            edited_at: v.edited_at,
        }
    }
}
#[derive(Clone, Debug, uniffi::Record)]
pub struct TimelineEditVersionFfi {
    pub message_id_hex: String,
    pub edited_at: u64,
    pub plaintext: String,
}
#[derive(Clone, Debug, uniffi::Record)]
pub struct TimelineEditHistoryPageFfi {
    pub versions: Vec<TimelineEditVersionFfi>,
    pub has_more_before: bool,
}
impl From<marmot_app::TimelineEditHistoryPage> for TimelineEditHistoryPageFfi {
    fn from(v: marmot_app::TimelineEditHistoryPage) -> Self {
        Self {
            versions: v
                .versions
                .into_iter()
                .map(|v| TimelineEditVersionFfi {
                    message_id_hex: v.message_id_hex,
                    edited_at: v.edited_at,
                    plaintext: v.plaintext,
                })
                .collect(),
            has_more_before: v.has_more_before,
        }
    }
}

#[cfg(test)]
mod system_provenance_tests {
    use super::*;
    #[test]
    fn raw_kind_1210_claims_cannot_become_native_attribution() {
        let event = marmot_app::group_system_event_from_message(1210,
            r#"{"v":1,"system_type":"admin_added","text":"claimed","data":{"actor":"forged","subject":"victim"}}"#).unwrap();
        let ffi = GroupSystemEventFfi::from(event);
        assert_eq!(
            ffi.provenance,
            GroupSystemEventProvenanceFfi::MemberAuthored
        );
        assert!(ffi.actor_account_id_hex.is_none());
        assert!(ffi.subject_account_id_hex.is_none());
        assert!(ffi.actor_display_name.is_none());
        assert!(ffi.subject_display_name.is_none());
    }
}
