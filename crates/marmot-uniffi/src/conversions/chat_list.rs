//! Chat-list avatar, row, message-preview, and subscription-update FFI conversions.

use marmot_app::{
    AgentSessionTitle, AppDisbandRequest, ChatConversationKind, ChatListAttachmentKind,
    ChatListAvatar, ChatListMessageDeliveryState, ChatListMessagePreview, ChatListRow,
    ChatNotificationSettings, ChatPinState, ExistingDirectConversation, RuntimeChatListUpdate,
};

use super::common::{SelfMembershipFfi, markdown_content_tokens};
use super::group::GroupLifecycleStateFfi;
use crate::conversions::StickerRefFfi;
use crate::markdown::MarkdownDocumentFfi;

/// Group avatar reference. `image_key_hex` is the symmetric key that decrypts
/// the avatar blob and `image_upload_key_hex` is the Blossom upload secret;
/// the hand-written `Debug` impl below redacts both so a Rust-side `{:?}`
/// never prints key material.
///
/// Host-language stringification is NOT covered: uniffi 0.28 generates plain
/// record types (e.g. Kotlin data classes) whose default `toString` prints
/// all fields, and `#[uniffi::export(Debug)]` on records requires uniffi
/// >= 0.29. Host apps must not log this record until that upgrade lands.
#[derive(Clone, uniffi::Record)]
pub struct ChatListAvatarFfi {
    pub image_hash_hex: String,
    pub image_key_hex: String,
    pub image_nonce_hex: String,
    pub image_upload_key_hex: String,
    pub media_type: Option<String>,
}

impl std::fmt::Debug for ChatListAvatarFfi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatListAvatarFfi")
            .field("image_hash_hex", &self.image_hash_hex)
            .field("image_key_hex", &"<redacted>")
            .field("image_nonce_hex", &self.image_nonce_hex)
            .field("image_upload_key_hex", &"<redacted>")
            .field("media_type", &self.media_type)
            .finish()
    }
}

impl From<ChatListAvatar> for ChatListAvatarFfi {
    fn from(value: ChatListAvatar) -> Self {
        Self {
            image_hash_hex: value.image_hash_hex,
            image_key_hex: value.image_key_hex,
            image_nonce_hex: value.image_nonce_hex,
            image_upload_key_hex: value.image_upload_key_hex,
            media_type: value.media_type,
        }
    }
}

/// The title the group's latest agent session gave itself. Display-only: it
/// never changes the chat title, group name, avatar, activity order, unread
/// counts or the last-message preview.
#[derive(Clone, uniffi::Record)]
pub struct AgentSessionTitleFfi {
    /// One trimmed line of at most 200 characters.
    pub title: String,
    /// When the session item was sent, in Unix seconds.
    pub started_at: u64,
    /// The agent that sent the session item, as lowercase hex.
    pub agent_pubkey_hex: String,
}

/// Names no title: it is conversation content.
impl std::fmt::Debug for AgentSessionTitleFfi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentSessionTitleFfi")
            .field("started_at", &self.started_at)
            .finish_non_exhaustive()
    }
}

impl From<AgentSessionTitle> for AgentSessionTitleFfi {
    fn from(value: AgentSessionTitle) -> Self {
        Self {
            title: value.title,
            started_at: value.started_at,
            agent_pubkey_hex: value.agent_pubkey_hex,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ChatListMessagePreviewFfi {
    pub group_system: Option<super::timeline::GroupSystemEventFfi>,
    pub message_id_hex: String,
    pub sender: String,
    pub sender_display_name: Option<String>,
    pub plaintext: String,
    pub content_tokens: MarkdownDocumentFfi,
    pub kind: u64,
    pub sticker: Option<StickerRefFfi>,
    pub timeline_at: u64,
    /// This message's pinned source-epoch retention. `None` is unknown (safe
    /// retain); `Some(0)` means retention was explicitly disabled.
    pub retention_seconds: Option<u64>,
    /// Exact pinned expiration in Unix seconds. Hide expired previews when
    /// `now >= retention_expires_at`. `None` means no finite expiry, including
    /// overflow; do not derive one from `timeline_at` or current group policy.
    pub retention_expires_at: Option<u64>,
    pub deleted: bool,
    pub deletion_source: super::timeline::DeletionSourceFfi,
    pub attachment_kind: Option<ChatListAttachmentKindFfi>,
    pub attachment_count: u32,
    pub delivery_state: ChatListMessageDeliveryStateFfi,
}

#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum ChatListAttachmentKindFfi {
    Photo,
    Video,
    Audio,
    File,
    Mixed,
}

impl From<ChatListAttachmentKind> for ChatListAttachmentKindFfi {
    fn from(value: ChatListAttachmentKind) -> Self {
        match value {
            ChatListAttachmentKind::Photo => Self::Photo,
            ChatListAttachmentKind::Video => Self::Video,
            ChatListAttachmentKind::Audio => Self::Audio,
            ChatListAttachmentKind::File => Self::File,
            ChatListAttachmentKind::Mixed => Self::Mixed,
        }
    }
}

#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum ChatListMessageDeliveryStateFfi {
    NotApplicable,
    Pending,
    /// Locally source-backed publication state, not a recipient delivery/read receipt.
    Delivered,
    Failed,
}

impl From<ChatListMessageDeliveryState> for ChatListMessageDeliveryStateFfi {
    fn from(value: ChatListMessageDeliveryState) -> Self {
        match value {
            ChatListMessageDeliveryState::NotApplicable => Self::NotApplicable,
            ChatListMessageDeliveryState::Pending => Self::Pending,
            ChatListMessageDeliveryState::Delivered => Self::Delivered,
            ChatListMessageDeliveryState::Failed => Self::Failed,
        }
    }
}

impl From<ChatListMessagePreview> for ChatListMessagePreviewFfi {
    fn from(value: ChatListMessagePreview) -> Self {
        let content_tokens = markdown_content_tokens(value.kind, &value.tags, &value.plaintext);
        let sticker = super::sticker::presented_sticker_ref(value.kind, &value.tags, value.deleted);
        Self {
            group_system: value.group_system.map(Into::into),
            message_id_hex: value.message_id_hex,
            sender: value.sender,
            sender_display_name: value.sender_display_name,
            plaintext: value.plaintext,
            content_tokens,
            kind: value.kind,
            sticker,
            timeline_at: value.timeline_at,
            retention_seconds: value.retention_seconds,
            retention_expires_at: value.retention_expires_at,
            deleted: value.deleted,
            deletion_source: value.deletion_source.into(),
            attachment_kind: value.attachment_kind.map(Into::into),
            attachment_count: value.attachment_count,
            delivery_state: value.delivery_state.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum ChatConversationKindFfi {
    Unknown,
    Direct,
    Group,
}

impl From<ChatConversationKind> for ChatConversationKindFfi {
    fn from(value: ChatConversationKind) -> Self {
        match value {
            ChatConversationKind::Unknown => Self::Unknown,
            ChatConversationKind::Direct => Self::Direct,
            ChatConversationKind::Group => Self::Group,
        }
    }
}

/// Authoritative reuse decision for one existing direct conversation.
///
/// Returned by [`crate::Marmot::existing_direct_conversation`]. `reusable` is
/// true only when MDK policy says this group can be opened instead of creating
/// another direct conversation with the same peer.
#[derive(Clone, Debug, uniffi::Record)]
pub struct ExistingDirectConversationFfi {
    pub group_id_hex: String,
    pub reusable: bool,
    pub lifecycle_state: GroupLifecycleStateFfi,
    pub self_membership: SelfMembershipFfi,
    pub pending_confirmation: bool,
    pub leave_request_pending: bool,
    pub disbanding: bool,
    pub archived: bool,
    pub activity_sort_at: u64,
}

impl From<ExistingDirectConversation> for ExistingDirectConversationFfi {
    fn from(value: ExistingDirectConversation) -> Self {
        Self {
            group_id_hex: value.group_id_hex,
            reusable: value.reusable,
            lifecycle_state: value.lifecycle_state.into(),
            self_membership: value.self_membership.into(),
            pending_confirmation: value.pending_confirmation,
            leave_request_pending: value.leave_request_pending,
            disbanding: value.disbanding,
            archived: value.archived,
            activity_sort_at: value.activity_sort_at,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ChatListRowFfi {
    pub group_id_hex: String,
    pub pinned: bool,
    pub pinned_position: Option<u32>,
    pub archived: bool,
    pub pending_confirmation: bool,
    pub lifecycle_state: GroupLifecycleStateFfi,
    /// Hide/disable the message composer while terminal convergence is in
    /// progress. This also covers another admin's inbound candidate.
    pub disbanding: bool,
    /// This account's durable request outcome, if any.
    pub disband_request: Option<super::group::DisbandRequestFfi>,
    pub title: String,
    pub group_name: String,
    pub avatar_url: Option<String>,
    pub avatar: Option<ChatListAvatarFfi>,
    /// The latest agent session's own title, when the group has one. Show it
    /// beside or instead of `title` as the client chooses; MDK keeps `title`,
    /// `group_name` and `avatar` as they are.
    pub agent_session: Option<AgentSessionTitleFfi>,
    pub last_message: Option<ChatListMessagePreviewFfi>,
    pub unread_count: u64,
    pub has_unread: bool,
    /// User-created unread reminder independent of unread incoming messages.
    pub manually_marked_unread: bool,
    pub unread_mention_count: u64,
    pub unread_mention: bool,
    pub first_unread_message_id_hex: Option<String>,
    pub last_read_message_id_hex: Option<String>,
    pub last_read_timeline_at: Option<u64>,
    pub conversation_created_at: u64,
    pub activity_sort_at: u64,
    pub updated_at: u64,
    /// Whether the local account is still a member of this group, and if not,
    /// whether it left voluntarily or was removed.
    pub self_membership: SelfMembershipFfi,
    pub conversation_kind: ChatConversationKindFfi,
    /// Effective MDK mute state. This is separate from host notification modes
    /// such as all/mentions/nothing.
    pub muted: bool,
    /// Absolute Unix epoch milliseconds for a finite mute. `None` is
    /// indefinite when `muted` is true and unmuted when it is false.
    pub muted_until_ms: Option<i64>,
    /// The local account asked to leave this group and the request has not
    /// resolved yet. Render the conversation as leaving, and do not offer Leave
    /// again — see `GroupManagementStateFfi::can_leave`.
    ///
    /// Durable unresolved *intent*, which survives a failed publish and app
    /// termination — so a cold launch can rediscover it. Read this rather than
    /// `self_membership` to decide whether to show a leave in progress.
    ///
    /// This is orthogonal to `self_membership`, not a precursor to it. The two
    /// answer different questions and combine freely:
    ///
    /// | `self_membership` | this flag | meaning |
    /// |---|---|---|
    /// | `Member` | `true`  | leave requested, publish failed or was interrupted |
    /// | `Left`   | `true`  | leave published, still waiting for a member to commit it |
    /// | `Left`   | `false` | leave resolved |
    /// | `Removed`| `false` | removed by someone else |
    ///
    /// `self_membership` is the locally *classified departure* — `Left` is
    /// recorded as soon as the SelfRemove proposal publishes, so it does **not**
    /// imply a commit removed the member, and `Removed` marks an involuntary
    /// removal. This flag is about whether the request is still outstanding.
    ///
    /// Always equal to `leave_requested_at_ms != null`.
    pub leave_request_pending: bool,
    /// When the local account asked to leave, in milliseconds since the Unix
    /// epoch; `null` when no leave is pending.
    pub leave_requested_at_ms: Option<u64>,
    /// The pending leave is blocked: this account is the group's last active
    /// admin, so the leave cannot finish until the user cancels it
    /// (`Marmot::cancel_leave`). Only true while `leave_request_pending`.
    pub leave_blocked: bool,
}

impl From<ChatListRow> for ChatListRowFfi {
    fn from(value: ChatListRow) -> Self {
        Self {
            group_id_hex: value.group_id_hex,
            pinned: value.pinned,
            pinned_position: value.pinned_position,
            archived: value.archived,
            pending_confirmation: value.pending_confirmation,
            lifecycle_state: value.lifecycle_state.into(),
            disbanding: value.disbanding,
            disband_request: value
                .disband_request
                .map(AppDisbandRequest::from)
                .map(Into::into),
            title: value.title,
            group_name: value.group_name,
            avatar_url: value.avatar_url,
            avatar: value.avatar.map(Into::into),
            agent_session: value.agent_session.map(Into::into),
            last_message: value.last_message.map(Into::into),
            unread_count: value.unread_count,
            has_unread: value.has_unread,
            manually_marked_unread: value.manually_marked_unread,
            unread_mention_count: value.unread_mention_count,
            unread_mention: value.has_unread_mention,
            first_unread_message_id_hex: value.first_unread_message_id_hex,
            last_read_message_id_hex: value.last_read_message_id_hex,
            last_read_timeline_at: value.last_read_timeline_at,
            conversation_created_at: value.conversation_created_at,
            activity_sort_at: value.activity_sort_at,
            updated_at: value.updated_at,
            self_membership: value.self_membership.into(),
            conversation_kind: value.conversation_kind.into(),
            muted: value.muted,
            muted_until_ms: value.muted_until_ms,
            leave_request_pending: value.leave_requested_at_ms.is_some(),
            leave_requested_at_ms: value.leave_requested_at_ms,
            leave_blocked: value.leave_blocked,
        }
    }
}

/// Authoritative device-local order of every currently pinned chat.
#[derive(Clone, Debug, uniffi::Record)]
pub struct ChatPinStateFfi {
    /// Group ids in normalized zero-based display order.
    pub ordered_group_ids: Vec<String>,
}

impl From<ChatPinState> for ChatPinStateFfi {
    fn from(value: ChatPinState) -> Self {
        Self {
            ordered_group_ids: value.ordered_group_ids,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ChatNotificationSettingsFfi {
    pub account_ref: String,
    pub account_id_hex: String,
    pub group_id_hex: String,
    pub muted: bool,
    pub muted_until_ms: Option<i64>,
    pub updated_at_ms: i64,
}

impl From<ChatNotificationSettings> for ChatNotificationSettingsFfi {
    fn from(value: ChatNotificationSettings) -> Self {
        Self {
            account_ref: value.account_ref,
            account_id_hex: value.account_id_hex,
            group_id_hex: value.group_id_hex,
            muted: value.muted,
            // Normalize the storage layer's unmuted sentinel. `muted`
            // disambiguates unmuted from indefinite at the FFI boundary.
            muted_until_ms: value.muted.then_some(value.muted_until_ms).flatten(),
            updated_at_ms: value.updated_at_ms,
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, uniffi::Enum)]
pub enum ChatListSubscriptionUpdateFfi {
    Row {
        trigger: ChatListUpdateTriggerFfi,
        row: ChatListRowFfi,
    },
    RemoveRow {
        trigger: ChatListUpdateTriggerFfi,
        group_id_hex: String,
    },
    /// Full replacement for the subscribed visible chat list.
    ///
    /// Swift and Kotlin hosts must atomically replace their locally held rows
    /// with `rows` and drop any prior row absent from this value.
    Snapshot {
        trigger: ChatListUpdateTriggerFfi,
        rows: Vec<ChatListRowFfi>,
    },
}

impl From<RuntimeChatListUpdate> for ChatListSubscriptionUpdateFfi {
    fn from(value: RuntimeChatListUpdate) -> Self {
        match value {
            RuntimeChatListUpdate::Row { trigger, row } => Self::Row {
                trigger: trigger.into(),
                row: (*row).into(),
            },
            RuntimeChatListUpdate::RemoveRow {
                trigger,
                group_id_hex,
            } => Self::RemoveRow {
                trigger: trigger.into(),
                group_id_hex,
            },
            RuntimeChatListUpdate::Snapshot { trigger, rows } => Self::Snapshot {
                trigger: trigger.into(),
                rows: rows.into_iter().map(Into::into).collect(),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum ChatListUpdateTriggerFfi {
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
    SnapshotRefresh,
    Removed,
    LastMessageContentChanged,
}

impl From<marmot_app::ChatListUpdateTrigger> for ChatListUpdateTriggerFfi {
    fn from(value: marmot_app::ChatListUpdateTrigger) -> Self {
        match value {
            marmot_app::ChatListUpdateTrigger::NewGroup => Self::NewGroup,
            marmot_app::ChatListUpdateTrigger::NewLastMessage => Self::NewLastMessage,
            marmot_app::ChatListUpdateTrigger::LastMessageDeleted => Self::LastMessageDeleted,
            marmot_app::ChatListUpdateTrigger::ArchiveChanged => Self::ArchiveChanged,
            marmot_app::ChatListUpdateTrigger::PendingConfirmationChanged => {
                Self::PendingConfirmationChanged
            }
            marmot_app::ChatListUpdateTrigger::MembershipChanged => Self::MembershipChanged,
            marmot_app::ChatListUpdateTrigger::UnreadChanged => Self::UnreadChanged,
            marmot_app::ChatListUpdateTrigger::ManualUnreadChanged => Self::ManualUnreadChanged,
            marmot_app::ChatListUpdateTrigger::MuteChanged => Self::MuteChanged,
            marmot_app::ChatListUpdateTrigger::ConversationKindChanged => {
                Self::ConversationKindChanged
            }
            marmot_app::ChatListUpdateTrigger::LatestMessageDeliveryChanged => {
                Self::LatestMessageDeliveryChanged
            }
            marmot_app::ChatListUpdateTrigger::PinOrderChanged => Self::PinOrderChanged,
            marmot_app::ChatListUpdateTrigger::LastMessageContentChanged => {
                Self::LastMessageContentChanged
            }
            marmot_app::ChatListUpdateTrigger::SnapshotRefresh => Self::SnapshotRefresh,
            marmot_app::ChatListUpdateTrigger::Removed => Self::Removed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_preview_kinds_and_local_send_states_keep_their_host_choices() {
        for (native, expected) in [
            (
                ChatListAttachmentKind::Photo,
                ChatListAttachmentKindFfi::Photo,
            ),
            (
                ChatListAttachmentKind::Video,
                ChatListAttachmentKindFfi::Video,
            ),
            (
                ChatListAttachmentKind::Audio,
                ChatListAttachmentKindFfi::Audio,
            ),
            (
                ChatListAttachmentKind::File,
                ChatListAttachmentKindFfi::File,
            ),
            (
                ChatListAttachmentKind::Mixed,
                ChatListAttachmentKindFfi::Mixed,
            ),
        ] {
            assert_eq!(
                std::mem::discriminant(&ChatListAttachmentKindFfi::from(native)),
                std::mem::discriminant(&expected)
            );
        }
        for (native, expected) in [
            (
                ChatListMessageDeliveryState::NotApplicable,
                ChatListMessageDeliveryStateFfi::NotApplicable,
            ),
            (
                ChatListMessageDeliveryState::Pending,
                ChatListMessageDeliveryStateFfi::Pending,
            ),
            (
                ChatListMessageDeliveryState::Delivered,
                ChatListMessageDeliveryStateFfi::Delivered,
            ),
            (
                ChatListMessageDeliveryState::Failed,
                ChatListMessageDeliveryStateFfi::Failed,
            ),
        ] {
            assert_eq!(
                std::mem::discriminant(&ChatListMessageDeliveryStateFfi::from(native)),
                std::mem::discriminant(&expected)
            );
        }
    }

    #[test]
    fn current_chat_triggers_preserve_the_host_refresh_reason() {
        // PendingConfirmationChanged and ConversationKindChanged retain their
        // compatibility mappings without a current-writer claim.
        use ChatListUpdateTriggerFfi as Host;
        use marmot_app::ChatListUpdateTrigger as Native;
        for (native, expected) in [
            (Native::NewGroup, Host::NewGroup),
            (Native::NewLastMessage, Host::NewLastMessage),
            (Native::LastMessageDeleted, Host::LastMessageDeleted),
            (Native::ArchiveChanged, Host::ArchiveChanged),
            (Native::MembershipChanged, Host::MembershipChanged),
            (Native::UnreadChanged, Host::UnreadChanged),
            (Native::ManualUnreadChanged, Host::ManualUnreadChanged),
            (Native::MuteChanged, Host::MuteChanged),
            (
                Native::LatestMessageDeliveryChanged,
                Host::LatestMessageDeliveryChanged,
            ),
            (Native::PinOrderChanged, Host::PinOrderChanged),
            (Native::SnapshotRefresh, Host::SnapshotRefresh),
            (Native::Removed, Host::Removed),
            (
                Native::LastMessageContentChanged,
                Host::LastMessageContentChanged,
            ),
        ] {
            assert_eq!(
                std::mem::discriminant(&Host::from(native)),
                std::mem::discriminant(&expected)
            );
        }
    }

    #[test]
    fn chat_row_updates_remain_distinct_from_removal_actions() {
        let row = RuntimeChatListUpdate::Row {
            trigger: marmot_app::ChatListUpdateTrigger::NewGroup,
            row: Box::new(sample_row()),
        };
        assert!(
            matches!(ChatListSubscriptionUpdateFfi::from(row), ChatListSubscriptionUpdateFfi::Row { trigger: ChatListUpdateTriggerFfi::NewGroup, row } if row.group_id_hex == "11")
        );
        let removed = RuntimeChatListUpdate::RemoveRow {
            trigger: marmot_app::ChatListUpdateTrigger::Removed,
            group_id_hex: "22".into(),
        };
        assert!(
            matches!(ChatListSubscriptionUpdateFfi::from(removed), ChatListSubscriptionUpdateFfi::RemoveRow { trigger: ChatListUpdateTriggerFfi::Removed, group_id_hex } if group_id_hex == "22")
        );
        // The actual pin workflow in commands/chat_list owns nonempty Snapshot.
    }

    #[test]
    fn agent_session_title_converts_and_stays_out_of_debug() {
        let none = ChatListRowFfi::from(sample_row());
        assert!(none.agent_session.is_none());
        let mut row = sample_row();
        row.agent_session = Some(AgentSessionTitle {
            title: "Fix login redirect".into(),
            started_at: 42,
            agent_pubkey_hex: "aa".repeat(32),
        });
        let ffi = ChatListRowFfi::from(row);
        let session = ffi.agent_session.expect("session");
        assert_eq!(session.title, "Fix login redirect");
        assert_eq!(session.started_at, 42);
        assert_eq!(session.agent_pubkey_hex, "aa".repeat(32));
        assert!(!format!("{session:?}").contains("Fix login"));
    }

    fn sample_row() -> ChatListRow {
        ChatListRow {
            agent_session: None,
            group_id_hex: "11".to_owned(),
            pinned: false,
            pinned_position: None,
            archived: false,
            pending_confirmation: false,
            lifecycle_state: cgka_traits::GroupLifecycleState::Stable,
            disbanding: false,
            disband_request: None,
            title: "Marmot Lab".to_owned(),
            group_name: "Marmot Lab".to_owned(),
            avatar_url: None,
            avatar: None,
            last_message: None,
            unread_count: 0,
            has_unread: false,
            manually_marked_unread: false,
            unread_mention_count: 0,
            has_unread_mention: false,
            first_unread_message_id_hex: None,
            last_read_message_id_hex: None,
            last_read_timeline_at: None,
            conversation_created_at: 100,
            activity_sort_at: 200,
            updated_at: 300,
            self_membership: marmot_app::SelfMembership::Member,
            conversation_kind: marmot_app::ChatConversationKind::Unknown,
            muted: false,
            muted_until_ms: None,
            leave_requested_at_ms: None,
            leave_blocked: false,
        }
    }

    /// Deleted previews keep their raw tags in storage; the binding must not
    /// expose the sticker those tags reference.
    #[test]
    fn chat_preview_sticker_is_hidden_once_deleted() {
        let preview = |deleted: bool| ChatListMessagePreview {
            group_system: None,
            message_id_hex: "message".to_owned(),
            sender: "sender".to_owned(),
            sender_display_name: None,
            plaintext: String::new(),
            tags: vec![vec![
                "sticker".to_owned(),
                format!("30031:{}:cats", "ab".repeat(32)),
                "wave".to_owned(),
                "11".repeat(32),
            ]],
            kind: 9,
            timeline_at: 1,
            retention_seconds: None,
            retention_expires_at: None,
            deleted,
            deletion_source: Default::default(),
            attachment_kind: None,
            attachment_count: 0,
            delivery_state: ChatListMessageDeliveryState::NotApplicable,
            media_json: None,
        };
        assert!(
            ChatListMessagePreviewFfi::from(preview(false))
                .sticker
                .is_some()
        );
        assert!(
            ChatListMessagePreviewFfi::from(preview(true))
                .sticker
                .is_none()
        );
    }

    #[test]
    fn chat_notification_settings_normalize_unmuted_sentinel() {
        let ffi = ChatNotificationSettingsFfi::from(ChatNotificationSettings {
            account_ref: "alice".to_owned(),
            account_id_hex: "aa".to_owned(),
            group_id_hex: "11".to_owned(),
            muted: false,
            muted_until_ms: Some(0),
            updated_at_ms: 0,
        });
        assert!(!ffi.muted);
        assert_eq!(ffi.muted_until_ms, None);

        let indefinite = ChatNotificationSettingsFfi::from(ChatNotificationSettings {
            muted: true,
            muted_until_ms: None,
            account_ref: "alice".to_owned(),
            account_id_hex: "aa".to_owned(),
            group_id_hex: "11".to_owned(),
            updated_at_ms: 1,
        });
        assert!(indefinite.muted);
        assert_eq!(indefinite.muted_until_ms, None);

        let finite = ChatNotificationSettingsFfi::from(ChatNotificationSettings {
            muted: true,
            muted_until_ms: Some(1_700_000_000_123),
            account_ref: "alice".to_owned(),
            account_id_hex: "aa".to_owned(),
            group_id_hex: "11".to_owned(),
            updated_at_ms: 2,
        });
        assert!(finite.muted);
        assert_eq!(finite.muted_until_ms, Some(1_700_000_000_123));
    }

    #[test]
    fn chat_list_row_exports_pending_leave_alongside_active_membership() {
        // The pair must stay consistent: hosts branch on the bool and render the
        // timestamp, so a `true` with no timestamp (or vice versa) would be a
        // contradiction. Also note membership is still `Member` here — that is the
        // whole window this field exists to cover.
        let ffi = ChatListRowFfi::from(ChatListRow {
            leave_requested_at_ms: Some(1_700_000_000_123),
            leave_blocked: false,
            ..sample_row()
        });

        assert!(ffi.leave_request_pending);
        assert_eq!(ffi.leave_requested_at_ms, Some(1_700_000_000_123));
        assert!(matches!(ffi.self_membership, SelfMembershipFfi::Member));

        let ffi = ChatListRowFfi::from(sample_row());
        assert!(!ffi.leave_request_pending);
        assert_eq!(ffi.leave_requested_at_ms, None);
    }

    #[test]
    fn chat_list_row_exports_pending_disband_for_composer_gating() {
        let request = cgka_traits::DisbandRequest {
            group_id: cgka_traits::GroupId::new(vec![0x11]),
            requested_at_ms: 1_700_000_000_456,
            status: cgka_traits::DisbandRequestStatus::Pending,
            last_prepared_epoch: None,
        };
        let ffi = ChatListRowFfi::from(ChatListRow {
            disbanding: true,
            disband_request: Some(request),
            ..sample_row()
        });

        assert!(ffi.disbanding);
        assert!(matches!(
            ffi.disband_request,
            Some(super::super::group::DisbandRequestFfi::Pending {
                requested_at_ms: 1_700_000_000_456
            })
        ));
    }

    #[test]
    fn chat_list_avatar_debug_redacts_key_material() {
        let key_hex = "aa".repeat(32);
        let upload_key_hex = "bb".repeat(32);
        let avatar = ChatListAvatarFfi {
            image_hash_hex: "cc".repeat(32),
            image_key_hex: key_hex.clone(),
            image_nonce_hex: "dd".repeat(12),
            image_upload_key_hex: upload_key_hex.clone(),
            media_type: Some("image/png".to_owned()),
        };
        let rendered = format!("{avatar:?}");
        assert!(!rendered.contains(&key_hex), "{rendered}");
        assert!(!rendered.contains(&upload_key_hex), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        // Non-secret fields stay visible for diagnostics.
        assert!(rendered.contains(&"cc".repeat(32)), "{rendered}");
    }
}
