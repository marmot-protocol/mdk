//! Mechanical mappings of MDK's selected presentation; localization stays on the host.
use super::{ChatListAvatarFfi, ChatListRowFfi};
use marmot_app as app;
use std::sync::Arc;

#[derive(Clone, uniffi::Enum)]
pub enum PresentationTextFfi {
    Literal { text: String },
    UnnamedGroup { member_count: Option<u64> },
    UnavailableConversation,
}
#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum PresentationSourceFfi {
    Group,
    PeerProfile,
    PeerFallback,
    GroupFallback,
    UnknownFallback,
}
#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum PresentationResolutionFfi {
    Cached,
    LastKnown,
    Fallback,
}
#[derive(Clone, uniffi::Enum)]
pub enum SelectedAvatarFfi {
    RemoteImage {
        url: String,
        cache_key: String,
    },
    EncryptedGroupImage {
        image: ChatListAvatarFfi,
        cache_key: String,
    },
    Placeholder {
        stable_seed: String,
        source: PresentationSourceFfi,
    },
}
#[derive(Clone, uniffi::Record)]
pub struct ConversationPresentationFfi {
    pub title: PresentationTextFfi,
    pub avatar: SelectedAvatarFfi,
    pub title_source: PresentationSourceFfi,
    pub avatar_source: PresentationSourceFfi,
    pub peer_id: Option<String>,
    pub resolution: PresentationResolutionFfi,
    /// The group's latest agent session title, the same value as
    /// `ChatListRowFfi::agent_session`.
    pub agent_session: Option<super::AgentSessionTitleFfi>,
}
#[derive(Clone, uniffi::Record)]
pub struct PresentationVersionFfi {
    pub account_store_epoch: Vec<u8>,
    pub revision: u64,
}
/// Selected preview; Message refers to `row.last_message` on this same row.
/// Hosts localize Invitation/Empty and the Draft label; no extra lookup is needed.
#[derive(Clone, uniffi::Enum)]
pub enum SelectedChatPreviewFfi {
    Draft { draft: ChatListDraftPreviewFfi },
    Message,
    Invitation,
    Empty,
}
#[derive(Clone, uniffi::Record)]
pub struct ChatListDraftPreviewFfi {
    pub text: String,
    pub text_truncated: bool,
    pub attachment_count: u64,
    pub attachment_kind: Option<super::ChatListAttachmentKindFfi>,
}
/// Advisory row gestures. Starting leave still requires authoritative preflight,
/// including admin demotion/disband decisions; this is not permission to send SelfRemove.
#[derive(Clone, Debug, Default, uniffi::Record)]
pub struct ChatListRowActionsFfi {
    pub can_mark_read: bool,
    pub can_mark_unread: bool,
    pub can_pin: bool,
    pub can_unpin: bool,
    pub can_mute: bool,
    pub can_unmute: bool,
    pub can_archive: bool,
    pub can_restore: bool,
    pub can_start_leave: bool,
    pub can_delete_local: bool,
}
impl From<app::SelectedChatPreview> for SelectedChatPreviewFfi {
    fn from(v: app::SelectedChatPreview) -> Self {
        match v {
            app::SelectedChatPreview::Draft(v) => Self::Draft {
                draft: ChatListDraftPreviewFfi {
                    text: v.text,
                    text_truncated: v.text_truncated,
                    attachment_count: v.attachment_count,
                    attachment_kind: v.attachment_kind.map(Into::into),
                },
            },
            app::SelectedChatPreview::Message => Self::Message,
            app::SelectedChatPreview::Invitation => Self::Invitation,
            app::SelectedChatPreview::Empty => Self::Empty,
        }
    }
}
impl From<app::ChatListRowActions> for ChatListRowActionsFfi {
    fn from(v: app::ChatListRowActions) -> Self {
        Self {
            can_mark_read: v.can_mark_read,
            can_mark_unread: v.can_mark_unread,
            can_pin: v.can_pin,
            can_unpin: v.can_unpin,
            can_mute: v.can_mute,
            can_unmute: v.can_unmute,
            can_archive: v.can_archive,
            can_restore: v.can_restore,
            can_start_leave: v.can_start_leave,
            can_delete_local: v.can_delete_local,
        }
    }
}
/// Read-only store/group-scoped draft metadata. No constructor or mutation capability.
#[derive(uniffi::Object)]
pub struct ChatListDraftVersionFfi {
    pub(crate) inner: app::ChatListDraftVersion,
}
impl From<app::ChatListDraftVersion> for ChatListDraftVersionFfi {
    fn from(inner: app::ChatListDraftVersion) -> Self {
        Self { inner }
    }
}
#[derive(Clone, uniffi::Record)]
pub struct PresentedChatRowFfi {
    pub draft_version: Option<Arc<ChatListDraftVersionFfi>>,
    pub preview: SelectedChatPreviewFfi,
    pub actions: ChatListRowActionsFfi,
    pub row: ChatListRowFfi,
    pub presentation: ConversationPresentationFfi,
    pub avatar_asset: Option<super::AvatarAssetFfi>,
}
#[derive(Clone, uniffi::Record)]
pub struct PresentedChatListSnapshotFfi {
    pub rows: Vec<PresentedChatRowFfi>,
    pub presentation_version: PresentationVersionFfi,
}
#[derive(Clone, uniffi::Record)]
pub struct PresentedChatListUpdateFfi {
    pub subscription_generation: String,
    pub sequence: u64,
    pub snapshot: PresentedChatListSnapshotFfi,
}

macro_rules! impl_redacted_fmt {
    ($($ty:ty),* $(,)?) => {$(impl std::fmt::Debug for $ty {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct(stringify!($ty)).finish_non_exhaustive() }
    })*};
}
impl_redacted_fmt!(
    SelectedChatPreviewFfi,
    ChatListDraftPreviewFfi,
    PresentationTextFfi,
    SelectedAvatarFfi,
    ConversationPresentationFfi,
    PresentationVersionFfi,
    PresentedChatRowFfi,
    PresentedChatListSnapshotFfi,
    PresentedChatListUpdateFfi
);
impl From<app::PresentationText> for PresentationTextFfi {
    fn from(v: app::PresentationText) -> Self {
        match v {
            app::PresentationText::Literal(text) => Self::Literal { text },
            app::PresentationText::UnnamedGroup { member_count } => {
                Self::UnnamedGroup { member_count }
            }
            app::PresentationText::UnavailableConversation => Self::UnavailableConversation,
        }
    }
}
impl From<app::PresentationSource> for PresentationSourceFfi {
    fn from(v: app::PresentationSource) -> Self {
        match v {
            app::PresentationSource::Group => Self::Group,
            app::PresentationSource::PeerProfile => Self::PeerProfile,
            app::PresentationSource::PeerFallback => Self::PeerFallback,
            app::PresentationSource::GroupFallback => Self::GroupFallback,
            app::PresentationSource::UnknownFallback => Self::UnknownFallback,
        }
    }
}
impl From<app::PresentationResolution> for PresentationResolutionFfi {
    fn from(v: app::PresentationResolution) -> Self {
        match v {
            app::PresentationResolution::Cached => Self::Cached,
            app::PresentationResolution::LastKnown => Self::LastKnown,
            app::PresentationResolution::Fallback => Self::Fallback,
        }
    }
}
impl From<app::SelectedAvatar> for SelectedAvatarFfi {
    fn from(v: app::SelectedAvatar) -> Self {
        match v {
            app::SelectedAvatar::RemoteImage { url, cache_key } => {
                Self::RemoteImage { url, cache_key }
            }
            app::SelectedAvatar::EncryptedGroupImage { image, cache_key } => {
                Self::EncryptedGroupImage {
                    image: image.into(),
                    cache_key,
                }
            }
            app::SelectedAvatar::Placeholder {
                stable_seed,
                source,
            } => Self::Placeholder {
                stable_seed,
                source: source.into(),
            },
        }
    }
}
impl From<app::ConversationPresentation> for ConversationPresentationFfi {
    fn from(v: app::ConversationPresentation) -> Self {
        Self {
            title: v.title.into(),
            avatar: v.avatar.into(),
            title_source: v.title_source.into(),
            avatar_source: v.avatar_source.into(),
            peer_id: v.peer_id,
            resolution: v.resolution.into(),
            agent_session: v.agent_session.map(Into::into),
        }
    }
}
impl From<app::ChatPresentationVersion> for PresentationVersionFfi {
    fn from(v: app::ChatPresentationVersion) -> Self {
        Self {
            account_store_epoch: v.store_epoch,
            revision: v.revision,
        }
    }
}
impl From<app::PresentedChatRow> for PresentedChatRowFfi {
    fn from(v: app::PresentedChatRow) -> Self {
        Self {
            draft_version: v.draft_version.map(|version| Arc::new(version.into())),
            preview: v.preview.into(),
            actions: v.actions.into(),
            avatar_asset: v.avatar_asset.map(Into::into),
            row: v.row.into(),
            presentation: v.presentation.into(),
        }
    }
}
impl From<app::PresentedChatListSnapshot> for PresentedChatListSnapshotFfi {
    fn from(v: app::PresentedChatListSnapshot) -> Self {
        Self {
            rows: v.rows.into_iter().map(Into::into).collect(),
            presentation_version: v.presentation_version.into(),
        }
    }
}
impl From<app::PresentedChatListUpdate> for PresentedChatListUpdateFfi {
    fn from(v: app::PresentedChatListUpdate) -> Self {
        Self {
            subscription_generation: v.subscription_generation,
            sequence: v.sequence,
            snapshot: v.snapshot.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_previews_keep_drafts_and_localization_choices_distinct() {
        for (native, expected) in [
            (
                app::SelectedChatPreview::Message,
                SelectedChatPreviewFfi::Message,
            ),
            (
                app::SelectedChatPreview::Invitation,
                SelectedChatPreviewFfi::Invitation,
            ),
            (
                app::SelectedChatPreview::Empty,
                SelectedChatPreviewFfi::Empty,
            ),
        ] {
            assert_eq!(
                std::mem::discriminant(&SelectedChatPreviewFfi::from(native)),
                std::mem::discriminant(&expected)
            );
        }
        let draft = SelectedChatPreviewFfi::from(app::SelectedChatPreview::Draft(
            app::ChatListDraftPreview {
                text: "draft text".into(),
                text_truncated: false,
                attachment_count: 0,
                attachment_kind: None,
            },
        ));
        assert!(
            matches!(draft, SelectedChatPreviewFfi::Draft { draft } if draft.text == "draft text" && !draft.text_truncated && draft.attachment_count == 0 && draft.attachment_kind.is_none())
        );
        // Native list previews truncate by characters to1024, leaving composer text intact.
        let draft = SelectedChatPreviewFfi::from(app::SelectedChatPreview::Draft(
            app::ChatListDraftPreview {
                text: "é".repeat(1024),
                text_truncated: true,
                attachment_count: 1,
                attachment_kind: Some(app::ChatListAttachmentKind::File),
            },
        ));
        assert!(
            matches!(draft, SelectedChatPreviewFfi::Draft { draft } if draft.text == "é".repeat(1024) && draft.text_truncated && draft.attachment_count == 1 && matches!(draft.attachment_kind, Some(super::super::ChatListAttachmentKindFfi::File)))
        );
    }

    #[test]
    fn unavailable_and_retained_presentations_keep_their_host_choices() {
        assert!(matches!(
            PresentationTextFfi::from(app::PresentationText::UnavailableConversation),
            PresentationTextFfi::UnavailableConversation
        ));
        for (native, expected) in [
            (
                app::PresentationSource::PeerFallback,
                PresentationSourceFfi::PeerFallback,
            ),
            (
                app::PresentationSource::UnknownFallback,
                PresentationSourceFfi::UnknownFallback,
            ),
        ] {
            assert_eq!(
                std::mem::discriminant(&PresentationSourceFfi::from(native)),
                std::mem::discriminant(&expected)
            );
        }
        assert!(matches!(
            PresentationResolutionFfi::from(app::PresentationResolution::LastKnown),
            PresentationResolutionFfi::LastKnown
        ));
        // The real cached peer/group/fallback choices remain with commands/presentation.
    }

    #[test]
    fn encrypted_group_avatar_keeps_its_tag_and_material() {
        // Native selection requires32-byte hash/keys,12-byte nonce and a SHA256-sized
        // cache key. This owns the DTO tag/payload, not image acquisition or key framing.
        let avatar = SelectedAvatarFfi::from(app::SelectedAvatar::EncryptedGroupImage {
            image: app::ChatListAvatar {
                image_hash_hex: "11".repeat(32),
                image_key_hex: "22".repeat(32),
                image_nonce_hex: "33".repeat(12),
                image_upload_key_hex: "44".repeat(32),
                media_type: Some("image/png".into()),
            },
            cache_key: "55".repeat(32),
        });
        let SelectedAvatarFfi::EncryptedGroupImage { image, cache_key } = avatar else {
            panic!("encrypted group avatar lost its host tag")
        };
        assert_eq!(
            (
                image.image_hash_hex,
                image.image_key_hex,
                image.image_nonce_hex,
                image.image_upload_key_hex,
                image.media_type.as_deref(),
                cache_key
            ),
            (
                "11".repeat(32),
                "22".repeat(32),
                "33".repeat(12),
                "44".repeat(32),
                Some("image/png"),
                "55".repeat(32)
            )
        );
    }

    #[test]
    fn selected_presentations_redact_text_and_references() {
        let text = PresentationTextFfi::Literal {
            text: "PRIVATE_TITLE".into(),
        };
        let avatar = SelectedAvatarFfi::RemoteImage {
            url: "https://PRIVATE_HOST/avatar".into(),
            cache_key: "PRIVATE_CACHE_KEY".into(),
        };
        let draft = ChatListDraftPreviewFfi {
            text: "PRIVATE_DRAFT".into(),
            text_truncated: false,
            attachment_count: 1,
            attachment_kind: Some(super::super::ChatListAttachmentKindFfi::Photo),
        };
        let version = PresentationVersionFfi {
            account_store_epoch: vec![137, 211, 253],
            revision: 1,
        };
        let presentation = ConversationPresentationFfi {
            agent_session: None,
            title: text.clone(),
            avatar: avatar.clone(),
            title_source: PresentationSourceFfi::Group,
            avatar_source: PresentationSourceFfi::Group,
            peer_id: Some("PRIVATE_PEER".into()),
            resolution: PresentationResolutionFfi::Cached,
        };
        let encrypted_avatar = SelectedAvatarFfi::EncryptedGroupImage {
            image: ChatListAvatarFfi {
                image_hash_hex: "PRIVATE_AVATAR_HASH".into(),
                image_key_hex: "PRIVATE_AVATAR_KEY".into(),
                image_nonce_hex: "PRIVATE_AVATAR_NONCE".into(),
                image_upload_key_hex: "PRIVATE_AVATAR_UPLOAD_KEY".into(),
                media_type: Some("image/PRIVATE_TYPE".into()),
            },
            cache_key: "PRIVATE_ENCRYPTED_CACHE_KEY".into(),
        };
        let row = PresentedChatRowFfi {
            draft_version: None,
            preview: SelectedChatPreviewFfi::Draft {
                draft: draft.clone(),
            },
            actions: ChatListRowActionsFfi::default(),
            row: ChatListRowFfi::from(app::ChatListRow {
                agent_session: None,
                group_id_hex: "PRIVATE_GROUP".into(),
                pinned: false,
                pinned_position: None,
                archived: false,
                pending_confirmation: false,
                lifecycle_state: cgka_traits::GroupLifecycleState::Stable,
                disbanding: false,
                disband_request: None,
                title: "PRIVATE_ROW_TITLE".into(),
                group_name: "PRIVATE_GROUP_NAME".into(),
                avatar_url: Some("https://PRIVATE_ROW_HOST/avatar".into()),
                avatar: None,
                last_message: None,
                unread_count: 1,
                has_unread: true,
                manually_marked_unread: false,
                unread_mention_count: 0,
                has_unread_mention: false,
                first_unread_message_id_hex: Some("PRIVATE_UNREAD_MESSAGE".into()),
                last_read_message_id_hex: Some("PRIVATE_READ_MESSAGE".into()),
                last_read_timeline_at: Some(1),
                conversation_created_at: 1,
                activity_sort_at: 2,
                updated_at: 3,
                self_membership: app::SelfMembership::Member,
                conversation_kind: app::ChatConversationKind::Group,
                muted: false,
                muted_until_ms: None,
                leave_requested_at_ms: None,
                leave_blocked: false,
            }),
            presentation: presentation.clone(),
            avatar_asset: None,
        };
        let snapshot = PresentedChatListSnapshotFfi {
            rows: vec![row.clone()],
            presentation_version: version.clone(),
        };
        let values: Vec<Box<dyn std::fmt::Debug>> = vec![
            Box::new(text.clone()),
            Box::new(avatar.clone()),
            Box::new(SelectedAvatarFfi::Placeholder {
                stable_seed: "PRIVATE_SEED".into(),
                source: PresentationSourceFfi::Group,
            }),
            Box::new(encrypted_avatar),
            Box::new(presentation),
            Box::new(row),
            Box::new(draft.clone()),
            Box::new(SelectedChatPreviewFfi::Draft { draft }),
            Box::new(version),
            Box::new(snapshot.clone()),
            Box::new(PresentedChatListUpdateFfi {
                subscription_generation: "PRIVATE_GENERATION".into(),
                sequence: 1,
                snapshot,
            }),
        ];
        for value in values {
            let formatted = format!("{value:?}");
            for private in ["PRIVATE_", "137", "211", "253"] {
                assert!(
                    !formatted.contains(private),
                    "presentation debug leaked {private}: {formatted}"
                );
            }
        }
    }
}
