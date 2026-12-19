//! FFI-friendly value types and conversions from marmot-app's internal types.
//!
//! Internal Rust types that don't map cleanly to UniFFI (byte newtypes,
//! enums-of-structs with associated payloads, types that aren't `Send`) are
//! re-exposed as plain records/enums here. Conversion is one-way for now
//! (Rust → FFI). When the iOS side needs to round-trip data back into
//! marmot-app we'll add the reverse direction explicitly.
//!
//! The conversions are split by domain into sibling sub-modules; every public
//! item is re-exported here so the rest of the crate keeps reaching them at
//! `crate::conversions::*`.

macro_rules! redact {
    ($t:ty) => {
        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($t)).finish_non_exhaustive()
            }
        }
    };
}

mod product_analytics;
pub use product_analytics::*;
mod account;
mod audit;
mod backups;
mod chat_list;
mod common;
mod compromise_warning;
mod device_link;
mod device_security;
mod directory_search;
mod draft;
mod emoji_set;
mod event;
mod follow_availability;
mod group;
mod history_import;
mod history_notice;
mod linked_device;
mod maintenance;
mod media;
mod message;
mod notification;
mod onboarding;
mod peer_pq_keys;
mod push;
mod reference;
mod relay;
mod sign_in;
mod sticker;
mod telemetry;
mod timeline;

pub(super) fn saturating_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

pub use account::*;
pub use audit::*;
pub use backups::*;
pub use chat_list::*;
pub use common::*;
pub use compromise_warning::*;
pub use device_link::*;
pub use device_security::*;
pub use directory_search::*;
pub use draft::*;
pub use emoji_set::*;
pub use event::*;
pub use follow_availability::*;
pub use group::*;
pub use history_import::*;
pub use history_notice::*;
pub use linked_device::*;
pub use maintenance::*;
pub use media::*;
pub use message::*;
pub use notification::*;
pub use onboarding::*;
pub use peer_pq_keys::*;
pub use push::*;
pub use reference::*;
pub use relay::*;
pub use sign_in::*;
pub use sticker::*;
pub use telemetry::*;
pub use timeline::*;

#[cfg(test)]
mod tests {
    #[test]
    fn redacting_attachment_and_avatar_records_hide_payloads() {
        let status = AttachmentTransferStatusFfi {
            reference: Some("PRIVATE_TRANSFER_REFERENCE".into()),
            state: AttachmentTransferStateFfi::Ready,
            policy_block_reason: None,
            attempt: 1,
            received: 3,
            total: Some(3),
            retry_at: None,
        };
        let account_entry = AccountAttachmentEntryFfi {
            metadata_limited: false,
            group_id_hex: "PRIVATE_ACCOUNT_GROUP".into(),
            entry: AttachmentEntryFfi {
                message_id_hex: "PRIVATE_ATTACHMENT_MESSAGE".into(),
                source_message_id_hex: "PRIVATE_ATTACHMENT_SOURCE".into(),
                sender: "PRIVATE_ATTACHMENT_SENDER".into(),
                timeline_at: 1,
                received_at: 2,
                source_epoch: Some(3),
                category: AttachmentCategoryFfi::Image,
                role: AttachmentRoleFfi::Shared,
                attachment: MediaAttachmentOutcomeFfi::Accepted {
                    attachment_index: 0,
                    reference: MediaAttachmentReferenceFfi {
                        locators: vec![MediaLocatorFfi {
                            kind: "url".into(),
                            value: "https://PRIVATE_ATTACHMENT_HOST/image".into(),
                        }],
                        ciphertext_sha256: "PRIVATE_CIPHERTEXT_HASH".into(),
                        plaintext_sha256: "PRIVATE_PLAINTEXT_HASH".into(),
                        nonce_hex: "PRIVATE_NONCE".into(),
                        file_name: "PRIVATE_FILE_NAME".into(),
                        media_type: "image/PRIVATE_TYPE".into(),
                        version: EncryptedMediaVersionFfi::V2,
                        source_epoch: 3,
                        source_epoch_identity: Some("PRIVATE_EPOCH_IDENTITY".into()),
                        dim: Some("PRIVATE_DIM".into()),
                        thumbhash: Some("PRIVATE_THUMBHASH".into()),
                        display_name: "PRIVATE_DISPLAY_NAME".into(),
                    },
                },
            },
        };
        let values: Vec<Box<dyn std::fmt::Debug>> = vec![
            Box::new(AttachmentHandoffFfi {
                lease: "PRIVATE_LEASE".into(),
                path: "/PRIVATE_PATH/plaintext".into(),
                byte_count: 3,
                media_type: "PRIVATE_MEDIA_TYPE".into(),
                file_name: "PRIVATE_FILE_NAME".into(),
                verification: AttachmentVerificationFfi {
                    kind: AttachmentKindFfi::Pdf,
                    declared_media_type: "PRIVATE_DECLARED_TYPE".into(),
                    declared_match: AttachmentDeclaredMatchFfi::Matches,
                    open_class: AttachmentOpenClassFfi::Document,
                    file_name: "PRIVATE_VERIFIED_NAME".into(),
                },
            }),
            Box::new(AttachmentVerificationFfi {
                kind: AttachmentKindFfi::Zip,
                declared_media_type: "PRIVATE_DECLARED_TYPE".into(),
                declared_match: AttachmentDeclaredMatchFfi::Differs,
                open_class: AttachmentOpenClassFfi::Archive,
                file_name: "PRIVATE_VERIFIED_NAME".into(),
            }),
            Box::new(AttachmentLocalTargetFfi {
                message_id_hex: "PRIVATE_MESSAGE".into(),
                source_message_id_hex: "PRIVATE_SOURCE".into(),
                attachment_index: 0,
            }),
            Box::new(AttachmentLocalAssetFfi {
                reference: Some("PRIVATE_ASSET".into()),
                byte_count: 3,
                verification: None,
            }),
            Box::new(AttachmentLocalBytesFfi {
                available: true,
                bytes: vec![137, 211, 253],
            }),
            Box::new(AvatarAssetFfi {
                target: "PRIVATE_AVATAR_TARGET".into(),
                reference: Some("PRIVATE_AVATAR_REFERENCE".into()),
                availability: AvatarAvailabilityFfi::Ready,
                acquisition: Some(AvatarAcquisitionStateFfi::Idle),
                content_revision: 1,
                byte_count: 3,
            }),
            Box::new(AvatarBytesFfi {
                reference: "PRIVATE_AVATAR_REFERENCE".into(),
                availability: AvatarAvailabilityFfi::Ready,
                content_revision: 1,
                byte_count: 3,
                deferred: false,
                bytes: vec![137, 211, 253],
                media_type: Some("PRIVATE_MEDIA_TYPE".into()),
                width: 1,
                height: 1,
            }),
            Box::new(account_entry.entry.clone()),
            Box::new(account_entry),
            Box::new(status.clone()),
            Box::new(AttachmentTransferSnapshotFfi {
                items: vec![status],
            }),
        ];
        for value in values {
            let formatted = format!("{value:?}");
            for private in ["PRIVATE_", "137", "211", "253"] {
                assert!(
                    !formatted.contains(private),
                    "redacting record leaked {private}: {formatted}"
                );
            }
        }
    }

    use super::*;
    use crate::markdown::{MarkdownBlockFfi, MarkdownDocumentFfi, MarkdownInlineFfi};
    use marmot_app::{
        AppMessageRecord, TimelineMessageRecord, TimelinePage, TimelineReactionSummary,
        TimelineReplyPreview, TimelineUserReaction,
    };
    use std::collections::BTreeMap;

    #[test]
    fn count_conversion_saturates_instead_of_wrapping() {
        for (value, expected) in [
            (0, 0),
            (1, 1),
            (u32::MAX as usize, u32::MAX),
            (usize::MAX, u32::MAX),
        ] {
            assert_eq!(super::saturating_u32(value), expected);
        }
        #[cfg(target_pointer_width = "64")]
        assert_eq!(super::saturating_u32(u32::MAX as usize + 1), u32::MAX);
    }

    fn group(admins: Vec<&str>) -> AppGroupRecordFfi {
        AppGroupRecordFfi {
            group_id_hex: "01".repeat(32),
            protocol_profile: AppProtocolProfileFfi::Legacy,
            endpoint: "marmot:group:01".into(),
            profile_present: true,
            name: "Test".into(),
            description: String::new(),
            admins: admins.into_iter().map(ToOwned::to_owned).collect(),
            relays: vec![],
            nostr_group_id_hex: "02".repeat(32),
            avatar_url: None,
            avatar_dim: None,
            avatar_thumbhash: None,
            image_hash_hex: None,
            encrypted_media: AppGroupEncryptedMediaComponentFfi {
                component_id: 0x8008,
                component: "marmot.group.encrypted-media.v1".into(),
                required: true,
                version: Some(EncryptedMediaVersionFfi::V1),
                media_format: "encrypted-media-v1".into(),
                allowed_locator_kinds: vec!["blossom-v1".into()],
                default_blob_endpoints: vec![AppBlobEndpointFfi {
                    locator_kind: "blossom-v1".into(),
                    base_url: "https://blossom.primal.net".into(),
                }],
            },
            disappearing_message_secs: 0,
            archived: false,
            pending_confirmation: false,
            unrecoverable: false,
            self_membership: SelfMembershipFfi::Member,
            leave_request_pending: false,
            leave_requested_at_ms: None,
            leave_blocked: false,
            disbanding: false,
            disband_request: None,
            disbanded: false,
            reinitialized: false,
            successor_group_id_hex: None,
            successor_status: None,
            welcomer_account_id_hex: None,
            via_welcome_message_id_hex: None,
        }
    }

    fn member(member_id_hex: &str, is_admin: bool, is_self: bool) -> GroupMemberDetailsFfi {
        GroupMemberDetailsFfi {
            member_id_hex: member_id_hex.to_owned(),
            account: None,
            local: is_self,
            is_admin,
            is_self,
            npub: "npub1placeholder".into(),
            display_name: None,
            device_count: 1,
        }
    }

    fn mls_state() -> AppGroupMlsStateFfi {
        AppGroupMlsStateFfi {
            group_id_hex: "01".repeat(16),
            protocol_profile: AppProtocolProfileFfi::Current,
            lifecycle_state: GroupLifecycleStateFfi::Stable,
            epoch: 1,
            member_count: 2,
            unrecoverable: false,
            required_app_components: vec![],
            disbanding_enabled: true,
            disbanding: false,
            has_disbanding_blockers: false,
            own_account_blocks_disbanding: false,
            disbanding_blockers: vec![],
            disband_request: None,
            convergence_parked: false,
            encryption_status: GroupEncryptionStatusFfi::Classical,
        }
    }

    #[test]
    fn conversation_management_suppresses_actions_for_inactive_projection() {
        let self_id = "aa4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        for scenario in 0..4 {
            let mut group = group(vec![self_id]);
            match scenario {
                0 => group.pending_confirmation = true,
                1 => group.self_membership = SelfMembershipFfi::Left,
                2 => group.self_membership = SelfMembershipFfi::Removed,
                _ => group.unrecoverable = true,
            }
            let details = GroupDetailsFfi {
                group,
                // Retained historical roster is not current mutation authority.
                members: vec![member(self_id, true, true)],
                mls_state: mls_state(),
            };
            let state = group_management_state_ffi(self_id, &details, false);
            assert!(!state.can_invite, "inactive scenario {scenario}");
            assert_eq!(state.is_self_admin, matches!(scenario, 0 | 3));
            assert_eq!(state.is_last_admin, matches!(scenario, 0 | 3));
            // Declining a pending invitation is a Leave: an admin invitee
            // demotes first unless Leave steps it down (mdk#3014 interim).
            assert_eq!(state.requires_self_demote_before_leave, scenario == 0);
            assert!(
                !group_management_state_ffi(self_id, &details, true)
                    .requires_self_demote_before_leave
            );
            assert!(!state.can_disband);
        }
    }

    #[test]
    fn group_management_state_asks_the_host_to_demote_without_device_groups() {
        let self_id = "aa4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let bob_id = "bb4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let mut details = GroupDetailsFfi {
            group: group(vec![self_id]),
            members: vec![member(self_id, true, true), member(bob_id, false, false)],
            mls_state: mls_state(),
        };

        // Device groups off (mdk#3014 interim): an admin demotes first,
        // as before 0.15, whether or not another admin remains.
        let state = group_management_state_ffi(self_id, &details, false);
        assert!(state.is_self_admin);
        assert!(state.is_last_admin);
        assert!(state.can_invite);
        assert!(!state.can_leave);
        assert!(state.requires_self_demote_before_leave);
        let self_action = state
            .member_actions
            .iter()
            .find(|action| action.member_id_hex == self_id)
            .expect("self action");
        assert!(!self_action.can_remove);
        assert!(!self_action.can_demote);
        let bob_action = state
            .member_actions
            .iter()
            .find(|action| action.member_id_hex == bob_id)
            .expect("bob action");
        assert!(bob_action.can_remove);
        assert!(bob_action.can_promote);
        assert!(!bob_action.can_demote);
        // Device groups on: the last admin still cannot leave, but core
        // performs any eligible demotion (D99).
        let state = group_management_state_ffi(self_id, &details, true);
        assert!(!state.can_leave);
        assert!(!state.requires_self_demote_before_leave);

        details.group.admins.push(bob_id.to_owned());
        details.members[1].is_admin = true;
        let state = group_management_state_ffi(self_id, &details, false);
        assert!(state.is_self_admin);
        assert!(!state.is_last_admin);
        assert!(!state.can_leave);
        assert!(state.requires_self_demote_before_leave);
        // A coadmin may leave directly with device groups on.
        let state = group_management_state_ffi(self_id, &details, true);
        assert!(state.can_leave);
        assert!(!state.requires_self_demote_before_leave);
    }

    #[test]
    fn group_conversation_snapshot_derives_management_from_returned_details() {
        let self_id = "aa4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let bob_id = "bb4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let details = GroupDetailsFfi {
            group: group(vec![self_id]),
            members: vec![member(self_id, true, true), member(bob_id, false, false)],
            mls_state: mls_state(),
        };

        let snapshot = group_conversation_snapshot_ffi(self_id, details, false);

        assert_eq!(snapshot.details.mls_state.epoch, 1);
        assert_eq!(snapshot.details.members.len(), 2);
        assert!(snapshot.management_state.is_self_admin);
        assert!(snapshot.management_state.is_last_admin);
        assert!(!snapshot.management_state.can_leave);
        assert!(snapshot.management_state.requires_self_demote_before_leave);
        assert_eq!(
            snapshot.management_state.member_actions.len(),
            snapshot.details.members.len()
        );
    }

    #[test]
    fn group_management_state_suppresses_leave_while_a_request_is_pending() {
        // A non-admin member normally has `can_leave`. Once a leave is durable the
        // engine rejects a second same-epoch request, so the affordance has to go
        // away. A non-admin never needs the demotion flag.
        let self_id = "aa4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let bob_id = "bb4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let mut leaving = group(vec![bob_id]);
        leaving.leave_request_pending = true;
        leaving.leave_requested_at_ms = Some(1_700_000_000_123);
        let details = GroupDetailsFfi {
            group: leaving,
            members: vec![member(self_id, false, true), member(bob_id, true, false)],
            mls_state: mls_state(),
        };

        let state = group_management_state_ffi(self_id, &details, false);

        assert!(!state.can_leave);
        assert!(!state.requires_self_demote_before_leave);
        assert!(state.leave_request_pending);
        assert_eq!(state.leave_requested_at_ms, Some(1_700_000_000_123));

        // Same roster without the pending request: Leave is offered again.
        let details = GroupDetailsFfi {
            group: group(vec![bob_id]),
            members: details.members,
            mls_state: mls_state(),
        };
        let state = group_management_state_ffi(self_id, &details, false);
        assert!(state.can_leave);
        assert!(!state.leave_request_pending);
        assert_eq!(state.leave_requested_at_ms, None);
    }

    #[test]
    fn disband_gate_and_terminal_state_disable_every_management_action() {
        let self_id = "aa4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let bob_id = "bb4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let members = vec![member(self_id, true, true), member(bob_id, false, false)];

        for terminal in [false, true] {
            let mut mls = mls_state();
            if terminal {
                mls.lifecycle_state = GroupLifecycleStateFfi::Disbanded;
            } else {
                mls.disbanding = true;
                mls.disband_request = Some(DisbandRequestFfi::Pending {
                    requested_at_ms: 1_700_000_000_123,
                });
            }
            let state = group_management_state_ffi(
                self_id,
                &GroupDetailsFfi {
                    group: group(vec![self_id]),
                    members: members.clone(),
                    mls_state: mls,
                },
                false,
            );

            assert!(!state.can_invite);
            assert!(!state.can_leave);
            assert!(!state.requires_self_demote_before_leave);
            assert!(!state.can_enable_disbanding);
            assert!(!state.can_disband);
            assert_eq!(state.disbanding, !terminal);
            assert!(
                state.member_actions.iter().all(|action| {
                    !action.can_remove && !action.can_promote && !action.can_demote
                })
            );
        }
    }

    #[test]
    fn disband_management_actions_require_admin_support_and_enablement() {
        let self_id = "aa4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let bob_id = "bb4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let group = group(vec![self_id]);

        let mut disabled = mls_state();
        disabled.disbanding_enabled = false;
        let state = group_management_state_ffi(
            self_id,
            &GroupDetailsFfi {
                group: group.clone(),
                members: vec![member(self_id, true, true), member(bob_id, false, false)],
                mls_state: disabled.clone(),
            },
            false,
        );
        assert!(state.can_enable_disbanding);
        assert!(!state.can_disband);

        // An account without support holds disbanding back. Only an admin
        // gets the list, so the group-wide flag decides the capability.
        disabled.has_disbanding_blockers = true;
        disabled.disbanding_blockers = vec![bob_id.to_owned()];
        let state = group_management_state_ffi(
            self_id,
            &GroupDetailsFfi {
                group: group.clone(),
                members: vec![member(self_id, true, true), member(bob_id, false, false)],
                mls_state: disabled,
            },
            false,
        );
        assert!(!state.can_enable_disbanding);
        assert!(!state.can_disband);
        assert_eq!(state.disbanding_blockers, vec![bob_id]);

        let state = group_management_state_ffi(
            self_id,
            &GroupDetailsFfi {
                group: group.clone(),
                members: vec![member(self_id, true, true), member(bob_id, false, false)],
                mls_state: mls_state(),
            },
            false,
        );
        assert!(!state.can_enable_disbanding);
        assert!(state.can_disband);

        let state = group_management_state_ffi(
            self_id,
            &GroupDetailsFfi {
                group,
                members: vec![member(self_id, false, true), member(bob_id, true, false)],
                mls_state: mls_state(),
            },
            false,
        );
        assert!(!state.can_enable_disbanding);
        assert!(!state.can_disband);
    }

    #[test]
    fn timeline_message_record_ffi_preserves_materialized_metadata() {
        let record = TimelineMessageRecord {
            client_token: None,
            has_reports: false,
            group_system: None,
            poll: None,
            edit: None,
            message_id_hex: "message-1".to_owned(),
            source_message_id_hex: Some("source-1".to_owned()),
            source_epoch: Some(7),
            retention_seconds: Some(300),
            retention_expires_at: Some(310),
            direction: "received".to_owned(),
            group_id_hex: "11".repeat(32),
            sender: "aa".repeat(32),
            plaintext: "hello".to_owned(),
            kind: 9,
            tags: vec![vec!["q".to_owned(), "parent".to_owned()]],
            timeline_at: 10,
            received_at: 11,
            reply_to_message_id_hex: Some("parent".to_owned()),
            reply_preview: Some(TimelineReplyPreview {
                message_id_hex: "parent".to_owned(),
                reply_to_message_id_hex: None,
                sender: "bb".repeat(32),
                plaintext: "parent text".to_owned(),
                kind: 9,
                tags: Vec::new(),
                source_epoch: None,
                retention_seconds: None,
                retention_expires_at: None,
                media: None,
                deleted: false,
                deletion_source: Default::default(),
                invalidation_status: Some("LosingBranch".to_owned()),
                thread: None,
            }),
            thread: None,
            media: Some(serde_json::json!({
                "imeta": [["imeta", "url https://blob.example/file"]]
            })),
            reactions: TimelineReactionSummary {
                by_emoji: BTreeMap::from([("+".to_owned(), vec!["bob".to_owned()])]),
                user_reactions: vec![TimelineUserReaction {
                    reaction_message_id_hex: "reaction-1".to_owned(),
                    target_message_id_hex: "message-1".to_owned(),
                    sender: "bob".to_owned(),
                    emoji: "+".to_owned(),
                    reacted_at: 12,
                }],
            },
            deleted: true,
            deletion_source: Default::default(),
            deleted_by_message_id_hex: Some("delete-1".to_owned()),
            invalidation_status: None,
            recipient_confirmed: false,
            imported_from: None,
            history_import_provenance: None,
            agent_item: None,
            timeline_order_seq: 0,
            lineage_hop_index: 0,
            agent_item_first_event_missing: false,
        };

        let page = TimelinePageFfi::from(TimelinePage {
            messages: vec![record],
            has_more_before: true,
            has_more_after: false,
        });

        assert!(page.has_more_before);
        assert!(!page.has_more_after);
        let message = &page.messages[0];
        assert_eq!(message.message_id_hex, "message-1");
        assert_eq!(message.source_message_id_hex.as_deref(), Some("source-1"));
        assert_eq!(message.source_epoch, Some(7));
        assert_eq!(message.retention_seconds, Some(300));
        assert_eq!(message.retention_expires_at, Some(310));
        assert_eq!(message.reply_to_message_id_hex.as_deref(), Some("parent"));
        assert!(matches!(
            &message.content_tokens.blocks[0],
            MarkdownBlockFfi::Paragraph { inlines }
                if matches!(
                    &inlines[0],
                    MarkdownInlineFfi::Text { content } if content == "hello"
                )
        ));
        let preview = message.reply_preview.as_ref().expect("reply preview");
        assert_eq!(preview.message_id_hex, "parent");
        assert_eq!(preview.sender, "bb".repeat(32));
        assert_eq!(preview.plaintext, "parent text");
        assert!(matches!(
            &preview.content_tokens.blocks[0],
            MarkdownBlockFfi::Paragraph { inlines }
                if matches!(
                    &inlines[0],
                    MarkdownInlineFfi::Text { content } if content == "parent text"
                )
        ));
        assert!(!preview.deleted);
        assert_eq!(message.tags[0].values, vec!["q", "parent"]);
        assert_eq!(
            message.media_json.as_deref(),
            Some(r#"{"imeta":[["imeta","url https://blob.example/file"]]}"#)
        );
        assert!(message.group_system.is_none());
        assert_eq!(message.reactions.by_emoji[0].emoji, "+");
        assert_eq!(message.reactions.by_emoji[0].count, 1);
        assert_eq!(message.reactions.by_emoji[0].senders, vec!["bob"]);
        assert_eq!(
            message.reactions.user_reactions[0].reaction_message_id_hex,
            "reaction-1"
        );
        assert!(message.deleted);
        assert_eq!(
            message.deleted_by_message_id_hex.as_deref(),
            Some("delete-1")
        );
    }

    #[test]
    fn timeline_message_record_ffi_carries_the_agent_items_latest_version() {
        let tags = [
            ["v", "4"],
            ["state", "waiting"],
            ["title", "Allow this command?"],
            ["harness", "codex"],
            ["item_id", "call-1"],
            ["seq", "9"],
            ["fields", r#"{"type":"approval","body":{}}"#],
        ]
        .iter()
        .map(|tag| tag.iter().map(|part| (*part).to_owned()).collect())
        .collect::<Vec<Vec<String>>>();
        let mut tags = tags;
        tags.push(vec!["settles".to_owned(), "cc".repeat(32)]);
        let item = cgka_traits::AgentItem::from_tags(&tags).unwrap();
        let record = TimelineMessageRecord {
            client_token: None,
            has_reports: false,
            group_system: None,
            poll: None,
            edit: None,
            message_id_hex: "item-1".to_owned(),
            source_message_id_hex: Some("source-1".to_owned()),
            source_epoch: Some(7),
            retention_seconds: None,
            retention_expires_at: None,
            direction: "received".to_owned(),
            group_id_hex: "11".repeat(32),
            sender: "aa".repeat(32),
            plaintext: "Allow `ls`?".to_owned(),
            kind: 1201,
            tags,
            timeline_at: 10,
            received_at: 11,
            reply_to_message_id_hex: None,
            reply_preview: None,
            thread: None,
            media: None,
            reactions: TimelineReactionSummary::default(),
            deleted: false,
            deletion_source: Default::default(),
            deleted_by_message_id_hex: None,
            invalidation_status: None,
            recipient_confirmed: false,
            imported_from: None,
            history_import_provenance: None,
            agent_item: Some(item),
            timeline_order_seq: 9,
            lineage_hop_index: 0,
            agent_item_first_event_missing: false,
        };

        let message = TimelineMessageRecordFfi::from(record);
        let item = message
            .agent_item
            .expect("the parsed item crosses the binding");
        assert_eq!(item.version, 4);
        assert_eq!(item.state, AgentItemStateFfi::Waiting);
        assert_eq!(item.item_type, "approval");
        assert_eq!(item.fields_json, r#"{"type":"approval","body":{}}"#);
        assert_eq!(item.settles, ["cc".repeat(32)]);
        assert!(item.alerts);
        // The raw tags still reach the app, for tags MDK does not read.
        assert_eq!(message.tags.len(), 8);
    }

    #[test]
    fn timeline_message_record_ffi_exposes_group_system_payload() {
        let content = cgka_traits::app_event::GroupSystemEvent::new(
            cgka_traits::app_event::GROUP_SYSTEM_TYPE_MEMBER_REMOVED,
            "Member removed",
            Some(serde_json::json!({
                cgka_traits::app_event::GROUP_SYSTEM_DATA_ACTOR: "aa".repeat(32),
                cgka_traits::app_event::GROUP_SYSTEM_DATA_SUBJECT: "bb".repeat(32),
                cgka_traits::app_event::GROUP_SYSTEM_DATA_OLD_NAME: "Team One",
                cgka_traits::app_event::GROUP_SYSTEM_DATA_NAME: "Team Two",
                cgka_traits::app_event::GROUP_SYSTEM_DATA_OLD_RETENTION_SECONDS: 60,
                cgka_traits::app_event::GROUP_SYSTEM_DATA_NEW_RETENTION_SECONDS: 0,
            })),
        )
        .to_content()
        .unwrap();
        let record = TimelineMessageRecord {
            client_token: None,
            has_reports: false,
            group_system: Some({
                let mut event =
                    marmot_app::group_system_event_from_message(1210, &content).unwrap();
                event.provenance = marmot_app::GroupSystemEventProvenance::AuthenticatedGroupState;
                event
            }),
            poll: None,
            edit: None,
            message_id_hex: "system-1".to_owned(),
            source_message_id_hex: None,
            source_epoch: Some(4),
            retention_seconds: None,
            retention_expires_at: None,
            direction: "system".to_owned(),
            group_id_hex: "11".repeat(32),
            sender: "aa".repeat(32),
            plaintext: content,
            kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
            tags: vec![vec!["system".to_owned(), "member_removed".to_owned()]],
            timeline_at: 10,
            received_at: 11,
            reply_to_message_id_hex: None,
            reply_preview: None,
            thread: None,
            media: None,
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
        };

        let ffi = TimelineMessageRecordFfi::from(record);

        assert_eq!(ffi.content_tokens, MarkdownDocumentFfi::default());
        let system = ffi.group_system.expect("group system payload");
        assert_eq!(system.system_type, "member_removed");
        assert_eq!(system.text, "Member removed");
        assert_eq!(
            system.actor_account_id_hex.as_deref(),
            Some("aa".repeat(32).as_str())
        );
        assert_eq!(
            system.subject_account_id_hex.as_deref(),
            Some("bb".repeat(32).as_str())
        );
        assert_eq!(system.name.as_deref(), Some("Team Two"));
        assert_eq!(system.old_name.as_deref(), Some("Team One"));
        assert_eq!(system.old_retention_seconds, Some(60));
        assert_eq!(system.new_retention_seconds, Some(0));
    }

    #[test]
    fn timeline_message_record_ffi_ignores_malformed_group_system_payload() {
        let record = TimelineMessageRecord {
            client_token: None,
            has_reports: false,
            group_system: None,
            poll: None,
            edit: None,
            message_id_hex: "system-bad".to_owned(),
            source_message_id_hex: None,
            source_epoch: Some(4),
            retention_seconds: None,
            retention_expires_at: None,
            direction: "system".to_owned(),
            group_id_hex: "11".repeat(32),
            sender: "aa".repeat(32),
            plaintext: "not-json".to_owned(),
            kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
            tags: vec![vec!["system".to_owned(), "member_removed".to_owned()]],
            timeline_at: 10,
            received_at: 11,
            reply_to_message_id_hex: None,
            reply_preview: None,
            thread: None,
            media: None,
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
        };

        let ffi = TimelineMessageRecordFfi::from(record);

        assert!(ffi.group_system.is_none());
    }

    #[test]
    fn app_message_record_ffi_leaves_non_chat_tokens_empty() {
        let record = AppMessageRecord {
            authority: None,
            message_id_hex: "reaction-1".to_owned(),
            direction: "sent".to_owned(),
            group_id_hex: "11".repeat(32),
            sender: "aa".repeat(32),
            plaintext: "reaction".to_owned(),
            kind: 7,
            tags: vec![vec!["e".to_owned(), "target".to_owned()]],
            source_epoch: Some(4),
            retention: Some(marmot_app::AppMessageRetentionDecision::new(10, 5)),
            recorded_at: 10,
            received_at: 11,
            insert_order: 0,
            invalidated: false,
            moderation_grant: false,
        };

        let ffi = AppMessageRecordFfi::from(record.clone());

        assert_eq!(ffi.kind, 7);
        assert_eq!(ffi.content_tokens, MarkdownDocumentFfi::default());
        assert_eq!(ffi.source_epoch, Some(4));
        assert_eq!(ffi.retention_seconds, Some(5));
        assert_eq!(ffi.retention_expires_at, Some(15));
        assert!(!ffi.invalidated);

        let invalidated = AppMessageRecordFfi::from(AppMessageRecord {
            invalidated: true,
            ..record
        });
        assert!(invalidated.invalidated);
    }

    #[test]
    fn group_management_state_allows_demoting_another_admin_when_one_remains() {
        let self_id = "aa4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let bob_id = "bb4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let details = GroupDetailsFfi {
            group: group(vec![self_id, bob_id]),
            members: vec![member(self_id, true, true), member(bob_id, true, false)],
            mls_state: mls_state(),
        };

        let state = group_management_state_ffi(self_id, &details, false);

        assert!(state.is_self_admin);
        assert!(!state.is_last_admin);
        let bob_action = state
            .member_actions
            .iter()
            .find(|action| action.member_id_hex == bob_id)
            .expect("bob action");
        assert!(bob_action.can_remove);
        assert!(!bob_action.can_promote);
        assert!(bob_action.can_demote);
    }

    #[test]
    fn group_management_state_keeps_non_admin_self_to_leave_only() {
        let self_id = "aa4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let alice_id = "cc4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let details = GroupDetailsFfi {
            group: group(vec![alice_id]),
            members: vec![member(self_id, false, true), member(alice_id, true, false)],
            mls_state: mls_state(),
        };

        let state = group_management_state_ffi(self_id, &details, false);

        assert!(!state.is_self_admin);
        assert!(!state.is_last_admin);
        assert!(!state.can_invite);
        assert!(state.can_leave);
        assert!(!state.requires_self_demote_before_leave);
        assert!(
            state
                .member_actions
                .iter()
                .all(|action| !action.can_remove && !action.can_promote && !action.can_demote)
        );
    }
}

mod presentation;
pub use presentation::*;

mod chat_window;
pub use chat_window::*;

pub mod conversation_window;
pub use conversation_window::*;

mod avatar;
pub use avatar::*;

mod attachment_history;
pub use attachment_history::*;

mod attachment_access;
pub use attachment_access::*;
mod attachment_storage;
pub use attachment_storage::*;

mod attachment_controls;
pub use attachment_controls::*;

mod account_attachment_history;
pub use account_attachment_history::*;
mod startup_diagnostics;
pub use startup_diagnostics::*;
