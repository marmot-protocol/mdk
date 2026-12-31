//! Route published types to their Rust modules. The ABI fixes order, not field definitions.
use super::*;
use std::fmt::Write;

#[derive(Default)]
pub struct Owners {
    families: BTreeMap<String, BTreeMap<String, String>>,
    pub tags: BTreeMap<String, Vec<String>>,
    pub enums: BTreeMap<String, enums::Policy>,
    pub methods: BTreeSet<String>,
    pub readers: BTreeMap<String, (String, bool)>,
    pub mirrors: BTreeMap<String, String>,
    pub frees: BTreeMap<String, String>,
    pub records: BTreeMap<String, records::Record>,
    pub defaults: BTreeSet<String>,
}

// Rust paths that predate types::. Keep the export list closed: publishing a command
// under commands:: must not expose it through an unrelated feature module.
const ROOT_MODULES: &[(&str, &str, &str)] = &[
    (
        "account_attachment_history",
        "Bounded account-local attachment pages and borrowed opaque cursor ownership.",
        "commands::{marmot_account_attachment_history_page, marmot_account_attachment_history_version,
            marmot_account_attachment_page_read_free},
         commands::inputs::MarmotAccountAttachmentQuery,
         handles::{MarmotAccountAttachmentCursor, MarmotAccountAttachmentVersion,
            marmot_account_attachment_version_change_since,
            marmot_account_attachment_version_clone, marmot_account_attachment_version_free}",
    ),
    (
        "attachment_access",
        "Local verified attachment access. Blocking calls must run off the host UI thread.",
        "commands::{marmot_attachment_local_assets, marmot_open_attachment_handoff,
            marmot_release_attachment_handoff},
         commands::inputs::MarmotAttachmentLocalTarget",
    ),
    (
        "attachment_controls",
        "Attachment controls and source-bound transfer snapshots. Calls block: use off the UI thread.",
        "commands::{marmot_attachment_download_policy, marmot_attachment_transfer_snapshot,
            marmot_begin_attachment_permission_update, marmot_control_attachment,
            marmot_download_attachment_again, marmot_request_automatic_attachment,
            marmot_request_explicit_attachment, marmot_set_attachment_automatic_permission,
            marmot_set_attachment_download_policy, marmot_automatic_fetch_policy,
            marmot_set_automatic_fetch_policy, marmot_begin_network_class_update,
            marmot_set_runtime_network_class, marmot_trusted_fetch_senders,
            marmot_set_trusted_fetch_sender, marmot_clear_trusted_fetch_senders},
         commands::inputs::{MarmotAttachmentAutomaticPermissionInput,
            MarmotAttachmentDownloadPolicyInput, MarmotAutomaticFetchPolicyInput}",
    ),
    (
        "attachment_history",
        "Local attachment discovery and opaque process-local cursor/version ownership.",
        "commands::{marmot_attachment_history_page, marmot_attachment_history_version,
            marmot_attachment_page_read_free, marmot_reaction_attachment},
         handles::{MarmotAttachmentHistoryCursor, MarmotAttachmentHistoryVersion,
            marmot_attachment_history_version_change_since,
            marmot_attachment_history_version_clone, marmot_attachment_history_version_free}",
    ),
    (
        "attachment_storage",
        "Manage storage: usage, largest-first listings with borrowed opaque cursors, and bulk removal. Calls block: use off the UI thread.",
        "commands::{marmot_attachment_storage_by_chat, marmot_chat_storage_page_free,
            marmot_largest_retained_attachments, marmot_retained_attachments_page_free,
            marmot_attachment_storage_usage, marmot_remove_chat_attachments,
            marmot_remove_attachments_older_than, marmot_attachment_keep_media,
            marmot_set_attachment_keep_media, marmot_attachment_removals},
         handles::{MarmotChatStorageCursor, MarmotRetainedAttachmentsCursor}",
    ),
    (
        "file_media",
        "File-backed media inputs and thread-safe operation control. No payload arrays cross the ABI.",
        "commands::{marmot_upload_media_files, marmot_upload_media_files_with_client_token},
         commands::inputs::{MarmotMediaFileUploadAttachmentRequest, MarmotMediaFileUploadRequest},
         handles::{MarmotMediaFileTransferControl, marmot_max_file_media_ciphertext_bytes,
            marmot_media_file_transfer_control_cancel, marmot_media_file_transfer_control_free,
            marmot_media_file_transfer_control_is_cancelled,
            marmot_media_file_transfer_control_new,
            marmot_media_file_transfer_control_processed_bytes,
            marmot_media_file_transfer_control_progress}",
    ),
    (
        "emoji_set_install",
        "Emoji set install with a thread-safe progress and cancellation control.",
        "commands::marmot_install_emoji_set,
         handles::{MarmotEmojiSetInstallControl, marmot_emoji_set_install_control_cancel,
            marmot_emoji_set_install_control_free,
            marmot_emoji_set_install_control_is_cancelled, marmot_emoji_set_install_control_new,
            marmot_emoji_set_install_control_progress}",
    ),
];

fn root_module(stem: &str) -> Option<(&'static str, &'static str)> {
    ROOT_MODULES
        .iter()
        .find_map(|&(name, docs, paths)| (name == stem).then_some((docs, paths)))
}

// Additional Rust names published by earlier versions of the binding.
const EXPORTS: &[(&str, &str)] = &[
    ("presentation", "crate::handles::MarmotChatListDraftVersion"),
    (
        "onboarding",
        "crate::commands::{MARMOT_ONBOARDING_CREATE_MISSING_INBOX_LIST,MARMOT_ONBOARDING_PASS_DEVICE_NOTICE_WHEN_NONE_FOUND,MARMOT_ONBOARDING_SELECTED_RELAYS_ONLY}",
    ),
    (
        "draft",
        "crate::types::layouts::MarmotMessageDraftAttachmentInput",
    ),
    (
        "draft",
        "crate::types::layouts::MarmotMessageDraftAttachmentSaveInput",
    ),
    (
        "draft",
        "crate::types::layouts::MarmotMessageDraftAttachmentFileRequest",
    ),
    ("markdown", "crate::types::layouts::MarmotMarkdownTableRow"),
    ("markdown", "crate::types::layouts::MarmotMarkdownDetails"),
    (
        "chat_list",
        "crate::commands::marmot_chat_list_subscription_update_free",
    ),
    (
        "timeline",
        "crate::types::layouts::MarmotTimelineMessageQuery",
    ),
    (
        "timeline",
        "crate::commands::marmot_timeline_subscription_update_free",
    ),
    (
        "sticker",
        "crate::commands::marmot_sticker_import_result_free",
    ),
    (
        "chat_window",
        "crate::types::layouts::MarmotChatListFilterNodeKind",
    ),
    (
        "chat_window",
        "crate::types::layouts::MarmotChatListFilterNode",
    ),
    (
        "chat_window",
        "crate::types::layouts::MarmotChatListViewQuery",
    ),
    (
        "local_submissions",
        "crate::types::layouts::{MarmotLocalSendStatus,marmot_local_send_status_free}",
    ),
    ("message", "crate::commands::marmot_message_update_free"),
    (
        "follow_availability",
        "crate::commands::records::{MarmotFollowAvailability,MarmotFollowAvailabilityPage,MarmotFollowAvailabilityRefreshPhase,MarmotFollowAvailabilityRefreshStatus,MarmotFollowAvailabilitySource,MarmotFollowAvailabilityState,marmot_follow_availability_page_free,marmot_follow_availability_refresh_status_free}",
    ),
    (
        "group",
        "crate::types::layouts::MarmotAppInvitePlanMemberFailureKind",
    ),
    (
        "group",
        "crate::types::layouts::MarmotAppInvitePlanMemberFailure",
    ),
    (
        "group",
        "crate::types::layouts::MarmotAppInvitePlanMemberStatusKind",
    ),
    (
        "group",
        "crate::types::layouts::MarmotAppInvitePlanMemberStatus",
    ),
    (
        "group",
        "crate::types::layouts::MarmotInviteDeliveryStateKind",
    ),
    ("group", "crate::types::layouts::MarmotInviteDeliveryState"),
    ("group", "crate::commands::marmot_disband_request_free"),
    (
        "group",
        "crate::commands::marmot_external_tree_invite_accept_outcome_free",
    ),
    ("group", "crate::types::layouts::MarmotInitialGroupImage"),
    ("group", "crate::types::layouts::MarmotCreateGroupOptions"),
    (
        "group",
        "crate::types::layouts::MarmotDirectConversationOptions",
    ),
    ("common", "crate::types::layouts::MarmotStringList"),
    ("common", "crate::commands::marmot_string_list_free"),
    ("common", "crate::types::layouts::MarmotStringArray"),
    ("event", "crate::commands::marmot_event_free"),
    (
        "conversation_window",
        "crate::commands::marmot_selected_message_draft_free",
    ),
    (
        "conversation_window",
        "crate::handles::MarmotMessageDraftRevision",
    ),
    (
        "media",
        "crate::types::layouts::MarmotMediaUploadAttachmentRequest",
    ),
    ("media", "crate::types::layouts::MarmotMediaUploadRequest"),
];

impl Owners {
    pub fn published(text: &str) -> Result<Self> {
        let mut owners = Self::default();
        owners.read_abi(text)?;
        for &(module, _, _) in ROOT_MODULES {
            owners.families.entry(module.into()).or_default();
        }
        for &(module, _) in EXPORTS {
            owners.families.entry(module.into()).or_default();
        }
        // These discriminants cross the boundary as integers, without named C enums.
        for (module, ffi, _) in enums::INTEGER_INPUTS {
            owners.member(
                module,
                &format!("marmot_uniffi::conversions::{ffi}"),
                "enum",
                "-",
                "-",
                std::iter::empty(),
            )?;
        }
        Ok(owners)
    }

    pub fn read_abi(&mut self, text: &str) -> Result<()> {
        let (tags, types) = text
            .split_once("\n\n")
            .context("missing published C types")?;
        self.read_tags(tags)?;
        let mut routes = BTreeMap::new();
        for line in types.lines() {
            let mut fields = line.split_whitespace();
            let (Some(kind), Some(module), Some(source), Some(free), Some(list)) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                bail!("invalid C type: {line}")
            };
            let ffi = source.rsplit("::").next().unwrap();
            if module == "follow_availability"
                || inputs::mirror(ffi)
                    .is_some_and(|ty| ty.strip_prefix("Marmot") == ffi.strip_suffix("Ffi"))
            {
                continue;
            }
            // Some borrowed layouts have a different shape from the owned record.
            if matches!(
                ffi,
                "ChatListViewQueryFfi"
                    | "ChatListFilterNodeFfi"
                    | "InitialGroupImageFfi"
                    | "CreateGroupOptionsFfi"
                    | "DirectConversationOptionsFfi"
                    | "MediaUploadAttachmentRequestFfi"
                    | "MediaUploadRequestFfi"
                    | "MessageDraftAttachmentInputFfi"
                    | "MessageDraftAttachmentFileRequestFfi"
                    | "TimelineMessageQueryFfi"
            ) {
                continue;
            }
            let stem = match ffi {
                "CachedIdentityProjectionFfi" => "directory",
                "OversizedArtifactFfi"
                | "EventSizeClassFfi"
                | "SelfMembershipFfi"
                | "EncryptedMediaVersionFfi" => "group",
                _ => {
                    let stem = if module == "directory_search" {
                        "directory"
                    } else {
                        module
                    };
                    if let Some(old) = routes.insert(stem, module) {
                        ensure!(old == module, "two families for {stem}");
                    }
                    stem
                }
            };
            self.member(stem, source, kind, free, list, fields)?;
        }
        Ok(())
    }

    fn member<'a>(
        &mut self,
        stem: &str,
        source: &str,
        kind: &str,
        free: &str,
        list: &str,
        columns: impl Iterator<Item = &'a str>,
    ) -> Result<()> {
        let ffi = source.rsplit("::").next().unwrap();
        let mirror = if ffi == "MarmotEventFfi" {
            "MarmotEvent".to_owned()
        } else {
            format!("Marmot{}", base(ffi)?)
        };
        let prefix = if stem == "nip46" || root_module(stem).is_some() {
            "crate"
        } else {
            "crate::types"
        };
        let path = format!("{prefix}::{stem}::{mirror}");
        ensure!(
            self.mirrors.insert(ffi.into(), path.clone()).is_none(),
            "two C mirrors for {ffi}"
        );
        if matches!(
            ffi,
            "AppInvitePlanMemberFailureFfi"
                | "AppInvitePlanMemberStatusFfi"
                | "InviteDeliveryStateFfi"
                | "LocalSendStatusFfi"
        ) {
            return Ok(());
        }
        self.families
            .entry(stem.into())
            .or_default()
            .insert(ffi.into(), source.into());
        match kind {
            "struct" => {
                let mut record = records::Record::published(ffi, columns, &mut self.defaults)?;
                if free != "-" {
                    record.free = Some(free.into());
                    self.frees.insert(path, free.into());
                }
                if list != "-" {
                    record.list_free = Some(list.into());
                }
                self.records.insert(ffi.into(), record);
            }
            "enum" => {
                self.enums
                    .insert(ffi.into(), enums::Policy::new(mirror, ffi.into()));
            }
            _ => bail!("unknown C type {kind}"),
        }
        Ok(())
    }
}

impl Generator<'_> {
    pub fn type_modules(&mut self) -> Result<String> {
        let mut root = String::new();
        let mut types = String::from(
            "pub mod types { pub(crate) mod layouts { include!(concat!(env!(\"OUT_DIR\"),\"/src/types/layouts.rs\")); }\n",
        );
        for (stem, members) in &self.owners.families {
            ensure!(
                stem != "layouts" && syn::parse_str::<proc_macro2::Ident>(stem).is_ok(),
                "invalid C type module {stem}"
            );
            let out = if let Some((docs, paths)) = root_module(stem) {
                header::docs(&mut root, Some(docs));
                writeln!(root, "pub mod {stem} {{ pub use crate::{{{paths}}};")?;
                &mut root
            } else {
                let visibility = if stem == "nip46" { "pub(crate)" } else { "pub" };
                writeln!(types, "{visibility} mod {stem} {{")?;
                &mut types
            };
            for &(module, path) in EXPORTS {
                if module == stem {
                    writeln!(out, "pub use {path};")?;
                }
            }
            for (ffi, source) in members {
                writeln!(out, "use {source};")?;
                if let Some(policy) = self.owners.enums.get(ffi) {
                    let en = self
                        .ci
                        .get_enum_definition(ffi)
                        .with_context(|| format!("no UniFFI enum for {ffi}"))?;
                    out.push_str(&self.enum_definition(en, policy)?);
                } else {
                    self.write_record(&self.owners.records[ffi], out)
                        .with_context(|| format!("C record {ffi}"))?;
                }
                // Preserve Send only for the published, exclusively owned callback payloads.
                // New streams borrow on the worker and do not need this unsafe impl.
                let suffix = match ffi.as_str() {
                    "MarmotEventFfi"
                    | "TimelinePageFfi"
                    | "NotificationUpdateFfi"
                    | "AppGroupRecordFfi"
                    | "ChatListRowFfi"
                    | "MessageUpdateFfi"
                    | "UserSearchUpdateFfi"
                    | "OnboardingSnapshotFfi"
                    | "BlockListSnapshotFfi"
                    | "BackupRestoreStatusFfi" => "",
                    "RelayLivenessFfi" => "List",
                    _ => continue,
                };
                writeln!(
                    out,
                    "unsafe impl Send for {}{suffix} {{}}",
                    self.owners.mirrors[ffi]
                )?;
            }
            out.push_str("}\n");
        }
        types.push_str("pub use startup_diagnostics::*;\n}\n");
        types.push_str(&root);
        Ok(types)
    }
}
