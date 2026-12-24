//! Durable device-local admission and exact host correlation. Engine validation
//! and publication remain with the account worker; admission performs no I/O to relays.
mod outcome;
pub(crate) use outcome::decode_local_outcome;
use outcome::encode_local_outcome;

use cgka_traits::app_event::MarmotAppEvent as MarmotInnerEvent;
use cgka_traits::storage::{GroupStorage, StorageProvider};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use storage_sqlite::{LocalSubmission, SelectedMessageDraftContent, SqliteAccountStorage};

use crate::messages::{AppMessageIntent, build_inner_event_with_media_reply, encode_inner_event};
use crate::{
    AppError, AppMessageProjection, AppProjectionUpdate, MarmotApp, MediaAttachmentReference,
    MessageDraftRevision,
};

/// Select draft content, or consume an unchanged draft without replacing a captured payload.
pub(crate) enum LocalDraftAdmission {
    Source(MessageDraftRevision),
    ConsumeIfCurrent(MessageDraftRevision),
}

impl LocalDraftAdmission {
    fn revision(&self) -> &MessageDraftRevision {
        match self {
            Self::Source(revision) | Self::ConsumeIfCurrent(revision) => revision,
        }
    }
}

fn draft_media_describes_refs(
    draft: &storage_sqlite::SelectedMessageDraftContent,
    references: &[MediaAttachmentReference],
) -> bool {
    draft.media_attachments.len() == references.len()
        && draft
            .media_attachments
            .iter()
            .zip(references)
            .all(|(draft, reference)| {
                crate::media::outgoing::describes_draft_attachment(
                    &draft.file_name,
                    &draft.media_type,
                    reference,
                )
            })
}

/// Durable local ownership, not a relay acknowledgment or successful MLS send.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalSendAcceptance {
    pub client_token: String,
    pub message_id_hex: String,
}

impl std::fmt::Debug for LocalSendAcceptance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSendAcceptance")
            .finish_non_exhaustive()
    }
}

/// Queryable after restart; transport delivery is also reflected by the ordinary
/// timeline source identity and invalidation updates. A send MDK still holds
/// names its event, so a host that lost the acceptance learns it by asking,
/// without handing the send again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalSendStatus {
    Queued {
        message_id_hex: String,
    },
    EngineOwned {
        message_id_hex: String,
    },
    Completed(crate::SendSummary),
    Rejected,
    /// Not sent: the group gained a member account the send's member list
    /// (`submit_custom_event_to_members`) leaves out. Final; nothing reached
    /// the group.
    RefusedNewMembers,
}

/// Decode for validation/projection, but preserve the bytes that bind engine
/// acceptance to the durable app queue. Re-encoding is not this boundary's job.
pub(crate) fn retained_event(
    submission: &LocalSubmission,
) -> Result<(MarmotInnerEvent, Vec<u8>), AppError> {
    let payload = submission.payload.as_deref().ok_or_else(|| {
        AppError::InvalidAppMessagePayload("missing local submission payload".into())
    })?;
    if Sha256::digest(payload).as_slice() != submission.payload_hash {
        return Err(AppError::InvalidAppMessagePayload(
            "local submission payload digest mismatch".into(),
        ));
    }
    let event = MarmotInnerEvent::decode(payload).map_err(|_| {
        AppError::InvalidAppMessagePayload("invalid local submission payload".into())
    })?;
    Ok((event, payload.to_vec()))
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) enum LocalTypedSend {
    Thread {
        parent_message_id: String,
    },
    Sticker(crate::AppStickerRef),
    /// The question is the request's `content`.
    Poll {
        options: Vec<String>,
        poll_type: cgka_traits::PollType,
        ends_at: Option<u64>,
    },
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct LocalMessageRequest {
    pub content: String,
    pub reply_to: Option<String>,
    pub attachments: Vec<MediaAttachmentReference>,
    /// Application tags carried inside the encrypted event. Part of the
    /// request hash, so reusing a token with other tags is a changed request.
    /// Omitted when empty so untagged requests keep their existing hash.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<Vec<String>>,
    /// An app-defined event kind (`send_custom_event`'s rules) instead of chat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_kind: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typed: Option<LocalTypedSend>,
    /// The member accounts (lowercase hex) the send may reach, enforced by
    /// the engine when it encrypts (`SendIntent::AppMessage::only_to_members`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only_to_members: Option<Vec<String>>,
    #[serde(skip)]
    pub media_upload_receipt_json: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct RetainedLocalRequest {
    version: u8,
    request: LocalMessageRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    edit_of_client_token: Option<String>,
}

impl LocalMessageRequest {
    pub(crate) fn decode_retained(json: &str) -> Result<(Self, Option<String>), AppError> {
        let retained: RetainedLocalRequest = serde_json::from_str(json).map_err(|_| {
            AppError::InvalidAppMessagePayload("invalid local submission request".into())
        })?;
        if retained.version != 1 {
            return Err(AppError::InvalidAppMessagePayload(
                "unsupported local submission request version".into(),
            ));
        }
        Ok((retained.request, retained.edit_of_client_token))
    }

    fn encode_retained(self, edit_of_client_token: Option<String>) -> Result<String, AppError> {
        serde_json::to_string(&RetainedLocalRequest {
            version: 1,
            request: self,
            edit_of_client_token,
        })
        .map_err(|_| AppError::InvalidAppMessagePayload("invalid local submission request".into()))
    }
    pub(crate) fn only_to_members(&self) -> Result<Option<Vec<cgka_traits::MemberId>>, AppError> {
        self.only_to_members
            .as_ref()
            .map(|members| {
                members
                    .iter()
                    .map(|member| {
                        hex::decode(member)
                            .map(cgka_traits::MemberId::new)
                            .map_err(|_| {
                                AppError::InvalidAppMessagePayload(
                                    "invalid local submission member".into(),
                                )
                            })
                    })
                    .collect()
            })
            .transpose()
    }

    pub(crate) fn intent(&self) -> AppMessageIntent {
        if let Some(typed) = &self.typed {
            match typed {
                LocalTypedSend::Thread { parent_message_id } => AppMessageIntent::ThreadMessage {
                    parent_message_id: parent_message_id.clone(),
                    content: self.content.clone(),
                    attachments: self.attachments.clone(),
                    message_tags: self.tags.clone(),
                    placement: None,
                },
                LocalTypedSend::Sticker(sticker_ref) => AppMessageIntent::Sticker {
                    sticker_ref: sticker_ref.clone(),
                    message_tags: self.tags.clone(),
                },
                LocalTypedSend::Poll {
                    options,
                    poll_type,
                    ends_at,
                } => AppMessageIntent::Poll {
                    question: self.content.clone(),
                    options: options.clone(),
                    poll_type: *poll_type,
                    ends_at: *ends_at,
                    message_tags: self.tags.clone(),
                },
            }
        } else if let Some(kind) = self.custom_kind {
            AppMessageIntent::Custom {
                kind,
                tags: self.tags.clone(),
                content: self.content.clone(),
            }
        } else if !self.attachments.is_empty() {
            AppMessageIntent::Media {
                attachments: self.attachments.clone(),
                caption: Some(self.content.clone()),
                message_tags: self.tags.clone(),
            }
        } else if let Some(target) = &self.reply_to {
            AppMessageIntent::Reply {
                target_message_id: target.clone(),
                text: self.content.clone(),
                tags: self.tags.clone(),
            }
        } else if !self.tags.is_empty() {
            AppMessageIntent::TaggedChat {
                content: self.content.clone(),
                tags: self.tags.clone(),
            }
        } else {
            AppMessageIntent::Chat {
                content: self.content.clone(),
            }
        }
    }

    /// The pending edit this request describes once its original is resolved.
    /// An edit of an agent item carries the whole item in its tags.
    pub(crate) fn edit_intent(
        &self,
        target_message_id: String,
        original_is_agent_item: bool,
    ) -> AppMessageIntent {
        if original_is_agent_item {
            AppMessageIntent::AgentItemEdit {
                target_message_id,
                content: self.content.clone(),
                tags: self.tags.clone(),
            }
        } else {
            AppMessageIntent::Edit {
                target_message_id,
                content: self.content.clone(),
                tags: self.tags.clone(),
            }
        }
    }
}

impl MarmotApp {
    pub(crate) fn finish_local_message(
        &self,
        label: &str,
        submission: &LocalSubmission,
        result: &Result<crate::SendSummary, AppError>,
    ) -> Result<Option<AppProjectionUpdate>, AppError> {
        let storage = self.account_storage(label)?;
        let outcome = result.as_ref().ok().map(encode_local_outcome).transpose()?;
        let refused = result.as_ref().is_err_and(|error| {
            matches!(
                error.as_engine_error(),
                Some(cgka_traits::error::EngineError::AppMessageNewMembers)
            )
        });
        StorageProvider::with_transaction(&storage, |storage| {
            let Some(current) = storage
                .app_storage()
                .local_submission(&submission.group_id_hex, &submission.client_token)?
            else {
                return Ok(None);
            };
            let update = if result.is_err() && current.state == 0 {
                self.invalidate_timeline_app_event(
                    label,
                    &submission.group_id_hex,
                    &submission.message_id_hex,
                    crate::LOCAL_PUBLISH_FAILED_REASON,
                )?
            } else {
                None
            };
            if refused {
                storage
                    .app_storage()
                    .refuse_local_submission(&submission.group_id_hex, &submission.client_token)?;
            } else {
                storage.app_storage().finish_local_submission(
                    &submission.group_id_hex,
                    &submission.client_token,
                    outcome.as_deref(),
                )?;
            }
            Ok(update)
        })
    }

    /// Retract, in one timeline rebuild, the group's rows of sends refused
    /// for a new member. The engine settles a refused queued send in the
    /// transaction that retires it; its row follows here, live when the
    /// refusal is announced and at account open after a crash in between.
    pub(crate) fn retract_refused_local_sends(
        &self,
        label: &str,
        group_id_hex: &str,
    ) -> Result<Option<AppProjectionUpdate>, AppError> {
        // One transaction with the chat-list refresh: if that fails, the rows
        // stay live and a retry retracts them and builds the update again.
        let storage = self.account_storage(label)?;
        StorageProvider::with_transaction(&storage, |storage| {
            storage
                .app_storage()
                .invalidate_refused_local_sends_for_group(
                    group_id_hex,
                    crate::LOCAL_PUBLISH_FAILED_REASON,
                )?
                .map(|update| self.app_projection_update(label, update))
                .transpose()
        })
    }

    #[cfg(test)]
    pub(crate) fn admit_local_message(
        &self,
        account_ref: &str,
        group: &cgka_traits::GroupId,
        token: String,
        request: LocalMessageRequest,
        draft: Option<MessageDraftRevision>,
    ) -> Result<(LocalSendAcceptance, Option<AppProjectionUpdate>), AppError> {
        self.admit_local_message_at(
            account_ref,
            group,
            token,
            request,
            draft,
            crate::unix_now_seconds(),
        )
    }

    // Explicit event time makes collision tests independent of wall-clock edges.
    #[cfg(test)]
    pub(crate) fn admit_local_message_at(
        &self,
        account_ref: &str,
        group: &cgka_traits::GroupId,
        token: String,
        request: LocalMessageRequest,
        draft: Option<MessageDraftRevision>,
        created_at: u64,
    ) -> Result<(LocalSendAcceptance, Option<AppProjectionUpdate>), AppError> {
        self.admit_local_message_with_edit_at(
            account_ref,
            group,
            token,
            request,
            draft,
            None,
            created_at,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test entry that passes every admission input, including the edit and clock"
    )]
    #[cfg(test)]
    pub(crate) fn admit_local_message_with_edit_at(
        &self,
        account_ref: &str,
        group: &cgka_traits::GroupId,
        token: String,
        request: LocalMessageRequest,
        draft: Option<MessageDraftRevision>,
        edit_of_client_token: Option<String>,
        created_at: u64,
    ) -> Result<(LocalSendAcceptance, Option<AppProjectionUpdate>), AppError> {
        self.admit_local_message_with_draft_policy_at(
            account_ref,
            group,
            token,
            request,
            draft.map(LocalDraftAdmission::Source),
            edit_of_client_token,
            created_at,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "each admission input is a separate column of the outbox row"
    )]
    pub(crate) fn admit_local_message_with_draft_policy_at(
        &self,
        account_ref: &str,
        group: &cgka_traits::GroupId,
        token: String,
        mut request: LocalMessageRequest,
        draft: Option<LocalDraftAdmission>,
        edit_of_client_token: Option<String>,
        created_at: u64,
    ) -> Result<(LocalSendAcceptance, Option<AppProjectionUpdate>), AppError> {
        if token.is_empty() || token.len() > 128 {
            return Err(AppError::InvalidAppMessagePayload(
                "client token must contain 1 to 128 UTF-8 bytes".into(),
            ));
        }
        if let Some(original) = &edit_of_client_token
            && (original.is_empty() || original.len() > 128 || original == &token)
        {
            return Err(AppError::InvalidAppMessagePayload(
                "invalid original client token for pending edit".into(),
            ));
        }
        let account = self.account_home().account(account_ref)?;
        let storage = self.draft_storage(&account.label)?;
        let group_hex = hex::encode(group.as_slice());
        // Bind draft retries to the opaque revision, not to whichever draft is
        // now selected (the accepted draft may already have been consumed).
        let mut request_hash = Sha256::new();
        request_hash.update(b"mdk-local-submission-v1");
        if let Some(original) = &edit_of_client_token {
            request_hash.update(b"pending-edit-of-token-v1");
            request_hash.update((original.len() as u64).to_le_bytes());
            request_hash.update(original.as_bytes());
        }
        if let Some(policy) = &draft {
            let revision = policy.revision();
            if matches!(policy, LocalDraftAdmission::ConsumeIfCurrent(_)) {
                request_hash.update(b"consume-unchanged-draft-v1");
            }
            request_hash.update(revision.local_submission_binding());
        }
        request_hash.update(
            serde_json::to_vec(&request).map_err(|_| {
                AppError::InvalidAppMessagePayload("invalid local submission".into())
            })?,
        );
        let request_hash = request_hash.finalize().to_vec();
        let media_upload_receipt_json = request.media_upload_receipt_json.take();
        let result = StorageProvider::with_transaction(&storage, |storage| {
            if let Some(existing) = storage.app_storage().local_submission(&group_hex, &token)? {
                if existing.request_hash != request_hash
                    || (media_upload_receipt_json.is_some()
                        && existing.media_upload_receipt_json != media_upload_receipt_json)
                {
                    return Err(AppError::InvalidAppMessagePayload(
                        "client token is already bound to another submission".into(),
                    ));
                }
                if existing.state == 3 {
                    return Err(AppError::InvalidAppMessagePayload(
                        "client token belongs to a rejected submission; use a new token".into(),
                    ));
                }
                return Ok((
                    LocalSendAcceptance {
                        client_token: token.clone(),
                        message_id_hex: existing.message_id_hex,
                    },
                    None,
                    false,
                ));
            }
            // Only after the replay: a retry resolved to a `ReInit` successor
            // carries the revision taken on the predecessor it was accepted on.
            if draft
                .as_ref()
                .is_some_and(|policy| policy.revision().group_id_hex() != group_hex)
            {
                return Err(AppError::MessageDraftRevisionConflict);
            }
            let stored_group = storage.get_group(group)?;
            if stored_group.is_terminal() {
                return Err(if stored_group.removed {
                    AppError::GroupRemoved(group_hex.clone())
                } else {
                    AppError::GroupDisbanding(group_hex.clone())
                });
            }
            if storage
                .app_storage()
                .direct_conversation_has_blocked_user(&group_hex)?
            {
                return Err(AppError::UserBlocked);
            }
            let consuming_revision = match &draft {
                Some(LocalDraftAdmission::Source(revision)) => {
                    let selected = storage.app_storage().selected_message_draft(&group_hex)?;
                    if selected.revision != *revision {
                        return Err(AppError::MessageDraftRevisionConflict);
                    }
                    let selected = selected
                        .draft
                        .ok_or_else(|| AppError::InvalidMessageDraft("draft is empty".into()))?;
                    if !self.draft_media_matches_refs(
                        &account.label,
                        storage,
                        revision,
                        &selected,
                        &request.attachments,
                    )? {
                        return Err(AppError::InvalidMessageDraft(
                            "prepared media must match the selected draft".into(),
                        ));
                    }
                    request.content = selected.content;
                    request.reply_to = selected.reply_to_message_id_hex;
                    Some(revision)
                }
                Some(LocalDraftAdmission::ConsumeIfCurrent(revision)) => {
                    let selected = storage.app_storage().selected_message_draft(&group_hex)?;
                    match selected.draft.filter(|_| selected.revision == *revision) {
                        Some(selected) => {
                            let hashes_match = selected.content.trim() == request.content.trim()
                                && selected.reply_to_message_id_hex == request.reply_to
                                && self.draft_media_matches_refs(
                                    &account.label,
                                    storage,
                                    revision,
                                    &selected,
                                    &request.attachments,
                                )?;
                            if !hashes_match {
                                return Err(AppError::InvalidMessageDraft(
                                    "captured media must describe the draft selected for consumption".into(),
                                ));
                            }
                            Some(revision)
                        }
                        None => None,
                    }
                }
                None => None,
            };
            let mut event_created_at = created_at;
            let mut intent = if let Some(original_token) = &edit_of_client_token {
                let original = storage
                    .app_storage()
                    .local_submission(&group_hex, original_token)?
                    .ok_or_else(|| {
                        AppError::InvalidAppMessagePayload(
                            "original local send was not found".into(),
                        )
                    })?;
                if matches!(original.state, 3 | 4) {
                    return Err(AppError::InvalidAppMessagePayload(
                        "original local send was rejected".into(),
                    ));
                }
                let original_row = storage
                    .app_storage()
                    .timeline_message(&group_hex, &original.message_id_hex)?
                    .ok_or_else(|| {
                        AppError::InvalidAppMessagePayload(
                            "original local message is unavailable".into(),
                        )
                    })?;
                let original_is_agent_item =
                    original_row.kind == cgka_traits::MARMOT_APP_EVENT_KIND_AGENT_ITEM;
                if !(original_row.kind == 9 || original_is_agent_item)
                    || original_row.direction != "sent"
                {
                    return Err(AppError::InvalidAppMessagePayload(
                        "pending edit requires an outgoing text message or agent item".into(),
                    ));
                }
                // The same fail-fast rule as direct edits, applied at admission
                // because the prepared event skips the send preflight and is not
                // re-checked at publish. Best-effort against this device's view;
                // recipients stay authoritative. A failed publish awaiting retry
                // stays editable.
                if original_row.deleted
                    || original_row
                        .invalidation_status
                        .as_deref()
                        .is_some_and(|status| status != crate::LOCAL_PUBLISH_FAILED_REASON)
                {
                    return Err(AppError::InvalidEditTarget);
                }
                // Edit resolution uses (second, event id), not queue order.
                // Give rapid local revisions strictly increasing seconds so
                // the last submitted text remains the effective version. An
                // agent item's versions are ordered by their `v` instead, and
                // an agent may send many in one second.
                if let Some(previous) = original_row.edit.filter(|_| !original_is_agent_item) {
                    event_created_at = event_created_at.max(previous.edited_at.saturating_add(1));
                    if event_created_at > created_at.saturating_add(30) {
                        return Err(AppError::InvalidAppMessagePayload(
                            "pending edit rate limit: retry shortly".into(),
                        ));
                    }
                }
                request.edit_intent(original.message_id_hex, original_is_agent_item)
            } else {
                request.intent()
            };
            match &mut intent {
                AppMessageIntent::ThreadMessage {
                    parent_message_id,
                    placement,
                    ..
                } => {
                    *placement = Some(crate::thread_placement::thread_placement(
                        &storage.app_storage(),
                        &group_hex,
                        parent_message_id,
                    )?);
                }
                AppMessageIntent::Sticker { sticker_ref, .. } => {
                    Self::authorize_sticker_ref(&storage.app_storage(), sticker_ref)?;
                }
                _ => {}
            }
            let media_reply = (!request.attachments.is_empty())
                .then_some(request.reply_to.as_deref())
                .flatten();
            let event = build_inner_event_with_media_reply(
                &intent,
                &account.account_id_hex,
                event_created_at,
                media_reply,
            )?;
            // Keep the existing wire identity. A new token must not overwrite
            // another admission's correlation or adopt an existing legacy row.
            // Same-token retries returned above, before rebuilding an event.
            if storage
                .app_storage()
                .local_message_identity_exists(&group_hex, &event.id)?
            {
                return Err(AppError::InvalidAppMessagePayload(
                    "message identity collision: an identical event already exists; submission was not accepted".into(),
                ));
            }
            let payload = encode_inner_event(&event)?;
            for attachment in &request.attachments {
                attachment.validate(self.allow_loopback_blob_endpoints())?;
                if attachment.source_epoch != stored_group.epoch.0
                    || attachment.upload_epoch_pin().is_none()
                {
                    return Err(AppError::MediaReferenceStaleEpoch {
                        source_epoch: attachment.source_epoch,
                        current_epoch: stored_group.epoch.0,
                    });
                }
            }
            let submission = LocalSubmission {
                group_id_hex: group_hex.clone(),
                client_token: token.clone(),
                message_id_hex: event.id.clone(),
                request_hash: request_hash.clone(),
                payload_hash: Sha256::digest(&payload).to_vec(),
                payload: Some(payload),
                request_json: Some(request.encode_retained(edit_of_client_token)?),
                state: 0,
                outcome_json: None,
                media_upload_receipt_json,
            };
            storage.app_storage().insert_local_submission(&submission)?;
            let projection = AppMessageProjection {
                authority: None,
                message_id_hex: event.id.clone(),
                source_message_id_hex: None,
                group_id_hex: group_hex.clone(),
                sender: event.pubkey,
                plaintext: event.content,
                kind: event.kind,
                tags: event.tags,
                direction: "sent".into(),
                source_epoch: None,
                retention: None,
                recorded_at: Some(event.created_at),
                origin_commit_id: None,
                moderation_grant: false,
            };
            let update = self.record_account_app_event(&account.label, &projection)?;
            if let Some(revision) = consuming_revision {
                storage
                    .app_storage()
                    .clear_message_draft_if_revision(revision)
                    .map_err(|error| crate::drafts::revision_error(error, &group_hex))?;
            }
            Ok((
                LocalSendAcceptance {
                    client_token: token.clone(),
                    message_id_hex: event.id,
                },
                Some(update),
                consuming_revision.is_some(),
            ))
        })?;
        if result.2 {
            self.notify_draft_changed(&account.label, &group_hex);
        }
        Ok((result.0, result.1))
    }

    pub(crate) fn draft_media_matches_refs(
        &self,
        account_label: &str,
        storage: &SqliteAccountStorage,
        revision: &MessageDraftRevision,
        draft: &SelectedMessageDraftContent,
        references: &[MediaAttachmentReference],
    ) -> Result<bool, AppError> {
        if !draft_media_describes_refs(draft, references) {
            return Ok(false);
        }
        if references.is_empty() {
            return Ok(true);
        }
        let hashes = storage
            .app_storage()
            .message_draft_plaintext_hashes(revision)
            .map_err(|error| crate::drafts::revision_error(error, revision.group_id_hex()))?;
        if hashes.len() != references.len() {
            return Ok(false);
        }
        if hashes.iter().zip(references).all(|(hash, reference)| {
            let mut submitted = [0; 32];
            hex::decode_to_slice(&reference.plaintext_sha256, &mut submitted).is_ok()
                && submitted == *hash
        }) {
            return Ok(true);
        }
        self.pre_upgrade_draft_attachments_match_sanitized(
            account_label,
            storage,
            revision,
            draft,
            &hashes,
            references,
        )
    }

    /// Fallback for pre-upgrade drafts saved before outbound image metadata
    /// stripping existed: a draft attachment uploaded through
    /// `upload_message_draft_attachments` carries its sanitized digest, which
    /// still represents that exact draft attachment.
    fn pre_upgrade_draft_attachments_match_sanitized(
        &self,
        account_label: &str,
        storage: &storage_sqlite::SqliteAccountStorage,
        revision: &MessageDraftRevision,
        selected: &storage_sqlite::SelectedMessageDraftContent,
        stored_hashes: &[[u8; 32]],
        references: &[MediaAttachmentReference],
    ) -> Result<bool, AppError> {
        let attachment_ids = selected
            .media_attachments
            .iter()
            .map(|attachment| attachment.id.clone())
            .collect::<Vec<_>>();
        let sources = storage
            .app_storage()
            .message_draft_upload_sources_if_revision(revision, &attachment_ids)
            .map_err(|error| crate::drafts::revision_error(error, revision.group_id_hex()))?;
        if sources.len() != references.len() || stored_hashes.len() != references.len() {
            return Ok(false);
        }
        let mut media_store = None;
        for ((source, stored_hash), reference) in
            sources.into_iter().zip(stored_hashes).zip(references)
        {
            let Ok(submitted) = hex::decode(&reference.plaintext_sha256) else {
                return Ok(false);
            };
            if submitted.as_slice() == stored_hash {
                continue;
            }
            let sanitized_digest = match source.body {
                storage_sqlite::MessageDraftUploadBody::Inline(bytes) => {
                    match crate::media::image_sanitize::sanitize_attachment_bytes(&bytes) {
                        Ok(std::borrow::Cow::Owned(sanitized)) => {
                            <[u8; 32]>::from(Sha256::digest(&sanitized))
                        }
                        Ok(std::borrow::Cow::Borrowed(_)) | Err(_) => return Ok(false),
                    }
                }
                storage_sqlite::MessageDraftUploadBody::File { id, digest } => {
                    let media = match &media_store {
                        Some(media) => media,
                        None => {
                            media_store.insert(self.account_media_store(account_label, storage)?)
                        }
                    };
                    let Ok(Some(mut reader)) = media.open_staged_reader(&id) else {
                        return Ok(false);
                    };
                    let expected_len = source.attachment.plaintext_size;
                    if reader.plaintext_bytes() != expected_len || digest != *stored_hash {
                        return Ok(false);
                    }
                    let mut src = crate::media::image_sanitize::MediaReaderSource::new(&mut reader);
                    let Ok(plan @ crate::media::image_sanitize::SanitizePlan::Rewritten { .. }) =
                        crate::media::image_sanitize::plan_sanitization(&mut src, &|| false)
                    else {
                        return Ok(false);
                    };
                    let Ok(Some(raw_digest)) = crate::media::outgoing::media_reader_raw_sha256(
                        &mut reader,
                        expected_len,
                        || Ok(()),
                    ) else {
                        return Ok(false);
                    };
                    if raw_digest != digest {
                        return Ok(false);
                    }
                    let mut src = crate::media::image_sanitize::MediaReaderSource::new(&mut reader);
                    let Ok(clean_digest) =
                        crate::media::image_sanitize::sanitized_sha256(&mut src, plan, &|| false)
                    else {
                        return Ok(false);
                    };
                    clean_digest
                }
            };
            if submitted.as_slice() != sanitized_digest {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
