//! Additive, durable local send admission with caller correlation.
use crate::{Marmot, MarmotKitError, conversions::*};
use std::sync::Arc;

#[derive(Clone, uniffi::Record)]
pub struct LocalSendAcceptanceFfi {
    pub client_token: String,
    pub message_id_hex: String,
}
impl From<marmot_app::LocalSendAcceptance> for LocalSendAcceptanceFfi {
    fn from(value: marmot_app::LocalSendAcceptance) -> Self {
        Self {
            client_token: value.client_token,
            message_id_hex: value.message_id_hex,
        }
    }
}

#[derive(Clone, uniffi::Enum)]
pub enum LocalSendStatusFfi {
    /// Admitted, not yet handed to the engine. Names the send's event.
    Queued {
        message_id_hex: String,
    },
    /// Held by the engine, which may still be publishing it. Names its event.
    EngineOwned {
        message_id_hex: String,
    },
    Completed {
        summary: SendSummaryFfi,
    },
    Rejected,
    /// Not sent: an account outside the send's allowed member list was present
    /// in the selected encryption epoch when the engine was about to encrypt.
    /// Final.
    RefusedNewMembers,
}

#[derive(Clone, uniffi::Record)]
pub struct MediaUploadSubmissionFfi {
    pub upload: MediaUploadResultFfi,
    pub acceptance: Option<LocalSendAcceptanceFfi>,
}

fn media_upload_submission(
    upload: marmot_app::MediaUploadResult,
    acceptance: Option<marmot_app::LocalSendAcceptance>,
) -> Result<MediaUploadSubmissionFfi, MarmotKitError> {
    Ok(MediaUploadSubmissionFfi {
        upload: upload.try_into()?,
        acceptance: acceptance.map(Into::into),
    })
}

#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl Marmot {
    /// Return after durable local admission, independently of relay publication.
    /// Use one opaque token per logical submission; timeline rows echo it locally.
    pub async fn send_text_with_client_token(
        &self,
        account_ref: String,
        group_id_hex: String,
        text: String,
        client_token: String,
    ) -> Result<LocalSendAcceptanceFfi, MarmotKitError> {
        Ok(self
            .runtime
            .submit_text(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                text,
                client_token,
            )
            .await?
            .into())
    }

    /// Durably queue an edit for a text or reply submitted with a client token.
    /// The edit survives restart, targets the original's authoritative ID, and
    /// is rejected if that original never reaches the engine's durable queue.
    pub async fn edit_local_message_with_client_token(
        &self,
        account_ref: String,
        group_id_hex: String,
        original_client_token: String,
        content: String,
        edit_client_token: String,
    ) -> Result<LocalSendAcceptanceFfi, MarmotKitError> {
        Ok(self
            .runtime
            .submit_edit_for_local_send(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                original_client_token,
                content,
                edit_client_token,
            )
            .await?
            .into())
    }

    /// Durably admit a reply, retaining exact token correlation across restart.
    pub async fn reply_to_message_with_client_token(
        &self,
        account_ref: String,
        group_id_hex: String,
        target_message_id: String,
        text: String,
        client_token: String,
    ) -> Result<LocalSendAcceptanceFfi, MarmotKitError> {
        Ok(self
            .runtime
            .submit_reply(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                target_message_id,
                text,
                client_token,
            )
            .await?
            .into())
    }

    /// Durably admit kind-9 text with application tags under [`Marmot::send_tagged_text`]'s rules.
    pub async fn submit_tagged_text(
        &self,
        account_ref: String,
        group_id_hex: String,
        text: String,
        tags: Vec<Vec<String>>,
        client_token: String,
    ) -> Result<LocalSendAcceptanceFfi, MarmotKitError> {
        Ok(self
            .runtime
            .submit_tagged_text(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                text,
                tags,
                client_token,
            )
            .await?
            .into())
    }

    /// Durably admit a kind-9 reply with application tags. MDK owns the reply's `e` and `q` tags.
    pub async fn submit_tagged_reply(
        &self,
        account_ref: String,
        group_id_hex: String,
        target_message_id: String,
        text: String,
        tags: Vec<Vec<String>>,
        client_token: String,
    ) -> Result<LocalSendAcceptanceFfi, MarmotKitError> {
        Ok(self
            .runtime
            .submit_tagged_reply(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                target_message_id,
                text,
                tags,
                client_token,
            )
            .await?
            .into())
    }

    /// Durably admit a NIP-22 thread message using [`Marmot::send_thread_message`]'s input rules.
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per field of the exported UniFFI method"
    )]
    pub async fn submit_thread_message(
        &self,
        account_ref: String,
        group_id_hex: String,
        parent_message_id: String,
        text: String,
        attachments: Vec<MediaAttachmentReferenceFfi>,
        tags: Vec<Vec<String>>,
        client_token: String,
    ) -> Result<LocalSendAcceptanceFfi, MarmotKitError> {
        Ok(self
            .runtime
            .submit_thread_message(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                parent_message_id,
                text,
                convert_vec(attachments),
                tags,
                client_token,
            )
            .await?
            .into())
    }

    /// Durably admit a kind-9 message carrying ordered, uploaded attachments
    /// and application tags under [`Marmot::send_tagged_media`]'s rules.
    /// Preserve each reference's upload epoch identity. The original payload
    /// and token recover the same local send identity after restart.
    pub async fn submit_tagged_media(
        &self,
        account_ref: String,
        group_id_hex: String,
        attachments: Vec<MediaAttachmentReferenceFfi>,
        caption: Option<String>,
        tags: Vec<Vec<String>>,
        client_token: String,
    ) -> Result<LocalSendAcceptanceFfi, MarmotKitError> {
        Ok(self
            .runtime
            .submit_tagged_media(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                convert_vec(attachments),
                caption,
                tags,
                client_token,
            )
            .await?
            .into())
    }

    /// Durably admit an authorized pack sticker with context tags under [`Marmot::send_tagged_sticker`]'s rules.
    pub async fn submit_tagged_sticker(
        &self,
        account_ref: String,
        group_id_hex: String,
        sticker_ref: StickerRefFfi,
        tags: Vec<Vec<String>>,
        client_token: String,
    ) -> Result<LocalSendAcceptanceFfi, MarmotKitError> {
        Ok(self
            .runtime
            .submit_tagged_sticker(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                sticker_ref.into(),
                tags,
                client_token,
            )
            .await?
            .into())
    }

    /// Durably admit a poll with context tags under [`Marmot::create_tagged_poll`]'s rules.
    /// The original fields, tags and token recover the same poll after restart.
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per field of the exported UniFFI method"
    )]
    pub async fn submit_tagged_poll(
        &self,
        account_ref: String,
        group_id_hex: String,
        question: String,
        options: Vec<String>,
        poll_type: PollTypeFfi,
        ends_at: Option<u64>,
        tags: Vec<Vec<String>>,
        client_token: String,
    ) -> Result<LocalSendAcceptanceFfi, MarmotKitError> {
        Ok(self
            .runtime
            .submit_tagged_poll(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                question,
                options,
                poll_type.into(),
                ends_at,
                tags,
                client_token,
            )
            .await?
            .into())
    }

    /// Durably admit an app-defined event under [`Marmot::send_custom_event`]'s
    /// rules, such as an answer or a control for an agent (kind 1202). The
    /// same token after a restart returns the same event and sends nothing.
    pub async fn send_custom_event_with_client_token(
        &self,
        account_ref: String,
        group_id_hex: String,
        kind: u64,
        tags: Vec<Vec<String>>,
        content: String,
        client_token: String,
    ) -> Result<LocalSendAcceptanceFfi, MarmotKitError> {
        Ok(self
            .runtime
            .submit_custom_event(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                kind,
                tags,
                content,
                client_token,
            )
            .await?
            .into())
    }

    /// [`Marmot::send_custom_event_with_client_token`] for an event only
    /// `members` may receive: account pubkeys in hex, the sending account's
    /// included. Right before encrypting, the engine checks the member accounts
    /// present in the selected encryption epoch; if an unlisted account is
    /// present in that epoch, the event is not sent and
    /// [`Marmot::local_send_status`] reports
    /// [`LocalSendStatusFfi::RefusedNewMembers`]. An account that joined and
    /// left before encryption does not cause refusal. The list limits accounts,
    /// not devices; history delivery to a device linked later is governed
    /// separately. The list is part of the request (case and order ignored).
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per field of the exported UniFFI method"
    )]
    pub async fn send_custom_event_to_members_with_client_token(
        &self,
        account_ref: String,
        group_id_hex: String,
        kind: u64,
        tags: Vec<Vec<String>>,
        content: String,
        members: Vec<String>,
        client_token: String,
    ) -> Result<LocalSendAcceptanceFfi, MarmotKitError> {
        Ok(self
            .runtime
            .submit_custom_event_to_members(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                kind,
                tags,
                content,
                members,
                client_token,
            )
            .await?
            .into())
    }

    /// Atomically consume this draft revision and admit its token-bound message.
    /// Prepared attachments must match the selected draft in order, including
    /// `plaintext_sha256`; save transcoded upload bytes as a new draft revision
    /// before uploading.
    pub async fn send_message_draft_with_client_token(
        &self,
        account_ref: String,
        revision: Arc<MessageDraftRevisionFfi>,
        attachments: Vec<MediaAttachmentReferenceFfi>,
        client_token: String,
    ) -> Result<LocalSendAcceptanceFfi, MarmotKitError> {
        Ok(self
            .runtime
            .submit_message_draft(
                &account_ref,
                &group_id_from_hex(revision.inner.group_id_hex())?,
                revision.inner.clone(),
                convert_vec(attachments),
                client_token,
            )
            .await?
            .into())
    }

    /// Admit an immutable ordinary-media snapshot and consume only its unchanged captured draft.
    /// Keep the original token/revision for live retries; recover ownership by token after restart.
    pub async fn send_prepared_media_with_client_token(
        &self,
        account_ref: String,
        group_id_hex: String,
        attachments: Vec<MediaAttachmentReferenceFfi>,
        caption: Option<String>,
        client_token: String,
        consuming_draft: Option<Arc<MessageDraftRevisionFfi>>,
    ) -> Result<LocalSendAcceptanceFfi, MarmotKitError> {
        Ok(self
            .runtime
            .submit_prepared_media_snapshot(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                convert_vec(attachments),
                caption,
                client_token,
                consuming_draft.map(|draft| draft.inner.clone()),
            )
            .await?
            .into())
    }

    /// [`Marmot::send_prepared_media_with_client_token`] as a reply, with the reply tags and
    /// target rule of [`Marmot::reply_to_message_with_client_token`]. A captured draft is
    /// consumed only while that revision is current and replies to the same target.
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per field of the exported UniFFI method"
    )]
    pub async fn send_prepared_media_reply_with_client_token(
        &self,
        account_ref: String,
        group_id_hex: String,
        target_message_id: String,
        attachments: Vec<MediaAttachmentReferenceFfi>,
        caption: Option<String>,
        client_token: String,
        consuming_draft: Option<Arc<MessageDraftRevisionFfi>>,
    ) -> Result<LocalSendAcceptanceFfi, MarmotKitError> {
        Ok(self
            .runtime
            .submit_prepared_media_reply_snapshot(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                target_message_id,
                convert_vec(attachments),
                caption,
                client_token,
                consuming_draft.map(|draft| draft.inner.clone()),
            )
            .await?
            .into())
    }

    /// Upload encrypted attachments, then admit a correlated message if send=true.
    /// Upload completion precedes durable message acceptance.
    pub async fn upload_media_with_client_token(
        &self,
        account_ref: String,
        group_id_hex: String,
        request: MediaUploadRequestFfi,
        client_token: String,
    ) -> Result<MediaUploadSubmissionFfi, MarmotKitError> {
        let (upload, acceptance) = self
            .runtime
            .upload_media_with_client_token(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                request.into(),
                client_token,
            )
            .await?;
        media_upload_submission(upload, acceptance)
    }

    /// File-backed `upload_media_with_client_token`. Every attachment is
    /// prepared and uploaded before durable admission. Cancellation observed
    /// before admission starts returns an error and admits nothing. Once
    /// admission starts it is not interruptible; follow `local_send_status`
    /// and timeline delivery updates for the outcome.
    pub async fn upload_media_files_with_client_token(
        &self,
        account_ref: String,
        group_id_hex: String,
        request: MediaFileUploadRequestFfi,
        control: Arc<MediaFileTransferControlFfi>,
        client_token: String,
    ) -> Result<MediaUploadSubmissionFfi, MarmotKitError> {
        let (upload, acceptance) = self
            .runtime
            .upload_media_files_with_client_token(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                request.into(),
                control.inner.clone(),
                client_token,
            )
            .await?;
        media_upload_submission(upload, acceptance)
    }

    /// Release the staging of uploaded `attachments` this host will not admit, such as a
    /// send cancelled after its upload returned or one refused for good. An attachment a
    /// pending or engine-owned message already owns keeps its staging. Repeating it is safe.
    pub async fn abandon_uploaded_media(
        &self,
        account_ref: String,
        group_id_hex: String,
        attachments: Vec<MediaAttachmentReferenceFfi>,
    ) -> Result<(), MarmotKitError> {
        Ok(self
            .runtime
            .abandon_uploaded_media(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                convert_vec(attachments),
            )
            .await?)
    }

    /// Local-only status lookup, including after restart. Timeline subscriptions
    /// remain the source of subsequent transport delivery and failure updates.
    pub fn local_send_status(
        &self,
        account_ref: String,
        group_id_hex: String,
        client_token: String,
    ) -> Result<Option<LocalSendStatusFfi>, MarmotKitError> {
        Ok(self
            .runtime
            .local_send_status(
                &account_ref,
                &group_id_from_hex(&group_id_hex)?,
                &client_token,
            )?
            .map(local_send_status_ffi))
    }
}

fn local_send_status_ffi(status: marmot_app::LocalSendStatus) -> LocalSendStatusFfi {
    match status {
        marmot_app::LocalSendStatus::Queued { message_id_hex } => {
            LocalSendStatusFfi::Queued { message_id_hex }
        }
        marmot_app::LocalSendStatus::EngineOwned { message_id_hex } => {
            LocalSendStatusFfi::EngineOwned { message_id_hex }
        }
        marmot_app::LocalSendStatus::Completed(summary) => LocalSendStatusFfi::Completed {
            summary: summary.into(),
        },
        marmot_app::LocalSendStatus::Rejected => LocalSendStatusFfi::Rejected,
        marmot_app::LocalSendStatus::RefusedNewMembers => LocalSendStatusFfi::RefusedNewMembers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_send_status_preserves_the_host_tag_and_completed_summary() {
        assert!(matches!(
            local_send_status_ffi(marmot_app::LocalSendStatus::Queued {
                message_id_hex: "aa".into()
            }),
            LocalSendStatusFfi::Queued { message_id_hex } if message_id_hex == "aa"
        ));
        assert!(matches!(
            local_send_status_ffi(marmot_app::LocalSendStatus::EngineOwned {
                message_id_hex: "bb".into()
            }),
            LocalSendStatusFfi::EngineOwned { message_id_hex } if message_id_hex == "bb"
        ));
        assert!(matches!(
            local_send_status_ffi(marmot_app::LocalSendStatus::Rejected),
            LocalSendStatusFfi::Rejected
        ));
        assert!(matches!(
            local_send_status_ffi(marmot_app::LocalSendStatus::RefusedNewMembers),
            LocalSendStatusFfi::RefusedNewMembers
        ));
        let completed = local_send_status_ffi(marmot_app::LocalSendStatus::Completed(
            marmot_app::SendSummary {
                published: 3,
                message_ids: vec!["first-local-message".into(), "second-local-message".into()],
                accept_disposition: cgka_traits::SendAcceptDisposition::CompletionUnknown,
                maintenance_disposition:
                    cgka_traits::SendMaintenanceDisposition::PostJoinRotationPendingRetryable,
            },
        ));
        let LocalSendStatusFfi::Completed { summary } = completed else {
            panic!("completed status lost its host tag")
        };
        assert_eq!(summary.published, 3);
        assert_eq!(
            summary.message_ids,
            ["first-local-message", "second-local-message"]
        );
        assert!(matches!(
            summary.accept_disposition,
            SendAcceptDispositionFfi::CompletionUnknown
        ));
        assert!(matches!(
            summary.maintenance_disposition,
            SendMaintenanceDispositionFfi::PostJoinRotationPendingRetryable
        ));
    }
}
