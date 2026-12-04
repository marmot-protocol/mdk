use super::*;
use crate::local_submissions::{LocalDraftAdmission, LocalMessageRequest, LocalTypedSend};
use std::sync::Arc;

/// Reject a malformed token before any upload work, not after the PUT.
fn validate_client_token(client_token: &str) -> Result<(), AppError> {
    if client_token.is_empty() || client_token.len() > 128 {
        return Err(AppError::InvalidAppMessagePayload(
            "client token must contain 1 to 128 UTF-8 bytes".into(),
        ));
    }
    Ok(())
}

/// A send's member list: account pubkeys, stored lowercase, sorted and once
/// each, so the same accounts make the same request.
fn member_accounts(members: Vec<String>) -> Result<Vec<String>, AppError> {
    let mut accounts = members
        .iter()
        .map(|member| {
            let mut bytes = [0u8; 32];
            hex::decode_to_slice(member, &mut bytes).map_err(|_| {
                AppError::InvalidAppMessagePayload(
                    "member accounts must be exactly 32 bytes of hexadecimal".into(),
                )
            })?;
            Ok(hex::encode(bytes))
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    accounts.sort();
    accounts.dedup();
    if accounts.is_empty() {
        return Err(AppError::InvalidAppMessagePayload(
            "member list must name at least one account".into(),
        ));
    }
    Ok(accounts)
}

fn validate_media_reply_target(target: &str) -> Result<(), AppError> {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(target, &mut bytes).map_err(|_| {
        AppError::InvalidAppMessagePayload(
            "media reply target must be exactly 32 bytes of hexadecimal".into(),
        )
    })
}

fn capture_media_reply(tags: &[Vec<String>]) -> Result<Option<String>, AppError> {
    let mut target: Option<&str> = None;
    for tag in tags {
        if !matches!(tag.first().map(String::as_str), Some("e" | "q")) {
            continue;
        }
        let candidate = tag.get(1).ok_or_else(|| {
            AppError::InvalidAppMessagePayload("media reply reference is missing its target".into())
        })?;
        validate_media_reply_target(candidate)?;
        if target.is_some_and(|target| !target.eq_ignore_ascii_case(candidate)) {
            return Err(AppError::InvalidAppMessagePayload(
                "media reply references have conflicting targets".into(),
            ));
        }
        target = Some(candidate);
    }
    Ok(target.map(|target| {
        let mut target = target.to_owned();
        target.make_ascii_lowercase();
        target
    }))
}

impl MarmotAppRuntime {
    /// Reserve `client_token` for a sending media upload before any staging or
    /// Blossom HTTP work. Every upload encrypts with fresh random nonces, so a
    /// token already in flight or recorded in `local_message_submissions` would
    /// always fail post-upload admission anyway.
    async fn preflight_media_client_token(
        &self,
        account: &str,
        group: &GroupId,
        client_token: &str,
    ) -> Result<local_submission_queue::InFlightMediaTokenGuard, AppError> {
        self.accounts.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account)?;
        self.accounts
            .setup_records()
            .require_onboarding_complete_for(&account)?;
        if !account.can_sign() {
            return Err(AccountHomeError::SecretNotFound(account.account_id_hex).into());
        }
        if account.signed_out {
            return Err(AppError::RelayDirectory("account is signed out".into()));
        }
        let group_hex = hex::encode(group.as_slice());
        let guard = self
            .accounts
            .shared
            .reserve_in_flight_media_token(&account.account_id_hex, &group_hex, client_token)
            .ok_or_else(|| {
                AppError::InvalidAppMessagePayload(
                    "client token is already bound to another submission".into(),
                )
            })?;
        let app = self.accounts.app.clone();
        let token = client_token.to_owned();
        let label = account.label;
        blocking_app_task(move || {
            let existing = app
                .account_storage(&label)?
                .app_storage()
                .local_submission(&group_hex, &token)?;
            let Some(existing) = existing else {
                return Ok(());
            };
            Err(AppError::InvalidAppMessagePayload(
                if existing.state == 3 {
                    "client token belongs to a rejected submission; use a new token"
                } else {
                    "client token is already bound to another submission"
                }
                .into(),
            ))
        })
        .await?;
        Ok(guard)
    }

    /// Upload first, then durably admit the resulting message when `send` is set.
    /// When `send` is set, rejects an already-bound, rejected, or in-flight
    /// `client_token` before staging or uploading to Blossom.
    /// Cancellation does not abandon an upload already handed to this task.
    pub async fn upload_media_with_client_token(
        &self,
        account: &str,
        group: &GroupId,
        mut request: MediaUploadRequest,
        client_token: String,
    ) -> Result<(MediaUploadResult, Option<crate::LocalSendAcceptance>), AppError> {
        validate_client_token(&client_token)?;
        let (reply_to, token_guard) = if request.send {
            let reply_to = capture_media_reply(&request.message_tags)?;
            let guard = self
                .preflight_media_client_token(account, group, &client_token)
                .await?;
            (reply_to, Some(guard))
        } else {
            (None, None)
        };
        let runtime = self.clone();
        let account = account.to_owned();
        let group = group.clone();
        tokio::spawn(async move {
            let _token_guard = token_guard;
            let send = request.send;
            request.send = false;
            let caption = request.caption.clone();
            let upload = runtime.upload_media(&account, &group, request).await?;
            runtime
                .admit_uploaded_media(
                    &account,
                    &group,
                    upload,
                    send,
                    caption,
                    reply_to,
                    client_token,
                    None,
                )
                .await
        })
        .await
        .map_err(|_| AppError::TransportClosed)?
    }

    /// File-backed twin of [`Self::upload_media_with_client_token`]. Snapshots
    /// and ciphertext are prepared from `source_path` before any PUT; nothing
    /// is admitted until every upload completed. When `send` is set, rejects an
    /// already-bound, rejected, or in-flight `client_token` before staging or
    /// uploading. Cancellation observed before admission starts prevents
    /// publication and releases optional staging; once admission starts it is
    /// not interruptible, and the existing durable queue then owns delivery
    /// (including uncertain-delivery recovery).
    pub async fn upload_media_files_with_client_token(
        &self,
        account: &str,
        group: &GroupId,
        mut request: crate::MediaFileUploadRequest,
        control: Arc<crate::MediaFileTransferControl>,
        client_token: String,
    ) -> Result<(MediaUploadResult, Option<crate::LocalSendAcceptance>), AppError> {
        validate_client_token(&client_token)?;
        control.check()?;
        let (reply_to, token_guard) = if request.send {
            let reply_to = capture_media_reply(&request.message_tags)?;
            let guard = self
                .preflight_media_client_token(account, group, &client_token)
                .await?;
            (reply_to, Some(guard))
        } else {
            (None, None)
        };
        let runtime = self.clone();
        let account = account.to_owned();
        let group = group.clone();
        tokio::spawn(async move {
            let _token_guard = token_guard;
            let send = request.send;
            request.send = false;
            let caption = request.caption.clone();
            let upload = runtime
                .upload_media_files(&account, &group, request, control.clone())
                .await?;
            runtime
                .admit_uploaded_media(
                    &account,
                    &group,
                    upload,
                    send,
                    caption,
                    reply_to,
                    client_token,
                    Some(control),
                )
                .await
        })
        .await
        .map_err(|_| AppError::TransportClosed)?
    }

    /// Durable token admission after a completed upload. Shared validation in
    /// admission rejects a reference whose source epoch is no longer current.
    /// Any failure before acceptance releases the exact bound staging.
    #[allow(clippy::too_many_arguments)]
    async fn admit_uploaded_media(
        &self,
        account: &str,
        group: &GroupId,
        upload: MediaUploadResult,
        send: bool,
        caption: Option<String>,
        reply_to: Option<String>,
        client_token: String,
        control: Option<Arc<crate::MediaFileTransferControl>>,
    ) -> Result<(MediaUploadResult, Option<crate::LocalSendAcceptance>), AppError> {
        if !send {
            return Ok((upload, None));
        }
        let submission = match control.as_ref().map(|control| control.check()) {
            Some(Err(cancelled)) => Err(cancelled),
            _ => {
                self.submit_media_attachments(
                    account,
                    group,
                    upload
                        .attachments
                        .iter()
                        .map(|a| a.reference.clone())
                        .collect(),
                    caption,
                    reply_to,
                    client_token,
                )
                .await
            }
        };
        match submission {
            Ok(accepted) => Ok((upload, Some(accepted))),
            Err(error) => {
                let cleanup = (|| -> Result<(), AppError> {
                    let resolved = self.accounts.resolve(account)?;
                    let slots = upload
                        .attachments
                        .iter()
                        .map(|a| {
                            serde_json::to_value(a.reference.imeta_tag()).map_err(|_| {
                                AppError::InvalidEncryptedMedia("invalid upload descriptor".into())
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    self.accounts
                        .app
                        .account_storage(&resolved.label)?
                        .app_storage()
                        .abandon_bound_attachment_uploads(&hex::encode(group.as_slice()), &slots)?;
                    Ok(())
                })();
                Err(crate::client::preserve_encrypted_media_upload_error(
                    error, cleanup,
                ))
            }
        }
    }

    pub fn local_send_status(
        &self,
        account: &str,
        group: &GroupId,
        token: &str,
    ) -> Result<Option<crate::LocalSendStatus>, AppError> {
        self.accounts.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account)?;
        let submission = self
            .accounts
            .app
            .account_storage(&account.label)?
            .app_storage()
            .local_submission(&hex::encode(group.as_slice()), token)?;
        submission
            .map(|s| {
                Ok(if s.state == 4 {
                    crate::LocalSendStatus::RefusedNewMembers
                } else if let Some(json) = s.outcome_json {
                    crate::LocalSendStatus::Completed(
                        crate::local_submissions::decode_local_outcome(&json)?,
                    )
                } else {
                    match s.state {
                        0 => crate::LocalSendStatus::Queued {
                            message_id_hex: s.message_id_hex,
                        },
                        1 => crate::LocalSendStatus::EngineOwned {
                            message_id_hex: s.message_id_hex,
                        },
                        _ => crate::LocalSendStatus::Rejected,
                    }
                })
            })
            .transpose()
    }

    /// Admit uploaded attachments with an optional explicit reply target.
    /// `None` sends a standalone message; `Some` requires a valid message id
    /// and adds the shared builder's `e` and `q` tags alongside attachment tags.
    /// This method never reads, consumes, or changes the composer draft.
    pub async fn submit_media_attachments(
        &self,
        account: &str,
        group: &GroupId,
        attachments: Vec<MediaAttachmentReference>,
        caption: Option<String>,
        mut reply_to_message_id: Option<String>,
        client_token: String,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        if let Some(target) = reply_to_message_id.as_mut() {
            validate_media_reply_target(target)?;
            target.make_ascii_lowercase();
        }
        self.submit_local_message(
            account,
            group,
            client_token,
            LocalMessageRequest {
                content: caption.unwrap_or_default(),
                reply_to: reply_to_message_id,
                attachments,
                ..Default::default()
            },
            None,
            None,
        )
        .await
    }

    /// Admit the captured ordinary-media payload, consuming only its unchanged draft.
    /// A newer or cleared draft never changes the payload or rejects admission.
    /// Retain the original revision and token for live retries. After restart,
    /// recover existing ownership by token before attempting another admission.
    pub async fn submit_prepared_media_snapshot(
        &self,
        account: &str,
        group: &GroupId,
        attachments: Vec<MediaAttachmentReference>,
        caption: Option<String>,
        client_token: String,
        consuming_draft: Option<crate::MessageDraftRevision>,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        self.submit_local_message(
            account,
            group,
            client_token,
            LocalMessageRequest {
                content: caption.unwrap_or_default(),
                reply_to: None,
                attachments,
                ..Default::default()
            },
            consuming_draft.map(LocalDraftAdmission::ConsumeIfCurrent),
            None,
        )
        .await
    }

    /// Persist local ownership and correlation before returning. Publication is
    /// independent of this future. Reusing a token with the same request returns
    /// the same identity unless its attempt was rejected before engine acceptance.
    /// Rejected attempts require a new token; a changed request is also rejected.
    pub async fn submit_text(
        &self,
        account: &str,
        group: &GroupId,
        text: String,
        client_token: String,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        self.submit_tagged_text(account, group, text, Vec::new(), client_token)
            .await
    }

    /// [`Self::submit_text`] for kind-9 text that carries application tags,
    /// under [`Self::send_tagged_text`]'s tag rules (`imeta` is refused). The
    /// tags travel inside the encrypted event and are part of the request: a
    /// token reused with other tags is a changed request and is refused.
    pub async fn submit_tagged_text(
        &self,
        account: &str,
        group: &GroupId,
        text: String,
        tags: Vec<Vec<String>>,
        client_token: String,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        self.submit_local_message(
            account,
            group,
            client_token,
            LocalMessageRequest {
                content: text,
                tags,
                ..Default::default()
            },
            None,
            None,
        )
        .await
    }

    pub async fn submit_reply(
        &self,
        account: &str,
        group: &GroupId,
        target: String,
        text: String,
        client_token: String,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        self.submit_tagged_reply(account, group, target, text, Vec::new(), client_token)
            .await
    }

    /// [`Self::submit_reply`] with application tags, as
    /// [`Self::submit_tagged_text`]. The reply owns its `e` and `q` tags, so
    /// caller tags with those names are refused.
    pub async fn submit_tagged_reply(
        &self,
        account: &str,
        group: &GroupId,
        target: String,
        text: String,
        tags: Vec<Vec<String>>,
        client_token: String,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        self.submit_local_message(
            account,
            group,
            client_token,
            LocalMessageRequest {
                content: text,
                reply_to: Some(target),
                tags,
                ..Default::default()
            },
            None,
            None,
        )
        .await
    }

    /// Durably admit a NIP-22 thread message using [`Self::send_thread_message`]'s
    /// placement and tag rules. Attachment references must be in display order.
    #[allow(clippy::too_many_arguments)]
    pub async fn submit_thread_message(
        &self,
        account: &str,
        group: &GroupId,
        parent_message_id: String,
        text: String,
        attachments: Vec<MediaAttachmentReference>,
        tags: Vec<Vec<String>>,
        client_token: String,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        self.submit_local_message(
            account,
            group,
            client_token,
            LocalMessageRequest {
                content: text,
                attachments,
                tags,
                typed: Some(LocalTypedSend::Thread { parent_message_id }),
                ..Default::default()
            },
            None,
            None,
        )
        .await
    }

    /// Durably admit a pack sticker with [`Self::send_tagged_sticker`]'s
    /// authorization and tag rules.
    pub async fn submit_tagged_sticker(
        &self,
        account: &str,
        group: &GroupId,
        sticker_ref: crate::AppStickerRef,
        tags: Vec<Vec<String>>,
        client_token: String,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        self.submit_local_message(
            account,
            group,
            client_token,
            LocalMessageRequest {
                tags,
                typed: Some(LocalTypedSend::Sticker(sticker_ref)),
                ..Default::default()
            },
            None,
            None,
        )
        .await
    }

    /// Durably admit an app-defined event under [`Self::send_custom_event`]'s
    /// rules (MDK-owned kinds are refused), with the same token correlation,
    /// retry identity and [`Self::local_send_status`] reporting as
    /// [`Self::submit_text`]. Kind, tags and content are all part of the
    /// request. Like every token submit, an event identical to an existing one
    /// (same kind, tags, content and second) is refused as a collision.
    pub async fn submit_custom_event(
        &self,
        account: &str,
        group: &GroupId,
        kind: u64,
        tags: Vec<Vec<String>>,
        content: String,
        client_token: String,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        self.submit_local_message(
            account,
            group,
            client_token,
            LocalMessageRequest {
                content,
                tags,
                custom_kind: Some(kind),
                ..Default::default()
            },
            None,
            None,
        )
        .await
    }

    /// [`Self::submit_custom_event`] for an event only `members` may receive:
    /// account pubkeys in hex, the sending account's included. The engine
    /// checks the group's member accounts when it encrypts the event, so an
    /// event still queued when an unlisted account joins is not sent, and
    /// [`Self::local_send_status`] reports
    /// [`crate::LocalSendStatus::RefusedNewMembers`]. A listed account's
    /// devices, including ones it links later, receive it. The list is part
    /// of the request.
    #[allow(clippy::too_many_arguments)]
    pub async fn submit_custom_event_to_members(
        &self,
        account: &str,
        group: &GroupId,
        kind: u64,
        tags: Vec<Vec<String>>,
        content: String,
        members: Vec<String>,
        client_token: String,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        self.submit_local_message(
            account,
            group,
            client_token,
            LocalMessageRequest {
                content,
                tags,
                custom_kind: Some(kind),
                only_to_members: Some(member_accounts(members)?),
                ..Default::default()
            },
            None,
            None,
        )
        .await
    }

    pub async fn submit_message_draft(
        &self,
        account: &str,
        group: &GroupId,
        revision: crate::MessageDraftRevision,
        attachments: Vec<MediaAttachmentReference>,
        client_token: String,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        self.submit_local_message(
            account,
            group,
            client_token,
            LocalMessageRequest {
                content: String::new(),
                reply_to: None,
                attachments,
                ..Default::default()
            },
            Some(LocalDraftAdmission::Source(revision)),
            None,
        )
        .await
    }

    /// Admit an edit tied to a durable local send. The edit is retained across
    /// restart and the worker publishes it only after the original is engine-owned.
    pub async fn submit_edit_for_local_send(
        &self,
        account: &str,
        group: &GroupId,
        original_client_token: String,
        content: String,
        edit_client_token: String,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        self.submit_tagged_edit_for_local_send(
            account,
            group,
            original_client_token,
            content,
            Vec::new(),
            edit_client_token,
        )
        .await
    }

    /// [`Self::submit_edit_for_local_send`] with application tags on the edit
    /// event, as [`Self::submit_tagged_text`]. An edit does not inherit the
    /// original's tags; pass the ones the edit should carry. The edit owns its
    /// `e` tag, so a caller `e` tag is refused.
    pub async fn submit_tagged_edit_for_local_send(
        &self,
        account: &str,
        group: &GroupId,
        original_client_token: String,
        content: String,
        tags: Vec<Vec<String>>,
        edit_client_token: String,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        self.submit_local_message(
            account,
            group,
            edit_client_token,
            LocalMessageRequest {
                content,
                tags,
                ..Default::default()
            },
            None,
            Some(original_client_token),
        )
        .await
    }

    /// [`Self::submit_tagged_edit_for_local_send`] for an edit only `members`
    /// may receive, under [`Self::submit_custom_event_to_members`]'s rules.
    #[allow(clippy::too_many_arguments)]
    pub async fn submit_tagged_edit_for_local_send_to_members(
        &self,
        account: &str,
        group: &GroupId,
        original_client_token: String,
        content: String,
        tags: Vec<Vec<String>>,
        members: Vec<String>,
        edit_client_token: String,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        self.submit_local_message(
            account,
            group,
            edit_client_token,
            LocalMessageRequest {
                content,
                tags,
                only_to_members: Some(member_accounts(members)?),
                ..Default::default()
            },
            None,
            Some(original_client_token),
        )
        .await
    }

    async fn submit_local_message(
        &self,
        account: &str,
        group: &GroupId,
        token: String,
        request: LocalMessageRequest,
        draft: Option<LocalDraftAdmission>,
        edit_of_client_token: Option<String>,
    ) -> Result<crate::LocalSendAcceptance, AppError> {
        self.accounts.worker_commands(account).await?;
        let account = self.accounts.resolve(account)?;
        let app = self.accounts.app.clone();
        let shared = self.accounts.shared.clone();
        let events = self.accounts.events.clone();
        let group = group.clone();
        // The task outlives cancellation of the host's wait. Wakeup and
        // projection publication belong inside the same owned task.
        blocking_app_task(move || {
            // This blocking task holds only its account's admission gate.
            // The worker cannot select a commit before any timing registration.
            let gate = shared.local_submission_gate(&account.account_id_hex);
            let admission = gate.blocking_lock();
            shared.lifecycle().ensure_running()?;
            let (accepted, update) = app.admit_local_message_with_draft_policy_at(
                &account.label,
                &group,
                token,
                request,
                draft,
                edit_of_client_token,
                crate::unix_now_seconds(),
            )?;
            #[cfg(any(test, feature = "app-performance-telemetry"))]
            if update.is_some() {
                let mut queue = shared
                    .local_submission_queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                // Shutdown sets stopping before clearing under this same map
                // lock. Recheck here so no admission can register after clear.
                if !shared.lifecycle().is_stopping() {
                    queue.admitted(
                        &account.account_id_hex,
                        &hex::encode(group.as_slice()),
                        &accepted.message_id_hex,
                        shared.observer.performance(),
                    );
                }
            }
            drop(admission);
            if let Some(update) = update {
                account_worker::publish_app_runtime_projection_update(
                    account_worker::Emit::Unpublished(account_worker::Unpublished::OffWorker),
                    &events,
                    &account.account_id_hex,
                    &account.label,
                    update,
                );
            }
            shared.local_submission_wakeups.send_replace(());
            Ok(accepted)
        })
        .await
    }
}
