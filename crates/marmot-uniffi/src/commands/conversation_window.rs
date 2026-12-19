//! Additive C5 screen and revision-safe draft entry points.
use crate::{
    Marmot, MarmotKitError, conversions::*, subscriptions::ConversationWindowSubscription,
};
use std::sync::Arc;
#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl Marmot {
    /// Open first unread/latest or an explicit message. No implicit mark-read.
    /// Zero timeout uses 30 seconds; timeout/cancellation abandons the opening.
    /// Mode Message requires a message id; other modes reject one. None rows uses 50.
    pub async fn open_conversation_window(
        &self,
        account_ref: String,
        group_id_hex: String,
        mode: ConversationOpenModeFfi,
        message_id_hex: Option<String>,
        initial_rows: Option<u32>,
        timeout_ms: u32,
    ) -> Result<Arc<ConversationWindowSubscription>, MarmotKitError> {
        let group = group_id_from_hex(&group_id_hex)?;
        let target = match (mode, message_id_hex) {
            (ConversationOpenModeFfi::Automatic, None) => {
                marmot_app::ConversationOpenTarget::Automatic
            }
            (ConversationOpenModeFfi::Latest, None) => marmot_app::ConversationOpenTarget::Latest,
            (ConversationOpenModeFfi::Message, Some(id)) => {
                marmot_app::ConversationOpenTarget::Message(
                    crate::optional_message_id_hex(Some(id))?
                        .ok_or(MarmotKitError::ConversationWindowInvalidTarget)?,
                )
            }
            _ => return Err(MarmotKitError::ConversationWindowInvalidTarget),
        };
        crate::subscriptions::conversation_window::conversation_deadline(timeout_ms, async {
            let inner = self
                .runtime
                .open_conversation_window(
                    &account_ref,
                    &group,
                    marmot_app::ConversationOpenQuery {
                        target,
                        limit: initial_rows.unwrap_or(50) as usize,
                    },
                )
                .await?;
            Ok(ConversationWindowSubscription::new(inner))
        })
        .await
    }
    /// Submit exactly the selected draft revision. Prepared media must match its attachments in order, including `plaintext_sha256` (save transcoded upload bytes as a new draft revision before uploading).
    /// Clears only on durable acceptance; do not clear again in the host after delivery.
    pub async fn send_message_draft(
        &self,
        account_ref: String,
        revision: Arc<MessageDraftRevisionFfi>,
        attachments: Vec<MediaAttachmentReferenceFfi>,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group = group_id_from_hex(revision.inner.group_id_hex())?;
        Ok(self
            .runtime
            .send_message_draft(
                &account_ref,
                &group,
                revision.inner.clone(),
                attachments.into_iter().map(Into::into).collect(),
            )
            .await?
            .into())
    }
    /// Descriptor-only selected draft with an opaque store/group-scoped revision.
    pub fn selected_message_draft(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<SelectedMessageDraftFfi, MarmotKitError> {
        let group = hex::encode(group_id_from_hex(&group_id_hex)?.as_slice());
        Ok(self
            .app
            .selected_message_draft(&account_ref, &group)?
            .into())
    }
    pub fn clear_message_draft_if_revision(
        &self,
        account_ref: String,
        revision: Arc<MessageDraftRevisionFfi>,
    ) -> Result<SelectedMessageDraftFfi, MarmotKitError> {
        Ok(self
            .app
            .clear_message_draft_if_revision(&account_ref, &revision.inner)?
            .into())
    }
    pub fn save_message_draft_if_revision(
        &self,
        account_ref: String,
        revision: Arc<MessageDraftRevisionFfi>,
        content: String,
        reply_to_message_id_hex: Option<String>,
        media_attachments: Vec<MessageDraftAttachmentFfi>,
    ) -> Result<SelectedMessageDraftFfi, MarmotKitError> {
        let reply = crate::optional_message_id_hex(reply_to_message_id_hex)?;
        Ok(self
            .app
            .save_message_draft_if_revision(
                &account_ref,
                &revision.inner,
                &content,
                reply.as_deref(),
                media_attachments.into_iter().map(Into::into).collect(),
            )?
            .into())
    }
    /// `save_message_draft_if_revision` for drafts with file-backed
    /// attachments: each input is a new inline body, an attachment the draft
    /// already holds, kept by id, or the id of one to remove. Saving text
    /// never copies a retained body. Every attachment the save does not name
    /// stays, after the named ones in their stored order, so a save never
    /// drops one the host did not know about. `Removed` deletes one and its
    /// file; `Inline` with a held id replaces its body and releases a file it
    /// had. Retaining an id the draft does not hold is
    /// `InvalidMessageDraft`; removing one changes nothing.
    pub fn save_message_draft_inputs_if_revision(
        &self,
        account_ref: String,
        revision: Arc<MessageDraftRevisionFfi>,
        content: String,
        reply_to_message_id_hex: Option<String>,
        media_attachments: Vec<MessageDraftAttachmentInputFfi>,
    ) -> Result<SelectedMessageDraftFfi, MarmotKitError> {
        let reply = crate::optional_message_id_hex(reply_to_message_id_hex)?;
        Ok(self
            .app
            .save_message_draft_inputs_if_revision(
                &account_ref,
                &revision.inner,
                &content,
                reply.as_deref(),
                media_attachments.into_iter().map(Into::into).collect(),
            )?
            .into())
    }
    /// Copy a host file into the account's encrypted media store and append
    /// it to the draft `revision` selects, up to the encrypted-media blob
    /// limit; returns the new selected draft. The host may delete its file
    /// once this returns. Text saves while the file copies keep it, but the
    /// host's next save with an older revision conflicts and must reload; a
    /// draft cleared, deleted or sent during the copy discards it with
    /// `MessageDraftRevisionConflict`.
    /// Refused before copying: a file over the blob limit, a draft it would
    /// take past 64 attachments or one upload batch, an id already in the
    /// draft, and a copy the disk cannot hold beyond its reserve
    /// (`StorageFull`). The media type is stored in its canonical form, as
    /// the upload describes it; one that has none is refused before copying.
    /// `control` reports copied bytes and cancels; a cancelled copy leaves no
    /// file and no change to the draft.
    pub async fn stage_message_draft_attachment_file(
        &self,
        account_ref: String,
        revision: Arc<MessageDraftRevisionFfi>,
        request: MessageDraftAttachmentFileRequestFfi,
        control: Arc<MediaFileTransferControlFfi>,
    ) -> Result<SelectedMessageDraftFfi, MarmotKitError> {
        Ok(self
            .runtime
            .stage_message_draft_attachment_file(
                &account_ref,
                revision.inner.clone(),
                request.into(),
                control.inner.clone(),
            )
            .await?
            .into())
    }
    /// Read 1..=1048576 bytes at an offset from one draft attachment, inline
    /// or file-backed, rejecting a changed selected draft. `None` means the
    /// draft holds no such attachment; an empty result is the end.
    pub async fn read_message_draft_attachment(
        &self,
        account_ref: String,
        revision: Arc<MessageDraftRevisionFfi>,
        attachment_id: String,
        offset: u64,
        limit: u32,
    ) -> Result<Option<Vec<u8>>, MarmotKitError> {
        Ok(self
            .runtime
            .read_message_draft_attachment(
                &account_ref,
                revision.inner.clone(),
                attachment_id,
                offset,
                limit as usize,
            )
            .await?
            .map(|mut bytes| std::mem::take(&mut *bytes)))
    }
    /// `open_attachment_handoff` for a draft attachment: a plaintext copy
    /// for an OS surface that needs a real file (thumbnails, playback),
    /// released with `release_attachment_handoff`. The revision is checked
    /// once, before the copy. `None` means the draft holds no such
    /// attachment. Cancel only through `control`, as for
    /// `open_attachment_handoff`.
    // Polled on the caller for the same reason as `open_attachment_handoff`.
    #[marmot_uniffi_macros::receive]
    pub async fn open_message_draft_attachment_handoff(
        &self,
        account_ref: String,
        revision: Arc<MessageDraftRevisionFfi>,
        attachment_id: String,
        control: Arc<MediaFileTransferControlFfi>,
    ) -> Result<Option<AttachmentHandoffFfi>, MarmotKitError> {
        Ok(self
            .runtime
            .open_message_draft_attachment_handoff(
                &account_ref,
                revision.inner.clone(),
                attachment_id,
                control.inner.clone(),
            )
            .await?
            .map(Into::into))
    }
    /// Read only the requested local attachment, rejecting a changed selected draft.
    /// A file-backed attachment is `InvalidMessageDraft`: read it with
    /// `read_message_draft_attachment`.
    pub fn message_draft_attachment_if_revision(
        &self,
        account_ref: String,
        revision: Arc<MessageDraftRevisionFfi>,
        attachment_id: String,
    ) -> Result<Option<Vec<u8>>, MarmotKitError> {
        Ok(self.app.message_draft_attachment_if_revision(
            &account_ref,
            &revision.inner,
            &attachment_id,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::TransportEndpoint;
    use marmot_app::{AccountSetupRequest, MarmotApp};
    use nostr_sdk::local_relay::MockRelay;
    use std::time::Duration;
    #[tokio::test]
    async fn conversation_native_window_round_trip_commands_drafts_and_close() {
        let relay = MockRelay::run().await.unwrap();
        let url = relay.url().await.to_string();
        let dir = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relays(dir.path(), vec![url.clone()]);
        let kit = Marmot {
            runtime: app.runtime(),
            app,
        };
        let endpoint = TransportEndpoint(url);
        let account = kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..Default::default()
            })
            .await
            .unwrap()
            .account
            .account_id_hex;
        let group = kit
            .create_group(account.clone(), "native window".into(), vec![], None)
            .await
            .unwrap()
            .group_id_hex
            .expect("selected members create a group");
        assert_eq!(hex::decode(&group).unwrap().len(), 16);
        for i in 0..6 {
            kit.send_text(
                account.clone(),
                group.clone(),
                format!("native message {i}"),
            )
            .await
            .unwrap();
        }
        let selected = kit
            .selected_message_draft(account.clone(), group.clone())
            .unwrap();
        let selected = kit
            .save_message_draft_if_revision(
                account.clone(),
                selected.revision,
                "unsent".into(),
                None,
                vec![MessageDraftAttachmentFfi {
                    id: "local-media".into(),
                    file_name: "voice.ogg".into(),
                    media_type: "audio/ogg".into(),
                    plaintext: vec![1, 2, 3],
                    dim: None,
                    thumbhash: None,
                    duration_seconds: Some(1.5),
                    waveform_samples: vec![0.25, 0.5],
                }],
            )
            .unwrap();
        let window = kit
            .open_conversation_window(
                account.clone(),
                group.clone(),
                ConversationOpenModeFfi::Latest,
                None,
                Some(2),
                0,
            )
            .await
            .unwrap();
        let mut initial = window.snapshot().unwrap();
        assert!(window.snapshot().is_none());
        assert_eq!(initial.messages.len(), 2);
        assert_eq!(
            initial.draft.draft.as_ref().unwrap().media_attachments[0].plaintext_size,
            3
        );
        assert_eq!(
            initial.draft.draft.as_ref().unwrap().media_attachments[0].waveform_samples,
            vec![0.25, 0.5]
        );
        assert!(matches!(
            initial.anchor.kind,
            ConversationAnchorKindFfi::Latest
        ));
        let author = initial.messages[0].references.sender.as_ref().unwrap();
        assert!(
            initial
                .identities
                .iter()
                .any(|i| &i.account_id_hex == author)
        );
        assert!(initial.messages[0].timeline.tags.is_empty());
        assert_eq!(
            kit.message_draft_attachment_if_revision(
                account.clone(),
                initial.draft.revision.clone(),
                "local-media".into()
            )
            .unwrap(),
            Some(vec![1, 2, 3])
        );
        assert!(initial.header.epoch.is_none());
        assert!(!initial.header.capabilities.can_send);
        // Commands below test a quiet live window. Consume the independent
        // authority replacement first, so their revision cannot race it.
        initial = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let replacement = window.next().await.unwrap().unwrap();
                if replacement.header.epoch.is_some() {
                    break replacement;
                }
            }
        })
        .await
        .unwrap();
        assert!(initial.header.epoch.is_some());
        assert!(initial.header.capabilities.can_send);
        let mut wrong = initial.revision.clone();
        wrong.generation.push('x');
        assert!(matches!(
            window.return_to_latest(wrong, 0).await,
            Err(MarmotKitError::ConversationWindowWrongGeneration)
        ));
        let missing = "00".repeat(32);
        assert!(matches!(
            kit.open_conversation_window(
                account.clone(),
                group.clone(),
                ConversationOpenModeFfi::Message,
                Some(missing.clone()),
                Some(2),
                0
            )
            .await,
            Err(MarmotKitError::ConversationWindowMessageNotRetained)
        ));
        assert!(matches!(
            window
                .jump_to_message(initial.revision.clone(), missing, 0)
                .await,
            Err(MarmotKitError::ConversationWindowMessageNotRetained)
        ));
        // Missing jumps retain the old revision and leave paging and the stream usable.
        let (received, paged) = tokio::join!(
            window.next(),
            window.page(
                initial.revision.clone(),
                ConversationPageDirectionFfi::Older,
                2,
                0
            )
        );
        let paged = paged.unwrap();
        assert_eq!(
            received.unwrap().unwrap().revision.sequence,
            paged.revision.sequence
        );
        assert_eq!(paged.messages.len(), 4);
        assert!(matches!(
            window.return_to_latest(initial.revision, 0).await,
            Err(MarmotKitError::ConversationWindowStale)
        ));
        let target = paged.messages[0].timeline.message_id_hex.clone();
        let (received, anchored) = tokio::join!(
            window.next(),
            window.set_visible_anchor(paged.revision.clone(), target.clone(), 0),
        );
        let anchored = anchored.unwrap();
        assert_eq!(
            received.unwrap().unwrap().revision.sequence,
            anchored.revision.sequence
        );
        assert!(matches!(
            anchored.anchor.kind,
            ConversationAnchorKindFfi::Retained
        ));
        let (received, jumped) = tokio::join!(
            window.next(),
            window.jump_to_message(anchored.revision, target.clone(), 0),
        );
        let jumped = jumped.unwrap();
        assert_eq!(
            received.unwrap().unwrap().revision.sequence,
            jumped.revision.sequence
        );
        assert!(matches!(
            jumped.anchor.kind,
            ConversationAnchorKindFfi::Message
        ));
        assert_eq!(
            jumped.messages[jumped.anchor.index.unwrap() as usize]
                .timeline
                .message_id_hex,
            target
        );
        // Exercise the remaining target choices against the same retained rows.
        let explicit = kit
            .open_conversation_window(
                account.clone(),
                group.clone(),
                ConversationOpenModeFfi::Message,
                Some(target.clone()),
                Some(2),
                0,
            )
            .await
            .unwrap();
        let opened = explicit.snapshot().unwrap();
        assert!(matches!(
            opened.anchor.kind,
            ConversationAnchorKindFfi::Message
        ));
        assert_eq!(
            opened.messages[opened.anchor.index.unwrap() as usize]
                .timeline
                .message_id_hex,
            target
        );
        explicit.cancel().await;
        let automatic = kit
            .open_conversation_window(
                account.clone(),
                group.clone(),
                ConversationOpenModeFfi::Automatic,
                None,
                Some(2),
                0,
            )
            .await
            .unwrap();
        // Cancel before taking its genuine initial snapshot: no snapshot survives.
        automatic.cancel().await;
        assert!(automatic.snapshot().is_none());
        assert!(automatic.next().await.unwrap().is_none());
        automatic.cancel().await;
        for mode in [
            ConversationOpenModeFfi::Automatic,
            ConversationOpenModeFfi::Latest,
        ] {
            assert!(matches!(
                kit.open_conversation_window(
                    account.clone(),
                    group.clone(),
                    mode,
                    Some(target.clone()),
                    Some(2),
                    0,
                )
                .await,
                Err(MarmotKitError::ConversationWindowInvalidTarget)
            ));
        }
        assert!(matches!(
            kit.open_conversation_window(
                account.clone(),
                group.clone(),
                ConversationOpenModeFfi::Message,
                Some(" ".into()),
                Some(2),
                0,
            )
            .await,
            Err(MarmotKitError::ConversationWindowInvalidTarget)
        ));
        assert!(matches!(
            kit.open_conversation_window(
                account.clone(),
                group.clone(),
                ConversationOpenModeFfi::Message,
                Some("zz".into()),
                Some(2),
                0,
            )
            .await,
            Err(MarmotKitError::InvalidHex { .. })
        ));
        assert!(matches!(
            kit.open_conversation_window(
                account.clone(),
                group.clone(),
                ConversationOpenModeFfi::Latest,
                None,
                Some(0),
                0,
            )
            .await,
            Err(MarmotKitError::ConversationWindowInvalidLimit)
        ));
        assert!(matches!(
            window
                .set_visible_anchor(jumped.revision.clone(), " ".into(), 0)
                .await,
            Err(MarmotKitError::ConversationWindowInvalidTarget)
        ));
        assert!(matches!(
            window
                .jump_to_message(jumped.revision.clone(), "zz".into(), 0)
                .await,
            Err(MarmotKitError::InvalidHex { .. })
        ));
        // Cancellation of next must not swallow a subsequent draft replacement.
        {
            // The original Rust method polls the real receiver inline; dropping
            // this pending wait leaves the next draft replacement available.
            let mut waiting = Box::pin(window.next());
            assert!(futures::poll!(&mut waiting).is_pending());
        }
        let fresh = kit
            .save_message_draft_if_revision(
                account.clone(),
                selected.revision,
                "new edit".into(),
                None,
                vec![],
            )
            .unwrap();
        assert!(matches!(
            kit.clear_message_draft_if_revision(account.clone(), initial.draft.revision.clone()),
            Err(MarmotKitError::MessageDraftRevisionConflict)
        ));
        assert!(
            kit.message_draft_attachment_if_revision(
                account.clone(),
                initial.draft.revision,
                "local-media".into()
            )
            .is_err()
        );
        let update = tokio::time::timeout(Duration::from_secs(5), window.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(update.draft.draft.unwrap().content, "new edit");
        #[cfg(feature = "app-performance-telemetry")]
        let before_send = kit.app_performance_snapshot();
        kit.send_message_draft(account.clone(), fresh.revision, vec![])
            .await
            .unwrap();
        #[cfg(feature = "app-performance-telemetry")]
        {
            let sent = kit.app_performance_snapshot();
            assert_eq!(
                sent.outbound_message_response.attempts,
                before_send.outbound_message_response.attempts + 1
            );
            assert_eq!(
                sent.outbound_message_queue_wait.attempts,
                before_send.outbound_message_queue_wait.attempts + 1
            );
            assert_eq!(
                sent.outbound_message_local_accept.attempts,
                before_send.outbound_message_local_accept.attempts + 1
            );
            assert_eq!(
                sent.outbound_message_publish.attempts,
                before_send.outbound_message_publish.attempts + 1
            );
            let draft = sent
                .runtime_operations
                .iter()
                .find(|s| s.operation == "draft_send_caller")
                .unwrap();
            assert_eq!((draft.started, draft.successes, draft.in_flight), (1, 1, 0));
        }
        assert!(
            kit.selected_message_draft(account.clone(), group.clone())
                .unwrap()
                .draft
                .is_none()
        );
        let _ = window.next().await.unwrap();
        let mut next = Box::pin(window.next());
        // Drain only actual additional replacements; observe this exact wait
        // Pending before cancel, without assuming a spawned task entered I/O.
        loop {
            match futures::poll!(&mut next) {
                std::task::Poll::Ready(Ok(Some(_))) => next = Box::pin(window.next()),
                std::task::Poll::Pending => break,
                other => panic!("expected a live pending receiver, got {other:?}"),
            }
        }
        let close = window.cancel();
        // Poll the real close first: it sends the closed watch before waiting
        // for the receiver lock, so this same pending receive cannot win with
        // a replacement if the runtime scheduling policy changes.
        let ((), closed) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(biased; close, next)
        })
        .await
        .unwrap();
        assert!(closed.unwrap().is_none());
        window.cancel().await;
        assert!(matches!(
            window.return_to_latest(paged.revision.clone(), 0).await,
            Err(MarmotKitError::ConversationWindowClosed)
        ));
        let mut wrong_closed = paged.revision.clone();
        wrong_closed.generation.push('x');
        assert!(matches!(
            window
                .set_visible_anchor(wrong_closed.clone(), "zz".into(), 0)
                .await,
            Err(MarmotKitError::ConversationWindowClosed)
        ));
        assert!(matches!(
            window.jump_to_message(wrong_closed, "zz".into(), 0).await,
            Err(MarmotKitError::ConversationWindowClosed)
        ));
        assert!(matches!(
            kit.open_conversation_window(
                account.clone(),
                group.clone(),
                ConversationOpenModeFfi::Message,
                None,
                None,
                0
            )
            .await,
            Err(MarmotKitError::ConversationWindowInvalidTarget)
        ));
        assert!(matches!(
            kit.open_conversation_window(
                account,
                group,
                ConversationOpenModeFfi::Latest,
                None,
                Some(201),
                0
            )
            .await,
            Err(MarmotKitError::ConversationWindowInvalidLimit)
        ));
        kit.shutdown_and_close().await.unwrap();
    }
    #[tokio::test(start_paused = true)]
    async fn conversation_native_deadline_bounds_default_and_explicit_waits() {
        use crate::subscriptions::conversation_window::conversation_deadline;
        for millis in [0, 25] {
            let start = tokio::time::Instant::now();
            let result = conversation_deadline::<()>(millis, std::future::pending()).await;
            assert!(matches!(
                result,
                Err(MarmotKitError::ConversationWindowTimedOut)
            ));
            assert_eq!(
                start.elapsed(),
                Duration::from_millis(if millis == 0 { 30_000 } else { millis as u64 })
            );
        }
    }
}
