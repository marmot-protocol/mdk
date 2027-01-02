//! Message history read plus send/react/reply/edit/delete commands.

use marmot_app::AppMessageQuery;

use crate::Marmot;
use crate::conversions::{
    AppMessageRecordFfi, DiscardFailedSendResultFfi, MediaAttachmentReferenceFfi, PollTypeFfi,
    RetentionSweepDueFfi, RetentionSweepReportFfi, SecureDeleteExpiredResultFfi, SendSummaryFfi,
    StickerRefFfi, ThreadReplyContextFfi, convert_vec, group_id_from_hex,
};
use crate::errors::MarmotKitError;
use crate::optional_group_id_hex;

pub(super) fn message_query_from_ffi(
    group_id_hex: Option<String>,
    limit: Option<u32>,
    kinds: Option<Vec<u64>>,
) -> Result<AppMessageQuery, MarmotKitError> {
    Ok(AppMessageQuery {
        group_id_hex: optional_group_id_hex(group_id_hex)?,
        kinds: kinds.filter(|kinds| !kinds.is_empty()),
        limit: limit.map(|n| n as usize),
    })
}

#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl Marmot {
    // -----------------------------------------------------------------------
    // Messaging
    // -----------------------------------------------------------------------

    /// Check whether the local timeline can place a new thread reply. This
    /// reads local storage only: it does not upload or publish. Returns `None`
    /// for a missing or deleted parent, or if root evidence is missing.
    pub fn thread_reply_context(
        &self,
        account_ref: String,
        group_id_hex: String,
        parent_message_id: String,
    ) -> Result<Option<ThreadReplyContextFfi>, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .thread_reply_context(&account_ref, &group_id, &parent_message_id)?
            .map(Into::into))
    }

    /// Send a plain UTF-8 text message. Structured payloads (reactions,
    /// replies, deletes, media) go through dedicated methods.
    pub async fn send_text(
        &self,
        account_ref: String,
        group_id_hex: String,
        text: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .send_message(&account_ref, &group_id, text.into_bytes())
            .await?;
        Ok(summary.into())
    }

    /// `send_text` plus application tags on the same kind-9, e.g. NIP-30
    /// `["emoji", shortcode, url]`. At most 64 tags and 16 KiB of values;
    /// `imeta` rows are rejected (use `send_tagged_media` for attachments).
    pub async fn send_tagged_text(
        &self,
        account_ref: String,
        group_id_hex: String,
        text: String,
        tags: Vec<Vec<String>>,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .send_tagged_text(&account_ref, &group_id, text, tags)
            .await?
            .into())
    }

    /// Send a Sonar sticker as a kind-9 message carrying the immutable
    /// coordinate/shortcode/plaintext-hash reference. Native storage must
    /// currently authorize the exact reference before the send is accepted.
    pub async fn send_sticker(
        &self,
        account_ref: String,
        group_id_hex: String,
        sticker_ref: StickerRefFfi,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .send_sticker(&account_ref, &group_id, sticker_ref.into())
            .await?;
        Ok(summary.into())
    }

    /// Send a sticker with reply (`e`), NIP-22 (`E`, `K`, `P`), or effect tags.
    /// Rejects `imeta` and extra `sticker` tags; native sticker authorization still applies.
    pub async fn send_tagged_sticker(
        &self,
        account_ref: String,
        group_id_hex: String,
        sticker_ref: StickerRefFfi,
        message_tags: Vec<Vec<String>>,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .send_tagged_sticker(&account_ref, &group_id, sticker_ref.into(), message_tags)
            .await?
            .into())
    }

    /// Re-attempt publishing a group's pending (committed-but-undelivered)
    /// commit(s) without minting a new event.
    ///
    /// An own send commits and projects locally *before* it publishes, so a
    /// message sent while offline (or when the relay was unreachable) lands in
    /// the timeline with `source_message_id_hex == null` — committed, not yet
    /// delivered. Re-sending the same text mints a fresh commit, so it is the
    /// wrong tool here: it can duplicate the bubble or reuse a same-second event id.
    /// This drives the existing pending commit to the
    /// relays via convergence instead, so the original timeline row flips to
    /// delivered (`source_message_id_hex == Some(..)`) on success and no new
    /// event is created.
    ///
    /// (A resend after a send that *failed* is still safe and still supported:
    /// the send path re-records that row and clears its `local_publish_failed`
    /// retraction. This call is for sends that are pending, not failed.)
    ///
    /// Returns the delivery summary; `published == 0` means nothing was pending
    /// or publishing is still failing.
    pub async fn retry_group_convergence(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .retry_group_convergence(&account_ref, &group_id)
            .await?;
        Ok(summary.into())
    }

    /// React to `target_message_id` with `emoji` (an "add" reaction).
    pub async fn react_to_message(
        &self,
        account_ref: String,
        group_id_hex: String,
        target_message_id: String,
        emoji: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .react_to_message(&account_ref, &group_id, &target_message_id, &emoji)
            .await?;
        Ok(summary.into())
    }

    /// Remove all of this account's active reactions from `target_message_id`.
    pub async fn unreact_from_message(
        &self,
        account_ref: String,
        group_id_hex: String,
        target_message_id: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .unreact_from_message(&account_ref, &group_id, &target_message_id)
            .await?;
        Ok(summary.into())
    }

    /// Remove all of this account's active reactions whose content exactly matches
    /// `emoji`, preserving its other emoji and other accounts' reactions.
    /// Returns `ReactionNotFound` when the local projection has no matching event.
    /// Refresh authoritative state before treating that result as convergence;
    /// it does not establish that other devices have caught up.
    pub async fn unreact_from_message_matching(
        &self,
        account_ref: String,
        group_id_hex: String,
        target_message_id: String,
        emoji: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .unreact_from_message_matching(
                &account_ref,
                &group_id,
                &target_message_id,
                Some(&emoji),
            )
            .await?;
        Ok(summary.into())
    }

    /// Send `text` as a reply that quotes `target_message_id`.
    pub async fn reply_to_message(
        &self,
        account_ref: String,
        group_id_hex: String,
        target_message_id: String,
        text: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .reply_to_message(&account_ref, &group_id, &target_message_id, &text)
            .await?;
        Ok(summary.into())
    }

    /// Send a NIP-22 thread message (kind 1111) answering
    /// `parent_message_id`: text, already-uploaded attachments (each with
    /// its upload's `source_epoch_identity`), or both, plus application tags
    /// such as NIP-30 `emoji`. MDK builds the thread's `E`/`K`/`P` and
    /// `e`/`k` tags from the parent's row and refuses them in `tags`. A
    /// client without a thread view answers with `reply_to_message`, also
    /// when the target is a thread message.
    pub async fn send_thread_message(
        &self,
        account_ref: String,
        group_id_hex: String,
        parent_message_id: String,
        text: String,
        attachments: Vec<MediaAttachmentReferenceFfi>,
        tags: Vec<Vec<String>>,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .send_thread_message(
                &account_ref,
                &group_id,
                &parent_message_id,
                text,
                convert_vec(attachments),
                tags,
            )
            .await?;
        Ok(summary.into())
    }

    /// Mark `target_message_id` deleted for the whole group. This is a
    /// tombstone — the original stays in everyone's store; clients render a
    /// "message deleted" placeholder.
    pub async fn delete_message(
        &self,
        account_ref: String,
        group_id_hex: String,
        target_message_id: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .delete_message(&account_ref, &group_id, &target_message_id)
            .await?;
        Ok(summary.into())
    }

    /// Remove a failed own send from this device without publishing anything.
    /// Use it, not `delete_message`, for a message whose timeline row reports
    /// `invalidation_status == "local_publish_failed"`: a delete would tell
    /// the group about a message nobody received. `StillSending` means the
    /// group has a send the engine may still publish, so nothing changed;
    /// `NotFailedSend` means the row is not a failed own send. On `Discarded`,
    /// timeline subscribers receive the row's removal with reason `Cleared`.
    pub async fn discard_failed_send(
        &self,
        account_ref: String,
        group_id_hex: String,
        message_id_hex: String,
    ) -> Result<DiscardFailedSendResultFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let result = self
            .runtime
            .discard_failed_send(&account_ref, &group_id, &message_id_hex)
            .await?;
        Ok(result.into())
    }

    /// Securely scrub and prune expired disappearing-message plaintext for a
    /// group according to its active retention component. The media hash list
    /// identifies pruned encrypted-media blobs so host apps can purge their own
    /// decrypted-media disk caches keyed by ciphertext hash.
    pub async fn secure_delete_expired(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<SecureDeleteExpiredResultFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let outcome = self
            .runtime
            .secure_delete_expired_plaintext(&account_ref, &group_id)
            .await?;
        Ok(outcome.into())
    }

    /// Run the engine-owned disappearing-message sweep for one account using
    /// the supplied Unix wall-clock time in milliseconds. Each group reports
    /// pruning, a fail-closed deferral, or a privacy-safe failure category.
    pub async fn sweep_expired_retention(
        &self,
        account_ref: String,
        now_ms: u64,
    ) -> Result<RetentionSweepReportFfi, MarmotKitError> {
        Ok(self
            .runtime
            .sweep_expired_retention(&account_ref, now_ms)
            .await?
            .into())
    }

    /// When `sweep_expired_retention` next has work to do for one account,
    /// given the supplied Unix wall-clock time in milliseconds. Schedule the
    /// sweep at `due_at_ms`, sweep now when it is at or before `now_ms`, and
    /// stop waking when it is `None`. Ask again after a sweep, a sync, sending
    /// or recording a message, a retention change, marking messages read, or a
    /// block-list change: expired rows the sweep defers as unread have no
    /// deadline and are left out until they are read. Back off when a sweep's
    /// prune fails, keep a minimum gap between wakes, and fall back to a timer
    /// if this call fails.
    pub async fn next_retention_sweep_due(
        &self,
        account_ref: String,
        now_ms: u64,
    ) -> Result<RetentionSweepDueFfi, MarmotKitError> {
        Ok(self
            .runtime
            .next_retention_sweep_due(&account_ref, now_ms)
            .await?
            .into())
    }

    /// Edit `target_message_id` by publishing a kind-1009 event that
    /// references it and carries the replacement plaintext in `content`.
    /// Recipients honour the edit only when its authenticated author matches
    /// the target's author; MDK ignores mismatched edits. It returns
    /// `InvalidEditTarget`, publishing nothing, unless the target is an
    /// available chat message this account sent. Competing edits resolve by
    /// `created_at`, then the lowest event id.
    ///
    /// MDK overlays accepted edits on the target timeline row and selected list
    /// preview, without changing its identity, activity order or unread state.
    /// Timeline rows carry compact edit metadata; `message_edit_history` returns
    /// accepted versions separately. Raw kind-1009 events remain in `messages`.
    pub async fn edit_message(
        &self,
        account_ref: String,
        group_id_hex: String,
        target_message_id: String,
        content: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .edit_message(&account_ref, &group_id, &target_message_id, &content)
            .await?;
        Ok(summary.into())
    }

    /// Send an app-defined event with an arbitrary non-reserved kind. `tags`
    /// and `content` pass through verbatim; kinds MDK owns (chat, reaction,
    /// edit, delete, agent, group system, push token, device group: 457, 458, 459,
    /// 460, 461, 473, 475, 476) are rejected so an app cannot forge protocol
    /// events. Custom events appear in the timeline as standalone rows and can
    /// be fetched via [`Marmot::messages`] with a `kinds` filter.
    pub async fn send_custom_event(
        &self,
        account_ref: String,
        group_id_hex: String,
        kind: u64,
        tags: Vec<Vec<String>>,
        content: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .send_custom_event(&account_ref, &group_id, kind, tags, content)
            .await?;
        Ok(summary.into())
    }

    /// Create an encrypted NIP-88 poll in a direct or group conversation. Option ids use
    /// `"0"` through `"9"`.
    pub async fn create_poll(
        &self,
        account_ref: String,
        group_id_hex: String,
        question: String,
        options: Vec<String>,
        poll_type: PollTypeFfi,
        ends_at: Option<u64>,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .create_poll(
                &account_ref,
                &group_id,
                question,
                options,
                poll_type.into(),
                ends_at,
            )
            .await?;
        Ok(summary.into())
    }

    /// Create a poll with reply (`e`), NIP-22 (`E`, `K`, `P`), or effect tags.
    /// Rejects `imeta`, `option`, `polltype`, `endsAt`, and `response` context tags.
    /// Generated poll tags plus context tags must total at most 32.
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per field of the exported UniFFI method"
    )]
    pub async fn create_tagged_poll(
        &self,
        account_ref: String,
        group_id_hex: String,
        question: String,
        options: Vec<String>,
        poll_type: PollTypeFfi,
        ends_at: Option<u64>,
        message_tags: Vec<Vec<String>>,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .create_tagged_poll(
                &account_ref,
                &group_id,
                question,
                options,
                poll_type.into(),
                ends_at,
                message_tags,
            )
            .await?
            .into())
    }

    /// Replace this account's selection; accepted open polls remain votable after reclassification.
    pub async fn cast_poll_vote(
        &self,
        account_ref: String,
        group_id_hex: String,
        poll_event_id: String,
        option_ids: Vec<String>,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .cast_poll_vote(&account_ref, &group_id, poll_event_id, option_ids)
            .await?;
        Ok(summary.into())
    }

    /// Clear this account's selection for an accepted open poll.
    pub async fn withdraw_poll_vote(
        &self,
        account_ref: String,
        group_id_hex: String,
        poll_event_id: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .withdraw_poll_vote(&account_ref, &group_id, poll_event_id)
            .await?
            .into())
    }

    /// Initial history fetch for a group (or, when `group_id_hex` is None,
    /// the account-wide tail). Used to populate the conversation view before
    /// the subscription stream takes over.
    ///
    /// `kinds` restricts to the listed inner app-event kinds (e.g. an
    /// app-defined custom kind); `None` or an empty list returns all kinds.
    pub fn messages(
        &self,
        account_ref: String,
        group_id_hex: Option<String>,
        limit: Option<u32>,
        kinds: Option<Vec<u64>>,
    ) -> Result<Vec<AppMessageRecordFfi>, MarmotKitError> {
        let query = message_query_from_ffi(group_id_hex, limit, kinds)?;
        let records = self.runtime.messages_with_query(&account_ref, query)?;
        Ok(convert_vec(records))
    }
}
