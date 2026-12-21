//! Message-record and message-subscription-update FFI conversions.

use marmot_app::{
    AppMessageRecord, DiscardFailedSendOutcome, DiscardFailedSendResult, ReceivedMessage,
    RetentionSweepGroupOutcome, RetentionSweepReport, RetentionSweepStatus, RuntimeMessageReceived,
    RuntimeMessageUpdate, SecureDeleteExpiredResult, sticker_ref_from_tags,
};

use super::common::{MessageTagFfi, markdown_content_tokens, message_tags_ffi};
use crate::conversions::StickerRefFfi;
use crate::markdown::MarkdownDocumentFfi;

#[derive(Clone, Debug, uniffi::Record)]
pub struct AppMessageRecordFfi {
    pub message_id_hex: String,
    pub direction: String,
    pub group_id_hex: String,
    pub sender: String,
    pub plaintext: String,
    pub content_tokens: MarkdownDocumentFfi,
    /// Nostr `kind` of the inner Marmot app event (9 chat, 7 reaction, …).
    pub kind: u64,
    /// Nostr `tags` of the inner Marmot app event.
    pub tags: Vec<MessageTagFfi>,
    pub sticker: Option<StickerRefFfi>,
    pub source_epoch: Option<u64>,
    /// `None` means no recoverable source-epoch decision (legacy/safe retain).
    /// `Some(0)` means retention was explicitly disabled.
    pub retention_seconds: Option<u64>,
    pub retention_expires_at: Option<u64>,
    /// Sender-authenticated inner app-event timestamp.
    pub recorded_at: u64,
    /// Local wall-clock time when this device observed the delivery.
    pub received_at: u64,
    /// True when this raw row is retained only as an invalidated tombstone.
    pub invalidated: bool,
    /// The signature key of the MLS leaf that sent this message, as lowercase
    /// hex (mdk#3682). An account can hold several leaves, and each signs with
    /// its own key, so this tells this device's leaves, its linked devices'
    /// and a sign-in nobody approved apart where `sender` cannot. Match it to
    /// `UnrecognizedSignInFfi::signature_key_hex`. `None` for a message this
    /// device sent, when no leaf was named, and for a row recorded before the
    /// key was kept.
    pub sender_signature_key_hex: Option<String>,
}

impl From<AppMessageRecord> for AppMessageRecordFfi {
    fn from(value: AppMessageRecord) -> Self {
        let content_tokens = markdown_content_tokens(value.kind, &value.tags, &value.plaintext);
        let sticker = sticker_ref_from_tags(value.kind, &value.tags).map(Into::into);
        Self {
            message_id_hex: value.message_id_hex,
            direction: value.direction,
            group_id_hex: value.group_id_hex,
            sender: value.sender,
            plaintext: value.plaintext,
            content_tokens,
            kind: value.kind,
            tags: message_tags_ffi(value.tags),
            sticker,
            source_epoch: value.source_epoch,
            retention_seconds: value.retention.map(|decision| decision.retention_seconds),
            retention_expires_at: value.retention.and_then(|decision| decision.expires_at),
            recorded_at: value.recorded_at,
            received_at: value.received_at,
            invalidated: value.invalidated,
            sender_signature_key_hex: value.sender_signature_key.as_deref().map(hex::encode),
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct SecureDeleteExpiredResultFfi {
    pub pruned_messages: u64,
    pub secrets_deleted: u64,
    pub media_ciphertext_sha256: Vec<String>,
    pub erasure_pending: bool,
}

impl From<SecureDeleteExpiredResult> for SecureDeleteExpiredResultFfi {
    fn from(value: SecureDeleteExpiredResult) -> Self {
        Self {
            pruned_messages: value.pruned_messages,
            secrets_deleted: value.secrets_deleted,
            media_ciphertext_sha256: value.media_ciphertext_sha256,
            erasure_pending: value.erasure_pending,
        }
    }
}

/// What `discard_failed_send` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum DiscardFailedSendOutcomeFfi {
    /// The send is gone from this device. Nothing was published.
    Discarded,
    /// The group has a send the engine may still publish, and this message
    /// could be among them. Nothing changed; try again later.
    StillSending,
    /// No failed own send has this id. Nothing changed.
    NotFailedSend,
}

impl From<DiscardFailedSendOutcome> for DiscardFailedSendOutcomeFfi {
    fn from(value: DiscardFailedSendOutcome) -> Self {
        match value {
            DiscardFailedSendOutcome::Discarded => Self::Discarded,
            DiscardFailedSendOutcome::StillSending => Self::StillSending,
            DiscardFailedSendOutcome::NotFailedSend => Self::NotFailedSend,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct DiscardFailedSendResultFfi {
    pub outcome: DiscardFailedSendOutcomeFfi,
    /// Ciphertext hashes of the discarded send's encrypted media, for purging
    /// a decrypted-media cache. Empty unless the send was discarded.
    pub media_ciphertext_sha256: Vec<String>,
    /// True when the send was discarded but secure WAL truncation remains
    /// pending. The next secure delete in this group retries it.
    pub erasure_pending: bool,
}

impl From<DiscardFailedSendResult> for DiscardFailedSendResultFfi {
    fn from(value: DiscardFailedSendResult) -> Self {
        Self {
            outcome: value.outcome.into(),
            media_ciphertext_sha256: value.media_ciphertext_sha256,
            erasure_pending: value.erasure_pending,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RetentionSweepStatusFfi {
    NoExpiredMessages,
    Pruned,
    DeferredClockSkew,
    DeferredUnread,
    Failed,
}

impl From<RetentionSweepStatus> for RetentionSweepStatusFfi {
    fn from(value: RetentionSweepStatus) -> Self {
        match value {
            RetentionSweepStatus::NoExpiredMessages => Self::NoExpiredMessages,
            RetentionSweepStatus::Pruned => Self::Pruned,
            RetentionSweepStatus::DeferredClockSkew => Self::DeferredClockSkew,
            RetentionSweepStatus::DeferredUnread => Self::DeferredUnread,
            RetentionSweepStatus::Failed => Self::Failed,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct RetentionSweepGroupOutcomeFfi {
    pub group_id_hex: String,
    pub status: RetentionSweepStatusFfi,
    pub pruned_messages: u64,
    pub secrets_deleted: u64,
    pub media_ciphertext_sha256: Vec<String>,
    pub failure_kind: Option<String>,
}

impl From<RetentionSweepGroupOutcome> for RetentionSweepGroupOutcomeFfi {
    fn from(value: RetentionSweepGroupOutcome) -> Self {
        Self {
            group_id_hex: value.group_id_hex,
            status: value.status.into(),
            pruned_messages: value.pruned_messages,
            secrets_deleted: value.secrets_deleted,
            media_ciphertext_sha256: value.media_ciphertext_sha256,
            failure_kind: value.failure_kind,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct RetentionSweepReportFfi {
    pub groups: Vec<RetentionSweepGroupOutcomeFfi>,
}

impl From<RetentionSweepReport> for RetentionSweepReportFfi {
    fn from(value: RetentionSweepReport) -> Self {
        Self {
            groups: value.groups.into_iter().map(Into::into).collect(),
        }
    }
}

/// When the account's retention sweep next has work to do (mdk#3986).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RetentionSweepDueFfi {
    /// Unix milliseconds at which a sweep could first prune something; at or
    /// before the time asked about when a sweep would prune now. `None` when
    /// nothing will expire. Expired rows the sweep defers as unread wait for a
    /// read and are left out.
    pub due_at_ms: Option<u64>,
}

impl From<Option<u64>> for RetentionSweepDueFfi {
    fn from(due_at_ms: Option<u64>) -> Self {
        Self { due_at_ms }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ReceivedMessageFfi {
    pub message_id_hex: String,
    pub group_id_hex: String,
    pub sender: String,
    pub sender_display_name: Option<String>,
    pub plaintext: String,
    pub content_tokens: MarkdownDocumentFfi,
    /// Nostr `kind` of the inner Marmot app event.
    pub kind: u64,
    /// Nostr `tags` of the inner Marmot app event.
    pub tags: Vec<MessageTagFfi>,
    pub sticker: Option<StickerRefFfi>,
    pub source_epoch: u64,
    /// `None` means the engine could not recover the historical source policy.
    pub retention_seconds: Option<u64>,
    pub retention_expires_at: Option<u64>,
    /// Sender-authenticated inner app-event timestamp (seconds since epoch).
    pub recorded_at: u64,
    /// Local wall-clock time when this device observed the delivery.
    pub received_at: u64,
}

impl From<&ReceivedMessage> for ReceivedMessageFfi {
    fn from(value: &ReceivedMessage) -> Self {
        let sticker = sticker_ref_from_tags(value.kind, &value.tags).map(Into::into);
        Self {
            message_id_hex: value.message_id_hex.clone(),
            group_id_hex: hex::encode(value.group_id.as_slice()),
            sender: value.sender.clone(),
            sender_display_name: value.sender_display_name.clone(),
            plaintext: value.plaintext.clone(),
            content_tokens: markdown_content_tokens(value.kind, &value.tags, &value.plaintext),
            kind: value.kind,
            tags: message_tags_ffi(value.tags.clone()),
            sticker,
            source_epoch: value.source_epoch,
            retention_seconds: value.retention.map(|decision| decision.retention_seconds),
            retention_expires_at: value.retention.and_then(|decision| decision.expires_at),
            recorded_at: value.recorded_at,
            received_at: value.received_at,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct RuntimeMessageReceivedFfi {
    pub account_id_hex: String,
    pub account_label: String,
    pub message: ReceivedMessageFfi,
}

impl From<RuntimeMessageReceived> for RuntimeMessageReceivedFfi {
    fn from(value: RuntimeMessageReceived) -> Self {
        Self {
            account_id_hex: value.account_id_hex,
            account_label: value.account_label,
            message: ReceivedMessageFfi::from(&value.message),
        }
    }
}

/// A unified update from a messages subscription. Each variant carries enough
/// context for host apps to update an in-memory timeline without holding
/// onto the underlying marmot-app types.
#[derive(Clone, Debug, uniffi::Enum)]
pub enum MessageUpdateFfi {
    /// A raw message update: chat, reply, media, reaction, delete, or any
    /// other received app event.
    Message { received: RuntimeMessageReceivedFfi },
}

impl From<RuntimeMessageUpdate> for MessageUpdateFfi {
    fn from(value: RuntimeMessageUpdate) -> Self {
        match value {
            RuntimeMessageUpdate::Message(m) => Self::Message { received: m.into() },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_sweep_outcomes_keep_deferred_and_failed_host_choices() {
        for (native, expected) in [
            (
                RetentionSweepStatus::NoExpiredMessages,
                RetentionSweepStatusFfi::NoExpiredMessages,
            ),
            (
                RetentionSweepStatus::Pruned,
                RetentionSweepStatusFfi::Pruned,
            ),
            (
                RetentionSweepStatus::DeferredClockSkew,
                RetentionSweepStatusFfi::DeferredClockSkew,
            ),
            (
                RetentionSweepStatus::DeferredUnread,
                RetentionSweepStatusFfi::DeferredUnread,
            ),
            (
                RetentionSweepStatus::Failed,
                RetentionSweepStatusFfi::Failed,
            ),
        ] {
            assert_eq!(RetentionSweepStatusFfi::from(native), expected);
        }
    }

    #[test]
    fn raw_message_update_keeps_the_received_message() {
        // The recovery subscription also rebuilds legacy projection rows with
        // no authority or outer transport id; this is a DTO check only.
        let chat = RuntimeMessageUpdate::Message(RuntimeMessageReceived {
            account_id_hex: "ac".repeat(32),
            account_label: "alice".into(),
            message: ReceivedMessage {
                authority: None,
                message_id_hex: hex::encode([0x11; 32]),
                source_message_id_hex: String::new(),
                sender: "ab".repeat(32),
                sender_display_name: None,
                group_id: cgka_traits::GroupId::new(vec![0xcd; 16]),
                source_epoch: 7,
                retention: None,
                plaintext: "hello".into(),
                kind: 9,
                tags: vec![],
                recorded_at: 11,
                received_at: 12,
            },
        });
        assert!(
            matches!(MessageUpdateFfi::from(chat), MessageUpdateFfi::Message { received } if received.message.kind == 9 && received.message.message_id_hex == "11".repeat(32))
        );
    }
}
