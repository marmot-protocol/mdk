//! The crypto boundaries below the engine.
//!
//! [`TransportPeeler`] wraps and unwraps group messages with group exporter
//! keys. It is synchronous: the engine calls it while it holds group state.
//!
//! [`InboxSealer`] seals and unseals account-inbox messages (Welcomes and
//! recovery control) with the account signer, which may be remote. The session
//! owns it; the engine never calls it.
//!
//! The peeler takes a [`GroupContextSnapshot`] (value type) rather than
//! `&dyn GroupContext` so peeler calls do not borrow live engine state.

use crate::engine::OutboundWelcome;
use crate::error::PeelerError;
use crate::group_context::GroupContextSnapshot;
use crate::group_recovery::GroupRecoveryMessage;
use crate::ingest::PeeledMessage;
use crate::storage::StorageResult;
use crate::transport::{EncryptedPayload, Timestamp, TransportMessage};
use crate::types::MemberId;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt;
use zeroize::Zeroizing;

/// `MarmotPqWelcomeV1` `delivery_kind` for published `kind 30443` KeyPackages.
pub const PQ_WELCOME_DELIVERY_KIND_PUBLISHED: u8 = 1;
/// `MarmotPqWelcomeV1` `delivery_kind` for unpublished `kind 463` `ReInit` offers.
pub const PQ_WELCOME_DELIVERY_KIND_REINIT: u8 = 2;

/// `0x8014` HPKE wrap target metadata carried by an outbound Welcome whose
/// target KeyPackage carries `marmot.transport.nostr.welcome-wrap-key.v1`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PqWelcomeWrapTarget {
    pub kem_id: u16,
    pub wrap_pk: Vec<u8>,
    pub key_package_ref: Vec<u8>,
    pub delivery_kind: u8,
}

/// Strictly local `0x8014` HPKE private wrap key bound to one local KeyPackage,
/// retained alongside `KeyPackage.init_key` for `kind 442` trial decapsulation.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalWelcomeWrapKey {
    pub key_package_ref: Vec<u8>,
    pub kem_id: u16,
    pub wrap_pk: Vec<u8>,
    pub wrap_sk: Zeroizing<Vec<u8>>,
    pub created_at: Timestamp,
    pub not_after: Option<Timestamp>,
    pub delivery_kind: u8,
}

impl fmt::Debug for LocalWelcomeWrapKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LocalWelcomeWrapKey")
            .field("key_package_ref_len", &self.key_package_ref.len())
            .field("kem_id", &self.kem_id)
            .field("wrap_pk_len", &self.wrap_pk.len())
            .field("wrap_sk", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("not_after", &self.not_after)
            .field("delivery_kind", &self.delivery_kind)
            .finish()
    }
}

/// Read-only source of locally retained `0x8014` HPKE wrap keys for `kind 442`
/// trial decapsulation in the inbox sealer.
pub trait WelcomeWrapKeySource: Send + Sync {
    fn local_welcome_wrap_keys(&self) -> Result<Vec<LocalWelcomeWrapKey>, PeelerError>;
}

/// Receiver policy for Welcome rumor kinds during the post-quantum transition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WelcomeReceivePolicy {
    /// Default: accept both `kind 442` (`MarmotPqWelcomeV1`) and legacy `kind 444`.
    #[default]
    Transitional,
    /// Opt-in strict policy: accept `kind 442` Welcomes and reject legacy `kind 444`
    /// Welcome deliveries while leaving device pairing (`452..456`), recovery (`1159`),
    /// and local KeyPackages untouched.
    StrictPqOnly,
}

/// Host blocklist check consulted post-MLS when joining an identity-free
/// (`kind 442`) Welcome whose authenticated `GroupInfo.signer` is only revealed
/// inside the encrypted MLS layer.
pub trait WelcomeAuthorBlockChecker: Send + Sync {
    fn is_welcome_author_blocked(&self, author: &MemberId) -> StorageResult<bool>;

    /// Persist app-layer dismissal when a post-MLS blocked Welcome is refused.
    fn record_blocked_welcome_dismissed(
        &self,
        _welcome_message_id: &crate::types::MessageId,
    ) -> StorageResult<()> {
        Ok(())
    }
}

/// One transport envelope after context-independent validation and decoding.
/// Keep this value within one ingest operation and reuse it for every candidate
/// context. Preparation does not authenticate MLS content or an epoch claim.
#[derive(Debug)]
pub struct PreparedGroupMessage<'a> {
    pub message: &'a TransportMessage,
    pub content: Cow<'a, [u8]>,
}

/// MLS group-message payload metadata the engine knows before transport wrap.
///
/// Transport peelers cannot inspect the encrypted MLS bytes. Any transport hint
/// that depends on the plaintext application payload or MLS message class must
/// be carried explicitly at this boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupMessageMetadata {
    /// An MLS application message whose plaintext is a Marmot inner app event.
    Application {
        /// The sender-authenticated `created_at` from the inner app event.
        inner_created_at: u64,
        /// The active group message-retention duration, in seconds. `None` and
        /// `Some(0)` both mean transport expiration is disabled.
        retention_seconds: Option<u64>,
    },
    /// MLS group-state history: commits and proposals. Transport expiration
    /// MUST NOT be attached to these messages.
    CommitOrProposal,
}

impl GroupMessageMetadata {
    pub fn application(inner_created_at: u64, retention_seconds: Option<u64>) -> Self {
        Self::Application {
            inner_created_at,
            retention_seconds,
        }
    }

    pub fn commit_or_proposal() -> Self {
        Self::CommitOrProposal
    }

    /// The `created_at` to stamp on the OUTER transport envelope so the sender
    /// and every receiver agree on the message's timestamp (#630 cross-client /
    /// package E). Only application messages carry a sender-authenticated inner
    /// `created_at`; commits/proposals have none, so `None` here means the
    /// transport default (wrap time) stands. Binding the outer `created_at` to
    /// the inner one changes the outer transport event id (it is part of the id
    /// preimage) and makes broadcasts of identical content to multiple groups
    /// share a timestamp — an accepted trade-off for cross-client ordering.
    pub fn outer_created_at(&self) -> Option<u64> {
        match self {
            Self::Application {
                inner_created_at, ..
            } => Some(*inner_created_at),
            Self::CommitOrProposal => None,
        }
    }

    /// Compute the transport-level expiration timestamp, if any.
    pub fn expiration_timestamp(&self) -> Option<u64> {
        let Self::Application {
            inner_created_at,
            retention_seconds,
        } = self
        else {
            return None;
        };
        let Some(retention_seconds) = retention_seconds else {
            return None;
        };
        if *retention_seconds == 0 {
            return None;
        }
        // Expiration is only a transport hint. If the sum is not
        // representable, the hint is undefined and must be omitted without
        // rejecting the otherwise-valid application message.
        inner_created_at.checked_add(*retention_seconds)
    }
}

/// Unwrap and rewrap group-message envelopes. A single peeler typically
/// handles one transport (e.g. `NostrMlsPeeler`).
///
/// ### Method invariants
///
/// - `peel_group_message` MUST fail cleanly with `PeelerError::DecryptFailed`
///   on wrong exporter secrets. A transport that carries an authenticated
///   message-source-epoch hint MAY instead return `PeelerError::StaleEpoch`
///   when that hint is older than the supplied context; transports without
///   such a hint (e.g. the Nostr binding, whose kind-445 content is opaque
///   `base64(nonce || ciphertext)`) simply return `DecryptFailed`. The engine
///   maps a potentially recoverable miss to
///   `IngestOutcome::TransportDeferred`; authenticated epoch evidence can
///   instead establish a terminal stale classification.
/// - `wrap_group_message` MUST be deterministic given the same input
///   (same `EncryptedPayload` + same `GroupContextSnapshot.epoch` →
///   reproducible wire bytes modulo outer-layer nonces/timestamps). The
///   harness asserts on this where applicable.
pub trait TransportPeeler: Send + Sync {
    /// Validate and decode the transport envelope before trying any group key.
    /// Raw transports need no decoding and borrow their admitted payload.
    fn prepare_group_message<'a>(
        &self,
        msg: &'a TransportMessage,
    ) -> Result<PreparedGroupMessage<'a>, PeelerError> {
        Ok(PreparedGroupMessage {
            message: msg,
            content: Cow::Borrowed(&msg.payload),
        })
    }

    /// Try one group key against bytes returned by this peeler's preparation.
    /// Callers must not substitute another message or transport's prepared bytes.
    fn peel_group_message(
        &self,
        msg: &PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError>;

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError>;

    fn wrap_group_message_with_metadata(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
        _metadata: &GroupMessageMetadata,
    ) -> Result<TransportMessage, PeelerError> {
        self.wrap_group_message(payload, ctx)
    }
}

/// Seals and unseals account-inbox messages with the account signer, which
/// may be remote. The session owns it; the engine never calls it.
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
pub trait InboxSealer: Send + Sync {
    /// Open an account-inbox delivery once. Authenticated inner content,
    /// not outer routing, decides Welcome versus account control. A
    /// delivery for another account fails with `WrongRecipient`.
    async fn unseal(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError>;

    async fn seal_welcome(
        &self,
        welcome: &OutboundWelcome,
    ) -> Result<TransportMessage, PeelerError>;

    /// Seal `welcome` with at least `pow_difficulty` leading zero bits on its
    /// outer transport event (e.g. NIP-13 on a NIP-59 gift wrap). A difficulty
    /// of `0` matches [`Self::seal_welcome`]. Transports without outer PoW
    /// ignore the hint and delegate to [`Self::seal_welcome`].
    async fn seal_welcome_with_pow(
        &self,
        welcome: &OutboundWelcome,
        pow_difficulty: u8,
    ) -> Result<TransportMessage, PeelerError> {
        let _ = pow_difficulty;
        self.seal_welcome(welcome).await
    }

    /// Seal `welcome` with `pow_difficulty` and also return opaque re-wrap
    /// material (for Nostr, the signed kind-13 seal) that callers persist
    /// alongside the owed Welcome so [`Self::rewrap_welcome_with_pow`] can
    /// escalate PoW later — including after a restart or large invite batch —
    /// without calling the account signer again.
    async fn seal_welcome_for_pow(
        &self,
        welcome: &OutboundWelcome,
        pow_difficulty: u8,
    ) -> Result<(TransportMessage, Option<Vec<u8>>), PeelerError> {
        Ok((
            self.seal_welcome_with_pow(welcome, pow_difficulty).await?,
            None,
        ))
    }

    /// Re-wrap an already-sealed Welcome `message` with at least
    /// `pow_difficulty` leading zero bits on a fresh outer transport wrapper,
    /// using persisted `rewrap_material` from [`Self::seal_welcome_for_pow`]
    /// without invoking the account signer again. Returns `Ok(None)` when no
    /// re-wrap material is available or the transport does not support outer
    /// PoW re-wrapping.
    async fn rewrap_welcome_with_pow(
        &self,
        _message: &TransportMessage,
        _rewrap_material: Option<&[u8]>,
        _pow_difficulty: u8,
    ) -> Result<Option<TransportMessage>, PeelerError> {
        Ok(None)
    }

    /// Effective proof-of-work difficulty already carried by `message`'s outer
    /// transport event (for example the minimum of the NIP-13 committed target
    /// and actual leading zero bits). Defaults to `0`.
    fn message_pow_difficulty(&self, _message: &TransportMessage) -> u8 {
        0
    }

    /// Seal recovery control to one account's ordinary inbox, independently
    /// of group exporter keys. Callers persist these exact bytes for retry.
    async fn seal_group_recovery(
        &self,
        message: &GroupRecoveryMessage,
        recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError>;

    /// Exact byte length of the event `seal_welcome` would produce.
    fn sealed_welcome_len(&self, welcome: &OutboundWelcome) -> usize;

    /// Conservative upper-bound byte length of the event
    /// [`Self::seal_welcome_with_pow`] would produce for `pow_difficulty`.
    /// Matches [`Self::sealed_welcome_len`] when `pow_difficulty == 0`.
    fn sealed_welcome_len_with_pow(&self, welcome: &OutboundWelcome, _pow_difficulty: u8) -> usize {
        self.sealed_welcome_len(welcome)
    }

    /// Exact byte length of `event.content` in the event `seal_welcome` would
    /// produce. Defaults conservatively to [`Self::sealed_welcome_len`] (the
    /// full serialized event length) when a sealer does not override it.
    fn sealed_welcome_content_len(&self, welcome: &OutboundWelcome) -> usize {
        self.sealed_welcome_len(welcome)
    }
}
